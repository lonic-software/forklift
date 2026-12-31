use crate::enums::dir_entry_type::DirEntryType;
use crate::enums::inventory_item_state::InventoryItemState;
use crate::model::inventory::{Inventory, InventoryItem};
use crate::model::tree_item::TreeItem;
use crate::util::progress_utils::Progress;
use crate::util::scope_utils::{self, PathScope, ScopeClass};
use crate::util::stocktake_utils;
use crate::util::{
    alias_utils, audit_utils, cache_miss, config_utils, fanout_utils, file_utils, inventory_utils,
    load_guard_utils, object_utils, office_utils, path_utils, tree_utils, unavailable,
    warehouse_utils,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
#[cfg(unix)]
use std::fs::Metadata;
use std::ops::Bound;
use std::path::{Path, PathBuf};

/// A single file operation needed to turn one tree into another in the working directory.
#[derive(Clone)]
pub enum FileOp {
    /// Write the blob with the given hash to the given path.
    Write {
        /// The warehouse path of the file.
        path: String,
        /// The blob hash of the content.
        hash: String,
        /// The type of the entry (normal / executable / symlink).
        item_type: DirEntryType,
        /// Whether the file is new (it does not exist in the source tree). New files must
        /// not overwrite anything: whatever the path resolves to on disk — an untracked file,
        /// or on a case-insensitive file system another entry spelled differently — is a
        /// conflict (see [`collect_collisions`]), and the write creates the file exclusively.
        is_new: bool,
    },

    /// Remove the file at the given path.
    Remove {
        /// The warehouse path of the file.
        path: String,
    },
}

/// Compute the file operations that turn the `from` tree into the `to` tree, and the
/// directories that exist only in the `from` tree (candidates for removal, deepest first).
///
/// Subtrees with identical hashes are skipped entirely — unchanged parts of the warehouse
/// are never visited.
///
/// # Arguments
/// * `from` - The hash of the source root tree (`None` when shifting from an unborn pallet).
/// * `to`   - The hash of the target root tree.
///
/// # Returns
/// * `Ok((Vec<FileOp>, Vec<String>))` - The file operations and the removed directories
///   (deepest first).
/// * `Err(String)`                    - If a tree object could not be loaded.
pub fn diff_trees(from: Option<&str>, to: &str) -> Result<(Vec<FileOp>, Vec<String>), String> {
    diff_trees_in(from, to, &scope_utils::current_scope()?)
}

/// [`diff_trees`] in `scope`, for a caller planning a checkout under a scope other than this
/// bay's.
pub fn diff_trees_in(
    from: Option<&str>,
    to: &str,
    scope: &PathScope,
) -> Result<(Vec<FileOp>, Vec<String>), String> {
    cache_miss::prefetch_trees(&[from, Some(to)], |path, sides| {
        diff_descends(path, sides[0], sides[1], scope)
    });

    let from_tree = match from {
        Some(hash) => Some(object_utils::load_tree(hash)?),
        None => None,
    };
    let to_tree = object_utils::load_tree(to)?;

    // Every materializer comes through here, so the metadata-folder refusal is enforced once for
    // all of them rather than by each caller remembering it.
    office_utils::ensure_not_metadata_root(&to_tree)?;

    let mut ops: Vec<FileOp> = Vec::new();
    let mut removed_dirs: Vec<String> = Vec::new();

    // In a scoped checkout (a scoped bay, or a sparse warehouse's main tree) this restricts
    // materialization to the in-scope subtree(s): the walk copies nothing out of scope, so no
    // out-of-scope blob is ever written and no absent object is touched. The scope is full (no
    // restriction) in a plain bay or a full warehouse's main tree, so this is a no-op there.
    let mut aliased_removes = Vec::new();
    diff_directory(
        from_tree.as_ref(),
        Some(&to_tree),
        "",
        &mut Plan {
            ops: &mut ops,
            removed_dirs: &mut removed_dirs,
            aliased_removes: &mut aliased_removes,
        },
        false,
        scope,
    )?;

    keep_aliased_files(&to_tree, &aliased_removes, &mut ops, scope)?;

    // Deepest directories first, so empty-directory cleanup can proceed bottom-up.
    removed_dirs.sort_by_key(|dir| std::cmp::Reverse(dir.matches('/').count()));

    Ok((ops, removed_dirs))
}

/// Whether [`diff_directory`] descends into the subtree at `path`, `from` and `to` being its hash
/// on each side: where they differ, and the subtree is not out of scope.
fn diff_descends(path: &str, from: Option<&str>, to: Option<&str>, scope: &PathScope) -> bool {
    from != to && (scope.is_full() || scope.classify(path) != ScopeClass::OutOfScope)
}

/// The first path in the `to` tree a checkout from `from` in `scope` could not write, because one of
/// its names opens a metadata folder ([`office_utils::opens_metadata_folder`]): the check a head is
/// put to before anything is changed for it, so a head no client can check out is refused whole,
/// up front, rather than by the planning or the write that first trips over it.
///
/// It walks what [`diff_trees_in`] walks: the root, whose top-level entries are always checked (as
/// [`office_utils::ensure_not_metadata_root`] checks them), and every subtree that differs from
/// `from`'s at its path and is not out of scope, whose in-scope entries are checked. A subtree equal
/// to `from`'s is one this checkout already holds, so it has nothing new to write.
///
/// # Arguments
/// * `from`  - The hash of the root tree checked out now (`None` for an empty working directory).
/// * `to`    - The hash of the root tree to check out.
/// * `scope` - The scope the checkout runs in.
///
/// # Returns
/// * `Ok(Some(path))` - The first such path, depth first in name order.
/// * `Ok(None)`       - If the checkout would write no such name.
/// * `Err(String)`    - If a tree could not be loaded, or the volume could not say for a name.
pub fn first_unmaterializable_path(
    from: Option<&str>,
    to: &str,
    scope: &PathScope,
) -> Result<Option<String>, String> {
    cache_miss::prefetch_trees(&[from, Some(to)], |path, sides| {
        diff_descends(path, sides[0], sides[1], scope)
    });

    let mut pending: Vec<(String, String, Option<String>)> =
        vec![(String::new(), to.to_string(), from.map(str::to_string))];

    while let Some((prefix, to_hash, from_hash)) = pending.pop() {
        let tree = object_utils::load_tree(&to_hash)?;
        let mut from_subtrees: HashMap<String, String> = match &from_hash {
            Some(hash) => object_utils::load_tree(hash)?
                .get_subtrees()
                .map(|(name, subtree)| (name.clone(), subtree.hash.clone()))
                .collect(),
            None => HashMap::new(),
        };

        let mut names: Vec<&String> = tree
            .get_files()
            .map(|(name, _)| name)
            .chain(tree.get_subtrees().map(|(name, _)| name))
            .collect();
        names.sort();

        for name in names {
            let path = audit_utils::child_path(&prefix, name);

            if (prefix.is_empty()
                || scope.is_full()
                || scope.classify(&path) != ScopeClass::OutOfScope)
                && office_utils::opens_metadata_folder(Path::new(&prefix), name)?
            {
                return Ok(Some(path));
            }
        }

        let children: Vec<_> = tree
            .get_subtrees()
            .map(|(name, subtree)| {
                (
                    audit_utils::child_path(&prefix, name),
                    subtree.hash.clone(),
                    from_subtrees.remove(name),
                )
            })
            .filter(|(path, hash, from)| diff_descends(path, from.as_deref(), Some(hash), scope))
            .collect();
        pending.extend(children.into_iter().rev());
    }

    Ok(None)
}

/// Refuse checking out the head of local pallet `pallet`, whose tree is `to`, over `from` in this
/// bay's scope, when it would write a name that opens the metadata folder
/// ([`first_unmaterializable_path`]): `head_not_materializable`, naming the lower that repairs the
/// remote's head, since a wedged local head is one a lower or a pre-gate writer brought here, or,
/// in a sparse warehouse, which cannot build the repair, the clone that does. A pallet the remote
/// does not hold, such as a hand-made ref to a meta pallet's parcel, is deleted instead.
pub fn refuse_unmaterializable_pallet(
    pallet: &str,
    from: Option<&str>,
    to: &str,
) -> Result<(), String> {
    let Some(path) = first_unmaterializable_path(from, to, &scope_utils::current_scope()?)? else {
        return Ok(());
    };

    // The name in Rust's quoting, so a character no terminal shows is spelled out.
    let entry = match path.rsplit_once('/') {
        Some((directory, name)) => format!("{:?} in {:?}", name, directory),
        None => format!("{:?}", path),
    };

    let (how, next_step) = if scope_utils::read_fetch_scope()?.is_full() {
        ("The next step stacks a parcel on the remote's head of the pallet that removes every such name".to_string(),
         format!("forklift lower {} --repair", pallet))
    } else {
        let url = config_utils::get_effective_value(config_utils::KEY_REMOTE_URL)?
            .map(|(url, _)| url)
            .unwrap_or_else(|| "<url>".to_string());
        ("This warehouse fetches only part of each tree, so it cannot build the repair; the next step clones the \
         remote into a new directory, checking out a repair of the remote's head of the pallet".to_string(),
         format!("forklift clone {} <directory> --repair", url))
    };

    Err(crate::error::CoreError::refusal(
        crate::error::RefusalCode::HeadNotMaterializable,
        format!(
            "Pallet \"{p}\" holds {entry}, a name that opens the warehouse's metadata folder, so it cannot \
            be checked out. Nothing was changed. {how}; a pallet the remote does not hold, such as a \
            hand-made ref to a meta pallet's parcel, is deleted instead (\"forklift pallet delete {p}\").",
            p = pallet, entry = entry, how = how
        ),
        next_step,
    ).into())
}

/// What [`diff_directory`] collects.
struct Plan<'a> {
    /// The file operations.
    ops: &'a mut Vec<FileOp>,
    /// The source-only directories.
    removed_dirs: &'a mut Vec<String>,
    /// Each removed path some component of which shares a [`alias_utils::fold_key`] with a
    /// sibling in the source tree: the only removals that can reach a kept file through an alias
    /// (see [`keep_aliased_files`]).
    aliased_removes: &'a mut Vec<String>,
}

/// Diff one directory level of two trees (recursively).
///
/// # Arguments
/// * `from`    - This directory in the source tree (if it exists there).
/// * `to`      - This directory in the target tree (if it exists there).
/// * `key`     - The warehouse path key of the directory.
/// * `plan`    - Where the operations, removed directories and aliased removals are collected.
/// * `aliased` - Whether some component of `key` shares a fold key with a source sibling.
///
/// # Returns
/// * `Ok(())`      - If the directory was diffed.
/// * `Err(String)` - If a subtree object could not be loaded.
fn diff_directory(
    from: Option<&TreeItem>,
    to: Option<&TreeItem>,
    key: &str,
    plan: &mut Plan,
    aliased: bool,
    scope: &PathScope,
) -> Result<(), String> {
    // Hoisted once per directory (not per entry) for the file loops: a full (unscoped) scope
    // always classifies everything in scope, so on the hot, common full-bay path their scope
    // checks are pure overhead — short-circuit them away entirely, the same way `stack_parcel`
    // gates the whole overlay on `is_full()`. The subtree loops ask `diff_descends`, the rule
    // the presence walk shares.
    let scope_is_full = scope.is_full();

    let from_files: BTreeMap<&String, &TreeItem> =
        from.map(|tree| tree.get_files().collect()).unwrap_or_default();
    let to_files: BTreeMap<&String, &TreeItem> =
        to.map(|tree| tree.get_files().collect()).unwrap_or_default();

    // The source names here that share a fold key with another: a removal beneath one may reach,
    // on a folding volume, the file its sibling keeps.
    let paired = from.map(fold_paired_names).unwrap_or_default();

    for (name, to_item) in &to_files {
        let child_key = join_key(key, name);

        if !scope_is_full {
            // A file where the scope expects a directory (a spine ancestor, or the in-scope
            // prefix itself) is the §3.1 type change — refused rather than guessed. Out-of-scope
            // files are sealed and never materialized; only in-scope files are written.
            if scope.spine_file_is_sealed(&child_key)? {
                continue;
            }
        }

        let from_item = from_files.get(*name);

        let is_unchanged = from_item
            .map(|item| item.hash == to_item.hash && item.item_type == to_item.item_type)
            .unwrap_or(false);

        if !is_unchanged {
            plan.ops.push(FileOp::Write {
                path: child_key,
                hash: to_item.hash.clone(),
                item_type: to_item.item_type,
                is_new: from_item.is_none(),
            });
        }
    }

    for name in from_files.keys() {
        let child_key = join_key(key, name);

        // Out-of-scope files were never materialized, so there is nothing to remove there.
        if !scope_is_full && scope.classify(&child_key) == ScopeClass::OutOfScope {
            continue;
        }

        if !to_files.contains_key(*name) {
            if aliased || paired.contains(name.as_str()) {
                plan.aliased_removes.push(child_key.clone());
            }
            plan.ops.push(FileOp::Remove { path: child_key });
        }
    }

    let from_subtrees: BTreeMap<&String, &TreeItem> =
        from.map(|tree| tree.get_subtrees().collect()).unwrap_or_default();
    let to_subtrees: BTreeMap<&String, &TreeItem> =
        to.map(|tree| tree.get_subtrees().collect()).unwrap_or_default();

    for (name, to_subtree) in &to_subtrees {
        let child_key = join_key(key, name);

        let from_subtree = from_subtrees.get(*name);

        // Identical subtree hashes mean identical content all the way down. An out-of-scope
        // subtree is sealed by hash: never load it, never materialize it. A shift whose
        // out-of-scope siblings changed simply re-materializes in scope; the new hashes flow into
        // the next stack through the overlay (§3.2/§3.5).
        if !diff_descends(
            &child_key,
            from_subtree.map(|subtree| subtree.hash.as_str()),
            Some(&to_subtree.hash),
            scope,
        ) {
            continue;
        }

        let from_loaded = match from_subtree {
            Some(subtree) => Some(object_utils::load_tree(&subtree.hash)?),
            None => None,
        };
        let to_loaded = object_utils::load_tree(&to_subtree.hash)?;

        diff_directory(
            from_loaded.as_ref(),
            Some(&to_loaded),
            &child_key,
            plan,
            aliased || paired.contains(name.as_str()),
            scope,
        )?;
    }

    for (name, from_subtree) in &from_subtrees {
        let subtree_key = join_key(key, name);

        if !to_subtrees.contains_key(*name)
            && diff_descends(&subtree_key, Some(&from_subtree.hash), None, scope)
        {
            let from_loaded = object_utils::load_tree(&from_subtree.hash)?;

            diff_directory(
                Some(&from_loaded),
                None,
                &subtree_key,
                plan,
                aliased || paired.contains(name.as_str()),
                scope,
            )?;
            plan.removed_dirs.push(subtree_key);
        }
    }

    Ok(())
}

/// The names in `tree` (files and subtrees) that share an [`alias_utils::fold_key`] with another.
fn fold_paired_names(tree: &TreeItem) -> HashSet<&str> {
    let mut classes: HashMap<String, Vec<&str>> = HashMap::new();

    for (name, _) in tree.get_files().chain(tree.get_subtrees()) {
        classes.entry(alias_utils::fold_key(name)).or_default().push(name.as_str());
    }

    classes.into_values().filter(|names| names.len() > 1).flatten().collect()
}

/// Keep every file the target holds that a planned removal would unlink through an alias (see
/// [`kept_through_aliases`]), as a write of it from the target. Removals run before writes (see
/// [`apply_ops_each`]), so it is written back under its own spelling once the removal is done.
/// The added write is not new: what occupies the kept path is the removed one, which the plan
/// removes first.
///
/// # Arguments
/// * `to`              - The target root tree.
/// * `aliased_removes` - The removals to check (see [`Plan::aliased_removes`]).
/// * `ops`             - The plan's operations, extended in place.
/// * `scope`           - The checkout scope.
///
/// # Returns
/// * `Ok(())`      - If every kept file was judged.
/// * `Err(String)` - If a tree could not be loaded, or the disk could not be read.
fn keep_aliased_files(
    to: &TreeItem,
    aliased_removes: &[String],
    ops: &mut Vec<FileOp>,
    scope: &PathScope,
) -> Result<(), String> {
    if aliased_removes.is_empty() {
        return Ok(());
    }

    let planned: HashSet<&str> = ops.iter().map(op_path).collect();
    let kept = kept_through_aliases(to, aliased_removes, &planned, scope)?;

    ops.extend(kept.into_iter().map(|(path, item)| FileOp::Write {
        path,
        hash: item.hash,
        item_type: item.item_type,
        is_new: false,
    }));

    Ok(())
}

/// The files `tree` keeps that removing `removed` would unlink through an alias, each with its
/// entry. On a folding volume a tree may hold `README` beside `readme` where the disk holds one
/// file: removing `readme` unlinks `README` too, and an unchanged `README` has no operation of its
/// own to bring it back. So a file `k` of `tree` is kept when it shares a removed path's fold key
/// component by component, has no operation of its own (`planned`), is in scope, and resolves on
/// disk now to the one listed entry the removed path resolves to. Two paths each listed under its
/// own name (hard links) are not one entry, so removing one never reaches the other. Every
/// materializer that removes files plans its kept files here: the tree diff behind `shift` and
/// `park`, and the merge behind `consolidate` and `cherry-pick`.
///
/// # Arguments
/// * `tree`    - The tree the materialization leaves in place.
/// * `removed` - The paths it removes.
/// * `planned` - Every path it already writes or removes.
/// * `scope`   - The checkout scope.
///
/// # Returns
/// * `Ok(Vec<(String, TreeItem)>)` - The kept files, each once.
/// * `Err(String)`                 - If a tree could not be loaded, or the disk could not be read.
pub fn kept_through_aliases(
    tree: &TreeItem,
    removed: &[String],
    planned: &HashSet<&str>,
    scope: &PathScope,
) -> Result<Vec<(String, TreeItem)>, String> {
    let mut index = FoldIndex::new(tree);
    let mut check = alias_utils::AliasCheck::new();
    let mut seen = HashSet::new();
    let mut kept = Vec::new();

    for removed in removed {
        // The disk is read only for a removal with a fold-equal candidate, and only along paths
        // the planned-path check accepts: a path it refuses is left to that refusal, which runs
        // before anything is applied.
        let candidates: Vec<(String, TreeItem)> = index
            .fold_equal_files(removed)?
            .into_iter()
            .filter(|(path, _)| {
                path != removed
                    && !planned.contains(path.as_str())
                    && !seen.contains(path)
                    && (scope.is_full() || scope.classify(path) != ScopeClass::OutOfScope)
                    && check_working_path(path).is_ok()
            })
            .collect();

        if candidates.is_empty() || check_working_path(removed).is_err() {
            continue;
        }

        let Some(removed_listed) = check.resolve(removed)? else {
            continue;
        };

        for (path, item) in candidates {
            if check.resolve(&path)?.as_ref() != Some(&removed_listed) {
                continue;
            }

            seen.insert(path.clone());
            kept.push((path, item));
        }
    }

    Ok(kept)
}

/// A tree's directories and files grouped by fold key, each directory loaded and grouped once
/// however many removals reach it.
struct FoldIndex {
    /// Each directory of the source spelling, as a removed path names it, to the target
    /// directories that share its fold key component by component.
    directories: HashMap<String, Vec<String>>,
    /// Each target directory loaded so far, by key, its entries grouped by fold key.
    groups: HashMap<String, FoldGroups>,
}

/// One directory's entries by fold key.
struct FoldGroups {
    files: HashMap<String, Vec<(String, TreeItem)>>,
    subtrees: HashMap<String, Vec<(String, String)>>,
}

impl FoldGroups {
    fn of(tree: &TreeItem) -> FoldGroups {
        let mut groups = FoldGroups { files: HashMap::new(), subtrees: HashMap::new() };

        for (name, item) in tree.get_files() {
            groups
                .files
                .entry(alias_utils::fold_key(name))
                .or_default()
                .push((name.clone(), item.clone()));
        }

        for (name, item) in tree.get_subtrees() {
            groups
                .subtrees
                .entry(alias_utils::fold_key(name))
                .or_default()
                .push((name.clone(), item.hash.clone()));
        }

        groups
    }
}

impl FoldIndex {
    fn new(root: &TreeItem) -> FoldIndex {
        FoldIndex {
            directories: HashMap::from([(String::new(), vec![String::new()])]),
            groups: HashMap::from([(String::new(), FoldGroups::of(root))]),
        }
    }

    /// The target directories sharing `directory`'s fold key component by component.
    fn fold_equal_directories(&mut self, directory: &str) -> Result<Vec<String>, String> {
        if let Some(found) = self.directories.get(directory) {
            return Ok(found.clone());
        }

        let (parent, name) = directory.rsplit_once('/').unwrap_or(("", directory));
        let fold = alias_utils::fold_key(name);
        let mut found = Vec::new();

        for parent_key in self.fold_equal_directories(parent)? {
            let subtrees =
                self.groups[&parent_key].subtrees.get(&fold).cloned().unwrap_or_default();

            for (subtree_name, hash) in subtrees {
                let key = join_key(&parent_key, &subtree_name);

                if !self.groups.contains_key(&key) {
                    let groups = FoldGroups::of(&object_utils::load_tree(&hash)?);
                    self.groups.insert(key.clone(), groups);
                }

                found.push(key);
            }
        }

        self.directories.insert(directory.to_string(), found.clone());
        Ok(found)
    }

    /// The files whose path shares `path`'s fold key component by component (`path` itself
    /// included, if the tree holds it), each with its entry.
    fn fold_equal_files(&mut self, path: &str) -> Result<Vec<(String, TreeItem)>, String> {
        let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
        let fold = alias_utils::fold_key(name);

        Ok(self
            .fold_equal_directories(directory)?
            .iter()
            .flat_map(|key| {
                self.groups[key]
                    .files
                    .get(&fold)
                    .into_iter()
                    .flatten()
                    .map(|(file_name, item)| (join_key(key, file_name), item.clone()))
            })
            .collect())
    }
}

/// What a diff removes before it writes: every `Remove` path, and every source-only directory
/// (`remove_empty_directories` tries exactly those). A case-only rename's old name is one of
/// these, so its occupancy of the new name is no collision (see
/// [`alias_utils::AliasCheck::judge`]).
pub struct OpRemovals {
    files: HashSet<String>,
    dirs: HashSet<String>,
}

impl OpRemovals {
    /// The removals of one diff.
    pub fn of(ops: &[FileOp], removed_dirs: &[String]) -> OpRemovals {
        OpRemovals {
            files: ops
                .iter()
                .filter_map(|op| match op {
                    FileOp::Remove { path } => Some(path.clone()),
                    FileOp::Write { .. } => None,
                })
                .collect(),
            dirs: removed_dirs.iter().cloned().collect(),
        }
    }
}

impl alias_utils::Removals for OpRemovals {
    fn removes_file(&self, key: &str) -> bool {
        self.files.contains(key)
    }

    fn removes_directory(&self, key: &str) -> bool {
        self.dirs.contains(key)
    }
}

/// Find the new-file writes in `ops` that would overwrite something already on disk: used up
/// front, before anything is touched, by every diff-driven materializer (`shift`, consolidate's
/// fast-forward, [`materialize_tree`], `park` and `unpark`). `abort`, which puts a recomputed
/// merge's paths back rather than applying a diff, runs [`first_blocked_rewrite`] instead.
///
/// A new path is judged by what the file system resolves it to, not by `exists()` (see
/// [`alias_utils`]): a path that only resolves through a case alias of an entry this diff
/// removes is free (a case-only rename), one that aliases a tracked entry that stays is refused
/// naming both, and two new paths the volume would land on one file are refused naming both.
///
/// A path that exists on disk under its own name is not a collision when it is a tracked, fully
/// clean directory (every entry beneath it tracked) — that is a tracked directory the diff is
/// legitimately replacing with a file (a dir→file flip). Applying the diff must then delete the
/// directory's contents before writing the file (see `apply_ops`); a directory with any
/// untracked content beneath it, ignored or not, is a genuine collision and still refuses.
///
/// Every operation's path, writes and removals alike, first goes through [`check_planned_paths`],
/// so a path that names a metadata folder, or lies inside another working tree, refuses the whole
/// diff before its first file changes. [`check_working_path`] inside each write and removal is the
/// backstop, and the only place a symlink parent is judged, once earlier operations have run.
///
/// # Arguments
/// * `ops`          - The file operations a diff produced.
/// * `removed_dirs` - The directories the same diff found source-only.
///
/// # Returns
/// * `Ok(Vec<Collision>)` - The collisions (empty when there are none).
/// * `Err(String)`        - If some operation's path is refused (see [`check_planned_paths`]), or a
///   directory or a shard could not be read or parsed.
pub fn collect_collisions(
    ops: &[FileOp],
    removed_dirs: &[String],
) -> Result<Vec<alias_utils::Collision>, String> {
    check_planned_paths(ops.iter().map(|op| {
        let (FileOp::Write { path, .. } | FileOp::Remove { path }) = op;
        path.as_str()
    }))?;

    let removals = OpRemovals::of(ops, removed_dirs);
    let mut check = alias_utils::AliasCheck::new();
    let mut collisions = Vec::new();
    let mut created = Vec::new();

    for op in ops {
        let FileOp::Write { path, is_new: true, .. } = op else { continue };

        created.push(path.as_str());

        match check.judge(path, &removals)? {
            alias_utils::Verdict::Proceed => {}
            alias_utils::Verdict::Refuse(collision) => collisions.push(collision),
            alias_utils::Verdict::Exists => {
                // Unfollowed: a symlink to a folder is not one.
                if std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
                    && inventory_utils::directory_is_safe_to_replace(check.ledger()?, path)?
                {
                    continue;
                }

                collisions.push(alias_utils::Collision::Untracked(path.clone()));
            }
        }
    }

    collisions.extend(check.created_pairs(created, &removals)?);

    Ok(collisions)
}

/// A write that puts a file back over the working directory, and what stops it (see
/// [`first_blocked_rewrite`]).
#[derive(Debug, PartialEq, Eq)]
pub struct Blocker {
    /// The path being put back.
    pub write: String,
    /// What stops it.
    pub stop: alias_utils::PutBack,
}

/// Find the first write in `ops` that something on disk would stop. It runs up front, before
/// anything is touched, for `abort`: its writes put files back over paths that already exist
/// (`is_new: false`), worked out from a recomputed merge rather than read from a diff, so nothing
/// vouches that the folders on their way are still folders. [`collect_collisions`] is its
/// sibling for a diff, and judges new paths only.
///
/// Each write is judged by [`alias_utils::AliasCheck::put_back`], against what `ops` and
/// `removed_dirs` remove first. What a write replaces at its own path is left to the caller.
///
/// Every operation's path first goes through [`check_planned_paths`].
///
/// # Arguments
/// * `ops`          - The file operations to apply.
/// * `removed_dirs` - The directories the operation removes once they are empty.
///
/// # Returns
/// * `Ok(Option<Blocker>)` - The first write stopped, and by what (`None` when nothing stops one).
/// * `Err(String)`         - If some operation's path is refused (see [`check_planned_paths`]), or
///   a path's metadata or a directory could not be read.
pub fn first_blocked_rewrite(
    ops: &[FileOp],
    removed_dirs: &[String],
) -> Result<Option<Blocker>, String> {
    check_planned_paths(ops.iter().map(op_path))?;

    let removals = OpRemovals::of(ops, removed_dirs);
    let mut check = alias_utils::AliasCheck::new();

    for op in ops {
        let FileOp::Write { path: write, .. } = op else { continue };

        if let Some(stop) = check.put_back(write, &removals)? {
            return Ok(Some(Blocker { write: write.clone(), stop }));
        }
    }

    Ok(None)
}

/// Apply a diff's file operations to the working directory: every removal first (so a
/// directory a new file is about to replace is emptied), then `remove_empty_directories`
/// clears the now-empty source-only directories (deepest first) — the removals themselves
/// only unlink files and links, never a real folder — then every write lands. Writing before a
/// same-path removal would otherwise fail (`EISDIR`/`EEXIST`) for a type flip in either
/// direction.
///
/// It stops at the first failure, so its caller runs [`check_planned_paths`] over the operations
/// first (the collision checks do). Only a recovery that can run again goes without.
///
/// # Arguments
/// * `ops`          - The file operations to apply.
/// * `removed_dirs` - The directories a diff found source-only (deepest first).
///
/// # Returns
/// * `Ok(())`      - If every operation applied.
/// * `Err(String)` - If a file system operation failed.
pub fn apply_ops(ops: &[FileOp], removed_dirs: &[String]) -> Result<(), String> {
    apply_ops_each(ops, removed_dirs, |_, _| Ok(()))
}

/// How [`apply_ops_each`] applied one operation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Applied {
    /// The removal or write landed.
    Done,

    /// A write left the file out: its content is recorded unavailable (the remote's host withholds
    /// it) and the store lacks it. The path holds no file, and the entry is staged
    /// [`InventoryItemState::Unavailable`].
    NotCheckedOut,
}

/// The content a checkout leaves out: what the unavailable record lists and the store lacks.
/// Read once per checkout; an unreadable record fails it, since unavailable content must never
/// be taken for a file to write or a removal to stage.
pub struct NotCheckedOut {
    record: unavailable::UnavailableSet,
}

impl NotCheckedOut {
    /// Read the unavailable record.
    pub fn read() -> Result<NotCheckedOut, String> {
        Ok(NotCheckedOut { record: unavailable::read_unavailable()? })
    }

    /// Whether a file of this content is left out: the record lists it and the store lacks it.
    /// Only a listed hash is probed.
    pub fn holds(&self, hash: &str) -> Result<bool, String> {
        self.record.lacks(hash)
    }

    /// The host's statement `hash` is recorded with, if it is.
    pub fn statement(&self, hash: &str) -> Option<&str> {
        self.record.statement(hash)
    }
}

/// [`apply_ops`], calling `after` with each operation once it has applied (for progress, or to
/// stage it). The one place the removals-first order lives: every materializer applies through
/// here.
///
/// A write of content recorded unavailable that the store lacks ([`NotCheckedOut`]) writes
/// nothing: where the path held the old tree's file (a changed file, which a diff emits as one
/// write and no removal), that file is removed as a removal would remove it, so the path never
/// holds stale bytes under the new hash. `after` then hears [`Applied::NotCheckedOut`].
///
/// # Arguments
/// * `ops`          - The file operations to apply.
/// * `removed_dirs` - The directories a diff found source-only (deepest first).
/// * `after`        - Called after each operation applies, with how; an error stops the run.
///
/// # Returns
/// * `Ok(())`      - If every operation applied.
/// * `Err(String)` - If a file system operation, or `after`, failed.
pub fn apply_ops_each(
    ops: &[FileOp],
    removed_dirs: &[String],
    mut after: impl FnMut(&FileOp, Applied) -> Result<(), String>,
) -> Result<(), String> {
    // Which writes are left out is decided before anything is applied, so an unreadable record or
    // a failed probe refuses the checkout with the working directory untouched.
    let not_checked_out = NotCheckedOut::read()?;
    let mut writes: Vec<(&FileOp, bool)> = Vec::new();

    for op in ops.iter().filter(|op| matches!(op, FileOp::Write { .. })) {
        let FileOp::Write { hash, .. } = op else { continue };
        writes.push((op, not_checked_out.holds(hash)?));
    }

    for op in ops.iter().filter(|op| matches!(op, FileOp::Remove { .. })) {
        apply_file_op(op)?;
        after(op, Applied::Done)?;
    }

    remove_empty_directories(removed_dirs);

    write_in_order(
        &writes,
        |(op, skipped)| match op {
            FileOp::Write { hash, item_type, .. } if !skipped => Some((hash.as_str(), *item_type)),
            _ => None,
        },
        |(op, skipped), content| {
            let FileOp::Write { path, hash, item_type, is_new } = op else { return Ok(()) };

            if !skipped {
                write_tracked_file_from(path, hash, *item_type, *is_new, content)?;

                return after(op, Applied::Done);
            }

            leave_out(path, *is_new)?;

            after(op, Applied::NotCheckedOut)
        },
    )
}

/// Leave the file at `path` out of the working directory, its content being one this warehouse
/// does not check out ([`NotCheckedOut`]): write nothing, and remove the file the old tree had there
/// unless `is_new`, so the path never holds stale bytes under the new hash.
pub fn leave_out(path: &str, is_new: bool) -> Result<(), String> {
    if !is_new {
        apply_file_op(&FileOp::Remove { path: path.to_string() })?;
    }

    Ok(())
}

/// Below this many blobs to load, a materializer loads each one itself: the prefetch's threads
/// cost more than they save on a handful of files.
const PREFETCH_THRESHOLD: usize = 8;

/// How many blobs the prefetch may load ahead of the write that needs the next one.
const PREFETCH_WINDOW: usize = 256;

/// The bytes of loaded, unwritten blobs at which the prefetch stops loading ahead. Loads already
/// under way finish, so the most held is this plus one blob per worker, and a prefetched blob is
/// under the chunk threshold (larger ones stream at write time).
const PREFETCH_BUDGET_BYTES: usize = 64 * 1024 * 1024;

/// The blob a write loads ahead of time, if any: a chunked entry is streamed at write time
/// instead, so nothing is loaded for it.
fn prefetched(blob: Option<(&str, DirEntryType)>) -> Option<&str> {
    blob.filter(|(_, item_type)| !item_type.is_chunked()).map(|(hash, _)| hash)
}

/// Run a materializer's writes in order on this thread while their blobs load ahead on worker
/// threads (see [`fanout_utils::prefetch_in_order`]): reconstructing a blob from its delta chain
/// is CPU work that overlaps, while the file system serializes the writes themselves, so they
/// stay on one thread. Below [`PREFETCH_THRESHOLD`] blobs to load, each write loads its own. The
/// caller checks the paths first, as for [`apply_ops`].
///
/// # Arguments
/// * `items` - The writes, in the order they must land.
/// * `blob`  - The blob one item writes (its hash and type), or `None` if it writes no stored blob.
/// * `write` - Applies one item with its prefetched content (`None` if nothing was loaded for it,
///   e.g. a chunked entry, which streams); the first error stops the run.
///
/// # Returns
/// * `Ok(())`      - If every write applied.
/// * `Err(String)` - The first write's error, after every write before it has landed.
pub fn write_in_order<T: Sync>(
    items: &[T],
    blob: impl Fn(&T) -> Option<(&str, DirEntryType)> + Sync,
    mut write: impl FnMut(&T, Option<Result<Vec<u8>, String>>) -> Result<(), String>,
) -> Result<(), String> {
    if items.iter().filter(|item| prefetched(blob(item)).is_some()).take(PREFETCH_THRESHOLD).count()
        < PREFETCH_THRESHOLD
    {
        return items.iter().try_for_each(|item| write(item, None));
    }

    fanout_utils::prefetch_in_order(
        items,
        PREFETCH_WINDOW,
        PREFETCH_BUDGET_BYTES,
        |item| {
            prefetched(blob(item))
                .map(|hash| object_utils::load_blob(hash).map(|loaded| loaded.content))
        },
        |content| match content {
            Some(Ok(bytes)) => bytes.len(),
            _ => 0,
        },
        write,
    )
}

/// The warehouse path a file operation acts on.
pub fn op_path(op: &FileOp) -> &str {
    match op {
        FileOp::Write { path, .. } | FileOp::Remove { path } => path,
    }
}

/// Apply a file operation to the working directory.
///
/// # Arguments
/// * `op` - The file operation to apply.
///
/// # Returns
/// * `Ok(())`      - If the operation was applied.
/// * `Err(String)` - If a file system operation failed.
pub fn apply_file_op(op: &FileOp) -> Result<(), String> {
    match op {
        FileOp::Write { path, hash, item_type, is_new } => {
            write_tracked_file(path, hash, *item_type, *is_new)
        }
        FileOp::Remove { path } => {
            check_working_path(path)?;

            match file_utils::remove_file_or_link(path) {
                Ok(()) => Ok(()),
                // The file being gone already is the desired outcome.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("Error while removing \"{}\": {}", path, e)),
            }
        }
    }
}

/// Write a tracked file (normal, executable or symlink) from its blob to the working
/// directory, creating parent directories as needed.
///
/// A `create` write is of a path the source tree did not hold: it removes nothing first and
/// creates the file exclusively, so whatever already resolves at the path — on a case-folding
/// volume, another entry under a different spelling — fails the write loudly instead of being
/// truncated, replaced or deleted. It is the backstop under the up-front checks
/// ([`collect_collisions`] and the merge's), for any alias they cannot see.
///
/// # Arguments
/// * `path`      - The warehouse path of the file.
/// * `hash`      - The blob hash of the content.
/// * `item_type` - The type of the entry.
/// * `create`    - Whether the path is new (nothing of ours is at it): create, never replace.
///
/// # Returns
/// * `Ok(())`      - If the file was written.
/// * `Err(String)` - If the blob could not be loaded, something already exists at a `create`
///   path, or a file system operation failed.
pub fn write_tracked_file(
    path: &str,
    hash: &str,
    item_type: DirEntryType,
    create: bool,
) -> Result<(), String> {
    write_tracked_file_from(path, hash, item_type, create, None)
}

/// [`write_tracked_file`], with the blob's content already loaded when `content` holds it (see
/// [`write_in_order`]). A load's error surfaces only after the path checks, where the write's own
/// load would have failed. `None` loads the blob here.
pub fn write_tracked_file_from(
    path: &str,
    hash: &str,
    item_type: DirEntryType,
    create: bool,
    content: Option<Result<Vec<u8>, String>>,
) -> Result<(), String> {
    check_working_path(path)?;

    let fs_path = Path::new(path);

    if let Some(parent) = fs_path.parent() {
        if !parent.as_os_str().is_empty() {
            file_utils::create_folder_if_not_exists(parent)?;
        }
    }

    // A chunked file's hash names a recipe, not a blob: stream its chunks to the target file in
    // order, verifying `Blake3(assembled) == recipe.content_hash` during assembly (bounded to one
    // chunk in memory at a time, never the whole file). Dispatched on the tree entry type with no
    // extra object load to discover the path.
    if item_type.is_chunked() {
        return write_chunked_file(path, fs_path, hash, item_type, create);
    }

    let content = match content {
        Some(loaded) => loaded?,
        None => object_utils::load_blob(hash)?.content,
    };

    if item_type == DirEntryType::SymbolicLink {
        let target = String::from_utf8(content).map_err(|_| {
            format!("The symlink target stored for \"{}\" is not valid UTF-8.", path)
        })?;

        #[cfg(unix)]
        return place_symlink(fs_path, path, &target, create);

        #[cfg(windows)]
        return Err(format!(
            "Cannot materialize symlink \"{}\" (pointing at \"{}\") on Windows.",
            path, target
        ));
    }

    write_regular_file(fs_path, path, &content, item_type, create)
}

/// Whether no file or link is listed at `path`: nothing is there, a folder is, or what opens there
/// is another entry (one listed under another spelling, or below a symlink).
pub fn no_working_file_at(check: &mut alias_utils::AliasCheck, path: &str) -> Result<bool, String> {
    if check.resolve(path)?.as_deref() != Some(path) {
        return Ok(true);
    }

    let metadata = file_utils::get_symlink_metadata_for_path(Path::new(path))?;

    Ok(metadata.is_dir())
}

/// Whether the file at `path` holds the content `hash` names, as a file of kind `item_type`. Reads
/// and hashes the file.
pub fn working_file_holds(
    check: &mut alias_utils::AliasCheck,
    path: &str,
    hash: &str,
    item_type: DirEntryType,
) -> Result<bool, String> {
    if no_working_file_at(check, path)? {
        return Ok(false);
    }

    let fs_path = Path::new(path);
    let metadata = file_utils::get_symlink_metadata_for_path(fs_path)?;
    if !metadata.is_file() && !metadata.is_symlink() {
        return Ok(false);
    }

    let kind = file_utils::get_type_of_dir_entry(&metadata)?;
    if file_utils::effective_kind(&metadata, kind, item_type)? != item_type.on_disk_kind() {
        return Ok(false);
    }

    let hashed = object_utils::hash_file_as_entry(path, fs_path, item_type, kind)?;

    Ok(hashed.is_some_and(|hashed| hashed.hash == hash))
}

/// The error for a failed write of a new path: an occupant names the backstop that caught it.
fn creation_error(path: &str, what: &str, e: std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::AlreadyExists {
        format!(
            "Error while {} \"{}\": something already exists at that path on disk (on a \
            case-insensitive file system, possibly another entry spelled differently); it was \
            left untouched.",
            what, path
        )
    } else {
        format!("Error while {} \"{}\": {}", what, path, e)
    }
}

/// Write `content` to the working directory at `path` as a regular file, creating parent
/// directories as needed, after [`check_working_path`] — for content that comes from no blob
/// (a merge result).
///
/// # Arguments
/// * `path`      - The warehouse path of the file.
/// * `content`   - The bytes to write.
/// * `item_type` - The entry type, for the executable bit.
/// * `create`    - Whether the path is new to the working directory: then the file is created
///   exclusively, as [`write_tracked_file`] does, and anything already there is an
///   error rather than overwritten.
///
/// # Returns
/// * `Ok(())`      - If the file was written.
/// * `Err(String)` - If the path is refused or a file system operation failed.
pub fn write_working_file(
    path: &str,
    content: &[u8],
    item_type: DirEntryType,
    create: bool,
) -> Result<(), String> {
    check_working_path(path)?;

    let fs_path = Path::new(path);

    if let Some(parent) = fs_path.parent() {
        if !parent.as_os_str().is_empty() {
            file_utils::create_folder_if_not_exists(parent)?;
        }
    }

    write_regular_file(fs_path, path, content, item_type, create)
}

/// Write `content` as the regular file at `fs_path` (see [`place_file`]).
fn write_regular_file(
    fs_path: &Path,
    path: &str,
    content: &[u8],
    item_type: DirEntryType,
    create: bool,
) -> Result<(), String> {
    place_file(fs_path, path, item_type, create, |mut file| {
        std::io::Write::write_all(&mut file, content)
            .map_err(|e| format!("Error while writing \"{}\": {}", path, e))
    })
}

/// Refuse a warehouse path that would put a working-directory write or removal anywhere but the
/// place the path names inside the working directory. Every write and removal of tracked content
/// goes through here, because the path comes from a tree that may have arrived from a remote.
///
/// Refused:
/// * a component, at any depth, that opens a metadata folder: by any spelling some file system
///   takes for it, or by resolving to it on this volume (see
///   [`office_utils::metadata_folder_component`]). The root's is this warehouse's own; one below
///   it would plant another working tree, which every later command run inside it would use;
/// * a parent directory, at any depth, that is the root of another working tree (see
///   [`warehouse_utils::is_working_tree_root`]): its content is not this warehouse's to write;
/// * a parent directory, at any depth, that is a symlink: following it would write or remove
///   wherever it points. A file system that ignores case also reaches a symlink `lib` through a
///   tree directory `LIB`;
/// * on Windows, a component the file system would not take as one plain file name (see
///   [`windows_component_problem`]).
///
/// The tree parser has already refused empty, `.`, `..`, `/` and NUL names.
///
/// # Arguments
/// * `path` - The warehouse path, relative to the working directory, `/`-separated.
///
/// # Returns
/// * `Ok(())`      - If the path is safe to write or remove.
/// * `Err(String)` - The refusal, naming the path Debug-quoted.
pub fn check_working_path(path: &str) -> Result<(), String> {
    let components: Vec<&str> = path.split('/').collect();

    if let Some((depth, component)) = office_utils::metadata_folder_component(path)? {
        return Err(metadata_component_refusal(path, depth, component));
    }

    #[cfg(windows)]
    for component in &components {
        if let Some(problem) = windows_component_problem(component) {
            return Err(format!(
                "Refusing to touch {:?}: the name {:?} {}.",
                path, component, problem
            ));
        }
    }

    check_ancestors(path, &components, true, None).map(|_| ())
}

/// The part of [`check_working_path`] that holds before an operation applies, for the pass that
/// runs over every operation's path before the first one does: refuse a path with a component
/// that opens a metadata folder, or one below the root of another working tree as the working
/// directory stands now, or one in a folder this user cannot write to, where an operation would
/// stop partway. An ancestor that is not a real directory yet (missing, a file or a symlink) ends
/// the walk, since an earlier operation may still replace it;
/// [`check_working_path`] judges it again inside the write.
///
/// Nothing is written while the pass runs, so what it finds for each ancestor directory is
/// remembered for the paths after it: a checkout pays two `lstat`s per directory, not per file.
///
/// # Arguments
/// * `paths` - The warehouse paths, relative to the working directory, `/`-separated.
///
/// # Returns
/// * `Ok(())`      - If nothing about any path refuses it before anything applies.
/// * `Err(String)` - The first refusal, naming its path Debug-quoted.
pub fn check_planned_paths<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<(), String> {
    let mut walked: HashMap<PathBuf, bool> = HashMap::new();
    let mut writable: HashSet<PathBuf> = HashSet::new();

    for path in paths {
        if let Some((depth, component)) = office_utils::metadata_folder_component(path)? {
            return Err(metadata_component_refusal(path, depth, component));
        }

        let components: Vec<&str> = path.split('/').collect();
        let folder = check_ancestors(path, &components, false, Some(&mut walked))?;

        if !writable.contains(&folder) {
            check_folder_is_writable(path, &folder)?;
            writable.insert(folder);
        }
    }

    Ok(())
}

/// Walk the existing ancestors of `path` from the root, refusing one that is another working
/// tree's root, and, if `refuse_symlinks`, one that is a symlink. Without it a symlink ends the
/// walk like a missing ancestor. `walked`, when given, holds what earlier walks of the same
/// unchanged working directory found: `true` for a real directory to walk on through, `false` for
/// one that ends the walk. Returns the last directory walked through, empty for the root.
fn check_ancestors(
    path: &str,
    components: &[&str],
    refuse_symlinks: bool,
    mut walked: Option<&mut HashMap<PathBuf, bool>>,
) -> Result<PathBuf, String> {
    let mut ancestor = PathBuf::new();

    for component in &components[..components.len().saturating_sub(1)] {
        ancestor.push(component);

        if let Some(through) = walked.as_deref().and_then(|walked| walked.get(&ancestor)) {
            if *through {
                continue;
            }
            ancestor.pop();
            break;
        }

        let through = match std::fs::symlink_metadata(&ancestor) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                if refuse_symlinks {
                    return Err(format!(
                        "Refusing to touch {:?}: its parent {:?} is a symlink, and following it could \
                        leave the working directory.",
                        path,
                        ancestor.to_string_lossy()
                    ));
                }
                false
            }
            // A file where a directory will be: an earlier operation replaces it.
            Ok(metadata) if !metadata.is_dir() => false,
            Ok(_) => {
                if warehouse_utils::is_working_tree_root(&ancestor)? {
                    return Err(nested_working_tree_refusal(path, &ancestor.to_string_lossy()));
                }
                true
            }
            // Nothing further down exists yet (or, mid-apply, a file stands above it), so nothing
            // further down can be a symlink or another working tree.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                false
            }
            Err(e) => {
                return Err(format!(
                    "Error while checking \"{}\": {}",
                    ancestor.to_string_lossy(),
                    e
                ));
            }
        };

        if let Some(walked) = walked.as_deref_mut() {
            walked.insert(ancestor.clone(), through);
        }
        if !through {
            ancestor.pop();
            break;
        }
    }

    Ok(ancestor)
}

/// Refuse the change of `path` if this user cannot create and remove entries in `folder` (relative
/// to the working directory, empty for its root). Any other failure to look is left to the write.
#[cfg(unix)]
fn check_folder_is_writable(path: &str, folder: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;

    let folder = if folder.as_os_str().is_empty() { Path::new(".") } else { folder };
    let Ok(c_folder) = std::ffi::CString::new(folder.as_os_str().as_bytes()) else {
        return Ok(());
    };

    // SAFETY: `c_folder` is a valid C string that outlives the call.
    let answer = unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            c_folder.as_ptr(),
            libc::W_OK | libc::X_OK,
            libc::AT_EACCESS,
        )
    };

    // `EPERM` is an immutable folder on macOS, but on Linux also what an old container sandbox
    // answers to a system call it does not know.
    let error = std::io::Error::last_os_error().raw_os_error();
    let refused = matches!(error, Some(libc::EACCES | libc::EROFS))
        || (cfg!(target_os = "macos") && error == Some(libc::EPERM));
    if answer != 0 && refused {
        return Err(format!(
            "Refusing to change {:?}: you have no permission to write to its folder {:?}. Make \
            that folder writable, then run the command again.",
            path,
            folder.to_string_lossy()
        ));
    }

    Ok(())
}

/// Windows has no such permission on a folder's read-only attribute, and no cheap way to ask.
#[cfg(not(unix))]
fn check_folder_is_writable(_path: &str, _folder: &Path) -> Result<(), String> {
    Ok(())
}

/// The refusal for a path whose component at `depth` names a metadata folder.
fn metadata_component_refusal(path: &str, depth: usize, component: &str) -> String {
    if depth == 0 {
        format!("Refusing to touch {:?}: it is inside the warehouse's metadata folder.", path)
    } else {
        format!(
            "Refusing to touch {:?}: its component {:?} is, on this or some other file system, a \
            warehouse's metadata folder, and writing it would plant another working tree inside \
            this one.",
            path, component
        )
    }
}

/// The refusal for a path below `root`, the root of another working tree inside this one.
fn nested_working_tree_refusal(path: &str, root: &str) -> String {
    format!(
        "Refusing to touch {:?}: {:?} holds a \".forklift\", so it is another working tree, not \
        part of this one. Move that working tree out of the way first.",
        path, root
    )
}

/// Why Windows would not take `name` as one plain file name, if it would not: a `\` (a path
/// separator there), a `:` (a drive prefix or an alternate data stream), a trailing dot or space
/// (dropped, so `.. ` opens `..`), or a reserved device name (`CON`, `CONIN$`, `NUL`, `COM1`,
/// `COM¹`, … with or without an extension, as git's `is_valid_win32_path` lists them). Compiled
/// everywhere so it is tested everywhere; enforced on Windows.
pub fn windows_component_problem(name: &str) -> Option<&'static str> {
    const RESERVED: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];

    if name.contains('\\') {
        return Some("contains a backslash, a path separator on Windows");
    }
    if name.contains(':') {
        return Some("contains a colon, which Windows reads as a drive or a data stream");
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Some("ends with a dot or a space, which Windows drops");
    }

    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    // On characters: Windows reserves the superscript ports too (`COM¹`, `LPT³`), and those
    // digits are two bytes each.
    let is_port = |prefix: &str| {
        let mut chars = stem.chars();
        let head: String = chars.by_ref().take(3).collect();

        head.eq_ignore_ascii_case(prefix)
            && matches!((chars.next(), chars.next()), (Some('1'..='9' | '¹' | '²' | '³'), None))
    };

    if RESERVED.iter().any(|reserved| stem.eq_ignore_ascii_case(reserved))
        || is_port("COM")
        || is_port("LPT")
    {
        return Some("is a reserved device name on Windows");
    }

    None
}

/// Materialize a chunked file by streaming its recipe's chunks to `fs_path` in order (see
/// [`place_file`]), one chunk in memory at a time, verifying the assembled content hash as it goes.
///
/// # Arguments
/// * `path`        - The warehouse path (for error messages).
/// * `fs_path`     - The filesystem path to write to.
/// * `recipe_hash` - The recipe hash from the tree entry.
/// * `item_type`   - The chunked entry type (`NormalChunked` or `ExecutableChunked`).
///
/// # Returns
/// * `Ok(())`      - If the file was assembled and verified.
/// * `Err(String)` - If a chunk is missing/corrupt, the assembled hash mismatches, or a write fails.
fn write_chunked_file(
    path: &str,
    fs_path: &Path,
    recipe_hash: &str,
    item_type: DirEntryType,
    create: bool,
) -> Result<(), String> {
    place_file(fs_path, path, item_type, create, |file| {
        let mut writer = std::io::BufWriter::new(file);

        object_utils::assemble_chunked_file(recipe_hash, &mut writer)?;

        std::io::Write::flush(&mut writer)
            .map_err(|e| format!("Error while flushing \"{}\": {}", path, e))
    })
}

/// Put a regular file at `fs_path`: `fill` writes the content into a temp file, which is then
/// renamed into place. Whatever stood there (a file, or a symlink, which is not followed) stays as
/// it was until the new content is complete, so a failed or stopped write never leaves half a file,
/// and another name for the old file (a hard link) keeps its content. Replacing a directory is the
/// caller's concern: it removes before it writes.
///
/// # Arguments
/// * `fs_path`   - The filesystem path of the file.
/// * `path`      - The warehouse path, for error messages.
/// * `item_type` - The entry type, for the executable bit.
/// * `create`    - Whether the path is new: anything already there is then an error, and is kept.
/// * `fill`      - Writes the content; it takes the file, so that it is closed before the rename.
///
/// # Returns
/// * `Ok(())`      - If the file is in place.
/// * `Err(String)` - If `fill` or a file system operation failed; the path is as it was.
fn place_file(
    fs_path: &Path,
    path: &str,
    item_type: DirEntryType,
    create: bool,
    fill: impl FnOnce(std::fs::File) -> Result<(), String>,
) -> Result<(), String> {
    let mode = FileMode::for_file_at(fs_path, path, item_type, create)?;
    let (temp_path, file) = create_in_assembly(|candidates| mode.create_first_new(candidates))
        .map_err(|e| temp_error(path, e))?;

    let placed = fill(file).and_then(|()| match rename_into_place(&temp_path, fs_path, create) {
        Ok(()) => Ok(true),
        // Another volume may be mounted inside the working directory.
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
            copy_into_place(&temp_path, fs_path, path, mode, create).map(|()| false)
        }
        Err(e) => Err(placing_error(path, create, e)),
    });

    if placed != Ok(true) {
        let _ = file_utils::remove_file(&temp_path);
    }

    placed.map(|_| ())
}

/// Put a symlink to `target` at `fs_path`, in one step as [`place_file`] does.
#[cfg(unix)]
fn place_symlink(fs_path: &Path, path: &str, target: &str, create: bool) -> Result<(), String> {
    let link = |candidates: &mut dyn Iterator<Item = PathBuf>| {
        file_utils::first_new(candidates, |temp| std::os::unix::fs::symlink(target, temp))
    };
    let place = |temp: std::io::Result<(PathBuf, ())>| {
        let (temp, ()) = temp.map_err(|e| (e.kind(), temp_error(path, e)))?;

        rename_into_place(&temp, fs_path, create).map_err(|e| {
            let _ = file_utils::remove_file(&temp);
            (e.kind(), placing_error(path, create, e))
        })
    };

    match place(create_in_assembly(link)) {
        Err((std::io::ErrorKind::CrossesDevices, _)) => place(link(&mut names_beside(fs_path))),
        placed => placed,
    }
    .map_err(|(_, error)| error)
}

/// Rename a finished temp file to `to`, replacing the file there unless `create`.
fn rename_into_place(from: &Path, to: &Path, create: bool) -> std::io::Result<()> {
    if create {
        return file_utils::rename_no_replace(from, to);
    }

    // Windows refuses to rename over a read-only file or a link to a folder.
    #[cfg(windows)]
    if let Ok(metadata) = std::fs::symlink_metadata(to) {
        let permissions = metadata.permissions();

        if file_utils::is_folder_link(metadata.file_type()) {
            file_utils::remove_entry_unfollowed(to, metadata.file_type())?;
        } else if metadata.is_file() && permissions.readonly() {
            let mut writable = permissions.clone();
            #[allow(clippy::permissions_set_readonly_false)] // here it clears one attribute
            writable.set_readonly(false);
            std::fs::set_permissions(to, writable)?;

            // The file at the path is read-only again whether the rename landed or not.
            let renamed = file_utils::rename(from, to);
            let restored = std::fs::set_permissions(to, permissions);
            return renamed.and(restored);
        }
    }

    file_utils::rename(from, to)
}

/// The error for a temp file that could not be created for the write of `path`.
fn temp_error(path: &str, e: std::io::Error) -> String {
    format!("Error while creating a temp file for \"{}\": {}", path, e)
}

/// The error for a rename that did not put the file at `path` in place.
fn placing_error(path: &str, create: bool, e: std::io::Error) -> String {
    if create {
        creation_error(path, "creating", e)
    } else {
        format!("Error while replacing \"{}\": {}", path, e)
    }
}

/// The permissions a working file is written with: the user's own, but for the executable bit,
/// which follows the entry's type. Nothing off Unix, where the bits do not exist.
#[derive(Clone, Copy)]
struct FileMode {
    /// The permission bits. The umask narrows them unless they are `kept`.
    #[cfg(unix)]
    bits: u32,

    /// Whether the bits are those of the file being replaced, to be set exactly.
    #[cfg(unix)]
    kept: bool,

    /// The owner of the file being replaced, if there is one.
    #[cfg(unix)]
    owner: Option<u32>,

    /// The group of the file being replaced, or the one a file created in its folder gets.
    #[cfg(unix)]
    group: u32,
}

impl FileMode {
    /// The mode for the file to write at `fs_path`: that of the regular file it replaces, or what
    /// the umask allows where there is none.
    #[cfg(unix)]
    fn for_file_at(
        fs_path: &Path,
        path: &str,
        item_type: DirEntryType,
        create: bool,
    ) -> Result<FileMode, String> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let executable = matches!(item_type.on_disk_kind(), DirEntryType::Executable);
        let replaced = match std::fs::symlink_metadata(fs_path) {
            _ if create => None,
            Ok(metadata) => Some(metadata).filter(Metadata::is_file),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(permissions_error(path, e)),
        };

        let Some(replaced) = replaced else {
            return Ok(FileMode {
                bits: if executable { 0o777 } else { 0o666 },
                kept: false,
                owner: None,
                group: group_of_new_files_beside(fs_path)
                    .map_err(|e| permissions_error(path, e))?,
            });
        };

        let bits = replaced.permissions().mode() & 0o777;
        let bits = match (executable, file_utils::is_dir_entry_executable(&replaced)) {
            // Executable for whoever may read it, and for the owner whatever they may do.
            (true, false) => bits | 0o100 | ((bits & 0o444) >> 2),
            (false, true) => bits & !0o111,
            _ => bits,
        };

        Ok(FileMode { bits, kept: true, owner: Some(replaced.uid()), group: replaced.gid() })
    }

    #[cfg(not(unix))]
    fn for_file_at(_: &Path, _: &str, _: DirEntryType, _: bool) -> Result<FileMode, String> {
        Ok(FileMode {})
    }

    /// Create the first of `candidates` that does not exist yet and give it this mode. Until it has
    /// the group it is to have, its own group may do no more than everyone.
    fn create_first_new(
        self,
        candidates: &mut dyn Iterator<Item = PathBuf>,
    ) -> std::io::Result<(PathBuf, std::fs::File)> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, without_group_privilege(self.bits));

        let (temp_path, file) = file_utils::create_first_new_file_with(options, candidates)?;

        #[cfg(unix)]
        if let Err(e) = self.apply_to(&file) {
            let _ = file_utils::remove_file(&temp_path);
            return Err(e);
        }

        Ok((temp_path, file))
    }

    /// Give `file` the group and owner, as far as this user may, and the bits of a kept mode that
    /// its creation left out; a new file keeps what the umask allowed. No `chmod` on a volume that
    /// keeps no executable bit (see [`file_utils::executable_bit_is_observable`]), where one may be
    /// refused.
    #[cfg(unix)]
    fn apply_to(self, file: &std::fs::File) -> std::io::Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};

        let metadata = file.metadata()?;
        let created = metadata.permissions().mode() & 0o777;
        let mut bits = if self.kept { self.bits } else { created };

        // Only a member may give a file to a group: another group must not get its bits.
        if metadata.gid() != self.group && fchown(file, None, Some(self.group)).is_err() {
            bits = without_group_privilege(bits);
        }

        if created != bits
            && file_utils::executable_bit_is_observable(&metadata).map_err(std::io::Error::other)?
        {
            file.set_permissions(std::fs::Permissions::from_mode(bits))?;
        }

        // Only root may, and it replaces files that are another user's.
        if let Some(owner) = self.owner.filter(|owner| *owner != metadata.uid()) {
            let _ = fchown(file, Some(owner), None);
        }

        Ok(())
    }
}

/// `bits` with the group allowed no more than everyone is.
#[cfg(unix)]
fn without_group_privilege(bits: u32) -> u32 {
    bits & (0o707 | (bits & 0o007) << 3)
}

/// The group a file created beside `fs_path` gets: its folder's, except on Linux, where that is so
/// only in a folder with the set-group-ID bit.
#[cfg(unix)]
fn group_of_new_files_beside(fs_path: &Path) -> std::io::Result<u32> {
    use std::os::unix::fs::MetadataExt;

    let folder = fs_path.parent().filter(|folder| !folder.as_os_str().is_empty());
    let folder = std::fs::metadata(folder.unwrap_or(Path::new(".")))?;

    if cfg!(target_os = "linux") && folder.mode() & 0o2000 == 0 {
        // SAFETY: it only reads this process's group, and cannot fail.
        return Ok(unsafe { libc::getegid() });
    }

    Ok(folder.gid())
}

/// The error for permissions that could not be read before the write of `path`.
#[cfg(unix)]
fn permissions_error(path: &str, e: std::io::Error) -> String {
    format!("Error while reading the permissions of \"{}\": {}", path, e)
}

/// The folder working files are written in before they are renamed into place, in the working tree's
/// own `.forklift` ([`working_forklift`](crate::globals::working_forklift)), so that the rename
/// stays on one volume. Not beside the file: the working directory is the user's namespace, so a
/// temp file there could collide with a tracked name, push a long name past the file system's
/// limit, or be left behind for a later `load` to stack.
const FOLDER_NAME_ASSEMBLY: &str = "assembly";

/// Call `create` with fresh temp names in [`FOLDER_NAME_ASSEMBLY`], and make that folder if it is
/// missing. A name is unique to this process and attempt, and `create` must create it new, so
/// nothing already there is ever opened (a symlink would be followed). Leftovers of interrupted
/// processes are cleared by [`clear_assembly_leftovers`], when the bay's lock is taken.
fn create_in_assembly<T>(
    create: impl Fn(&mut dyn Iterator<Item = PathBuf>) -> std::io::Result<T>,
) -> std::io::Result<T> {
    static ATTEMPT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let dir = crate::globals::working_forklift().join(FOLDER_NAME_ASSEMBLY);
    let create = || {
        create(&mut file_utils::pid_numbered(&ATTEMPT, |pid, n| dir.join(format!("{pid}-{n}.tmp"))))
    };

    match create() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        created => return created,
    }

    match std::fs::create_dir(&dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e),
        _ => create(),
    }
}

/// Remove every entry of the active working tree's assembly folder. Called by
/// [`WarehouseLock::acquire`](crate::util::lock_utils::WarehouseLock::acquire) once the bay's
/// lock is held. Every process that writes working files into a bay holds that bay's lock
/// (`bay add` and `clone` take the lock of the one they create), so anything in the folder then
/// was left by an interrupted process and is never read. Best effort: a leftover that cannot be
/// removed only costs space.
pub(crate) fn clear_assembly_leftovers() {
    let dir = crate::globals::working_forklift().join(FOLDER_NAME_ASSEMBLY);
    let Ok(entries) = std::fs::read_dir(&dir) else { return };

    for entry in entries.flatten() {
        let _ = file_utils::remove_file(entry.path());
    }
}

/// Fresh temp names in the folder of `fs_path`, short and not a name a user would choose. Only for
/// a file on another volume than the assembly folder (one mounted inside the working directory, or
/// a `.forklift` that is a link to another): a process killed before it renames such a file leaves
/// it there.
fn names_beside(fs_path: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    static ATTEMPT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    file_utils::pid_numbered(&ATTEMPT, |pid, n| {
        fs_path.with_file_name(format!(".forklift-place-{pid}-{n}.tmp"))
    })
}

/// Place an assembled file across file systems: copy it into a fresh temp file beside `fs_path`
/// ([`names_beside`]) and rename that into place, so the swap is still atomic.
fn copy_into_place(
    assembled: &Path,
    fs_path: &Path,
    path: &str,
    mode: FileMode,
    create: bool,
) -> Result<(), String> {
    let (beside, mut file) =
        mode.create_first_new(&mut names_beside(fs_path)).map_err(|e| temp_error(path, e))?;

    let placed = (|| -> Result<(), String> {
        let mut source = std::fs::File::open(assembled)
            .map_err(|e| format!("Error while reading the assembly of \"{}\": {}", path, e))?;
        std::io::copy(&mut source, &mut file)
            .map_err(|e| format!("Error while copying \"{}\" into place: {}", path, e))?;
        drop(file);

        rename_into_place(&beside, fs_path, create).map_err(|e| placing_error(path, create, e))
    })();

    if placed.is_err() {
        let _ = file_utils::remove_file(&beside);
    }
    placed
}

/// Try to remove the given directories (deepest first). Directories that still contain
/// anything (e.g. untracked files) are silently kept.
///
/// # Arguments
/// * `removed_dirs` - The directories to remove, deepest first.
pub fn remove_empty_directories(removed_dirs: &[String]) {
    for dir in removed_dirs {
        // A refused path is left alone. A failure means the directory is not empty (untracked
        // content) or already gone; both are fine. A link is not ours: Windows would delete it.
        let is_folder = std::fs::symlink_metadata(dir).is_ok_and(|metadata| metadata.is_dir());
        if is_folder && check_working_path(dir).is_ok() {
            let _ = file_utils::remove_dir(dir);
        }
    }
}

/// A path whose staging entry a head-moving operation carries across its rebuild: a staged or
/// unstaged local change the operation's diff leaves alone (see [`carried_overlaps`]), so the
/// rebuilt staging keeps it a change rather than recording the target tree's entry over it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarriedEntry {
    /// Its warehouse path key.
    pub path: String,

    /// The entry the inventory held for it before the operation, or `None` where it held none (a
    /// staged move's old path, say), which the rebuild then leaves out.
    pub entry: Option<CarriedItem>,
}

/// What a [`CarriedEntry`] keeps of an inventory entry. Its stat is not kept: the rebuild records
/// the entry stale, so the next comparison hashes the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarriedItem {
    pub hash: String,
    pub item_type: DirEntryType,

    /// A staged removal is an entry at [`InventoryItemState::Deleted`], kept as one.
    pub state: InventoryItemState,
}

/// Collect the local changes of the bay standing on `head_tree` as carried entries: the path of
/// every staged change and every unstaged change to a tracked path, with a staged move's old path,
/// each with the entry the inventory holds for it now.
///
/// The unstaged walk reads no ignore file (see
/// [`stocktake_utils::collect_unstaged_tracked_changes`]), so a `.forkliftignore` that is refused,
/// such as one a conflicted merge wrote markers into, does not stop the operation that carries the
/// changes across. An unstaged move reads there as a removal of its old path alone: its new path is
/// an untracked file, which the rebuild leaves out whether carried with no entry or not carried.
/// A caller that must refuse a file in the way of its writes judges the new path as any untracked
/// file, not through [`carried_overlaps`].
///
/// Refuses over an unfinished `load` or `unload`: the rebuild would carry its half-staged state
/// across and clear the record of it.
pub async fn collect_carried(head_tree: Option<&str>) -> Result<Vec<CarriedEntry>, String> {
    load_guard_utils::check_no_incomplete_load()?;

    let (staged, unstaged) = tokio::try_join!(
        stocktake_utils::collect_staged_changes(head_tree),
        stocktake_utils::collect_unstaged_tracked_changes()
    )?;

    let mut paths: BTreeSet<String> = BTreeSet::new();

    for change in staged.iter().chain(unstaged.iter()) {
        paths.insert(change.path.clone());
        paths.extend(change.moved_from.clone());
    }

    let mut shards: HashMap<String, Inventory> = HashMap::new();

    paths
        .into_iter()
        .map(|path| {
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", path.as_str()));

            if !shards.contains_key(dir) {
                shards.insert(dir.to_string(), stocktake_utils::load_shard_or_empty(dir)?);
            }

            let entry = shards[dir].get_item_by_name(name).map(|item| CarriedItem {
                hash: item.hash.clone(),
                item_type: item.item_type,
                state: item.state,
            });

            Ok(CarriedEntry { path, entry })
        })
        .collect()
}

/// The carried paths that `ops` and `removed_dirs` (a diff, see [`diff_trees`]) reach: one an op
/// writes or removes, one that is an ancestor of an op's path (a file where the diff makes a
/// directory) or lies under one (a directory where it makes a file), and one under a removed
/// directory. In the order of `carried`. A carried path the diff reaches cannot be carried across
/// it, so its operation refuses.
pub fn carried_overlaps<'a>(
    carried: &'a [CarriedEntry],
    ops: &[FileOp],
    removed_dirs: &[String],
) -> Vec<&'a str> {
    let op_paths: BTreeSet<&str> = ops.iter().map(op_path).collect();
    let removed: HashSet<&str> = removed_dirs.iter().map(String::as_str).collect();

    let reached = |path: &str| -> bool {
        let beneath = format!("{}/", path);
        let op_beneath = op_paths
            .range::<str, _>((Bound::Included(beneath.as_str()), Bound::Unbounded))
            .next()
            .is_some_and(|op| op.starts_with(&beneath));

        op_paths.contains(path)
            || op_beneath
            || inventory_utils::ancestor_keys_root_first(path).iter().any(|ancestor| {
                op_paths.contains(ancestor.as_str()) || removed.contains(ancestor.as_str())
            })
    };

    carried.iter().map(|entry| entry.path.as_str()).filter(|path| reached(path)).collect()
}

/// Where the working files a tree's shards are built over came from — what makes each tree
/// entry's hash true of its file, which an entry recorded from a stat presumes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TreeProvenance {
    /// The caller found the working tree clean against its old tree and then wrote every file
    /// the two trees differ in, so the new tree's hashes are true of the files: only their
    /// metadata is gathered, nothing is read or hashed. The anchor must be taken before that
    /// cleanliness check (or before the writes, where nothing was checked): a file edited after
    /// it — during the check, between the writes, or before the rebuild's stat — is then
    /// recorded unproven rather than trusted with a hash it no longer holds.
    Written(file_utils::StatAnchor),

    /// The files were never written or hashed by this command (`git import` over an existing
    /// checkout): each is re-proved against its tree entry, in that entry's representation. A file
    /// that does not hold its tree entry's content (an uncommitted edit, a missing file) is
    /// recorded with the tree's hash and an unproven stat, so it reads as an unstaged change.
    Verify,
}

/// A tree's inventory shards, and the files among them that did not hold their tree entries.
pub struct TreeInventories {
    /// Warehouse path key → inventory.
    pub shards: BTreeMap<String, Inventory>,

    /// Under [`TreeProvenance::Verify`], the keys of the files that did not hold their tree
    /// entry's content (an edit, a missing file, a file git converted on checkout), each recorded
    /// with the tree's hash and an unproven stat, in tree order. Empty under `Written`, which
    /// presumes every file holds its entry.
    pub unheld: Vec<String>,
}

/// Build the inventory shards for the given tree: one shard per directory, its entries built
/// from the files' metadata, under the given provenance.
///
/// The tree is descended first, loading every in-scope subtree a level at a time; the files are
/// then recorded in parallel (see [`fanout_utils::prefetch_in_order`]), each independent of every other, and
/// gathered into their directories' shards on this thread.
///
/// # Arguments
/// * `root_tree_hash` - The hash of the root tree to build shards for.
/// * `provenance`     - What makes the tree's hashes true of the working files.
///
/// # Returns
/// * `Ok(TreeInventories)` - The shards, and the files that did not hold their entries.
/// * `Err(String)`         - If a tree object could not be loaded, the clock probe stamped, or a
///   file read or its metadata gathered.
pub fn build_inventories_for_tree(
    root_tree_hash: &str,
    provenance: TreeProvenance,
) -> Result<TreeInventories, String> {
    build_inventories_carrying(root_tree_hash, provenance, &[])
}

/// [`build_inventories_for_tree`], with `carried` in place of the tree's entries at their paths:
/// a carried path is never stat'ed or read, so a carried file missing from disk is no error. Each
/// one with an entry is recorded stale at the state it had (see
/// [`inventory_utils::build_stale_inventory_item`]), in a shard of its own where the tree has no
/// directory there; one without is left out. Every shard holding a carried path, and each of its
/// ancestors, loses its rollup: its content is no longer the tree's, and a rollup left equal to
/// the tree's would let a stocktake skip the carried change.
///
/// A tree file whose content the unavailable record lists and the store lacks ([`NotCheckedOut`])
/// is staged [`InventoryItemState::Unavailable`] at the tree's hash, under both provenances, and
/// is never stat'ed or read: a file found at its path is not taken for that content. Its shard
/// keeps its rollup, since the entry still holds the tree's hash.
pub fn build_inventories_carrying(
    root_tree_hash: &str,
    provenance: TreeProvenance,
    carried: &[CarriedEntry],
) -> Result<TreeInventories, String> {
    build_inventories(root_tree_hash, provenance, carried, None)
}

/// [`build_inventories_for_tree`] for the files at or under `paths` only: no other file is
/// stat'ed or read, and recorded in no shard. So only a shard at or under one of `paths` is the
/// tree's whole directory; any other holds just the entries for files among `paths`.
pub fn build_inventories_under(
    root_tree_hash: &str,
    provenance: TreeProvenance,
    paths: &[String],
) -> Result<TreeInventories, String> {
    build_inventories(root_tree_hash, provenance, &[], Some(paths))
}

/// Reset staging at and under each of `paths` to `tree`'s content, recorded under `provenance`,
/// and leave every other entry as it is: a partial park's reset, and its recovery's. A directory
/// among `paths` has its shards replaced whole, so one the tree lacks goes; a file among them
/// takes the tree's entry in its parent's shard, or loses its entry where the tree has none.
/// `paths` are warehouse path keys, none of them the root and none at or under another.
///
/// # Returns
/// * `Ok(Vec<String>)` - The files under `paths` the working directory does not hold at `tree`'s
///   content (see [`TreeInventories::unheld`]).
/// * `Err(String)`     - If the tree could not be loaded, a file not stat'ed or read, or a shard
///   not read or written.
pub fn reset_staging_under(
    tree: &str,
    paths: &[String],
    provenance: TreeProvenance,
) -> Result<Vec<String>, String> {
    let TreeInventories { shards: mut built, unheld } =
        build_inventories_under(tree, provenance, paths)?;
    let mut ledger = inventory_utils::ShardLedger::read()?;

    for path in paths {
        let keys: Vec<String> =
            built.keys().filter(|key| path_utils::covers(path, key)).cloned().collect();
        let shards: BTreeMap<String, Inventory> = keys
            .into_iter()
            .filter_map(|key| built.remove(&key).map(|shard| (key, shard)))
            .collect();

        if !shards.is_empty() || ledger.keys().any(|key| path_utils::covers(path, key)) {
            ledger.replace_subtree(path, &shards)?;
        } else {
            // A replacement stopped after its last removal leaves only its marker.
            load_guard_utils::clear_recorded_under(path);
        }
    }

    // A file's entry sits in its parent's shard, which the replacements above leave alone unless
    // the parent is itself at or under another path, which `paths` rules out.
    let mut batch = inventory_utils::ShardMutationBatch::over(&ledger);

    for path in paths {
        let (parent, name) = inventory_utils::split_path_key(path);
        let entry = built.get(parent).and_then(|shard| shard.get_item_by_name(name));
        let staged =
            ledger.inventory(parent)?.is_some_and(|shard| shard.get_item_by_name(name).is_some());

        match entry {
            Some(entry) => batch.update(parent, |shard| shard.add_item((*entry).clone()))?,
            None if staged => batch.update(parent, |shard| {
                shard.remove_item_by_name(name);
            })?,
            None => {}
        }
    }

    batch.publish()?;

    Ok(unheld)
}

/// The tree's shards, built over the files at or under `under` only when it is given (see
/// [`build_inventories_under`]), with `carried` in place of the tree's entries at their paths.
fn build_inventories(
    root_tree_hash: &str,
    provenance: TreeProvenance,
    carried: &[CarriedEntry],
    under: Option<&[String]>,
) -> Result<TreeInventories, String> {
    let root_tree = object_utils::load_tree(root_tree_hash)?;

    // In a scoped checkout only the in-scope subtree(s) are inventoried; the spine is descended
    // but its out-of-scope files and siblings are never loaded or shard-ed. Full scope (a plain
    // bay or a full warehouse's main tree) inventories the whole tree.
    let scope = scope_utils::current_scope()?;

    let mut shards: Vec<(String, Inventory)> = Vec::new();
    let mut files: Vec<TreeFile> = Vec::new();

    collect_tree_directories(root_tree, root_tree_hash, &scope, &mut shards, &mut files)?;

    if let Some(paths) = under {
        files.retain(|file| paths.iter().any(|path| path_utils::covers(path, &file.key)));
    }

    if !carried.is_empty() {
        let carried_paths: HashSet<&str> =
            carried.iter().map(|entry| entry.path.as_str()).collect();
        files.retain(|file| !carried_paths.contains(file.key.as_str()));
    }

    // Written files share the caller's anchor, taken before its cleanliness check. Verified files
    // share one taken after every tree is loaded, before any file's stat.
    let anchor = match provenance {
        TreeProvenance::Written(anchor) => anchor,
        TreeProvenance::Verify => file_utils::take_stat_anchor()?,
    };

    let not_checked_out = NotCheckedOut::read()?;

    // Each record says whether its file held the tree entry. A file whose content is left out is
    // staged Unavailable with no stat, under either provenance: no file at its path is trusted as
    // that content, and one standing there reads as a change.
    let record = |file: &TreeFile| -> Result<(InventoryItem, bool), String> {
        let path = Path::new(&file.key);

        if not_checked_out.holds(&file.hash)? {
            return Ok((
                inventory_utils::build_unavailable_inventory_item(
                    file.name(),
                    file.hash.clone(),
                    file.item_type,
                ),
                true,
            ));
        }

        match provenance {
            TreeProvenance::Written(_) => inventory_utils::build_inventory_item_from_stat(
                path,
                file.name(),
                file.hash.clone(),
                file.item_type,
                anchor,
            )
            .map(|item| (item, true)),
            TreeProvenance::Verify => verified_tree_entry(
                path,
                file.name(),
                &inventory_utils::build_stale_inventory_item(
                    file.name(),
                    file.hash.clone(),
                    file.item_type,
                ),
                anchor,
            ),
        }
    };

    let mut unheld: Vec<String> = Vec::new();

    let gather =
        |file: &TreeFile, entry: Result<(InventoryItem, bool), String>| -> Result<(), String> {
            let (item, held) = entry?;
            if !held {
                unheld.push(file.key.clone());
            }
            shards[file.shard].1.add_item(item);
            Ok(())
        };

    let threshold = match provenance {
        TreeProvenance::Written(_) => WRITTEN_FANOUT_THRESHOLD,
        TreeProvenance::Verify => VERIFY_FANOUT_THRESHOLD,
    };

    if files.len() < threshold {
        let mut gather = gather;
        files.iter().try_for_each(|file| gather(file, record(file)))?;
    } else {
        // Unbounded window and budget: the records are small and every one is kept, so nothing
        // needs holding back. Prefetch over `fanout_map` for its dynamic claiming: a verified
        // file's cost is its size, and contiguous chunks leave a worker holding the large ones
        // (measured on git.git: 58 ms against 64 ms).
        fanout_utils::prefetch_in_order(&files, usize::MAX, usize::MAX, record, |_| 1, gather)?;
    }

    let mut shards: BTreeMap<String, Inventory> = shards.into_iter().collect();

    for carried in carried {
        let (dir, name) = carried.path.rsplit_once('/').unwrap_or(("", carried.path.as_str()));

        if let Some(entry) = &carried.entry {
            let item = InventoryItem {
                state: entry.state,
                ..inventory_utils::build_stale_inventory_item(
                    name,
                    entry.hash.clone(),
                    entry.item_type,
                )
            };
            shards.entry(dir.to_string()).or_default().add_item(item);
        }

        for key in
            inventory_utils::ancestor_keys_root_first(dir).iter().map(String::as_str).chain([dir])
        {
            if let Some(shard) = shards.get_mut(key) {
                shard.clear_rollup();
            }
        }
    }

    Ok(TreeInventories { shards, unheld })
}

/// Below this many files, a tree's written files are recorded on the calling thread. Each is a
/// single stat of a few microseconds, so the fan-out's threads only pay for themselves over a
/// few hundred.
pub const WRITTEN_FANOUT_THRESHOLD: usize = 256;

/// Below this many files, a tree's verified files are recorded on the calling thread. Each is
/// read and hashed, so the fan-out pays for itself sooner.
pub const VERIFY_FANOUT_THRESHOLD: usize = 64;

/// One in-scope file of a tree, waiting to be recorded into its directory's shard.
struct TreeFile {
    /// The index of its directory's shard in the collected list.
    shard: usize,
    /// Its warehouse path key (also its working path, relative to the working directory).
    key: String,
    /// The tree entry's hash.
    hash: String,
    /// The tree entry's kind.
    item_type: DirEntryType,
}

impl TreeFile {
    /// Its name within the directory: the key's last component.
    fn name(&self) -> &str {
        self.key.rsplit_once('/').map_or(self.key.as_str(), |(_, name)| name)
    }
}

/// Record one tree file the command did not write: re-proved against its tree entry under an
/// anchor taken before its stat, or else recorded with the tree's hash and an unproven stat.
/// Returns the entry, and whether the file held the tree entry's content.
fn verified_tree_entry(
    file_path: &Path,
    name: &str,
    tree_entry: &InventoryItem,
    anchor: file_utils::StatAnchor,
) -> Result<(InventoryItem, bool), String> {
    let Ok(metadata) = file_utils::get_symlink_metadata_for_path(file_path) else {
        return Ok((tree_entry.clone(), false));
    };
    let item_type = file_utils::get_type_of_dir_entry(&metadata)?;

    if !item_type.is_file() {
        return Ok((tree_entry.clone(), false));
    }

    // A match keeps the tree's kind, not the file's: the working tree is the imported tree, so an
    // executable bit the tree does not record (a checkout under `core.fileMode=false`, or one on
    // a file system without the bit) is not this command's change to stage.
    match inventory_utils::reprove_file(tree_entry, item_type, file_path, name, anchor)? {
        Some((item, _)) => Ok((InventoryItem { item_type: tree_entry.item_type, ..item }, true)),
        None => Ok((tree_entry.clone(), false)),
    }
}

/// Collect a tree's directories, one level at a time: an empty shard for each, stamped with the
/// tree hash it is built from where that rollup holds, and its in-scope files to record. Each
/// level's subtrees are loaded in parallel, independent of each other.
///
/// # Arguments
/// * `root_tree`      - The (loaded) root tree.
/// * `root_tree_hash` - The hash of `root_tree` (a loaded tree carries no hash of its own).
/// * `scope`          - The bay's checkout scope.
/// * `shards`         - The collected shards, by directory key.
/// * `files`          - The collected files, each naming its shard's index.
///
/// # Returns
/// * `Ok(())`      - If every in-scope directory was collected.
/// * `Err(String)` - If a subtree could not be loaded.
fn collect_tree_directories(
    root_tree: TreeItem,
    root_tree_hash: &str,
    scope: &PathScope,
    shards: &mut Vec<(String, Inventory)>,
    files: &mut Vec<TreeFile>,
) -> Result<(), String> {
    // Hoisted once (not per entry): a full (unscoped) scope always classifies everything in
    // scope, so on the hot, common full-bay path the classify calls below are pure overhead —
    // short-circuit them away entirely (`diff_directory` does the same).
    let scope_is_full = scope.is_full();

    // Each directory of the level: its key, its tree's hash, and the loaded tree.
    let mut level: Vec<(String, String, TreeItem)> =
        vec![(String::new(), root_tree_hash.to_string(), root_tree)];

    while !level.is_empty() {
        let mut subtrees: Vec<(String, String)> = Vec::new();

        for (key, tree_hash, tree) in &level {
            let shard = shards.len();

            for (name, item) in tree.get_files() {
                let file_key = join_key(key, name);

                // A spine directory's own files are out of scope and were never materialized, so
                // they are not inventoried — except the ignore files above a prefix, which every
                // scope holds in scope. Only in-scope files land in a shard.
                if !scope_is_full && scope.classify(&file_key) != ScopeClass::InScope {
                    continue;
                }

                files.push(TreeFile {
                    shard,
                    key: file_key,
                    hash: item.hash.clone(),
                    item_type: item.item_type,
                });
            }

            let mut inventory = Inventory::new();

            // `tree_hash` is a byte-for-byte-trustworthy rollup for this shard only when its
            // content here is a complete materialization of `tree` — see
            // `tree_utils::rollup_stamp`'s doc comment (shared with `unload`'s own
            // tree-to-shard builder, which must decide this exactly the same way).
            if let Some(stamp) = tree_utils::rollup_stamp(scope, key, tree, tree_hash) {
                inventory.stamp_rollup(stamp);
            }

            shards.push((key.clone(), inventory));

            for (name, subtree) in tree.get_subtrees() {
                let subtree_key = join_key(key, name);

                // Out-of-scope subtrees are sealed by hash — never loaded, never inventoried.
                if !scope_is_full && scope.classify(&subtree_key) == ScopeClass::OutOfScope {
                    continue;
                }

                subtrees.push((subtree_key, subtree.hash.clone()));
            }
        }

        // One-shot loads, kept out of the parsed-tree cache (see `object_utils::load_tree`).
        let load = |(_, hash): &(String, String)| object_utils::load_tree(hash);

        let loaded: Vec<Result<TreeItem, String>> = if subtrees.len() < TREE_LOAD_FANOUT_THRESHOLD {
            subtrees.iter().map(load).collect()
        } else {
            fanout_utils::fanout_map(&subtrees, load)
        };

        level = subtrees
            .into_iter()
            .zip(loaded)
            .map(|((key, hash), tree)| tree.map(|tree| (key, hash, tree)))
            .collect::<Result<_, _>>()?;
    }

    Ok(())
}

/// Below this many subtrees in a level, they are loaded on the calling thread: the fan-out's
/// threads cost more than they save on a handful of tree loads.
pub const TREE_LOAD_FANOUT_THRESHOLD: usize = 16;

/// Join a directory key and an entry name into the entry's warehouse path.
fn join_key(key: &str, name: &str) -> String {
    if key.is_empty() { name.to_string() } else { format!("{}/{}", key, name) }
}

/// Materialize a target tree over the working directory and rebuild the whole staging
/// area from it — the shared engine of every head-moving operation that arrives from a
/// remote (`lower`, `clone`). Refuses up front (before anything is touched) when a
/// new file would overwrite untracked content or land on another entry through a case alias
/// (see [`collect_collisions`]).
///
/// # Arguments
/// * `from_tree`  - The tree the working directory currently matches (`None` for an
///   empty/unborn state).
/// * `to_tree`    - The tree to materialize.
/// * `operation`  - What is running (for the collision error message).
/// * `anchor`     - Taken before the caller's cleanliness check against `from_tree`, or its
///   collection of the local changes it carries (or before this call, where
///   nothing was checked) — see [`TreeProvenance::Written`].
/// * `progress`   - Where to report the file writes and the inventory rebuild.
/// * `carried`    - The local changes the diff leaves alone, kept in the rebuilt staging (see
///   [`build_inventories_carrying`]); empty where the bay had none.
///
/// # Returns
/// * `Ok(())`      - If the working directory and the inventory now match `to_tree`.
/// * `Err(String)` - On untracked collisions, or a failed write.
pub fn materialize_tree(
    from_tree: Option<&str>,
    to_tree: &str,
    operation: &str,
    anchor: file_utils::StatAnchor,
    progress: &Progress,
    carried: &[CarriedEntry],
) -> Result<(), String> {
    let (ops, removed_dirs) = diff_trees(from_tree, to_tree)?;

    alias_utils::refuse_collisions(operation, &collect_collisions(&ops, &removed_dirs)?)?;

    progress.status("Writing files");

    // In `apply_ops`'s order — every removal, then the emptied directories, then every write —
    // never the diff's own (writes first, per directory): across a case-only rename the write
    // would land on the old name through the alias and the removal after it would delete it.
    let mut done = 0;

    apply_ops_each(&ops, &removed_dirs, |op, _| {
        done += 1;
        progress.fraction(done, ops.len(), || op_path(op).to_string());
        Ok(())
    })?;

    progress.status("Rebuilding the inventory");

    let shards =
        build_inventories_carrying(to_tree, TreeProvenance::Written(anchor), carried)?.shards;

    crate::util::inventory_utils::replace_all_inventories(&shards)?;

    Ok(())
}

/// The presence phase for applying `ops` (see [`cache_miss::ensure_files_present`]): in a cache
/// warehouse, every file they write that the store lacks and the sealed-object record holds is
/// fetched, in one batch. Run before the operation marker is raised, so an origin that cannot be
/// reached refuses the operation with the bay unchanged. Its error is the refusal itself, for the
/// caller to return as it is, so a cache miss keeps its exit code.
pub fn ensure_writes_present(ops: &[FileOp]) -> Result<(), String> {
    cache_miss::ensure_files_present(ops.iter().filter_map(|op| match op {
        FileOp::Write { hash, item_type, .. } => Some((hash.as_str(), *item_type)),
        FileOp::Remove { .. } => None,
    }))
}

/// [`ensure_writes_present`] for checking out `to_tree` from nothing in `scope`, for a caller that
/// does not diff it itself. Outside a cache warehouse it diffs nothing.
pub fn ensure_tree_present(to_tree: &str, scope: &PathScope) -> Result<(), String> {
    if !scope_utils::is_cache_mode().unwrap_or(false) {
        return Ok(());
    }

    ensure_writes_present(&diff_trees_in(None, to_tree, scope)?.0)
}

/// A move of `pallet` to a head whose tree the bay already holds, for [`write_head_or_roll_back`].
pub struct MaterializedMove<'a> {
    pub pallet: &'a str,

    /// The head the move starts from: the bay's base.
    pub expected: Option<&'a str>,

    pub new: &'a str,

    /// What the remote served in the same command, which makes the write an adoption of it (see
    /// [`adopt_pallet_head`](crate::util::pallet_utils::adopt_pallet_head)).
    pub served: Option<crate::util::redaction_utils::Served<'a>>,

    pub preconditions: &'a crate::util::pallet_utils::RefPreconditions,

    /// The tree of `new`, already materialized.
    pub written_tree: &'a str,

    /// The tree of `expected`; `None` for an unborn pallet, whose tree is the empty one.
    pub start_tree: Option<&'a str>,

    pub anchor: file_utils::StatAnchor,

    /// What the materialize carried, which a rollback carries back.
    pub carried: &'a [CarriedEntry],
}

/// Move the pallet's head once its tree is materialized, recording it as the bay's base when it
/// stands. If the pallet did not end up there (see [`settle_head_write`], which decides that), or
/// a precondition refused the write, the working tree and inventory go back to `start_tree`.
pub fn write_head_or_roll_back(head_move: MaterializedMove<'_>) -> Result<(), String> {
    let MaterializedMove {
        pallet,
        expected,
        new,
        served,
        preconditions,
        written_tree,
        start_tree,
        anchor,
        carried,
    } = head_move;

    let written = match served {
        Some(served) => crate::util::pallet_utils::adopt_pallet_head(
            pallet,
            expected,
            new,
            served,
            preconditions,
        ),
        None => crate::util::pallet_utils::update_pallet_head(pallet, expected, new, preconditions),
    };

    let Err(error) = written else {
        crate::util::pallet_utils::record_landed(pallet, new)?;
        return crate::util::operation_utils::finish();
    };

    // Every outcome settles the bay, so the operation's marker comes off; an error from the
    // settling itself leaves it for `forklift heal`.
    let settled = settle_head_write(pallet, new, error, written_tree, start_tree, anchor, carried)?;
    crate::util::operation_utils::finish()?;

    match settled {
        HeadWrite::Stands => Ok(()),
        HeadWrite::Kept(error) | HeadWrite::RolledBack(error) => Err(error),
    }
}

/// Where a head write that did not go through cleanly left the bay (see [`settle_head_write`]).
/// Every variant leaves the working tree and inventory matching the pallet's head.
#[derive(Debug, PartialEq)]
pub enum HeadWrite {
    /// Another bay already moved the pallet to the same head: the move stands, nothing failed.
    Stands,

    /// The write failed after landing: the pallet is at the new head, though not known durable,
    /// and the tree (which matches it) is kept. The error to report.
    Kept(String),

    /// The pallet did not move: the working tree and inventory are back at the start tree. The
    /// error to report.
    RolledBack(String),
}

/// Settle a head write of `pallet` to `new` that returned `error`, after `written_tree` (the tree
/// of `new`) was already materialized. A failed write can still have landed, so the outcome is
/// decided by reading the pallet back, never inferred from the error: at `new`, the tree is kept
/// and the bay's position records `new` as its base; anywhere else, the working tree and inventory are put back at `start_tree` (the empty tree for
/// `None`), keeping `carried` (what the materialize of `written_tree` carried) in its staging. Runs
/// under the bay lock, so nothing else touched the bay since `written_tree` was materialized.
///
/// # Returns
/// * `Ok(HeadWrite)` - The bay matches the pallet's head again; see the variant for what happened.
/// * `Err(String)`   - The pallet could not be read back (the tree is left alone rather than
///   guessed at), or the rollback failed; the error says the working tree may
///   not match the pallet's head.
pub fn settle_head_write(
    pallet: &str,
    new: &str,
    error: crate::util::pallet_utils::RefUpdateError,
    written_tree: &str,
    start_tree: Option<&str>,
    anchor: file_utils::StatAnchor,
    carried: &[CarriedEntry],
) -> Result<HeadWrite, String> {
    use crate::util::pallet_utils::{self, RefUpdateError};

    // Wherever the tree is kept at `new`, the bay now stands on it.
    let stands_on_new = || pallet_utils::record_landed(pallet, new);

    let (error, rolled_back_error) = match error {
        RefUpdateError::Moved(moved) if moved.found.as_deref() == Some(new) => {
            stands_on_new()?;
            return Ok(HeadWrite::Stands);
        }
        // Every caller moves the pallet its bay stands on, so once the tree is back at the start,
        // another writer's move has left the bay behind it.
        RefUpdateError::Moved(moved) => (moved.to_string(), moved.behind_refusal().into()),
        RefUpdateError::Failed(error) => (error.clone(), error),
        // A precondition refused the write, so nothing was written; the tree goes back like any
        // other refused write's. The rolled-back error keeps a refusal's code; the first is only
        // ever composed into a longer message.
        refused => (refused.to_string(), refused.into()),
    };

    match pallet_utils::get_pallet_head(pallet) {
        Ok(head) if head.as_deref() == Some(new) => {
            stands_on_new().map_err(|e| format!("{} {}", error, e))?;
            return Ok(HeadWrite::Kept(error));
        }
        Ok(_) => {}
        Err(e) => {
            return Err(format!(
                "{} The pallet could not be read back ({}), so the working tree is left at tree {}; it \
            may not match the pallet's head — shift or restore to bring it back in line.",
                error, e, written_tree
            ));
        }
    }

    let start = match start_tree {
        Some(tree) => Ok(tree.to_string()),
        None => crate::util::object_utils::empty_tree_hash(),
    };

    // Flagged before the rewrite starts: this branch never moves the position, so a crash inside
    // it must not read as an operation that finished.
    let rolled_back = start.and_then(|start| {
        crate::util::operation_utils::mark_rolling_back()?;
        materialize_tree(
            Some(written_tree),
            &start,
            "Rolling back",
            anchor,
            &Progress::NONE,
            carried,
        )
    });

    match rolled_back {
        Ok(()) => Ok(HeadWrite::RolledBack(rolled_back_error)),
        Err(err) => Err(format!(
            "{} The working tree could not be put back ({}): it holds tree {}, not the pallet's \
            head; shift or restore to bring it back in line.",
            error, err, written_tree
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reverts: drop the descendant half → "flip" goes unnamed; drop the ancestor half → "d/new.txt"
    // and "old/new.txt" do.
    #[test]
    fn a_carried_path_overlaps_an_op_on_it_above_it_or_below_it_and_nothing_else() {
        let write = |path: &str| FileOp::Write {
            path: path.to_string(),
            hash: "a".repeat(64),
            item_type: DirEntryType::Normal,
            is_new: true,
        };
        let ops = [
            write("app.txt"),
            write("flip/inner.txt"),
            write("d"),
            FileOp::Remove { path: "old/x.txt".to_string() },
            write("ab/c.txt"),
        ];
        let carried: Vec<CarriedEntry> = [
            "a",
            "app.txt",
            "d/new.txt",
            "d2/x.txt",
            "fli",
            "flip",
            "flip.txt",
            "old/new.txt",
            "old/x.txt",
            "safe.txt",
        ]
        .into_iter()
        .map(|path| CarriedEntry { path: path.to_string(), entry: None })
        .collect();

        assert_eq!(
            carried_overlaps(&carried, &ops, &["old".to_string()]),
            ["app.txt", "d/new.txt", "flip", "old/new.txt", "old/x.txt"]
        );
    }

    #[test]
    fn a_head_write_another_bay_already_made_stands_and_touches_no_tree() {
        let root =
            std::env::temp_dir().join(format!("forklift-shift-same-move-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let scope = crate::globals::StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let (start, new) = (
            crate::util::pallet_utils::tests::stub_parcel("a"),
            crate::util::pallet_utils::tests::stub_parcel("b"),
        );
        crate::util::pallet_utils::update_pallet_head(
            "main",
            None,
            &start,
            &crate::util::pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        // Another bay makes the very same move first.
        crate::util::pallet_utils::update_pallet_head(
            "main",
            Some(&start),
            &new,
            &crate::util::pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        // The trees name no stored objects: a rollback would fail loudly, so Ok proves none ran.
        write_head_or_roll_back(MaterializedMove {
            pallet: "main",
            expected: Some(&start),
            new: &new,
            served: None,
            preconditions: &crate::util::pallet_utils::RefPreconditions::NONE,
            written_tree: &"c".repeat(64),
            start_tree: Some(&"d".repeat(64)),
            anchor: file_utils::StatAnchor::Unproven,
            carried: &[],
        })
        .expect("a move another bay already made must stand");
        assert_eq!(crate::util::pallet_utils::get_pallet_head("main").unwrap(), Some(new));

        drop(scope);
        file_utils::remove_dir_all(&root).ok();
    }

    /// A reset stopped after its last removal leaves its record and nothing else of the folder.
    ///
    /// Revert: drop the `else` arm in `reset_staging_under` → the record stays, red.
    #[test]
    fn resetting_a_folder_that_is_already_gone_clears_its_record() {
        let root = std::env::temp_dir().join(format!("forklift-reset-gone-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let scope = crate::globals::StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        inventory_utils::ShardLedger::read()
            .unwrap()
            .replace_subtree("", &BTreeMap::from([(String::new(), Inventory::new())]))
            .unwrap();
        let batch = file_utils::WriteBatch::new();
        load_guard_utils::stage_start_marker(&batch, "new").unwrap();
        batch.finish().unwrap();

        let tree = object_utils::empty_tree_hash().unwrap();
        reset_staging_under(&tree, &["new".to_string()], TreeProvenance::Verify).unwrap();

        assert!(load_guard_utils::check_no_incomplete_load().is_ok());

        drop(scope);
        file_utils::remove_dir_all(&root).ok();
    }

    #[test]
    fn windows_refuses_names_that_are_not_one_plain_file_name() {
        for name in [
            "a\\b",
            "C:",
            "file.txt:stream",
            "trailing.",
            "trailing ",
            "..  ",
            "CON",
            "con.txt",
            "Nul",
            "aux.tar.gz",
            "COM1",
            "lpt9.log",
            "PRN ",
            "COM\u{B9}",
            "lpt\u{B2}.txt",
            "Com\u{B3}",
            "CONIN$",
            "conout$.txt",
        ] {
            assert!(windows_component_problem(name).is_some(), "{:?} must be refused", name);
        }
    }

    #[test]
    fn windows_accepts_names_that_only_resemble_reserved_ones() {
        for name in [
            "CONSOLE",
            "con_",
            "COM0",
            "COM10",
            "LPT",
            "auxiliary.txt",
            ".con",
            "a.CON",
            "café",
            "...a",
            "file.txt",
            "abé.txt",
            "a€",
            "€",
            "COM\u{2074}",
            "LPT\u{B9}0",
            "CO\u{B9}",
            "COM\u{2070}",
            "CONIN",
            "conout$x",
            "CONERR$",
        ] {
            assert_eq!(windows_component_problem(name), None, "{:?} must be accepted", name);
        }
    }

    #[test]
    fn a_path_inside_the_metadata_folder_is_refused_in_any_case() {
        for path in [
            ".forklift/config",
            ".ForkLift/objects/x",
            ".forklift./x",
            ".FORKLIFT /x",
            ".forklift",
            ".for\u{212A}lift/config",
        ] {
            let error = check_working_path(path).expect_err(path);
            assert!(error.contains(&format!("{:?}", path)), "{}", error);
        }
    }

    #[test]
    fn a_metadata_name_below_the_top_level_is_refused_before_and_during_a_write() {
        // These name paths that do not exist here, so no ancestor can be a symlink or another
        // working tree: only the name decides.
        for path in ["docs/.forklift/x", "no-such-dir/.ForkLift", "a/b/FORKLI~1"] {
            for check in [|path| check_planned_paths([path]), check_working_path] {
                let refused = check(path).expect_err(path);
                assert!(refused.contains("plant another working tree"), "{:?}: {}", path, refused);
            }
        }
        for path in ["x.forklift", "docs/forklift/x", "docs/.forklifts"] {
            assert_eq!(check_planned_paths([path]), Ok(()), "{:?} must be accepted", path);
            assert_eq!(check_working_path(path), Ok(()), "{:?} must be accepted", path);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_temp_candidate_that_exists_is_skipped_not_opened() {
        let dir =
            std::env::temp_dir().join(format!("forklift-assembly-temp-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let outside = dir.join("outside.txt");
        std::fs::write(&outside, "untouched\n").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("taken")).unwrap();

        let fresh = FileMode::for_file_at(&outside, "big.bin", DirEntryType::Normal, true).unwrap();
        let (temp_path, file) = fresh
            .create_first_new(&mut [dir.join("taken"), dir.join("fresh")].into_iter())
            .unwrap();
        std::io::Write::write_all(&mut &file, b"assembled").unwrap();

        assert_eq!(temp_path, dir.join("fresh"));
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "untouched\n");
        let _ = file_utils::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn copying_into_place_replaces_a_symlink_and_leaves_no_temp() {
        // The cross-device fallback: the rename from the metadata folder failed, so the assembly
        // is copied beside the file and renamed over it, replacing (not following) a symlink.
        let dir =
            std::env::temp_dir().join(format!("forklift-copy-into-place-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("work")).unwrap();
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = crate::globals::StorageRootScope::enter(&dir);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let outside = dir.join("outside.txt");
        std::fs::write(&outside, "untouched\n").unwrap();
        let assembled = dir.join("assembled.tmp");
        std::fs::write(&assembled, "assembled\n").unwrap();
        let target = dir.join("work").join("big.bin");
        std::os::unix::fs::symlink(&outside, &target).unwrap();

        let mode =
            FileMode::for_file_at(&target, "big.bin", DirEntryType::NormalChunked, false).unwrap();
        copy_into_place(&assembled, &target, "big.bin", mode, false).unwrap();

        assert!(!std::fs::symlink_metadata(&target).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "assembled\n");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "untouched\n");
        assert_eq!(
            std::fs::read_dir(dir.join("work")).unwrap().count(),
            1,
            "a temp file was left beside it"
        );
        let _ = file_utils::remove_dir_all(&dir);
    }

    /// Where the file cannot be given to its group, the group it has gets no more than everyone,
    /// whether the bits were kept from a replaced file or are what the umask allowed.
    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_get_its_group_gives_the_one_it_has_nothing_extra() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let dir = std::env::temp_dir().join(format!("forklift-group-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = crate::globals::StorageRootScope::enter(&dir);

        for (kept, bits, expected) in [(true, 0o664, 0o644), (false, 0o666, 0o600)] {
            let path = dir.join(format!("kept-{kept}"));
            let mut options = std::fs::OpenOptions::new();
            let file = options.write(true).create_new(true).mode(0o640).open(&path).unwrap();
            // A group nobody is in.
            let mode = FileMode { bits, kept, owner: None, group: 2_000_000_011 };

            // Root may give a file to any group.
            if std::os::unix::fs::fchown(&file, None, Some(mode.group)).is_ok() {
                return;
            }
            mode.apply_to(&file).unwrap();

            let bits = file.metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(bits, expected, "kept: {kept}: {bits:o}");
        }
        let _ = file_utils::remove_dir_all(&dir);
    }

    /// A write that fails partway (a full disk, a damaged chunk) leaves the file it was to replace,
    /// or the path it was to create, as it was.
    #[test]
    fn a_write_that_fails_partway_leaves_the_path_as_it_was() {
        let dir = std::env::temp_dir().join(format!("forklift-place-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("work")).unwrap();
        std::fs::create_dir_all(dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = crate::globals::StorageRootScope::enter(&dir);
        let standing = dir.join("work").join("standing.txt");
        std::fs::write(&standing, "whole\n").unwrap();

        for (name, create) in [("standing.txt", false), ("new.txt", true)] {
            let target = dir.join("work").join(name);
            let failed = place_file(&target, name, DirEntryType::Normal, create, |mut file| {
                std::io::Write::write_all(&mut file, b"ha").unwrap();
                Err("the disk is full".to_string())
            });
            assert_eq!(failed, Err("the disk is full".to_string()), "{}", name);
        }

        assert_eq!(std::fs::read_to_string(&standing).unwrap(), "whole\n");
        let names = |folder: &Path| std::fs::read_dir(folder).unwrap().count();
        assert_eq!(names(&dir.join("work")), 1, "the new path must not exist");
        assert_eq!(names(&crate::globals::working_forklift().join(FOLDER_NAME_ASSEMBLY)), 0);
        let _ = file_utils::remove_dir_all(&dir);
    }
}
