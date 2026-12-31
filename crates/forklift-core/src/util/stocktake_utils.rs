use crate::enums::inventory_item_state::InventoryItemState;
use crate::model::inventory::Inventory;
use crate::model::task::TaskExecutor;
use crate::model::task::change_walk::change_walk_context::ChangeWalkContext;
use crate::model::tree_item::TreeItem;
use crate::parser;
use crate::traits::task_context::TaskContext;
use crate::types::task::Task;
use crate::util::scope_utils::{self, PathScope, ScopeClass};
use crate::util::{file_utils, inventory_utils, object_utils};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Display;
use std::future::Future;
use std::path::Path;
use std::sync::Arc;

/// The kind of a change reported by a stocktake.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    /// The item exists in the newer state but not in the older one.
    Added,

    /// The item exists in both states with different content.
    Modified,

    /// The item was moved: it disappeared from one path and reappeared at another with
    /// the same content (detected by a move-detection post-pass; the formats stay move-agnostic).
    Moved,

    /// The item exists in the older state but not in the newer one.
    Removed,

    /// The item exists in the working directory but is not tracked by the inventory.
    Untracked,

    /// The item is in a conflict state (an unresolved consolidation).
    Conflict,

    /// The item is not checked out: the head names it, but the remote's host withholds its
    /// content and this warehouse lacks it (inventory state `Unavailable`). It is no local change:
    /// the next parcel still names the file, and only `forklift remove` stages its removal.
    Unavailable,
}

impl ChangeKind {
    /// Whether this is a change to tracked content, which a head move must carry or refuse over
    /// and which makes the bay unclean: every kind but an untracked file and a file not checked
    /// out because its content is unavailable.
    pub fn is_tracked_change(self) -> bool {
        !matches!(self, ChangeKind::Untracked | ChangeKind::Unavailable)
    }
}

impl Display for ChangeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let kind_str = match self {
            ChangeKind::Added => "added",
            ChangeKind::Modified => "modified",
            ChangeKind::Moved => "moved",
            ChangeKind::Removed => "removed",
            ChangeKind::Untracked => "untracked",
            ChangeKind::Conflict => "conflict",
            ChangeKind::Unavailable => "unavailable",
        };

        write!(f, "{}", kind_str)
    }
}

/// A single change reported by a stocktake.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(serde::Serialize)]
pub struct Change {
    pub kind: ChangeKind,

    /// The warehouse path of the changed item (`/`-separated, relative to the root).
    /// Untracked directories are reported with a trailing `/` and are not descended into.
    /// For `Moved` items this is the new path.
    pub path: String,

    /// The old path of a `Moved` item; `None` for every other kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub moved_from: Option<String>,
}

impl Change {
    /// Create a (non-move) change.
    fn new(kind: ChangeKind, path: String) -> Change {
        Change { kind, path, moved_from: None }
    }
}

/// Collect the staged changes: the difference between the inventory and the head tree of
/// the current pallet — what the next `stack` would record. An unborn head reports every
/// inventoried file as added. The per-directory comparisons run in parallel over the
/// `TaskExecutor` (one task per directory).
///
/// # Arguments
/// * `head_tree_hash` - The hash of the head parcel's tree, or `None` for an unborn pallet.
///
/// # Returns
/// * `Ok(Vec<Change>)` - The staged changes, sorted by path.
/// * `Err(String)`     - If a shard or tree object could not be read.
pub async fn collect_staged_changes(head_tree_hash: Option<&str>) -> Result<Vec<Change>, String> {
    collect_staged_changes_impl(head_tree_hash, false).await.map(|(changes, _)| changes)
}

/// Like [`collect_staged_changes`], but also returns the per-directory inventories the walk
/// parsed along the way, keyed by warehouse path key.
///
/// `diff --staged` uses this to render each changed file's staged content without re-reading and
/// re-parsing a shard the walk already read moments earlier — see `diff.rs`'s
/// `inventory_content`. The map is invocation-scoped: it belongs to this one walk, never a
/// process-wide cache, because a shard is a mutable file (unlike the content-addressed object
/// caches in `file_utils`/`object_utils`, which are safe to share across calls forever).
///
/// # Arguments
/// * `head_tree_hash` - The hash of the head parcel's tree, or `None` for an unborn pallet.
///
/// # Returns
/// * `Ok((Vec<Change>, HashMap<String, Arc<Inventory>>))` - The staged changes (sorted by path)
///   and the shards the walk parsed.
/// * `Err(String)` - If a shard or tree object could not be read.
pub async fn collect_staged_changes_with_shards(
    head_tree_hash: Option<&str>,
) -> Result<(Vec<Change>, HashMap<String, Arc<Inventory>>), String> {
    collect_staged_changes_impl(head_tree_hash, true).await
}

/// The shared body of [`collect_staged_changes`] and [`collect_staged_changes_with_shards`].
/// `collect_shards` gates whether the walk pays for populating the shard memo — see
/// [`ChangeWalkContext::collect_shards`].
async fn collect_staged_changes_impl(
    head_tree_hash: Option<&str>,
    collect_shards: bool,
) -> Result<(Vec<Change>, HashMap<String, Arc<Inventory>>), String> {
    // The rollup-based skip (DESIGN.html §5.0 D item 8, stage 2): the root shard's rollup
    // already names the whole staged tree, so if it matches the head root tree hash exactly, no
    // staged change is possible anywhere — return without reading the metadata file, loading a
    // single head tree object, or spawning a single walk task.
    if let Some(head_hash) = head_tree_hash {
        if rollup_skip_matches("", head_hash)? {
            inventory_utils::record_rollup_skip();
            return Ok((Vec::new(), HashMap::new()));
        }
    }

    let (_, metadata_opt) = file_utils::retrieve_inventory_metadata_or_none()?;
    let metadata = metadata_opt.unwrap_or_default();

    let keys: BTreeSet<String> = metadata
        .iter()
        .map(|entry| inventory_utils::metadata_entry_to_key(entry).to_string())
        .collect();
    let children = Arc::new(directory_children(&keys));

    // Only ever borrowed by the walk below (name/hash lookups over its files and subtrees, one
    // level at a time) — the shared form avoids cloning every entry of a root tree that can be
    // large (the whole warehouse's top level).
    let head_tree = match head_tree_hash {
        Some(hash) => Some(object_utils::load_tree_shared(hash)?),
        None => None,
    };

    // In a scoped checkout the head carries out-of-scope subtrees the inventory never materialized:
    // those must be classified as sealed (skipped), not force-loaded and reported as `Removed`.
    // Full scope (a plain bay or a full warehouse's main tree) classifies everything in scope,
    // so the walk is unchanged there.
    let scope = Arc::new(scope_utils::current_scope()?);

    let context = Arc::new(ChangeWalkContext::new(collect_shards));
    let executor = TaskExecutor::new(Arc::clone(&context));

    let root_task: Task<(), String> = Box::pin(walk_directory_staged(
        Arc::clone(&context),
        String::new(),
        head_tree,
        Arc::clone(&children),
        Arc::clone(&scope),
    ));

    executor.execute(root_task).await.map_err(|e| {
        e.unwrap_or("An unknown error occurred while collecting the staged changes.".to_string())
    })?;

    let mut changes = std::mem::take(&mut *context.changes.lock().await);

    detect_staged_moves(&mut changes, head_tree_hash)?;

    changes.sort_by(|a, b| a.path.cmp(&b.path));

    let shards = std::mem::take(&mut *context.shards.lock().await);

    Ok((changes, shards))
}

/// Whether the subtree at `key` can be skipped entirely during the staged-changes walk: its
/// rollup exactly matches `head_subtree_hash`, so — by Stage 1's maintenance guarantee that a
/// rollup is cleared the moment anything at or below it actually changes — no staged change is
/// possible anywhere in it. Gated by the kill switch (`FORKLIFT_DISABLE_ROLLUP_SKIP`) so the
/// equivalence tests can force a full walk and diff it against the optimized one.
///
/// # Arguments
/// * `key`               - The warehouse path key of the directory.
/// * `head_subtree_hash` - The head tree's subtree hash at that same key.
fn rollup_skip_matches(key: &str, head_subtree_hash: &str) -> Result<bool, String> {
    if !inventory_utils::rollup_skip_enabled() {
        return Ok(false);
    }

    Ok(inventory_utils::peek_shard_rollup(key)?.as_deref() == Some(head_subtree_hash))
}

/// The per-directory task of the staged walk: compare one directory's shard against the
/// corresponding head tree and enqueue one task per child directory — the union of the
/// inventoried subdirectories and the head subtrees (a head-only subtree sees an empty
/// shard, so everything below it is reported as removed).
///
/// # Arguments
/// * `context`   - The shared walk context.
/// * `key`       - The warehouse path key of the directory.
/// * `head_tree` - The head tree of this directory, if it exists in the head parcel.
/// * `children`  - The parent → children relation over the inventoried directory keys.
///
/// # Returns
/// * `Ok(())`      - If the directory was compared.
/// * `Err(String)` - If a shard or tree object could not be read.
#[expect(
    clippy::manual_async_fn,
    reason = "spawned from its own body: only the written-out `Send` lets the compiler accept that"
)]
fn walk_directory_staged(
    context: Arc<ChangeWalkContext>,
    key: String,
    head_tree: Option<Arc<TreeItem>>,
    children: Arc<BTreeMap<String, Vec<String>>>,
    scope: Arc<PathScope>,
) -> impl Future<Output = Result<(), String>> + Send {
    async move {
        // Hoisted once per directory (not per entry): a full (unscoped) scope always
        // classifies everything in scope, so on the hot, common full-bay path the classify
        // calls below (and their `join_key` allocations) are pure overhead — short-circuit
        // them away entirely, the same way `stack_parcel` gates the whole overlay on `is_full()`.
        let scope_is_full = scope.is_full();

        let inventory = Arc::new(load_shard_or_empty(&key)?);

        let mut found: Vec<Change> = Vec::new();

        let head_files: BTreeMap<&String, &TreeItem> =
            head_tree.as_ref().map(|tree| tree.get_files().collect()).unwrap_or_default();

        for (name, item) in inventory.get_items() {
            // Conflict states outrank the regular comparison: the entry needs resolving no
            // matter what the head says.
            let is_conflict = matches!(
                item.state,
                InventoryItemState::FirstParentConflict
                    | InventoryItemState::SecondParentConflict
                    | InventoryItemState::ThirdParentConflict
            );

            if is_conflict {
                found.push(Change::new(ChangeKind::Conflict, join_key(&key, name)));
                continue;
            }

            let head_entry = head_files.get(name);
            let is_staged_removal = item.state == InventoryItemState::Deleted;

            let change = match (head_entry, is_staged_removal) {
                (Some(_), true) => Some(ChangeKind::Removed),
                // A chmod alone keeps the hash, and the next stack still records it.
                (Some(head), false)
                    if head.hash != item.hash
                        || head.item_type.on_disk_kind() != item.item_type.on_disk_kind() =>
                {
                    Some(ChangeKind::Modified)
                }
                (Some(_), false) => None,
                (None, true) => None,
                (None, false) => Some(ChangeKind::Added),
            };

            if let Some(kind) = change {
                found.push(Change::new(kind, join_key(&key, name)));
            }
        }

        // Files in the head that have no inventory entry at all count as staged removals
        // (they will not be part of the next parcel) — but only for in-scope files. An
        // out-of-scope head file at a spine level was never materialized: it is sealed by
        // hash, not removed, so it must not be reported as `Removed`.
        for name in head_files.keys() {
            if inventory.get_item_by_name(name).is_none()
                && (scope_is_full || scope.classify(&join_key(&key, name)) == ScopeClass::InScope)
            {
                found.push(Change::new(ChangeKind::Removed, join_key(&key, name)));
            }
        }

        // Fan out over the union of inventoried subdirectories and head subtrees.
        let head_subtrees: BTreeMap<&String, &TreeItem> =
            head_tree.as_ref().map(|tree| tree.get_subtrees().collect()).unwrap_or_default();

        let empty = Vec::new();
        let child_keys = children.get(&key).unwrap_or(&empty);

        for child_key in child_keys {
            let child_name = last_component(child_key);
            let head_subtree = head_subtrees.get(&child_name.to_string());

            // The rollup-based skip (DESIGN.html §5.0 D item 8, stage 2): a matching rollup
            // means no staged change is possible anywhere at or below this child — skip the
            // head tree load and the entire recursion (that subtree's shard is never even
            // read). A missing rollup, missing shard, or missing head subtree all fall through
            // to the ordinary walk, unchanged.
            if let Some(subtree) = head_subtree {
                if rollup_skip_matches(child_key, &subtree.hash)? {
                    inventory_utils::record_rollup_skip();
                    continue;
                }
            }

            let child_head_tree = match head_subtree {
                Some(subtree) => Some(object_utils::load_tree_shared(&subtree.hash)?),
                None => None,
            };

            context.send_task(Box::pin(walk_directory_staged(
                Arc::clone(&context),
                child_key.clone(),
                child_head_tree,
                Arc::clone(&children),
                Arc::clone(&scope),
            )))?;
        }

        let child_names: BTreeSet<&str> = child_keys.iter().map(|k| last_component(k)).collect();

        for (name, subtree) in head_subtrees.iter() {
            if !child_names.contains(name.as_str()) {
                // A head subtree with no inventory child is a whole-subtree staged removal —
                // but only when it is in scope. An out-of-scope head subtree at a spine level
                // is sealed by hash and was never materialized: skip it entirely (do not load
                // the object, do not report its files as `Removed`).
                if !scope_is_full && scope.classify(&join_key(&key, name)) != ScopeClass::InScope {
                    continue;
                }

                let subtree_tree = object_utils::load_tree_shared(&subtree.hash)?;

                context.send_task(Box::pin(walk_directory_staged(
                    Arc::clone(&context),
                    join_key(&key, name),
                    Some(subtree_tree),
                    Arc::clone(&children),
                    Arc::clone(&scope),
                )))?;
            }
        }

        // Shared with the caller so a content-render pass over this walk's changes (`diff
        // --staged`) can reuse this parse instead of re-reading and re-parsing the same shard.
        // Gated twice over: `collect_shards` (a caller that only wants the change list never
        // reads this map, so it must not pay for the extra lock) and, per directory, whether
        // this directory actually produced a change (the render loop only ever looks up a
        // *changed* file's parent shard — retaining every walked directory's inventory here
        // would be O(whole inventory), defeating the point of sharding it by directory in the
        // first place; O(changed directories) is what the memo is for).
        if context.collect_shards && !found.is_empty() {
            context.shards.lock().await.insert(key.clone(), inventory);
        }

        context.changes.lock().await.extend(found);

        Ok(())
    }
}

/// Collect the unstaged changes: the difference between the working directory and the
/// inventory — what a `load` would stage. Untracked directories are reported once (with a
/// trailing `/`) and not descended into. The per-directory reconciliations (including the
/// hashing of stat-cache misses) run in parallel over the `TaskExecutor` (one task per
/// directory).
///
/// # Returns
/// * `Ok(Vec<Change>)` - The unstaged changes, sorted by path.
/// * `Err(String)`     - If the working directory or a shard could not be read.
pub async fn collect_unstaged_changes() -> Result<Vec<Change>, String> {
    collect_unstaged_changes_impl(ChangeWalkContext::new(false), file_utils::get_ignore_rules()?)
        .await
        .map(|(changes, _)| changes)
}

/// Whether any tracked path has an unstaged change. The walk runs under
/// [`file_utils::IgnoreRules::tracked_only`], so it reports no untracked path, never descends into
/// an untracked folder, and never reads an ignore file. A bay standing on a revision whose ignore
/// file is refused can still be judged clean, and so leave that revision.
///
/// # Returns
/// * `Ok(bool)`    - Whether a tracked path has an unstaged change.
/// * `Err(String)` - If the working directory or a shard could not be read.
pub async fn has_unstaged_tracked_changes() -> Result<bool, String> {
    Ok(!collect_unstaged_tracked_changes().await?.is_empty())
}

/// The unstaged changes to tracked paths, sorted by path. The walk runs under
/// [`file_utils::IgnoreRules::tracked_only`], as [`has_unstaged_tracked_changes`]'s does, so a
/// refused or unreadable ignore file does not stop it. A move reads as a removal of its old path,
/// since its new path is untracked and hidden.
///
/// # Returns
/// * `Ok(Vec<Change>)` - The changes to tracked paths, sorted by path.
/// * `Err(String)`     - If the working directory or a shard could not be read.
pub async fn collect_unstaged_tracked_changes() -> Result<Vec<Change>, String> {
    let (changes, _) = collect_unstaged_changes_impl(
        ChangeWalkContext::new(false),
        file_utils::IgnoreRules::tracked_only()?,
    )
    .await?;

    Ok(changes.into_iter().filter(|change| change.kind.is_tracked_change()).collect())
}

/// Like [`collect_unstaged_changes`], but also returns the per-directory inventories the walk
/// parsed along the way, keyed by warehouse path key — see
/// [`collect_staged_changes_with_shards`] for why this exists and why it is invocation-scoped.
///
/// The caller is about to render content, so once the walk finds a change `renders` accepts (one
/// the caller will look up in the object store) it also opens the pack set in the background, and
/// returns only after that lands: the render's first object lookup then finds it cached.
///
/// # Arguments
/// * `renders` - Whether the caller's render may read a change's stored side. Changes outside the
///   caller's path filter, or ones it never diffs, should answer `false`, or the walk waits on a
///   pack read nothing uses. It sees each change before moves are paired, so a `Removed` change
///   may still become the old side of a `Moved` one.
///
/// # Returns
/// * `Ok((Vec<Change>, HashMap<String, Arc<Inventory>>))` - The unstaged changes (sorted by
///   path) and the shards the walk parsed.
/// * `Err(String)` - If the working directory or a shard could not be read.
pub async fn collect_unstaged_changes_with_shards(
    renders: impl Fn(&Change) -> bool + Send + Sync + 'static,
) -> Result<(Vec<Change>, HashMap<String, Arc<Inventory>>), String> {
    collect_unstaged_changes_impl(
        ChangeWalkContext::new(true).with_pack_preload(renders),
        file_utils::get_ignore_rules()?,
    )
    .await
}

/// The shared body of [`collect_unstaged_changes`], [`collect_unstaged_changes_with_shards`] and
/// [`has_unstaged_tracked_changes`], over a `context` that says whether the walk fills the shard
/// memo and reads packs ahead, and the ignore rules it walks under.
async fn collect_unstaged_changes_impl(
    context: ChangeWalkContext,
    ignore_rules: file_utils::IgnoreRules,
) -> Result<(Vec<Change>, HashMap<String, Arc<Inventory>>), String> {
    let ignore_rules = Arc::new(ignore_rules);

    let (_, metadata_opt) = file_utils::retrieve_inventory_metadata_or_none()?;
    let metadata = metadata_opt.unwrap_or_default();

    let keys: Arc<BTreeSet<String>> = Arc::new(
        metadata
            .iter()
            .map(|entry| inventory_utils::metadata_entry_to_key(entry).to_string())
            .collect(),
    );

    let context = Arc::new(context);
    let executor = TaskExecutor::new(Arc::clone(&context));

    let root_task: Task<(), String> = Box::pin(walk_directory_unstaged(
        Arc::clone(&context),
        String::new(),
        Arc::clone(&keys),
        Arc::clone(&ignore_rules),
        file_utils::RuleContext::above_root(),
    ));

    executor.execute(root_task).await.map_err(|e| {
        e.unwrap_or("An unknown error occurred while collecting the unstaged changes.".to_string())
    })?;

    let mut changes = std::mem::take(&mut *context.changes.lock().await);

    detect_unstaged_moves(&mut changes)?;
    context.wait_for_packs().await;

    changes.sort_by(|a, b| a.path.cmp(&b.path));

    let shards = std::mem::take(&mut *context.shards.lock().await);

    Ok((changes, shards))
}

/// Whether an untracked folder holds anything a load would stage, so stocktake reports it: an
/// entry no rule hides that is not a folder, or another working tree's root, at any depth. The
/// descent reads the `.gitignore` of every folder it enters, and stops at the first such entry.
///
/// # Arguments
/// * `ignore_rules`   - The ignore rules.
/// * `parent_context` - The rule context of the folder's parent.
/// * `key`            - The warehouse path key of the folder.
/// * `keys`           - All inventoried directory keys.
///
/// # Returns
/// * `Ok(bool)`    - Whether the folder holds such an entry, or one it cannot list or inspect.
/// * `Err(String)` - If a `.gitignore` could not be read, or was refused.
fn untracked_directory_has_content(
    ignore_rules: &file_utils::IgnoreRules,
    parent_context: &file_utils::RuleContext,
    key: &str,
    keys: &BTreeSet<String>,
) -> Result<bool, String> {
    let fs_path = std::path::PathBuf::from(key);
    // A folder that cannot be listed or an entry that cannot be inspected may hold anything, so the
    // folder is reported, as before the descent existed and as git reports it, rather than failing
    // the whole stocktake. Nothing below an untracked folder is registered, so no refusal is lost.
    // A `.gitignore` that cannot be read or is refused still fails it, as it fails a load.
    let Ok(entries) = file_utils::read_directory_entries(&fs_path) else {
        return Ok(true);
    };
    let context = ignore_rules
        .enter(parent_context, key, || file_utils::read_gitignore_in(&fs_path, &entries))?;

    for entry in &entries {
        let Ok(name) = file_utils::get_name_for_file_or_directory(entry) else {
            return Ok(true);
        };
        let entry_key = join_key(key, &name);

        match inventory_utils::rule_verdict(
            ignore_rules,
            &context,
            None,
            entry,
            &name,
            &entry_key,
            keys,
        ) {
            Ok(inventory_utils::RuleVerdict::Walk) => {}
            Ok(
                inventory_utils::RuleVerdict::Ignored
                | inventory_utils::RuleVerdict::CoveredOtherType,
            ) => continue,
            Ok(inventory_utils::RuleVerdict::NestedBoundary) | Err(_) => return Ok(true),
        }

        let is_directory = entry.file_type().map(|file_type| file_type.is_dir()).unwrap_or(false);

        if !is_directory
            || untracked_directory_has_content(ignore_rules, &context, &entry_key, keys)?
        {
            return Ok(true);
        }
    }

    Ok(false)
}

/// The per-directory task of the unstaged walk: reconcile one tracked directory's
/// working-directory state against its shard and enqueue one task per tracked
/// subdirectory found on disk.
///
/// # Arguments
/// * `context`       - The shared walk context.
/// * `key`           - The warehouse path key of the directory.
/// * `keys`          - All inventoried directory keys.
/// * `ignore_rules`  - The ignore rules.
/// * `parent_context` - The rule context of the directory's parent (see
///   `file_utils::IgnoreRules::enter`).
///
/// # Returns
/// * `Ok(())`      - If the directory was compared.
/// * `Err(String)` - If the directory or a shard could not be read.
#[expect(
    clippy::manual_async_fn,
    reason = "spawned from its own body: only the written-out `Send` lets the compiler accept that"
)]
fn walk_directory_unstaged(
    context: Arc<ChangeWalkContext>,
    key: String,
    keys: Arc<BTreeSet<String>>,
    ignore_rules: Arc<file_utils::IgnoreRules>,
    parent_context: file_utils::RuleContext,
) -> impl Future<Output = Result<(), String>> + Send {
    async move {
        let fs_path = if key.is_empty() {
            Path::new(".").to_path_buf()
        } else {
            std::path::PathBuf::from(&key)
        };

        let (_, shard_bytes) = file_utils::retrieve_inventory_or_none_by_key(&key)?;

        let inventory = match shard_bytes {
            Some(bytes) => {
                parser::inventory::inventory_parser::parse_inventory(&bytes).map_err(|e| {
                    format!("Error while parsing the inventory of folder \"{}\": {}", key, e)
                })?
            }
            None => Inventory::new(),
        };
        let inventory = Arc::new(inventory);

        let mut found: Vec<Change> = Vec::new();
        let mut seen_files: BTreeSet<String> = BTreeSet::new();
        let mut seen_dirs: BTreeSet<String> = BTreeSet::new();
        // Names of the untracked entries the ignore rules cover at this level. Such an entry is
        // present on disk — we just do not descend into it or diff it — so the reconciliation
        // below must not mistake it for a removal. A tracked entry is never in here, whatever the
        // rules say: it is classified like any other, so an edit to it stays visible and the
        // dirty checks built on this walk refuse to overwrite it. A tracked directory a rule
        // matches is walked by its own task, never reported "removed" (which fans out into a
        // single-threaded walk of its whole subtree).
        let mut ignored_names: BTreeSet<String> = BTreeSet::new();
        let entries = file_utils::read_directory_entries(&fs_path)?;
        let context_here = ignore_rules
            .enter(&parent_context, &key, || file_utils::read_gitignore_in(&fs_path, &entries))?;

        for entry in entries {
            let name = file_utils::get_name_for_file_or_directory(&entry)?;
            let entry_key = join_key(&key, &name);

            match inventory_utils::rule_verdict(
                &ignore_rules,
                &context_here,
                Some(&inventory),
                &entry,
                &name,
                &entry_key,
                &keys,
            )? {
                inventory_utils::RuleVerdict::Walk => {}
                inventory_utils::RuleVerdict::Ignored => {
                    ignored_names.insert(name);
                    continue;
                }
                // Not in `ignored_names`: the tracked entry under this name is gone and must be
                // reported, while the untracked one on disk stays hidden.
                inventory_utils::RuleVerdict::CoveredOtherType => continue,
                // Another working tree's root: one untracked "<dir>/", never descended into, as
                // git shows an embedded repository. A registered one gets here only once all its
                // tracked files are staged for removal, which the staged section reports.
                inventory_utils::RuleVerdict::NestedBoundary => {
                    seen_dirs.insert(name.clone());
                    found.push(Change::new(ChangeKind::Untracked, format!("{}/", entry_key)));
                    continue;
                }
            }

            let metadata = file_utils::get_symlink_metadata_for_path(&entry.path())?;
            let item_type = file_utils::get_type_of_dir_entry(&metadata)?;

            if item_type.is_file() {
                seen_files.insert(name.clone());

                match inventory.get_item_by_name(&name) {
                    None => found.push(Change::new(ChangeKind::Untracked, entry_key)),
                    Some(item) if item.state == InventoryItemState::Deleted => {
                        // The removal is staged but the file is still on disk: from the
                        // inventory's point of view the file is untracked again.
                        found.push(Change::new(ChangeKind::Untracked, entry_key));
                    }
                    Some(item) => {
                        // The shared classifier `load` also uses: stat cache first, hash
                        // on a miss. `ComputeOnly` keeps this read-only — nothing is written
                        // to the object store, not even a re-chunked giant's chunks (the blob
                        // object of a modified small file is likewise dropped here). Its items
                        // are never persisted, so it takes no anchor and never stamps the probe.
                        let verdict = inventory_utils::classify_file_against_entry(
                            &item,
                            &metadata,
                            item_type,
                            &entry.path(),
                            &name,
                            object_utils::IngestMode::ComputeOnly,
                            file_utils::StatAnchor::Unproven,
                        )?;

                        if let inventory_utils::FileVerdict::Modified(..) = verdict {
                            found.push(Change::new(ChangeKind::Modified, entry_key));
                        }
                    }
                }
            } else {
                seen_dirs.insert(name.clone());

                if keys.contains(&entry_key) {
                    context.send_task(Box::pin(walk_directory_unstaged(
                        Arc::clone(&context),
                        entry_key,
                        Arc::clone(&keys),
                        Arc::clone(&ignore_rules),
                        context_here.clone(),
                    )))?;
                } else {
                    // An untracked folder is reported as one "<dir>/" only when something below
                    // it is, as git shows it: a folder holding only ignored content, or only
                    // empty folders, would add nothing to a load.
                    let task_context = Arc::clone(&context);
                    let ignore_rules = Arc::clone(&ignore_rules);
                    let keys = Arc::clone(&keys);
                    let context_here = context_here.clone();
                    context.send_task(Box::pin(async move {
                        if untracked_directory_has_content(
                            &ignore_rules,
                            &context_here,
                            &entry_key,
                            &keys,
                        )? {
                            task_context.changes.lock().await.push(Change::new(
                                ChangeKind::Untracked,
                                format!("{}/", entry_key),
                            ));
                        }
                        Ok(())
                    }))?;
                }
            }
        }

        // Inventory entries whose file is gone from disk are unstaged removals (unless the
        // removal is already staged), but for an entry not checked out because its content is
        // unavailable, which is reported as such: a removal only where a directory stands at its
        // path, ignored or not, as the next load stages one.
        for (name, item) in inventory.get_items() {
            if seen_files.contains(name) {
                continue;
            }

            if item.state != InventoryItemState::Unavailable && ignored_names.contains(name) {
                continue;
            }

            let path = join_key(&key, name);
            let directory_at_path =
                || std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir());
            if let Some(kind) = missing_file_change(item.state, directory_at_path) {
                found.push(Change::new(kind, path));
            }
        }

        // Inventoried subdirectories that are gone from disk: their whole subtree is removed.
        let subtree_prefix = if key.is_empty() { String::new() } else { format!("{}/", key) };

        for tracked_key in keys.range(subtree_prefix.clone()..) {
            if !tracked_key.starts_with(&subtree_prefix) && !key.is_empty() {
                break;
            }

            if *tracked_key == key || tracked_key.is_empty() {
                continue;
            }

            let relative = &tracked_key[subtree_prefix.len()..];

            // Only direct children of this directory are handled here; deeper descendants
            // are handled by the child tasks (or by their gone parent below).
            if relative.contains(file_utils::PATH_SEPARATOR_CHAR) {
                continue;
            }

            if !seen_dirs.contains(relative) && !ignored_names.contains(relative) {
                report_missing_directory_unstaged(tracked_key, &keys, &mut found)?;
            }
        }

        // Shared with the caller so a content-render pass over this walk's changes (`diff`) can
        // reuse this parse instead of re-reading and re-parsing the same shard. Gated — see the
        // matching comment in `walk_directory_staged`.
        if context.collect_shards && !found.is_empty() {
            context.shards.lock().await.insert(key.clone(), inventory);
        }

        context.preload_packs_for(&found);

        context.changes.lock().await.extend(found);

        Ok(())
    }
}

/// What an inventory entry whose file is not in the working directory reports in the unstaged
/// walk: a removal, but nothing for a staged removal and `Unavailable` for an entry not checked
/// out because its content is unavailable, unless something stands where it would be written
/// (`obstructed`, asked only of such an entry), which makes it a removal, as the next load stages.
fn missing_file_change(
    state: InventoryItemState,
    obstructed: impl FnOnce() -> bool,
) -> Option<ChangeKind> {
    match state {
        InventoryItemState::Deleted => None,
        InventoryItemState::Unavailable if obstructed() => Some(ChangeKind::Removed),
        InventoryItemState::Unavailable => Some(ChangeKind::Unavailable),
        InventoryItemState::Normal
        | InventoryItemState::FirstParentConflict
        | InventoryItemState::SecondParentConflict
        | InventoryItemState::ThirdParentConflict => Some(ChangeKind::Removed),
    }
}

/// Report every entry of a tracked directory that is gone from the working directory
/// (recursively) as [`missing_file_change`] says: removed, but for a staged removal and an
/// entry not checked out, which is a removal only where a file or link stands at the directory's
/// path or above it, as the next load stages one.
///
/// # Arguments
/// * `key`     - The warehouse path key of the missing directory.
/// * `keys`    - All inventoried directory keys.
/// * `changes` - The collected changes.
///
/// # Returns
/// * `Ok(())`      - If the directory was reported.
/// * `Err(String)` - If a shard could not be read.
fn report_missing_directory_unstaged(
    key: &str,
    keys: &BTreeSet<String>,
    changes: &mut Vec<Change>,
) -> Result<(), String> {
    let inventory = load_shard_or_empty(key)?;

    for (name, item) in inventory.get_items() {
        if let Some(kind) =
            missing_file_change(item.state, || inventory_utils::non_directory_stands_over(key))
        {
            changes.push(Change::new(kind, join_key(key, name)));
        }
    }

    let prefix = format!("{}/", key);

    for child_key in keys.range(prefix.clone()..) {
        if !child_key.starts_with(&prefix) {
            break;
        }

        let relative = &child_key[prefix.len()..];

        if !relative.contains(file_utils::PATH_SEPARATOR_CHAR) {
            report_missing_directory_unstaged(child_key, keys, changes)?;
        }
    }

    Ok(())
}

/// The §3.2.1 move-detection post-pass over the staged changes: a file that disappeared
/// from one path and reappeared at another with the same blob hash is a move. Only
/// unambiguous 1:1 pairs are converted — the walk itself (and the formats) stay
/// move-agnostic.
///
/// # Arguments
/// * `changes`        - The collected staged changes.
/// * `head_tree_hash` - The hash of the head parcel's tree, or `None` for an unborn pallet.
///
/// # Returns
/// * `Ok(())`      - If the pass completed.
/// * `Err(String)` - If a shard or tree object could not be read.
fn detect_staged_moves(
    changes: &mut Vec<Change>,
    head_tree_hash: Option<&str>,
) -> Result<(), String> {
    // Without a head nothing can be removed, so nothing can have moved.
    let Some(head_tree_hash) = head_tree_hash else {
        return Ok(());
    };

    let mut removed_by_hash: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut added_by_hash: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for (index, change) in changes.iter().enumerate() {
        match change.kind {
            ChangeKind::Removed => {
                if let Some((hash, _)) =
                    object_utils::resolve_tree_file(head_tree_hash, &change.path)?
                {
                    removed_by_hash.entry(hash).or_default().push(index);
                }
            }
            ChangeKind::Added => {
                let (parent_key, name) = split_key(&change.path);
                let inventory = load_shard_or_empty(parent_key)?;

                if let Some(item) = inventory.get_item_by_name(name) {
                    added_by_hash.entry(item.hash.clone()).or_default().push(index);
                }
            }
            _ => {}
        }
    }

    let mut consumed: Vec<bool> = vec![false; changes.len()];

    for (hash, removed_indices) in &removed_by_hash {
        let Some(added_indices) = added_by_hash.get(hash) else {
            continue;
        };

        if removed_indices.len() != 1 || added_indices.len() != 1 {
            continue;
        }

        changes[added_indices[0]].kind = ChangeKind::Moved;
        changes[added_indices[0]].moved_from = Some(changes[removed_indices[0]].path.clone());
        consumed[removed_indices[0]] = true;
    }

    remove_consumed(changes, &consumed);

    Ok(())
}

/// The §3.2.1 move-detection post-pass over the unstaged changes: an untracked file whose
/// inode matches a removed inventory entry is a move candidate; the content hash confirms
/// it (inodes get reused, so the inode alone never decides). Only unambiguous 1:1 pairs
/// are converted.
///
/// # Arguments
/// * `changes` - The collected unstaged changes.
///
/// # Returns
/// * `Ok(())`      - If the pass completed.
/// * `Err(String)` - If a shard could not be read.
fn detect_unstaged_moves(changes: &mut Vec<Change>) -> Result<(), String> {
    let mut removed_by_id: BTreeMap<(u64, u64), Vec<usize>> = BTreeMap::new();
    let mut untracked_by_id: BTreeMap<(u64, u64), Vec<usize>> = BTreeMap::new();
    let mut removed_hashes: HashMap<usize, String> = HashMap::new();

    for (index, change) in changes.iter().enumerate() {
        match change.kind {
            ChangeKind::Removed => {
                let (parent_key, name) = split_key(&change.path);
                let inventory = load_shard_or_empty(parent_key)?;

                if let Some(item) = inventory.get_item_by_name(name) {
                    // Entries with zeroed stat data (fresh from a shift, or from an unstage
                    // of a file that did not provably hold the head's content) have no
                    // meaningful inode to match on.
                    if item.inode != 0 {
                        removed_by_id.entry((item.device, item.inode)).or_default().push(index);
                        removed_hashes.insert(index, item.hash.clone());
                    }
                }
            }
            // Untracked directories (trailing "/") are not files and cannot pair.
            ChangeKind::Untracked if !change.path.ends_with(file_utils::PATH_SEPARATOR_CHAR) => {
                if let Some(id) = file_id_for_path(&change.path) {
                    untracked_by_id.entry(id).or_default().push(index);
                }
            }
            _ => {}
        }
    }

    let mut consumed: Vec<bool> = vec![false; changes.len()];

    for (id, removed_indices) in &removed_by_id {
        let Some(untracked_indices) = untracked_by_id.get(id) else {
            continue;
        };

        if removed_indices.len() != 1 || untracked_indices.len() != 1 {
            continue;
        }

        let removed_index = removed_indices[0];
        let untracked_index = untracked_indices[0];

        // Confirm the candidate by content: a reused inode with different content is a
        // coincidence, not a move.
        let is_same_content = hash_worktree_file(&changes[untracked_index].path)
            .ok()
            .map(|hash| hash == removed_hashes[&removed_index])
            .unwrap_or(false);

        if !is_same_content {
            continue;
        }

        changes[untracked_index].kind = ChangeKind::Moved;
        changes[untracked_index].moved_from = Some(changes[removed_index].path.clone());
        consumed[removed_index] = true;
    }

    remove_consumed(changes, &consumed);

    Ok(())
}

/// Drop the changes marked as consumed by a move pairing.
fn remove_consumed(changes: &mut Vec<Change>, consumed: &[bool]) {
    let mut index = 0;

    changes.retain(|_| {
        let keep = !consumed[index];
        index += 1;
        keep
    });
}

/// Get the (device, inode) pair of an entry in the working directory, if it can be read. It is
/// the same symlink-own identity the inventory records, so a moved symlink pairs too.
fn file_id_for_path(path: &str) -> Option<(u64, u64)> {
    let metadata = file_utils::get_symlink_metadata_for_path(Path::new(path)).ok()?;

    file_utils::get_device_and_inode(Path::new(path), &metadata).ok()
}

/// Hash a file in the working directory (without storing anything), exactly as `load`
/// would.
///
/// # Arguments
/// * `path` - The warehouse path of the file.
///
/// # Returns
/// * `Ok(String)`  - The blob hash of the file's content.
/// * `Err(String)` - If the file could not be read.
fn hash_worktree_file(path: &str) -> Result<String, String> {
    let fs_path = Path::new(path);
    let metadata = file_utils::get_symlink_metadata_for_path(fs_path)?;
    let item_type = file_utils::get_type_of_dir_entry(&metadata)?;
    let name = last_component(path);

    // Compute the identity `load` would record — the recipe hash for a giant, the blob hash for a
    // small file — without storing anything (`ComputeOnly`). This keeps move detection comparing
    // like with like: the inventory holds a recipe hash for a chunked file, so the untracked
    // candidate must be hashed the same way (and never read whole into memory).
    Ok(object_utils::ingest_file(name, fs_path, item_type, object_utils::IngestMode::ComputeOnly)?
        .hash)
}

/// Split a warehouse path into its parent directory key and its entry name.
fn split_key(path: &str) -> (&str, &str) {
    path.rsplit_once(file_utils::PATH_SEPARATOR_CHAR).unwrap_or(("", path))
}

/// Load and parse the inventory shard for the given key, or return an empty inventory if
/// the shard does not exist.
///
/// # Arguments
/// * `key` - The warehouse path key of the directory.
///
/// # Returns
/// * `Ok(Inventory)` - The parsed (or empty) inventory.
/// * `Err(String)`   - If the shard exists but could not be read or parsed.
pub fn load_shard_or_empty(key: &str) -> Result<Inventory, String> {
    let (_, bytes_opt) = file_utils::retrieve_inventory_or_none_by_key(key)?;

    match bytes_opt {
        Some(bytes) => parser::inventory::inventory_parser::parse_inventory(&bytes)
            .map_err(|e| format!("Error while parsing the inventory of folder \"{}\": {}", key, e)),
        None => Ok(Inventory::new()),
    }
}

/// Derive the parent → children relation over the given inventoried directory keys,
/// synthesizing ancestors that have no shard of their own. The root key (`""`) is always
/// present as a parent.
///
/// # Arguments
/// * `keys` - The inventoried directory keys.
///
/// # Returns
/// * `BTreeMap<String, Vec<String>>` - Parent key → child keys (children sorted).
pub fn directory_children(keys: &BTreeSet<String>) -> BTreeMap<String, Vec<String>> {
    let mut all_keys: BTreeSet<String> = BTreeSet::new();

    for key in keys {
        let mut current = key.as_str();

        loop {
            all_keys.insert(current.to_string());

            match current.rsplit_once(file_utils::PATH_SEPARATOR_CHAR) {
                Some((parent, _)) => current = parent,
                None => break,
            }
        }

        all_keys.insert(String::new());
    }

    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for key in &all_keys {
        if key.is_empty() {
            continue;
        }

        let parent = key
            .rsplit_once(file_utils::PATH_SEPARATOR_CHAR)
            .map(|(parent, _)| parent)
            .unwrap_or("");

        children.entry(parent.to_string()).or_default().push(key.clone());
    }

    children
}

/// Join a directory key and an entry name into the entry's warehouse path.
fn join_key(key: &str, name: &str) -> String {
    if key.is_empty() { name.to_string() } else { format!("{}/{}", key, name) }
}

/// Get the last path component of a warehouse path key.
fn last_component(key: &str) -> &str {
    key.rsplit_once(file_utils::PATH_SEPARATOR_CHAR).map(|(_, name)| name).unwrap_or(key)
}
