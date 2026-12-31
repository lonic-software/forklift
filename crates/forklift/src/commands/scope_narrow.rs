use crate::output::{self, CommandOutput};
use forklift_core::error::CoreError;
use forklift_core::util::path_utils::WarehousePath;
use forklift_core::util::scope_utils::{PathScope, ScopeClass};
use forklift_core::util::stocktake_utils::ChangeKind;
use forklift_core::util::{
    inventory_utils, journal_utils, object_utils, office_utils, pallet_utils, scope_utils,
    stocktake_utils,
};
use serde::Serialize;
use std::path::Path;

/// Handle `scope narrow` (§7.6): shrink this checkout's scope, dropping
/// subtree path(s) and de-materializing their files, and the `.gitignore` of every folder above
/// them that no kept path is under any more. This frees nothing in the shared object
/// store — the dropped content is ordinary reachable history, not garbage — it only shrinks what
/// this checkout shows. Bay-local and reversible: widen the bay again with `bay add --scope` on a
/// fresh checkout, or `scope fetch` the warehouse and re-scope.
///
/// # Arguments
/// * `paths` - The in-scope subtree path(s) to drop.
///
/// # Returns
/// * `Ok(())`      - If the scope was narrowed and the dropped subtree(s) de-materialized.
/// * `Err(String)` - If this checkout is not scoped, a merge is in progress (its recorded changes fit
///   the scope it started with), a path is not an in-scope prefix, the
///   last in-scope path would be dropped, or a dropped subtree still holds
///   uncommitted work.
pub async fn handle_command(paths: Vec<String>) -> Result<(), String> {
    let current = scope_utils::current_scope()?;

    if current.is_full() {
        return Err(
            "This checkout has the full tree; there is nothing to narrow. \"forklift scope narrow\" \
            shrinks a scoped (sparse) checkout's scope.".to_string()
        );
    }

    journal_utils::refuse_mid_merge("narrowing the scope")?;

    let mut keep: Vec<String> = current.prefixes().to_vec();
    let mut dropped: Vec<String> = Vec::new();

    for raw in &paths {
        let path = WarehousePath::from_user_input(raw)?;
        let key = path.as_key().to_string();

        match keep.iter().position(|prefix| *prefix == key) {
            Some(pos) => {
                keep.remove(pos);
                dropped.push(key);
            }
            None => {
                return Err(format!(
                    "\"{}\" is not one of this checkout's in-scope paths, so it cannot be narrowed \
                away. In scope: {}.",
                    raw,
                    current.prefixes().join(", ")
                ));
            }
        }
    }

    if keep.is_empty() {
        return Err(
            "A scoped checkout must keep at least one in-scope path. To stop scoping entirely, \
            open a fresh full checkout: a plain bay of a full warehouse, or a clone without \
            --only."
                .to_string(),
        );
    }

    // A dropped prefix that still contains a kept (more specific) prefix cannot be cleanly
    // de-materialized — part of it is still needed. Refuse rather than remove kept files.
    for prefix in &dropped {
        if let Some(inner) = keep.iter().find(|kept| scope_utils::is_strictly_under(kept, prefix)) {
            return Err(format!(
                "Cannot narrow away \"{}\": the kept path \"{}\" is inside it. Narrow the inner \
                path first, or drop both.",
                prefix, inner
            ));
        }
    }

    let narrowed = PathScope::from_prefixes(keep);

    // What leaves the checkout is every path the current scope holds and the narrowed one does
    // not: each dropped subtree, and each implicit member the narrowed scope no longer holds (the
    // `.gitignore` of a folder no kept path is under).
    let leaving_members: Vec<String> = current
        .implicit_members()
        .iter()
        .filter(|member| narrowed.classify(member) != ScopeClass::InScope)
        .cloned()
        .collect();

    // Refuse before touching anything if any of it holds uncommitted work: narrow has no
    // working-directory-preserving path (unlike `shift`, which only ever writes what a target
    // tree names), so a delete here is unconditional and would otherwise silently destroy staged,
    // unstaged or untracked content. All of it is checked before any is de-materialized, so a
    // clean prefix earlier in the list is never dropped ahead of a later one that turns out dirty.
    ensure_narrow_targets_are_clean(&current, &narrowed, &dropped, &leaving_members).await?;

    scope_utils::set_bay_scope(&narrowed)?;

    // De-materialize each dropped subtree: drop its staged shards (so it stops being reported),
    // then remove its working files. No object-store deletion — narrow frees nothing. A dropped
    // prefix a kept one still holds (`a/b` beside a kept `a`) stays in scope, so nothing of it goes.
    for prefix in &dropped {
        if narrowed.classify(prefix) == ScopeClass::InScope {
            continue;
        }
        inventory_utils::remove_inventories_under(prefix)?;
        remove_working_subtree(prefix)?;
    }

    // And each leaving member with its staged entry: a staged entry left behind would sit in the
    // staged tree outside the scope, which a scoped stack refuses. Its folder is out of the narrowed
    // scope whole (a kept path under it would keep the member), so every shard at or under the
    // folder leaves too. The folder itself stays, with whatever else is in it.
    for member in &leaving_members {
        let folder = member.rsplit_once('/').map(|(folder, _)| folder).unwrap_or("");
        debug_assert!(
            !folder.is_empty() && narrowed.classify(folder) == ScopeClass::OutOfScope,
            "{}",
            member
        );
        inventory_utils::remove_inventories_under(folder)?;
        remove_working_path(member)?;
    }

    output::emit(&ScopeNarrowReport { dropped, scope: narrowed.prefixes().to_vec() });

    Ok(())
}

/// Refuse to narrow while what leaves the checkout holds uncommitted work: staged changes,
/// unstaged changes to tracked files, or untracked files under a dropped prefix or at a leaving
/// member. Matches the codebase's own precedent (`shift` refuses rather than overwrite untracked
/// content) — narrow's delete is unconditional once it decides to act, so the decision itself must
/// be conservative.
///
/// # Arguments
/// * `current`         - The checkout's scope before the narrow.
/// * `narrowed`        - Its scope after.
/// * `dropped`         - The prefixes dropped, each refused by name.
/// * `leaving_members` - The implicit members leaving with them, each refused by name.
async fn ensure_narrow_targets_are_clean(
    current: &PathScope,
    narrowed: &PathScope,
    dropped: &[String],
    leaving_members: &[String],
) -> Result<(), CoreError> {
    // Before the change walks, which an ignore rule can blind to another working tree's root.
    for prefix in dropped.iter().chain(leaving_members) {
        if let Some(holder) =
            find_nested_working_tree(Path::new(prefix)).map_err(CoreError::from)?
        {
            return Err(scope_utils::narrow_unclean_refusal(
                prefix,
                &format!("another working tree at \"{}\" (it holds a metadata folder)", holder),
            ));
        }
    }

    // Through both classifiers, not a path test against the prefixes: an implicit member the
    // narrowed scope still holds (the root ignore files, a `.gitignore` above a kept path) stays,
    // so a change to it blocks nothing, while one it no longer holds leaves with the prefixes.
    let leaving = |path: &str| {
        current.classify(path) == ScopeClass::InScope
            && narrowed.classify(path) != ScopeClass::InScope
    };
    // The path a refusal names: the dropped prefix holding the change, or the member itself.
    let named = |path: &str| {
        dropped
            .iter()
            .find(|prefix| scope_utils::is_at_or_under(path, prefix))
            .or_else(|| {
                leaving_members.iter().find(|member| scope_utils::is_at_or_under(path, member))
            })
            .map(String::as_str)
            .unwrap_or(path)
            .to_string()
    };

    // The tree this bay holds: its base, not the pallet's ref, which another bay can move.
    let position = pallet_utils::read_position()?;
    let head_tree = match position.base.clone() {
        Some(head) => Some(object_utils::load_parcel(&head)?.tree_hash),
        None => None,
    };

    let staged = stocktake_utils::collect_staged_changes(head_tree.as_deref()).await?;
    let unstaged = stocktake_utils::collect_unstaged_changes().await?;

    let tracked_dirty = staged
        .iter()
        .chain(unstaged.iter().filter(|change| change.kind.is_tracked_change()))
        .find(|change| leaving(&change.path));

    if let Some(change) = tracked_dirty {
        return Err(scope_utils::narrow_unclean_refusal(
            &named(&change.path),
            "uncommitted tracked changes",
        ));
    }

    // An untracked folder is reported whole, as `dir/`: it blocks when it is leaving itself or
    // holds a dropped prefix or a member that is, which goes with what is untracked in it.
    let leaving_targets: Vec<&str> = dropped
        .iter()
        .chain(leaving_members)
        .map(String::as_str)
        .filter(|target| leaving(target))
        .collect();
    let untracked_leaving = |path: &str| {
        let key = path.strip_suffix('/').unwrap_or(path);
        leaving(key)
            || (key.len() < path.len()
                && leaving_targets.iter().any(|target| scope_utils::is_strictly_under(target, key)))
    };
    let untracked: Vec<&str> = unstaged
        .iter()
        .filter(|change| change.kind == ChangeKind::Untracked && untracked_leaving(&change.path))
        .map(|change| change.path.as_str())
        .collect();

    if let Some(first) = untracked.first() {
        let blocker = named(first);
        let held: Vec<&str> =
            untracked.iter().copied().filter(|path| named(path) == blocker).collect();
        return Err(scope_utils::narrow_unclean_refusal(
            &blocker,
            &format!("untracked file(s) ({})", held.join(", ")),
        ));
    }

    Ok(())
}

/// The first directory at or below `dir` holding an entry whose name some file system opens as a
/// metadata folder: the root of another working tree, which removing `dir` would destroy. Read from
/// the disk alone, never through the ignore rules, which can hide it from every change walk, and
/// without following a symlink, which removing `dir` would only unlink.
///
/// # Arguments
/// * `dir` - The directory, relative to the checkout root.
///
/// # Returns
/// * `Ok(Some(holder))` - The directory holding such an entry, `/`-separated.
/// * `Ok(None)`         - If there is none, or `dir` does not exist.
/// * `Err(String)`      - If a directory could not be read.
fn find_nested_working_tree(dir: &Path) -> Result<Option<String>, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(format!("Error while reading \"{}\": {}", dir.to_string_lossy(), e)),
    };
    let mut subdirectories = Vec::new();

    for entry in entries {
        let entry = entry
            .map_err(|e| format!("Error while reading \"{}\": {}", dir.to_string_lossy(), e))?;

        if office_utils::is_metadata_folder_name(&entry.file_name().to_string_lossy()) {
            return Ok(Some(dir.to_string_lossy().replace('\\', "/")));
        }

        let file_type = entry.file_type().map_err(|e| {
            format!("Error while reading \"{}\": {}", entry.path().to_string_lossy(), e)
        })?;

        if file_type.is_dir() {
            subdirectories.push(entry.path());
        }
    }

    for subdirectory in subdirectories {
        if let Some(holder) = find_nested_working_tree(&subdirectory)? {
            return Ok(Some(holder));
        }
    }

    Ok(None)
}

/// Remove a subtree's working files (relative to the checkout root the process entered). A
/// subtree already gone is the desired outcome.
fn remove_working_subtree(prefix: &str) -> Result<(), String> {
    match forklift_core::util::file_utils::remove_dir_all(prefix) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Error while de-materializing \"{}\": {}", prefix, e)),
    }
}

/// Remove a leaving member from the working tree (relative to the checkout root the process
/// entered): its file, or the whole folder when a folder has its name, which is in scope whole. A
/// member already gone is the desired outcome.
fn remove_working_path(path: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => remove_working_subtree(path),
        Ok(metadata) => {
            forklift_core::util::file_utils::remove_entry_unfollowed(path, metadata.file_type())
                .map_err(|e| format!("Error while de-materializing \"{}\": {}", path, e))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Error while de-materializing \"{}\": {}", path, e)),
    }
}

/// The result of a narrow: the paths dropped and the scope that remains.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct ScopeNarrowReport {
    /// The in-scope prefixes dropped from this checkout.
    dropped: Vec<String>,

    /// This checkout's scope after the narrow.
    scope: Vec<String>,
}

impl CommandOutput for ScopeNarrowReport {
    fn render_human(&self) {
        println!(
            "Narrowed away {}; those files are de-materialized. Checkout scope now: {}.",
            self.dropped.join(", "),
            self.scope.join(", ")
        );
        println!("Nothing was freed in the object store — the content is still reachable history.");
    }
}

/// The `--json` `data` schema(s) this command can emit (see `docs/generated/json-schemas.md`).
#[cfg(feature = "docgen")]
pub(crate) fn __docgen_schemas() -> Vec<crate::docgen::OutputSchema> {
    vec![crate::docgen::OutputSchema::of::<ScopeNarrowReport>()]
}
