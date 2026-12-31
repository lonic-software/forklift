use crate::commands::{consolidate, merge_abort};
use crate::output::{self, CommandOutput};
use forklift_core::util::operation_utils::{Operation, OperationKind};
use forklift_core::util::{
    alias_utils, cherry_pick_utils, file_utils, inventory_utils, journal_utils, merge_utils,
    object_utils, operation_utils, pallet_utils, shift_utils, stocktake_utils,
};
use serde::Serialize;

/// Handle the shift command (git's "checkout"): materialize the head tree of the target
/// pallet in the working directory, repopulate the inventory from it (the inventory's
/// "repopulate on shift" behavior), and make the target the current pallet.
///
/// Shifting refuses to run when there are staged or unstaged changes (they would be
/// overwritten), or while a consolidation or cherry-pick is in progress. Untracked files are
/// tolerated, unless the target wants to write one of their paths.
///
/// Shifting to the current pallet catches up with it instead (see [`catch_up`]).
///
/// # Arguments
/// * `target` - The name of the pallet to shift to.
///
/// # Returns
/// * `Ok(())`      - If the shift completed successfully.
/// * `Err(String)` - If there was an error while handling the command.
pub async fn handle_command(target: &str) -> Result<(), String> {
    let position = pallet_utils::read_position()?;

    if target == position.pallet {
        // Catching up is not journaled: it moves no ref, and undoing it could only put back a base
        // the pallet has already moved past.
        forklift_core::util::journal_utils::not_journaled();
        output::emit(&catch_up(position).await?);
        return Ok(());
    }

    let head = shift_to(target, &format!("forklift shift {}", target)).await?;

    output::emit(&Shifted { pallet: target.to_string(), head });

    Ok(())
}

/// The pallet a `shift` moved to and its head.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub struct Shifted {
    pub pallet: String,
    pub head: String,
}

impl CommandOutput for Shifted {
    fn render_human(&self) {
        println!("Shifted to pallet \"{}\" (head {}).", self.pallet, self.head);
    }
}

/// How a bay caught up with its pallet (see [`catch_up`]).
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize, Debug, PartialEq)]
pub struct CaughtUp {
    pub pallet: String,

    /// The parcel the bay's files stood on before (empty for an unborn pallet).
    pub from: String,

    /// The pallet's head, which the bay now stands on (empty for an unborn pallet).
    pub head: String,

    /// Whether the working directory and inventory were moved to the head's tree. False when the
    /// bay already stood on the head, or its files already matched the head's tree.
    pub moved_files: bool,
}

impl CommandOutput for CaughtUp {
    fn render_human(&self) {
        if self.from == self.head {
            println!("Already at the head of pallet \"{}\" (parcel {}).", self.pallet, self.head);
        } else if self.moved_files {
            println!(
                "Caught up with pallet \"{}\": moved the files from parcel {} to its head, {}.",
                self.pallet, self.from, self.head
            );
        } else {
            println!(
                "Caught up with pallet \"{}\" (head {}): the files already matched it.",
                self.pallet, self.head
            );
        }
    }
}

/// Catch the bay up with its own pallet, which another bay or process may have moved since the
/// bay's files were last materialized. Refused while a consolidation or cherry-pick is in progress,
/// since it was built on the base this would move. Then, by what the files hold:
///
/// * the base is the head: nothing to do;
/// * clean against the base: the files move from the base's tree to the head's, as a shift does —
///   a general tree move, since another bay's undo can leave the head behind or beside the base;
/// * clean against the head (a stack or undo interrupted between its writes, or files that already
///   reached the head another way): only the position is written, and no file is touched;
/// * neither: refused, naming the park route, which keeps changes that do not overlap the
///   pallet's new parcels.
///
/// Never journaled: it moves no ref, and undoing it could only put back a base the pallet has
/// moved past.
pub async fn catch_up(position: pallet_utils::BayPosition) -> Result<CaughtUp, String> {
    refuse_mid_merge("catching up")?;

    let pallet = position.pallet.clone();
    let head = position.head()?;
    let caught_up = |moved_files: bool| CaughtUp {
        pallet: pallet.clone(),
        from: position.base.clone().unwrap_or_default(),
        head: head.clone().unwrap_or_default(),
        moved_files,
    };

    if head == position.base {
        return Ok(caught_up(false));
    }

    let Some(head_hash) = &head else {
        return Err(format!(
            "Pallet \"{}\" has no head, but this bay's files stand on parcel {}. Nothing was changed.",
            pallet,
            position.base.as_deref().unwrap_or_default()
        ));
    };

    let base_tree = match &position.base {
        Some(base) => Some(object_utils::load_parcel(base)?.tree_hash),
        None => None,
    };
    let head_tree = object_utils::load_parcel(head_hash)?.tree_hash;

    // Anchored before the cleanliness check, so a file edited after it is never trusted.
    let anchor = file_utils::take_stat_anchor()?;

    // Unstaged changes rule out both arms below, whichever tree they are measured against.
    let unstaged = has_unstaged_changes().await?;

    if !unstaged && !has_staged_changes(base_tree.as_deref()).await? {
        move_files(
            base_tree.as_deref(),
            &head_tree,
            &format!("Catching up with \"{}\"", pallet),
            anchor,
            &pallet_utils::BayPosition::new(&pallet, head.clone()),
        )?;

        return Ok(caught_up(true));
    }

    if !unstaged && !has_staged_changes(Some(&head_tree)).await? {
        pallet_utils::write_position(&pallet_utils::BayPosition::new(&pallet, head.clone()))?;

        return Ok(caught_up(false));
    }

    Err(format!(
        "This bay has local changes, and pallet \"{}\" moved since its files were materialized \
        (from parcel {} to {}), so catching up would overwrite them. Nothing was changed. Park \
        them (\"forklift park\"), run \"forklift shift {}\" again, then \"forklift park pop\". That \
        brings back only changes to paths the pallet's new parcels left alone; for changes that \
        overlap them, create a new pallet here, stack them on it, and consolidate the two.",
        pallet,
        position.base.as_deref().unwrap_or("none"),
        head_hash,
        pallet
    ))
}

/// Whether a consolidation or a pick is in progress in this bay.
pub(crate) fn merge_in_progress() -> Result<bool, String> {
    Ok(merge_utils::read_consolidation_state()?.is_some()
        || cherry_pick_utils::read_state()?.is_some())
}

/// Refuse a switch of the current pallet while a consolidation or cherry-pick is in progress: it
/// is completed on the pallet it started on (`stack` refuses it anywhere else). Also refused, as
/// `undo_unfinished`, while an undo that is putting such a merge back has stopped before the merge
/// state: the bay then holds the merge's output with no merge recorded, and moved elsewhere, the
/// undo could no longer resume.
///
/// # Arguments
/// * `doing` - The switch, as a gerund for the message (e.g. "shifting").
pub(crate) fn refuse_mid_merge(doing: &str) -> Result<(), String> {
    if merge_utils::read_consolidation_state()?.is_some() {
        return Err(format!(
            "A consolidation is in progress. Complete it (resolve, \"forklift load\", \"forklift stack\") or abort it \
            (\"{}\") before {}.",
            merge_abort::ABORT_COMMAND,
            doing
        ));
    }

    if cherry_pick_utils::read_state()?.is_some() {
        return Err(format!(
            "A pick is in progress. Resolve its conflicts and \"forklift stack\", or \"{}\" to abort it, \
            before {}.",
            merge_abort::ABORT_COMMAND,
            doing
        ));
    }

    journal_utils::refuse_over_an_unfinished_undo("The bay was not moved.")?;

    Ok(())
}

/// Shift to the given pallet: clean-check, materialize its head tree, repopulate the
/// inventory, and make it the current pallet. Also used by `pallet create` when a new pallet
/// is created at a parcel other than the current head, and by `undo` to reverse a shift.
///
/// # Arguments
/// * `target` - The name of the pallet to shift to. Must exist (have a ref file).
/// * `command` - The caller's own command, which a dirty refusal names to run after parking.
///
/// # Returns
/// * `Ok(String)`  - The head parcel of the pallet shifted to (so callers can report
///   it; this function never prints — the caller owns presentation).
/// * `Err(String)` - If the pallet does not exist, the warehouse is dirty, or an
///   operation failed.
pub async fn shift_to(target: &str, command: &str) -> Result<String, String> {
    pallet_utils::validate_pallet_name(target)?;

    refuse_mid_merge("shifting")?;

    let Some(target_head) = pallet_utils::get_pallet_head(target)? else {
        return Err(
            pallet_utils::pallet_not_found_refusal(&pallet_utils::PalletRef::user(target)).into()
        );
    };

    // The files move from the tree this bay holds, its base, whatever the pallet's ref says now.
    let current_head = pallet_utils::read_position()?.base;

    let current_tree_hash = match &current_head {
        Some(hash) => Some(object_utils::load_parcel(hash)?.tree_hash),
        None => None,
    };
    let target_tree_hash = object_utils::load_parcel(&target_head)?.tree_hash;

    // Anchored before the cleanliness check, so a file edited after it is never trusted.
    let anchor = file_utils::take_stat_anchor()?;

    consolidate::ensure_warehouse_is_clean(current_tree_hash.as_deref(), "shifting", command)
        .await?;

    shift_utils::refuse_unmaterializable_pallet(
        target,
        current_tree_hash.as_deref(),
        &target_tree_hash,
    )?;

    move_files(
        current_tree_hash.as_deref(),
        &target_tree_hash,
        &format!("Shifting to \"{}\"", target),
        anchor,
        &pallet_utils::BayPosition::new(target, Some(target_head.clone())),
    )?;

    Ok(target_head)
}

/// Move a clean bay's files from `from_tree` (`None` for the empty tree) to `to_tree`, and record
/// `position` once they stand there. `doing` opens a collision refusal; `anchor` was taken before
/// the caller's cleanliness check.
fn move_files(
    from_tree: Option<&str>,
    to_tree: &str,
    doing: &str,
    anchor: file_utils::StatAnchor,
    position: &pallet_utils::BayPosition,
) -> Result<(), String> {
    let (ops, removed_dirs) = shift_utils::diff_trees(from_tree, to_tree)?;

    // New files must never overwrite untracked content, nor land on another entry through a
    // case alias. This is checked up front, before anything is touched, so a conflict aborts
    // the move with the warehouse unchanged.
    alias_utils::refuse_collisions(doing, &shift_utils::collect_collisions(&ops, &removed_dirs)?)?;
    shift_utils::ensure_writes_present(&ops)?;

    // Raised before the first file moves and finished only once the position records the target:
    // a crash anywhere between leaves files and staging at the target under a position still on
    // the source, which nothing may commit.
    let mut operation = Operation::new(
        OperationKind::Shift,
        pallet_utils::read_position()?,
        from_tree.map(str::to_string),
        position.clone(),
    );
    operation.target_tree = Some(to_tree.to_string());
    operation_utils::raise(&operation)?;

    shift_utils::apply_ops(&ops, &removed_dirs)?;

    // Repopulate the staging area from the target tree ("repopulate on shift"): entries
    // carry the just-materialized files' stat data and the hashes from the tree, so the
    // whole warehouse is "clean" without reading a single file back.
    let shards = shift_utils::build_inventories_for_tree(
        to_tree,
        shift_utils::TreeProvenance::Written(anchor),
    )?
    .shards;
    inventory_utils::replace_all_inventories(&shards)?;

    #[cfg(test)]
    tests::BEFORE_SHIFT_POSITION_WRITE.with(|seam| seam.take().map(|seam| seam())).transpose()?;

    pallet_utils::write_position(position)?;
    operation_utils::finish()
}

/// Whether the bay has staged changes against `tree_hash` (`None` for the empty tree) or unstaged
/// ones (untracked files do not count).
pub(crate) async fn has_local_changes(tree_hash: Option<&str>) -> Result<bool, String> {
    let (staged, unstaged) =
        tokio::try_join!(has_staged_changes(tree_hash), has_unstaged_changes())?;

    Ok(staged || unstaged)
}

/// Whether the bay has staged changes against `tree_hash` (`None` for the empty tree).
async fn has_staged_changes(tree_hash: Option<&str>) -> Result<bool, String> {
    Ok(!stocktake_utils::collect_staged_changes(tree_hash).await?.is_empty())
}

/// Whether the bay has unstaged changes; untracked files do not count. The ignore file is not
/// read, so a refused one does not stop a bay from leaving the revision that holds it.
async fn has_unstaged_changes() -> Result<bool, String> {
    stocktake_utils::has_unstaged_tracked_changes().await
}

/// The `--json` `data` schema(s) this command can emit (see `docs/generated/json-schemas.md`).
#[cfg(feature = "docgen")]
pub(crate) fn __docgen_schemas() -> Vec<crate::docgen::OutputSchema> {
    vec![
        crate::docgen::OutputSchema::of::<Shifted>(),
        crate::docgen::OutputSchema::of::<CaughtUp>(),
    ]
}

#[cfg(test)]
mod tests {
    /// A step a test arms, whose error stands for a crash.
    type CrashSeam = std::cell::Cell<Option<Box<dyn FnOnce() -> Result<(), String>>>>;

    thread_local! {
        /// Runs once after a shift rewrote staging, before it records its position: an error
        /// stands for a crash there.
        pub(crate) static BEFORE_SHIFT_POSITION_WRITE: CrashSeam = CrashSeam::new(None);
    }

    use super::*;
    use crate::test_support::{self, Warehouse};
    use forklift_core::util::operation_utils::RecoveryOutcome;

    /// "main" at a tree of a.txt and b.txt, checked out; "feature" at another. Returns the
    /// feature's head and tree.
    fn main_checked_out_beside_feature() -> (String, String) {
        test_support::configure_operator();

        let main_tree = test_support::store_files(&[("a.txt", b"one\n"), ("b.txt", b"two\n")]);
        let main_head = test_support::store_parcel(&main_tree, &[]);
        let feature_tree =
            test_support::store_files(&[("a.txt", b"one\n"), ("b.txt", b"feature\n")]);
        let feature_head = test_support::store_parcel(&feature_tree, &[&main_head]);

        pallet_utils::update_pallet_head(
            "main",
            None,
            &main_head,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        pallet_utils::update_pallet_head(
            "feature",
            None,
            &feature_head,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        pallet_utils::write_position(&pallet_utils::BayPosition::new("main", Some(main_head)))
            .unwrap();
        test_support::check_out(&main_tree);

        (feature_head, feature_tree)
    }

    /// Shift to "feature" and crash after staging is rewritten, before the position is recorded;
    /// then stand in for the next process.
    fn crash_a_shift_before_its_position_write() {
        BEFORE_SHIFT_POSITION_WRITE
            .with(|seam| seam.set(Some(Box::new(|| Err("crashed".to_string())))));
        let error = test_support::block_on(handle_command("feature"))
            .expect_err("the seam crashes the shift");
        assert_eq!(error, "crashed");
        operation_utils::forget_raised_for_tests();
    }

    async fn assert_bay_clean_at(tree: &str) {
        let staged = stocktake_utils::collect_staged_changes(Some(tree)).await.unwrap();
        let unstaged = stocktake_utils::collect_unstaged_changes().await.unwrap();
        assert!(
            staged.is_empty() && unstaged.is_empty(),
            "the bay must be clean at the tree: staged {:?}, unstaged {:?}",
            staged.iter().map(|change| &change.path).collect::<Vec<_>>(),
            unstaged.iter().map(|change| &change.path).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_rewrite_killed_after_the_shard_store_went_cannot_be_stacked_and_heal_recovers_it() {
        let warehouse = Warehouse::with_working_tree("shift-shape-five");
        let (feature_head, feature_tree) = main_checked_out_beside_feature();
        let main_head = pallet_utils::get_pallet_head("main").unwrap();

        crash_a_shift_before_its_position_write();

        // The state a kill inside the rewrite leaves: the shard store removed, its metadata kept,
        // so every registered key reads as empty.
        file_utils::remove_dir_all(file_utils::get_inventory_store_root().unwrap()).unwrap();

        // And a kill part-way through the writes before it: b.txt never reached the target.
        std::fs::write(warehouse.root.join("b.txt"), b"two\n").unwrap();

        let error = test_support::block_on(crate::commands::stack::handle_command(Some(
            "after crash".to_string(),
        )))
        .expect_err("a stack over an interrupted rewrite must be refused");
        assert!(error.contains("forklift heal"), "{}", error);
        assert_eq!(
            pallet_utils::get_pallet_head("main").unwrap(),
            main_head,
            "nothing may be stacked"
        );

        let recovery = operation_utils::recover().unwrap().expect("a marker stands");
        assert_eq!(
            (recovery.operation, recovery.outcome),
            (OperationKind::Shift, RecoveryOutcome::RolledForward)
        );
        assert!(recovery.unheld.is_empty(), "{:?}", recovery.unheld);
        assert_eq!(
            recovery.position,
            pallet_utils::BayPosition::new("feature", Some(feature_head))
        );
        assert!(operation_utils::read().unwrap().is_none(), "recovery clears the marker");

        assert!(
            test_support::file_holds(&warehouse.root, "a.txt", b"one\n")
                && test_support::file_holds(&warehouse.root, "b.txt", b"feature\n")
        );
        test_support::block_on(assert_bay_clean_at(&feature_tree));
    }

    #[test]
    fn a_load_over_an_interrupted_shift_leaves_its_marker_and_heal_rolls_it_forward() {
        let _warehouse = Warehouse::with_working_tree("shift-load-keeps-marker");
        let (feature_head, feature_tree) = main_checked_out_beside_feature();

        crash_a_shift_before_its_position_write();

        test_support::block_on(crate::commands::load::handle_command(".")).unwrap();
        assert!(operation_utils::read().unwrap().is_some(), "a load must not clear the marker");

        let error = test_support::block_on(crate::commands::stack::handle_command(Some(
            "after load".to_string(),
        )))
        .expect_err("a stack over an interrupted shift must be refused, load or not");
        assert!(error.contains("forklift heal"), "{}", error);

        let recovery = operation_utils::recover().unwrap().expect("a marker stands");
        assert_eq!(recovery.outcome, RecoveryOutcome::RolledForward);
        assert_eq!(
            pallet_utils::read_position().unwrap(),
            pallet_utils::BayPosition::new("feature", Some(feature_head))
        );
        test_support::block_on(assert_bay_clean_at(&feature_tree));
    }
}
