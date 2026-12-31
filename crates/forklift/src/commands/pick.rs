use crate::commands::consolidate;
use crate::commands::merge_abort;
use crate::output::{self, CommandOutput};
use forklift_core::util::cherry_pick_utils::{self, CherryPickState};
use forklift_core::util::operation_utils::OperationKind;
use forklift_core::util::{
    file_utils, load_guard_utils, merge_utils, object_utils, office_utils, operation_utils,
    pallet_utils, stack_utils,
};
use serde::Serialize;

/// Handle the pick command (§9.1 #8): apply a parcel's diff onto the current pallet
/// as a new, author-preserving, freshly-signed parcel.
///
/// The source parcel's change — its diff against its first parent — is three-way merged
/// onto the current head (the same machinery `consolidate` uses). A clean pick is stacked
/// immediately as a single-parent parcel that preserves the source's authors and records
/// this operator as the stacker; a conflicting pick leaves markers and a cherry-pick state,
/// and the next `stack` completes it. Cherry-pick only *adds* — no rewrite, no force-push.
///
/// # Arguments
/// * `revision` - The parcel to cherry-pick (a pallet name, or a parcel hash / prefix).
/// * `message`  - An optional message for the new parcel (default: the source's message).
///
/// # Returns
/// * `Ok(())`      - If the pick applied, or left conflicts to resolve.
/// * `Err(String)` - If there is nothing to pick, the warehouse is dirty, or an operation
///                   failed.
pub async fn handle_command(revision: &str, message: Option<String>) -> Result<(), String> {
    // The cheapest possible pre-check runs first, exactly like `stack_utils::stack_parcel`'s and
    // `park::park_changes`'s identical guard: a pick applies a merge into the working inventory
    // below and durably commits the result as a new parcel — and, before that, records its own
    // in-progress state (`.forklift/cherry-pick`) — so it must refuse before any of that happens
    // while a load that started but never finished cleanly is still recorded
    // (`load_guard_utils`).
    load_guard_utils::check_no_incomplete_load()?;
    stack_utils::refuse_blank_description(message.as_deref())?;

    // A pick applies a diff (the merge machinery) into the working directory, which could
    // touch out-of-scope paths a scoped bay never materialized, so it refuses here.
    crate::commands::scope::refuse_in_scoped_bay("pick", "Run it from a full bay.")?;

    let position = pallet_utils::read_position()?;
    let current = position.pallet.clone();

    // A pick materializes into the working directory, so it cannot start on top of an
    // in-progress consolidation or another in-progress pick.
    if merge_utils::read_consolidation_state()?.is_some() {
        return Err(format!(
            "A consolidation is in progress. Complete it (resolve, \"forklift load\", \"forklift stack\") or \
                abort it (\"{}\") before picking.",
            merge_abort::ABORT_COMMAND
        ));
    }

    if cherry_pick_utils::read_state()?.is_some() {
        return Err(format!(
            "A pick is already in progress. Resolve its conflicts and \"forklift stack\", or \"{}\" to \
            abort it.",
            merge_abort::ABORT_COMMAND
        ));
    }

    // The pick is applied onto the tree this bay holds, and moves the pallet from there.
    position.require_current("picked")?;

    let our_head = position.base.clone().ok_or(format!(
        "Pallet \"{}\" has nothing stacked yet; pick applies a change onto existing history.",
        current
    ))?;

    let source = pallet_utils::resolve_revision(revision)?;
    let source_parcel = object_utils::load_parcel(&source)?;
    let short = source[..source.len().min(12)].to_string();

    // A hand-made ref could point at an office or other meta parcel; its tracked-metadata
    // namespace must never be cherry-picked onto a working pallet.
    office_utils::ensure_not_metadata_tree(&source_parcel.tree_hash)?;

    if source == our_head || merge_utils::is_ancestor(&source, &our_head)? {
        return Err(format!(
            "Parcel {} is already in the history of \"{}\"; there is nothing to pick.",
            short, current
        ));
    }

    let our_tree = object_utils::load_parcel(&our_head)?.tree_hash;

    // The pick materializes the merged result, so the warehouse must be clean first. Anchored
    // before the check, so a file edited after it is never trusted.
    let anchor = file_utils::take_stat_anchor()?;

    consolidate::ensure_warehouse_is_clean(
        Some(&our_tree),
        "a pick",
        &format!("forklift pick {}", revision),
    )
    .await?;

    // The pick's base is the source's first-parent tree (its "before"); an empty tree for a
    // root parcel, so every file it introduces is new relative to nothing.
    let base_tree = match source_parcel.parents.first() {
        Some(parent) => object_utils::load_parcel(parent)?.tree_hash,
        None => object_utils::empty_tree_hash()?,
    };
    let theirs_tree = source_parcel.tree_hash.clone();

    if base_tree == theirs_tree {
        return Err(format!("Parcel {} makes no changes; there is nothing to pick.", short));
    }

    let source_label = conflict_label(&source);

    // A cherry-pick refuses in a scoped bay (above), so the merge always runs at full scope —
    // every path is in scope and materialized, exactly today's behavior.
    let scope = forklift_core::util::scope_utils::PathScope::full();
    let mut actions = merge_utils::compute_merge_actions(
        &base_tree,
        &our_tree,
        &theirs_tree,
        &current,
        &source_label,
        &scope,
    )?;

    // Every change the source made is already present here: an empty pick.
    if actions.is_empty() {
        return Err(format!(
            "The changes in {} are already present in \"{}\"; there is nothing to pick.",
            short, current
        ));
    }

    consolidate::keep_aliased_files(&mut actions, &our_tree, &scope)?;
    let ledger = consolidate::ensure_no_untracked_collisions(&actions, &source_label)?;
    consolidate::ensure_actions_present(&actions)?;
    consolidate::refuse_redacted_actions(
        &actions,
        &theirs_tree,
        &format!("pick {}", short),
        |path| format!("make the change by hand without \"{}\" instead of picking {}", path, short),
    )?;

    // The completing parcel's message: the -m override, else the source's own message. A source
    // with none (a git commit imported with an empty message, say) needs -m, asked for before the
    // pick applies anything, since the stack completing it would refuse.
    let description = message.or_else(|| source_parcel.description.clone());
    if stack_utils::is_blank(description.as_deref()) {
        return Err(format!(
            "Nothing was picked: {} has no description to carry over. Pick it with one: \
            \"forklift pick {} -m <description>\".",
            short, short
        ));
    }

    consolidate::raise_merge_marker(
        OperationKind::CherryPick,
        &current,
        &our_head,
        &our_tree,
        &theirs_tree,
    )?;

    let mut conflicts = consolidate::apply_merge_actions(&ledger, &actions)?;

    // Record the pick so `stack` completes it single-parent, preserving the source's
    // authors — whether it completes now (clean) or after the user resolves conflicts.
    cherry_pick_utils::write_state(&CherryPickState {
        source: source.clone(),
        our_head: our_head.clone(),
        our_pallet: current.clone(),
        description: description.clone(),
    })?;

    if conflicts.is_empty() {
        #[cfg(test)]
        tests::BEFORE_PICK_STACK.with(|seam| seam.take().map(|seam| seam()));

        let parcel =
            consolidate::stack_completion(description, &our_head, &our_tree, anchor).await?;

        output::emit(&Picked::applied(&source, &current, &parcel));
    } else {
        // The pick state owns the bay from here.
        operation_utils::finish()?;
        conflicts.sort();

        output::emit(&Picked::conflicts(&source, &current, conflicts));
    }

    Ok(())
}

/// What a cherry-pick did. `Conflicts` is the only outcome that leaves work for the operator
/// (resolve, load, stack); `Applied` is complete.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PickOutcome {
    Applied,
    Conflicts,
}

/// The result of a cherry-pick.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct Picked {
    outcome: PickOutcome,

    /// The parcel that was picked.
    source: String,

    /// The pallet the pick applied to (the current one).
    pallet: String,

    /// The new parcel, when the pick completed cleanly.
    #[serde(skip_serializing_if = "Option::is_none")]
    parcel: Option<String>,

    /// The conflicting paths, when the pick did not complete cleanly.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    conflicts: Vec<String>,
}

impl Picked {
    fn applied(source: &str, pallet: &str, parcel: &str) -> Picked {
        Picked {
            outcome: PickOutcome::Applied,
            source: source.to_string(),
            pallet: pallet.to_string(),
            parcel: Some(parcel.to_string()),
            conflicts: Vec::new(),
        }
    }

    fn conflicts(source: &str, pallet: &str, conflicts: Vec<String>) -> Picked {
        Picked {
            outcome: PickOutcome::Conflicts,
            source: source.to_string(),
            pallet: pallet.to_string(),
            parcel: None,
            conflicts,
        }
    }
}

impl CommandOutput for Picked {
    fn render_human(&self) {
        let short = &self.source[..self.source.len().min(12)];

        match self.outcome {
            PickOutcome::Applied => {
                println!(
                    "Cherry-picked {} onto \"{}\": stacked parcel {} (authors preserved).",
                    short,
                    self.pallet,
                    self.parcel.as_deref().unwrap_or(""),
                );
            }
            PickOutcome::Conflicts => {
                println!(
                    "Picking {} onto \"{}\" produced {} conflict(s):",
                    short,
                    self.pallet,
                    self.conflicts.len()
                );

                for path in &self.conflicts {
                    println!("  conflict: {}", path);
                }

                println!(
                    "\nResolve the conflicts, \"forklift load\" the resolved files, then \"forklift stack\" to \
                    complete the pick (or \"{}\" to abort it).",
                    merge_abort::ABORT_COMMAND
                );
            }
        }
    }
}

/// The `--json` `data` schema(s) this command can emit (see `docs/generated/json-schemas.md`).
#[cfg(feature = "docgen")]
pub(crate) fn __docgen_schemas() -> Vec<crate::docgen::OutputSchema> {
    vec![crate::docgen::OutputSchema::of::<Picked>()]
}

/// The label a pick's conflict markers give the picked side. `abort` recomputes the pick's output
/// with it and compares that with the working files, so the two must never differ.
pub(crate) fn conflict_label(source: &str) -> String {
    format!("pick {}", &source[..source.len().min(10)])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{self, Warehouse};
    use forklift_core::util::stocktake_utils;

    thread_local! {
        /// Runs once just before a clean pick's parcel is stacked.
        pub(super) static BEFORE_PICK_STACK: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
            std::cell::Cell::new(None);
    }

    #[test]
    fn a_clean_pick_whose_pallet_moved_meanwhile_is_refused_and_rolled_back() {
        let warehouse = Warehouse::with_working_tree("cherry-pick-moved");
        test_support::configure_operator();

        let base = test_support::store_parcel(
            &test_support::store_files(&[("a.txt", b"base\n"), ("b.txt", b"base\n")]),
            &[],
        );
        let our_tree = test_support::store_files(&[("a.txt", b"ours\n"), ("b.txt", b"base\n")]);
        let our_head = test_support::store_parcel(&our_tree, &[&base]);
        let source = test_support::store_parcel(
            &test_support::store_files(&[("a.txt", b"base\n"), ("b.txt", b"picked\n")]),
            &[&base],
        );
        let elsewhere = test_support::store_parcel(
            &test_support::store_tree("a.txt", b"elsewhere\n"),
            &[&our_head],
        );

        pallet_utils::update_pallet_head(
            "main",
            None,
            &our_head,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        pallet_utils::write_position(&pallet_utils::BayPosition::new(
            "main",
            Some(our_head.clone()),
        ))
        .unwrap();
        test_support::check_out(&our_tree);

        // Another bay stacks on "main" after the pick was applied, before its parcel is stacked.
        let moved_to = elsewhere.clone();
        BEFORE_PICK_STACK.with(|seam| {
            seam.set(Some(Box::new(move || {
                pallet_utils::update_pallet_head(
                    "main",
                    Some(&our_head),
                    &moved_to,
                    &pallet_utils::RefPreconditions::NONE,
                )
                .unwrap();
            })))
        });

        let error = test_support::block_on(handle_command(&source, None))
            .expect_err("a pick over a moved pallet must be refused");
        assert!(error.contains("moved") && error.contains("Nothing was changed"), "{}", error);

        assert_eq!(
            pallet_utils::get_pallet_head("main").unwrap(),
            Some(elsewhere),
            "the other bay's parcel must stay the head"
        );
        assert!(
            test_support::file_holds(&warehouse.root, "b.txt", b"base\n"),
            "the working tree must be back at the head this pick started from"
        );

        let staged =
            test_support::block_on(stocktake_utils::collect_staged_changes(Some(&our_tree)))
                .unwrap();
        assert!(
            staged.is_empty(),
            "the inventory must be back at our tree: staged {:?}",
            staged.len()
        );
        assert!(cherry_pick_utils::read_state().unwrap().is_none(), "no pick may stay in progress");
    }
}
