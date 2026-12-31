use crate::output::{self, CommandOutput};
use forklift_core::util::stocktake_utils::{Change, ChangeKind};
use forklift_core::util::{merge_utils, object_utils, pallet_utils, stocktake_utils};
use serde::Serialize;

/// Handle the stocktake command (git's "status"): report the current pallet, the staged
/// changes (inventory vs pallet head — what the next `stack` records) and the unstaged
/// changes (working directory vs inventory — what a `load` would stage).
///
/// # Arguments
/// * `summary` - Report only the counts, not the per-path changes (token-cheap).
///
/// # Returns
/// * `Ok(())`      - If the stocktake completed successfully.
/// * `Err(String)` - If there was an error while handling the command.
pub async fn handle_command(summary: bool) -> Result<(), String> {
    // The tree this bay holds: its base, not the pallet's ref, which another bay can move.
    let position = pallet_utils::read_position()?;
    let pallet = position.pallet.clone();
    let head = position.base.clone();

    let consolidation = merge_utils::read_consolidation_state()?.map(|state| state.their_pallet);

    // The two comparisons read disjoint sources (pallet head vs working directory) against the
    // same inventory, so they overlap: the unstaged walk's tasks fan out over the runtime's
    // workers while this task opens the pack for the head parcel and walks the staged side. Both
    // run to completion even when one fails: dropping a walk mid-flight would abort its executor
    // without the drain it relies on. The staged error wins, as it did when they ran in turn, so
    // the message never depends on scheduling.
    let staged = async {
        let head_tree_hash = match &head {
            Some(hash) => Some(object_utils::load_parcel(hash)?.tree_hash),
            None => None,
        };

        stocktake_utils::collect_staged_changes(head_tree_hash.as_deref()).await
    };
    let (unstaged, staged) = tokio::join!(stocktake_utils::collect_unstaged_changes(), staged);
    let (staged, unstaged) = (staged?, unstaged?);

    // A file not checked out because its content is unavailable is no change to stage; it is
    // reported apart.
    let (unavailable, unstaged): (Vec<Change>, Vec<Change>) =
        unstaged.into_iter().partition(|change| change.kind == ChangeKind::Unavailable);
    let unavailable: Vec<String> = unavailable.into_iter().map(|change| change.path).collect();

    // Another bay or process may have moved the pallet past the tree this bay holds.
    let moved_to = position.head()?.filter(|moved| head.as_ref() != Some(moved));

    let report = StocktakeReport {
        pallet,
        head,
        moved_to,
        consolidation_in_progress: consolidation,
        staged_count: staged.len(),
        unstaged_count: unstaged.len(),
        unavailable_count: unavailable.len(),
        // `--summary` keeps the counts and drops the per-path lists — the token-cheap
        // overview an agent asks for before deciding whether to pull the full report.
        staged: if summary { Vec::new() } else { staged },
        unstaged: if summary { Vec::new() } else { unstaged },
        unavailable: if summary { Vec::new() } else { unavailable },
        summary,
    };

    output::emit(&report);

    Ok(())
}

/// The stocktake report: the current pallet's state plus the staged and unstaged
/// changes (counts always; per-path lists unless `--summary`).
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct StocktakeReport {
    /// The current pallet.
    pallet: String,

    /// The parcel this bay's files stand on, which staged changes are measured against: the
    /// pallet's head unless the pallet moved since; `null` when it is unborn.
    head: Option<String>,

    /// The pallet's head, when another bay or process moved the pallet past `head` since this
    /// bay's files were materialized. `shift <pallet>` catches up.
    #[serde(skip_serializing_if = "Option::is_none")]
    moved_to: Option<String>,

    /// The pallet being consolidated in, when a merge is in progress.
    #[serde(skip_serializing_if = "Option::is_none")]
    consolidation_in_progress: Option<String>,

    /// How many changes are staged (inventory vs `head`).
    staged_count: usize,

    /// How many changes are unstaged (working directory vs inventory).
    unstaged_count: usize,

    /// The staged changes (empty under `--summary`).
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    staged: Vec<Change>,

    /// The unstaged changes (empty under `--summary`).
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    unstaged: Vec<Change>,

    /// How many files the head names are not checked out because the remote's host withholds
    /// their content and this warehouse lacks it (omitted when `0`). They are no change: the next
    /// parcel still names them, and only `forklift remove` stages their removal.
    #[serde(skip_serializing_if = "is_zero")]
    unavailable_count: usize,

    /// The paths of those files (empty under `--summary`).
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    unavailable: Vec<String>,

    /// Whether this is a counts-only report.
    summary: bool,
}

impl CommandOutput for StocktakeReport {
    fn render_human(&self) {
        match &self.head {
            Some(hash) => println!("On pallet \"{}\" (head {})", self.pallet, hash),
            None => println!("On pallet \"{}\" (unborn — nothing stacked yet)", self.pallet),
        }

        if let Some(moved_to) = &self.moved_to {
            println!(
                "The pallet has moved on to parcel {} since this bay's files were materialized; \
                \"forklift shift {}\" catches up.",
                moved_to, self.pallet
            );
        }

        if let Some(their_pallet) = &self.consolidation_in_progress {
            println!(
                "A consolidation with pallet \"{}\" is in progress; \"forklift stack\" completes it, and \
                \"forklift abort\" abandons it.",
                their_pallet
            );
        }

        if self.summary {
            println!();
            println!("{} staged, {} not loaded.", self.staged_count, self.unstaged_count);

            if self.unavailable_count > 0 {
                println!(
                    "{} file(s) not checked out: the remote's host withholds their content.",
                    self.unavailable_count
                );
            }

            return;
        }

        println!();

        if self.staged_count == 0 {
            println!("The inventory matches the pallet head; nothing is staged.");
        } else {
            println!("Staged changes (will be recorded by \"forklift stack\"):");
            print_changes(&self.staged);
        }

        println!();

        if self.unstaged_count == 0 {
            println!("The working directory matches the inventory.");
        } else {
            println!("Changes not in the inventory (use \"forklift load\" to stage them):");
            print_changes(&self.unstaged);
        }

        if !self.unavailable.is_empty() {
            println!();
            println!(
                "Not checked out: the remote's host withholds their content and this warehouse lacks it. \
                They stay in the next parcel; \"forklift remove\" stages their removal:"
            );

            for path in &self.unavailable {
                println!("  {}", path);
            }
        }
    }
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

/// The `--json` `data` schema(s) this command can emit (see `docs/generated/json-schemas.md`).
#[cfg(feature = "docgen")]
pub(crate) fn __docgen_schemas() -> Vec<crate::docgen::OutputSchema> {
    vec![crate::docgen::OutputSchema::of::<StocktakeReport>()]
}

/// Print a list of changes, one per line, with aligned change kinds.
///
/// # Arguments
/// * `changes` - The changes to print.
fn print_changes(changes: &[Change]) {
    for change in changes {
        match &change.moved_from {
            Some(from) => {
                println!("  {:<10} {} -> {}", format!("{}:", change.kind), from, change.path)
            }
            None => println!("  {:<10} {}", format!("{}:", change.kind), change.path),
        }
    }
}
