use crate::events;
use crate::output::{self, CommandOutput};
use forklift_core::error::{CoreError, RefusalCode};
use forklift_core::util::lock_utils::StoreAccessLock;
use forklift_core::util::path_utils::WarehousePath;
use forklift_core::util::prune_utils;
use forklift_core::util::scope_utils::{self, PathScope, ScopeClass};
use forklift_core::util::{bay_utils, journal_utils, tree_utils, unavailable};
use serde::Serialize;

/// Why a prune asks the remote, for a refusal that stops it there.
const ASKS_REMOTE: &str = "\"forklift scope prune\" asks the remote which history it holds, so that it never frees work that \
    exists only here; nothing was changed.";

/// Handle `scope prune` (§7.6): the deliberate, destructive counterpart of `scope narrow`.
/// It narrows the shared warehouse fetch scope by dropping a fetched path, then frees the
/// content under that path from the object store — reclaiming disk a `scope narrow` never could,
/// because a narrowed-away object is still reachable history that reachability-`gc` correctly
/// keeps.
///
/// It is multi-bay-aware: a warehouse can have several checkouts sharing one object store, so
/// it refuses to free a path any checkout still materializes (freeing it would break that
/// checkout the next time it read the now-absent content). It is durable before destructive:
/// the fetch scope is narrowed first, so a partly-finished deletion always leaves the store
/// correct — freed objects read as sealed-but-unfetched, never as missing. Nothing is destroyed
/// on the origin, and nothing is freed that the origin does not hold: it asks the remote for its
/// pallet heads first, and keeps whatever history they do not reach needs under the path — work
/// stacked here and never lifted — then which objects under the path it can serve, and keeps the
/// rest with the folders above them, so everything freed is re-fetchable with `scope fetch`
/// (FORK-251).
///
/// It is also **resumable**: a path already outside the fetch scope — because an earlier prune
/// narrowed it there but was killed before it finished freeing everything — is not refused as
/// "not a fetched path." It is detected and re-derived against the scope as it stands today, so
/// a second call finishes the job (or reports there is nothing left to free) instead of leaving
/// the leftovers stuck forever. A path that was simply never fetched at all lands on the exact
/// same code path and gets the exact same honest answer: nothing to free.
///
/// # Arguments
/// * `paths`   - The fetched path(s) to prune. Each is either a current warehouse fetch-scope
///   prefix (a fresh prune) or already outside it (a resumed one).
/// * `confirm` - Free the content. Without it, a plan that frees anything is shown and refused
///   (`confirmation_required`) with nothing changed; a plan that frees nothing runs.
///
/// # Returns
/// * `Ok(())`      - If the plan was carried out.
/// * `Err(String)` - If the plan frees content and `confirm` was not given, the warehouse is not sparse, a path is a live spine ancestor or a
///   sub-path of what is still fetched, the last fetched path would be dropped, a checkout
///   still materializes the path, another process is using the object store, a pack that cannot be
///   read could stand on what it frees, or the remote cannot be reached or is not trusted.
pub async fn handle_command(paths: Vec<String>, confirm: bool) -> Result<(), String> {
    // Judged once before the remote is asked, so a local refusal (a full warehouse, a path that is
    // not fetched, a checkout that still needs it) is reported as itself rather than masked by a
    // remote that cannot be reached, and again under the hold below, which is what the plan uses.
    let to_reclaim = judge_request(&paths)?.to_reclaim;

    // Tried and let go again: the remote may read for long, so a store in use is refused before it
    // is asked. Taken below for the plan, which a store that became busy meanwhile still refuses.
    drop(StoreAccessLock::try_exclusive()?);

    // The remote is asked next, outside the store hold, so a slow remote never keeps other bays'
    // writers out. A remote ref can move after this read, and the plan cannot see it; the store
    // hold does not reach the remote, so reading under it would leave the same window.
    let history = crate::remote_heads::held_by_remote(ASKS_REMOTE).await?;
    let candidates = {
        let store_access = StoreAccessLock::try_shared()?;
        prune_utils::prune_candidates(&to_reclaim, &journal_utils::removed_heads()?, &store_access)?
    };
    let remote = history.confirm(candidates, ASKS_REMOTE, &events::progress()).await?;

    // Exclusive store access before the judgement the plan uses (FORK-150). The keep-set depends
    // on the fetch scope `judge_request` reads and on every bay's checkout scope, not only
    // on the plan's walk, and the fetch scope is rewritten from that read; so no writer in another
    // bay — a load that dedups against a planned object, an expand widening the fetch scope — may
    // run anywhere between this read and the last deletion. The preview takes it too, so it shows
    // exactly the plan a confirmed run would carry out against the warehouse as it stands now. Never waits: refused while any writer holds
    // the store. `main` takes no shared hold for this command, which would refuse this try.
    let store_access = StoreAccessLock::try_exclusive()?;
    let request = judge_request(&paths)?;

    // A deleted pallet's history is kept for as long as undo can bring the pallet back. Read under
    // the hold, which keeps every delete and undo out until the prune ends: both are mutating
    // commands, which main takes the store hold for shared (`Command::holds_store_access`).
    // The plan reads the head a haul not yet merged proposes under the same hold: every haul
    // write takes it shared.
    let removed_heads = journal_utils::removed_heads()?;
    let plan = prune_utils::plan_prune(
        &request.to_reclaim,
        &request.post_prune,
        &remote,
        &removed_heads,
        &store_access,
    )?;

    // Rule 5: freeing content is destructive, so it needs --confirm. A plan that frees nothing
    // only narrows the fetch scope, which "scope fetch" undoes, so it runs without it.
    if !confirm && !plan.to_free.is_empty() {
        let preview = ScopePruneReport::new(&paths, request, plan, None);

        if !output::is_json() {
            preview.render_human();
        }

        return Err(CoreError::refusal_with_details(
            RefusalCode::ConfirmationRequired,
            format!(
                "Pruning {} would free {} loose object(s); nothing was changed.",
                preview.pruned.join(", "),
                preview.would_free
            ),
            format!(
                "Check what it would free, then run \"{}\" to free it.{}",
                preview.rerun.command,
                preview.rerun.note()
            ),
            serde_json::json!(preview),
        )
        .into());
    }

    // Durable before destructive: narrow the shared fetch scope FIRST (a no-op write when every
    // requested path was already a resume). Once it is narrowed, every scope-aware walk reads
    // the pruned path as out-of-scope, so a crash mid-deletion leaves the store correct — the
    // freed-so-far objects read as sealed-but-unfetched (never as unexpectedly missing), and
    // anything not yet freed is a harmless present-but-out-of-scope extra a later call resumes.
    // The reverse order could leave an in-scope object missing, which is unsafe.
    scope_utils::set_fetch_scope(&request.post_prune)?;

    let stats = prune_utils::free_objects(&plan.to_free, &store_access)?;

    // Under the same hold, drop what the unavailable record lists that is present again, or that
    // nothing names any more when the live walk was whole (`unavailable::prune`). Its
    // error is ignored: the record then only stays larger than it needs to be, and must not fail
    // the prune that already landed.
    let _ = unavailable::prune(&store_access);

    output::emit(&ScopePruneReport::new(&paths, request, plan, Some(stats.freed)));

    Ok(())
}

/// A scope prune request judged against the warehouse as it stands.
struct PruneRequest {
    /// The warehouse fetch scope after the prune.
    post_prune: PathScope,
    /// The path keys to reclaim: the freshly pruned ones, then the resumed ones.
    to_reclaim: Vec<String>,
    /// Whether every requested path was already outside the fetch scope.
    all_resumed: bool,
}

/// Judge the requested paths against the fetch scope and every checkout's scope, refusing as the
/// handler documents: a full warehouse, a path that is not fetched, dropping the last fetched
/// path, or a path a checkout still materializes.
///
/// # Arguments
/// * `paths` - The paths as the user gave them.
///
/// # Returns
/// * `Ok(PruneRequest)` - What the prune would do.
/// * `Err(String)`      - The refusal.
fn judge_request(paths: &[String]) -> Result<PruneRequest, String> {
    let fetch = scope_utils::read_fetch_scope()?;

    if fetch.is_full() {
        return Err(
            "This warehouse holds the full tree; there is nothing to prune. \"forklift scope prune\" \
            reclaims disk from a sparse warehouse — one cloned with \"--only\", or widened \
            with \"forklift scope fetch\" — by forgetting a fetched path.".to_string()
        );
    }

    // Each path is either one of the warehouse's current fetch-scope prefixes (a fresh prune:
    // it is dropped from `keep` and the fetch scope narrows this call) or already outside the
    // fetch scope entirely (a resume: nothing to narrow, but there may be leftovers to free from
    // an earlier, interrupted run — see the function doc). A path that is merely a sub-path or a
    // still-needed spine ancestor of a live prefix classifies InScope/Spine, not OutOfScope, so
    // it is refused rather than silently reinterpreted as either case.
    let mut keep: Vec<String> = fetch.prefixes().to_vec();
    let mut freshly_pruned: Vec<String> = Vec::new();
    let mut resumed: Vec<String> = Vec::new();

    for raw in paths {
        let key = WarehousePath::from_user_input(raw)?.as_key().to_string();

        match keep.iter().position(|prefix| *prefix == key) {
            Some(pos) => {
                keep.remove(pos);
                freshly_pruned.push(key);
            }
            None if fetch.classify(&key) == ScopeClass::OutOfScope => resumed.push(key),
            None => {
                return Err(format!(
                    "\"{}\" is not one of the warehouse's fetched paths, so it cannot be pruned. \
                Fetched: {}.",
                    raw,
                    fetch.prefixes().join(", ")
                ));
            }
        }
    }

    // Whether every requested path was already outside the fetch scope (a pure resume of an
    // earlier, interrupted prune) rather than newly dropped here — the human report needs this
    // to tell "already pruned" apart from a fresh prune that simply found nothing loose to free.
    let all_resumed = freshly_pruned.is_empty() && !resumed.is_empty();

    if keep.is_empty() {
        return Err(
            "Pruning every fetched path would leave the warehouse with no content at all; keep \
            at least one. To reclaim everything, remove the warehouse."
                .to_string(),
        );
    }

    let post_prune = PathScope::from_prefixes(keep);
    let to_reclaim: Vec<String> = freshly_pruned.iter().chain(resumed.iter()).cloned().collect();

    // Multi-bay hazard, checked for every requested path, resumed ones included: a resumed path
    // can never actually be in a checkout's scope today (a bay can only ever be scoped inside
    // the CURRENT fetch scope, and this path is already outside it — `bay add --scope`/`scope narrow`
    // enforce that at write time), so this is provably a no-op for `resumed`. It costs nothing
    // to check anyway, and a destructive verb is exactly where redundant defense earns its keep.
    guard_checkout_scopes(&to_reclaim, &post_prune)?;

    Ok(PruneRequest { post_prune, to_reclaim, all_resumed })
}

/// Refuse the prune if the main tree or any bay still materializes a pruned path. Every
/// checkout's scope is always a subset of the fetch scope; after the prune the
/// fetch scope shrinks, so a checkout whose scope is no longer a subset is one that still needs
/// a path the prune would free. All blockers are named at once.
fn guard_checkout_scopes(pruned: &[String], post_prune: &PathScope) -> Result<(), CoreError> {
    let mut blockers: Vec<String> = Vec::new();

    let main_tree_blocks = !scope_utils::read_main_tree_scope()?.subset_of(post_prune);
    if main_tree_blocks {
        blockers.push("the main tree".to_string());
    }

    for bay in bay_utils::list_bays()? {
        if !scope_utils::read_bay_scope(&bay)?.subset_of(post_prune) {
            blockers.push(format!("bay \"{}\"", bay));
        }
    }

    if !blockers.is_empty() {
        return Err(scope_utils::scope_prune_blocked_refusal(
            &pruned.join(", "),
            &blockers.join(", "),
            main_tree_blocks,
        ));
    }

    Ok(())
}

/// The result of a scope prune: what was pruned, the fetch scope that remains, and how much was
/// (or would be) freed.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct ScopePruneReport {
    /// Whether this is the preview a refusal shows (human output only: the preview reaches
    /// `--json` as a `confirmation_required` refusal's details).
    #[serde(skip)]
    preview: bool,

    /// The prune again, for a hint (human output and the refusal's next step only).
    #[serde(skip)]
    rerun: Rerun,

    /// The fetched path(s) pruned (forgotten) from the warehouse fetch scope.
    pruned: Vec<String>,

    /// The warehouse fetch scope after the prune.
    scope: Vec<String>,

    /// Loose objects actually freed (`0` in the preview a `confirmation_required` refusal carries).
    freed: usize,

    /// Loose objects the prune frees (equals `freed` after a confirmed run).
    would_free: usize,

    /// Candidate objects present only inside a pack: a loose delete cannot reclaim them and a
    /// reachability repack keeps them (they are still reachable history), so a scope-aware
    /// repack is future work. Reported so the count is never silently lost.
    still_packed: usize,

    /// Candidates kept because they are shared (by content hash) with a scope that is still
    /// fetched, or with a meta pallet. Distinct from `still_packed`: this content stays by
    /// design, not pending a future repack.
    retained_shared: usize,

    /// Candidates kept because the remote withholds or redacted them or content beneath them, or has
    /// not decided a redaction of it, so it may not serve it again: the content, a chunked
    /// file's chunks, and the trees on the way to either. A later prune frees what is withheld once
    /// the withholding ends, and the trees above redacted content once `redact apply` deleted the
    /// copy.
    kept_withheld: usize,

    /// Candidates kept because the remote did not confirm it can serve them or content beneath
    /// them, though its history names them: the copy here may be the last good one.
    kept_unconfirmed: usize,

    /// Candidates kept because lifting history the remote does not hold reads them: work stacked
    /// here and never lifted, or lifted to a remote head the remote did not confirm. Some may be the
    /// only copy, the rest are base trees the lift compares against; a later prune of the same
    /// path frees them once that history is lifted.
    kept_unlifted: usize,

    /// Candidates kept because lifting the unlifted history a haul not yet merged proposes reads
    /// them, where no pallet reaches it any more. Lifting cannot free these; once the haul is
    /// merged and its target lifted, a later prune does. A closed haul keeps them, since
    /// reopening it proposes the same head.
    kept_for_hauls: usize,

    /// Candidates kept because the git mirror's roots hold history the remote is not known to
    /// hold, where no pallet or haul reaches it. Normally zero, since the mirror exports only what
    /// the remote held; a later prune frees them once the remote holds that history again.
    kept_for_mirror: usize,

    /// Candidates kept because they belong to unlifted history that only the copy of a pallet's
    /// ref names, where the ref itself is missing and no pallet, haul or mirror root reaches it.
    /// No ref holds that history, so lifting cannot free these; `forklift heal` rebuilds such a
    /// pallet from its copy, or says why it cannot.
    kept_for_copies: usize,

    /// Candidates kept because lifting the unlifted history of a pallet deleted here reads them,
    /// while `undo` can still bring that pallet back. Lifting cannot free these; a later prune
    /// does once the delete can no longer be undone.
    kept_for_deleted: usize,

    /// Candidates kept because packed content is stored as a delta against them, and would no
    /// longer read without them. A later prune does not reclaim them.
    kept_for_deltas: usize,

    /// The pallets whose unlifted history changed the pruned path; lifting them (or lowering) is
    /// what lets a later prune free the rest. Pallets with unlifted work elsewhere are not listed,
    /// and it can be empty when gaps in the history hide which pallet leads to the kept work.
    unlifted_pallets: Vec<String>,

    /// Whether every requested path was already outside the fetch scope before this call — a
    /// pure resume of an earlier, interrupted prune, rather than a path pruned for the first
    /// time here.
    all_resumed: bool,
}

impl ScopePruneReport {
    /// The report of a prune of `paths`: a preview when nothing was `freed` yet.
    fn new(
        paths: &[String],
        request: PruneRequest,
        plan: prune_utils::PrunePlan,
        freed: Option<usize>,
    ) -> ScopePruneReport {
        ScopePruneReport {
            preview: freed.is_none(),
            rerun: Rerun::when(paths, cfg!(windows)),
            pruned: request.to_reclaim,
            scope: request.post_prune.prefixes().to_vec(),
            freed: freed.unwrap_or(0),
            would_free: plan.to_free.len(),
            still_packed: plan.still_packed,
            retained_shared: plan.retained_shared,
            kept_withheld: plan.kept_withheld,
            kept_unconfirmed: plan.kept_unconfirmed,
            kept_unlifted: plan.kept_unlifted,
            kept_for_hauls: plan.kept_for_hauls,
            kept_for_mirror: plan.kept_for_mirror,
            kept_for_copies: plan.kept_for_copies,
            kept_for_deleted: plan.kept_for_deleted,
            kept_for_deltas: plan.kept_for_deltas,
            unlifted_pallets: plan.unlifted_pallets,
            all_resumed: request.all_resumed,
        }
    }
}

impl CommandOutput for ScopePruneReport {
    fn render_human(&self) {
        if self.preview {
            println!(
                "Pruning {} would free {} loose object(s) and leave the fetch scope at {}.",
                self.pruned.join(", "),
                self.would_free,
                self.scope.join(", ")
            );
        } else if self.freed == 0 && self.still_packed > 0 {
            // Nothing loose to reclaim, but the pruned content still exists — packed, not
            // freeable by a loose delete. Saying "already pruned" here would be wrong: this can
            // happen on a fresh prune whose whole target was packed from the start. The footer
            // below names the count and explains the repack is future work.
            println!(
                "{} pruned; nothing was loose to free — its content is packed, awaiting a repack. \
                Fetch scope now: {}.",
                self.pruned.join(", "),
                self.scope.join(", ")
            );
        } else if self.freed == 0 && self.kept_for_deltas > 0 {
            // Nothing freed because packed content needs what was left; the footer gives the count.
            println!(
                "{} pruned, but nothing was freed: packed content is stored against what is left. \
                Fetch scope now: {}.",
                self.pruned.join(", "),
                self.scope.join(", ")
            );
        } else if self.freed == 0 && self.retained_shared > 0 {
            // Nothing freed because the pruned content is shared (by hash) with a scope that is
            // still fetched, or with a meta pallet — retained by design, not pending anything.
            println!(
                "{} pruned, but nothing was freed: its content is still retained by other scopes. \
                Fetch scope now: {}.",
                self.pruned.join(", "),
                self.scope.join(", ")
            );
        } else if self.freed == 0 && self.all_resumed {
            // Every requested path was already outside the fetch scope: an earlier, interrupted
            // prune already finished the job, and this call found nothing left to do.
            println!(
                "{} already pruned; nothing left to free. Fetch scope now: {}.",
                self.pruned.join(", "),
                self.scope.join(", ")
            );
        } else if self.freed == 0 {
            // A fresh prune of a path with no reclaimable, packed, or shared content at all
            // (e.g. it was always empty) — an honest no-op, not an error.
            println!(
                "{} pruned; nothing to free. Fetch scope now: {}.",
                self.pruned.join(", "),
                self.scope.join(", ")
            );
        } else {
            println!(
                "Pruned {}; freed {} loose object(s). Fetch scope now: {}.",
                self.pruned.join(", "),
                self.freed,
                self.scope.join(", ")
            );
        }

        if self.still_packed > 0 {
            println!(
                "{} object(s) are inside packs and are not reclaimed by this prune; a scope-aware \
                repack is not yet built, so they remain on disk (harmless, sealed by hash).",
                self.still_packed
            );
        }

        if self.kept_withheld > 0 {
            println!(
                "{} object(s) were kept because the remote withholds or redacted them or content \
                beneath them, or is still settling whether it does, and may not serve it again. To \
                delete redacted copies no pallet head or checkout here still names, run \"forklift \
                lower\", then \"forklift redact apply\", which also names what still holds one.",
                self.kept_withheld
            );
        }

        if self.kept_unconfirmed > 0 {
            println!(
                "{} object(s) were kept because the remote did not confirm that it can serve them, or \
                content beneath them, though its history names them. The copies here may be the last \
                good ones. If running this again keeps them too, tell whoever runs the remote.",
                self.kept_unconfirmed
            );
        }

        if self.kept_unlifted > 0 {
            let pallets = if self.unlifted_pallets.is_empty() {
                String::new()
            } else {
                format!(
                    " (pallets {})",
                    self.unlifted_pallets
                        .iter()
                        .map(|name| format!("\"{}\"", name))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            println!(
                "{} object(s) were kept because lifting history the remote does not hold yet reads \
                them{}; some may be the only copy. Lift that work (or lower, if the remote is \
                ahead), then run \"{}\" again to free them.{}",
                self.kept_unlifted,
                pallets,
                self.rerun.command,
                self.rerun.note()
            );
        }

        if self.kept_for_hauls > 0 {
            println!(
                "{} object(s) were kept because they belong to unlifted history that a haul not yet \
                merged proposes and no pallet holds; a later prune frees them once that haul is \
                merged and its target lifted. A closed haul keeps them, since reopening it proposes \
                the same head.",
                self.kept_for_hauls
            );
        }

        if self.kept_for_mirror > 0 {
            println!(
                "{} object(s) were kept because the git mirror's roots record holds history the \
                remote is not known to hold, and no pallet or haul does; some may be the only copy. \
                A later prune frees them once the remote holds that history again.",
                self.kept_for_mirror
            );
        }

        if self.kept_for_copies > 0 {
            println!(
                "{} object(s) were kept because they belong to history that only the copy of a pallet's \
                ref names, where the ref itself is missing, so there is no ref to lift. \"forklift heal\" \
                rebuilds such a pallet from its copy, or says why it cannot.",
                self.kept_for_copies
            );
        }

        if self.kept_for_deleted > 0 {
            println!(
                "{} object(s) were kept because they belong to unlifted history of a pallet deleted \
                here, which \"forklift undo\" can still bring back; a later prune frees them once that delete \
                can no longer be undone.",
                self.kept_for_deleted
            );
        }

        if self.kept_for_deltas > 0 {
            println!(
                "{} object(s) were kept because packed content is stored as a delta against them and \
                would no longer read without them; they remain on disk.",
                self.kept_for_deltas
            );
        }

        if self.preview {
            println!(
                "What it frees is re-fetchable from the origin with \"forklift scope fetch\"."
            );
        } else {
            println!(
                "What was freed is re-fetchable from the origin with \"forklift scope fetch\"."
            );
        }
    }
}

/// A command line that runs the prune again, for a hint: the paths as given, which resolve from
/// the directory it was run in as the pruned keys (relative to the root) would not.
struct Rerun {
    /// The command line: each path as one argument (`tree_utils::remedy_path_when`), or `<path>`
    /// where no quoting on this platform reads it as one, led by `-- ` once any is.
    command: String,

    /// The paths in place of the `<path>` placeholders, in order.
    placeholders: Vec<String>,
}

impl Rerun {
    /// The re-run of a prune of `paths` on the platform `windows`.
    fn when(paths: &[String], windows: bool) -> Rerun {
        let mut placeholders = Vec::new();
        let args: Vec<String> = paths
            .iter()
            .map(|path| match tree_utils::remedy_path_when(path, windows) {
                Some(arg) => arg,
                None => {
                    placeholders.push(path.clone());
                    "<path>".to_string()
                }
            })
            .collect();
        let separator = if placeholders.is_empty() { "" } else { "-- " };

        Rerun {
            command: format!("forklift scope prune --confirm {}{}", separator, args.join(" ")),
            placeholders,
        }
    }

    /// The sentence that follows the one naming [`Rerun::command`]: which path goes in place of
    /// each `<path>`, or nothing when there is none (with a leading space otherwise).
    fn note(&self) -> String {
        let quoted: Vec<String> =
            self.placeholders.iter().map(|path| format!("\"{}\"", path)).collect();

        match quoted.len() {
            0 => String::new(),
            1 => format!(" In place of <path>, put {}, quoted for your shell.", quoted[0]),
            _ => format!(
                " In place of each <path>, put {}, in that order, quoted for your shell.",
                quoted.join(", then ")
            ),
        }
    }
}

/// The `--json` `data` schema(s) this command can emit (see `docs/generated/json-schemas.md`).
#[cfg(feature = "docgen")]
pub(crate) fn __docgen_schemas() -> Vec<crate::docgen::OutputSchema> {
    vec![crate::docgen::OutputSchema::of::<ScopePruneReport>()]
}

#[cfg(test)]
mod tests {
    use super::Rerun;

    /// The re-run names each path as given as one argument: plain bare, a leading `-` as `./`,
    /// single-quoted for POSIX when a shell would split it, and on Windows a placeholder behind
    /// one `--`, with the paths to put in their places named in order.
    #[test]
    fn a_rerun_names_each_path_as_one_argument() {
        let paths = |list: &[&str]| list.iter().map(|path| path.to_string()).collect::<Vec<_>>();
        let cases = [
            (
                paths(&["src/api_v2.d-x"]),
                false,
                "forklift scope prune --confirm src/api_v2.d-x",
                "",
            ),
            (paths(&["src/api_v2.d-x"]), true, "forklift scope prune --confirm src/api_v2.d-x", ""),
            (
                paths(&["-drafts.v2", "docs"]),
                false,
                "forklift scope prune --confirm ./-drafts.v2 docs",
                "",
            ),
            (
                paths(&["-drafts.v2", "docs"]),
                true,
                "forklift scope prune --confirm ./-drafts.v2 docs",
                "",
            ),
            (
                paths(&["design docs", "it's"]),
                false,
                "forklift scope prune --confirm 'design docs' 'it'\\''s'",
                "",
            ),
            (
                paths(&["design docs"]),
                true,
                "forklift scope prune --confirm -- <path>",
                " In place of <path>, put \"design docs\", quoted for your shell.",
            ),
            (
                paths(&["docs", "design docs", "-a b"]),
                true,
                "forklift scope prune --confirm -- docs <path> <path>",
                " In place of each <path>, put \"design docs\", then \"-a b\", in that order, quoted for your shell.",
            ),
        ];

        for (paths, windows, command, note) in cases {
            let rerun = Rerun::when(&paths, windows);
            assert_eq!(
                (rerun.command.as_str(), rerun.note().as_str()),
                (command, note),
                "{:?} (windows: {})",
                paths,
                windows
            );
        }
    }
}
