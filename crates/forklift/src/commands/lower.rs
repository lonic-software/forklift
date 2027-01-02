use crate::commands::consolidate::{self, MergeStatus};
use crate::commands::landed::{self, Exit, Landed, Shown};
use crate::commands::{merge_abort, office, redact};
use crate::events;
use crate::output::{self, CommandOutput};
use forklift_core::error::{CoreError, RefusalCode};
use forklift_core::model::operator::Operator;
use forklift_core::util::meta_tree::{
    self, CellRead, Entry, KeepSide, MetaConflict, MetaSigner, MetaWriter, PalletRules,
    ReplayError, Stamp,
};
use forklift_core::util::office_utils::TrustReadMode;
use forklift_core::util::operation_utils::{Operation, OperationKind};
use forklift_core::util::progress_utils::Progress;
use forklift_core::util::remote_utils::{BatchLaneClosure, LiftResult, RemoteClient};
use forklift_core::util::take_utils::{FetchAt, TakeTrust};
use forklift_core::util::{
    alias_utils, audit_utils, bay_utils, config_utils, file_utils, haul_utils, held_heads,
    journal_utils, kv_utils, merge_utils, object_utils, operation_utils, pallet_utils,
    redaction_utils, remote_utils, repair_utils, scope_utils, shift_utils, tag_utils, take_utils,
    trust_utils,
};
use serde::Serialize;
use std::collections::BTreeMap;

/// Handle the lower command (git's "pull"): fetch the remote's new parcels for the
/// current pallet and fast-forward to them — working directory and inventory included.
///
/// The remote's trust state is synchronized first: on first contact with a trusted
/// remote its anchor is adopted (a one-way door, exactly like "office enroll"), and the
/// office pallet fast-forwards so newly admitted operators can be verified locally.
///
/// The meta pallets sync next, each on its own: a meta pallet that diverged has its
/// local net change replayed onto the remote head and lifted, unless both sides changed the
/// same path differently — a conflict, which `keep` resolves path by path. A pallet only this
/// side moved is left for lift, unless `keep` names it: then it replays the same way, so
/// "theirs" can drop a local change the remote refuses to admit. A pallet that
/// conflicts or fails stops only itself; the working pallet still lowers, and the command
/// then fails with the most severe outcome.
///
/// A diverged working pallet has the remote's head merged into it, as `consolidate` would merge a
/// pallet ([`merge_diverged`]): a clean merge is stacked, and a conflicting one is left in progress
/// and refused as `merge_conflicts`, naming how to complete or abandon it. Local changes to tracked
/// files are refused (`conflict`) before anything is merged, where a fast-forward carries them.
///
/// Naming a pallet other than the current one obtains or updates that pallet's ref alone (see
/// [`lower_named_pallet`]); this bay, its files and its inventory stay where they are.
///
/// # Arguments
/// * `pallet` - The pallet to lower; `None` (or the current pallet) lowers the current pallet.
/// * `expect` - The genesis the remote's trust anchor must have (an out-of-band pin), checked
///   against the handshake before anything is fetched.
/// * `keep`   - Conflict resolutions, each `<pallet>:<path>=ours|theirs`.
/// * `confirm` - Whether a "theirs" resolution may drop the local changes it names. Without it,
///   one is refused (`confirmation_required`) before the remote is contacted.
/// * `repair`  - Whether a remote head no client can check out is repaired: a parcel stacked on it
///   removes every name that opens the metadata folder (see [`repair_pallet`]).
/// * `store_access` - The command's shared store-access hold, released once the pallet has landed
///   and a redaction was applied, so that its copies can be deleted ([`settle_redactions`]).
///
/// # Returns
/// * `Ok(())`      - If every pallet is now in sync with the remote (or ahead of it).
/// * `Err(String)` - If no remote is configured, its trust anchor is not the expected one or
///   not the one held, a "theirs" resolution lacks `confirm`, the remote has no
///   such pallet, the warehouse is dirty, the
///   histories diverged, a meta pallet conflicted or failed to sync, or a transfer
///   failed.
pub async fn handle_command(
    pallet: Option<String>,
    expect: Option<String>,
    keep: Vec<String>,
    confirm: bool,
    repair: bool,
    store_access: &mut Option<forklift_core::util::lock_utils::StoreAccessLock>,
) -> Result<(), String> {
    let mut landed = Landed::lower();
    let lowered = lower(pallet, expect, keep, confirm, repair, store_access, &mut landed).await;

    lowered.map_err(|exit| landed.told(exit))
}

/// [`handle_command`]'s body, recording the replays it lifted in `landed`, which tells its exit.
async fn lower(
    pallet: Option<String>,
    expect: Option<String>,
    keep: Vec<String>,
    confirm: bool,
    repair: bool,
    store_access: &mut Option<forklift_core::util::lock_utils::StoreAccessLock>,
    landed: &mut Landed,
) -> Result<(), Exit> {
    let keeps = parse_keeps(&keep)?;

    // Rule 5: a "theirs" resolution destroys local changes nobody else made. One is accepted only
    // where a local change lies at or beneath its path, so an accepted one always drops something
    // (or, where both sides made the same change, nothing anyone would miss).
    if !confirm {
        theirs_unconfirmed(&keep)?;
    }

    if let Some(name) = &pallet {
        pallet_utils::validate_pallet_name(name)?;
    }

    let current = pallet_utils::read_position()?.pallet;
    let named = pallet.filter(|name| *name != current);

    let progress = events::progress();
    let client = RemoteClient::for_warehouse()?;
    // The meta pallets a lower replays lift through the digest intake too.
    let _intake = output::IntakeWarnings(Some(client.clone()));

    // A repair reads the whole of the head's tree, which a sparse warehouse never holds.
    if repair && !scope_utils::read_fetch_scope()?.is_full() {
        return Err(CoreError::refusal(
            RefusalCode::SparseWorkspace,
            "This warehouse fetches only part of each tree, so it cannot build a repair, which reads the \
            whole of the head's; the next step builds it in a new directory.",
            format!("forklift clone {} <directory> --repair", client.url()),
        ).into());
    }

    // The handshake sets the client to leave out of every content walk below the content the
    // remote's host withholds, recorded unavailable, so a head naming it is checked out without
    // it rather than refused.
    let info = client.fetch_info().await?;

    // A named pallet the remote lacks is refused before trust or a meta pallet is written: it is
    // where a missing pallet's refusal sends an operator, so it must fail cleanly and coded. The
    // remote's trust is judged first, read-only, so a pinned, stripped or changed anchor still
    // refuses as such rather than as another remote's pallet list.
    if let Some(name) = &named {
        if !info.pallets.contains_key(name) {
            remote_utils::check_remote_trust(
                &client,
                &info,
                expect.as_deref(),
                TrustReadMode::Adopt,
            )?;

            return Err(remote_lacks_pallet(&info, name, &missing_named_step(name, repair)?).into());
        }
    }

    // Checks the pin (and a stripped anchor) against the handshake before anything is fetched,
    // and verifies the remote's office against the anchor it will stand under.
    let mut trust =
        remote_utils::prepare_remote_trust(&client, &info, expect.as_deref(), TrustReadMode::Adopt)
            .await?;

    // First contact: the pallet this lower takes is verified against the anchor the remote serves
    // before that anchor is installed, so a refusal leaves this warehouse holding none. Where it is
    // taken it is judged against the installed anchor, which by then remembers this verdict. The
    // local pallets are judged too, so a later take skips only history the anchor vouches for.
    let mut unvouched = Vec::new();
    if let Some(first_contact) = trust.take_trust() {
        let target = named.as_deref().unwrap_or(&current);
        let mut verified = Vec::new();

        if let Some(remote_head) = info.pallets.get(target) {
            // Before any `@redactions` is here to tell whether this warehouse applies what the
            // remote reports applied: the fetch leaves it all out, and once the meta pallets are
            // synced below, history missing one this warehouse does not apply is refused.
            // The take's verification may fetch more of that history, so it leaves it out too.
            client.skip_files(reported_applied(&info));
            let taken = async {
                remote_utils::fetch_history_scoped(&client, remote_head, target, &progress).await?;
                take_utils::verify_take(
                    Some(&client),
                    &first_contact,
                    remote_head,
                    target,
                    FetchAt::Warehouse,
                )
                .await
            }
            .await;
            client.skip_files(std::collections::HashSet::new());
            taken?;
            verified.push(remote_head.as_str());
        }

        unvouched = trust.judge_local_heads(&client, &verified).await?;
    }

    let trust = trust.commit()?;

    // Announced at once, not with the report: the adopted anchor is already on disk, and a
    // later refusal (a dirty warehouse, a missing pallet) would otherwise leave it unsaid.
    if let Some(genesis) = &trust.adopted_genesis {
        output::warn_trust_adopted(&trust_utils::first_contact(client.url(), genesis));
        let (meta, user): (Vec<String>, Vec<String>) = unvouched
            .into_iter()
            .partition(|pallet| pallet.starts_with(pallet_utils::META_QUALIFIER));
        output::warn_pallets_unvouched(&user);
        output::warn_meta_unvouched(&meta);
    }

    // Meta pallets (the manifest, …) sync alongside trust — fast-forwarded, never
    // materialized; diverged ones are reconciled by their pallet's policy.
    let meta = sync_meta(&client, &info, &keeps, landed).await;
    landed.unlanded(meta.failed, meta.conflicts, meta.drop_all);

    // Before any pallet's history is fetched: what this applies, the fetch leaves out, as the
    // remote no longer serves it; nothing else is left out, so a head write here never meets
    // absent content it does not tolerate.
    let early = apply_reported(client.url(), &info);

    // Refused as the pallet's own failure, so the meta pallet that failed to bring the
    // redaction here is reported with it.
    let unapplied = refuse_unapplied_skips(&client);

    let mut report = LowerReport {
        adopted_genesis: trust.adopted_genesis,
        office_moved: trust.office_moved,
        meta_adopted: meta.adopted,
        meta_replayed: landed.pallets().to_vec(),
        meta_restamped: landed.resigned().to_vec(),
        meta_conflicts: landed.conflicts().to_vec(),
        meta_failed: landed.failures().to_vec(),
        pallet: named.clone().unwrap_or(current),
        outcome: None,
        head: String::new(),
        fetched_objects: 0,
        fetched_signatures: 0,
        batch_lane: None,
        repair: None,
        merged: None,
        redactions: None,
    };

    let lowered = match (unapplied, named.is_some(), repair) {
        (Err(why), _, _) => Err(why),
        (Ok(()), named, true) => repair_pallet(&client, &info, named, &mut report, &progress).await,
        (Ok(()), true, false) => lower_named_pallet(&client, &info, &mut report, &progress).await,
        (Ok(()), false, false) => {
            lower_working_pallet(&client, &info, &mut report, &progress).await
        }
    };

    report.batch_lane = client.batch_lane_closure();

    // Only once everything went through, so the report that carries what was applied reaches the
    // output: a failed or conflicting meta pallet fails the command, and its error document has no
    // room for it. What was applied early keeps its copies until then, with a warning: the next
    // lower that goes through, or `redact apply`, deletes them, and applies what is left.
    if lowered.is_ok() && report.meta_failed.is_empty() && report.meta_conflicts.is_empty() {
        report.redactions = settle_redactions(client.url(), &info, early, store_access);
    } else {
        warn_applied_unsettled(&early);
    }

    // The most severe outcome decides the exit: the working pallet's own failure, then a meta
    // pallet that failed, then a meta conflict. The report shows what did go through.
    if let Err(why) = lowered {
        return Err(landed.stopped(why, |landed| report.render_with(landed, false)));
    }

    if !report.meta_failed.is_empty() || !report.meta_conflicts.is_empty() {
        let error = match report.meta_failed.is_empty() {
            false => with_meta_conflicts(
                meta_failure_error(&report.meta_failed, landed.drop_all()),
                &report.meta_conflicts,
            ),
            true => meta_conflict_refusal(&report.meta_conflicts, &report.pallet, &report.head),
        };

        return Err(landed.meta_stopped(error, |landed| report.render_with(landed, true)));
    }

    output::emit(&report);

    Ok(())
}

/// Lower the current pallet: fast-forward it to the remote head, recording the outcome in the
/// report.
async fn lower_working_pallet(
    client: &RemoteClient,
    info: &forklift_core::model::remote::WarehouseInfo,
    report: &mut LowerReport,
    progress: &Progress,
) -> Result<(), String> {
    let pallet = report.pallet.clone();
    // Lifting creates the pallet on the remote only when there is something stacked to lift.
    let remote_head = match info.pallets.get(&pallet) {
        Some(head) => head,
        None => {
            let next_step = match pallet_utils::get_pallet_head(&pallet)? {
                Some(_) => "forklift lift",
                None => "forklift pallet list --remote",
            };
            return Err(remote_lacks_pallet(info, &pallet, next_step).into());
        }
    };

    report.head = remote_head.clone();

    // The fast-forward materializes from the tree this bay holds, and moves the pallet from there.
    // Checked before "up to date" too: a pallet another bay already lowered leaves this one's
    // files behind, which only catching up fixes.
    let position = pallet_utils::read_position()?;
    position.require_current("lowered")?;

    if position.base.as_deref() == Some(remote_head.as_str()) {
        record_served_head(&pallet, remote_head);
        report.outcome = Some(LowerOutcome::UpToDate);
        return Ok(());
    }

    let local_head = position.base.clone();

    let local_tree = match &local_head {
        Some(hash) => Some(object_utils::load_parcel(hash)?.tree_hash),
        None => None,
    };

    // A merge in progress is completed on the head it started from.
    journal_utils::refuse_mid_merge("lowering")?;

    // Path-pruned in a sparse warehouse (out-of-scope content stays sealed), whole in a full one
    // — a full fetch scope makes this byte-identical to the unscoped fetch — and in a cache only
    // the parcels, whose content it records; the head's own is fetched below, once the head is
    // known to be checked out here or by a refusal's next step. The office and meta pallets
    // synced above keep routing through the unscoped fetch, since their audit reads full content.
    let stats = remote_utils::fetch_history_scoped(client, remote_head, &pallet, progress).await?;
    report.fetched_objects = stats.fetched_objects;
    report.fetched_signatures = stats.fetched_signatures;

    if let Some(local) = &local_head {
        if merge_utils::is_ancestor(remote_head, local)? {
            record_served_head(&pallet, remote_head);
            report.outcome = Some(LowerOutcome::Ahead);
            return Ok(());
        }
    }

    if let Some(local) = &local_head {
        if !merge_utils::is_ancestor(local, remote_head)? {
            // The merge checks the remote head's tree out alongside this one, so a head no client
            // can check out is refused as that first, naming its repair.
            report.fetched_objects +=
                remote_utils::fetch_head_content(client, remote_head, progress)
                    .await?
                    .fetched_objects;
            refuse_unmaterializable(
                client,
                &pallet,
                local_tree.as_deref(),
                &object_utils::load_parcel(remote_head)?.tree_hash,
            )?;

            return merge_diverged(
                client,
                &pallet,
                local,
                remote_head,
                "forklift lower",
                report,
                |_| Ok(remote_head.clone()),
            )
            .await;
        }
    }

    // Before the marker: a refused take leaves nothing standing. The write — the first one, and
    // heal's roll-forward of an interrupted one — carries the verdict's preconditions, so an office
    // or anchor change since rolls the take back rather than landing it.
    let preconditions = take_utils::verify_take(
        Some(client),
        &TakeTrust::local()?,
        remote_head,
        &pallet,
        FetchAt::Warehouse,
    )
    .await?;

    // The content this lower checks out, verified first like the history it belongs to.
    let content = remote_utils::fetch_head_content(client, remote_head, progress).await?;
    report.fetched_objects += content.fetched_objects;

    let remote_tree = object_utils::load_parcel(remote_head)?.tree_hash;

    // Refused before the marker, so a refusal leaves nothing standing (`materialize_tree` checks
    // again, finding the same). A name that opens the metadata folder is refused as the head's,
    // before the planning below trips over it.
    refuse_unmaterializable(client, &pallet, local_tree.as_deref(), &remote_tree)?;

    // Collected once the remote's tree is known, so an edit made during the fetch is judged too.
    // Anchored before that, so a file edited after it is never trusted.
    let anchor = file_utils::take_stat_anchor()?;
    let carried = shift_utils::collect_carried(local_tree.as_deref()).await?;
    let (ops, removed_dirs) = shift_utils::diff_trees(local_tree.as_deref(), &remote_tree)?;
    refuse_carried_overlaps(&carried, &ops, &removed_dirs)?;
    alias_utils::refuse_collisions(
        "Lowering",
        &shift_utils::collect_collisions(&ops, &removed_dirs)?,
    )?;
    shift_utils::ensure_writes_present(&ops)?;
    // The head is the remote's as it served it, so a redaction the remote has not applied does not
    // refuse it, in a root never served.
    let served = redaction_utils::Served::adopting(remote_head, info);
    redaction_utils::refuse_redacted_writes(
        &ops,
        Some(served),
        &format!("lower pallet \"{}\"", pallet),
        |path| {
            format!(
                "change or delete \"{}\" on the remote so it no longer holds that content, then lower again",
                path
            )
        },
    )?;

    // Finished by `write_head_or_roll_back` once the bay is settled at one head or the other.
    let mut operation = Operation::new(
        OperationKind::Lower,
        position.clone(),
        local_tree.clone(),
        pallet_utils::BayPosition::new(&pallet, Some(remote_head.to_string())),
    );
    operation.target_tree = Some(remote_tree.clone());
    operation.expected = local_head.clone();
    operation.office = preconditions.office.clone();
    operation.anchor = preconditions.anchor.clone();
    operation.carried = carried.clone();
    operation_utils::raise(&operation)?;

    shift_utils::materialize_tree(
        local_tree.as_deref(),
        &remote_tree,
        "Lowering",
        anchor,
        progress,
        &carried,
    )?;

    // A compare-and-set against the head this lower started from; the working tree goes back to
    // where it was if the pallet did not move (another bay moved it first, or the write failed).
    let written = shift_utils::write_head_or_roll_back(shift_utils::MaterializedMove {
        pallet: &pallet,
        expected: local_head.as_deref(),
        new: remote_head,
        served: Some(served),
        preconditions: &preconditions,
        written_tree: &remote_tree,
        start_tree: local_tree.as_deref(),
        anchor,
        carried: &carried,
    });
    // A write that reported an error can still have landed; the ref read back decides.
    if written.is_ok()
        || pallet_utils::get_pallet_head(&pallet).ok().flatten().as_deref()
            == Some(remote_head.as_str())
    {
        record_served_head(&pallet, remote_head);
    }
    written?;

    report.outcome = Some(LowerOutcome::Lowered);

    Ok(())
}

/// Refuse the remote head of `pallet`, whose tree is `remote_tree`, with `head_not_materializable`
/// when checking it out over `local_tree` in this bay's scope would write a name that opens the
/// metadata folder.
fn refuse_unmaterializable(
    client: &RemoteClient,
    pallet: &str,
    local_tree: Option<&str>,
    remote_tree: &str,
) -> Result<(), String> {
    let Some(path) = shift_utils::first_unmaterializable_path(
        local_tree,
        remote_tree,
        &scope_utils::current_scope()?,
    )?
    else {
        return Ok(());
    };

    // A sparse warehouse cannot build the repair, so its refusal sends the repair to a new clone.
    let route = if scope_utils::read_fetch_scope()?.is_full() {
        remote_utils::RepairRoute::Lower
    } else {
        remote_utils::RepairRoute::NewClone(client.url())
    };

    Err(remote_utils::head_not_materializable_refusal(pallet, &path, route).into())
}

/// The next step for a named lower of `pallet`, which the remote does not list. A repair of a pallet
/// whose head here cannot be checked out either has nothing on the remote to repair, so deleting it
/// is the way out; anything else lists what another name could be.
fn missing_named_step(pallet: &str, repair: bool) -> Result<String, String> {
    if repair {
        if let Some(head) = pallet_utils::get_pallet_head(pallet)? {
            if repair_utils::first_repairable_path(&head)?.is_some() {
                return Ok(format!("forklift pallet delete {}", pallet));
            }
        }
    }

    Ok("forklift pallet list --remote".to_string())
}

/// Lower `report.pallet` with `--repair` (the current pallet unless `named`): when the remote's head
/// H holds a name no client can check out, stack a parcel R on it that removes every such name
/// ([`repair_utils::repair_head`]) and stand R wherever the lower would have stood H. A head with
/// nothing to repair lowers as usual.
///
/// It acts on the pallet's ref V, not on where this bay stands, since several bays can share it:
/// - V unborn, at H or behind it: the ref moves from V to R. For the current pallet, the bay, whose
///   base must be V or behind it, is moved onto R; a bay whose base is not is refused as behind.
/// - V holding parcels H lacks: for the current pallet, R is merged into V as a diverged lower merges
///   H ([`merge_diverged`]), from a bay standing at V; a named pallet is refused as diverged, naming
///   the shift onto it and this lower, since a named lower leaves the bay alone.
/// - V ahead of H: the lower runs as usual, finding it ahead.
async fn repair_pallet(
    client: &RemoteClient,
    info: &forklift_core::model::remote::WarehouseInfo,
    named: bool,
    report: &mut LowerReport,
    progress: &Progress,
) -> Result<(), String> {
    let pallet = report.pallet.clone();

    let Some(remote_head) = info.pallets.get(&pallet).cloned() else {
        return lower_working_pallet(client, info, report, progress).await;
    };

    report.head = remote_head.clone();

    let stats = remote_utils::fetch_history_scoped(client, &remote_head, &pallet, progress).await?;
    report.fetched_objects = stats.fetched_objects;
    report.fetched_signatures = stats.fetched_signatures;

    let ref_head = pallet_utils::get_pallet_head(&pallet)?;
    let behind_remote = match &ref_head {
        None => true,
        Some(head) => head == &remote_head || merge_utils::is_ancestor(head, &remote_head)?,
    };
    let ahead_of_remote = !behind_remote
        && merge_utils::is_ancestor(&remote_head, ref_head.as_deref().unwrap_or_default())?;

    // An ahead ref lowers as usual without the head's content; anything else reads its whole tree.
    let repairable = !ahead_of_remote && {
        report.fetched_objects +=
            remote_utils::fetch_head_content(client, &remote_head, progress).await?.fetched_objects;
        repair_utils::first_repairable_path(&remote_head)?.is_some()
    };

    if !repairable {
        // The plain lower fetches again, finding present what was fetched here, so it counts both.
        let fetched = (report.fetched_objects, report.fetched_signatures);
        let lowered = match named {
            true => lower_named_pallet(client, info, report, progress).await,
            false => lower_working_pallet(client, info, report, progress).await,
        };
        report.fetched_objects += fetched.0;
        report.fetched_signatures += fetched.1;

        return lowered;
    }

    let position = pallet_utils::read_position()?;

    // The bay moves from its own base to the repair, so it must hold nothing V lacks: a bay behind V
    // is fine, a bay beside it is refused as behind, as a plain lower refuses it.
    if !named && behind_remote {
        if let (Some(base), Some(head)) = (&position.base, &ref_head) {
            if base != head && !merge_utils::is_ancestor(base, head)? {
                position.require_current("lowered")?;
            }
        }
    }

    if !behind_remote {
        if named {
            return Err(CoreError::refusal(
                RefusalCode::Diverged,
                format!(
                    "The local pallet \"{p}\" and the remote have diverged, and the remote's head holds a \
                    name no client can check out. Lowering it with --repair from the pallet itself merges \
                    the repair in.",
                    p = pallet
                ),
                format!("forklift shift {}; then forklift lower --repair", pallet),
            ).into());
        }

        // The merge is built on the tree this bay holds, and moves the pallet from there.
        position.require_current("lowered")?;
        journal_utils::refuse_mid_merge("lowering")?;

        let ours = ref_head.clone().ok_or("A diverged pallet has a head.")?;
        return merge_diverged(
            client,
            &pallet,
            &ours,
            &remote_head,
            "forklift lower --repair",
            report,
            |report| {
                let repair = repair_utils::repair_head(&remote_head)?
                    .ok_or("The remote's head has nothing to repair.")?;
                report.repair =
                    Some(RepairReport { parcel: repair.parcel.clone(), removed: repair.removed });

                Ok(repair.parcel)
            },
        )
        .await;
    }

    let preconditions = take_utils::verify_take(
        Some(client),
        &TakeTrust::local()?,
        &remote_head,
        &pallet,
        FetchAt::Warehouse,
    )
    .await?;

    if named && behind_remote && ref_head.is_none() {
        refuse_a_bay_on_unborn(&pallet)?;
    }

    // The head write carries the take's preconditions, which are the signing's too: an unsigned
    // repair was judged with no anchor held, a signed one under the office it was signed against.
    let repair = repair_utils::repair_head(&remote_head)?
        .ok_or("The remote's head has nothing to repair.")?;
    report.repair =
        Some(RepairReport { parcel: repair.parcel.clone(), removed: repair.removed.clone() });

    if named {
        return write_named_head(
            &pallet,
            ref_head.as_deref(),
            &repair.parcel,
            redaction_utils::Served::adopting(&remote_head, info),
            &preconditions,
            report,
            LowerOutcome::Repaired,
        );
    }

    let local_tree = match &position.base {
        Some(hash) => Some(object_utils::load_parcel(hash)?.tree_hash),
        None => None,
    };
    let anchor = file_utils::take_stat_anchor()?;

    journal_utils::refuse_mid_merge("lowering")?;
    let carried = shift_utils::collect_carried(local_tree.as_deref()).await?;

    refuse_unmaterializable(client, &pallet, local_tree.as_deref(), &repair.tree)?;
    let (ops, removed_dirs) = shift_utils::diff_trees(local_tree.as_deref(), &repair.tree)?;
    refuse_carried_overlaps(&carried, &ops, &removed_dirs)?;
    alias_utils::refuse_collisions(
        "Lowering",
        &shift_utils::collect_collisions(&ops, &removed_dirs)?,
    )?;
    shift_utils::ensure_writes_present(&ops)?;
    redaction_utils::refuse_redacted_writes(
        &ops,
        None,
        &format!("lower pallet \"{}\"", pallet),
        |path| {
            format!(
                "change or delete \"{}\" on the remote so it no longer holds that content, then lower again",
                path
            )
        },
    )?;

    // The bay moves from its base, but the ref from V: the marker and the compare-and-set take V.
    let mut operation = Operation::new(
        OperationKind::Lower,
        position.clone(),
        local_tree.clone(),
        pallet_utils::BayPosition::new(&pallet, Some(repair.parcel.clone())),
    );
    operation.target_tree = Some(repair.tree.clone());
    operation.expected = ref_head.clone();
    operation.office = preconditions.office.clone();
    operation.anchor = preconditions.anchor.clone();
    operation.carried = carried.clone();
    operation_utils::raise(&operation)?;

    shift_utils::materialize_tree(
        local_tree.as_deref(),
        &repair.tree,
        "Lowering",
        anchor,
        progress,
        &carried,
    )?;

    let written = shift_utils::write_head_or_roll_back(shift_utils::MaterializedMove {
        pallet: &pallet,
        expected: ref_head.as_deref(),
        new: &repair.parcel,
        served: None,
        preconditions: &preconditions,
        written_tree: &repair.tree,
        start_tree: local_tree.as_deref(),
        anchor,
        carried: &carried,
    });
    // The held-heads record keeps H, the head the remote served, which the repair descends from.
    if written.is_ok()
        || pallet_utils::get_pallet_head(&pallet).ok().flatten().as_deref()
            == Some(repair.parcel.as_str())
    {
        record_served_head(&pallet, &remote_head);
    }
    written?;

    report.outcome = Some(LowerOutcome::Repaired);

    Ok(())
}

/// Merge into `pallet`, which this bay stands on at `ours`, the parcel `theirs` builds: the remote's
/// head `served`, or a repair stacked on it. The warehouse must hold no changes to tracked files,
/// since the merge writes the bay's files and inventory; `command` is the lower the refusal's next
/// step runs again once they are parked. A clean merge is stacked and reported `merged`, and the
/// pallet then descends from `served`, so a lift fast-forwards it. A conflicting merge is left in
/// progress and refused as `merge_conflicts`.
async fn merge_diverged(
    client: &RemoteClient,
    pallet: &str,
    ours: &str,
    served: &str,
    command: &str,
    report: &mut LowerReport,
    theirs: impl FnOnce(&mut LowerReport) -> Result<String, String>,
) -> Result<(), String> {
    let our_tree = object_utils::load_parcel(ours)?.tree_hash;

    // Anchored before the cleanliness check, so a file edited after it is never trusted.
    let anchor = file_utils::take_stat_anchor()?;
    consolidate::ensure_warehouse_is_clean(
        Some(&our_tree),
        "merging the remote's head in",
        command,
    )
    .await?;

    // The remote's head becomes a parent of the merge parcel, so it is verified before anything is
    // merged. The merge's own write is conditioned by `stack`, which judges it again.
    take_utils::verify_take(Some(client), &TakeTrust::local()?, served, pallet, FetchAt::Warehouse)
        .await?;

    let theirs = theirs(report)?;

    match consolidate::merge_head_into_current(
        pallet,
        ours,
        &theirs,
        REMOTE_LABEL,
        Some(pallet),
        true,
        anchor,
    )
    .await?
    {
        MergeStatus::Merged(parcel) => {
            record_served_head(pallet, served);
            report.merged = Some(parcel);
            report.outcome = Some(LowerOutcome::Merged);

            Ok(())
        }
        MergeStatus::Conflicts(paths) => Err(merge_conflicts_refusal(pallet, &paths)),
    }
}

/// The label a merge of the remote's head records as its other side, in the consolidation state
/// and the merge parcel's description: this lower's and the lift's auto-merge alike.
pub(crate) const REMOTE_LABEL: &str = "remote";

/// How many conflicted paths the refusal's message names; `details.paths` carries them all.
const LISTED_PATHS: usize = 10;

/// `paths` for the refusal's message: the first [`LISTED_PATHS`], then how many more there are.
fn listed_paths(paths: &[String]) -> String {
    let listed = paths[..paths.len().min(LISTED_PATHS)].join(", ");
    match paths.len().saturating_sub(LISTED_PATHS) {
        0 => listed,
        more => format!("{}, and {} more", listed, more),
    }
}

/// The [`RefusalCode::MergeConflicts`] refusal for a merge of the remote's head into `pallet` that
/// conflicts on `paths`, now left in progress.
fn merge_conflicts_refusal(pallet: &str, paths: &[String]) -> String {
    CoreError::refusal_with_details(
        RefusalCode::MergeConflicts,
        format!(
            "The local pallet \"{}\" and the remote had diverged, and merging the remote's head in \
            conflicts on these paths, now holding conflict markers: {}. Resolve them, load and stack \
            them, then lift; or abandon the merge with \"{}\".",
            pallet,
            listed_paths(paths),
            merge_abort::ABORT_COMMAND
        ),
        "forklift load <path>; then forklift stack; then forklift lift",
        serde_json::json!({ "paths": paths }),
    ).into()
}

/// Add the remote head a lower was served to the held-heads record, once `pallet`'s ref or the
/// bay's base holds it or a head descending from it. Every outcome that leaves the ref there records, up to date and ahead
/// included, so the next lower renews an entry a failed write lost. The ref stands either way, so a
/// failure only warns.
fn record_served_head(pallet: &str, remote_head: &str) {
    if let Err(why) = held_heads::record_held_head(pallet, remote_head) {
        output::warn_held_head_unrecorded(&why);
    }
}

/// The remote's head of user pallet `pallet`, or the refusal that it has none. The refusal lists
/// only the remote's user pallets: a meta pallet is synced by every lower and never named.
fn remote_pallet_head<'a>(
    info: &'a forklift_core::model::remote::WarehouseInfo,
    pallet: &str,
    next_step: &str,
) -> Result<&'a String, String> {
    info.pallets.get(pallet).ok_or_else(|| remote_lacks_pallet(info, pallet, next_step).into())
}

/// The [`RefusalCode::PalletNotFound`] refusal for a remote that has no user pallet `pallet`,
/// naming the ones it has. `next_step` is the remedy at the site: `lift` publishes a current
/// pallet with something stacked, `pallet list --remote` lists what another name could be. A pallet
/// deleted on the remote is refused naming the deletion and its restore instead.
#[track_caller]
fn remote_lacks_pallet(
    info: &forklift_core::model::remote::WarehouseInfo,
    pallet: &str,
    next_step: &str,
) -> CoreError {
    // A deleted pallet's history is still there, under its tombstone: restoring it is the way on.
    if let Some(head) = info.tombstone(pallet) {
        return CoreError::refusal(
            RefusalCode::PalletNotFound,
            format!(
                "The remote's pallet \"{}\" was deleted at {}; the remote still holds its history, \
                and the next step brings it back there.",
                pallet, head
            ),
            format!("forklift pallet restore {} --remote", pallet),
        );
    }

    let user: Vec<&str> = info
        .pallets
        .keys()
        .map(String::as_str)
        .filter(|name| !name.starts_with(pallet_utils::META_QUALIFIER))
        .collect();

    // The listing is pointed at unless it is the step itself.
    let listing = if next_step.contains("pallet list --remote") {
        ""
    } else {
        " \"forklift pallet list --remote\" lists them."
    };

    CoreError::refusal(
        RefusalCode::PalletNotFound,
        format!(
            "The remote has no pallet \"{}\" (it has: {}).{}",
            pallet,
            if user.is_empty() { "none".to_string() } else { user.join(", ") },
            listing
        ),
        next_step,
    )
}

/// Lower a pallet other than the current one: fetch the remote head's closure, then move the
/// pallet's ref to it if it is unborn here or behind. Nothing else moves — not this bay's position,
/// its files or its inventory — so neither a dirty warehouse nor a bay behind its own pallet
/// refuses it. A bay standing on the pallet is left behind it, and catches up with `shift`.
///
/// The ref is written only once the fetch completed: every fetch stops at local ref heads,
/// taking each for a closure already present, so a ref moved before its objects arrived would hide
/// them from every later fetch. The write is a compare-and-set against the head read before the
/// fetch, through [`pallet_utils::adopt_pallet_head`] alone: the bay-moving write lower's
/// current-pallet path uses would re-point this bay at the pallet.
async fn lower_named_pallet(
    client: &RemoteClient,
    info: &forklift_core::model::remote::WarehouseInfo,
    report: &mut LowerReport,
    progress: &Progress,
) -> Result<(), String> {
    let pallet = report.pallet.clone();
    let remote_head = remote_pallet_head(info, &pallet, "forklift pallet list --remote")?;

    report.head = remote_head.clone();

    let local_head = pallet_utils::get_pallet_head(&pallet)?;

    if local_head.as_deref() == Some(remote_head.as_str()) {
        record_served_head(&pallet, remote_head);
        report.outcome = Some(LowerOutcome::UpToDate);
        return Ok(());
    }

    let stats = remote_utils::fetch_history_scoped(client, remote_head, &pallet, progress).await?;
    report.fetched_objects = stats.fetched_objects;
    report.fetched_signatures = stats.fetched_signatures;

    if let Some(local) = &local_head {
        if merge_utils::is_ancestor(remote_head, local)? {
            record_served_head(&pallet, remote_head);
            report.outcome = Some(LowerOutcome::Ahead);
            return Ok(());
        }

        // Not merged as the working pallet is: the merge writes this bay's files, which a named lower
        // promised to leave alone. The reconciliation happens on the pallet itself.
        if !merge_utils::is_ancestor(local, remote_head)? {
            return Err(CoreError::refusal(
                RefusalCode::Diverged,
                format!(
                    "The local pallet \"{p}\" and the remote have diverged; the remote parcels are \
                    fetched. Lowering it from the pallet itself merges the remote's head in.",
                    p = pallet
                ),
                format!("forklift shift {}; then forklift lower", pallet),
            )
            .into());
        }
    }

    let moved = match local_head {
        Some(_) => LowerOutcome::Lowered,
        None => LowerOutcome::Created,
    };

    // The write carries the verdict's preconditions, so an office or anchor change since fails it.
    let preconditions = take_utils::verify_take(
        Some(client),
        &TakeTrust::local()?,
        remote_head,
        &pallet,
        FetchAt::Warehouse,
    )
    .await?;

    // A bay standing on the pallet while it is unborn has no base to catch up from: created
    // under it, the pallet would refuse that bay's stack as behind, and its catch-up would read
    // all of its files as changes to overwrite. Judged after the fetch, just before the write, so
    // a bay that moved there while it ran is seen.
    if local_head.is_none() {
        refuse_a_bay_on_unborn(&pallet)?;
    }

    write_named_head(
        &pallet,
        local_head.as_deref(),
        remote_head,
        redaction_utils::Served::adopting(remote_head, info),
        &preconditions,
        report,
        moved,
    )
}

/// Move the ref of `pallet`, which no bay here is lowering, from `expected` to `new` (the head
/// `served` carries, or a repair of it), recording `moved` as the outcome and the served head as a
/// held head once the ref holds `new`. The write adopts what the remote served, so writing its
/// head as it is is exempt from the redactions it has not applied, in a root never served; a repair
/// is checked in full. A write that reported an error can still have landed, so the ref read back
/// decides.
fn write_named_head(
    pallet: &str,
    expected: Option<&str>,
    new: &str,
    served: redaction_utils::Served,
    preconditions: &pallet_utils::RefPreconditions,
    report: &mut LowerReport,
    moved: LowerOutcome,
) -> Result<(), String> {
    let error = match pallet_utils::adopt_pallet_head(pallet, expected, new, served, preconditions)
    {
        Ok(()) => {
            record_served_head(pallet, served.head);
            report.outcome = Some(moved);
            return Ok(());
        }
        Err(error) => error,
    };

    match error {
        // Another writer already put the pallet where this lower would have.
        pallet_utils::RefUpdateError::Moved(found) if found.found.as_deref() == Some(new) => {
            record_served_head(pallet, served.head);
            report.outcome = Some(LowerOutcome::UpToDate);
            Ok(())
        }
        // Not the behind refusal: its remedy, a shift, would carry this bay onto the pallet.
        pallet_utils::RefUpdateError::Moved(found) => {
            Err(format!("{} Run \"forklift lower {}\" again.", found, pallet))
        }
        // A failure can carry a framed refusal (a move of the origin pending, say), so it is
        // composed around, never inside, a new message.
        pallet_utils::RefUpdateError::Failed(error) => {
            match pallet_utils::get_pallet_head(pallet) {
                Ok(head) if head.as_deref() == Some(new) => {
                    record_served_head(pallet, served.head);
                    Err(forklift_core::error::prefix_message(
                        &format!(
                            "Pallet \"{}\" now holds parcel {}, but its write reported an error",
                            pallet, new
                        ),
                        error,
                    ))
                }
                Ok(_) => Err(forklift_core::error::prefix_message(
                    &format!("Pallet \"{}\" was not moved", pallet),
                    error,
                )),
                Err(read) => Err(forklift_core::error::prefix_message(
                    &format!(
                        "Writing pallet \"{}\" failed, and reading it back failed too ({}), so it may or may not \
                hold parcel {}. The write's error",
                        pallet, read, new
                    ),
                    error,
                )),
            }
        }
        refused => Err(refused.into()),
    }
}

/// Refuse when a bay stands on `pallet`, which has no ref here. A bay whose position cannot be
/// read might stand on it, so it refuses too, naming that bay.
fn refuse_a_bay_on_unborn(pallet: &str) -> Result<(), String> {
    let bays = std::iter::once((None, forklift_core::globals::forklift_root())).chain(
        bay_utils::list_bays()?.into_iter().map(|name| {
            let dir = bay_utils::bay_state_dir(&name);
            (Some(name), dir)
        }),
    );

    for (name, dir) in bays {
        let which = match &name {
            Some(name) => format!("Bay \"{}\"", name),
            None => "The warehouse's own working tree".to_string(),
        };

        let position = pallet_utils::read_position_in(&dir).map_err(|error| {
            forklift_core::error::prefix_message(
                &format!(
                    "Cannot tell whether {} stands on pallet \"{}\"",
                    which.to_lowercase(),
                    pallet
                ),
                error,
            )
        })?;

        if position.pallet == pallet {
            return Err(format!(
                "{} stands on pallet \"{}\", which has nothing stacked here; creating it at the \
                remote's head would leave it nothing to catch up from. Run \"forklift lower\" there \
                instead.",
                which, pallet
            ));
        }
    }

    Ok(())
}

/// What a lower did to the pallet it lowered.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LowerOutcome {
    /// The local pallet was already at the remote head.
    UpToDate,

    /// The local pallet is ahead of the remote (lift to publish).
    Ahead,

    /// The local pallet fast-forwarded to the remote head.
    Lowered,

    /// The pallet did not exist here, and now points at the remote head. Only a named lower, of a
    /// pallet other than the current one, creates one.
    Created,

    /// The remote head held a name no client can check out, and the pallet now points at a repair
    /// parcel stacked on it (`repair`); `forklift lift` publishes it.
    Repaired,

    /// The local pallet and the remote had diverged, and the remote's head (or, with `repair`, a
    /// repair stacked on it) was merged in cleanly: the merge parcel (`merged`) is stacked, and
    /// `forklift lift` publishes it.
    Merged,
}

/// The repair parcel a `--repair` lower stacked.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct RepairReport {
    /// The repair parcel, whose only parent is the remote head.
    pub(crate) parcel: String,

    /// The paths it removed, in name order.
    pub(crate) removed: Vec<String>,
}

/// A meta pallet that failed to sync, and why.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize, Clone)]
pub(crate) struct MetaPalletFailure {
    /// The pallet's wire ref, e.g. `@kv`.
    pub(crate) pallet: String,

    pub(crate) error: String,
}

impl MetaPalletFailure {
    /// A failure carrying a refusal's human message with its next step folded in: the frame never
    /// reaches the `--json` report or the joined error, which carries no code of its own.
    pub(crate) fn new(pallet: String, error: String) -> MetaPalletFailure {
        let error = forklift_core::error::CoreError::from(error).to_string();

        MetaPalletFailure { pallet, error }
    }
}

/// One side's value at a conflicted path.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize, Clone)]
pub(crate) struct MetaConflictSide {
    /// The value, as the pallet shows it; absent when this side removed it.
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<String>,

    /// The key id the value is stamped with, when there is a readable value written with a key.
    #[serde(skip_serializing_if = "Option::is_none")]
    signer: Option<String>,

    /// The operator a readable value written without a key declares.
    #[serde(skip_serializing_if = "Option::is_none")]
    operator: Option<String>,
}

/// A path both sides changed differently since they last agreed.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize, Clone)]
pub(crate) struct MetaConflictEntry {
    /// The path as `--keep` spells it, e.g. `<subject>/<key>` on `@kv`.
    path: String,

    ours: MetaConflictSide,
    theirs: MetaConflictSide,
}

/// A meta pallet that conflicted, with every conflicted path. Nothing was lifted for it.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize, Clone)]
pub(crate) struct MetaPalletConflicts {
    /// The pallet's wire ref, e.g. `@kv`.
    pallet: String,

    conflicts: Vec<MetaConflictEntry>,
}

/// The result of a lower: the trust sync that ran first, then the pallet's outcome.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct LowerReport {
    /// The genesis of the remote's trust anchor, when it was adopted on this first contact.
    #[serde(skip_serializing_if = "Option::is_none")]
    adopted_genesis: Option<String>,

    /// Whether the office pallet moved with the remote.
    office_moved: bool,

    /// Meta pallets (e.g. `@manifest`) fast-forwarded or adopted from the remote.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    meta_adopted: Vec<String>,

    /// Meta pallets (e.g. `@kv`) whose local net change was replayed onto the remote head and
    /// lifted.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    meta_replayed: Vec<String>,

    /// Cells a replay re-signed under the current key, as `<pallet> <path>`: their stamp was
    /// one of the operator's own older keys, or the operator's own from before trust.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    meta_restamped: Vec<String>,

    /// Meta pallets that conflicted. Never in a successful report: their paths are carried in
    /// the `meta_conflict` error's details.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    meta_conflicts: Vec<MetaPalletConflicts>,

    /// Meta pallets that failed to sync. Never in a successful report.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    meta_failed: Vec<MetaPalletFailure>,

    pallet: String,

    /// What happened to the pallet lowered (`pallet`); always present in a successful report.
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<LowerOutcome>,

    head: String,
    fetched_objects: usize,
    fetched_signatures: usize,

    /// Why the remote's batch download stopped being used, when it did. Absent when it stayed open.
    #[serde(skip_serializing_if = "Option::is_none")]
    batch_lane: Option<BatchLaneClosure>,

    /// The repair parcel the pallet now points at, when the outcome is `repaired`, or the one merged
    /// in, when it is `merged` from a diverged pallet's repair.
    #[serde(skip_serializing_if = "Option::is_none")]
    repair: Option<RepairReport>,

    /// The merge parcel stacked, when the outcome is `merged`.
    #[serde(skip_serializing_if = "Option::is_none")]
    merged: Option<String>,

    /// What was done about the redactions the remote reports applied: those applied here, and the
    /// copies deleted and kept. Absent when this command applied none; `redact apply` finishes a
    /// deletion an earlier command left owed.
    #[serde(skip_serializing_if = "Option::is_none")]
    redactions: Option<redact::Settled>,
}

impl LowerReport {
    /// The human lines of an exit after the meta pallets synced, the landed set's printed from
    /// `landed`: only the trust and meta lines when the pallet itself failed (`lowered` false).
    fn render_with(&self, landed: &Landed, lowered: bool) -> Shown {
        self.render_trust();
        let shown = landed.lines();
        self.render_unlanded();

        if lowered {
            self.render_pallet();
        }

        shown
    }

    /// The trust lines and the meta pallets adopted: what synced from the remote first.
    fn render_trust(&self) {
        if let Some(genesis) = &self.adopted_genesis {
            println!(
                "Adopted the remote's trust anchor (genesis {}); every parcel is signed from now on.",
                forklift_core::error::sanitize(genesis)
            );
        }

        if self.office_moved {
            println!("Office pallet updated from the remote.");
        }

        for pallet in &self.meta_adopted {
            println!("Updated the {} pallet from the remote.", pallet);
        }
    }

    /// The meta pallets that conflicted or failed: nothing was lifted for them.
    fn render_unlanded(&self) {
        for pallet in &self.meta_conflicts {
            println!(
                "{} changed differently on both sides; nothing was lifted for it:",
                pallet.pallet
            );

            for conflict in &pallet.conflicts {
                println!("  {}", forklift_core::error::sanitize(&conflict.path));
                println!("    ours:   {}", describe_side(&conflict.ours));
                println!("    theirs: {}", describe_side(&conflict.theirs));
            }
        }

        for failure in &self.meta_failed {
            println!(
                "Could not sync {}: {}",
                failure.pallet,
                forklift_core::error::sanitize(&failure.error)
            );
        }
    }
}

fn describe_side(side: &MetaConflictSide) -> String {
    match (&side.value, &side.signer, &side.operator) {
        (Some(value), Some(signer), _) => format!(
            "\"{}\" (key {})",
            forklift_core::error::sanitize(value),
            kv_utils::short(signer)
        ),
        (Some(value), None, Some(operator)) => format!(
            "\"{}\" (unsigned, by {})",
            forklift_core::error::sanitize(value),
            forklift_core::error::sanitize(operator)
        ),
        (Some(value), None, None) => format!("\"{}\"", forklift_core::error::sanitize(value)),
        (None, _, _) => "(removed)".to_string(),
    }
}

impl CommandOutput for LowerReport {
    fn render_human(&self) {
        self.render_trust();
        landed::print_lower_lines(&self.meta_replayed, &self.meta_restamped);
        self.render_unlanded();
        self.render_pallet();
    }
}

impl LowerReport {
    /// The working pallet's lines: what happened to it, then the redactions and the batch lane.
    fn render_pallet(&self) {
        match self.outcome {
            None => {}
            Some(LowerOutcome::UpToDate) => {
                println!("Already up to date: pallet \"{}\" is at the remote head.", self.pallet);
            }
            Some(LowerOutcome::Ahead) => {
                println!(
                    "The local pallet \"{}\" is ahead of the remote; \"forklift lift\" from it to publish it.",
                    self.pallet
                );
            }
            Some(LowerOutcome::Lowered) => {
                println!(
                    "Lowered pallet \"{}\" to {} ({} object(s) and {} signature(s) fetched).",
                    self.pallet, self.head, self.fetched_objects, self.fetched_signatures
                );
            }
            Some(LowerOutcome::Created) => {
                println!(
                    "Created pallet \"{}\" at the remote's head {} ({} object(s) and {} signature(s) \
                    fetched); \"forklift shift {}\" moves this bay onto it.",
                    self.pallet,
                    self.head,
                    self.fetched_objects,
                    self.fetched_signatures,
                    self.pallet
                );
            }
            Some(LowerOutcome::Repaired) => {
                let repair = self
                    .repair
                    .as_ref()
                    .map(|repair| (repair.parcel.as_str(), repair.removed.join("\", \"")))
                    .unwrap_or_default();
                println!(
                    "Repaired the remote's head {} of pallet \"{}\": parcel {} removes \"{}\", which no \
                    client can check out. \"forklift lift\" publishes it.",
                    self.head,
                    self.pallet,
                    repair.0,
                    forklift_core::error::sanitize(&repair.1)
                );
            }
            Some(LowerOutcome::Merged) => {
                let theirs = match &self.repair {
                    Some(repair) => {
                        format!("a repair ({}) of the remote's head {}", repair.parcel, self.head)
                    }
                    None => format!("the remote's head {}", self.head),
                };
                println!(
                    "Merged {} into pallet \"{}\", which had diverged from it: parcel {} ({} object(s) and {} \
                    signature(s) fetched). \"forklift lift\" publishes it.",
                    theirs,
                    self.pallet,
                    self.merged.as_deref().unwrap_or_default(),
                    self.fetched_objects,
                    self.fetched_signatures
                );
            }
        }

        if let Some(redactions) = &self.redactions {
            redactions.render_human();
        }

        output::print_batch_lane(self.batch_lane);
    }
}

/// Apply, before lower or clone writes a user pallet's head, every redaction the remote at `url`,
/// whose handshake is `info`, reports applied and nothing here names. A fetch never asks the remote
/// for a file it reports applied, so the head's history may name content this warehouse never
/// held, and the head write holds that absence only for a redaction applied here, from a cell of
/// this warehouse's own `@redactions`: so this runs once the meta pallets are adopted. Its copies
/// are deleted once the command went through ([`settle_redactions`]). A failure only warns: a head
/// write that needed the redaction then refuses history it lacks content for.
///
/// # Returns
/// The redactions this applied; none when the apply failed.
pub(crate) fn apply_reported(
    url: &str,
    info: &forklift_core::model::remote::WarehouseInfo,
) -> Vec<String> {
    let report = forklift_core::util::applied_redactions::RemoteReport::of(url, info);

    redact::apply_on_report(&report).unwrap_or_else(|why| {
        output::warn_redactions_unsettled(&format!(
            "The redactions the remote reports applied were not applied here: {}",
            why.trim_end()
        ));
        Vec::new()
    })
}

/// The content the remote whose handshake is `info` reports redacted and applied.
pub(crate) fn reported_applied(
    info: &forklift_core::model::remote::WarehouseInfo,
) -> std::collections::HashSet<String> {
    info.applied_redactions().into_iter().map(str::to_string).collect()
}

/// Refuse, as `content_redacted`, history `client`'s fetch left out content of (see
/// [`RemoteClient::skip_files`]) when this warehouse has not applied that redaction: the remote
/// no longer serves the content, and a head write here would find the history incomplete. Content
/// the remote's host withholds passes ([`RemoteClient::leaves_out_withheld`]): the walk that left it
/// out recorded it unavailable where this warehouse lacks it.
///
/// [`RemoteClient::skip_files`]: forklift_core::util::remote_utils::RemoteClient::skip_files
/// [`RemoteClient::leaves_out_withheld`]: forklift_core::util::remote_utils::RemoteClient::leaves_out_withheld
pub(crate) fn refuse_unapplied_skips(
    client: &forklift_core::util::remote_utils::RemoteClient,
) -> Result<(), String> {
    let skipped = client.skipped_files();

    if skipped.is_empty() {
        return Ok(());
    }

    let applied = forklift_core::util::applied_redactions::read_applied()?;
    let mut unapplied: Vec<String> = skipped
        .into_iter()
        .filter(|hash| !applied.contains(hash) && !client.leaves_out_withheld(hash))
        .collect();

    unapplied.sort();

    match unapplied.into_iter().next() {
        Some(hash) => Err(forklift_core::util::applied_redactions::unapplied_skip_refusal(&hash)),
        None => Ok(()),
    }
}

/// Apply the redactions the remote at `url`, whose handshake is `info`, reports applied, once the
/// pallet has landed and nothing here names their content any more, and delete the copies of
/// those and of `early`, the ones [`apply_reported`] applied before the pallet's head was written.
/// Deleting needs the store exclusive, so when something was applied `store_access`, this
/// command's shared hold, is released first: everything the command writes is published by then.
/// A failure only warns, naming `redact apply`, since the lower itself went through; a deletion
/// owed by an earlier command is left to `redact apply` too.
///
/// # Returns
/// What was applied, deleted and kept; `None` when nothing was applied, here or early.
pub(crate) fn settle_redactions(
    url: &str,
    info: &forklift_core::model::remote::WarehouseInfo,
    early: Vec<String>,
    store_access: &mut Option<forklift_core::util::lock_utils::StoreAccessLock>,
) -> Option<redact::Settled> {
    let later = apply_reported(url, info);
    let applied: Vec<String> = early.into_iter().chain(later).collect();

    if applied.is_empty() {
        return None;
    }

    drop(store_access.take());

    Some(redact::settle_applied(applied))
}

/// Warn that `early`, the redactions [`apply_reported`] applied, keep their copies here, because
/// the command did not go through and so never settled them; `redact apply` deletes them.
pub(crate) fn warn_applied_unsettled(early: &[String]) {
    if early.is_empty() {
        return;
    }

    output::warn_redactions_unsettled(&format!(
        "The redactions of {} were applied here, as the remote reports them applied, but the command \
        did not go through, so their copies here are not deleted yet.",
        early.join(", ")
    ));
}

/// Refuse a lower whose diff (`ops` and `removed_dirs`) reaches a path with a local change: it
/// cannot write or remove that path, or the directory around it, and keep the change. Changes
/// the diff leaves alone are carried across it. Untracked files are judged by the collision check.
fn refuse_carried_overlaps(
    carried: &[shift_utils::CarriedEntry],
    ops: &[shift_utils::FileOp],
    removed_dirs: &[String],
) -> Result<(), String> {
    let overlaps = shift_utils::carried_overlaps(carried, ops, removed_dirs);

    if overlaps.is_empty() {
        return Ok(());
    }

    const SHOWN: usize = 10;
    let mut named = overlaps
        .iter()
        .take(SHOWN)
        .map(|path| format!("\"{}\"", path.escape_debug()))
        .collect::<Vec<_>>()
        .join(", ");
    if overlaps.len() > SHOWN {
        named.push_str(&format!(" and {} more", overlaps.len() - SHOWN));
    }

    Err(format!(
        "Lowering would change {}, which {} local changes. Stack them, restore them, or park them \
        first (see \"forklift stocktake\" for the details).",
        named,
        if overlaps.len() == 1 { "has" } else { "have" }
    ))
}

/// Conflict resolutions, by bare pallet name, then cell path.
pub(crate) type Keeps = BTreeMap<String, BTreeMap<String, KeepSide>>;

/// Parse `--keep` values (`@<pallet>:<path>=ours|theirs`) into cell paths, before anything is
/// fetched. Only a meta pallet takes resolutions, and it is spelled with its `@` as everywhere
/// else on the command line; a bare name is refused rather than read as the meta pallet.
fn parse_keeps(specs: &[String]) -> Result<Keeps, String> {
    let mut keeps = Keeps::new();

    for spec in specs {
        let malformed = || {
            format!(
                "\"--keep {}\" is not of the form @<pallet>:<path>=ours|theirs, as in \
            @kv:<subject>/<key>=theirs.",
                spec
            )
        };

        let (target, side) = spec.rsplit_once('=').ok_or_else(malformed)?;
        let (pallet, spelled) = target.split_once(':').ok_or_else(malformed)?;

        let side = match side {
            "ours" => KeepSide::Ours,
            "theirs" => KeepSide::Theirs,
            _ => return Err(malformed()),
        };

        // A bare name is never read as the meta pallet. The `@` spelling is suggested only when
        // it would be accepted; any other bare name is the malformed case.
        let Some(pallet) = pallet.strip_prefix(pallet_utils::META_QUALIFIER) else {
            if meta_tree::meta_rules(pallet)
                .is_none_or(|rules| rules.resolution_path(spelled).is_err())
            {
                return Err(malformed());
            }
            return Err(format!(
                "\"--keep {}\" names the pallet without its \"{}\": a resolution names a meta \
                pallet, as in --keep {}{}.",
                spec,
                pallet_utils::META_QUALIFIER,
                pallet_utils::META_QUALIFIER,
                spec
            ));
        };

        let rules = meta_tree::meta_rules(pallet).ok_or(format!(
            "\"--keep {}\": @{} takes no resolutions; it is not reconciled path by path.",
            spec, pallet
        ))?;

        let path = rules
            .resolution_path(spelled)
            .map_err(|why| format!("\"--keep {}\": {}", spec, why))?;

        if keeps.entry(pallet.to_string()).or_default().insert(path, side).is_some() {
            return Err(format!(
                "\"--keep {}\" names a path another --keep already resolves.",
                spec
            ));
        }
    }

    Ok(keeps)
}

/// What syncing the meta pallets did, pallet by pallet.
#[derive(Default)]
struct MetaSync {
    adopted: Vec<String>,
    conflicts: Vec<MetaPalletConflicts>,
    failed: Vec<MetaPalletFailure>,

    /// The one command that drops what holds every held pallet, when no pallet's own drop does
    /// ([`drop_all`]).
    drop_all: Option<String>,
}

/// How one diverged meta pallet was reconciled.
pub(crate) enum Reconciled {
    /// Replayed onto the remote head and lifted.
    Replayed,

    /// The remote head already held the local net change; the local head moved to it.
    Adopted,

    /// Both sides changed some paths differently. Nothing moved.
    Conflicts(MetaPalletConflicts),
}

/// Why a replay did not go through.
pub(crate) enum ReplayRefusal {
    /// Refused, with every way out in the message.
    Refused(String),

    /// Held or refused with a way out that drops local changes, which a lift or a lower that
    /// holds several meta pallets offers as one command for all of them ([`drop_all`]).
    Held(Box<HeldDrop>),
}

impl From<String> for ReplayRefusal {
    fn from(why: String) -> Self {
        ReplayRefusal::Refused(why)
    }
}

impl From<pallet_utils::RefUpdateError> for ReplayRefusal {
    fn from(refused: pallet_utils::RefUpdateError) -> Self {
        ReplayRefusal::Refused(refused.into())
    }
}

impl ReplayRefusal {
    /// The refusal with its own drop: a command for this pallet alone.
    pub(crate) fn alone(self) -> String {
        match self {
            ReplayRefusal::Refused(why) => why,
            ReplayRefusal::Held(held) => held.own(),
        }
    }
}

/// A replay's refusal whose way out includes dropping the local changes at `dropped`, and what a
/// command that drops them, alone or with other pallets' drops, is built from.
pub(crate) struct HeldDrop {
    /// A framed refusal the rest is appended to, keeping its code; `None` when `fact` is the whole.
    why: Option<String>,

    /// What holds the pallet, and any way out other than the drop, as one unfinished sentence.
    fact: String,

    /// "<what> with" the command that drops them for this pallet alone, and its note.
    drop: String,

    /// The pallet's bare name and rules.
    name: String,
    rules: &'static dyn PalletRules,

    /// The run's resolutions for this pallet, which a drop repeats.
    keep: BTreeMap<String, KeepSide>,

    /// The cell paths to drop.
    dropped: Vec<String>,

    /// What the drop takes, as "the tag", "the records", "the local changes".
    what: &'static str,

    /// What the drop takes beyond its paths, for the note ([`meta_tree::drop_note`]).
    also: Vec<String>,

    /// Whether the note names the resolved paths a drop moved up to: not when `what` already says
    /// every local change goes.
    widens: bool,

    /// A sentence told after the fact and its drop, as a lift's hint at a refused change.
    then: Option<String>,
}

impl HeldDrop {
    /// Held `@haul` merge records: `fact` says what holds them and how they go, and the drop keeps
    /// the remote's side of each record and repeats the run's resolutions `keep`.
    pub(crate) fn haul(
        fact: String,
        held: &[haul_utils::HeldMerge],
        keep: &BTreeMap<String, KeepSide>,
    ) -> Result<Box<HeldDrop>, String> {
        Ok(Box::new(HeldDrop {
            why: None,
            fact,
            drop: haul_utils::drop_held(held, keep)?,
            name: haul_utils::HAUL_PALLET_NAME.to_string(),
            rules: &haul_utils::HaulRules,
            keep: keep.clone(),
            dropped: haul_utils::drop_paths(held)?,
            what: haul_utils::drop_what(held),
            also: haul_utils::fresh_note(held).into_iter().collect(),
            widens: true,
            then: None,
        }))
    }

    /// Held `@tags` tags: `fact` says what holds them and how they go, and the drop keeps the
    /// remote's side of each tag and repeats the run's resolutions `keep`.
    pub(crate) fn tags(
        fact: String,
        held: &[tag_utils::PublishedTag],
        keep: &BTreeMap<String, KeepSide>,
    ) -> Result<Box<HeldDrop>, String> {
        Ok(Box::new(HeldDrop {
            why: None,
            fact,
            drop: tag_utils::drop_held(held, keep)?,
            name: tag_utils::TAGS_PALLET_NAME.to_string(),
            rules: &tag_utils::TagsRules,
            keep: keep.clone(),
            dropped: tag_utils::drop_paths(held)?,
            what: tag_utils::drop_what(held),
            also: Vec::new(),
            widens: true,
            then: None,
        }))
    }

    /// The same hold, with `then` told after its fact and drop.
    pub(crate) fn then(mut self: Box<Self>, then: Option<String>) -> Box<HeldDrop> {
        self.then = then;
        self
    }

    /// The refusal with its own drop: a command for this pallet alone.
    pub(crate) fn own(&self) -> String {
        self.told(&format!("; or drop {}", self.drop))
    }

    /// `fact`, finished with `tail` and a period, and appended to `why` when there is one; then
    /// `then`.
    fn told(&self, tail: &str) -> String {
        let text = format!("{}{}.", self.fact, tail);

        let told = match &self.why {
            Some(why) => forklift_core::error::append_to_message(why.clone(), &text),
            None => text,
        };

        match &self.then {
            Some(then) => forklift_core::error::append_to_message(told, then),
            None => told,
        }
    }
}

/// Adopt the remote's non-office meta pallets and reconcile any that diverged, each on its own,
/// recording in `landed` the replays the remote took and the cells they re-signed, at the remote
/// write, so a replay whose local head then failed to move is named all the same.
/// Each one — `@kv`, `@manifest`, `@tags`, `@haul` — replays its local net change onto the
/// remote head as one parcel and lifts it. A pallet with no rules that diverged fails with its
/// name.
async fn sync_meta(
    client: &RemoteClient,
    info: &forklift_core::model::remote::WarehouseInfo,
    keeps: &Keeps,
    landed: &mut Landed,
) -> MetaSync {
    let adopt = remote_utils::adopt_meta_pallets(client, info).await;

    let mut sync = MetaSync {
        adopted: adopt.adopted,
        failed: adopt
            .failed
            .into_iter()
            .map(|(pallet, error)| MetaPalletFailure::new(pallet, error))
            .collect(),
        ..MetaSync::default()
    };

    // A pallet only this side moved needs no reconciling, so lower leaves it for lift — unless a
    // resolution names it. Then it replays onto the remote head like a diverged one, which is
    // how "theirs" drops a local change the remote will not admit (a tag cut by an admin who
    // was demoted before lifting it).
    // A pallet the remote does not hold yet has no remote side, yet a resolution may name it:
    // "theirs" there drops local changes from the root parcel the replay stacks in place of the
    // local chain.
    let named_ahead = adopt
        .ahead
        .iter()
        .filter(|(name, _)| keeps.contains_key(name))
        .map(|(name, remote_head)| (name.clone(), Some(remote_head.as_str())));
    let named_unborn = keeps
        .keys()
        .filter(|name| {
            !info.pallets.contains_key(&pallet_utils::PalletRef::meta(name.as_str()).to_wire())
        })
        .filter(|name| matches!(pallet_utils::get_meta_pallet_head(name), Ok(Some(_))))
        .map(|name| (name.clone(), None));
    let replays: Vec<(String, Option<&str>)> = adopt
        .diverged
        .iter()
        .map(|(name, remote_head)| (name.clone(), Some(remote_head.as_str())))
        .chain(named_ahead)
        .chain(named_unborn)
        .collect();
    let no_keeps = BTreeMap::new();

    // The pallets that conflicted, whose resolutions were checked against their conflicts and are
    // still to be resolved; and those held with a drop, by their place in `failed`.
    let mut conflicted: Vec<(&str, &'static dyn PalletRules)> = Vec::new();
    let mut held: Vec<(usize, Box<HeldDrop>)> = Vec::new();

    for (name, remote_head) in &replays {
        let wire = pallet_utils::PalletRef::meta(name).to_wire();
        let keep = keeps.get(name).unwrap_or(&no_keeps);

        let Some(rules) = meta_tree::meta_rules(name) else {
            let error = format!(
                "The @{} pallet diverged from the remote and has no rules to replay it.",
                name
            );
            sync.failed.push(MetaPalletFailure::new(wire, error));
            continue;
        };

        match replay(client, info, name, rules, *remote_head, None, "lower", keep, landed).await {
            // Recorded at the remote write, only when the remote took the replay.
            Ok(Reconciled::Replayed) => {}
            Ok(Reconciled::Adopted) => sync.adopted.push(wire),
            Ok(Reconciled::Conflicts(conflicts)) => {
                conflicted.push((name, rules));
                sync.conflicts.push(conflicts);
            }
            Err(ReplayRefusal::Refused(error)) => {
                sync.failed.push(MetaPalletFailure::new(wire, error))
            }
            Err(ReplayRefusal::Held(drop)) => {
                held.push((sync.failed.len(), drop));
                sync.failed.push(MetaPalletFailure::new(wire, String::new()));
            }
        }
    }

    // Any other pallet a resolution names has nothing to resolve; say so, unless it already
    // failed for a reason of its own.
    for pallet in keeps.keys() {
        let wire = pallet_utils::PalletRef::meta(pallet).to_wire();
        let replayed = replays.iter().any(|(name, _)| name == pallet)
            || adopt.ahead.iter().any(|(name, _)| name == pallet);

        if replayed || sync.failed.iter().any(|failure| failure.pallet == wire) {
            continue;
        }

        let error = match pallet_utils::get_meta_pallet_head(pallet) {
            Err(error) => error,
            Ok(_) => {
                format!(
                    "{} holds no local change the remote lacks, so there is nothing for --keep to \
                    resolve.",
                    wire
                )
            }
        };

        sync.failed.push(MetaPalletFailure::new(wire, error));
    }

    sync.drop_all = settle_held(&mut sync.failed, held, keeps, &conflicted);

    sync
}

/// Write each held pallet's refusal into its place in `failed` (`held` gives the place), and return
/// the one command that drops what holds them all ([`drop_all`]), when no pallet's own drop is it.
/// Each held pallet's own drop repeats only its own resolutions. When another pallet is held too,
/// or one that conflicted has resolutions given, that drop would bring back what the other holds or
/// resolves: each refusal then leaves its drop out, and the one command is printed after them.
pub(crate) fn settle_held(
    failed: &mut [MetaPalletFailure],
    held: Vec<(usize, Box<HeldDrop>)>,
    keeps: &Keeps,
    conflicted: &[(&str, &'static dyn PalletRules)],
) -> Option<String> {
    let drops: Vec<&HeldDrop> = held.iter().map(|(_, drop)| &**drop).collect();
    let drop_all = drop_all(&drops, keeps, conflicted);

    for (at, drop) in held {
        let error = match drop_all {
            Some(_) => drop.told(""),
            None => ReplayRefusal::Held(drop).alone(),
        };

        failed[at] = MetaPalletFailure::new(failed[at].pallet.clone(), error);
    }

    drop_all
}

/// The one `forklift lower` that drops what holds every pallet in `held` and repeats the
/// resolutions in `keeps` still to be resolved: each held pallet's own ([`meta_tree::drop_keeps`]),
/// then those of each `conflicted` pallet, which were checked against its conflicts. Any other
/// pallet's are left out: one that went through holds nothing for them to resolve, and one refused
/// may have been refused for them, so repeated they could stop the command. Left out, the command
/// does not resolve them: a pallet that diverged lists its conflict again, and one replayed only
/// because a resolution named it (one only this side moved, or one the remote lacks) is not
/// replayed at all, its refusal printed beside the command. As "Or drop <what> of <pallet> and …
/// at once with \"…\" (note)." `None` when a pallet's own drop is that command already: one held
/// pallet and no other resolution to repeat.
fn drop_all(
    held: &[&HeldDrop],
    keeps: &Keeps,
    conflicted: &[(&str, &'static dyn PalletRules)],
) -> Option<String> {
    let pending: Vec<(&str, &'static dyn PalletRules, &BTreeMap<String, KeepSide>)> = conflicted
        .iter()
        .filter_map(|(name, rules)| keeps.get(*name).map(|keep| (*name, *rules, keep)))
        .collect();

    if held.is_empty() || (held.len() == 1 && pending.is_empty()) {
        return None;
    }

    let mut flags = Vec::new();
    let mut also = Vec::new();
    let mut widened = Vec::new();

    for drop in held {
        let keeps = meta_tree::drop_keeps(&drop.name, drop.rules, &drop.keep, &drop.dropped);
        flags.extend(keeps.flags);
        also.extend(drop.also.iter().cloned());

        if drop.widens {
            widened.extend(keeps.widened);
        }
    }

    for (name, rules, keep) in pending {
        flags.extend(meta_tree::drop_keeps(name, rules, keep, &[]).flags);
    }

    let what: Vec<String> = held
        .iter()
        .map(|drop| {
            format!("{} of {}", drop.what, pallet_utils::PalletRef::meta(&drop.name).to_wire())
        })
        .collect();

    Some(format!(
        "Or drop {} at once with \"forklift lower {} --confirm\"{}.",
        landed::join_parts(&what),
        flags.join(" "),
        meta_tree::drop_note(&also, &widened)
    ))
}

/// Replay a meta pallet's local net change onto the remote head — or, when the remote holds no
/// head (`None`), as a root parcel — and lift the result. The remote's new parcels were
/// verified when they were adopted. The local head moves only once the remote has accepted the
/// replayed parcel. `landed` is `(pallet, head)` for a working pallet lifted just before, which
/// stands in for the handshake's head of it when a `@haul` merge record or a `@tags` tag waits
/// for it;
/// `command` is the one to run again once such a record can go. The pallet and the cells it
/// re-signed go into `record` as soon as the remote accepts the replay, before the local head
/// moves.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn replay(
    client: &RemoteClient,
    info: &forklift_core::model::remote::WarehouseInfo,
    name: &str,
    rules: &'static dyn PalletRules,
    remote_head: Option<&str>,
    landed: Option<(&str, &str)>,
    command: &str,
    keep: &BTreeMap<String, KeepSide>,
    record: &mut Landed,
) -> Result<Reconciled, ReplayRefusal> {
    let wire = pallet_utils::PalletRef::meta(name).to_wire();
    let local = pallet_utils::get_meta_pallet_head(name)?
        .ok_or(format!("{} has no local head to replay.", wire))?;

    let base = match remote_head {
        Some(remote_head) => meta_tree::linear_common_ancestor(&local, remote_head)?,
        None => None,
    };

    // Planned under the office alone, so a resolution that drops every local change needs no key;
    // the office also recognises a local cell the remote already holds re-signed.
    let office = audit_utils::local_meta_office()?;
    let planned = meta_tree::plan_replay(
        name,
        rules,
        base.as_deref(),
        &local,
        remote_head,
        office.as_ref().map(|office| &office.state),
        keep,
    );

    let plan = match planned {
        Ok(plan) => plan,
        Err(ReplayError::Conflicts(conflicts)) => {
            return Ok(Reconciled::Conflicts(describe_conflicts(&wire, rules, &conflicts)?));
        }
        Err(ReplayError::Refused(why)) => return Err(why.into()),
    };

    // Every local change is on the remote already or dropped by a resolution. Nothing is signed,
    // so an operator the office no longer lets sign can still drop what the remote refuses. With
    // no remote head there is nothing to move to: the replay stacks an empty root instead.
    if let (true, Some(remote_head)) = (plan.is_empty(), remote_head) {
        pallet_utils::update_meta_pallet_head_served(
            name,
            Some(&local),
            remote_head,
            remote_head,
            &pallet_utils::RefPreconditions::NONE,
        )?;
        return Ok(Reconciled::Adopted);
    }

    // A replay of @haul publishes its merge records only once the remote's target holds their
    // parcels, as a lift does. Judged after the empty plan, so dropping the records still works.
    let local_cells = meta_tree::cells_at(name, &local, rules)?;

    if name == haul_utils::HAUL_PALLET_NAME {
        let remote_target_head = |target: &str| match landed {
            Some((pallet, head)) if pallet == target => Some(head.to_string()),
            _ => info.pallets.get(target).cloned(),
        };
        let held = haul_utils::held_merges(
            plan.changes(),
            local_cells.as_deref(),
            plan.theirs_cells(),
            &remote_target_head,
        )?;

        if !held.is_empty() {
            let mut targets: Vec<String> =
                held.iter().map(|merge| format!("\"forklift lower {}\"", merge.target)).collect();
            targets.sort();
            targets.dedup();

            let fact = format!(
                "{}. Once the remote's target holds the parcel (an operator who may write it lifts it \
                there) and this warehouse holds that head ({} fetches it), run \"forklift {}\" \
                again",
                haul_utils::describe_held(&held),
                targets.join(" and "),
                command
            );

            return Err(ReplayRefusal::Held(HeldDrop::haul(fact, &held, keep)?));
        }
    }

    // A replay of @tags publishes a tag only once the remote holds its parcel, as a lift does.
    if name == tag_utils::TAGS_PALLET_NAME {
        let published = tag_utils::published_tags(plan.changes())?;
        let held = remote_utils::held_tags(client, info, landed, published).await;

        if !held.is_empty() {
            let fact = format!(
                "{}. Once a pallet of the remote holds the parcel (\"forklift lift\" from a pallet whose \
                history holds it here, if one does, sends it), run \"forklift {}\" again",
                tag_utils::describe_held(&held),
                command
            );

            return Err(ReplayRefusal::Held(HeldDrop::tags(fact, &held, keep)?));
        }
    }

    let actor = config_utils::get_operator()?;
    let writer = match office {
        None => MetaWriter::Unsigned,
        Some(office) => {
            let (_, signing_key_id) = office::signing_key_in(&office, &actor).map_err(|why| {
                no_key_refusal(why, name, rules, &plan, keep, remote_head.is_some())
            })?;

            MetaWriter::Signed {
                office: Box::new(office),
                signer: MetaSigner::local(&signing_key_id),
            }
        }
    };

    let description = match remote_head {
        Some(_) => format!("Replayed the local {} onto the remote's.", wire),
        None => format!("Replayed the local {} as the remote's first parcel.", wire),
    };
    let replayed = meta_tree::replay_meta_pallet(name, rules, &writer, &plan, &actor, &description);

    let parcel = match replayed {
        Ok(Some(parcel)) => parcel,
        Ok(None) => {
            let remote_head = remote_head
                .ok_or(format!("The replay of {} onto no remote head stacked nothing.", wire))?;
            pallet_utils::update_meta_pallet_head_served(
                name,
                Some(&local),
                remote_head,
                remote_head,
                &pallet_utils::RefPreconditions::NONE,
            )?;
            return Ok(Reconciled::Adopted);
        }
        Err(ReplayError::Conflicts(conflicts)) => {
            return Ok(Reconciled::Conflicts(describe_conflicts(&wire, rules, &conflicts)?));
        }
        Err(ReplayError::Refused(why)) => return Err(why.into()),
    };

    // The cells the replay re-signed: in the replayed parcel under the current key, stamped
    // with another key on the local side. Reported once the replay is lifted, whatever happens
    // to the local head after.
    let own = writer.stamp(&actor);
    let mut resigned = Vec::new();

    let remote_cells = match remote_head {
        Some(remote_head) => meta_tree::cells_at(name, remote_head, rules)?,
        None => None,
    };
    let changes = meta_tree::net_diff(
        remote_cells.as_deref(),
        meta_tree::cells_at(name, &parcel, rules)?.as_deref(),
    )?;

    for change in changes {
        let Some(after) = &change.after else { continue };

        if let Some(CellRead::Readable(local_cell)) =
            meta_tree::read_cell_in(local_cells.as_deref(), &change.path, rules)?
        {
            if local_cell.stamp != own
                && matches!(meta_tree::read_cell_blob(after, rules)?, CellRead::Readable(ref cell) if cell.stamp == own)
            {
                resigned.push(format!("{} {}", wire, rules.display_path(&change.path)));
            }
        }
    }

    // The remote now holds the replay and its re-signed cells, so they are the caller's to name even
    // when a refusal below fails this pallet: a caller that tries again would otherwise lose them
    // with the refusal.
    if let LiftResult::Lifted(_) =
        remote_utils::lift_pallet(client, &wire, &parcel, remote_head, None, info, &Progress::NONE)
            .await?
    {
        record.replayed(wire.clone(), resigned);
    }

    // Conditioned on the trust state the replay was written and checked under, as every meta
    // write is. The remote already holds the replay, so a refusal says so rather than "nothing was
    // written".
    const REMOTE_ONLY: &str = "Only the remote was written.";

    // The replay is judged against the remote head it was stacked onto, not the remote's history
    // the local head lacks.
    let written = match remote_head {
        Some(remote_head) => pallet_utils::update_meta_pallet_head_served(
            name,
            Some(&local),
            &parcel,
            remote_head,
            &writer.preconditions(),
        ),
        None => pallet_utils::update_meta_pallet_head(
            name,
            Some(&local),
            &parcel,
            &writer.preconditions(),
        ),
    };

    match written {
        Ok(()) => {}
        Err(refused) => {
            use pallet_utils::RefUpdateError::*;

            let why = match &refused {
                // A write can land and still fail, so the local head is read back before saying
                // where it is.
                Failed(why) => {
                    let context = replay_failure_context(
                        &wire,
                        &parcel,
                        pallet_utils::get_meta_pallet_head(name),
                    );
                    return Err(forklift_core::error::prefix_message(&context, why.clone()).into());
                }
                // Refused however often it runs; framed, so it keeps its code.
                Redacted { .. } => {
                    return Err(forklift_core::error::prefix_message(
                        &format!("{} was lifted to the remote, but this warehouse refused to move its local head there", wire),
                        refused.reported_with(REMOTE_ONLY),
                    ).into());
                }
                Moved(_) => "another bay or process moved it here meanwhile",
                OfficeMoved { .. } | AnchorMoved | PalletsMoved { .. } | WitnessMoved { .. } => {
                    "the office or the trust anchor it was signed under changed here meanwhile"
                }
                // A replay lifts a fresh parcel onto the remote head, so it never takes the
                // pallet back, and only a user pallet has a tombstone or a completeness check:
                // none of these is expected. Running lower again would clear none of them.
                Backward { .. } | Deleted { .. } | Incomplete { .. } => {
                    return Err(format!(
                        "{} was lifted to the remote, but this warehouse refused to move its local \
                        head there. {}",
                        wire,
                        refused.reported_with(REMOTE_ONLY)
                    )
                    .into());
                }
            };

            return Err(format!(
                "{} was lifted to the remote, but its local head was not moved: {}. Run \"forklift \
                lower\" again to catch up.",
                wire, why
            )
            .into());
        }
    }

    Ok(Reconciled::Replayed)
}

/// A replay that needs a signing key the operator does not have: the way to get one, and — when
/// the remote has a head to keep — the drop of every local change instead, which repeats the run's
/// resolutions `keep`.
fn no_key_refusal(
    why: String,
    name: &str,
    rules: &'static dyn PalletRules,
    plan: &meta_tree::ReplayPlan,
    keep: &BTreeMap<String, KeepSide>,
    remote_has_head: bool,
) -> ReplayRefusal {
    let wire = pallet_utils::PalletRef::meta(name).to_wire();
    let fact = format!(
        "Replaying the local {} needs a signing key: create one with \"forklift profile keygen\", \
        and have an admin run the \"forklift office admit\" it prints",
        wire
    );

    if !remote_has_head {
        return ReplayRefusal::Refused(forklift_core::error::append_to_message(
            why,
            &format!("{}.", fact),
        ));
    }

    // "The local changes" are every one, so a drop that moved up to a resolved path takes no more
    // than they say, and needs no note.
    let dropped: Vec<String> = plan.changes().iter().map(|change| change.path.clone()).collect();
    let keeps = meta_tree::drop_keeps(name, rules, keep, &dropped);

    ReplayRefusal::Held(Box::new(HeldDrop {
        why: Some(why),
        fact,
        drop: format!("the local changes with \"forklift lower {} --confirm\"", keeps.args()),
        name: name.to_string(),
        rules,
        keep: keep.clone(),
        dropped,
        what: "the local changes",
        also: Vec::new(),
        widens: false,
        then: None,
    }))
}

/// Who writes a meta pallet here, by the warehouse's trust state: under trust, the verified office
/// and the operator's signing key in it — judged against the verified office, never the
/// unverified local read, and refusing an operator with no usable key; in a warehouse that never
/// enrolled, the operator unsigned. An office whose anchor is gone refuses.
pub(crate) fn meta_writer(actor: &Operator) -> Result<MetaWriter<'static>, String> {
    let Some(office) = audit_utils::local_meta_office()? else {
        return Ok(MetaWriter::Unsigned);
    };

    let (_, signing_key_id) = office::signing_key_in(&office, actor)?;

    Ok(MetaWriter::Signed { office: Box::new(office), signer: MetaSigner::local(&signing_key_id) })
}

/// [`meta_writer`] for a command only writers and admins may run: under trust, an operator the
/// office does not hold, or holds as a reader, is refused (`may` names what they may not do).
/// Without trust there are no roles, so any operator writes.
pub(crate) fn writing_meta_writer(
    actor: &Operator,
    may: &str,
) -> Result<MetaWriter<'static>, String> {
    let writer = meta_writer(actor)?;

    if let Some(office) = writer.office() {
        let user = office.find_user(&actor.identifier).ok_or(format!(
            "\"{}\" is not enrolled; ask an enrolled operator to admit you.",
            actor.identifier
        ))?;

        if user.role == forklift_core::util::office_utils::Role::Reader {
            return Err(format!(
                "\"{}\" is a reader; only writers and admins may {}.",
                user.identifier, may
            ));
        }
    }

    Ok(writer)
}

fn describe_conflicts(
    wire: &str,
    rules: &dyn PalletRules,
    conflicts: &[MetaConflict],
) -> Result<MetaPalletConflicts, String> {
    let stamped = |value: String, stamp: Stamp| match stamp {
        Stamp::Signer(key_id) => {
            MetaConflictSide { value: Some(value), signer: Some(key_id), operator: None }
        }
        Stamp::Operator(identifier) => {
            MetaConflictSide { value: Some(value), signer: None, operator: Some(identifier) }
        }
    };
    let bare = |value: Option<String>| MetaConflictSide { value, signer: None, operator: None };

    let side = |entry: &Entry| -> Result<MetaConflictSide, String> {
        Ok(match entry {
            Entry::Blob(blob) => match meta_tree::read_cell_blob(blob, rules)? {
                CellRead::Readable(envelope) => {
                    stamped(rules.display_value(&envelope), envelope.stamp)
                }
                CellRead::Unknown { stamp, schema } => {
                    stamped(format!("(a {} value this forklift cannot read)", schema), stamp)
                }
                CellRead::Malformed(why) => bare(Some(format!("(malformed: {})", why))),
            },
            Entry::Tree(_) => bare(Some("(several values)".to_string())),
            Entry::Absent => bare(None),
        })
    };

    let conflicts = conflicts
        .iter()
        .map(|conflict| {
            Ok(MetaConflictEntry {
                path: rules.display_path(&conflict.path),
                ours: side(&conflict.ours)?,
                theirs: side(&conflict.theirs)?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    Ok(MetaPalletConflicts { pallet: wire.to_string(), conflicts })
}

/// Where a replay lifted to the remote left the local head, after the local write failed:
/// `read_back` is the local head read after the failure, since a write can land and still fail.
fn replay_failure_context(
    wire: &str,
    parcel: &str,
    read_back: Result<Option<String>, String>,
) -> String {
    match read_back {
        Ok(Some(head)) if head == parcel => format!(
            "{} was lifted to the remote, and its local head moved there, but the move may not be durable",
            wire
        ),
        Ok(_) => format!(
            "{} was lifted to the remote, but this warehouse could not move its local head there",
            wire
        ),
        Err(_) => format!(
            "{} was lifted to the remote, but whether its local head moved there is not known",
            wire
        ),
    }
}

/// The `meta_conflict` refusal for the pallets that conflicted, naming the working pallet that
/// did lower and its head.
fn meta_conflict_refusal(conflicts: &[MetaPalletConflicts], pallet: &str, head: &str) -> String {
    let count: usize = conflicts.iter().map(|pallet| pallet.conflicts.len()).sum();
    let pallets: Vec<&str> = conflicts.iter().map(|pallet| pallet.pallet.as_str()).collect();
    let example = conflicts
        .first()
        .and_then(|pallet| pallet.conflicts.first().map(|conflict| (pallet, conflict)))
        .map(|(pallet, conflict)| format!("{}:{}", pallet.pallet, conflict.path))
        .unwrap_or_default();

    CoreError::refusal_with_details(
        RefusalCode::MetaConflict,
        format!(
            "{} path(s) of {} changed differently here and on the remote; nothing was lifted for {}.",
            count,
            pallets.join(", "),
            if pallets.len() == 1 { "it" } else { "them" }
        ),
        format!(
            "Rerun lower with --keep @<pallet>:<path>=ours|theirs for each named path (\"theirs\" \
            also needs --confirm), repeating any --keep already given, e.g. --keep {}=theirs --confirm.",
            example
        ),
        serde_json::json!({ "pallets": conflicts, "lowered": { "pallet": pallet, "head": head } }),
    ).into()
}

/// Refuse (`confirmation_required`) when `specs`, already parsed, hold a "theirs" resolution,
/// listing each as it was spelled: run without --confirm, it would drop the local changes at or
/// beneath its path.
fn theirs_unconfirmed(specs: &[String]) -> Result<(), CoreError> {
    let theirs: Vec<&str> = specs.iter().filter_map(|spec| spec.strip_suffix("=theirs")).collect();

    if theirs.is_empty() {
        return Ok(());
    }

    crate::human!("Taking \"theirs\" would drop every local change at or beneath:");
    for path in &theirs {
        crate::human!("  {}", path);
    }

    Err(CoreError::refusal_with_details(
        RefusalCode::ConfirmationRequired,
        format!(
            "{} \"theirs\" resolution(s) would drop local changes nothing else holds; nothing was changed.",
            theirs.len()
        ),
        "Check that no local change there is still wanted, then run the same lower again with --confirm.",
        serde_json::json!({ "theirs": theirs }),
    ))
}

/// The error for meta pallets that failed to sync, naming each, then the one command that drops
/// what holds them all (`drop_all`), when their own messages leave it out.
pub(crate) fn meta_failure_error(failed: &[MetaPalletFailure], drop_all: Option<&str>) -> String {
    let parts: Vec<String> = failed
        .iter()
        .map(|failure| format!("{}: {}", failure.pallet, failure.error))
        .chain(drop_all.map(str::to_string))
        .collect();

    format!("Could not sync {} meta pallet(s). {}", failed.len(), parts.join(" "))
}

/// `error`, naming the cells a replay re-signed onto the remote (`resigned`) for a reader with no
/// report of them: they landed, so they are not first heard of on the next lift or lower.
pub(crate) fn with_resigned(error: String, resigned: &[String]) -> String {
    if resigned.is_empty() {
        return error;
    }

    forklift_core::error::append_to_message(
        error,
        &format!(
            "Also: the remote now holds {} re-signed under your current key.",
            resigned.join(", ")
        ),
    )
}

/// `error`, naming the meta pallets whose replay was lifted to the remote (`replayed`) for a reader
/// with no report of them: they landed, whatever happened to their local heads after.
pub(crate) fn with_replayed(error: String, replayed: &[String]) -> String {
    if replayed.is_empty() {
        return error;
    }

    forklift_core::error::append_to_message(
        error,
        &format!(
            "Also: the local {} changes were replayed onto the remote's and lifted.",
            landed::join_parts(replayed)
        ),
    )
}

/// A working pallet's error, with any meta pallet failures appended, and the one drop for all of
/// them (`drop_all`).
pub(crate) fn with_meta_failures(
    error: String,
    failed: &[MetaPalletFailure],
    drop_all: Option<&str>,
) -> String {
    if failed.is_empty() {
        return error;
    }

    forklift_core::error::append_to_message(
        error,
        &format!("Also: {}", meta_failure_error(failed, drop_all)),
    )
}

/// A working pallet's error, with any meta pallet conflicts named, so they are not first heard
/// of on the lower after the working pallet is fixed.
pub(crate) fn with_meta_conflicts(error: String, conflicts: &[MetaPalletConflicts]) -> String {
    if conflicts.is_empty() {
        return error;
    }

    let pallets: Vec<&str> = conflicts.iter().map(|pallet| pallet.pallet.as_str()).collect();

    forklift_core::error::append_to_message(
        error,
        &format!(
            "Also: {} conflicted with the remote; nothing was lifted for {}, and lowering again lists \
        the conflicting paths.",
            pallets.join(", "),
            if pallets.len() == 1 { "it" } else { "them" }
        ),
    )
}

/// The `--json` `data` schema(s) this command can emit (see `docs/generated/json-schemas.md`).
#[cfg(feature = "docgen")]
pub(crate) fn __docgen_schemas() -> Vec<crate::docgen::OutputSchema> {
    vec![crate::docgen::OutputSchema::of::<LowerReport>()]
}

#[cfg(test)]
mod tests {
    use super::{
        HeldDrop, LISTED_PATHS, drop_all, listed_paths, parse_keeps, replay_failure_context,
    };
    use forklift_core::util::meta_tree;

    /// A held pallet's drop, as `replay` builds it, of the cells spelled `dropped`, with the run's
    /// resolutions `keep` given as `--keep` values of this pallet.
    fn held(
        name: &str,
        keep: &[&str],
        dropped: &[&str],
        what: &'static str,
        also: &[&str],
        widens: bool,
    ) -> HeldDrop {
        let rules = meta_tree::meta_rules(name).unwrap();
        let specs: Vec<String> = keep.iter().map(|spec| format!("@{}:{}", name, spec)).collect();

        HeldDrop {
            why: None,
            fact: String::new(),
            drop: String::new(),
            name: name.to_string(),
            rules,
            keep: parse_keeps(&specs).unwrap().remove(name).unwrap_or_default(),
            dropped: dropped
                .iter()
                .map(|spelled| rules.resolution_path(spelled).unwrap())
                .collect(),
            what,
            also: also.iter().map(|note| note.to_string()).collect(),
            widens,
            then: None,
        }
    }

    /// One command drops what holds every held pallet and repeats every resolution still to be
    /// resolved: each held pallet's own, and a pallet's that conflicted, never another's; with one
    /// note.
    #[test]
    fn one_drop_covers_every_held_pallet_and_every_pending_resolution() {
        let (a, h) = ("a".repeat(64), "b".repeat(64));
        let kv = format!("{}/ci", a);
        let keeps = parse_keeps(&[
            "@tags:c=theirs".to_string(),
            format!("@kv:{}=ours", kv),
            format!("@haul:{}=ours", h),
        ])
        .unwrap();
        let tags = held("tags", &["c=theirs"], &["v2"], "the tag", &[], true);
        let haul = held(
            "haul",
            &[&format!("{}=ours", h)],
            &[&format!("{}/state", h)],
            "the record",
            &["drops the haul, not on the remote yet"],
            true,
        );
        // Its "what" says every local change goes: no note of the resolved path it moved up to.
        let keyless =
            held("kv", &[&format!("{}=ours", a)], &[&kv], "the local changes", &[], false);
        let rules = |name: &'static str| (name, meta_tree::meta_rules(name).unwrap());

        // Revert: compose for one held pallet with nothing else to repeat → its own drop is printed twice.
        assert_eq!(
            drop_all(&[&tags], &keeps, &[]),
            None,
            "one held pallet's own drop is the command"
        );
        assert_eq!(drop_all(&[], &keeps, &[]), None, "nothing held, nothing to drop");

        // Revert: leave out a conflicted pallet's resolution → run as printed, it brings that
        // conflict back.
        assert_eq!(
            drop_all(&[&tags], &keeps, &[rules("haul")]).unwrap(),
            format!(
                "Or drop the tag of @tags at once with \"forklift lower --keep @tags:v2=theirs --keep @tags:c=theirs \
                     --keep @haul:{}=ours --confirm\".",
                h
            ),
            "a conflicted pallet's resolution is repeated",
        );

        // Revert: name a widened path for a drop of every local change, or write a note per pallet.
        assert_eq!(
            drop_all(&[&haul, &tags, &keyless], &keeps, &[]).unwrap(),
            format!(
                "Or drop the record of @haul, the tag of @tags and the local changes of @kv at once with \"forklift lower \
                     --keep @haul:{h}=theirs --keep @tags:v2=theirs --keep @tags:c=theirs --keep @kv:{a}=theirs --confirm\" \
                     (which drops the haul, not on the remote yet, and also drops every local change at @haul:{h}).",
                h = h,
                a = a
            ),
            "every held pallet's drop, each with its own resolutions, under one note",
        );
        // Revert: repeat the resolutions of a pallet that did not conflict → one that went through,
        // or was refused for them, refuses them again and stops the command.
        assert!(
            !drop_all(&[&tags, &haul], &keeps, &[]).unwrap().contains("@kv:"),
            "a pallet's that did not conflict is left out"
        );
    }

    // Revert: swap the landed and unmoved wording, or compare the read-back with anything but the
    // replayed parcel → a failed write that landed reads as unmoved, or the reverse.
    #[test]
    fn a_failed_replay_says_where_the_read_back_found_the_local_head() {
        let landed = replay_failure_context("@notes", "replayed", Ok(Some("replayed".to_string())));
        assert_eq!(
            landed,
            "@notes was lifted to the remote, and its local head moved there, but the move may not be durable"
        );

        for unmoved in [Ok(Some("local".to_string())), Ok(None)] {
            assert_eq!(
                replay_failure_context("@notes", "replayed", unmoved),
                "@notes was lifted to the remote, but this warehouse could not move its local head there"
            );
        }

        assert_eq!(
            replay_failure_context("@notes", "replayed", Err("unreadable".to_string())),
            "@notes was lifted to the remote, but whether its local head moved there is not known"
        );
    }

    #[test]
    fn a_conflict_message_names_the_first_paths_and_counts_the_rest() {
        let paths = |n: usize| (0..n).map(|i| format!("p{}", i)).collect::<Vec<_>>();
        assert_eq!(listed_paths(&paths(2)), "p0, p1");
        assert_eq!(listed_paths(&paths(LISTED_PATHS)), paths(LISTED_PATHS).join(", "));
        assert_eq!(
            listed_paths(&paths(LISTED_PATHS + 3)),
            format!("{}, and 3 more", paths(LISTED_PATHS).join(", "))
        );
    }

    fn refusal(spec: &str) -> String {
        parse_keeps(&[spec.to_string()]).expect_err("the keep must be refused")
    }

    #[test]
    fn a_bare_meta_pallet_name_is_refused_with_a_spelling_the_parser_accepts() {
        let subject = "a".repeat(64);
        let suggested = refusal(&format!("kv:{}/ci=ours", subject));
        let accepted = format!("@kv:{}/ci=ours", subject);
        assert!(suggested.contains(&format!("--keep {}", accepted)), "{}", suggested);
        assert!(parse_keeps(&[accepted]).is_ok());
    }

    #[test]
    fn no_at_spelling_is_suggested_where_the_parser_would_refuse_it_too() {
        for spec in ["main:foo=ours", "kv:alice/ci=mine", "kv:alice/ci=ours", ":x=ours"] {
            let message = refusal(spec);
            assert!(
                message.contains("is not of the form") && !message.contains("--keep @"),
                "{}: {}",
                spec,
                message
            );
        }
    }
}

/// A lower's local changes outlive every way its head write can end other than landing: the
/// rollback a moved pallet forces, and heal's roll-forward or roll-back of an interrupted lower,
/// each rebuild staging from the marker's carried entries.
#[cfg(test)]
mod carry_tests {
    use crate::test_support::{self, Warehouse};
    use forklift_core::util::operation_utils::{self, Operation, OperationKind, RecoveryOutcome};
    use forklift_core::util::pallet_utils::{self, BayPosition, RefPreconditions};
    use forklift_core::util::{file_utils, progress_utils::Progress, shift_utils, stocktake_utils};

    /// The trees and heads of a bay on main at `start`, one parcel behind `remote`, which changes
    /// only `app.txt`.
    struct Behind {
        start_tree: String,
        start: String,
        remote_tree: String,
        remote: String,
    }

    /// Check `start` out on main, then stage an edit and a removal and leave an edit unstaged,
    /// none of them to `app.txt`.
    fn a_bay_behind_with_local_changes() -> Behind {
        test_support::configure_operator();
        let files = |app: &'static [u8]| {
            [
                ("app.txt", app),
                ("bob.txt", b"bob v1\n" as &[u8]),
                ("staged.txt", b"staged v1\n"),
                ("gone.txt", b"gone\n"),
            ]
        };
        let start_tree = test_support::store_files(&files(b"app v1\n"));
        let start = test_support::store_parcel(&start_tree, &[]);
        let remote_tree = test_support::store_files(&files(b"app v2\n"));
        let remote = test_support::store_parcel(&remote_tree, &[&start]);

        pallet_utils::update_pallet_head("main", None, &start, &RefPreconditions::NONE).unwrap();
        pallet_utils::write_position(&BayPosition::new("main", Some(start.clone()))).unwrap();
        test_support::check_out(&start_tree);

        std::fs::write("staged.txt", "staged mine\n").unwrap();
        forklift_core::util::file_utils::remove_file("gone.txt").unwrap();
        test_support::block_on(crate::commands::load::handle_command(".")).unwrap();
        std::fs::write("bob.txt", "bob mine\n").unwrap();
        // Old enough that a stat taken now proves whatever hash it is recorded with.
        std::fs::OpenOptions::new()
            .write(true)
            .open("bob.txt")
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(60))
            .unwrap();

        Behind { start_tree, start, remote_tree, remote }
    }

    /// The bay's staged and unstaged changes against `tree`, as their JSON.
    fn changes(tree: &str) -> (serde_json::Value, serde_json::Value) {
        let staged =
            test_support::block_on(stocktake_utils::collect_staged_changes(Some(tree))).unwrap();
        let unstaged = test_support::block_on(stocktake_utils::collect_unstaged_changes()).unwrap();
        (serde_json::to_value(staged).unwrap(), serde_json::to_value(unstaged).unwrap())
    }

    /// Raise the lower's marker and write the remote's files, as a lower does before its head
    /// write; returns the anchor and the carried entries.
    fn lower_files(behind: &Behind) -> (file_utils::StatAnchor, Vec<shift_utils::CarriedEntry>) {
        let anchor = file_utils::take_stat_anchor().unwrap();
        let carried =
            test_support::block_on(shift_utils::collect_carried(Some(&behind.start_tree))).unwrap();
        assert_eq!(carried.len(), 3, "{:?}", carried);

        let mut operation = Operation::new(
            OperationKind::Lower,
            BayPosition::new("main", Some(behind.start.clone())),
            Some(behind.start_tree.clone()),
            BayPosition::new("main", Some(behind.remote.clone())),
        );
        operation.target_tree = Some(behind.remote_tree.clone());
        operation.expected = Some(behind.start.clone());
        operation.carried = carried.clone();
        operation_utils::raise(&operation).unwrap();

        shift_utils::materialize_tree(
            Some(&behind.start_tree),
            &behind.remote_tree,
            "Lowering",
            anchor,
            &Progress::NONE,
            &carried,
        )
        .unwrap();
        (anchor, carried)
    }

    /// Another bay moves main past the lower's start before its head write.
    fn move_main_elsewhere(behind: &Behind) {
        let elsewhere = test_support::store_parcel(
            &test_support::store_tree("other.txt", b"other\n"),
            &[&behind.start],
        );
        pallet_utils::update_pallet_head(
            "main",
            Some(&behind.start),
            &elsewhere,
            &RefPreconditions::NONE,
        )
        .unwrap();
    }

    // Revert: the rollback rebuilds without the carried entries → the staged changes are dropped.
    #[test]
    fn a_lower_rolled_back_by_a_moved_pallet_keeps_the_local_changes() {
        let warehouse = Warehouse::with_working_tree("lower-carry-rollback");
        let behind = a_bay_behind_with_local_changes();
        let before = changes(&behind.start_tree);

        let (anchor, carried) = lower_files(&behind);
        assert_eq!(changes(&behind.remote_tree), before, "the lower itself carries them");
        move_main_elsewhere(&behind);
        shift_utils::write_head_or_roll_back(shift_utils::MaterializedMove {
            pallet: "main",
            expected: Some(&behind.start),
            new: &behind.remote,
            served: None,
            preconditions: &RefPreconditions::NONE,
            written_tree: &behind.remote_tree,
            start_tree: Some(&behind.start_tree),
            anchor,
            carried: &carried,
        })
        .expect_err("a pallet another bay moved must roll the lower back");

        assert!(test_support::file_holds(&warehouse.root, "app.txt", b"app v1\n"));
        assert_eq!(changes(&behind.start_tree), before);
    }

    // Reverts: heal's roll-forward, or its roll-back, rebuilds without the marker's carried
    // entries → it reports the carried files as not holding their content, and drops the staged
    // changes.
    #[test]
    fn heal_keeps_the_local_changes_of_an_interrupted_lower_rolled_either_way() {
        for (name, moved) in [("lower-carry-heal-forward", false), ("lower-carry-heal-back", true)]
        {
            let warehouse = Warehouse::with_working_tree(name);
            let behind = a_bay_behind_with_local_changes();
            let before = changes(&behind.start_tree);

            lower_files(&behind);
            operation_utils::forget_raised_for_tests();
            if moved {
                move_main_elsewhere(&behind);
            }
            let recovery = operation_utils::recover().unwrap().expect("the lower's marker stands");

            let (outcome, tree, app) = match moved {
                false => (RecoveryOutcome::RolledForward, &behind.remote_tree, b"app v2\n"),
                true => (RecoveryOutcome::RolledBack, &behind.start_tree, b"app v1\n"),
            };
            assert_eq!(recovery.outcome, outcome, "{}", name);
            assert!(recovery.unheld.is_empty(), "{}: {:?}", name, recovery.unheld);
            assert!(test_support::file_holds(&warehouse.root, "app.txt", app), "{}", name);
            assert_eq!(changes(tree), before, "{}", name);
            drop(warehouse);
        }
    }
}
