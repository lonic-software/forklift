use std::collections::HashMap;

use serde::Serialize;
use forklift_core::util::progress_utils::Progress;
use forklift_core::util::remote_utils::{AnchorSent, BatchLaneClosure, LiftResult, RemoteClient, TrustLift};
use forklift_core::util::{
    audit_utils, file_utils, haul_utils, merge_utils, meta_tree, object_utils, pallet_utils,
    remote_utils, take_utils,
};
use forklift_core::util::office_utils::OFFICE_PALLET_NAME;
use forklift_core::util::take_utils::{FetchAt, TakeTrust};
use crate::commands::consolidate::{self, MergeStatus};
use crate::commands::lower::{self, MetaPalletFailure};
use crate::commands::mirror::{self, LiftMirror};
use crate::commands::shift;
use crate::events;
use crate::output::{self, CommandOutput};

/// The most times a single lift will auto-merge a diverged remote before giving up (a
/// safety bound on a pathological fleet where the pallet keeps moving under us).
const MAX_AUTO_MERGES: usize = 5;

/// Handle the lift command (git's "push"): upload the current pallet's new parcels to
/// the configured remote and move the remote's ref with a compare-and-swap.
///
/// When trust is established locally, the trust anchor and the office pallet are lifted
/// first — the key registry must be on the remote before the signed parcels arrive,
/// because the remote audits every ref update.
///
/// # Arguments
/// * `recreate` - Re-create a pallet the remote deleted, acknowledging its tombstone (refused
///                unless the local head descends from the tombstone's).
///
/// # Returns
/// * `Ok(())`      - If the lift completed (or there was nothing to lift).
/// * `Err(String)` - If no remote is configured, the remote is ahead, or a transfer
///                   failed.
pub async fn handle_command(recreate: bool) -> Result<(), String> {
    let mut lift = Lift {
        recreate,
        progress: events::progress(),
        auto_merged: 0,
        batch_lane: None,
        intake: output::IntakeWarnings(None),
        landed: Landed::default(),
    };

    // Optimistic lift (§7.7): a diverged push whose merge is clean auto-lowers,
    // consolidates and retries, so a fleet stacking to one pallet stops serializing
    // through a human. True overlaps still stop with the diverged error.
    loop {
        match lift.attempt().await {
            Ok(Attempt::Merged) => continue,
            Ok(Attempt::Done) => return Ok(()),
            Err(Exit::Unsaid(why)) => return Err(lift.landed.told(why)),
            Err(Exit::Said(why)) => return Err(why),
        }
    }
}

/// One lift, across the attempts its auto-merges make.
struct Lift {
    /// Re-create a pallet the remote deleted (`--recreate`).
    recreate: bool,
    progress: Progress,
    auto_merged: usize,

    /// Each attempt dials a fresh client, so a lane an earlier attempt's fetch closed is carried here.
    batch_lane: Option<BatchLaneClosure>,

    /// Every attempt's lifts, the office's and the meta pallets' included, share one digest-intake
    /// ledger, reported on every exit.
    intake: output::IntakeWarnings,

    /// What every attempt so far put on the remote beside the working pallet. A later attempt finds
    /// it there already, so only this says it landed.
    landed: Landed,
}

/// How an attempt ended without failing: it auto-merged a diverged remote and the lift goes again
/// (`Merged`), or the lift is over (`Done`).
enum Attempt {
    Merged,
    Done,
}

/// How an attempt failed: with an error that does not yet say what the lift put on the remote
/// (`Unsaid`), or with one that does, or whose human lines already did (`Said`).
enum Exit {
    Unsaid(String),
    Said(String),
}

impl From<String> for Exit {
    fn from(why: String) -> Self {
        Exit::Unsaid(why)
    }
}

impl From<forklift_core::error::CoreError> for Exit {
    fn from(error: forklift_core::error::CoreError) -> Self {
        Exit::Unsaid(error.into())
    }
}

impl Lift {
    /// One attempt: the trust anchor and office, the meta pallets, then the working pallet, unless the
    /// remote diverged and an auto-merge sends the lift round again.
    async fn attempt(&mut self) -> Result<Attempt, Exit> {
        // A partial warehouse lifts only to its origin, the one remote proved to hold what it
        // lacks; another could fail late at its closure check over objects never verified there.
        let client = RemoteClient::for_warehouse()?;
        let client = match &self.intake.0 {
            Some(first) => client.with_intake_ledger_of(first),
            None => {
                self.intake.0 = Some(client.clone());
                client
            }
        };
        let info = client.fetch_info().await?;

        // The upload lifts the pallet's ref; only the auto-merge below works from this bay's files.
        let position = pallet_utils::read_position()?;
        let pallet = position.pallet.clone();
        let local_head = pallet_utils::get_pallet_head(&pallet)?;

        // A lift onto a pallet the remote deleted is refused here, before the office or any meta
        // pallet uploads, unless it is acknowledged; the remote refuses an unacknowledged creation
        // of a deleted pallet all the same.
        let tombstone = match &local_head {
            Some(head) => remote_utils::acknowledged_tombstone(&info, &pallet, head, self.recreate)?,
            None => None,
        };

        match remote_utils::push_local_trust(&client, &info).await {
            Ok(Some(TrustLift { anchor, office })) => {
                self.landed.anchor(anchor);

                if let LiftResult::Lifted(stats) = office {
                    self.landed.office(stats.new_parcels);
                }
            }
            Ok(None) => {}
            Err(failure) => {
                self.landed.anchor(failure.anchor);

                if let Some(new_parcels) = failure.office {
                    self.landed.office(new_parcels);
                }

                return Err(Exit::Unsaid(failure.why));
            }
        }

        // The office carries the keys, so it lifts first (above); the manifest and any
        // other meta pallet follow, once the remote can verify their signatures. Each lifts
        // on its own: one that fails is reported after the rest, and the working pallet,
        // have gone through. @haul lifts last, after the working pallet's attempt, since a
        // merge it records may wait for that pallet's parcel.
        // Failures are the last attempt's to reach this point: every meta pallet an earlier one
        // failed is lifted again or refused again below. An attempt that stops before it leaves
        // them standing, since none was tried again.
        self.landed.failed.clear();

        for name in pallet_utils::list_meta_pallets()? {
            if name != OFFICE_PALLET_NAME && name != haul_utils::HAUL_PALLET_NAME {
                lift_meta(&client, &info, &name, None, &mut self.landed).await;
            }
        }

        let Some(head) = local_head else {
            lift_meta(&client, &info, haul_utils::HAUL_PALLET_NAME, None, &mut self.landed).await;

            // "Nothing to lift" only where nothing else went through or failed to.
            return Err(Exit::Unsaid(match self.landed.is_empty() {
                true => format!("Pallet \"{}\" has nothing stacked yet; there is nothing to lift.", pallet),
                false => format!("Pallet \"{}\" has nothing stacked yet, so it was not lifted.", pallet),
            }));
        };

        let remote_head = info.pallets.get(&pallet).cloned();

        // If the remote diverged and the merge is clean, auto-merge and retry rather than
        // stopping. Overlapping changes fall through to the diverged error below.
        if let Some(remote) = &remote_head {
            if remote != &head && self.auto_merged < MAX_AUTO_MERGES {
                // The auto-merge takes their history without content the remote's host withholds,
                // as a lower does: the handshake set the client to leave it out.
                let merged = try_auto_merge(&client, &pallet, position.base.as_deref(), &head, remote, &self.progress).await;
                self.batch_lane = self.batch_lane.or(client.batch_lane_closure());

                match merged {
                    Ok(true) => {
                        self.auto_merged += 1;
                        return Ok(Attempt::Merged);
                    }
                    Ok(false) => {}
                    Err(why) => {
                        lift_meta(&client, &info, haul_utils::HAUL_PALLET_NAME, None, &mut self.landed).await;
                        return Err(Exit::Unsaid(why));
                    }
                }
            }
        }

        let lifted = remote_utils::lift_pallet(
            &client, &pallet, &head, remote_head.as_deref(), tombstone.as_deref(), &info, &self.progress
        ).await;

        let landed = lifted.is_ok().then_some((pallet.as_str(), head.as_str()));
        lift_meta(&client, &info, haul_utils::HAUL_PALLET_NAME, landed, &mut self.landed).await;

        let mut report = LiftReport {
            anchor_sent: self.landed.anchor,
            office_new_parcels: self.landed.office,
            meta_pallets: self.landed.lifted.clone(),
            meta_resigned: self.landed.resigned.clone(),
            meta_failed: self.landed.failed.clone(),
            auto_merged: self.auto_merged,
            pallet: pallet.clone(),
            up_to_date: false,
            head: head.clone(),
            new_parcels: 0,
            uploaded_objects: 0,
            uploaded_signatures: 0,
            withheld: Vec::new(),
            batch_lane: self.batch_lane.or(client.batch_lane_closure()),
            mirror: None,
        };

        match lifted {
            Ok(LiftResult::UpToDate) => report.up_to_date = true,
            Ok(LiftResult::Lifted(stats)) => {
                if let Some(why) = &stats.unrecorded {
                    output::warn_held_head_unrecorded(why);
                }
                report.new_parcels = stats.new_parcels;
                report.uploaded_objects = stats.uploaded_objects;
                report.uploaded_signatures = stats.uploaded_signatures;
                report.withheld = lift_withheld(stats.withheld, &info);
            }
            // The human lines name what went through and the re-signed cells; JSON has only the
            // error to carry them.
            Err(why) if output::is_json() => return Err(Exit::Unsaid(why)),
            Err(why) => {
                report.render_meta();
                return Err(Exit::Said(lower::with_meta_failures(why, &report.meta_failed)));
            }
        }

        if !report.meta_failed.is_empty() {
            let error = lower::meta_failure_error(&report.meta_failed);

            // The human lines say what went through; JSON has only the error to carry it, and the
            // cells re-signed onto the remote.
            if !output::is_json() {
                report.render_human();
                return Err(Exit::Said(error));
            }

            return Err(Exit::Said(lower::with_resigned(with_landed(error, report.landed()), &report.meta_resigned)));
        }

        // Only a lift that ends in its success result mirrors (§9.8), and its outcome never fails
        // the lift: a pallet left behind is caught up by the next lift or `forklift git mirror`.
        report.mirror = mirror::after_lift(&client, &pallet, &head).await;

        output::emit(&report);

        Ok(Attempt::Done)
    }
}

/// The withheld content a lift left out (`hashes`), each beside the statement the remote's
/// handshake (`info`) gives for it, if it lists it.
fn lift_withheld(hashes: Vec<String>, info: &forklift_core::model::remote::WarehouseInfo) -> Vec<LiftWithheld> {
    let statements: HashMap<&str, &str> = info.withheld.iter().flatten()
        .map(|item| (item.hash.as_str(), item.statement.as_str()))
        .collect();

    hashes.into_iter()
        .map(|hash| {
            let statement = statements.get(hash.as_str()).map(|statement| statement.to_string());

            LiftWithheld { hash, statement }
        })
        .collect()
}

/// `error`, followed by what the lift put on the remote all the same (`landed`), when it put anything.
fn with_landed(error: String, landed: Option<String>) -> String {
    match landed {
        Some(landed) => forklift_core::error::append_to_message(error, &landed),
        None => error,
    }
}

/// What a failed lift put on the remote all the same, as a sentence of `parts`. `None` when it put
/// nothing there.
fn landed_sentence(parts: &[String]) -> Option<String> {
    (!parts.is_empty()).then(|| format!("This lift still {}.", join_parts(parts)))
}

/// What a lift put on the remote beside the working pallet: the trust anchor it sent (`anchor`), the
/// office lift's new parcels (`office`) and the meta pallets lifted (`meta`), in that order.
fn landed_parts(anchor: Option<AnchorSent>, office: Option<usize>, meta: &[String]) -> Vec<String> {
    let mut parts = Vec::new();

    match anchor {
        Some(AnchorSent::Reset) => parts.push("replaced the remote's trust anchor with this warehouse's re-genesis".to_string()),
        Some(AnchorSent::First) => parts.push("sent the remote this warehouse's trust anchor".to_string()),
        None => {}
    }

    if let Some(new_parcels) = office {
        parts.push(format!("lifted the office pallet ({} new parcel(s))", new_parcels));
    }

    for pallet in meta {
        parts.push(format!("lifted the {} pallet", pallet));
    }

    parts
}

/// `parts` joined as a list in prose: "a", "a and b", "a, b and c".
pub(crate) fn join_parts(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [only] => only.clone(),
        [rest @ .., last] => format!("{} and {}", rest.join(", "), last),
    }
}

/// What a lift has put on the remote beside the working pallet, over every attempt so far, and the
/// meta pallets that failed in the last one. Lower's replays write into one of these too, so a
/// replay records what it put on the remote at the write itself.
#[derive(Default)]
pub(crate) struct Landed {
    /// The trust anchor sent: the first one an attempt sent, as a later one finds it on the remote.
    anchor: Option<AnchorSent>,

    /// The office's new parcels, summed over the attempts that moved it.
    office: Option<usize>,

    /// The meta pallets lifted, each named once.
    lifted: Vec<String>,

    /// The cells a meta pallet's replay re-signed under the current key.
    resigned: Vec<String>,

    failed: Vec<MetaPalletFailure>,
}

impl Landed {
    fn anchor(&mut self, sent: Option<AnchorSent>) {
        self.anchor = self.anchor.or(sent);
    }

    fn office(&mut self, new_parcels: usize) {
        *self.office.get_or_insert(0) += new_parcels;
    }

    /// A meta pallet the remote now holds, named once however often it is recorded.
    pub(crate) fn lifted(&mut self, pallet: String) {
        if !self.lifted.contains(&pallet) {
            self.lifted.push(pallet);
        }
    }

    /// A meta pallet's replay that the remote accepted, with the cells it re-signed: recorded
    /// before the local head moves, since that move can still fail and the remote keeps the replay.
    pub(crate) fn replayed(&mut self, pallet: String, resigned: Vec<String>) {
        self.lifted(pallet);
        self.resigned.extend(resigned);
    }

    /// The cells re-signed under the current key, recorded so far.
    pub(crate) fn resigned(&self) -> &[String] {
        &self.resigned
    }

    /// The meta pallets lifted, recorded so far, in the order they landed.
    pub(crate) fn pallets(&self) -> &[String] {
        &self.lifted
    }

    /// Whether nothing went onto the remote beside the working pallet, and nothing failed to.
    fn is_empty(&self) -> bool {
        self.anchor.is_none() && self.office.is_none() && self.lifted.is_empty() && self.failed.is_empty()
    }

    /// A lift's error `why`, followed by what went through all the same — it is not undone — the cells
    /// re-signed onto the remote, and the meta pallets that failed.
    fn told(&self, why: String) -> String {
        let why = with_landed(why, landed_sentence(&landed_parts(self.anchor, self.office, &self.lifted)));

        lower::with_meta_failures(lower::with_resigned(why, &self.resigned), &self.failed)
    }
}

/// Lift one meta pallet other than the office, recording the outcome. `@haul` lifts after the
/// working pallet's attempt, `landed` when that lift went through.
///
/// Under trust, a pallet whose new parcels include unvouched ones — written before trust, outside
/// the anchor's boundary — would be refused as it is, so its local net change is replayed under
/// the current key instead and lifted ([`lower::replay`]): as a root parcel when the remote holds
/// no head, re-signing the operator's own cells.
async fn lift_meta(client: &RemoteClient,
                   info: &forklift_core::model::remote::WarehouseInfo,
                   name: &str,
                   landed: Option<(&str, &str)>,
                   meta: &mut Landed) {
    let wire = pallet_utils::PalletRef::meta(name).to_wire();
    let remote_head = info.pallets.get(&wire).map(String::as_str);

    // A replay's refusals name their own ways out, which the drop hint would contradict: with no
    // remote head, even dropping every local change needs a key to sign the empty root.
    let mut replaying = false;

    let lifted = match needs_re_signing(name, remote_head) {
        Err(why) => Err(why),
        Ok(Some(rules)) => {
            replaying = true;
            let replayed = lower::replay(
                client, info, name, rules, remote_head, landed, "lift", &Default::default(), meta,
            ).await;

            match replayed {
                Ok(lower::Reconciled::Replayed) => Ok(true),
                Ok(lower::Reconciled::Adopted) => Ok(false),
                // The remote head is an ancestor of the local one, so no path changed on both sides.
                Ok(lower::Reconciled::Conflicts(_)) => Err(format!(
                    "{} changed differently here and on the remote; run \"forklift lower\" first.", wire
                )),
                Err(why) => Err(why),
            }
        }
        Ok(None) if name == haul_utils::HAUL_PALLET_NAME => {
            match remote_utils::lift_haul_pallet(client, info, landed).await {
                None => return,
                Some(lift) => lift.result.map(|result| matches!(result, LiftResult::Lifted(_))),
            }
        }
        Ok(None) => match pallet_utils::get_meta_pallet_head(name) {
            Err(why) => Err(why),
            Ok(None) => return,
            // The handshake also says whether chunked files are taken, which never gates a meta pallet.
            Ok(Some(local_head)) => remote_utils::lift_pallet(client, &wire, &local_head, remote_head, None, info, &Progress::NONE)
                .await
                .map(|result| matches!(result, LiftResult::Lifted(_))),
        },
    };

    match lifted {
        Ok(true) => meta.lifted(wire),
        Ok(false) => {}
        Err(why) => {
            let error = if replaying { why } else { with_drop_hint(why, info, &wire) };
            meta.failed.push(MetaPalletFailure::new(wire, error));
        }
    }
}

/// The rules to replay a meta pallet's lift by, when it must be re-signed to lift: trust is held
/// here, the local head is ahead of the remote's (or the remote holds none), and a new parcel is
/// unvouched. `None` when it lifts as it is — including when it has diverged, which the lift
/// itself refuses with the way out.
fn needs_re_signing(name: &str, remote_head: Option<&str>) -> Result<Option<&'static dyn meta_tree::PalletRules>, String> {
    let (Some(local), Some(rules)) = (pallet_utils::get_meta_pallet_head(name)?, meta_tree::meta_rules(name)) else {
        return Ok(None);
    };

    let Some((anchor, _)) = audit_utils::verified_local_trust()? else { return Ok(None) };

    if let Some(remote_head) = remote_head {
        if !remote_utils::is_local_ahead(remote_head, &local)? {
            return Ok(None);
        }
    }

    match meta_tree::holds_unvouched_parcels(name, &anchor.boundary, remote_head, &local)? {
        true => Ok(Some(rules)),
        false => Ok(None),
    }
}

/// A meta pallet's lift failure, naming the way out when the remote refuses a local change in it
/// (a tag whose tagger was demoted before lifting it): lowering with "theirs" at its path drops
/// the change. Only a failure the local office would refuse too gets the hint — a lost race or a
/// transport error is not one, and a diverged pallet's failure already says to lower.
fn with_drop_hint(error: String, info: &forklift_core::model::remote::WarehouseInfo, wire: &str) -> String {
    let name = wire.strip_prefix(pallet_utils::META_QUALIFIER).unwrap_or(wire);

    if !remote_utils::lift_refused_by_content(name, info.pallets.get(wire).map(String::as_str)) {
        return error;
    }

    forklift_core::error::append_to_message(error, &format!(
        "If the remote refuses a local change, \"forklift lower --keep {}:<path>=theirs --confirm\" drops it.", wire
    ))
}

/// If the remote head has genuinely diverged from ours and a clean auto-merge is possible,
/// perform it (fetch their work, consolidate, stack the merge parcel) and report `true` so
/// the caller retries the lift. Report `false` when the remote is not diverged (it is our
/// ancestor or descendant — the ordinary lift handles those), the warehouse is dirty, or
/// the merge would conflict — so the caller falls through to the ordinary lift, which
/// reports the diverged error for a true overlap.
async fn try_auto_merge(client: &RemoteClient,
                        pallet: &str,
                        base: Option<&str>,
                        head: &str,
                        remote_head: &str,
                        progress: &Progress) -> Result<bool, String> {
    // Their work must be local before we can compare ancestry or merge it. Path-pruned in a
    // sparse workspace (a full fetch scope makes this the whole closure, as before), so an
    // optimistic auto-merge stays as sparse as the workspace it runs in. A cache fetches only
    // the parcels here, and their head's content below, once their history is verified.
    if !file_utils::does_object_exist(remote_head)? {
        remote_utils::fetch_history_scoped(client, remote_head, pallet, progress).await?;
    }

    let diverged = !merge_utils::is_ancestor(remote_head, head)?   // we do not already contain them
        && !merge_utils::is_ancestor(head, remote_head)?;          // they do not already contain us

    if !diverged {
        return Ok(false);
    }

    // A merge in progress here would be written over by this one, so a lift there makes none and
    // falls through to the diverged error: the lower that error names says what to finish first.
    // Read only once the remote diverged, so a lift that merges nothing never reads those records.
    if shift::merge_in_progress()? {
        return Ok(false);
    }

    // The merge's own ref write would refuse a head naming redacted content too, but in the
    // merge's words, so lift's check comes first.
    remote_utils::refuse_redacted_head(pallet, head, Some(remote_head))?;

    // The merge materializes into this bay and moves the pallet from the tree it holds, so a bay
    // another bay or process left behind its pallet is told so instead of attempting it.
    if base != Some(head) {
        return Err(pallet_utils::behind_refusal(
            pallet, base, Some(head), "lifted: the remote diverged, and only a bay at its pallet's head can merge it in",
        ).into());
    }

    // Their work becomes a parent of the merge parcel, so it is verified before anything is
    // merged. The merge's own write is conditioned by `stack`, which judges it again.
    take_utils::verify_take(Some(client), &TakeTrust::local()?, remote_head, pallet, FetchAt::Warehouse).await?;

    // The merge reads their head's content, and so does the diverged refusal's next step when no
    // merge happens here. In a cache it may be absent even when the parcel was already here: a
    // fetch that did not check that head out recorded its root instead.
    remote_utils::fetch_head_content(client, remote_head, progress).await?;

    // Merging materializes into the working directory, so only a clean warehouse qualifies.
    let our_tree = object_utils::load_parcel(head)?.tree_hash;

    // Anchored before the cleanliness check, so a file edited after it is never trusted.
    let anchor = file_utils::take_stat_anchor()?;

    if !consolidate::is_warehouse_clean(&our_tree).await? {
        return Ok(false);
    }

    // Unlike `consolidate`, this path has no fast-forward branch to exempt — reaching here
    // already means a genuine, unresolved divergence (checked above), so every path past this
    // point is the same real merge, and the incomplete-load guard lives inside
    // `merge_head_into_current` itself.
    // A merge that would have to read content the remote's host withholds refuses with
    // `content_withheld` before it changes a file, and that refusal stands: the diverged error's
    // way out, a lower, would make the same merge and meet the same refusal.
    match consolidate::merge_head_into_current(pallet, head, remote_head, lower::REMOTE_LABEL, Some(pallet), false, anchor).await? {
        MergeStatus::Merged(_) => Ok(true),
        MergeStatus::Conflicts(_) => Ok(false),
    }
}

/// The result of a lift: the pallet's outcome, plus the office lift when trust
/// required its keys to reach the remote first.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct LiftReport {
    /// The trust anchor this lift sent, for the human lines and the error that says what landed.
    #[serde(skip)]
    anchor_sent: Option<AnchorSent>,

    /// The parcels the office lifts uploaded, when one happened, summed over every attempt of an
    /// auto-merged lift.
    #[serde(skip_serializing_if = "Option::is_none")]
    office_new_parcels: Option<usize>,

    /// The meta pallets (e.g. `@manifest`) lifted with new parcels, in any attempt of an
    /// auto-merged lift. A pallet replayed under the current key is named once the remote accepts
    /// the replay, even when its local head then failed to move.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    meta_pallets: Vec<String>,

    /// The cells (`<pallet> <path>`) a meta pallet's lift re-signed under the current key: written
    /// here before trust was established, and replayed under it. In any attempt of an auto-merged
    /// lift, including one whose meta pallet then failed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    meta_resigned: Vec<String>,

    /// The meta pallets that failed to lift, in the last attempt that tried them. Never in a
    /// successful report: a failure makes the command fail, after the rest have gone through.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    meta_failed: Vec<MetaPalletFailure>,

    /// How many times the lift auto-merged a diverged remote before it went through
    /// (optimistic lift).
    #[serde(skip_serializing_if = "is_zero")]
    auto_merged: usize,

    pallet: String,

    /// Whether the remote already had the local head.
    up_to_date: bool,

    head: String,
    new_parcels: usize,
    uploaded_objects: usize,
    uploaded_signatures: usize,

    /// The content the lifted history names that the remote's host withholds, so it was not
    /// uploaded: the remote takes history naming it without it. Absent when none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    withheld: Vec<LiftWithheld>,

    /// Why the remote's batch download stopped being used while this lift fetched (an auto-merge),
    /// when it did. Absent when it stayed open.
    #[serde(skip_serializing_if = "Option::is_none")]
    batch_lane: Option<BatchLaneClosure>,

    /// What the git mirror did with the lifted pallet and the tags on its history (`mirror.url`,
    /// `mirror.auto`). Absent when no mirror applies to it. A mirror failure is reported here and
    /// never fails the lift.
    #[serde(skip_serializing_if = "Option::is_none")]
    mirror: Option<LiftMirror>,
}

/// Content the remote withholds, as a lift reports it.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct LiftWithheld {
    /// The withheld object's hash.
    hash: String,

    /// Why the host withholds it, in the host's words. Absent when the handshake did not list it
    /// and only the upload negotiation answered it withheld.
    #[serde(skip_serializing_if = "Option::is_none")]
    statement: Option<String>,
}

/// Whether a count is zero (for skipping it in the JSON envelope).
fn is_zero(count: &usize) -> bool {
    *count == 0
}

impl LiftReport {
    /// What this lift put on the remote, the working pallet included, as a sentence for an error
    /// that comes after it. `None` when it put nothing there.
    fn landed(&self) -> Option<String> {
        let mut parts = landed_parts(self.anchor_sent, self.office_new_parcels, &self.meta_pallets);

        if !self.up_to_date {
            parts.push(format!("lifted pallet \"{}\" to {}", self.pallet, self.head));
        }

        landed_sentence(&parts)
    }

    /// The office and meta pallet lines: what went through before the working pallet.
    fn render_meta(&self) {
        match self.anchor_sent {
            Some(AnchorSent::Reset) => println!("Replaced the remote's trust anchor with this warehouse's re-genesis."),
            Some(AnchorSent::First) => println!("Sent the remote this warehouse's trust anchor."),
            None => {}
        }

        if let Some(new_parcels) = self.office_new_parcels {
            println!("Lifted the office pallet: {} new parcel(s).", new_parcels);
        }

        for pallet in &self.meta_pallets {
            println!("Lifted the {} pallet.", forklift_core::error::sanitize(pallet));
        }

        for cell in &self.meta_resigned {
            println!("Re-signed {} under your current key.", forklift_core::error::sanitize(cell));
        }
    }
}

impl CommandOutput for LiftReport {
    fn render_human(&self) {
        self.render_meta();

        if self.auto_merged > 0 {
            println!(
                "The remote had moved; auto-merged it {} time(s) and retried (optimistic lift).",
                self.auto_merged
            );
        }

        if self.up_to_date {
            println!("Already up to date: the remote has pallet \"{}\" at {}.", self.pallet, self.head);
        } else {
            println!(
                "Lifted pallet \"{}\" to {}: {} new parcel(s), {} object(s) and {} \
                signature(s) uploaded.",
                self.pallet, self.head, self.new_parcels, self.uploaded_objects,
                self.uploaded_signatures
            );
        }

        if !self.withheld.is_empty() {
            println!(
                "The remote's host withholds {} object(s) this history names, so they were not uploaded; \
                the remote takes the history without them:",
                self.withheld.len()
            );

            for item in &self.withheld {
                let hash = forklift_core::error::sanitize(&item.hash);

                match &item.statement {
                    Some(statement) => {
                        println!("  {} ({})", hash, forklift_core::error::sanitize(statement))
                    }
                    None => println!("  {}", hash),
                }
            }
        }

        output::print_batch_lane(self.batch_lane);

        if let Some(mirror) = &self.mirror {
            mirror.render();
        }
    }
}


/// The `--json` `data` schema(s) this command can emit (see `docs/generated/json-schemas.md`).
#[cfg(feature = "docgen")]
pub(crate) fn __docgen_schemas() -> Vec<crate::docgen::OutputSchema> {
    vec![
        crate::docgen::OutputSchema::of::<LiftReport>(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Attempts merge into one account: the first anchor sent stands, the office's parcels add up,
    /// and a meta pallet lifted twice is named once.
    // Revert: let a later anchor replace the first → First stays expected.
    // Revert: let the office count be replaced, not added → 3 expected.
    // Revert: push a lifted pallet unconditionally → named twice.
    #[test]
    fn landed_carries_every_attempt() {
        let mut landed = Landed::default();
        assert!(landed.is_empty());

        landed.anchor(Some(AnchorSent::First));
        landed.anchor(None);
        landed.anchor(Some(AnchorSent::Reset));
        assert_eq!(landed.anchor, Some(AnchorSent::First));

        landed.office(1);
        landed.office(2);
        assert_eq!(landed.office, Some(3));

        landed.lifted("@tags".to_string());
        landed.lifted("@manifest".to_string());
        landed.lifted("@tags".to_string());
        assert_eq!(landed.lifted, ["@tags", "@manifest"]);
        assert!(!landed.is_empty());
    }
}
