use crate::commands::{consolidate, shift};
use crate::output::{self, CommandOutput};
use forklift_core::error;
use forklift_core::util::office_utils::TrustReadMode;
use forklift_core::util::pallet_utils::{
    self, PalletNamespace, PalletRef, PalletsPrecondition, RefPreconditions, RefUpdateError,
};
use forklift_core::util::remote_utils::{self, RemoteClient};
use forklift_core::util::take_utils::{FetchAt, TakeTrust};
use forklift_core::util::{
    bay_utils, file_utils, haul_utils, journal_utils, merge_utils, object_utils, take_utils,
    tombstone_utils,
};
use serde::Serialize;

/// Create a new pallet and make it the current pallet.
///
/// # Arguments
/// * `name`     - The name of the new pallet.
/// * `revision` - Where the new pallet starts: a pallet name or a parcel hash (prefix).
///                `None` means the current pallet's head.
///
/// # Returns
/// * `Ok(())`      - If the pallet was created.
/// * `Err(String)` - If the name is invalid, the pallet already exists, or the revision
///                   could not be resolved (or materialized).
pub async fn create_pallet(name: &str, revision: Option<&str>) -> Result<(), String> {
    pallet_utils::validate_pallet_name(name)?;

    let position = pallet_utils::read_position()?;
    let current = position.pallet.clone();

    if name == current {
        return Err(format!("\"{}\" is already the current pallet.", name));
    }

    if pallet_utils::does_pallet_exist(name)? {
        return Err(format!(
            "Pallet \"{}\" already exists. Use the \"forklift shift\" command to move to it.",
            name
        ));
    }

    // Before the ref is created, so a refusal leaves no half-made pallet behind.
    shift::refuse_mid_merge("switching to a new pallet")?;

    match revision {
        // The new pallet starts at the given revision, which may differ from the current
        // head — a full shift materializes it (and refuses on a dirty warehouse).
        Some(revision) => {
            let parcel_hash = pallet_utils::resolve_revision(revision)?;

            // A hash can name history a lower fetched and refused, so it is verified like any
            // take: every local pallet head must be one this warehouse's anchor vouches for. A
            // pallet name resolves to a head that already is.
            let preconditions = take_utils::verify_take(
                None,
                &TakeTrust::local()?,
                &parcel_hash,
                name,
                FetchAt::Warehouse,
            )
            .await?;

            // Checked before the ref is created too, so the common refusal leaves no pallet
            // behind. The shift checks again after its own anchor; a refusal there comes after
            // the ref exists, so it names the shift that is left to do.
            let command = format!("forklift pallet create {} {}", name, revision);
            let current_tree = match &position.base {
                Some(hash) => Some(object_utils::load_parcel(hash)?.tree_hash),
                None => None,
            };
            consolidate::ensure_warehouse_is_clean(current_tree.as_deref(), "shifting", &command)
                .await?;

            pallet_utils::update_pallet_head(name, None, &parcel_hash, &preconditions)?;

            let head = shift::shift_to(name, &format!("forklift shift {}", name)).await?;

            output::emit(&Palletized {
                pallet: name.to_string(),
                head: Some(head),
                at_revision: Some(parcel_hash),
            });

            Ok(())
        }

        // The new pallet starts at the parcel this bay's files stand on (the current pallet's
        // head, unless another bay moved it since) — same tree, so only the refs move. If the
        // bay stands on nothing (an unborn pallet), the new pallet is unborn as well: it will be
        // born by the first parcel stacked on it.
        None => {
            let head = position.base.clone();

            match &head {
                Some(head) => pallet_utils::update_pallet_head(
                    name,
                    None,
                    head,
                    &pallet_utils::RefPreconditions::NONE,
                )?,
                None => tombstone_utils::refuse_a_tombstoned_name(name)?,
            }

            pallet_utils::write_position(&pallet_utils::BayPosition::new(name, head.clone()))?;

            output::emit(&Palletized { pallet: name.to_string(), head, at_revision: None });

            Ok(())
        }
    }
}

/// A newly created pallet.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct Palletized {
    pallet: String,

    /// The head the new pallet points at (`null` when created unborn from an unborn
    /// current pallet).
    head: Option<String>,

    /// The revision the pallet was created at, when one was given (otherwise it shares
    /// the current pallet's head).
    #[serde(skip_serializing_if = "Option::is_none")]
    at_revision: Option<String>,
}

impl CommandOutput for Palletized {
    fn render_human(&self) {
        match &self.at_revision {
            // Reproduces the two-line report: "Created … at parcel …" then the shift line.
            Some(parcel) => {
                println!("Created pallet \"{}\" at parcel {}.", self.pallet, parcel);

                if let Some(head) = &self.head {
                    println!("Shifted to pallet \"{}\" (head {}).", self.pallet, head);
                }
            }
            None => println!("Created pallet \"{}\" and shifted to it.", self.pallet),
        }
    }
}

/// Delete user pallet `name`: remove its ref and keep its parcels. The removal writes the delete's
/// undo entry in its own ref-lock hold, so the deleted head stays rooted (gc, repack and
/// scope prune keep it) and `undo` can bring the pallet back, until the entry is undone, pushed out
/// of this bay's journal, or the bay is removed.
///
/// Refused for a meta pallet; for a pallet any checkout stands on; for the source or target of an
/// open haul (or when a haul cannot be read); and, unless `force`, for a pallet whose head no other
/// local user pallet reaches (that pallet is pinned at the head it was read at, so two bays cannot
/// each delete the other's only witness) and no head of the configured remote reaches, as walked
/// over the history held here.
///
/// # Returns
/// * `Ok(())`      - If the pallet was deleted.
/// * `Err(String)` - The refusal, or why the delete failed (nothing deleted, unless it says so).
pub async fn delete_pallet(name: &str, force: bool) -> Result<(), String> {
    let reference = PalletRef::parse(name)?;

    if reference.namespace == PalletNamespace::Meta {
        return Err(format!(
            "\"{}\" is a meta pallet: meta pallets hold the office, hauls and tags, and are never \
            deleted.",
            name
        ));
    }

    let Some(head) = pallet_utils::get_pallet_head(&reference.name)? else {
        return Err(pallet_utils::pallet_not_found_refusal(&reference).into());
    };

    if let Some((which, _)) = bay_utils::bays_on(&reference.name)?.into_iter().next() {
        let mut which = which;
        which[..1].make_ascii_uppercase();

        return Err(format!(
            "{} stands on pallet \"{}\"; shift it to another pallet before deleting this one.",
            which, reference.name
        ));
    }

    let merged_hauls =
        haul_utils::refuse_an_open_haul(&reference.name, &haul_utils::read_hauls()?)?;

    let (contained_by, preconditions) = if force {
        (None, RefPreconditions::NONE)
    } else {
        containment(&reference.name, &head).await?
    };

    #[cfg(test)]
    tests::AFTER_CONTAINMENT.with(|seam| seam.take().map(|seam| seam()));

    let entry = journal_utils::delete_entry(&reference.name, &head)?;

    match pallet_utils::remove_pallet_head_in(
        PalletNamespace::User,
        &reference.name,
        &head,
        &preconditions,
        Some(&entry),
    ) {
        Ok(()) => {}
        Err(RefUpdateError::Moved(_)) => {
            return Err(format!(
                "Pallet \"{}\" moved while it was being deleted; nothing was deleted. Run the command \
            again.",
                reference.name
            ));
        }
        // A failed removal can still have landed: what the ref holds now decides.
        Err(RefUpdateError::Failed(e))
            if pallet_utils::get_pallet_head(&reference.name) != Ok(None) =>
        {
            return Err(e);
        }
        Err(RefUpdateError::Failed(e)) => {
            return Err(format!(
                "{} The pallet's ref is gone all the same, so it was deleted; \"forklift undo\" brings \
            it back.",
                e
            ));
        }
        Err(e) => return Err(e.into()),
    }

    output::emit(&Deleted { pallet: reference.name, head, contained_by, merged_hauls });

    Ok(())
}

/// What holds `head` besides `pallet`: another local user pallet reaching it, which the removal
/// pins as its witness, else a head of the configured remote reaching it over the history held
/// here (no local write can remove a remote head, so that needs no precondition). Neither is a
/// refusal naming `--force`.
async fn containment(
    pallet: &str,
    head: &str,
) -> Result<(Option<String>, RefPreconditions), String> {
    // A history that cannot be read is never taken as "does not hold it", which would steer the
    // user to "--force": the first such error is the refusal when nothing else holds the work.
    let mut unreadable: Option<String> = None;
    let reaches =
        |which: &str, other: &str| -> Result<bool, String> {
            if other == head {
                return Ok(true);
            }

            merge_utils::is_ancestor(head, other).map_err(|e| format!(
            "Cannot tell whether {} holds the work on pallet \"{}\": {} Nothing was deleted.",
            which, pallet, e
        ))
        };

    for (reference, other) in pallet_utils::all_pallet_refs()? {
        if reference.namespace != PalletNamespace::User || reference.name == pallet {
            continue;
        }

        let held = match reaches(&format!("pallet \"{}\"", reference.name), &other) {
            Ok(held) => held,
            Err(e) => {
                unreadable.get_or_insert(e);
                false
            }
        };

        if held {
            let preconditions = RefPreconditions {
                pallets: PalletsPrecondition::Witness {
                    pallet: reference.name.clone(),
                    head: other,
                },
                ..RefPreconditions::NONE
            };

            return Ok((Some(format!("pallet \"{}\"", reference.name)), preconditions));
        }
    }

    let unheld = format!(
        "No other pallet here holds the work on pallet \"{}\" ({}), so deleting it could lose \
        that work. Merge it somewhere first, or rerun with \"--force\": the work then stays \
        recoverable by \"forklift undo\" only while the delete is in this bay's undo journal (until \
        it is undone, pushed out by {} later journaled operations here, or this bay is removed), and \
        is collectable after that.",
        pallet,
        head,
        journal_utils::MAX_ENTRIES
    );

    if !RemoteClient::is_configured() {
        return Err(unreadable.unwrap_or(unheld));
    }

    let note =
        "The delete asks the remote whether it holds the pallet's work; nothing was deleted.";
    let client =
        RemoteClient::for_warehouse().map_err(|e| error::append_to_message(e.into(), note))?;
    let info = client.fetch_info().await.map_err(|e| error::append_to_message(e, note))?;
    remote_utils::check_remote_trust(&client, &info, None, TrustReadMode::Checked)
        .map_err(|e| error::append_to_message(e, note))?;

    // A pallet deleted on the remote counts at the head its tombstone keeps there.
    let mut held = false;
    for (wire, other) in &info.held_pallet_heads() {
        let which = match info.pallets.contains_key(wire) {
            true => format!("the remote's pallet \"{}\"", wire),
            false => format!("the remote's deleted pallet \"{}\"", wire),
        };
        let reached = file_utils::does_object_exist(other)
            .and_then(|present| Ok(present && reaches(&which, other)?));

        match reached {
            Ok(true) => {
                held = true;
                break;
            }
            Ok(false) => {}
            Err(e) => {
                unreadable.get_or_insert(e);
            }
        }
    }

    if held {
        return Ok((Some("the remote".to_string()), RefPreconditions::NONE));
    }

    Err(unreadable.unwrap_or(format!("{} Neither does the remote.", unheld)))
}

/// Bring pallet `name`, deleted in this served warehouse, back at the head its tombstone holds.
pub fn restore_pallet(name: &str) -> Result<(), String> {
    let head = tombstone_utils::restore_pallet(name)?;

    output::emit(&Restored { pallet: name.to_string(), head, remote: None });

    Ok(())
}

/// The handshake of the configured remote, trust-checked, for a delete or restore of user pallet
/// `name` there; refused before anything is sent when the remote cannot delete pallets.
async fn remote_for_deletes(
    name: &str,
    verb: &str,
) -> Result<(RemoteClient, forklift_core::model::remote::WarehouseInfo), String> {
    let reference = PalletRef::parse(name)?;

    if reference.namespace == PalletNamespace::Meta {
        return Err(format!(
            "\"{}\" is a meta pallet: meta pallets hold the office, hauls and tags, and are never \
            deleted or restored.",
            name
        ));
    }

    let client = RemoteClient::for_warehouse()?;
    let info = client.fetch_info().await?;
    remote_utils::check_remote_trust(&client, &info, None, TrustReadMode::Checked)?;

    if info.tombstones.is_none() {
        return Err(format!(
            "The remote {} does not support deleting pallets, so there is nothing to {}; nothing was \
            sent.",
            forklift_core::error::sanitize(client.url()),
            verb
        ));
    }

    Ok((client, info))
}

/// Delete user pallet `name` on the configured remote, at the head its handshake lists — and, with
/// `at`, only when that head is `at`. The remote keeps the head under a tombstone, so nothing it
/// held is lost: `pallet restore --remote` brings the pallet back, and a re-creation must descend
/// from that head. The local pallet of that name, and every other clone's, is left as it is.
///
/// Once the handshake is read, every outcome names the head: a delete that fails says which head it
/// was for, and where its fate is unknown, names the rerun pinned to that head — never a bare
/// rerun, which would delete whatever someone lifted there since.
pub async fn delete_remote_pallet(name: &str, at: Option<&str>) -> Result<(), String> {
    if let Some(at) = at.filter(|at| !object_utils::is_object_hash(at)) {
        return Err(format!(
            "\"--at\" takes a pallet's full head, as \"forklift pallet list --remote\" shows it; \"{}\" \
            is not one. Nothing was sent.",
            error::sanitize(at)
        ));
    }

    let (client, info) = remote_for_deletes(name, "delete").await?;

    // Read before the delete, so a local read error cannot turn a delete that landed into a failure.
    let local_head = pallet_utils::get_pallet_head(name)?;

    let Some(head) = info.pallets.get(name) else {
        // Already deleted there: what a rerun of a delete whose answer was lost finds, so it is
        // reported as done rather than refused — unless it was pinned to another head than the
        // one the deletion kept: whatever this command's own earlier tries did, the deletion
        // standing now is of a head it was not pinned to.
        let Some(head) = info.tombstone(name) else {
            return Err(format!(
                "The remote has no pallet \"{}\"; \"forklift pallet list --remote\" lists them.",
                name
            ));
        };

        if let Some(at) = at.filter(|at| *at != head.as_str()) {
            return Err(error::CoreError::refusal(error::RefusalCode::PalletDeletedOnRemote, format!(
                "The remote's pallet \"{}\" is deleted at {}, not at {}, the head this delete was \
                pinned to. Nothing was sent, and the pallet stays deleted on the remote.",
                name, head, at
            ), "forklift pallet list --remote").into());
        }

        output::emit(&RemoteDeleted {
            remote: client.url().to_string(),
            pallet: name.to_string(),
            head: head.clone(),
            local_head,
            already: true,
        });

        return Ok(());
    };

    if let Some(at) = at.filter(|at| *at != head.as_str()) {
        return Err(error::CoreError::refusal(error::RefusalCode::RemoteAhead, format!(
            "The remote's pallet \"{}\" is at {}, not at {}, the head this delete was pinned to. \
            Nothing was sent. Check what it holds now before deleting it; \"forklift pallet delete {} \
            --remote --at <head>\" deletes it only at the head you checked.",
            name, head, at, name
        ), "forklift pallet list --remote").into());
    }

    client.delete_ref(name, head).await.map_err(|why| delete_failed(why, name, head))?;

    output::emit(&RemoteDeleted {
        remote: client.url().to_string(),
        pallet: name.to_string(),
        head: head.clone(),
        local_head,
        already: false,
    });

    Ok(())
}

/// A pallet deleted on the remote.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct RemoteDeleted {
    /// The remote's URL.
    remote: String,

    /// The pallet that was deleted there.
    pallet: String,

    /// The head it was deleted at, which the remote keeps under its tombstone.
    head: String,

    /// The local pallet's head, untouched by the delete; `null` when there is no local pallet of
    /// that name.
    local_head: Option<String>,

    /// Whether the remote had deleted it already (at `head`), as a rerun of a delete that landed
    /// finds it: nothing was sent.
    already: bool,
}

impl CommandOutput for RemoteDeleted {
    fn render_human(&self) {
        match self.already {
            true => println!(
                "Pallet \"{}\" is already deleted on {} (it was at {}); nothing was sent.",
                self.pallet,
                forklift_core::error::sanitize(&self.remote),
                self.head
            ),
            false => println!(
                "Deleted pallet \"{}\" on {} (it was at {}).",
                self.pallet,
                forklift_core::error::sanitize(&self.remote),
                self.head
            ),
        }
        println!(
            "The remote keeps its history; \"forklift pallet restore {} --remote\" brings it back.",
            self.pallet
        );

        if self.local_head.is_some() {
            println!(
                "The pallet here is untouched; \"forklift pallet delete {}\" deletes it here too.",
                self.pallet
            );
        }
    }
}

/// A delete or restore of a pallet on the remote.
#[derive(Clone, Copy)]
enum RemoteAction {
    Delete,
    Restore,
}

impl RemoteAction {
    /// The command that runs this action on remote pallet `name` again.
    fn rerun(self, name: &str) -> String {
        match self {
            RemoteAction::Delete => format!("forklift pallet delete {} --remote", name),
            RemoteAction::Restore => format!("forklift pallet restore {} --remote", name),
        }
    }
}

/// The error for a remote delete of user pallet `name` at `head` that did not succeed, naming that
/// head on every path. A refusal saying the pallet changed after the handshake is reworded by
/// [`moved_since_read`]; any other error that is not a failure retrying may get past (a refusal,
/// a local error, a connect that sent nothing) is a definite answer and only gains the head. What
/// is left — a lost answer, a timeout, an uncoded `5xx` — names the rerun pinned to the head
/// instead of the transport's "retrying is safe": a bare rerun reads the remote anew and would
/// delete whatever someone lifted there since, while the pinned one is right whether or not the
/// delete landed. An answer that already names the head (the serverless head's own contention
/// answer) gains only that rerun.
fn delete_failed(why: String, name: &str, head: &str) -> String {
    let target = format!("The delete was for \"{}\" at {}.", name, head);
    let pinned = format!(
        "A plain rerun reads the remote anew and deletes whatever it holds then; \"forklift pallet \
        delete {} --remote --at {}\" runs this delete again at that head only, and reports it done \
        if it landed.",
        name, head
    );

    if let Some((code, _, _)) = error::deframe(&why) {
        return match error::RefusalCode::from_code(code) {
            Some(error::RefusalCode::RemoteAhead | error::RefusalCode::PalletDeletedOnRemote) => {
                moved_since_read(why, name, head, RemoteAction::Delete)
            }
            _ => error::append_to_message(why, &target),
        };
    }

    if !remote_utils::is_transient_failure(&why) || why.contains("Nothing was sent") {
        return error::append_to_message(why, &target);
    }

    let why = why.replace(remote_utils::MUTATION_RERUN_CONVERGES, "");
    match why.contains(&target) {
        true => error::append_to_message(why, &pinned),
        false => error::append_to_message(why, &format!("{} {}", target, pinned)),
    }
}

/// A remote's refusal of an `action` on user pallet `name`, read at `head`, because the pallet
/// changed after the handshake this command read: lowering does not help. A restore's
/// [`error::RefusalCode::RemoteAhead`] (the pallet moved) and
/// [`error::RefusalCode::PalletDeletedOnRemote`] (it was deleted again, at another head) name the
/// rerun, which reads the remote anew and brings back whatever its tombstone holds. A delete's name
/// the listing instead: a bare rerun would delete a head nobody looked at, so its moved refusal
/// names the delete pinned with `--at` for after the look, and its deleted refusal says the pallet
/// was deleted at a head it did not see. Each keeps its code (the server's text for a deleted
/// pallet is worded for a lift, so it is not carried over). A restore refused as
/// [`error::RefusalCode::RemoteHistoryIncomplete`] loses its code, whose next step is a lift's:
/// the remote lost history it held. Any other error is passed on as it is.
fn moved_since_read(why: String, name: &str, head: &str, action: RemoteAction) -> String {
    let Some((code, human, _)) = error::deframe(&why) else {
        return why;
    };

    let listing = "forklift pallet list --remote".to_string();
    let (refusal, message, next_step) = match (error::RefusalCode::from_code(code), action) {
        (Some(refusal @ error::RefusalCode::RemoteAhead), RemoteAction::Restore) => (
            refusal,
            format!(
                "The remote's pallet \"{}\" changed after this command read it ({}); nothing was changed. \
            Running the restore again acts on what the remote holds now.",
                name,
                human.strip_suffix(" Lower and retry.").unwrap_or(&human)
            ),
            action.rerun(name),
        ),
        (Some(refusal @ error::RefusalCode::RemoteAhead), RemoteAction::Delete) => (
            refusal,
            format!(
                "The remote's pallet \"{}\" changed after this command read it at {} ({}); nothing was \
            changed. Check what it holds now before deleting it; \"forklift pallet delete {} --remote \
            --at <head>\" deletes it only at the head you checked.",
                name,
                head,
                human.strip_suffix(" Lower and retry.").unwrap_or(&human),
                name
            ),
            listing,
        ),
        (Some(refusal @ error::RefusalCode::PalletDeletedOnRemote), RemoteAction::Restore) => (
            refusal,
            format!(
                "The remote's pallet \"{}\" was deleted again after this command read it; nothing was \
            changed. Running the restore again brings it back at its new tombstone's head.",
                name
            ),
            action.rerun(name),
        ),
        (Some(refusal @ error::RefusalCode::PalletDeletedOnRemote), RemoteAction::Delete) => (
            refusal,
            format!(
                "The remote's pallet \"{}\" was deleted, at a head this command did not see, after \
            this command read it at {}; nothing more was changed, and the pallet stays deleted \
            there.",
                name, head
            ),
            listing,
        ),
        // Worded for a lift, whose next step uploads the history again. A restore uploads nothing:
        // the history the tombstone holds is the remote's own, so no command here fixes it.
        (Some(error::RefusalCode::RemoteHistoryIncomplete), RemoteAction::Restore) => {
            return format!(
                "The remote does not hold the whole history of the head its tombstone of pallet \"{}\" \
            holds ({}), so it cannot restore the pallet there; nothing was changed. The remote's \
            store lacks or cannot read content that history names, which only its operator can \
            restore.",
                name, human
            );
        }
        _ => return why,
    };

    // The message can carry the remote's own words, which this build does not word.
    error::CoreError::remote_refusal(refusal, message, next_step).into()
}

/// Bring user pallet `name`, deleted on the configured remote, back there at the head its tombstone
/// holds, acknowledging the deletion. Needs no history here: the remote still holds it.
pub async fn restore_remote_pallet(name: &str) -> Result<(), String> {
    let (client, info) = remote_for_deletes(name, "restore").await?;

    let Some(head) = info.tombstone(name) else {
        return Err(match info.pallets.get(name) {
            Some(head) => format!(
                "The remote's pallet \"{}\" is not deleted: it is at {}, as a restore that already \
                landed leaves it. There is nothing to restore.",
                name, head
            ),
            None => format!(
                "The remote has no deleted pallet \"{}\"; \"forklift pallet list --remote\" lists them.",
                name
            ),
        });
    };

    client
        .update_ref(name, None, head, Some(head))
        .await
        .map_err(|why| moved_since_read(why, name, head, RemoteAction::Restore))?;

    output::emit(&Restored {
        pallet: name.to_string(),
        head: head.clone(),
        remote: Some(client.url().to_string()),
    });

    Ok(())
}

/// A pallet brought back from its tombstone.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct Restored {
    /// The pallet that was brought back.
    pallet: String,

    /// The head it is back at: the one its tombstone held.
    head: String,

    /// The remote's URL, when the pallet was restored there (`--remote`); omitted for this
    /// warehouse's own.
    #[serde(skip_serializing_if = "Option::is_none")]
    remote: Option<String>,
}

impl CommandOutput for Restored {
    fn render_human(&self) {
        match &self.remote {
            Some(remote) => println!(
                "Restored pallet \"{}\" on {} at {}; \"forklift lower {}\" brings it in.",
                self.pallet,
                forklift_core::error::sanitize(remote),
                self.head,
                self.pallet
            ),
            None => println!("Restored pallet \"{}\" at {}.", self.pallet, self.head),
        }
    }
}

/// A deleted pallet.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct Deleted {
    /// The pallet that was deleted.
    pallet: String,

    /// The head it was deleted at; its parcels stay, and `undo` brings the pallet back here.
    head: String,

    /// What else holds that head (`pallet "<name>"` or `the remote`); `null` when the delete was
    /// forced without asking.
    contained_by: Option<String>,

    /// Merged hauls whose target this was: their proof now reads as unproven, since no pallet
    /// holds the target any more. Never a claim the record is false.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    merged_hauls: Vec<String>,
}

impl CommandOutput for Deleted {
    fn render_human(&self) {
        println!("Deleted pallet \"{}\" (it was at {}).", self.pallet, self.head);

        match &self.contained_by {
            Some(by) => println!("Its work is still held by {}.", by),
            None => println!(
                "Nothing else was checked for its work: it stays recoverable only while this delete can be undone."
            ),
        }

        for haul in &self.merged_hauls {
            println!(
                "Haul {} was merged into it; its proof now reads as unproven, as no pallet holds the target.",
                haul
            );
        }

        println!("\"forklift undo\" brings it back.");
    }
}

/// List the pallets, marking the current one with a `*`. Only user pallets are shown by
/// default; `all` adds the meta pallets (the office, etc.) under a separate heading,
/// each with its `@` qualifier so it reads as the address you use to reach it.
/// The current pallet is included even when it is unborn (it has no ref file yet).
///
/// # Arguments
/// * `all` - Whether to also list the meta pallets.
///
/// # Returns
/// * `Ok(())`      - If the pallets were listed.
/// * `Err(String)` - If a pallets folder could not be read, or a pallet's ref could not be read.
pub fn list_pallets(all: bool) -> Result<(), String> {
    let current = pallet_utils::read_position()?.pallet;
    let mut names = pallet_utils::list_pallets()?;

    // The current pallet is listed even when unborn (it has no ref file yet) — folded
    // into `pallets` itself (with `head: null`) rather than left as a side flag only, so
    // a JSON consumer building a pallet graph never needs a special case for "the one
    // pallet that isn't in the list".
    let current_unborn = !names.contains(&current);
    if current_unborn {
        names.push(current.clone());
        names.sort();
    }

    let pallets = names
        .into_iter()
        .map(|name| {
            let head = pallet_utils::get_pallet_head(&name)?;
            Ok(PalletEntry { current: name == current, name, head })
        })
        .collect::<Result<Vec<_>, String>>()?;

    // Meta pallets are addressed by their qualified form (`@office`), only when asked.
    let meta = if all {
        pallet_utils::list_meta_pallets()?
            .into_iter()
            .map(|name| PalletRef::meta(name).to_wire())
            .collect()
    } else {
        Vec::new()
    };

    // Only a warehouse a server has served keeps tombstones; every other one lists none.
    let deleted = tombstone_utils::read_tombstones()?
        .named
        .into_iter()
        .map(|(name, head)| DeletedEntry { name, head })
        .collect();

    output::emit(&PalletList { current, current_unborn, pallets, meta, deleted });

    Ok(())
}

/// The list of pallets, marking the current one.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct PalletList {
    /// The current pallet (HEAD equivalent).
    current: String,

    /// Whether the current pallet is unborn (no parcel stacked on it yet).
    current_unborn: bool,

    /// Every user pallet with a ref file.
    pallets: Vec<PalletEntry>,

    /// The meta pallets in their qualified form (`@office`), present only when `--all`
    /// was given.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    meta: Vec<String>,

    /// The pallets deleted in this warehouse since a server served it, whose tombstones still
    /// stand; `pallet restore <name>` brings one back. Omitted when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    deleted: Vec<DeletedEntry>,
}

/// A deleted pallet whose tombstone still stands.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct DeletedEntry {
    name: String,

    /// The head it was deleted at, which the tombstone keeps.
    head: String,
}

/// One pallet in the list.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct PalletEntry {
    name: String,
    current: bool,

    /// The pallet's head parcel hash; `null` when it is unborn (nothing stacked on it yet).
    head: Option<String>,
}

impl CommandOutput for PalletList {
    fn render_human(&self) {
        if self.current_unborn {
            println!("* {} (unborn)", self.current);
        }

        for entry in &self.pallets {
            // The unborn current pallet was already printed above (with its "(unborn)"
            // marker) — skip it here so it is not shown twice.
            if entry.current && self.current_unborn {
                continue;
            }

            let marker = if entry.current { "*" } else { " " };
            println!("{} {}", marker, entry.name);
        }

        if !self.meta.is_empty() {
            println!("Meta pallets:");

            for name in &self.meta {
                println!("  {}", name);
            }
        }

        if !self.deleted.is_empty() {
            println!("Deleted (\"forklift pallet restore <name>\" brings one back):");

            for entry in &self.deleted {
                println!("  {} (at {})", entry.name, entry.head);
            }
        }
    }
}

/// List the remote's pallets from its handshake, each with how it relates to the local pallet of
/// that name. Only user pallets are shown by default; `all` adds the meta pallets. Nothing is
/// downloaded beyond the handshake, and nothing is written: the trust sync and fetch belong to
/// `lower`, which this listing points at.
///
/// # Arguments
/// * `all` - Whether to also list the meta pallets.
///
/// # Returns
/// * `Ok(())`      - If the pallets were listed.
/// * `Err(String)` - If no remote is configured, the handshake failed, or a local ref or parcel
///                   could not be read.
pub async fn list_remote_pallets(all: bool) -> Result<(), String> {
    let client = RemoteClient::for_warehouse()?;
    let info = client.fetch_info().await?;

    let mut pallets = Vec::new();
    let mut meta = Vec::new();
    let mut unnamed = Vec::new();

    for (wire, remote_head) in &info.pallets {
        // A remote with other naming rules may list names this build rejects: they are reported
        // apart, uncompared, rather than failing the listing of every other pallet.
        let Ok(reference) = PalletRef::parse(wire) else {
            unnamed.push(wire.clone());
            continue;
        };

        let entries = match reference.namespace {
            PalletNamespace::User => &mut pallets,
            PalletNamespace::Meta if all => &mut meta,
            PalletNamespace::Meta => continue,
        };

        let local_head = pallet_utils::get_pallet_head_in(reference.namespace, &reference.name)?;
        let relation = relation_to_remote(remote_head, local_head.as_deref())?;

        entries.push(RemotePalletEntry {
            name: reference.to_wire(),
            remote_head: remote_head.clone(),
            local_head,
            relation,
        });
    }

    let deleted = info
        .tombstones
        .iter()
        .flatten()
        .map(|(name, head)| {
            Ok(RemoteDeletedEntry {
                name: name.clone(),
                head: head.clone(),
                local_head: match PalletRef::parse(name) {
                    Ok(reference) if reference.namespace == PalletNamespace::User => {
                        pallet_utils::get_pallet_head(&reference.name)?
                    }
                    _ => None,
                },
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    output::emit(&RemotePalletList {
        remote: client.url().to_string(),
        pallets,
        meta,
        unnamed,
        deleted,
    });

    Ok(())
}

/// How the local pallet at `local_head` relates to the remote's at `remote_head`. A remote head
/// whose parcel is not here cannot be a local ancestor — a parcel is fetched whole, and a ref
/// moves only once its closure is present — so it differs, without a walk; behind and diverged
/// cannot be told apart without fetching, which `lower` does.
pub(crate) fn relation_to_remote(
    remote_head: &str,
    local_head: Option<&str>,
) -> Result<RemoteRelation, String> {
    let Some(local_head) = local_head else {
        return Ok(RemoteRelation::Absent);
    };

    if local_head == remote_head {
        return Ok(RemoteRelation::Same);
    }

    if file_utils::does_object_exist(remote_head)?
        && merge_utils::is_ancestor(remote_head, local_head)?
    {
        return Ok(RemoteRelation::LocalAhead);
    }

    Ok(RemoteRelation::Differs)
}

/// The remote's pallets, each against the local pallet of that name.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct RemotePalletList {
    /// The remote's URL.
    remote: String,

    /// Every user pallet the remote has with something stacked.
    pallets: Vec<RemotePalletEntry>,

    /// The remote's meta pallets in their qualified form (`@office`), listed only when `--all`
    /// was given; omitted when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    meta: Vec<RemotePalletEntry>,

    /// Pallet names the remote lists that this build cannot read (another version's naming
    /// rules), so they are not compared; omitted when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unnamed: Vec<String>,

    /// The pallets deleted on the remote whose tombstones still stand; the remote keeps each one's
    /// history, and `pallet restore <name> --remote` brings it back. Omitted when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    deleted: Vec<RemoteDeletedEntry>,
}

/// A pallet deleted on the remote.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct RemoteDeletedEntry {
    name: String,

    /// The head it was deleted at, which the remote keeps under its tombstone.
    head: String,

    /// The local pallet's head, which the remote's delete leaves alone; `null` when there is no
    /// local pallet of that name.
    local_head: Option<String>,
}

/// One remote pallet.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct RemotePalletEntry {
    name: String,

    /// The remote's head parcel hash.
    remote_head: String,

    /// The local pallet's head parcel hash; `null` when there is no local pallet of that name.
    local_head: Option<String>,

    relation: RemoteRelation,
}

/// How a local pallet relates to the remote's pallet of the same name.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RemoteRelation {
    /// There is no local pallet of that name; `lower <name>` creates it.
    Absent,

    /// The local pallet is at the remote head.
    Same,

    /// The local pallet holds the remote head and more; `lift` publishes it.
    LocalAhead,

    /// The local pallet is behind the remote or diverged from it; `lower <name>` tells which,
    /// fast-forwarding a pallet that is behind.
    Differs,
}

impl CommandOutput for RemotePalletList {
    fn render_human(&self) {
        println!("Pallets on {}:", forklift_core::error::sanitize(&self.remote));

        if self.pallets.is_empty() {
            println!("  (none)");
        }

        for entry in &self.pallets {
            println!("  {}", describe_remote_entry(entry, PalletNamespace::User));
        }

        if !self.meta.is_empty() {
            println!("Meta pallets:");

            for entry in &self.meta {
                println!("  {}", describe_remote_entry(entry, PalletNamespace::Meta));
            }
        }

        if !self.unnamed.is_empty() {
            println!("Not compared (names this version of forklift cannot read):");

            for name in &self.unnamed {
                println!("  {}", forklift_core::error::sanitize(name));
            }
        }

        if !self.deleted.is_empty() {
            println!(
                "Deleted on the remote (\"forklift pallet restore <name> --remote\" brings one back):"
            );

            for entry in &self.deleted {
                let here = match entry.local_head {
                    Some(_) => "; still here",
                    None => "",
                };
                println!(
                    "  {} (at {}{})",
                    forklift_core::error::sanitize(&entry.name),
                    entry.head,
                    here
                );
            }
        }
    }
}

/// One line of the human remote listing: the pallet, the head the remote holds it at (for a user
/// pallet, what `pallet delete --remote --at` takes), and how it relates to the local pallet of
/// that name.
fn describe_remote_entry(entry: &RemotePalletEntry, namespace: PalletNamespace) -> String {
    let pallet = format!("{} at {}", entry.name, entry.remote_head);

    // A meta pallet is synced by every lower, never lowered by name.
    if namespace == PalletNamespace::Meta {
        return match entry.relation {
            RemoteRelation::Same => format!("{} (same as here)", pallet),
            RemoteRelation::LocalAhead => format!("{} (ahead here)", pallet),
            RemoteRelation::Absent | RemoteRelation::Differs => {
                format!("{} (\"forklift lower\" syncs it)", pallet)
            }
        };
    }

    match entry.relation {
        RemoteRelation::Absent => {
            format!("{} (not here; \"forklift lower {}\" brings it in)", pallet, entry.name)
        }
        RemoteRelation::Same => format!("{} (same as here)", pallet),
        RemoteRelation::LocalAhead => {
            format!("{} (ahead here; \"forklift lift\" from it publishes it)", pallet)
        }
        RemoteRelation::Differs => format!(
            "{} (differs; \"forklift lower {}\" fast-forwards or reports a divergence)",
            pallet, entry.name
        ),
    }
}

/// The `--json` `data` schema(s) this command can emit (see `docs/generated/json-schemas.md`).
#[cfg(feature = "docgen")]
pub(crate) fn __docgen_schemas() -> Vec<crate::docgen::OutputSchema> {
    vec![
        crate::docgen::OutputSchema::of::<Palletized>(),
        crate::docgen::OutputSchema::of::<Deleted>(),
        crate::docgen::OutputSchema::of::<Restored>(),
        crate::docgen::OutputSchema::of::<RemoteDeleted>(),
        crate::docgen::OutputSchema::of::<PalletList>(),
        crate::docgen::OutputSchema::of::<RemotePalletList>(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{self, Warehouse};

    thread_local! {
        /// Runs once just after a delete judged its containment, before the removal.
        pub(super) static AFTER_CONTAINMENT: std::cell::Cell<Option<Box<dyn FnOnce()>>> = std::cell::Cell::new(None);
    }

    // Revert: name the bare rerun for a delete's moved refusal → the next step is not the listing.
    #[test]
    fn a_remote_that_moved_since_the_read_names_a_restore_rerun_and_a_delete_pinned_after_a_look() {
        let (read, now) = ("a".repeat(64), "b".repeat(64));
        let moved: String = pallet_utils::pallet_moved_refusal(Some(&now), Some(&read)).into();

        let error: crate::output::ForkliftError =
            moved_since_read(moved.clone(), "feat", &read, RemoteAction::Delete).into();
        assert_eq!(error.code.as_str(), "remote_ahead");
        assert_eq!(
            error.next_step.as_deref(),
            Some("forklift pallet list --remote"),
            "a delete is never told to rerun bare"
        );
        assert!(error.message.contains(&format!("read it at {}", read)), "{}", error.message);
        assert!(error.message.contains(&format!("its head is {}", now)), "{}", error.message);
        assert!(
            error.message.contains("\"forklift pallet delete feat --remote --at <head>\""),
            "{}",
            error.message
        );
        assert!(!error.message.contains("Lower and retry"), "{}", error.message);

        let error: crate::output::ForkliftError =
            moved_since_read(moved, "feat", &read, RemoteAction::Restore).into();
        assert_eq!(error.code.as_str(), "remote_ahead");
        assert_eq!(
            error.next_step.as_deref(),
            Some("forklift pallet restore feat --remote"),
            "a restore reruns"
        );

        let deleted: String = error::CoreError::refusal(
            error::RefusalCode::PalletDeletedOnRemote,
            "words for a lift",
            "forklift pallet restore feat --remote",
        )
        .into();
        let error: crate::output::ForkliftError =
            moved_since_read(deleted.clone(), "feat", &read, RemoteAction::Restore).into();
        assert_eq!(error.code.as_str(), "pallet_deleted_on_remote", "a restore keeps the code");
        assert_eq!(error.next_step.as_deref(), Some("forklift pallet restore feat --remote"));
        assert!(!error.message.contains("words for a lift"), "{}", error.message);
        let error: crate::output::ForkliftError =
            moved_since_read(deleted.clone(), "feat", &read, RemoteAction::Delete).into();
        assert_eq!(error.code.as_str(), "pallet_deleted_on_remote");
        assert_eq!(
            error.next_step.as_deref(),
            Some("forklift pallet list --remote"),
            "a delete is not told to restore"
        );
        assert!(error.message.contains(&read), "{}", error.message);

        let other = moved_since_read(
            "the transport failed".to_string(),
            "feat",
            &read,
            RemoteAction::Restore,
        );
        assert_eq!(other, "the transport failed", "anything else is passed on as it is");
    }

    // Revert: drop the head from `delete_failed`'s refusal arm, the pinned rerun from its
    // unknown-fate arm, or the transient or "Nothing was sent" test → the matching assertion fails.
    #[test]
    fn every_failed_remote_delete_names_its_head_and_only_an_unknown_fate_names_the_pinned_rerun() {
        let head = "c".repeat(64);
        let pinned = format!("\"forklift pallet delete feat --remote --at {}\"", head);
        let target = format!("The delete was for \"feat\" at {}.", head);

        // A lost answer: the transport's "retrying is safe" is about the same request, which a
        // plain rerun is not, so it gives way to the pinned rerun.
        let lost = delete_failed(
            format!(
                "Timed out while deleting the remote pallet \"feat\": no response arrived.{}",
                remote_utils::MUTATION_RERUN_CONVERGES
            ),
            "feat",
            &head,
        );
        assert!(lost.contains(&target) && lost.contains(&pinned), "{}", lost);
        assert!(!lost.contains("retrying is safe"), "{}", lost);
        let proxied = delete_failed(
            "The remote refused deleting pallet \"feat\" (502): bad gateway".to_string(),
            "feat",
            &head,
        );
        assert!(proxied.contains(&target) && proxied.contains(&pinned), "{}", proxied);

        // Definite answers without a frame: they gain the head, never the unknown-fate advice.
        for definite in [
            "The remote refused deleting pallet \"feat\" (401): unauthorized".to_string(),
            "Timed out while deleting the remote pallet \"feat\": could not connect. Nothing was sent — safe to retry.".to_string(),
            format!("Error while deleting the remote pallet \"feat\": {} is not a parcel hash.", head),
        ] {
            let said = delete_failed(definite.clone(), "feat", &head);
            assert!(said.contains(&target), "{}", said);
            assert!(!said.contains("--at") && !said.contains("unknown"), "{} gave {}", definite, said);
        }

        // An answer that already names the head (the serverless head's contention) gains only the
        // pinned rerun.
        let contention = format!(
            "The remote refused deleting pallet \"feat\" (503): The delete could not complete. None of its attempts \
            was applied. {} Check the pallet's head now before deleting \"feat\" again.",
            target
        );
        let said = delete_failed(contention.clone(), "feat", &head);
        assert!(said.starts_with(&contention) && said.contains(&pinned), "{}", said);
        assert_eq!(said.matches(&target).count(), 1, "the head is named once: {}", said);

        let refused: String = error::CoreError::refusal(
            error::RefusalCode::Diverged,
            "some other refusal",
            "its own next step",
        )
        .into();
        let error: crate::output::ForkliftError = delete_failed(refused, "feat", &head).into();
        assert_eq!(error.code.as_str(), "diverged", "a refusal keeps its code");
        assert_eq!(error.next_step.as_deref(), Some("its own next step"), "and its next step");
        assert!(error.message.contains(&target), "{}", error.message);
        assert!(
            !error.message.contains("--at"),
            "a definite refusal is not a lost answer: {}",
            error.message
        );

        let moved: String =
            pallet_utils::pallet_moved_refusal(Some(&"d".repeat(64)), Some(&head)).into();
        let error: crate::output::ForkliftError = delete_failed(moved, "feat", &head).into();
        assert_eq!(
            error.next_step.as_deref(),
            Some("forklift pallet list --remote"),
            "a move goes through moved_since_read"
        );
    }

    #[test]
    fn two_deletes_of_each_others_witness_cannot_both_land() {
        let _warehouse = Warehouse::storage_only("delete-witnesses");
        let none = RefPreconditions::NONE;

        // "x" and "y" share a head that "main" does not reach: each is the other's only witness.
        let shared = test_support::store_parcel(&test_support::store_tree("a.txt", b"a\n"), &[]);
        let unrelated = test_support::store_parcel(&test_support::store_tree("b.txt", b"b\n"), &[]);
        pallet_utils::update_pallet_head("main", None, &unrelated, &none).unwrap();
        pallet_utils::write_position(&pallet_utils::BayPosition::new("main", Some(unrelated)))
            .unwrap();
        pallet_utils::update_pallet_head("x", None, &shared, &none).unwrap();
        pallet_utils::update_pallet_head("y", None, &shared, &none).unwrap();

        // Another bay deletes "y", witnessed by "x", after this delete of "x" judged "y" its witness.
        let head = shared.clone();
        AFTER_CONTAINMENT.with(|seam| {
            seam.set(Some(Box::new(move || {
                let entry = journal_utils::delete_entry("y", &head).unwrap();
                let witness = RefPreconditions {
                    pallets: PalletsPrecondition::Witness {
                        pallet: "x".to_string(),
                        head: head.clone(),
                    },
                    ..RefPreconditions::NONE
                };
                pallet_utils::remove_pallet_head_in(
                    PalletNamespace::User,
                    "y",
                    &head,
                    &witness,
                    Some(&entry),
                )
                .unwrap();
            })))
        });

        let refused = test_support::block_on(delete_pallet("x", false))
            .expect_err("the second delete must refuse");
        assert!(refused.contains("Run it again"), "{}", refused);
        assert_eq!(pallet_utils::get_pallet_head("x").unwrap(), Some(shared), "x stays");
        assert_eq!(pallet_utils::get_pallet_head("y").unwrap(), None);
        assert_eq!(
            journal_utils::removed_heads().unwrap().len(),
            1,
            "only the landed delete is journaled"
        );
    }

    #[test]
    fn a_delete_reports_a_witness_history_it_cannot_read() {
        let _warehouse = Warehouse::storage_only("delete-unreadable-witness");
        let none = RefPreconditions::NONE;

        let main = test_support::store_parcel(&test_support::store_tree("a.txt", b"a\n"), &[]);
        pallet_utils::update_pallet_head("main", None, &main, &none).unwrap();
        pallet_utils::write_position(&pallet_utils::BayPosition::new("main", Some(main))).unwrap();
        let side = test_support::store_parcel(&test_support::store_tree("s.txt", b"s\n"), &[]);
        pallet_utils::update_pallet_head("side", None, &side, &none).unwrap();

        // "x" stands on a parcel whose parent this store does not hold.
        let missing = "9".repeat(64);
        let x = test_support::store_parcel(
            &test_support::store_tree("x.txt", b"x\n"),
            &[missing.as_str()],
        );
        test_support::write_ref_unchecked("x", &x);

        let refused = test_support::block_on(delete_pallet("side", false)).unwrap_err();
        assert!(refused.contains("Cannot tell whether pallet \"x\" holds the work"), "{}", refused);
        assert_eq!(pallet_utils::get_pallet_head("side").unwrap(), Some(side.clone()));

        // A witness listed after the unreadable one still holds the work.
        pallet_utils::update_pallet_head("y", None, &side, &none).unwrap();
        test_support::block_on(delete_pallet("side", false)).unwrap();
        assert_eq!(pallet_utils::get_pallet_head("side").unwrap(), None);
    }

    #[test]
    fn a_delete_refuses_while_any_haul_cannot_be_read() {
        let hauls = haul_utils::HaulsRead {
            unreadable: vec![haul_utils::UnreadableHaul {
                id: "0123abcd".to_string(),
                reason: "its opened cell is damaged.".to_string(),
            }],
            ..Default::default()
        };

        let refused = haul_utils::refuse_an_open_haul("side", &hauls).unwrap_err();
        assert!(
            refused.contains("Cannot tell whether haul 0123abcd names pallet \"side\""),
            "{}",
            refused
        );
        assert_eq!(
            haul_utils::refuse_an_open_haul("side", &haul_utils::HaulsRead::default()),
            Ok(Vec::new())
        );
    }
}
