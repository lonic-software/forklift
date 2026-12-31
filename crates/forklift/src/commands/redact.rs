use std::collections::BTreeMap;

use crate::cli::RedactAction;
use crate::commands::lower;
use crate::events;
use crate::output::{self, CommandOutput};
use forklift_core::error::{CoreError, RefusalCode, sanitize};
use forklift_core::util::applied_redactions::{
    self, RedactionState, RedactionStatus, RemoteReport,
};
use forklift_core::util::kv_utils::short;
use forklift_core::util::lock_utils::{ServeLock, StoreAccessLock, StoreLock};
use forklift_core::util::office_utils::Role;
use forklift_core::util::redaction_deleter::{self, Checkout, CopyHolder, Deletion};
use forklift_core::util::redaction_utils::{
    self, AttributedRedaction, HeadHolder, RedactedKind, Redaction,
};
use forklift_core::util::remote_utils::RemoteClient;
use forklift_core::util::{
    config_utils, mirror_utils, object_utils, pallet_utils, remote_utils, unavailable,
};
use serde::Serialize;

/// Handle the redact command: permanent redactions of stored content. Without a subcommand, the
/// redactions are listed.
///
/// * `redact` / `redact list`             - List every redaction and where it stands.
/// * `redact record <target> -m <reason>` - Record a redaction (admin only), and apply it if it can.
/// * `redact apply`                       - Apply every redaction that can be now, asking the
///                                          remote, when one is configured, which it has applied.
///
/// # Arguments
/// * `action` - The redact subcommand (`None` lists the redactions).
///
/// # Returns
/// * `Ok(())`      - If the command completed.
/// * `Err(String)` - If there was an error while handling the command.
pub async fn handle_command(action: Option<RedactAction>) -> Result<(), String> {
    match action {
        Some(RedactAction::Record { target, message }) => record(&target, &message),
        Some(RedactAction::Apply) => apply().await,
        Some(RedactAction::List) | None => list(),
    }
}

/// Record a redaction of the object `target` names: a full object hash, or `<revision>:<path>`
/// for the content of one file at a revision. Under trust only an admin may record one, and the
/// object must be a file's content (a blob, or a chunked file's recipe). A hash some meta pallet's
/// history names is refused: that history is never rewritten, so the content could never go. So
/// is one a pallet head names, until the file is taken out of that head.
///
/// The admin rule and immutability are the pallet's own, checked on every write and by the
/// remote, and no head written after the redaction may name the content; the checks here only
/// refuse early, with a plainer message.
///
/// Once the cell commits, the redaction is applied if it can be (see [`applied_redactions`]), and
/// the copies of every applied redaction's content are deleted ([`delete_applied`]). It is
/// recorded either way. A failure to apply it does not fail the command, and neither does other
/// maintenance holding the store: the redaction is reported pending, or the deletion owed, with the
/// reason, and `redact apply` tries again. Any other failure to delete fails the command, naming
/// `redact apply` as the way to finish.
fn record(target: &str, reason: &str) -> Result<(), String> {
    let operator = config_utils::get_operator()?;
    let writer = lower::meta_writer(&operator)?;

    if let Some(office) = writer.office() {
        let is_admin = office
            .find_user(&operator.identifier)
            .is_some_and(|user| matches!(user.role, Role::Admin));

        if !is_admin {
            return Err(format!(
                "Only an admin may redact content; \"{}\" is not an admin in this office.",
                operator.identifier
            ));
        }
    }

    // Read before resolving: an applied redaction's object is deleted, so a bare hash already
    // redacted would otherwise be refused as absent from the store rather than as redacted.
    let read = redaction_utils::read_redactions()?;
    let already = |hash: &str| {
        read.redactions.iter().any(|existing| existing.redaction.hash == hash)
            || read.unreadable.iter().any(|existing| existing.hash == hash)
    };
    let already_redacted = |hash: &str| {
        format!(
            "Object {} is already redacted; a redaction is permanent. \"forklift redact list\" shows \
        where it stands.",
            hash
        )
    };

    if already(target) {
        return Err(already_redacted(target));
    }

    let (hash, kind) = resolve_target(target)?;

    if already(&hash) {
        return Err(already_redacted(&hash));
    }

    let holders = redaction_utils::meta_holders(&hash).map_err(nothing_recorded)?;

    if !holders.is_empty() {
        return Err(meta_held_refusal(&hash, &holders));
    }

    let chunks =
        match kind {
            RedactedKind::Blob => None,
            RedactedKind::Recipe => {
                let chunks = object_utils::recipe_chunk_hashes(&hash).map_err(|e| format!(
                "Object {} is a chunked file's recipe, and its chunk list cannot be read here \
                ({}); record the redaction in a warehouse that holds the recipe.",
                hash, e
            ))?;

                Some(redaction_utils::chunk_list_digest(&chunks))
            }
        };

    let redaction = Redaction {
        hash: hash.clone(),
        reason: reason.to_string(),
        redacted_at: chrono::Utc::now().timestamp(),
        chunks,
    };

    let holders = redaction_utils::head_holders(&redaction).map_err(nothing_recorded)?;

    if !holders.is_empty() {
        return Err(head_held_refusal(&hash, &holders));
    }

    // The cell write publishes objects, so it holds the store shared, as main holds it for other
    // writers; it lets go before the deletion, whose exclusive try this hold would refuse.
    let redactions_head = {
        let _store_access = StoreAccessLock::shared(crate::announce_store_access_wait)?;
        redaction_utils::record_redaction(&redaction, &writer, &operator)?
    };

    let applied = redaction_utils::read_redactions()
        .and_then(|read| applied_redactions::apply(&read, Some(&hash), None));
    let apply_failed = applied.is_err();
    let state = applied
        .map(|statuses| statuses.into_iter().next().map(|status| status.state))
        .unwrap_or_else(|why| Some(RedactionState::Undecided(why)))
        .unwrap_or_else(|| {
            RedactionState::Undecided(format!(
                "The redaction of {} is not readable at the new @redactions head.",
                hash
            ))
        });

    // An apply that failed could not read what the deletion reads; its status already says why.
    if apply_failed {
        output::emit(&Recorded {
            hash,
            chunked: kind == RedactedKind::Recipe,
            redactions_head,
            status: StateView::from(&state),
            deletion: None,
            mirror_copy: None,
        });

        return Ok(());
    }

    let deletion = delete_applied().map_err(|why| format!(
        "The redaction of {} is recorded, but deleting the redacted content failed: {} Copies already \
        deleted stay deleted; once that is fixed, run \"forklift redact apply\" to finish.",
        hash, why.trim_end()
    ))?;

    let mirror_copy = mirror_copy(state.is_applied());

    output::emit(&Recorded {
        hash,
        chunked: kind == RedactedKind::Recipe,
        redactions_head,
        status: StateView::from(&state),
        deletion,
        mirror_copy,
    });

    Ok(())
}

/// Delete the copies of every applied redaction's content that nothing here still needs, under the
/// locks a full repack takes, in its order and without waiting. A lock another process holds
/// leaves the deletion owed, with the reason: other maintenance is running, the store is in use by
/// another process, or the root is served. A census taken first, without locks, decides whether
/// to try: when every copy left is held, the held copies are reported and no lock is taken. That
/// census can race a writer in another bay, so its failure only means trying under the locks,
/// whose own census decides.
///
/// # Returns
/// * `Ok(None)`              - If no applied redaction's object may be present, nor a chunk a
///                             deletion cut short still owes: nothing to do, and no lock was
///                             taken.
/// * `Ok(Some(DeletionView))` - What was deleted and kept, or why the deletion is owed (with the
///                             copies held as the first census found them, or, when it failed,
///                             none, and its failure added to the reason).
/// * `Err(String)`           - If a lock file could not be opened or locked (naming it), or the
///                             census under the locks or the deletion could not be carried out
///                             (an unreadable pack, bay state or recipe, or a failed delete).
pub(crate) fn delete_applied() -> Result<Option<DeletionView>, String> {
    let (held, uncounted) = match redaction_deleter::applied_copies() {
        Ok(copies) if !copies.owes_deletion() => {
            return Ok((!copies.held.is_empty()).then(|| {
                DeletionView::from(Deletion { held: copies.held, ..Deletion::default() })
            }));
        }
        Ok(copies) => (copies.held, None),
        Err(why) => (BTreeMap::new(), Some(why)),
    };
    // A failure that was not a race shows again under the locks; until they are free, or when a
    // lock file fails, say it.
    let with_census = |why: String| match &uncounted {
        Some(census) => format!(
            "{} Which copies are still held could not be told either: {}",
            why.trim_end(),
            census.trim_end()
        ),
        None => why,
    };
    let owed = |why: String| Some(DeletionView::owed(&held, with_census(why)));
    // A lock file's error (and the census's) ends without a full stop, and the callers' text goes
    // on after it.
    let sentence = |text: &str| format!("{}.", text.trim_end().trim_end_matches('.'));
    let failed = |fault: String| sentence(&with_census(sentence(&fault)));

    // The store lock keeps out other maintenance, the serve lock a server answering for an object
    // about to go, and exclusive store access every writer that could publish a new reference to
    // one. None waits. `main` takes no shared hold for this command, which would refuse the last.
    // Only another holder leaves the deletion owed, its refusal's text naming it and the way out.
    // A lock file that cannot be opened or locked is a failure naming that file: no wait mends it.
    let store_lock = match StoreLock::acquire() {
        Ok(lock) => lock,
        Err(held @ CoreError::Refusal { .. }) => return Ok(owed(held.to_string())),
        Err(CoreError::Other(fault)) => return Err(failed(fault)),
    };
    let serve_lock = match ServeLock::try_acquire().map_err(failed)? {
        Ok(lock) => lock,
        Err(held) => return Ok(owed(held.to_string())),
    };
    let store_access = match StoreAccessLock::try_exclusive_or_held().map_err(failed)? {
        Ok(hold) => hold,
        Err(held) => return Ok(owed(held)),
    };

    let deletion = redaction_deleter::delete_applied(
        &store_lock,
        &serve_lock,
        &store_access,
        &events::progress(),
    )?;

    // Under the same hold, drop what the unavailable record lists that is present again, or that
    // nothing names any more when the live walk was whole (`unavailable::prune`). Its
    // error is ignored: the record then only stays larger than it needs to be, and must not fail
    // the deletion that already landed.
    let _ = unavailable::prune(&store_access);

    Ok(Some(DeletionView::from(deletion)))
}

/// Resolve what a redaction names: a full object hash held in the local store, or the content of
/// the file at `<revision>:<path>`, held or not.
fn resolve_target(target: &str) -> Result<(String, RedactedKind), String> {
    if object_utils::is_object_hash(target) {
        let kind = redaction_utils::held_kind(target)?.ok_or(format!(
            "Object {} is not in this store, so what it is cannot be told; name the file as \
            \"<revision>:<path>\" instead.",
            target
        ))?;

        return Ok((target.to_string(), kind));
    }

    let (revision, path) = target.split_once(':').ok_or_else(|| {
        format!("\"{}\" is neither a full object hash nor \"<revision>:<path>\".", target)
    })?;

    if revision.is_empty() || path.is_empty() {
        return Err(format!("\"{}\" needs both a revision and a path around the \":\".", target));
    }

    let parcel_hash = pallet_utils::resolve_revision(revision)?;
    let tree_hash = object_utils::load_parcel(&parcel_hash)?.tree_hash;
    let resolved = object_utils::resolve_tree_file(&tree_hash, path)
        .map_err(|error| crate::commands::scope::explain_unfetched(&tree_hash, path, error))?;

    let Some((hash, entry_type)) = resolved else {
        return Err(format!(
            "\"{}\" was not found at revision \"{}\" ({}).",
            path, revision, parcel_hash
        ));
    };

    let kind = redaction_utils::entry_kind(entry_type).ok_or(format!(
        "\"{}\" is a directory at revision \"{}\"; name one file.",
        path, revision
    ))?;

    Ok((hash, kind))
}

/// A scan error from before the cell is written, with that said.
fn nothing_recorded(error: String) -> String {
    format!("{} Nothing was recorded.", error)
}

/// The [`RefusalCode::RedactionBlocked`] refusal for `hash`, which the history of every meta
/// pallet in `holders` names.
fn meta_held_refusal(hash: &str, holders: &[String]) -> String {
    let names: Vec<String> = holders.iter().map(|name| format!("@{}", name)).collect();

    CoreError::refusal_with_details(
        RefusalCode::RedactionBlocked,
        format!(
            "Object {} is named by the history of {}. A meta pallet's history is never rewritten, \
            so this content cannot be removed and nothing was recorded. Treat the content as \
            exposed.",
            hash,
            names.join(", ")
        ),
        "rotate or revoke the exposed secret",
        serde_json::json!({ "hash": hash, "meta_pallets": names }),
    )
    .into()
}

/// The [`RefusalCode::HeadNamesContent`] refusal for `hash`, which the head of every pallet in
/// `holders` names. A redaction removes content from history only, so the file comes out of each
/// head first. The next step takes it out of the pallet this bay stands on when that is a holder
/// (else the first), then records the redaction (see [`record_step`]).
fn head_held_refusal(hash: &str, holders: &[HeadHolder]) -> String {
    let position = pallet_utils::read_position().ok();
    let chosen = holders
        .iter()
        .find(|holder| position.as_ref().is_some_and(|position| position.pallet == holder.pallet))
        .unwrap_or(&holders[0]);
    let record = record_step(hash, chosen, holders);
    let then = match holders.len() {
        1 => record,
        _ => {
            format!("take it out of the other heads in details.heads the same way, then {}", record)
        }
    };
    let named: Vec<String> = holders
        .iter()
        .map(|holder| format!("pallet \"{}\" as \"{}\"", holder.pallet, holder.path))
        .collect();
    let heads: Vec<serde_json::Value> = holders
        .iter()
        .map(|holder| {
            serde_json::json!({
                "pallet": holder.pallet, "head": holder.head, "path": holder.path,
            })
        })
        .collect();

    CoreError::refusal_with_details(
        RefusalCode::HeadNamesContent,
        format!(
            "Object {} is in the head of {}. A redaction removes content from history only, so no \
            pallet head may name it when the redaction is recorded, and nothing was recorded.",
            hash,
            named.join(", ")
        ),
        remote_utils::take_out_next_step(&chosen.pallet, &chosen.head, &chosen.path, &then),
        serde_json::json!({ "hash": hash, "heads": heads }),
    )
    .into()
}

/// The command that records the redaction of `hash` once the file is out of the heads: at a head
/// left behind, preferring `chosen`'s, where the path still names the file and resolves whether or
/// not the store holds it. A holder that matched by chunk list holds another recipe, which its
/// path would name instead, so with no holder of `hash` itself the hash is named bare.
fn record_step(hash: &str, chosen: &HeadHolder, holders: &[HeadHolder]) -> String {
    match std::iter::once(chosen).chain(holders).find(|holder| holder.hash == hash) {
        Some(exact) => redaction_utils::record_command(&exact.head, &exact.path),
        None => format!("forklift redact record {} -m <reason>", hash),
    }
}

/// List every redaction, attributed to its redactor, with where it stands, and every cell this
/// forklift cannot read. Applies nothing: a redaction that `redact apply` would apply lists as
/// ready.
fn list() -> Result<(), String> {
    let read = redaction_utils::read_redactions()?;
    let statuses = applied_redactions::statuses(&read)?;

    output::emit(&RedactionList::new(&read, &statuses));

    Ok(())
}

/// Apply every redaction that can be now, delete the copies of every applied redaction's content
/// that nothing here still needs ([`delete_applied`]), and list them all as [`list`] does. With a
/// remote configured, its handshake is read first, since only its report applies a redaction
/// here, and only while some redaction is not applied yet; a remote that cannot be read leaves
/// every clean one pending, and the list says why.
async fn apply() -> Result<(), String> {
    let read = redaction_utils::read_redactions()?;
    let before = applied_redactions::read_applied()?;

    // The remote is asked only while some redaction here is still to apply.
    let waiting =
        read.redactions.iter().any(|attributed| !before.contains(&attributed.redaction.hash));
    let (report, remote_unread) = match waiting && RemoteClient::is_configured() {
        true => match remote_report().await {
            Ok(report) => (Some(report), None),
            Err(why) => (None, Some(why)),
        },
        false => (None, None),
    };
    let statuses = applied_redactions::apply(&read, None, report.as_ref())?;
    let deletion = delete_applied().map_err(|why| format!(
        "Every redaction that can be applied now is (see \"forklift redact list\"), but deleting the \
        redacted content failed: {} Copies already deleted stay deleted; once that is fixed, run \
        \"forklift redact apply\" again to finish.",
        why.trim_end()
    ))?;
    let newly =
        statuses.iter().any(|status| status.state.is_applied() && !before.contains(&status.hash));

    output::emit(&RedactionList {
        deletion,
        remote_unread,
        mirror_copy: mirror_copy(newly),
        ..RedactionList::new(&read, &statuses)
    });

    Ok(())
}

/// The configured remote's report of the redactions it has applied, from its handshake.
async fn remote_report() -> Result<RemoteReport, String> {
    let client = RemoteClient::for_warehouse()?;
    let info = client.fetch_info().await?;

    Ok(RemoteReport::of(client.url(), &info))
}

/// Apply every redaction `report`, the remote's, lists applied that nothing here names any more,
/// for lower and clone once they have taken what the remote serves (see [`applied_redactions::apply`]).
///
/// # Returns
/// * `Ok(Vec<String>)` - The redactions this applied, which were not applied before.
/// * `Err(String)`     - The redactions, the applied record, the configuration or the warehouse's
///                       mode could not be read, or the apply could not be written.
pub(crate) fn apply_on_report(report: &RemoteReport) -> Result<Vec<String>, String> {
    let before = applied_redactions::read_applied()?;
    let read = redaction_utils::read_redactions()?;

    // Only a redaction the report lists can apply here, so with none that is not applied yet
    // nothing is scanned.
    if !lists_unapplied(&read, &before, report) {
        return Ok(Vec::new());
    }

    Ok(applied_redactions::apply(&read, None, Some(report))?
        .into_iter()
        .filter(|status| status.state.is_applied() && !before.contains(&status.hash))
        .map(|status| status.hash)
        .collect())
}

/// Whether `report` lists a redaction `read` holds that `applied` does not.
fn lists_unapplied(
    read: &redaction_utils::RedactionsRead,
    applied: &applied_redactions::AppliedSet,
    report: &RemoteReport,
) -> bool {
    read.redactions.iter().any(|attributed| {
        let hash = &attributed.redaction.hash;
        !applied.contains(hash) && report.lists(hash)
    })
}

/// Delete the copies of every applied redaction's content that nothing here still needs
/// ([`delete_applied`]), after lower or clone applied `applied`, and say what that did. The
/// command's store-access hold must be released first, or the deletion is owed. A deletion that
/// fails only warns, naming `redact apply`: the redactions stay applied, and the result says so.
pub(crate) fn settle_applied(applied: Vec<String>) -> Settled {
    let deletion = delete_applied().unwrap_or_else(|why| {
        output::warn_redactions_unsettled(&format!(
            "The redactions the remote reports applied were applied here, but deleting their content \
            failed: {} Copies already deleted stay deleted.",
            why.trim_end()
        ));
        None
    });
    let mirror_copy = mirror_copy(true);

    Settled { applied, deletion, mirror_copy }
}

/// What to say about the git mirror's copy once `applied` says a redaction was applied in this
/// command: a file the mirror exported before stays in its repository as a git blob, which no
/// deletion here reaches, and its history may already be pushed, so it is not rewritten. `None`
/// when nothing was applied or there is no mirror repository.
fn mirror_copy(applied: bool) -> Option<String> {
    let path = mirror_utils::mirror_repository_path();

    (applied && path.exists()).then(|| format!(
        "The git mirror at \"{}\" may hold a copy of the redacted content, exported before the \
        redaction; nothing here deletes it, and a copy already pushed from it is not reached. To remove \
        it here, delete \"{}\".",
        path.to_string_lossy(), path.to_string_lossy()
    ))
}

/// What lower or clone did about the redactions its remote reports applied.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct Settled {
    /// The redactions this command applied: the remote reports them applied, and nothing here
    /// names their content any more.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    applied: Vec<String>,

    /// What deleting the copies of every applied redaction's content did; absent when no applied
    /// redaction's object was left to delete.
    #[serde(skip_serializing_if = "Option::is_none")]
    deletion: Option<DeletionView>,

    /// When a redaction was applied and this warehouse has a git mirror repository: that it may
    /// hold a copy of the content, and how to remove it.
    #[serde(skip_serializing_if = "Option::is_none")]
    mirror_copy: Option<String>,
}

impl Settled {
    /// Print what was applied, deleted and kept, and the mirror's copy.
    pub(crate) fn render_human(&self) {
        for hash in &self.applied {
            println!("Applied the redaction of {}: the remote reports it applied.", hash);
        }

        if let Some(deletion) = &self.deletion {
            deletion.render_human();
        }

        if let Some(copy) = &self.mirror_copy {
            println!("{}", sanitize(copy));
        }
    }
}

/// The result of recording a redaction.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct Recorded {
    /// The redacted object.
    hash: String,

    /// Whether the object is a chunked file's recipe, whose chunk list is redacted with it.
    chunked: bool,

    /// The new head of the @redactions meta pallet.
    redactions_head: String,

    /// Where the redaction stands now.
    status: StateView,

    /// What deleting the copies of every applied redaction's content did; absent when no applied
    /// redaction's object was left to delete.
    #[serde(skip_serializing_if = "Option::is_none")]
    deletion: Option<DeletionView>,

    /// When the redaction was applied and this warehouse has a git mirror repository: that it may
    /// hold a copy of the content, and how to remove it.
    #[serde(skip_serializing_if = "Option::is_none")]
    mirror_copy: Option<String>,
}

impl CommandOutput for Recorded {
    fn render_human(&self) {
        let what = match self.chunked {
            true => "the chunked file",
            false => "object",
        };

        println!(
            "Recorded the redaction of {} {} (@redactions head {}).",
            what,
            self.hash,
            short(&self.redactions_head)
        );
        println!("It is {}.", self.status.describe());

        if let Some(deletion) = &self.deletion {
            deletion.render_human();
        }

        if let Some(copy) = &self.mirror_copy {
            println!("{}", sanitize(copy));
        }
    }
}

/// What deleting the copies of the applied redactions' content did.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct DeletionView {
    /// The applied redactions' objects (blobs and recipes) deleted.
    deleted: Vec<String>,

    /// Chunks deleted: those of a deleted recipe that no unredacted object names.
    chunks_deleted: usize,

    /// Bytes freed on disk: loose files deleted, plus what the old packs held beyond the packs a
    /// repack wrote.
    bytes_freed: u64,

    /// Applied redactions whose copies are kept, because a checkout's state still names them (or a
    /// pallet head or meta pallet's history, as a guard). Taking the file out of that state and
    /// running `redact apply` again deletes them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    kept: Vec<KeptView>,

    /// Why the deletion did not run, when it is owed because a lock it needs is taken: other
    /// object-store maintenance is running, another process is using the object store, or the
    /// warehouse root is being served. Running `redact apply` again once that ends finishes it.
    /// `kept` then lists the copies held as a census taken without the locks found them; it is
    /// empty, and the reason says why, when that census could not be taken. Any other failure to
    /// delete fails the command instead.
    #[serde(skip_serializing_if = "Option::is_none")]
    owed: Option<String>,
}

/// An applied redaction whose copy is kept.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct KeptView {
    /// The redacted object.
    hash: String,

    /// What names the copy.
    holders: Vec<HolderView>,
}

/// What names a kept copy.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct HolderView {
    /// The kind of holder.
    kind: HolderKind,

    /// For `pallet`, the pallet; for `meta_history`, the meta pallet, with its `@`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pallet: Option<String>,

    /// For a checkout's state, the bay; absent for the warehouse's own working tree.
    #[serde(skip_serializing_if = "Option::is_none")]
    bay: Option<String>,

    /// The holder in words, as the human output prints it (unsanitized).
    description: String,
}

/// The kind of a kept copy's holder.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HolderKind {
    /// A pallet head's tree.
    Pallet,

    /// A meta pallet's history.
    MetaHistory,

    /// An office history from before a trust reset, which the trust file pins.
    AdoptedHistory,

    /// A checkout's base.
    Base,

    /// Parked work, which every bay shares; the description names it.
    Parked,

    /// A consolidation in progress in a checkout.
    Consolidation,

    /// A cherry-pick in progress in a checkout.
    Pick,

    /// Work staged in a checkout.
    Staged,
}

impl From<&CopyHolder> for HolderView {
    fn from(holder: &CopyHolder) -> Self {
        let bay = |checkout: &Checkout| match checkout {
            Checkout::Main => None,
            Checkout::Bay(name) => Some(name.clone()),
        };
        let (kind, pallet, bay) = match holder {
            CopyHolder::Pallet(name) => (HolderKind::Pallet, Some(name.clone()), None),
            CopyHolder::MetaHistory(name) => {
                (HolderKind::MetaHistory, Some(format!("@{}", name)), None)
            }
            CopyHolder::AdoptedHistory => (HolderKind::AdoptedHistory, None, None),
            CopyHolder::Base(checkout) => (HolderKind::Base, None, bay(checkout)),
            CopyHolder::Parked(_) => (HolderKind::Parked, None, None),
            CopyHolder::Consolidation(checkout) => (HolderKind::Consolidation, None, bay(checkout)),
            CopyHolder::Pick(checkout) => (HolderKind::Pick, None, bay(checkout)),
            CopyHolder::Staged(checkout) => (HolderKind::Staged, None, bay(checkout)),
        };

        HolderView { kind, pallet, bay, description: holder.describe() }
    }
}

impl From<Deletion> for DeletionView {
    fn from(deletion: Deletion) -> Self {
        DeletionView {
            deleted: deletion.objects,
            chunks_deleted: deletion.chunks,
            bytes_freed: deletion.bytes_freed,
            kept: deletion
                .held
                .iter()
                .map(|(hash, holders)| KeptView {
                    hash: hash.clone(),
                    holders: holders.iter().map(HolderView::from).collect(),
                })
                .collect(),
            owed: None,
        }
    }
}

impl DeletionView {
    /// A deletion that did not run, for `why`, with the copies the census found `held`.
    fn owed(held: &BTreeMap<String, Vec<CopyHolder>>, why: String) -> Self {
        DeletionView {
            owed: Some(why),
            ..DeletionView::from(Deletion { held: held.clone(), ..Deletion::default() })
        }
    }

    fn render_human(&self) {
        if let Some(why) = &self.owed {
            println!(
                "The redacted content was not deleted yet. {} Then run \"forklift redact apply\" again to delete it.",
                sanitize(why)
            );
        }

        if !self.deleted.is_empty() || self.chunks_deleted > 0 {
            println!(
                "Deleted {} redacted object(s) and {} chunk(s), freeing {}.",
                self.deleted.len(),
                self.chunks_deleted,
                output::human_bytes(self.bytes_freed)
            );
        }

        // Holder names are another operator's text, so they are sanitized.
        for kept in &self.kept {
            let by: Vec<String> =
                kept.holders.iter().map(|holder| sanitize(&holder.description)).collect();

            println!(
                "Kept {}: named by {}. Take the file out of it, then run \"forklift redact apply\" to delete it.",
                kept.hash,
                by.join(", ")
            );
        }
    }
}

/// The list of redactions.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct RedactionList {
    redactions: Vec<RedactionView>,

    /// Redactions this forklift cannot read — a newer schema, or a malformed cell. Listed, never
    /// dropped.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unreadable: Vec<UnreadableView>,

    /// For `redact apply`, what deleting the copies of every applied redaction's content did;
    /// absent from `redact list`, and when no applied redaction's object was left to delete.
    #[serde(skip_serializing_if = "Option::is_none")]
    deletion: Option<DeletionView>,

    /// For `redact apply` with a remote configured, why its handshake could not be read: each
    /// redaction nothing here names stays pending until a run that reads it.
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_unread: Option<String>,

    /// For `redact apply`, when it applied a redaction and this warehouse has a git mirror
    /// repository: that it may hold a copy of the content, and how to remove it.
    #[serde(skip_serializing_if = "Option::is_none")]
    mirror_copy: Option<String>,
}

/// One redaction.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct RedactionView {
    /// The redacted object.
    hash: String,

    /// Why it was redacted.
    reason: String,

    /// When it was recorded (RFC 3339, UTC).
    redacted_at: String,

    /// The redactor: an operator id, or a key id the office does not know.
    redactor: String,

    /// The key id the redaction is signed with; absent when it was written without a key.
    #[serde(skip_serializing_if = "Option::is_none")]
    signer: Option<String>,

    /// For a chunked file, the digest of its ordered chunk list.
    #[serde(skip_serializing_if = "Option::is_none")]
    chunks: Option<String>,

    /// Where the redaction stands.
    status: StateView,
}

impl RedactionList {
    /// The list of `read`'s redactions, each with its status from `statuses`, which holds one per
    /// readable redaction in `read`'s order.
    fn new(read: &redaction_utils::RedactionsRead, statuses: &[RedactionStatus]) -> RedactionList {
        assert_eq!(read.redactions.len(), statuses.len(), "one status per readable redaction");

        let redactions = read
            .redactions
            .iter()
            .zip(statuses)
            .map(|(attributed, status)| RedactionView::new(attributed, &status.state))
            .collect();
        let unreadable = read
            .unreadable
            .iter()
            .map(|cell| UnreadableView { hash: cell.hash.clone(), reason: cell.reason.clone() })
            .collect();

        RedactionList {
            redactions,
            unreadable,
            deletion: None,
            remote_unread: None,
            mirror_copy: None,
        }
    }
}

impl RedactionView {
    fn new(attributed: &AttributedRedaction, state: &RedactionState) -> Self {
        let redaction = &attributed.redaction;

        RedactionView {
            hash: redaction.hash.clone(),
            reason: redaction.reason.clone(),
            redacted_at: chrono::DateTime::from_timestamp(redaction.redacted_at, 0)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_else(|| redaction.redacted_at.to_string()),
            redactor: attributed.redactor.clone(),
            signer: attributed.signer.clone(),
            chunks: redaction.chunks.clone(),
            status: StateView::from(state),
        }
    }
}

/// A redaction's state.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StateName {
    /// Applied.
    Applied,

    /// Pending: a pallet head or a meta pallet's history names it.
    Held,

    /// Pending: nothing here names it, and the remote's report that it is applied there is waited
    /// for.
    AwaitingRemote,

    /// Pending: whether anything names it could not be told.
    Undecided,

    /// Pending: nothing here names it, and `redact apply` applies it. Only `redact list` reports
    /// it.
    Ready,
}

/// Where a redaction stands: applied, or pending, and why.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct StateView {
    /// The state.
    state: StateName,

    /// For `held`, the pallet heads that name the content.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    heads: Vec<HeadView>,

    /// For `held`, the deleted pallets whose tombstone keeps a head that names the content, served
    /// and restorable: each with the `pallet` name, the `head` and the `path`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tombstones: Vec<HeadView>,

    /// For `held`, the meta pallets whose history names the hash. That history is never
    /// rewritten, so the redaction stays pending.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    meta_pallets: Vec<String>,

    /// For `undecided`, why.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

/// A pallet head that names a redaction's content.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct HeadView {
    /// The pallet.
    pallet: String,

    /// Its head.
    head: String,

    /// Where the head's tree holds the content.
    path: String,
}

impl From<&RedactionState> for StateView {
    fn from(state: &RedactionState) -> Self {
        let view = |state| StateView {
            state,
            heads: Vec::new(),
            tombstones: Vec::new(),
            meta_pallets: Vec::new(),
            reason: None,
        };
        let heads = |holders: &[forklift_core::util::redaction_utils::HeadHolder]| {
            holders
                .iter()
                .map(|holder| HeadView {
                    pallet: holder.pallet.clone(),
                    head: holder.head.clone(),
                    path: holder.path.clone(),
                })
                .collect()
        };

        match state {
            RedactionState::Applied => view(StateName::Applied),
            RedactionState::AwaitingRemote => view(StateName::AwaitingRemote),
            RedactionState::Ready => view(StateName::Ready),
            RedactionState::Undecided(reason) => {
                StateView { reason: Some(reason.clone()), ..view(StateName::Undecided) }
            }
            RedactionState::Held { heads: held, tombstones, meta_pallets } => StateView {
                heads: heads(held),
                tombstones: heads(tombstones),
                meta_pallets: meta_pallets.iter().map(|name| format!("@{}", name)).collect(),
                ..view(StateName::Held)
            },
        }
    }
}

impl StateView {
    /// The status as a phrase that follows "It is ". Pallet names and paths are another
    /// operator's text, so they are sanitized.
    pub(crate) fn describe(&self) -> String {
        match self.state {
            StateName::Applied => "applied".to_string(),
            StateName::AwaitingRemote => "pending until the remote reports it applied".to_string(),
            StateName::Ready => {
                "pending, and nothing names it any more: `forklift redact apply` applies it"
                    .to_string()
            }
            StateName::Held => {
                let mut by: Vec<String> = self
                    .heads
                    .iter()
                    .map(|head| {
                        format!(
                            "pallet \"{}\" as \"{}\"",
                            sanitize(&head.pallet),
                            sanitize(&head.path)
                        )
                    })
                    .collect();
                by.extend(self.tombstones.iter().map(|head| {
                    format!(
                        "the tombstone of deleted pallet \"{}\" as \"{}\"",
                        sanitize(&head.pallet),
                        sanitize(&head.path)
                    )
                }));
                by.extend(
                    self.meta_pallets
                        .iter()
                        .map(|name| format!("the history of {}", sanitize(name))),
                );

                format!("pending: named by {}", by.join(", "))
            }
            StateName::Undecided => format!(
                "pending: {}",
                sanitize(self.reason.as_deref().unwrap_or("")).trim_end_matches('.')
            ),
        }
    }
}

/// A redaction cell this forklift cannot read.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Serialize)]
pub(crate) struct UnreadableView {
    /// The redacted object — the cell's path.
    hash: String,

    /// Why it cannot be read.
    reason: String,
}

impl CommandOutput for RedactionList {
    fn render_human(&self) {
        if self.redactions.is_empty() && self.unreadable.is_empty() {
            println!("No redactions.");
            return;
        }

        // The hash passed the content check, so it needs no sanitizing; the reason and redactor
        // are another operator's text and do.
        for redaction in &self.redactions {
            let signed = match redaction.signer {
                Some(_) => "",
                None => " (unsigned)",
            };

            println!(
                "{}  {}{}  {}",
                redaction.hash,
                sanitize(&redaction.redactor),
                signed,
                sanitize(&redaction.reason)
            );
            println!("    {}", redaction.status.describe());
        }

        for cell in &self.unreadable {
            println!("{}  (unreadable: {})", cell.hash, sanitize(&cell.reason));
        }

        if let Some(why) = &self.remote_unread {
            println!(
                "The remote's report of what it has applied could not be read, so no redaction waiting for it \
                was applied: {}",
                sanitize(why)
            );
        }

        if let Some(deletion) = &self.deletion {
            deletion.render_human();
        }

        if let Some(copy) = &self.mirror_copy {
            println!("{}", sanitize(copy));
        }
    }
}

/// The `--json` `data` schema(s) this command can emit (see `docs/generated/json-schemas.md`).
#[cfg(feature = "docgen")]
pub(crate) fn __docgen_schemas() -> Vec<crate::docgen::OutputSchema> {
    vec![
        crate::docgen::OutputSchema::of::<Recorded>(),
        crate::docgen::OutputSchema::of::<RedactionList>(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holder(pallet: &str, hash: &str) -> HeadHolder {
        HeadHolder {
            pallet: pallet.to_string(),
            head: format!("{}-head", pallet),
            path: format!("{}.bin", pallet),
            hash: hash.to_string(),
        }
    }

    #[test]
    fn the_record_step_names_a_head_only_where_it_holds_the_hash_itself() {
        let main = holder("main", "x");
        let side = holder("side", "y");

        assert_eq!(
            record_step("x", &main, &[main.clone(), side.clone()]),
            "forklift redact record main-head:main.bin -m <reason>"
        );
        assert_eq!(
            record_step("x", &side, &[main.clone(), side.clone()]),
            "forklift redact record main-head:main.bin -m <reason>"
        );
        assert_eq!(
            record_step("x", &side, std::slice::from_ref(&side)),
            "forklift redact record x -m <reason>"
        );

        let other = holder("other", "x");

        assert_eq!(
            record_step("x", &other, &[main.clone(), other.clone()]),
            "forklift redact record other-head:other.bin -m <reason>"
        );
    }
}
