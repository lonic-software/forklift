//! The machine-facing output layer (DESIGN.html §7.4): a process-wide `--json` mode,
//! a versioned envelope, and the stable error/exit-code taxonomy (§7.8).
//!
//! Every command emits its result through one of the helpers here, so an agent parses
//! a single shape regardless of the command, and a human reads prose. The rules:
//!
//! * A command with real structured data implements [`CommandOutput`] and calls
//!   [`emit`] — human mode renders prose, JSON mode wraps the data in the envelope.
//! * A command whose result is just a sentence calls [`message`].
//! * Progress lines (silent under `--json`, they are not part of the result) use the
//!   [`human!`](crate::human) macro. Progress for a program goes to the `PULT_EVENTS`
//!   channel ([`events`](crate::events)), never to stdout.
//!
//! Nothing else prints to stdout. That is what keeps `--json` output a single valid
//! JSON document.

use forklift_core::error::{CoreError, RefusalCode};
use forklift_core::util::remote_utils::BatchLaneClosure;
use forklift_core::util::{
    heal_utils, load_guard_utils, merge_utils, query_utils, scope_utils, trust_utils,
};
use serde::Serialize;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

/// The version of the envelope every Lonic tool shares, carried as `lonic_json`. A consumer
/// detects the contract with this one key; it versions the header (`lonic_json`, `tool`,
/// `schema`, `command`, `ok`, `data`/`error`) and the stderr warning shape, never a
/// command's `data`.
pub const LONIC_JSON: u32 = 1;

/// The producing tool's name, carried as `tool` on every document. Mandatory because a
/// consumer of `pult <command>` cannot otherwise tell Forklift's document from Pult's.
pub const TOOL: &str = "forklift";

/// Forklift's payload schema version, carried as `schema`. It changes only when a command's
/// `data` shape or the error-code registry changes incompatibly, so an agent can pin it and
/// detect drift.
///
/// Versions 2 onward are recorded in docs/MACHINE_INTERFACE.md; versions 2–9 are noted here too.
/// Version 9: `batch_lane` may be `out_of_time`, when the remote ran out of time for a
/// batch download and the rest of the command fetched one object at a time.
/// Version 8: the `pallet_deleted_on_remote` error code exists; `palletize --remote`
/// lists the remote's deleted pallets as `deleted`, and `palletize` lists this served warehouse's
/// own as `deleted`; `palletize --delete`/`--restore` with `--remote` report `remote`.
/// Version 7: the `mirror` command exists, `lift` carries `mirror` when it mirrored
/// (or tried to mirror) the pallet it lifted, and the `mirror_incomplete` error code exists (with
/// the run's report as `details`).
/// Version 6: `franchise`, `lower`, `expand` and `lift` carry `batch_lane`
/// (`degraded` or `endpoint_absent`) when the remote's batch download stopped being used and the
/// rest of the command fetched one object at a time (`office accept-regenesis` says so in its
/// message instead). An error document does not carry it.
/// Version 5: the `staged_upload_discarded` error code exists, and a lift whose commit
/// the remote keeps answering "not ready" fails at a deadline instead of after a fixed attempt count.
/// Version 4: the `franchise_incomplete` (with `details`) and `only_prefix_not_found`
/// error codes exist. A failed franchise keeps its directory and exits `franchise_incomplete`.
/// Version 3: `lower` and `franchise` report the adopted trust anchor as
/// `adopted_genesis` (present only on first contact) in place of the `adopted_anchor` flag, and
/// the `trust_changed` (with `details`) and `remote_protocol_violation` error codes exist.
/// Version 2: `history` entries carry `parents` (always present, `[]` for a root), the
/// `empty_history` error code exists, and `palletize` list entries carry `head`. A consumer reads
/// this field before relying on a field, to know whether the command it is about to run supports
/// the capability it needs — the version bump *is* the capability-detection mechanism, so it is
/// worth pinning rather than sniffing for a field's presence.
pub const SCHEMA_VERSION: u32 = 65;

/// How the process renders its output.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    /// Prose on stdout, for a person.
    Human,

    /// One JSON envelope on stdout, for a program.
    Json,
}

static MODE: OnceLock<OutputMode> = OnceLock::new();

/// Set the output mode for the process. Called once, from `main`, before any command
/// runs; a second call is ignored (the mode is a one-way switch).
pub fn set_mode(mode: OutputMode) {
    let _ = MODE.set(mode);
}

/// The active output mode (`Human` until `set_mode` runs).
pub fn mode() -> OutputMode {
    *MODE.get().unwrap_or(&OutputMode::Human)
}

/// Whether the process is emitting JSON.
pub fn is_json() -> bool {
    mode() == OutputMode::Json
}

static COMMAND: OnceLock<Option<String>> = OnceLock::new();

/// Record the command this invocation runs, as clap resolved it (the canonical top-level
/// name, never an alias), for the `command` field of every document the process writes —
/// success and failure alike, so the two can never name it differently. `None` when the
/// command line names no command at all. Called once, from `main`; a second call is ignored.
pub fn set_command(command: Option<&str>) {
    let _ = COMMAND.set(command.map(str::to_string));
}

/// One `--json` stdout document. A struct rather than a `serde_json::Map`, because serde_json
/// here is built without `preserve_order` and its `Map` sorts keys — which would put `command`
/// first. Fields serialize in declaration order, so every document starts with the header a
/// consumer gates on: `lonic_json`, `tool`, `schema`, `command`, `ok`, then exactly one of
/// `data` (success) or `error` (failure). `command` is `null` only when the command line names
/// no known command: a usage error without one, or top-level `--help` / `--version`.
#[derive(Serialize)]
struct Document<'a, T: Serialize> {
    lonic_json: u32,
    tool: &'static str,
    schema: u32,
    command: Option<&'a str>,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<&'a T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<ErrorBody<'a>>,
}

/// The `error` object of a failure document, in its documented key order.
#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'static str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_step: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<&'a serde_json::Value>,
}

/// Print one document to stdout. Pretty-printed: the consumer is a program, but a human
/// debugging the pipe reads it too, and JSON parsers do not care about whitespace. If the
/// document does not serialize (only a typed `data` from [`emit_ordered`] can fail; a `Value`
/// cannot), the fallback is a failure document and a failing exit, never an `ok: true` without
/// `data`.
fn print_document<T: Serialize>(data: Option<&T>, error: Option<ErrorBody>) {
    let ok = error.is_none();
    let command = COMMAND.get().and_then(|command| command.as_deref());
    let document = Document {
        lonic_json: LONIC_JSON,
        tool: TOOL,
        schema: SCHEMA_VERSION,
        command,
        ok,
        data,
        error,
    };

    match serde_json::to_string_pretty(&document) {
        Ok(text) => println!("{}", text),
        Err(_) => {
            RESULT_UNSERIALIZABLE.store(true, Ordering::Relaxed);
            println!(
                "{{\"lonic_json\":{},\"tool\":\"{}\",\"schema\":{},\"command\":{},\"ok\":false,\"error\":{{\"code\":\"{}\",\"message\":\"The result could not be serialized.\"}}}}",
                LONIC_JSON,
                TOOL,
                SCHEMA_VERSION,
                serde_json::json!(command),
                ErrorCode::Generic.as_str()
            );
        }
    }
}

/// A command's successful result: serializable for `--json`, renderable as prose for
/// a person. The `Serialize` shape *is* the public JSON schema — treat a change to it
/// as a schema change (bump [`SCHEMA_VERSION`]).
pub trait CommandOutput: Serialize {
    /// Print the human-readable form to stdout.
    fn render_human(&self);
}

/// Emit a command's structured result in the active mode.
pub fn emit<T: CommandOutput>(value: &T) {
    match mode() {
        OutputMode::Human => value.render_human(),
        OutputMode::Json => print_envelope(value),
    }
}

/// Emit a structured result whose map key order is part of its meaning, keeping that order in
/// `--json` instead of sorting it (see [`data_value`]). Only for a result with no `HashMap`
/// inside, since nothing here makes a hash order deterministic.
pub fn emit_ordered<T: CommandOutput>(value: &T) {
    match mode() {
        OutputMode::Human => value.render_human(),
        OutputMode::Json => print_document(Some(value), None),
    }
}

/// Emit a result whose only content is a human sentence (`{ "message": "…" }` in
/// JSON). For commands that report an outcome rather than data.
pub fn message(text: impl Into<String>) {
    let text = text.into();

    match mode() {
        OutputMode::Human => println!("{}", text),
        OutputMode::Json => print_envelope(&serde_json::json!({ "message": text })),
    }
}

/// The densify suggestion (§ densify-pending marker, `forklift_core::util::pack_utils`): shown
/// by `store`, `git import` and `clone` whenever the object store carries content a bulk
/// ingest wrote without ever seeing cross-path similarity. One shared string so the three
/// commands never drift apart in wording. Never phrased as "recommended" — redelta is an
/// optional, opt-in, CPU-bound pass, not something owed to every store.
pub const DENSIFY_TIP: &str = "Tip: \"forklift store compact --all --redelta\" can significantly \
    shrink this store (one-shot, takes a few minutes on large histories).";

/// The line `clone`, `lower`, `scope fetch`, `lift` and `office accept-regenesis` print when their
/// remote's batch lane closed, so a command that ran slow says why. One shared wording, so the
/// commands never drift apart.
pub fn batch_lane_line(closure: BatchLaneClosure) -> &'static str {
    match closure {
        BatchLaneClosure::Degraded => {
            "The remote was slow to start a batch download, so the rest \
            was fetched one object at a time."
        }
        BatchLaneClosure::EndpointAbsent => {
            "The remote does not serve batch downloads, so objects \
            were fetched one at a time."
        }
        BatchLaneClosure::OutOfTime => {
            "The remote ran out of time for a batch download, so the \
            rest was fetched one object at a time."
        }
    }
}

/// Print [`batch_lane_line`] when the lane closed; nothing when it stayed open.
pub fn print_batch_lane(closure: Option<BatchLaneClosure>) {
    if let Some(closure) = closure {
        println!("{}", batch_lane_line(closure));
    }
}

/// `skip_serializing_if` predicate for a flag that is written only when set.
pub fn is_false(value: &bool) -> bool {
    !*value
}

/// `skip_serializing_if` predicate for a count that is written only when nonzero.
pub fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Render a byte count in a human-friendly binary unit (B/KiB/MiB/GiB/TiB). The object store's
/// scale makes raw byte counts noise, so the size-reporting commands (`store compact`, `store status`) show
/// this instead. JSON output always carries the exact byte count, never this string.
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;

    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }

    if unit == 0 {
        format!("{} {}", bytes, UNITS[unit])
    } else {
        format!("{:.1} {}", value, UNITS[unit])
    }
}

/// Classify blob bytes as safely displayable text, for the commands (`show`, `store peek`) that
/// report a `binary` signal instead of printing raw bytes. Text means **both** NUL-free
/// (`merge_utils::is_mergeable_text`, the same test `diff`'s line-by-line display uses) **and**
/// valid UTF-8 — a NUL-free blob can still be invalid UTF-8, and a NUL byte is itself valid
/// UTF-8, so neither check alone is sufficient. Only this passing means content is safe to
/// hand to a person or a JSON string: nothing here or downstream ever falls back to a lossy
/// conversion, so no caller can silently mangle non-UTF-8 bytes into fake text.
///
/// # Arguments
/// * `content` - The blob's raw bytes.
///
/// # Returns
/// * `Some(&str)` - The content, when it is safe to display as text.
/// * `None`       - When the content is binary (a NUL byte, or invalid UTF-8).
pub fn blob_text(content: &[u8]) -> Option<&str> {
    if !merge_utils::is_mergeable_text(content) {
        return None;
    }

    std::str::from_utf8(content).ok()
}

/// Print the success envelope: the header with `ok: true`, then `data`. `ok` says that `data`
/// is the command's result; it does not report the exit status.
fn print_envelope<T: Serialize>(data: &T) {
    match data_value(data) {
        Ok(value) => print_document(Some(&value), None),
        Err(error) => {
            RESULT_UNSERIALIZABLE.store(true, Ordering::Relaxed);
            report_error(&error);
        }
    }
}

/// Set when a command's result could not be serialized: its document was a failure, so `main`
/// must not exit 0 after a command that otherwise returned `Ok`.
static RESULT_UNSERIALIZABLE: AtomicBool = AtomicBool::new(false);

/// Whether this process reported a result it could not serialize (see [`print_envelope`]).
pub fn result_unserializable() -> bool {
    RESULT_UNSERIALIZABLE.load(Ordering::Relaxed)
}

/// A command's result as the document's `data`. Through `serde_json::Value` on purpose: its map
/// sorts keys, so a `HashMap` inside a result serializes in the same order on every run rather
/// than in the process's random hash order. A result that cannot be serialized is a failure,
/// never an `ok: true` document without `data`.
///
/// # Arguments
/// * `data` - The command's result.
///
/// # Returns
/// * `Ok(Value)`          - The result, with every map's keys in sorted order.
/// * `Err(ForkliftError)` - A generic failure, when the result does not serialize.
fn data_value<T: Serialize>(data: &T) -> Result<serde_json::Value, ForkliftError> {
    serde_json::to_value(data).map_err(|error| ForkliftError {
        code: ErrorCode::Generic,
        // The command ran: a caller must not read this failure as "nothing happened" and retry.
        message: format!(
            "The command completed, but its result could not be serialized: {}",
            error
        ),
        next_step: None,
        details: None,
    })
}

/// Report a failed command in the active mode, to stderr (human) or stdout (JSON —
/// the error is still the command's one result document). Called from `main`, for a
/// command's own failure and for a usage error alike.
pub fn report_error(error: &ForkliftError) {
    match mode() {
        // A message can quote a record or a remote's answer, so the human copy is made inert
        // here, at the one place every error is printed; the JSON body stays exact.
        OutputMode::Human => eprintln!(
            "{}",
            forklift_core::error::human_failure_text(&error.message, error.next_step.as_deref())
        ),
        OutputMode::Json => print_document::<()>(
            None,
            Some(ErrorBody {
                code: error.code.as_str(),
                message: &error.message,
                next_step: error.next_step.as_deref(),
                details: error.details.as_ref(),
            }),
        ),
    }
}

/// Defines `ErrorCode` and generates [`ErrorCode::ALL`] from the same variant list, in the
/// same expansion — so the two can never drift apart. Before this macro, `ALL` was a
/// hand-kept-in-sync array next to the enum, guarded only by a separate exhaustive-match
/// function; nothing forced a new variant to be *added to `ALL`*, only to be matched somewhere
/// — which is exactly how the docs generator could still silently miss a code. Deriving `ALL`
/// from the same list the enum itself is built from removes the possibility outright: there is
/// only one list, so there is nothing left to fall out of sync. `as_str`/`exit_code`/
/// `description`/`from_refusal` stay ordinary exhaustive `match` expressions below (the
/// compiler already forces those to cover every variant; the macro would add nothing there).
macro_rules! error_codes {
    ($($(#[$meta:meta])* $variant:ident),+ $(,)?) => {
        /// A stable error classification: a machine-branchable code and a deterministic exit
        /// code (§7.8). The string codes and the exit numbers are a public contract — add,
        /// never repurpose.
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub enum ErrorCode {
            $($(#[$meta])* $variant),+
        }

        impl ErrorCode {
            /// Every variant, oldest-first (the order the docs generator renders). Generated by
            /// [`error_codes!`] from the same list as the enum itself, so a variant can never be
            /// added here without it.
            pub const ALL: [ErrorCode; { [$(ErrorCode::$variant),+].len() }] = [
                $(ErrorCode::$variant),+
            ];
        }
    };
}

// Variant order below is ascending exit code (see `exit_code()`), which is also the order
// `ErrorCode::ALL` renders in — not the historical enum-declaration order (harmless: exit
// codes/strings are the public contract, not a variant's discriminant or declaration position).
error_codes! {
    /// Anything without a more specific classification yet.
    Generic,

    /// The command line could not be parsed: an unknown command, a missing or invalid
    /// argument. Raised by the argument parser before any command runs.
    Usage,

    /// The command must run inside a warehouse, and the working directory is not one.
    NotAWarehouse,

    /// The working state blocks the operation: unresolved conflicts, a dirty tree.
    Conflict,

    /// The local pallet and the remote's both hold parcels the other lacks; nothing was lifted
    /// or lowered. The next step names how to merge the two.
    Diverged,

    /// Another forklift process holds the warehouse lock.
    WarehouseLocked,

    /// Another forklift process holds the object-store lock.
    StoreLocked,

    /// Another forklift process holds the warehouse root's serve lock.
    ServeLocked,

    /// A path argument is outside the bay's checkout scope, or a read needs content outside the
    /// warehouse's fetch scope (§7.6).
    OutOfScope,

    /// A scoped bay's spine path flipped between a directory and a file (§7.6): the scope
    /// is no longer valid there and the operation refuses rather than guess.
    ScopePathTypeChanged,

    /// A whole-tree verb is not (yet) supported in a scoped (sparse) bay (§7.6).
    SparseWorkspace,

    /// A merge in a scoped bay hit an out-of-scope entry that changed on both sides:
    /// there is no content to reconcile, so it refuses rather than guess.
    OutOfScopeConflict,

    /// A partial (sparse or cache) warehouse was asked to talk to a remote other than its origin,
    /// or its origin record is missing or damaged: what it lacks was only ever proved present on
    /// the origin, so every remote command refuses up front.
    NonOriginRemote,

    /// `scope narrow` was asked to drop a subtree that still holds uncommitted work (staged,
    /// unstaged or untracked): it refuses rather than silently discard it.
    NarrowUnclean,

    /// `scope prune` was asked to free a path a checkout still materializes: freeing it would
    /// break that checkout, so it refuses until the checkout narrows the path away.
    ScopePruneBlocked,

    /// A large chunked file was asked to go into a bundle (chunks are structurally excluded from
    /// every bundle — a bundle never carries them), or a lift was asked to send one to a remote
    /// whose handshake did not advertise chunking support (an old head's `gc` would silently
    /// collect a recipe's chunks). Either case refuses client-side rather than ship content that
    /// can never be materialized where it lands.
    ChunkedTransportUnsupported,

    /// A bundle or lift was asked to send an object above the whole-object ceiling: a
    /// grandfathered giant (authored before the ceiling existed) stays readable and checkout-able
    /// locally forever, but no migration preserves its signed identity, so nothing accepts it in
    /// transport. Refuses client-side (or at the bundle-building source) rather than ship
    /// something no reader could finish importing.
    OversizedTransportUnsupported,

    /// A lift's commit would need more than one paginated batch (more than `MAX_MISSING_BATCH`
    /// distinct staged objects), and the remote does not advertise support for the pagination
    /// (§9.4b Stage 3, W3 — the additive `more` field shipped with chunking support, so a
    /// pre-chunking remote silently mishandles it). Refused right after negotiation, before a
    /// single byte is uploaded, rather than wasting the whole upload and failing confusingly at
    /// commit time.
    CommitPaginationUnsupported,

    /// A `query` predicate is not acceptable as written: malformed (unparsable JSON, an unknown
    /// field or operator, a value of the wrong type), or past one of the fixed bounds (payload
    /// size, nesting depth, leaf count, `in`-array length, glob length).
    QueryPredicateInvalid,

    /// `history` was asked to walk a pallet that has nothing stacked on it yet: there is no
    /// history to show. Head-only (there is no parcel graph to enter) and scoped to `history`
    /// alone, so it is classified here directly rather than as a `forklift-core` `RefusalCode`.
    EmptyHistory,

    /// `stack`, `park`, `consolidate` or `cherry-pick` refused because a `load` that never
    /// finished cleanly is still recorded (`load_guard_utils`), or a command that changes the
    /// bay or commits staged content refused because an operation that rewrites the whole
    /// staging area was interrupted (`operation_utils`): committing the staged inventory now
    /// could silently produce an incomplete result.
    IncompleteLoad,

    /// The automatic entry-heal (`heal_utils`) hit a durability taint it could not resolve on its
    /// own (a vanished, unreadable, or corrupt object, or a torn taint record) and refused rather
    /// than silently trust unproven state.
    DurabilityTaint,

    /// A remote's trust anchor is not the one this warehouse holds or the command named.
    /// `error.details` carries `{subject, current, previous?, what_changed}`.
    TrustChanged,

    /// A remote answered with something the protocol never produces (such as a non-canonical
    /// pallet head). Not a transport failure: retrying gets the same answer.
    RemoteProtocolViolation,

    /// A meta pallet changed differently on both sides at the same path. `error.details` carries
    /// `{pallets: [{pallet, conflicts: [{path, ours: {value?, signer?}, theirs}]}],
    /// lowered: {pallet, head}}`.
    MetaConflict,

    /// `stack` or `park` found a staged file whose content the object store no longer holds (its
    /// recipe or a chunk, for a large file), and made no parcel.
    StagedContentMissing,

    /// This bay stands on a parcel its pallet has since moved past (another bay or process moved
    /// it); nothing was moved. The next step catches the bay up.
    Behind,

    /// `deliver` was aimed at a target holding changes the draft has not seen.
    TargetNotCovered,

    /// The remote's pallet holds parcels this warehouse has not lowered yet, found before a lift
    /// or by the remote refusing one.
    RemoteAhead,

    /// A command named a pallet this warehouse holds no ref for.
    PalletNotFound,

    /// The directory holds a clone that has not finished; running the same `clone` again
    /// resumes it. `error.details` carries `{directory, remote, cause_code, retry}`; `remote` is
    /// `null` when the record cannot be read, `cause_code` and `retry` when no attempt failed.
    CloneIncomplete,

    /// A sparse clone's `--only` prefix names no directory in the pallet on the remote.
    OnlyPrefixNotFound,

    /// A lift's commit named a blob the remote holds neither staged nor in the warehouse: the
    /// upload was discarded or never arrived. Running the lift again uploads it afresh.
    StagedUploadDiscarded,

    /// A mirror run left at least one pallet out of step with git. `error.details` carries the
    /// run's report, `{url, pallets}`.
    MirrorIncomplete,

    /// History a remote served does not verify against the trust anchor this warehouse holds;
    /// nothing was adopted.
    HistoryUnverified,

    /// The remote has the pallet only as a tombstone: it was deleted there. The refused lift, ref
    /// update or delete wrote nothing there.
    PalletDeletedOnRemote,

    /// A cache warehouse does not hold content the command reads, and could not reach its origin
    /// to fetch it.
    CacheMiss,

    /// A move of a partial warehouse's origin has not finished; the command refused before it
    /// changed anything.
    OriginMovePending,

    /// A move of a partial warehouse's origin found the new server lacking content this warehouse
    /// relies on its origin to hold; the origin was left where it was.
    OriginMoveIncomplete,

    /// A destructive command had something to destroy (for `lower`, a resolution named `theirs`)
    /// and was run without `--confirm` (for `office accept-regenesis`, without `--drop-office`
    /// naming the office head it would drop); it showed what it would destroy and changed nothing.
    ConfirmationRequired,

    /// The warehouse is in an older format than this build reads; `forklift upgrade` moves it on.
    WarehouseFormatOlder,

    /// The warehouse is in a newer format than this build reads; this binary needs updating.
    WarehouseFormatNewer,

    /// An upgrade of the warehouse did not finish; every command but the upgrade refuses.
    WarehouseUpgradeIncomplete,

    /// Another process is upgrading the warehouse right now.
    WarehouseUpgradeRunning,

    /// The warehouse's format lease file is missing and this user cannot create it.
    WarehouseLeaseMissing,

    /// An upgrade was refused because another process has the warehouse open.
    WarehouseInUse,

    /// The remote's head of a pallet holds an entry named like the metadata folder, so it cannot
    /// be checked out.
    HeadNotMaterializable,

    /// `lower` merged the remote's diverged head in and the merge conflicts; the consolidation is
    /// left in progress.
    MergeConflicts,

    /// `redact` found the object in some meta pallet's history, which is never rewritten; nothing
    /// was recorded.
    RedactionBlocked,

    /// A pallet head would have named content a redaction removes, or a load, park, merge or pick
    /// would have brought it into the bay; nothing was written.
    ContentRedacted,

    /// `redact` found the object in a pallet head; nothing was recorded.
    HeadNamesContent,

    /// The remote's host withholds content the command needed; nothing it would have written was.
    ContentWithheld,

    /// The remote refused to move a pallet because the new head's history is not all there, even
    /// after the lift uploaded it again; nothing moved.
    RemoteHistoryIncomplete,

    /// A pallet ref is lost or damaged; `heal` rebuilds it or names what it found.
    RefDamaged,

    /// A sparse warehouse's fetch scope is damaged and `heal` could not rebuild it alone.
    FetchScopeDamaged,

    /// A served warehouse's tombstone list or served mark is lost or damaged.
    TombstonesDamaged,

    /// A served warehouse's record of withheld content is lost or damaged.
    WithheldDamaged,

    /// An object could not be read: no file holds it, or only a damaged pack index names it.
    ObjectUnreadable,

    /// Heal found objects the history reaches that cannot be read.
    ObjectsLost,

    /// The sealed-object record does not parse.
    SealedDamaged,

    /// The record of content the warehouse cannot get does not parse.
    UnavailableDamaged,

    /// The origin record does not parse or holds anything but one URL.
    OriginDamaged,

    /// A warehouse that is not sparse holds a fetch scope.
    FetchScopeStray,

    /// The remote refused to move a pallet whose new history names an object as a kind it is not;
    /// nothing moved.
    ObjectKindMismatch,

    /// The bay's position is lost or damaged; nothing was changed.
    BayPositionDamaged,

    /// A configuration file is damaged; nothing was changed.
    ConfigDamaged,

    /// The inventory metadata is damaged, missing over staged shards, or not a file; nothing was
    /// changed.
    InventoryDamaged,

    /// A checkout's scope is missing, damaged or names no path; nothing was changed.
    CheckoutScopeDamaged,

    /// A bay's record of the merge in progress there cannot be read; nothing was changed.
    MergeStateDamaged,

    /// The trust file is lost or damaged; nothing was changed.
    TrustDamaged,

    /// A parcel's stored signature cannot be read or does not parse.
    SignatureDamaged,

    /// A parcel stacked after trust carries no signature.
    SignatureMissing,

    /// An undo stopped before it put back the merge its operation completed; nothing was changed.
    UndoUnfinished,

    /// A lift would send a trust reset not found to vouch for a pallet head the remote holds.
    ResetUnvouchedHead,

    /// The record of applied redactions does not parse.
    RedactionsAppliedDamaged,
}

impl ErrorCode {
    /// The stable string an agent branches on.
    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorCode::Generic => "error",
            ErrorCode::Usage => "usage",
            ErrorCode::NotAWarehouse => "not_a_warehouse",
            ErrorCode::WarehouseLocked => RefusalCode::WarehouseLocked.as_str(),
            ErrorCode::StoreLocked => RefusalCode::StoreLocked.as_str(),
            ErrorCode::ServeLocked => RefusalCode::ServeLocked.as_str(),
            ErrorCode::Conflict => RefusalCode::Conflict.as_str(),
            ErrorCode::Diverged => RefusalCode::Diverged.as_str(),
            ErrorCode::OutOfScope => scope_utils::CODE_OUT_OF_SCOPE,
            ErrorCode::OutOfScopeConflict => scope_utils::CODE_OUT_OF_SCOPE_CONFLICT,
            ErrorCode::ScopePathTypeChanged => scope_utils::CODE_SCOPE_PATH_TYPE_CHANGED,
            ErrorCode::SparseWorkspace => scope_utils::CODE_SPARSE_WORKSPACE,
            ErrorCode::NonOriginRemote => scope_utils::CODE_NON_ORIGIN_REMOTE,
            ErrorCode::NarrowUnclean => scope_utils::CODE_NARROW_UNCLEAN,
            ErrorCode::ScopePruneBlocked => scope_utils::CODE_SCOPE_PRUNE_BLOCKED,
            ErrorCode::ChunkedTransportUnsupported => {
                scope_utils::CODE_CHUNKED_TRANSPORT_UNSUPPORTED
            }
            ErrorCode::OversizedTransportUnsupported => {
                scope_utils::CODE_OVERSIZED_TRANSPORT_UNSUPPORTED
            }
            ErrorCode::CommitPaginationUnsupported => {
                scope_utils::CODE_COMMIT_PAGINATION_UNSUPPORTED
            }
            ErrorCode::QueryPredicateInvalid => query_utils::CODE_QUERY_PREDICATE_INVALID,
            ErrorCode::EmptyHistory => "empty_history",
            ErrorCode::IncompleteLoad => load_guard_utils::CODE_INCOMPLETE_LOAD,
            ErrorCode::DurabilityTaint => heal_utils::CODE_DURABILITY_TAINT,
            ErrorCode::TrustChanged => RefusalCode::TrustChanged.as_str(),
            ErrorCode::RemoteProtocolViolation => RefusalCode::RemoteProtocolViolation.as_str(),
            ErrorCode::MetaConflict => RefusalCode::MetaConflict.as_str(),
            ErrorCode::StagedContentMissing => RefusalCode::StagedContentMissing.as_str(),
            ErrorCode::Behind => RefusalCode::Behind.as_str(),
            ErrorCode::TargetNotCovered => RefusalCode::TargetNotCovered.as_str(),
            ErrorCode::RemoteAhead => RefusalCode::RemoteAhead.as_str(),
            ErrorCode::PalletNotFound => RefusalCode::PalletNotFound.as_str(),
            ErrorCode::CloneIncomplete => RefusalCode::CloneIncomplete.as_str(),
            ErrorCode::OnlyPrefixNotFound => RefusalCode::OnlyPrefixNotFound.as_str(),
            ErrorCode::StagedUploadDiscarded => RefusalCode::StagedUploadDiscarded.as_str(),
            ErrorCode::MirrorIncomplete => RefusalCode::MirrorIncomplete.as_str(),
            ErrorCode::HistoryUnverified => RefusalCode::HistoryUnverified.as_str(),
            ErrorCode::PalletDeletedOnRemote => RefusalCode::PalletDeletedOnRemote.as_str(),
            ErrorCode::CacheMiss => RefusalCode::CacheMiss.as_str(),
            ErrorCode::OriginMovePending => RefusalCode::OriginMovePending.as_str(),
            ErrorCode::OriginMoveIncomplete => RefusalCode::OriginMoveIncomplete.as_str(),
            ErrorCode::ConfirmationRequired => RefusalCode::ConfirmationRequired.as_str(),
            ErrorCode::WarehouseFormatOlder => RefusalCode::WarehouseFormatOlder.as_str(),
            ErrorCode::WarehouseFormatNewer => RefusalCode::WarehouseFormatNewer.as_str(),
            ErrorCode::WarehouseUpgradeIncomplete => {
                RefusalCode::WarehouseUpgradeIncomplete.as_str()
            }
            ErrorCode::WarehouseUpgradeRunning => RefusalCode::WarehouseUpgradeRunning.as_str(),
            ErrorCode::WarehouseLeaseMissing => RefusalCode::WarehouseLeaseMissing.as_str(),
            ErrorCode::WarehouseInUse => RefusalCode::WarehouseInUse.as_str(),
            ErrorCode::HeadNotMaterializable => RefusalCode::HeadNotMaterializable.as_str(),
            ErrorCode::MergeConflicts => RefusalCode::MergeConflicts.as_str(),
            ErrorCode::RedactionBlocked => RefusalCode::RedactionBlocked.as_str(),
            ErrorCode::ContentRedacted => RefusalCode::ContentRedacted.as_str(),
            ErrorCode::HeadNamesContent => RefusalCode::HeadNamesContent.as_str(),
            ErrorCode::ContentWithheld => RefusalCode::ContentWithheld.as_str(),
            ErrorCode::RemoteHistoryIncomplete => RefusalCode::RemoteHistoryIncomplete.as_str(),
            ErrorCode::RefDamaged => RefusalCode::RefDamaged.as_str(),
            ErrorCode::FetchScopeDamaged => RefusalCode::FetchScopeDamaged.as_str(),
            ErrorCode::TombstonesDamaged => RefusalCode::TombstonesDamaged.as_str(),
            ErrorCode::WithheldDamaged => RefusalCode::WithheldDamaged.as_str(),
            ErrorCode::ObjectUnreadable => RefusalCode::ObjectUnreadable.as_str(),
            ErrorCode::ObjectsLost => RefusalCode::ObjectsLost.as_str(),
            ErrorCode::SealedDamaged => RefusalCode::SealedDamaged.as_str(),
            ErrorCode::UnavailableDamaged => RefusalCode::UnavailableDamaged.as_str(),
            ErrorCode::OriginDamaged => RefusalCode::OriginDamaged.as_str(),
            ErrorCode::FetchScopeStray => RefusalCode::FetchScopeStray.as_str(),
            ErrorCode::ObjectKindMismatch => RefusalCode::ObjectKindMismatch.as_str(),
            ErrorCode::BayPositionDamaged => RefusalCode::BayPositionDamaged.as_str(),
            ErrorCode::ConfigDamaged => RefusalCode::ConfigDamaged.as_str(),
            ErrorCode::InventoryDamaged => RefusalCode::InventoryDamaged.as_str(),
            ErrorCode::CheckoutScopeDamaged => RefusalCode::CheckoutScopeDamaged.as_str(),
            ErrorCode::MergeStateDamaged => RefusalCode::MergeStateDamaged.as_str(),
            ErrorCode::TrustDamaged => RefusalCode::TrustDamaged.as_str(),
            ErrorCode::SignatureDamaged => RefusalCode::SignatureDamaged.as_str(),
            ErrorCode::SignatureMissing => RefusalCode::SignatureMissing.as_str(),
            ErrorCode::UndoUnfinished => RefusalCode::UndoUnfinished.as_str(),
            ErrorCode::ResetUnvouchedHead => RefusalCode::ResetUnvouchedHead.as_str(),
            ErrorCode::RedactionsAppliedDamaged => RefusalCode::RedactionsAppliedDamaged.as_str(),
        }
    }

    /// The process exit code — deterministic per class, so a script branches without
    /// parsing prose (§7.8). `0` is success; `2` is a usage error, the meaning every Lonic tool
    /// shares.
    pub fn exit_code(&self) -> i32 {
        match self {
            ErrorCode::Generic => 1,
            ErrorCode::Usage => 2,
            ErrorCode::NotAWarehouse => 3,
            ErrorCode::Conflict => 4,
            ErrorCode::Diverged => 5,
            ErrorCode::WarehouseLocked => 6,
            ErrorCode::StoreLocked => 6,
            ErrorCode::ServeLocked => 6,
            ErrorCode::OutOfScope => 7,
            ErrorCode::ScopePathTypeChanged => 8,
            ErrorCode::SparseWorkspace => 9,
            ErrorCode::OutOfScopeConflict => 10,
            ErrorCode::NonOriginRemote => 11,
            ErrorCode::NarrowUnclean => 12,
            ErrorCode::ScopePruneBlocked => 13,
            ErrorCode::ChunkedTransportUnsupported => 14,
            ErrorCode::OversizedTransportUnsupported => 15,
            ErrorCode::CommitPaginationUnsupported => 16,
            // 17 stays reserved for the parked conflicts design — never assign it.
            ErrorCode::QueryPredicateInvalid => 18,
            ErrorCode::EmptyHistory => 19,
            ErrorCode::IncompleteLoad => 20,
            ErrorCode::DurabilityTaint => 21,
            ErrorCode::TrustChanged => 22,
            ErrorCode::RemoteProtocolViolation => 23,
            ErrorCode::MetaConflict => 24,
            ErrorCode::StagedContentMissing => 25,
            ErrorCode::Behind => 26,
            ErrorCode::TargetNotCovered => 27,
            ErrorCode::RemoteAhead => 28,
            ErrorCode::PalletNotFound => 29,
            ErrorCode::CloneIncomplete => 30,
            ErrorCode::OnlyPrefixNotFound => 31,
            ErrorCode::StagedUploadDiscarded => 32,
            ErrorCode::MirrorIncomplete => 33,
            ErrorCode::HistoryUnverified => 34,
            ErrorCode::PalletDeletedOnRemote => 35,
            ErrorCode::CacheMiss => 36,
            ErrorCode::OriginMovePending => 37,
            ErrorCode::OriginMoveIncomplete => 38,
            ErrorCode::ConfirmationRequired => 39,
            ErrorCode::WarehouseFormatOlder => 40,
            ErrorCode::WarehouseFormatNewer => 41,
            ErrorCode::WarehouseUpgradeIncomplete => 42,
            ErrorCode::WarehouseUpgradeRunning => 43,
            ErrorCode::WarehouseLeaseMissing => 44,
            ErrorCode::WarehouseInUse => 45,
            ErrorCode::HeadNotMaterializable => 46,
            ErrorCode::MergeConflicts => 47,
            ErrorCode::RedactionBlocked => 48,
            ErrorCode::ContentRedacted => 49,
            ErrorCode::HeadNamesContent => 50,
            ErrorCode::ContentWithheld => 51,
            ErrorCode::RemoteHistoryIncomplete => 52,
            ErrorCode::RefDamaged => 53,
            ErrorCode::FetchScopeDamaged => 54,
            ErrorCode::TombstonesDamaged => 55,
            ErrorCode::WithheldDamaged => 56,
            ErrorCode::ObjectUnreadable => 57,
            ErrorCode::ObjectsLost => 58,
            ErrorCode::SealedDamaged => 59,
            ErrorCode::UnavailableDamaged => 60,
            ErrorCode::OriginDamaged => 61,
            ErrorCode::FetchScopeStray => 62,
            ErrorCode::ObjectKindMismatch => 63,
            ErrorCode::BayPositionDamaged => 64,
            ErrorCode::ConfigDamaged => 65,
            ErrorCode::InventoryDamaged => 66,
            ErrorCode::CheckoutScopeDamaged => 67,
            ErrorCode::MergeStateDamaged => 68,
            ErrorCode::TrustDamaged => 69,
            ErrorCode::SignatureDamaged => 70,
            ErrorCode::SignatureMissing => 71,
            ErrorCode::UndoUnfinished => 72,
            ErrorCode::ResetUnvouchedHead => 73,
            ErrorCode::RedactionsAppliedDamaged => 74,
        }
    }

    /// A one-line, present-tense description of the condition — the docs generator's
    /// "Meaning" column. Plain prose only: no design section numbers or milestone names (this
    /// text ships in generated user-facing docs).
    pub fn description(&self) -> &'static str {
        match self {
            ErrorCode::Generic => "Anything without a more specific classification yet",
            ErrorCode::Usage => {
                "The command line could not be parsed (an unknown command, a missing or invalid \
                 argument)"
            }
            ErrorCode::NotAWarehouse => "The command needs a warehouse; this directory is none",
            ErrorCode::Conflict => {
                "Changes to tracked files block the operation, which would write over them; nothing was changed"
            }
            ErrorCode::Diverged => {
                "The local pallet and the remote's both hold parcels the other lacks; nothing was \
                 lifted or lowered"
            }
            ErrorCode::WarehouseLocked => "Another forklift process holds the warehouse lock",
            ErrorCode::StoreLocked => {
                "Another forklift process is maintaining the warehouse's object store (a compaction, an eviction, a redaction's deletion or an index rebuild); run the command again once it finishes"
            }
            ErrorCode::ServeLocked => {
                "Another forklift process holds the warehouse root's serve lock (a server serving it, or a gc, full repack or eviction); stop the server or let the operation finish, then run the command again"
            }
            ErrorCode::OutOfScope => {
                "A path argument is outside a scoped (sparse) bay's scope, or a read needs content the warehouse never fetched"
            }
            ErrorCode::ScopePathTypeChanged => {
                "A scoped bay's spine path flipped dir\u{2194}file; scope no longer valid"
            }
            ErrorCode::SparseWorkspace => {
                "A whole-tree verb is not supported in a scoped (sparse) bay yet"
            }
            ErrorCode::OutOfScopeConflict => {
                "A scoped bay merge hit an out-of-scope entry changed on both sides"
            }
            ErrorCode::NonOriginRemote => {
                "A partial (--only or --cache) warehouse was asked to talk to a remote other than its origin, or its origin record is missing or damaged"
            }
            ErrorCode::NarrowUnclean => {
                "\"forklift scope narrow\" would delete a subtree that still holds uncommitted work"
            }
            ErrorCode::ScopePruneBlocked => {
                "\"forklift scope prune\" would free a path a checkout still materializes"
            }
            ErrorCode::ChunkedTransportUnsupported => {
                "A chunked large file can't go into a bundle, or is being lifted to a remote \
                 that doesn't support chunking"
            }
            ErrorCode::OversizedTransportUnsupported => {
                "An object predates the size limit and can't be sent to a remote or bundle"
            }
            ErrorCode::CommitPaginationUnsupported => {
                "A lift needs a paginated commit (many objects) and the remote doesn't support \
                 it yet"
            }
            ErrorCode::QueryPredicateInvalid => {
                "A \"forklift query\" predicate is malformed or exceeds a fixed bound"
            }
            ErrorCode::EmptyHistory => {
                "\"forklift history\" was asked to walk a pallet that has nothing stacked on it yet"
            }
            ErrorCode::IncompleteLoad => {
                "\"forklift stack\", \"forklift park\", \"forklift consolidate\", \"forklift pick\" or \"forklift lower\" refused because a \
                 \"forklift load\" or \"forklift unload\" that never finished cleanly is still recorded, or a command refused \
                 because an operation that rewrites the whole staging area was interrupted (\"forklift heal\" finishes or undoes it)"
            }
            ErrorCode::DurabilityTaint => {
                "A durability taint could not be auto-healed (a vanished, unreadable, or \
                 corrupt path, or a torn taint record)"
            }
            ErrorCode::TrustChanged => {
                "A remote's trust anchor is not the one this warehouse holds or the command \
                 named; the details carry its current value"
            }
            ErrorCode::RemoteProtocolViolation => {
                "A remote answered with something the protocol never produces; it is \
                 misbehaving or corrupt, and retrying gets the same answer"
            }
            ErrorCode::MetaConflict => {
                "A meta pallet changed differently on both sides at the same path; nothing was \
                 lifted for it, and \"forklift lower --keep\" resolves each named path"
            }
            ErrorCode::StagedContentMissing => {
                "\"forklift stack\" or \"forklift park\" found a staged file whose content the object store no \
                 longer holds; no parcel was made"
            }
            ErrorCode::Behind => {
                "Another bay or process moved the pallet past the parcel this bay stands on; \
                 nothing was moved, and \"forklift shift\" catches the bay up"
            }
            ErrorCode::TargetNotCovered => {
                "\"forklift deliver\" was aimed at a target holding changes the draft has not seen; \
                 consolidating the target into the draft comes first"
            }
            ErrorCode::RemoteAhead => {
                "The remote's pallet holds parcels this warehouse has not lowered yet; \
                 \"forklift lower\" comes first"
            }
            ErrorCode::PalletNotFound => {
                "No pallet of that name exists in this warehouse (or, for \"forklift lower\", on the \
                 remote); \"forklift lower <name>\" brings in the remote's, \"forklift pallet create <name>\" creates a \
                 new one, \"forklift pallet list --remote\" lists the remote's"
            }
            ErrorCode::CloneIncomplete => {
                "The directory holds a clone that has not finished; running the same \
                 \"forklift clone\" again resumes it and keeps what was fetched"
            }
            ErrorCode::OnlyPrefixNotFound => {
                "A sparse clone's --only path is not a directory in the pallet on the remote"
            }
            ErrorCode::StagedUploadDiscarded => {
                "A lift's commit named an upload the remote no longer holds (discarded or never \
                 received); running the lift again uploads it afresh"
            }
            ErrorCode::MirrorIncomplete => {
                "A mirror run left at least one pallet out of step with git; the others went \
                 through, and each failed pallet's message names its step"
            }
            ErrorCode::HistoryUnverified => {
                "History about to be adopted as a pallet's does not verify against the trust \
                 anchor it was judged against (the one held here, or at first contact the one the \
                 remote serves); nothing was adopted"
            }
            ErrorCode::PalletDeletedOnRemote => {
                "The remote has the pallet only as a tombstone: it was deleted there, and the name \
                 stays reserved for that history; \"forklift pallet restore <name> --remote\" brings it \
                 back, \"forklift lift --recreate\" re-creates it from work that descends from it"
            }
            ErrorCode::CacheMiss => {
                "A cache warehouse does not hold content the command reads, and could not reach its \
                 origin to fetch it; the command works once the origin can be reached"
            }
            ErrorCode::OriginMovePending => {
                "A move of a partial warehouse's origin has not finished; \"forklift remote move <url>\" \
                 finishes it, \"forklift remote abort\" abandons one that has not started rewriting"
            }
            ErrorCode::OriginMoveIncomplete => {
                "The server a partial warehouse's origin was to move to lacks content the warehouse \
                 relies on its origin to hold; the origin was left where it was, and copying the old \
                 server's warehouse to the new one, server-side, lets the move run again"
            }
            ErrorCode::ConfirmationRequired => {
                "A destructive command had something to destroy (for lower, a resolution named \
                 theirs) and was run without its confirmation: --confirm, or for office accept-regenesis, \
                 --drop-office naming the office head it would drop. It showed what it would destroy, changed \
                 nothing, and running it again with that confirmation destroys it"
            }
            ErrorCode::WarehouseFormatOlder => {
                "The warehouse is in an older format than this build reads; \"forklift upgrade\" moves it to this one"
            }
            ErrorCode::WarehouseFormatNewer => {
                "The warehouse is in a newer format than this build reads; update this binary"
            }
            ErrorCode::WarehouseUpgradeIncomplete => {
                "An upgrade of the warehouse did not finish, and every other command refuses; \"forklift upgrade\" resumes it"
            }
            ErrorCode::WarehouseUpgradeRunning => {
                "Another process is upgrading the warehouse right now; run the command again once it finishes"
            }
            ErrorCode::WarehouseLeaseMissing => {
                "The warehouse's format lease file is missing and this user cannot create it; create it, or restore write access"
            }
            ErrorCode::WarehouseInUse => {
                "An upgrade found the warehouse open in another process; let it finish, then run the upgrade again"
            }
            ErrorCode::HeadNotMaterializable => {
                "The remote's head of the pallet holds an entry named like the warehouse's metadata folder, so it cannot be checked out; nothing was changed"
            }
            ErrorCode::MergeConflicts => {
                "Lowering merged the remote's diverged head in, and the merge conflicts; the consolidation is left in progress"
            }
            ErrorCode::RedactionBlocked => {
                "The object to redact is named by a meta pallet's history, which is never rewritten, so it cannot be removed; nothing was recorded"
            }
            ErrorCode::ContentRedacted => {
                "A pallet head would have named a file whose content is redacted, or a load, park, merge or pick would have brought it into the bay, and nothing was written; or a read needed content that a redaction applied in this warehouse removed"
            }
            ErrorCode::HeadNamesContent => {
                "The object to redact is in a pallet head; take the file out of that head first. Nothing was recorded"
            }
            ErrorCode::ContentWithheld => {
                "The remote's host withholds content the command needed (a takedown, not a redaction), so the remote neither serves nor takes it, or refused to move a pallet whose new history names a withheld chunked file it cannot judge; a copy this warehouse holds is kept"
            }
            ErrorCode::RemoteHistoryIncomplete => {
                "The remote refused to move a pallet because part of the new head's history is absent there or unreadable, even after the lift negotiated and uploaded again; nothing moved"
            }
            ErrorCode::RefDamaged => {
                "A pallet ref is lost or damaged: its file holds no parcel hash, or it is missing while a checkout stands on that pallet, or the office pallet's ref is missing beside a held trust file. Nothing was changed; heal rebuilds a working pallet's ref from what the bays, the ref's own bytes and its copy still name, or lists what it found, and lower takes a missing office from a remote that holds it"
            }
            ErrorCode::FetchScopeDamaged => {
                "A sparse warehouse's fetch scope is lost or damaged, and heal could not rebuild it from the checkouts' scopes alone. Nothing was changed; heal --fetch-scope sets it, fetching what the history there lacks"
            }
            ErrorCode::TombstonesDamaged => {
                "A served warehouse's record of its deleted pallets is lost or damaged (forklift-server's tombstone list or served mark, or a pallet item in an AWS head's table), so which deleted pallets' heads it keeps cannot be told. Nothing was changed, and no sweep that frees history starts there; its operator repairs it: with forklift-server tombstone repair while it is not served, or by restoring the item on the AWS head"
            }
            ErrorCode::WithheldDamaged => {
                "A served warehouse's record of withheld content is lost or damaged, so what its head withholds cannot be told. Nothing was served or changed; its operator repairs it with forklift-server withhold repair while it is not served"
            }
            ErrorCode::ObjectUnreadable => {
                "An object could not be read: no file holds it, its loose file is corrupt, or the only pack index that names it is damaged or has lost its data file. Nothing was changed; heal rebuilds a damaged index from its data file, or names what is lost when history still reaches it"
            }
            ErrorCode::ObjectsLost => {
                "Heal found objects the history or staged content reaches that no file holds, that only a corrupt loose file holds, or that only a pack index it could not rebuild names, and that heal could not store again from the working tree. Nothing was claimed repaired for them; unload the paths it names when only staged content reaches them, or else restore them from a backup or a copy that holds them"
            }
            ErrorCode::SealedDamaged => {
                "The sealed-object record, of the objects the warehouse holds by hash alone, does not parse. Nothing was changed; heal rebuilds it from the part before the damage, unless another version wrote it or a whole frame does not read"
            }
            ErrorCode::UnavailableDamaged => {
                "The record of content the warehouse cannot get, left out because a remote's host withholds it, does not parse. Nothing was changed; heal rebuilds it from the entries that still read, unless a newer version wrote it"
            }
            ErrorCode::OriginDamaged => {
                "The origin record, of the remote a partial warehouse was cloned from, does not parse or holds anything but one URL. Nothing was changed; remote move records it again, after checking that server holds what the warehouse lacks"
            }
            ErrorCode::FetchScopeStray => {
                "A warehouse that is not sparse holds a fetch scope, which only a sparse warehouse is given, so what it fetched cannot be told. Nothing was changed; deleting the file ends it"
            }
            ErrorCode::ObjectKindMismatch => {
                "The remote refused to move a pallet because the new head's history names an object as a kind it is not: a file entry's object is not a blob, or not a recipe at a chunked entry, or a recipe's chunk is not a chunk. The history is malformed and no upload changes it; nothing moved"
            }
            ErrorCode::BayPositionDamaged => {
                "The bay's position, the pallet it stands on and the parcel its files stand on, is missing or does not parse. Nothing was changed; heal rebuilds it from its copy or from an interrupted operation, and otherwise lists the pallets for heal --position to put the bay on"
            }
            ErrorCode::ConfigDamaged => {
                "A configuration file holds bytes that are not text or that TOML never allows, or it was cut short. Nothing was changed; in the warehouse's own file heal names what mending it would drop, and heal --config keeps every entry the damage provably spared, after setting the damaged bytes aside"
            }
            ErrorCode::InventoryDamaged => {
                "The inventory metadata, the set of directories with staged content, does not parse, it is missing while the staging area still holds shards, or a link or folder stands in its place (remove it first). Nothing was changed; heal rebuilds it from the directories the working tree, the bay's base and an interrupted operation name, and heal --inventory writes it even when some staged shard matches none of them"
            }
            ErrorCode::CheckoutScopeDamaged => {
                "A checkout's scope, the paths it holds, is missing, does not parse, or names no path where one is required. Nothing was changed; heal restores it from the copy beside it when run in that checkout, and otherwise names heal --scope for the paths the checkout held"
            }
            ErrorCode::MergeStateDamaged => {
                "A bay's record of the consolidation or pick in progress there, its state file or a consolidation's out-of-scope skeleton, is not a file, is not text, is cut short or garbled, does not match its digest, or is missing beside a consolidation. Nothing was changed; abort --keep-files run in that bay drops a damaged state file and leaves every file as it is, and abort abandons a merge whose skeleton is damaged"
            }
            ErrorCode::TrustDamaged => {
                "The warehouse's trust file is missing while the office pallet is born or its copy stands, so trust was established and its anchor is gone, or what stands at its path is not a file, or it does not parse, or its version entry names an older version, which this version does not read, or it does not verify the office pallet while its copy does; beside a born office pallet a server's first serve also refuses with it a trust file that does not verify the office pallet while no copy does, and a copy that differs from the trust file, except a server's re-genesis standing in both files over the office head, which has its own code. Nothing was changed; heal restores it from its copy where the copy is usable, once whatever stands at its path that is not a file is moved aside. Where the trust file or its copy holds an anchor that does not verify the office, restore the warehouse from a backup, clone a client's warehouse again, or start in another folder, since nothing tells whether the anchor or the office changed; where nothing reads as an anchor, restore the trust file from a backup this version reads, or on a client move the trust file and its copy aside and lower from a remote you trust; where heal could not judge the two files, what kept it is said when heal runs"
            }
            ErrorCode::SignatureDamaged => {
                "A parcel's stored signature, in its sidecar or a signature table, cannot be read, does not parse, or names a format version this Forklift does not read, so what signed the parcel cannot be told. Restore the warehouse's objects from a backup, or clone it again from a remote that holds the parcel"
            }
            ErrorCode::SignatureMissing => {
                "A parcel stacked after trust was established carries no signature. A lost signature and a stripped one look alike, so the warehouse may have been tampered with"
            }
            ErrorCode::UndoUnfinished => {
                "A stack, a park, a move to another pallet or head or a scope narrow met an undo that stopped before it finished: the bay stands where it stood before the undone operation, but the consolidation or pick that operation completed is not in progress again yet. The bay was not moved; running undo again finishes it and puts the merge back in progress"
            }
            ErrorCode::ResetUnvouchedHead => {
                "A lift would send this warehouse's trust reset to a remote holding a pallet head the reset is not found to vouch for, which would leave that head outside trust. Nothing was lifted; where a new clone of the remote verifies, a reset made there, with its pallets lowered, vouches for it"
            }
            ErrorCode::RedactionsAppliedDamaged => {
                "The record of the redactions the warehouse applied, whose content is removed for good, does not parse. Nothing was changed; heal rebuilds it from the entries that still read and applies again each redaction whose content is gone, unless a newer version wrote it"
            }
        }
    }

    /// Map a core [`RefusalCode`] to its CLI `ErrorCode`. This is the single, **exhaustive** point
    /// where the core taxonomy meets the head's exit-code table (§7.4/§7.8): the `match` is total
    /// over `RefusalCode`, so adding a refusal code in `forklift-core` without wiring its exit code
    /// here is a *compile error* — which is the entire point of the type. The two enums are kept
    /// distinct because `ErrorCode` also classifies head-only conditions core never raises
    /// (`EmptyHistory`, `Usage`, …).
    fn from_refusal(code: RefusalCode) -> ErrorCode {
        match code {
            RefusalCode::OutOfScope => ErrorCode::OutOfScope,
            RefusalCode::OutOfScopeConflict => ErrorCode::OutOfScopeConflict,
            RefusalCode::ScopePathTypeChanged => ErrorCode::ScopePathTypeChanged,
            RefusalCode::SparseWorkspace => ErrorCode::SparseWorkspace,
            RefusalCode::NonOriginRemote => ErrorCode::NonOriginRemote,
            RefusalCode::NarrowUnclean => ErrorCode::NarrowUnclean,
            RefusalCode::ScopePruneBlocked => ErrorCode::ScopePruneBlocked,
            RefusalCode::ChunkedTransportUnsupported => ErrorCode::ChunkedTransportUnsupported,
            RefusalCode::OversizedTransportUnsupported => ErrorCode::OversizedTransportUnsupported,
            RefusalCode::CommitPaginationUnsupported => ErrorCode::CommitPaginationUnsupported,
            RefusalCode::QueryPredicateInvalid => ErrorCode::QueryPredicateInvalid,
            RefusalCode::IncompleteLoad => ErrorCode::IncompleteLoad,
            RefusalCode::DurabilityTaint => ErrorCode::DurabilityTaint,
            RefusalCode::TrustChanged => ErrorCode::TrustChanged,
            RefusalCode::RemoteProtocolViolation => ErrorCode::RemoteProtocolViolation,
            RefusalCode::MetaConflict => ErrorCode::MetaConflict,
            RefusalCode::StagedContentMissing => ErrorCode::StagedContentMissing,
            RefusalCode::Behind => ErrorCode::Behind,
            RefusalCode::TargetNotCovered => ErrorCode::TargetNotCovered,
            RefusalCode::RemoteAhead => ErrorCode::RemoteAhead,
            RefusalCode::Diverged => ErrorCode::Diverged,
            RefusalCode::PalletNotFound => ErrorCode::PalletNotFound,
            RefusalCode::CloneIncomplete => ErrorCode::CloneIncomplete,
            RefusalCode::OnlyPrefixNotFound => ErrorCode::OnlyPrefixNotFound,
            RefusalCode::StagedUploadDiscarded => ErrorCode::StagedUploadDiscarded,
            RefusalCode::MirrorIncomplete => ErrorCode::MirrorIncomplete,
            RefusalCode::HistoryUnverified => ErrorCode::HistoryUnverified,
            RefusalCode::NotAWarehouse => ErrorCode::NotAWarehouse,
            RefusalCode::PalletDeletedOnRemote => ErrorCode::PalletDeletedOnRemote,
            RefusalCode::CacheMiss => ErrorCode::CacheMiss,
            RefusalCode::OriginMovePending => ErrorCode::OriginMovePending,
            RefusalCode::OriginMoveIncomplete => ErrorCode::OriginMoveIncomplete,
            RefusalCode::ConfirmationRequired => ErrorCode::ConfirmationRequired,
            RefusalCode::WarehouseFormatOlder => ErrorCode::WarehouseFormatOlder,
            RefusalCode::WarehouseFormatNewer => ErrorCode::WarehouseFormatNewer,
            RefusalCode::WarehouseUpgradeIncomplete => ErrorCode::WarehouseUpgradeIncomplete,
            RefusalCode::WarehouseUpgradeRunning => ErrorCode::WarehouseUpgradeRunning,
            RefusalCode::WarehouseLeaseMissing => ErrorCode::WarehouseLeaseMissing,
            RefusalCode::WarehouseInUse => ErrorCode::WarehouseInUse,
            RefusalCode::WarehouseLocked => ErrorCode::WarehouseLocked,
            RefusalCode::StoreLocked => ErrorCode::StoreLocked,
            RefusalCode::ServeLocked => ErrorCode::ServeLocked,
            RefusalCode::HeadNotMaterializable => ErrorCode::HeadNotMaterializable,
            RefusalCode::Conflict => ErrorCode::Conflict,
            RefusalCode::MergeConflicts => ErrorCode::MergeConflicts,
            RefusalCode::RedactionBlocked => ErrorCode::RedactionBlocked,
            RefusalCode::ContentRedacted => ErrorCode::ContentRedacted,
            RefusalCode::HeadNamesContent => ErrorCode::HeadNamesContent,
            RefusalCode::ContentWithheld => ErrorCode::ContentWithheld,
            RefusalCode::RemoteHistoryIncomplete => ErrorCode::RemoteHistoryIncomplete,
            RefusalCode::RefDamaged => ErrorCode::RefDamaged,
            RefusalCode::FetchScopeDamaged => ErrorCode::FetchScopeDamaged,
            RefusalCode::TombstonesDamaged => ErrorCode::TombstonesDamaged,
            RefusalCode::WithheldDamaged => ErrorCode::WithheldDamaged,
            RefusalCode::ObjectUnreadable => ErrorCode::ObjectUnreadable,
            RefusalCode::ObjectsLost => ErrorCode::ObjectsLost,
            RefusalCode::SealedDamaged => ErrorCode::SealedDamaged,
            RefusalCode::UnavailableDamaged => ErrorCode::UnavailableDamaged,
            RefusalCode::OriginDamaged => ErrorCode::OriginDamaged,
            RefusalCode::FetchScopeStray => ErrorCode::FetchScopeStray,
            RefusalCode::ObjectKindMismatch => ErrorCode::ObjectKindMismatch,
            RefusalCode::BayPositionDamaged => ErrorCode::BayPositionDamaged,
            RefusalCode::ConfigDamaged => ErrorCode::ConfigDamaged,
            RefusalCode::InventoryDamaged => ErrorCode::InventoryDamaged,
            RefusalCode::CheckoutScopeDamaged => ErrorCode::CheckoutScopeDamaged,
            RefusalCode::MergeStateDamaged => ErrorCode::MergeStateDamaged,
            RefusalCode::TrustDamaged => ErrorCode::TrustDamaged,
            RefusalCode::SignatureDamaged => ErrorCode::SignatureDamaged,
            RefusalCode::SignatureMissing => ErrorCode::SignatureMissing,
            RefusalCode::UndoUnfinished => ErrorCode::UndoUnfinished,
            RefusalCode::ResetUnvouchedHead => ErrorCode::ResetUnvouchedHead,
            RefusalCode::RedactionsAppliedDamaged => ErrorCode::RedactionsAppliedDamaged,
        }
    }
}

/// A command failure: a classification, the human message, and — for the codes where
/// there is a clear one — a machine-actionable next step (§7.4: agents recover
/// instead of flailing).
pub struct ForkliftError {
    pub code: ErrorCode,
    pub message: String,
    pub next_step: Option<String>,

    /// Code-specific structured detail, emitted as `error.details` under `--json` when present.
    pub details: Option<serde_json::Value>,
}

impl ForkliftError {
    /// A classified error with a next step. A blank step is none, as for a refusal.
    #[track_caller]
    pub fn new(
        code: ErrorCode,
        message: impl Into<String>,
        next_step: impl Into<String>,
    ) -> ForkliftError {
        let (message, next_step) = (message.into(), next_step.into());
        debug_assert!(
            !forklift_core::error::restates_next_step(&message, &next_step),
            "An error's message restates its next step: {:?}",
            message
        );
        ForkliftError {
            code,
            message,
            next_step: Some(next_step).filter(|step| !step.trim().is_empty()),
            details: None,
        }
    }
}

/// Classify a [`CoreError`] into a `ForkliftError` — the head's error boundary. A
/// [`CoreError::Refusal`] carries a typed [`RefusalCode`] that [`ErrorCode::from_refusal`] maps
/// (exhaustively) to the matching stable code, exit code and next step; a [`CoreError::Other`] is a
/// generic failure with no next step. The classification is by the *type*, not by parsing a string.
impl From<CoreError> for ForkliftError {
    fn from(error: CoreError) -> ForkliftError {
        match error {
            CoreError::Refusal { code, message, next_step, details } => ForkliftError {
                code: ErrorCode::from_refusal(code),
                message,
                // A blank step is no recovery: `--json` leaves the field out, as it does for none.
                next_step: Some(next_step).filter(|step| !step.trim().is_empty()),
                details,
            },
            CoreError::Other(message) => {
                ForkliftError { code: ErrorCode::Generic, message, next_step: None, details: None }
            }
        }
    }
}

/// The sentinel this crate frames an `empty_history` refusal with — a **head-only**
/// classification (there is no parcel graph to enter, so `forklift-core` never raises it), kept
/// entirely local rather than routed through the `forklift-core` refusal bridge (that would mean
/// adding a `RefusalCode` for something core cannot itself produce). [`empty_history`] builds the
/// frame at the one call site (`history`'s unborn-pallet check); [`From<String>`](ForkliftError)
/// recognizes it before falling back to the `CoreError` path.
const EMPTY_HISTORY_SENTINEL: &str = "\u{1}empty_history\u{1}";

/// Frame a human message as the `empty_history` error (see [`EMPTY_HISTORY_SENTINEL`]) —
/// `history`'s unborn-pallet call site builds its `Err(String)` with this, so it classifies as
/// [`ErrorCode::EmptyHistory`] (exit 19) instead of the generic fallback.
pub fn empty_history(message: impl Into<String>) -> String {
    format!("{EMPTY_HISTORY_SENTINEL}{}", message.into())
}

/// A bare `Err(String)` from a handler is the `?`-friendly default. Most of `forklift-core` still
/// returns `Result<_, String>`, and a refusal that crossed such a still-String segment arrives here
/// as a sentinel-framed string (the [`forklift_core::error`] bridge shim). Lifting it through
/// [`CoreError`] re-types it — a framed refusal becomes its typed [`CoreError::Refusal`] and
/// classifies exactly as one that stayed typed throughout; a plain string becomes a generic error.
/// A frame whose code this build does not recognize (a newer `forklift-core`) degrades to a generic
/// error with the human message — the raw `\u{1f}` frame never leaks into human/JSON output.
///
/// Checked first: this crate's own [`EMPTY_HISTORY_SENTINEL`] frame, a head-only classification
/// the `forklift-core` bridge above knows nothing about.
impl From<String> for ForkliftError {
    fn from(message: String) -> ForkliftError {
        if let Some(human) = message.strip_prefix(EMPTY_HISTORY_SENTINEL) {
            return ForkliftError {
                code: ErrorCode::EmptyHistory,
                message: human.to_string(),
                next_step: None,
                details: None,
            };
        }

        ForkliftError::from(CoreError::from(message))
    }
}

/// Surface a durability taint left standing by best-effort background auto-maintenance
/// (`commands::maintenance::run_if_due`) — after the triggering command's own work has already
/// succeeded and its result envelope (if any) has already printed. This is *not* the triggering
/// command's own result: it must never be folded into `data`, and it must never appear on
/// stdout, or `--json` stdout would stop being exactly one JSON document (see this module's own
/// doc comment and `docs/MACHINE_INTERFACE.md`). But [`human!`] is a no-op under `--json`, so a
/// bare human-only warning would be invisible to exactly the consumer most likely to need it — an
/// agent that just saw the triggering command exit 0 and has no way to know a *later*, unrelated
/// command may exit 21 (`durability_taint`) for a reason it never caused. This codebase has no
/// existing machine-visible side-channel for a non-fatal diagnostic (the closest precedent,
/// `git import`'s per-command `warnings` field, is baked into that command's own `data` before it
/// ever emits — not available here, since `run_if_due` runs after the triggering command's own
/// `output::emit`/`output::message` call already printed). Stderr, structured the same way in
/// both modes, is the least-bad channel available: never shares stdout, so the invariant above
/// holds, and a `--json` consumer that also captures stderr gets a real JSON object instead of
/// prose to grep.
///
/// `gate_message` is the exact string [`heal_utils`]'s taint machinery
/// (`taint_utils::gate_check`) returned — reused verbatim, never rebuilt, so this warning can
/// never drift from the wording the entry-heal chokepoint's own `durability_taint` refusal uses
/// for the very same taint.
pub fn warn_standing_taint(gate_message: &str) {
    eprintln!("{}", standing_taint_warning_text(mode(), gate_message));
}

/// The pure half of [`warn_standing_taint`]: builds the exact text for a given mode without
/// touching stderr (or anything else) — split out purely so a test can assert on the produced
/// message/code/next_step directly, in both `Human` and `Json` shapes, without capturing the
/// process's real stderr. [`warn_standing_taint`] is the only production caller; its own
/// behavior (what actually reaches stderr for a real run) is unchanged by this split.
fn standing_taint_warning_text(mode: OutputMode, gate_message: &str) -> String {
    match mode {
        OutputMode::Human => format!(
            "Warning: {} Left standing by automatic background maintenance; the command above \
             already completed successfully. {}",
            forklift_core::error::sanitize_lines(gate_message),
            heal_utils::DURABILITY_TAINT_NEXT_STEP
        ),
        OutputMode::Json => warning_envelope(
            heal_utils::CODE_DURABILITY_TAINT,
            gate_message,
            heal_utils::DURABILITY_TAINT_NEXT_STEP,
            None,
        ),
    }
}

/// The `--json` warning code for background maintenance that could not even decide whether it
/// was due. Its commonest cause is a configuration file that does not parse, but it is **not**
/// a config-only code: `auto_compaction_action` also fails on the object-store scans it makes to
/// answer the question (`estimate_loose_count`, `count_pack_files`), so a permission error, an
/// exhausted descriptor table or a dead mount under `.forklift/objects` reaches it too. Treat it
/// as "the decision could not be made", and read `message` for which.
pub const CODE_MAINTENANCE_UNAVAILABLE: &str = "maintenance_unavailable";

/// What to do about [`CODE_MAINTENANCE_UNAVAILABLE`]. Deliberately does not promise the cause is
/// permanent: a broken configuration file is, a transient I/O fault is not, and this code covers
/// both.
///
/// It does have to name an **action**, which is the part that was missing: `next_step` is one of
/// the fields every stderr warning carries (`docs/MACHINE_INTERFACE.md`), and a consumer
/// that surfaces it to a human had nothing to surface — only a reassurance about the current
/// state, while the thing to actually do sat in the reported cause. Pointing at that cause is
/// the most this field can honestly say, because which fault it is only the cause knows.
///
/// It is worded to read correctly in **both** modes, because the `Human` arm prints it too. An
/// earlier draft said "resolve what the message names", which is a field a `--json` consumer can
/// look up and a human reader has never heard of.
pub const MAINTENANCE_UNAVAILABLE_NEXT_STEP: &str = "Resolve the reported cause; packing resumes on the next mutating command. The command's \
     own work is unaffected.";

/// Surface background auto-maintenance that could not run at all
/// (`commands::maintenance::run_if_due`), on the same stderr side-channel — and for the same
/// reasons — as [`warn_standing_taint`].
///
/// Auto-maintenance is best-effort: a *failed* compaction stays quiet unless it left a taint
/// standing. This is the different case — maintenance never got as far as deciding whether it
/// was **due**, so nothing was attempted and nothing can report on it.
///
/// The reason that deserves a warning where a failed compaction does not: this outcome is
/// invisible in every other surface. The store simply stops being packed, on every command,
/// with nothing said on any of them. When the cause is a configuration file that does not parse
/// it also does not clear on its own; when it is an I/O fault under `.forklift/objects` it may.
/// Either way the message names what actually failed, which is the part a reader can act on.
pub fn warn_maintenance_unavailable(error: &str) {
    eprintln!("{}", maintenance_unavailable_warning_text(mode(), error));
}

/// The pure half of [`warn_maintenance_unavailable`], split out for the same reason
/// [`standing_taint_warning_text`] is:
/// `the_maintenance_unavailable_warning_carries_the_cause_in_both_modes` asserts the produced
/// text in both modes without capturing the process's real stderr. The end-to-end `--json` shape
/// is covered separately by `cli.rs`; the `Human` arm is covered only here, which is the gap
/// that test closes.
fn maintenance_unavailable_warning_text(mode: OutputMode, error: &str) -> String {
    match mode {
        OutputMode::Human => format!(
            "Warning: background object-store maintenance was skipped. {} {}",
            forklift_core::error::sanitize_lines(error),
            MAINTENANCE_UNAVAILABLE_NEXT_STEP
        ),
        OutputMode::Json => warning_envelope(
            CODE_MAINTENANCE_UNAVAILABLE,
            error,
            MAINTENANCE_UNAVAILABLE_NEXT_STEP,
            None,
        ),
    }
}

/// The `--json` warning code for a withheld recipe a lift owed its remote's digest intake but
/// could not read or send.
pub const CODE_WITHHELD_INTAKE_FAILED: &str = "withheld_intake_failed";

/// What to do about [`CODE_WITHHELD_INTAKE_FAILED`]. The ref update went ahead without the digest;
/// a later lift that uploads history sends the recipe again, while one that finds the remote up to
/// date sends nothing.
pub const WITHHELD_INTAKE_FAILED_NEXT_STEP: &str = "Resolve the reported cause; the next lift that carries new history sends the recipe again. The \
     lift's own result stands.";

/// Surface a withheld recipe the remote's digest intake did not take, on the stderr side-channel
/// the other warnings use: the lift's result and exit code stay its own.
pub fn warn_withheld_intake_failed(error: &str) {
    eprintln!("{}", withheld_intake_failed_warning_text(mode(), error));
}

/// Warns, when dropped, of each withheld recipe a command's lifts through its client owed the
/// remote's digest intake and could not send ([`RemoteClient::intake_failures`]), so every exit of
/// the command, an error's included, reports them.
pub struct IntakeWarnings(pub Option<forklift_core::util::remote_utils::RemoteClient>);

impl Drop for IntakeWarnings {
    fn drop(&mut self) {
        for why in self.0.iter().flat_map(|client| client.intake_failures()) {
            warn_withheld_intake_failed(&why);
        }
    }
}

/// The pure half of [`warn_withheld_intake_failed`], asserted in both modes without capturing stderr.
fn withheld_intake_failed_warning_text(mode: OutputMode, error: &str) -> String {
    match mode {
        OutputMode::Human => format!(
            "Warning: the remote's host could not be given a withheld recipe it lacks. {} {}",
            forklift_core::error::sanitize_lines(error),
            WITHHELD_INTAKE_FAILED_NEXT_STEP
        ),
        OutputMode::Json => warning_envelope(
            CODE_WITHHELD_INTAKE_FAILED,
            error,
            WITHHELD_INTAKE_FAILED_NEXT_STEP,
            None,
        ),
    }
}

/// The `--json` warning code for a remote head that a lift landed, or a lower or clone was
/// served, but that could not be added to the held-heads record.
pub const CODE_HELD_HEAD_UNRECORDED: &str = "held_head_unrecorded";

/// What to do about [`CODE_HELD_HEAD_UNRECORDED`]. The record only nominates heads for a later
/// prune to ask the remote about, so the command's own work stands.
pub const HELD_HEAD_UNRECORDED_NEXT_STEP: &str = "Resolve the reported cause; a held-heads record that does not parse can be removed, and the \
     next lift, lower or clone starts a new one. The command's own work is unaffected.";

/// Surface a remote head left out of the held-heads record, on the stderr side-channel the other
/// warnings use: the command succeeded, and the exit code stays its own.
pub fn warn_held_head_unrecorded(error: &str) {
    eprintln!("{}", held_head_unrecorded_warning_text(mode(), error));
}

/// The pure half of [`warn_held_head_unrecorded`], asserted in both modes without capturing stderr.
fn held_head_unrecorded_warning_text(mode: OutputMode, error: &str) -> String {
    match mode {
        OutputMode::Human => format!(
            "Warning: the remote head was not recorded for a later prune. {} {}",
            forklift_core::error::sanitize_lines(error),
            HELD_HEAD_UNRECORDED_NEXT_STEP
        ),
        OutputMode::Json => {
            warning_envelope(CODE_HELD_HEAD_UNRECORDED, error, HELD_HEAD_UNRECORDED_NEXT_STEP, None)
        }
    }
}

/// The `--json` warning code for a lower or clone that could not apply the redactions its remote
/// reports applied, or delete their copies, including a lower that applied them and then failed.
pub const CODE_REDACTIONS_UNSETTLED: &str = "redactions_unsettled";

/// What to do about [`CODE_REDACTIONS_UNSETTLED`].
pub const REDACTIONS_UNSETTLED_NEXT_STEP: &str = "Run \"forklift redact apply\" once any cause named is resolved: it applies what the remote reports \
     applied and deletes the copies. The warning leaves the command's own outcome as it was.";

/// Surface a lower or clone that could not settle its remote's applied redactions, on the stderr
/// side-channel the other warnings use: the exit code stays the command's own.
pub fn warn_redactions_unsettled(error: &str) {
    eprintln!("{}", redactions_unsettled_warning_text(mode(), error));
}

/// The pure half of [`warn_redactions_unsettled`], asserted in both modes without capturing stderr.
fn redactions_unsettled_warning_text(mode: OutputMode, error: &str) -> String {
    // The cause may be a coded refusal, such as a damaged record of applied redactions.
    let error = forklift_core::error::rendered_frames(error);
    match mode {
        OutputMode::Human => format!(
            "Warning: {} {}",
            forklift_core::error::sanitize_lines(&error),
            REDACTIONS_UNSETTLED_NEXT_STEP
        ),
        OutputMode::Json => warning_envelope(
            CODE_REDACTIONS_UNSETTLED,
            &error,
            REDACTIONS_UNSETTLED_NEXT_STEP,
            None,
        ),
    }
}

/// The `--json` warning code for a pallet whose recorded heads the remote did not answer about.
pub const CODE_HOLDS_UNANSWERED: &str = "holds_unanswered";

/// Name a pallet whose holds check failed, on the stderr side-channel the other warnings use: the
/// prune freed only what the remote's current heads allow, and its exit code stays its own.
pub fn warn_holds_unanswered(pallet: &str, error: &str) {
    eprintln!("{}", holds_unanswered_warning_text(mode(), pallet, error));
}

/// The pure half of [`warn_holds_unanswered`], asserted in both modes without capturing stderr.
fn holds_unanswered_warning_text(mode: OutputMode, pallet: &str, error: &str) -> String {
    let next_step = "History only the unconfirmed heads reach was kept. Lowering that pallet (shift to \
        it first) lets a later run free what the remote's current head reaches; if the remote was busy \
        or out of time, running the command again may free more.";
    match mode {
        OutputMode::Human => format!(
            "Warning: recorded heads of pallet \"{}\" were not confirmed by the remote. {} {}",
            forklift_core::error::sanitize(pallet),
            forklift_core::error::sanitize_lines(error),
            next_step
        ),
        OutputMode::Json => warning_envelope(
            CODE_HOLDS_UNANSWERED,
            error,
            next_step,
            Some(&serde_json::json!({ "pallet": pallet })),
        ),
    }
}

/// The warning code of [`warn_pallets_unvouched`].
pub const CODE_PALLETS_UNVOUCHED: &str = "pallets_unvouched";

/// Name the local pallets a trust anchor just taken from a remote does not vouch for (`lower` at
/// first contact, `office accept-regenesis`), on the stderr side-channel the other warnings use:
/// the command succeeded, and the exit code stays its own.
pub fn warn_pallets_unvouched(pallets: &[String]) {
    if !pallets.is_empty() {
        eprintln!("{}", pallets_unvouched_warning_text(mode(), pallets));
    }
}

/// The pure half of [`warn_pallets_unvouched`], asserted in both modes without capturing stderr.
fn pallets_unvouched_warning_text(mode: OutputMode, pallets: &[String]) -> String {
    let names: Vec<String> = pallets
        .iter()
        .map(|pallet| format!("\"{}\"", forklift_core::error::sanitize(pallet)))
        .collect();
    let message = format!(
        "The trust anchor this warehouse now holds does not vouch for the history of pallet(s) {}, \
        or it could not be read to judge it. Each stays as it is, but taking its history into \
        another pallet is refused, and \"forklift audit\" names why.",
        names.join(", ")
    );
    let next_step = "As an enrolled signer, re-stack the work onto a pallet the anchor vouches for \
        (\"forklift pick\"), or delete the pallet (\"forklift pallet delete <name>\", which \
        needs --force when no other pallet holds that work).";

    match mode {
        OutputMode::Human => format!("Warning: {} {}", message, next_step),
        OutputMode::Json => warning_envelope(
            CODE_PALLETS_UNVOUCHED,
            &message,
            next_step,
            Some(&serde_json::json!({ "pallets": pallets })),
        ),
    }
}

/// The warning code of [`warn_meta_unvouched`].
pub const CODE_META_UNVOUCHED: &str = "meta_unvouched";

/// Name the local meta pallets a trust anchor just taken from a remote on first contact does not
/// vouch for: metadata recorded here before the remote enrolled, outside the anchor's boundary.
/// On the stderr side-channel, as [`warn_pallets_unvouched`]; the exit code stays the command's.
pub fn warn_meta_unvouched(pallets: &[String]) {
    if !pallets.is_empty() {
        eprintln!("{}", meta_unvouched_warning_text(mode(), pallets));
    }
}

/// The pure half of [`warn_meta_unvouched`], asserted in both modes without capturing stderr.
fn meta_unvouched_warning_text(mode: OutputMode, pallets: &[String]) -> String {
    let names: Vec<String> = pallets
        .iter()
        .map(|pallet| format!("\"{}\"", forklift_core::error::sanitize(pallet)))
        .collect();
    let message = format!(
        "The trust anchor this warehouse now holds does not vouch for the metadata recorded here \
        before the remote established trust, in {}, or it could not be read to judge it. It stays \
        as it is, but a lift of it is refused: under trust, every new meta parcel is signed.",
        names.join(", ")
    );
    let next_step = "Re-signing metadata recorded before trust is not supported yet.";

    match mode {
        OutputMode::Human => format!("Warning: {} {}", message, next_step),
        OutputMode::Json => warning_envelope(
            CODE_META_UNVOUCHED,
            &message,
            next_step,
            Some(&serde_json::json!({ "pallets": pallets })),
        ),
    }
}

/// Announce a trust anchor adopted on first contact (`lower`, `clone`). Adoption is never
/// silent: this names the adopted value, so a reader can check it out of band, and under `--json`
/// it is a warning document on stderr whose `details` carry the value — the command's own result
/// stays the one document on stdout.
pub fn warn_trust_adopted(details: &trust_utils::TrustDetails) {
    eprintln!("{}", trust_adopted_warning_text(mode(), details));
}

/// The pure half of [`warn_trust_adopted`], split out like [`standing_taint_warning_text`] so a
/// test can assert both modes without capturing stderr.
fn trust_adopted_warning_text(mode: OutputMode, details: &trust_utils::TrustDetails) -> String {
    // Both values come from the remote (or its URL): stripped of control characters, so a
    // hostile genesis cannot rewrite the terminal line a human is asked to verify.
    let genesis = forklift_core::error::sanitize(details.current.as_deref().unwrap_or_default());
    let subject = forklift_core::error::sanitize(&details.subject);
    let message =
        format!("FIRST CONTACT with {}: adopted its trust anchor, genesis {}.", subject, genesis);
    let next_step = format!(
        "Verify that genesis out of band. To check it before anything is fetched, pass \
         --expect {} to clone or lower.",
        genesis
    );

    match mode {
        OutputMode::Human => format!("Warning: {} {}", message, next_step),
        OutputMode::Json => warning_envelope(
            trust_utils::WARNING_TRUST_ADOPTED,
            &message,
            &next_step,
            Some(&details.to_value()),
        ),
    }
}

/// The one `--json` warning envelope, shared by every stderr warning so the shape a consumer
/// parses (`lonic_json`, `tool`, `warning`, `message`, `next_step`, and `details` for the codes
/// that define one) is defined once — including the hand-built fallback for the serializer
/// failure that cannot actually happen here.
fn warning_envelope(
    code: &str,
    message: &str,
    next_step: &str,
    details: Option<&serde_json::Value>,
) -> String {
    // A struct, not `json!`: serde_json's `Map` sorts keys, and the header leads.
    #[derive(Serialize)]
    struct Warning<'a> {
        lonic_json: u32,
        tool: &'static str,
        warning: &'a str,
        message: &'a str,
        next_step: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        details: Option<&'a serde_json::Value>,
    }

    let envelope =
        Warning { lonic_json: LONIC_JSON, tool: TOOL, warning: code, message, next_step, details };

    serde_json::to_string(&envelope).unwrap_or_else(|_| {
        format!("{{\"lonic_json\":{},\"tool\":\"{}\",\"warning\":\"{}\"}}", LONIC_JSON, TOOL, code)
    })
}

/// Print a progress or prose line in human mode; do nothing under `--json` (progress
/// is not part of the result document). Use for status chatter, never for the result.
#[macro_export]
macro_rules! human {
    ($($arg:tt)*) => {
        if !$crate::output::is_json() {
            println!($($arg)*);
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A head-built error is held to the refusal constructors' rule: its message may not carry its
    /// next step, which human mode prints on a line of its own. Revert: drop the check → red.
    #[test]
    #[cfg(debug_assertions)]
    fn a_head_error_whose_message_restates_its_step_is_refused() {
        let restated = || {
            ForkliftError::new(
                ErrorCode::Behind,
                "Behind. Run \"forklift shift main\".",
                "forklift shift main",
            )
        };
        assert!(std::panic::catch_unwind(restated).is_err());

        let error = ForkliftError::new(ErrorCode::Behind, "Behind.", "forklift shift main");
        assert_eq!(error.next_step.as_deref(), Some("forklift shift main"));
    }

    /// A blank step is no recovery: `--json` leaves `next_step` out, as for an error with none.
    #[test]
    fn a_blank_next_step_is_no_next_step() {
        let refusal =
            CoreError::refusal(forklift_core::error::RefusalCode::OutOfScope, "It failed.", " ");
        assert_eq!(ForkliftError::from(refusal).next_step, None);

        let refusal = CoreError::refusal(
            forklift_core::error::RefusalCode::OutOfScope,
            "It failed.",
            "forklift lower",
        );
        assert_eq!(ForkliftError::from(refusal).next_step.as_deref(), Some("forklift lower"));

        assert_eq!(ForkliftError::new(ErrorCode::Generic, "It failed.", " ").next_step, None);
        assert_eq!(
            ForkliftError::new(ErrorCode::Generic, "It failed.", "forklift lower")
                .next_step
                .as_deref(),
            Some("forklift lower")
        );
    }

    /// Each closure reason gets its own sentence, and the JSON value names it the same way the
    /// docs do. Revert: word both reasons alike → the two lines compare equal.
    #[test]
    fn a_closed_batch_lane_says_why_it_closed() {
        let degraded = batch_lane_line(BatchLaneClosure::Degraded);
        let absent = batch_lane_line(BatchLaneClosure::EndpointAbsent);
        let out_of_time = batch_lane_line(BatchLaneClosure::OutOfTime);

        assert!(degraded.contains("slow to start a batch download"), "{}", degraded);
        assert!(absent.contains("does not serve batch downloads"), "{}", absent);
        assert!(out_of_time.contains("ran out of time for a batch download"), "{}", out_of_time);
        assert!(degraded.contains("one object at a time") && absent.contains("one at a time"));
        assert!(out_of_time.contains("one object at a time"));

        assert_eq!(serde_json::to_value(BatchLaneClosure::Degraded).unwrap(), "degraded");
        assert_eq!(
            serde_json::to_value(BatchLaneClosure::EndpointAbsent).unwrap(),
            "endpoint_absent"
        );
        assert_eq!(serde_json::to_value(BatchLaneClosure::OutOfTime).unwrap(), "out_of_time");
    }

    #[test]
    fn a_result_serializes_in_key_order_or_fails_as_a_generic_error() {
        // A HashMap's own order is random per process; `data` must not inherit it.
        let map: std::collections::HashMap<String, u32> =
            (0..64).map(|i| (format!("k{:02}", i), i)).collect();
        let value = data_value(&map).ok().expect("a string-keyed map serializes");
        let text = serde_json::to_string(&value).unwrap();
        let keys: Vec<&str> =
            text.match_indices("\"k").map(|(at, _)| &text[at + 1..at + 4]).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys.len(), 64);
        assert_eq!(keys, sorted);

        // A map whose keys are not strings cannot be a JSON object: a failure, not `ok: true`.
        let unserializable: std::collections::HashMap<(u8, u8), u8> =
            [((1, 2), 3)].into_iter().collect();
        let error = data_value(&unserializable).expect_err("a non-string key cannot serialize");
        assert_eq!(error.code.as_str(), "error");
        assert_eq!(error.code.exit_code(), 1);
    }

    #[test]
    fn a_typed_refusal_classifies_and_keeps_the_next_step() {
        // A refusal produced typed (a newly-typed command path) classifies straight from the type.
        let error: ForkliftError = scope_utils::out_of_scope_refusal("src/web").into();

        assert_eq!(error.code.as_str(), scope_utils::CODE_OUT_OF_SCOPE);
        assert_eq!(error.code.exit_code(), 7);
        assert!(!error.message.contains('\u{1f}'));
        assert!(error.next_step.is_some());
    }

    #[test]
    fn a_refusal_that_crossed_a_string_segment_classifies_identically() {
        // The bridge shim: a refusal reframed to a String (as a still-String core walker returns
        // it) must classify the same as one that stayed typed — same code, exit and next step, and
        // the raw `\u{1f}` frame never leaks.
        let framed: String = scope_utils::out_of_scope_refusal("src/web").into();
        assert!(framed.contains('\u{1f}'), "the shim string is a sentinel frame");

        let error: ForkliftError = framed.into();
        assert_eq!(error.code.as_str(), scope_utils::CODE_OUT_OF_SCOPE);
        assert_eq!(error.code.exit_code(), 7);
        assert_eq!(
            error.next_step.as_deref(),
            Some(
                "Widen the bay's scope to include the path, or run the command in a full workspace."
            )
        );
        assert!(
            !error.message.contains('\u{1f}'),
            "the raw frame must never leak into the message"
        );
    }

    #[test]
    fn an_unrecognized_framed_code_degrades_generically_without_leaking_the_frame() {
        // A frame whose code this build has never heard of — as if a newer `forklift-core`
        // introduced a code this CLI predates. It must not leak the raw frame; it degrades to a
        // generic error carrying the human message and, folded in, the recovery step (no invented
        // code, but no lost guidance either — this is exactly the forward-compat case).
        let frame = format!(
            "{}some_future_code{}a human explanation{}do this",
            forklift_core::error::REFUSAL_PREFIX,
            forklift_core::error::REFUSAL_FIELD_SEPARATOR,
            forklift_core::error::REFUSAL_FIELD_SEPARATOR,
        );

        let error: ForkliftError = frame.into();

        assert_eq!(error.code.as_str(), "error"); // ErrorCode::Generic
        assert_eq!(error.message, "a human explanation (Next step: do this)");
        assert!(
            !error.message.contains('\u{1f}'),
            "the raw frame must never leak into the message"
        );
    }

    #[test]
    fn a_plain_string_is_a_generic_error_with_no_next_step() {
        let error: ForkliftError = "something ordinary went wrong".to_string().into();

        assert_eq!(error.code.as_str(), "error");
        assert_eq!(error.message, "something ordinary went wrong");
        assert!(error.next_step.is_none());
    }

    /// The sentinel frame byte (`\u{1f}`) must never reach a user — not in the human message and
    /// not in the next step — for any refusal code, even when the interpolated text (a path off
    /// disk) carries the byte itself. Rendered through the full boundary (`CoreError` → the framed
    /// String shim → `ForkliftError`), the message and next step stay clean.
    #[test]
    fn no_refusal_ever_renders_the_sentinel_frame_byte() {
        for &code in RefusalCode::all() {
            // Hostile interpolated text, carried across a String segment (the shim), then classified.
            let framed: String = CoreError::refusal(code, "a\u{1f}path", "a\u{1f}step").into();
            let error: ForkliftError = framed.into();

            assert!(!error.message.contains('\u{1f}'), "message leaks the frame for {:?}", code);
            assert!(
                !error.next_step.as_deref().unwrap_or_default().contains('\u{1f}'),
                "next_step leaks the frame for {:?}",
                code,
            );
        }
    }

    /// Every refusal code maps to the exit code the machine-interface contract (§7.8,
    /// `docs/MACHINE_INTERFACE.md`) pins — the table, asserted. This is the compatibility proof for
    /// the taxonomy: a mis-wired `from_refusal` arm or a changed exit number fails here.
    #[test]
    fn every_refusal_code_maps_to_its_contract_exit_code() {
        let table = [
            (RefusalCode::OutOfScope, "out_of_scope", 7),
            (RefusalCode::ScopePathTypeChanged, "scope_path_type_changed", 8),
            (RefusalCode::SparseWorkspace, "sparse_workspace", 9),
            (RefusalCode::OutOfScopeConflict, "out_of_scope_conflict", 10),
            (RefusalCode::NonOriginRemote, "non_origin_remote", 11),
            (RefusalCode::NarrowUnclean, "narrow_unclean", 12),
            (RefusalCode::ScopePruneBlocked, "scope_prune_blocked", 13),
            (RefusalCode::ChunkedTransportUnsupported, "chunked_transport_unsupported", 14),
            (RefusalCode::OversizedTransportUnsupported, "oversized_transport_unsupported", 15),
            (RefusalCode::CommitPaginationUnsupported, "commit_pagination_unsupported", 16),
            (RefusalCode::QueryPredicateInvalid, "query_predicate_invalid", 18),
            (RefusalCode::IncompleteLoad, "incomplete_load", 20),
            (RefusalCode::DurabilityTaint, "durability_taint", 21),
            (RefusalCode::TrustChanged, "trust_changed", 22),
            (RefusalCode::RemoteProtocolViolation, "remote_protocol_violation", 23),
            (RefusalCode::MetaConflict, "meta_conflict", 24),
            (RefusalCode::StagedContentMissing, "staged_content_missing", 25),
            (RefusalCode::Diverged, "diverged", 5),
            (RefusalCode::Behind, "behind", 26),
            (RefusalCode::TargetNotCovered, "target_not_covered", 27),
            (RefusalCode::RemoteAhead, "remote_ahead", 28),
            (RefusalCode::PalletNotFound, "pallet_not_found", 29),
            (RefusalCode::CloneIncomplete, "clone_incomplete", 30),
            (RefusalCode::OnlyPrefixNotFound, "only_prefix_not_found", 31),
            (RefusalCode::StagedUploadDiscarded, "staged_upload_discarded", 32),
            (RefusalCode::MirrorIncomplete, "mirror_incomplete", 33),
            (RefusalCode::HistoryUnverified, "history_unverified", 34),
            (RefusalCode::NotAWarehouse, "not_a_warehouse", 3),
            (RefusalCode::PalletDeletedOnRemote, "pallet_deleted_on_remote", 35),
            (RefusalCode::CacheMiss, "cache_miss", 36),
            (RefusalCode::OriginMovePending, "origin_move_pending", 37),
            (RefusalCode::OriginMoveIncomplete, "origin_move_incomplete", 38),
            (RefusalCode::ConfirmationRequired, "confirmation_required", 39),
            (RefusalCode::WarehouseFormatOlder, "warehouse_format_older", 40),
            (RefusalCode::WarehouseFormatNewer, "warehouse_format_newer", 41),
            (RefusalCode::WarehouseUpgradeIncomplete, "warehouse_upgrade_incomplete", 42),
            (RefusalCode::WarehouseUpgradeRunning, "warehouse_upgrade_running", 43),
            (RefusalCode::WarehouseLeaseMissing, "warehouse_lease_missing", 44),
            (RefusalCode::WarehouseInUse, "warehouse_in_use", 45),
            (RefusalCode::HeadNotMaterializable, "head_not_materializable", 46),
            (RefusalCode::Conflict, "conflict", 4),
            (RefusalCode::MergeConflicts, "merge_conflicts", 47),
            (RefusalCode::RedactionBlocked, "redaction_blocked", 48),
            (RefusalCode::ContentRedacted, "content_redacted", 49),
            (RefusalCode::HeadNamesContent, "head_names_content", 50),
            (RefusalCode::ContentWithheld, "content_withheld", 51),
            (RefusalCode::RemoteHistoryIncomplete, "remote_history_incomplete", 52),
            (RefusalCode::RefDamaged, "ref_damaged", 53),
            (RefusalCode::FetchScopeDamaged, "fetch_scope_damaged", 54),
            (RefusalCode::TombstonesDamaged, "tombstones_damaged", 55),
            (RefusalCode::WithheldDamaged, "withheld_damaged", 56),
            (RefusalCode::ObjectUnreadable, "object_unreadable", 57),
            (RefusalCode::ObjectsLost, "objects_lost", 58),
            (RefusalCode::SealedDamaged, "sealed_damaged", 59),
            (RefusalCode::UnavailableDamaged, "unavailable_damaged", 60),
            (RefusalCode::OriginDamaged, "origin_damaged", 61),
            (RefusalCode::FetchScopeStray, "fetch_scope_stray", 62),
            (RefusalCode::ObjectKindMismatch, "object_kind_mismatch", 63),
            (RefusalCode::BayPositionDamaged, "bay_position_damaged", 64),
            (RefusalCode::ConfigDamaged, "config_damaged", 65),
            (RefusalCode::InventoryDamaged, "inventory_damaged", 66),
            (RefusalCode::CheckoutScopeDamaged, "checkout_scope_damaged", 67),
            (RefusalCode::MergeStateDamaged, "merge_state_damaged", 68),
            (RefusalCode::TrustDamaged, "trust_damaged", 69),
            (RefusalCode::SignatureDamaged, "signature_damaged", 70),
            (RefusalCode::SignatureMissing, "signature_missing", 71),
            (RefusalCode::UndoUnfinished, "undo_unfinished", 72),
            (RefusalCode::ResetUnvouchedHead, "reset_unvouched_head", 73),
            (RefusalCode::RedactionsAppliedDamaged, "redactions_applied_damaged", 74),
            (RefusalCode::WarehouseLocked, "warehouse_locked", 6),
            (RefusalCode::StoreLocked, "store_locked", 6),
            (RefusalCode::ServeLocked, "serve_locked", 6),
        ];

        // The table covers every code, so a new one cannot ship without its row.
        assert_eq!(table.len(), RefusalCode::all().len(), "a refusal code has no row in the table");

        for (code, code_str, exit) in table {
            let mapped = ErrorCode::from_refusal(code);
            assert_eq!(mapped.as_str(), code_str, "code string for {:?}", code);
            assert_eq!(mapped.exit_code(), exit, "exit code for {:?}", code);
            // The core code string and the head's code string are the same contract.
            assert_eq!(code.as_str(), code_str, "core/head code strings agree for {:?}", code);
        }
    }

    /// The head-only `empty_history` sentinel (never routed through `forklift-core`) classifies
    /// to its own code, exit 19, and carries no next step.
    #[test]
    fn an_empty_history_sentinel_classifies_with_no_next_step() {
        let error: ForkliftError = empty_history("nothing stacked yet").into();

        assert_eq!(error.code.as_str(), "empty_history");
        assert_eq!(error.code.exit_code(), 19);
        assert_eq!(error.message, "nothing stacked yet");
        assert!(error.next_step.is_none());
    }

    /// The standing-taint warning (`commands::maintenance::run_if_due`'s surfacing of a taint
    /// left behind by a failed auto-maintenance `compact`) in both output modes: `Human` prose
    /// names the marker and the `forklift heal` remedy; `Json` carries the same information as a
    /// self-describing object (`lonic_json`/`tool`/`warning`/`message`/`next_step`) rather than prose
    /// a machine consumer would have to parse. Both must always name the remedy — the whole point
    /// of this warning existing is that a consumer (human or agent) knows what to do next.
    #[test]
    fn the_standing_taint_warning_names_the_code_and_the_heal_remedy_in_both_modes() {
        let gate_message = "a durability taint is standing under \"/warehouse/.forklift\"; \
            existence cannot be trusted here until it is healed.";

        let human = standing_taint_warning_text(OutputMode::Human, gate_message);
        assert!(human.contains(gate_message), "human text: {}", human);
        assert!(human.contains("forklift heal"), "human text: {}", human);

        let json_text = standing_taint_warning_text(OutputMode::Json, gate_message);
        let value: serde_json::Value = serde_json::from_str(&json_text)
            .unwrap_or_else(|e| panic!("json warning is not valid JSON ({}): {}", e, json_text));
        assert_eq!(value["lonic_json"], 1);
        assert_eq!(value["tool"], "forklift");
        assert_eq!(value["warning"], heal_utils::CODE_DURABILITY_TAINT);
        assert_eq!(value["message"], gate_message);
        assert!(
            value["next_step"].as_str().unwrap().contains("forklift heal"),
            "next_step: {}",
            value["next_step"]
        );
    }

    #[test]
    fn the_holds_unanswered_warning_names_the_pallet_and_the_cause_in_both_modes() {
        let error = "The remote answered 404 Not Found";

        let human = holds_unanswered_warning_text(OutputMode::Human, "main", error);
        assert!(human.contains(error) && human.contains("\"main\""), "human text: {}", human);

        let value: serde_json::Value =
            serde_json::from_str(&holds_unanswered_warning_text(OutputMode::Json, "main", error))
                .unwrap();
        assert_eq!(value["warning"], "holds_unanswered");
        assert_eq!(value["message"], error);
        assert_eq!(value["details"]["pallet"], "main");
    }

    #[test]
    fn the_held_head_unrecorded_warning_carries_the_cause_in_both_modes() {
        let error = "Error while reading \"/warehouse/.forklift/held-heads\": permission denied";

        let human = held_head_unrecorded_warning_text(OutputMode::Human, error);
        assert!(human.contains(error), "the human line must carry the cause: {}", human);
        assert!(human.contains("not recorded for a later prune"), "human text: {}", human);

        let value: serde_json::Value =
            serde_json::from_str(&held_head_unrecorded_warning_text(OutputMode::Json, error))
                .unwrap();
        assert_eq!(value["warning"], "held_head_unrecorded");
        assert_eq!(value["message"], error);
        assert!(
            value["next_step"].as_str().unwrap().contains("unaffected"),
            "next_step: {}",
            value["next_step"]
        );
    }

    #[test]
    fn the_withheld_intake_failed_warning_carries_the_cause_in_both_modes() {
        let error =
            "The remote refused the withheld recipe 1f2e: 422 The bytes do not hash to 1f2e.";

        let human = withheld_intake_failed_warning_text(OutputMode::Human, error);
        assert!(human.contains(error), "the human line must carry the cause: {}", human);
        assert!(human.contains("next lift that carries new history"), "human text: {}", human);

        let value: serde_json::Value =
            serde_json::from_str(&withheld_intake_failed_warning_text(OutputMode::Json, error))
                .unwrap();
        assert_eq!(value["warning"], "withheld_intake_failed");
        assert_eq!(value["message"], error);
        assert!(
            value["next_step"].as_str().unwrap().contains("next lift that carries new history"),
            "next_step: {}",
            value["next_step"]
        );
    }

    #[test]
    fn the_redactions_unsettled_warning_carries_the_cause_and_names_redact_apply_in_both_modes() {
        let error =
            "The record of applied redactions \"/w/.forklift/redactions-applied\" is of version 2.";

        let human = redactions_unsettled_warning_text(OutputMode::Human, error);
        assert!(
            human.contains(error) && human.contains("forklift redact apply"),
            "human text: {}",
            human
        );

        let value: serde_json::Value =
            serde_json::from_str(&redactions_unsettled_warning_text(OutputMode::Json, error))
                .unwrap();
        assert_eq!(value["warning"], "redactions_unsettled");
        assert_eq!(value["message"], error);
        assert!(
            value["next_step"].as_str().unwrap().contains("forklift redact apply"),
            "next_step: {}",
            value["next_step"]
        );

        // A coded cause is told in words, with its own way out, in both modes.
        let damaged = String::from(CoreError::refusal(
            RefusalCode::RedactionsAppliedDamaged,
            "The record does not parse.",
            "forklift heal",
        ));
        let told = "Not applied here: The record does not parse. (Next step: forklift heal)";
        for mode in [OutputMode::Human, OutputMode::Json] {
            let text =
                redactions_unsettled_warning_text(mode, &format!("Not applied here: {}", damaged));
            assert!(text.contains(told), "{}", text);
        }
    }

    /// The sibling of the test above, for the second warning on the same channel. The `Human` arm
    /// has no other coverage anywhere — `cli.rs` exercises `--json` end-to-end — so without this
    /// a change that dropped the cause from the human line would ship green.
    #[test]
    fn the_maintenance_unavailable_warning_carries_the_cause_in_both_modes() {
        let error = "Configuration file \"/warehouse/.forklift/config/warehouse.toml\" is not \
            valid: \"maintenance.loose\" must be a string, not integer.";

        let human = maintenance_unavailable_warning_text(OutputMode::Human, error);
        assert!(human.contains(error), "the human line must carry the cause: {}", human);
        assert!(human.contains(MAINTENANCE_UNAVAILABLE_NEXT_STEP), "human text: {}", human);

        // The two assertions above compare the text against its own
        // constant, so they hold for *any* wording — including one that reads as nonsense to the
        // reader this arm exists for. One mechanical part of "it reads correctly in both modes"
        // can be pinned: the shared text is printed verbatim to a human, so it may not direct
        // them to a `--json` envelope field they have no way to see. An earlier wording said
        // "resolve what the message names"; `message` is a field name, not anything on screen.
        //
        let json_text = maintenance_unavailable_warning_text(OutputMode::Json, error);
        let value: serde_json::Value = serde_json::from_str(&json_text)
            .unwrap_or_else(|e| panic!("json warning is not valid JSON ({}): {}", e, json_text));
        assert_eq!(value["lonic_json"], 1);
        assert_eq!(value["tool"], "forklift");
        assert_eq!(value["warning"], CODE_MAINTENANCE_UNAVAILABLE);
        assert_eq!(value["message"], error);
        assert_eq!(value["next_step"], MAINTENANCE_UNAVAILABLE_NEXT_STEP);

        // The rule is "no field a human cannot see on screen", matched ignoring case and with
        // `_` also read as a space ("next step"). The fields are taken from the envelope this
        // warning actually emits, not listed by hand, so a field added later is covered without
        // anyone remembering to add it here. `message` is covered although it is an ordinary
        // word, because the human line never labels its message — "Message" at the start of a
        // sentence is the same mistake as "message". `warning` alone is exempt: the human line
        // starts "Warning:", so "this warning repeats" points at something visible.
        let lowered = MAINTENANCE_UNAVAILABLE_NEXT_STEP.to_lowercase();
        let fields: Vec<&String> =
            value.as_object().unwrap().keys().filter(|field| field.as_str() != "warning").collect();
        assert!(fields.len() >= 3, "the envelope's fields must be in scope: {fields:?}");

        for field in fields {
            for spelling in [field.clone(), field.replace('_', " ")] {
                assert!(
                    !lowered.contains(&spelling),
                    "the next step is printed to humans too, so it must not name the envelope \
                     field {spelling:?}: {}",
                    MAINTENANCE_UNAVAILABLE_NEXT_STEP
                );
            }
        }

        // `docs/MACHINE_INTERFACE.md` promises a consumer exactly these five fields on every
        // stderr warning. Asserted against a literal list, not against the other warning's key
        // set — both are built by `warning_envelope`, so comparing them to each other would be
        // true however that helper changed, and would pin nothing at all.
        let expected = ["lonic_json", "message", "next_step", "tool", "warning"];

        for text in
            [json_text, standing_taint_warning_text(OutputMode::Json, "a taint is standing.")]
        {
            let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
            let mut fields: Vec<&str> =
                parsed.as_object().unwrap().keys().map(String::as_str).collect();
            fields.sort();
            assert_eq!(fields, expected, "documented warning shape changed: {text}");
        }
    }

    #[test]
    fn the_trust_adopted_warning_names_the_genesis_in_both_modes() {
        let details = trust_utils::first_contact("http://remote", "abc123");

        let human = trust_adopted_warning_text(OutputMode::Human, &details);
        assert!(human.starts_with("Warning: FIRST CONTACT with http://remote"), "{}", human);
        assert!(human.contains("--expect abc123"), "the pin must be copyable: {}", human);

        let hostile = trust_utils::first_contact("http://remote", "abc\u{1b}]0;spoof\u{7}\ndef");
        let human = trust_adopted_warning_text(OutputMode::Human, &hostile);
        assert!(
            !human.chars().any(char::is_control),
            "a remote value reached the terminal raw: {:?}",
            human
        );

        // The five fields every warning carries, plus `details` for this code — a literal, so a
        // renamed key goes red.
        let json = trust_adopted_warning_text(OutputMode::Json, &details);
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let mut fields: Vec<&str> =
            parsed.as_object().unwrap().keys().map(String::as_str).collect();
        fields.sort();
        assert_eq!(
            fields,
            ["details", "lonic_json", "message", "next_step", "tool", "warning"],
            "{json}"
        );
        assert_eq!(parsed["warning"], "trust_adopted");
        assert_eq!(
            parsed["details"],
            serde_json::json!({
                "subject": "http://remote", "current": "abc123", "what_changed": "first_contact",
            })
        );
    }

    #[test]
    fn the_pallets_unvouched_warning_names_every_pallet_in_both_modes() {
        let pallets = vec!["feature".to_string(), "spike\u{1b}]0;x\u{7}".to_string()];

        let human = pallets_unvouched_warning_text(OutputMode::Human, &pallets);
        assert!(human.starts_with("Warning: "), "{}", human);
        assert!(human.contains("\"feature\""), "{}", human);
        assert!(
            !human.chars().any(char::is_control),
            "a pallet name reached the terminal raw: {:?}",
            human
        );

        let json = pallets_unvouched_warning_text(OutputMode::Json, &pallets);
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let mut fields: Vec<&str> =
            parsed.as_object().unwrap().keys().map(String::as_str).collect();
        fields.sort();
        assert_eq!(
            fields,
            ["details", "lonic_json", "message", "next_step", "tool", "warning"],
            "{json}"
        );
        assert_eq!(parsed["warning"], "pallets_unvouched");
        assert_eq!(parsed["details"], serde_json::json!({ "pallets": pallets }));
    }

    #[test]
    fn the_meta_unvouched_warning_names_every_meta_pallet_in_both_modes() {
        let pallets = vec!["@haul".to_string(), "@tags\u{1b}]0;x\u{7}".to_string()];

        let human = meta_unvouched_warning_text(OutputMode::Human, &pallets);
        assert!(human.starts_with("Warning: "), "{}", human);
        assert!(human.contains("\"@haul\""), "{}", human);
        assert!(!human.contains("pallet delete"), "a meta pallet is never deleted: {}", human);
        assert!(
            !human.chars().any(char::is_control),
            "a pallet name reached the terminal raw: {:?}",
            human
        );

        let json = meta_unvouched_warning_text(OutputMode::Json, &pallets);
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["warning"], "meta_unvouched");
        assert_eq!(parsed["details"], serde_json::json!({ "pallets": pallets }));
    }
}
