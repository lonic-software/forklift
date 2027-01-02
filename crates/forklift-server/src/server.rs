//! The HTTP surface of the server head: one handler per protocol endpoint.
//!
//! Every handler does its filesystem work inside `spawn_blocking` (the storage code is
//! synchronous by design) under the resolved warehouse's storage-root scope. Nothing here
//! serializes requests: the mutations with ordering requirements — a ref update and the one-way
//! door of trust establishment — each commit through core's compare-and-set, which checks under
//! the warehouse's ref lock that what the decision read still stands, and refuses otherwise.
//!
//! Two serving modes share every handler: `--root` serves a single warehouse at
//! `/v1/…`, `--warehouses` serves each subdirectory of a base folder at
//! `/warehouses/{id}/v1/…` (the id travels inside `remote.url`, so clients need
//! nothing new). Warehouse creation is explicit: `PUT /warehouses/{id}` on a
//! token-protected multi-warehouse server (never a side effect of a lift).

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, MethodRouter, on};
use axum::{Extension, Json, RequestExt, Router};
use forklift_core::globals::{FOLDER_NAME_FORKLIFT_ROOT, StorageRootScope};
use forklift_core::model::hooks::{
    AdmissionHookRequest, AdmissionHookResponse, AuthenticationHookRequest,
    AuthenticationHookResponse, EVENT_KEY_REVOKED, EVENT_PALLET_DELETED, EVENT_PALLET_UPDATED,
    EVENT_TRUST_ESTABLISHED, EVENT_TRUST_RESET, EVENT_WAREHOUSE_CREATED, HookEvent,
    ResolutionHookRequest, ResolutionHookResponse,
};
use forklift_core::model::remote::{
    BATCH_BYTE_BUDGET, BATCH_CUT_BUDGET, BATCH_HEADER, ErrorResponse, HoldAnswer, HoldsRequest,
    HoldsResponse, IntactObjectsRequest, IntactObjectsResponse, MAX_INTACT_BATCH,
    MAX_MISSING_BATCH, MAX_UPLOAD_TARGETS_BATCH, MissingObjectsRequest, MissingObjectsResponse,
    PROTOCOL_VERSION, REFUSAL_NOT_AN_OBJECT_HASH, RefDeleteRequest, RefUpdateRequest,
    ResolveRequest, ResolveResponse, ServedRedaction, ServedRedactionState, ServedWithholding,
    ServedWithholdingState, TrustAnchorDto, UploadTargetsRequest, UploadTargetsResponse,
    WarehouseInfo, distinct_resolve_identifiers, resolve_answer_cap,
};
use forklift_core::util::applied_redactions::AppliedSet;
use forklift_core::util::authority_utils::{self, Denied, Principal};
use forklift_core::util::lock_utils::{
    self, BaseServeLock, FormatLease, ServeLock, StoreAccessLock,
};
use forklift_core::util::office_utils::OFFICE_PALLET_NAME;
use forklift_core::util::pallet_utils::{
    AnchorPrecondition, BoundaryScope, OfficePrecondition, PalletsPrecondition, RefPreconditions,
    RefUpdateError,
};
use forklift_core::util::token_utils::{Bearer, Credentials, TokenDigest};
use forklift_core::util::withholding::{self, WithheldSet};
use forklift_core::util::{
    applied_redactions, audit_utils, bay_utils, body_utils, bundle_utils, file_utils,
    franchise_utils, hook_utils, merge_utils, meta_tree, object_utils, office_utils, origin_utils,
    pack_utils, pallet_utils, progress_utils, redaction_deleter, redaction_utils, scope_utils,
    sealed_utils, sign_utils, unavailable, warehouse_utils, whole_objects,
};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

mod request_limits;

use request_limits::RequestLimits;

/// One served warehouse: its storage root, its bundle-rebuild state and the locks it is served
/// under.
struct WarehouseHandle {
    /// The warehouse root; every blocking storage closure enters it as a storage-root
    /// scope (the process never changes its working directory, which is what lets one
    /// process serve several roots).
    root: PathBuf,

    /// Accepted lifts since the bundle was last (re)built — the auto-rebuild trigger.
    lifts_since_bundle: std::sync::atomic::AtomicU32,

    /// Whether a bundle rebuild is running right now (never two at once).
    bundling: std::sync::atomic::AtomicBool,

    /// Whether the running rebuild must be followed by another: a redaction applied while it ran,
    /// so it publishes nothing.
    rebuild_again: std::sync::atomic::AtomicBool,

    /// Whether this warehouse's rebuild waiter ([`queue_rebuild`]) waits for a rebuild slot. Shared
    /// with the waiter, which holds no reference to the handle while it waits.
    rebuild_queued: Arc<std::sync::atomic::AtomicBool>,

    /// Whether a redaction run's round must rebuild the bundle after its deletion: a ref write
    /// applied a redaction, withdrawing it. Read only by the round, never by a running rebuild, so
    /// the build waits for the drain rather than run beside it.
    rebuild_after_drain: std::sync::atomic::AtomicBool,

    /// The serve lock for this root, held for as long as the handle is served. `None` for
    /// handles that are not a live served warehouse (test fixtures). Held in the handle so the
    /// lock releases exactly when the served warehouse stops being served: when the server stops,
    /// or when a multi-warehouse server lets an idle warehouse go.
    _serve_lock: Option<ServeLock>,

    /// The shared store-access hold for this root, held beside the serve lock for the same
    /// lifetime and `None` exactly when it is. It orders everything the server writes against
    /// every operation that deletes objects on a liveness decision — a full repack or gc, run by
    /// another process on this root — so a lift can never dedup against an object one of them is
    /// about to delete. (Scope-prune, the other deleter, runs only on a sparse warehouse, which is
    /// never served.)
    ///
    /// Behind a mutex only so the redaction deleter can trade it for the exclusive side while the
    /// warehouse is drained ([`delete_drained`]), and take it back before anything is served
    /// again. Nothing else touches it.
    store_access: std::sync::Mutex<Option<StoreAccessLock>>,

    /// The format lease for this root, held for the handle's lifetime, so nothing upgrades a
    /// warehouse while it is served. `None` exactly when the two above are.
    _format_lease: Option<FormatLease>,

    /// Whether the folder at `root` was found deleted or replaced by another: the three locks above
    /// are then on files that are no longer there, so nothing keeps a `gc`, a repack or another
    /// server off the folder there now, and this handle touches it no more. Never cleared: a
    /// `--warehouses` server lets the handle go ([`WarehouseRegistry::live`]), and a `--root` one is
    /// restarted.
    replaced: std::sync::atomic::AtomicBool,

    /// Whether the warehouse is drained for the redaction deleter: while set, every request that
    /// resolves it is refused ([`drained_refusal`]), so no new reference to the handle is taken. Read and
    /// written only under the registry mutex, which every resolve takes.
    draining: std::sync::atomic::AtomicBool,

    /// Why the shared store-access hold of a drained warehouse could not be taken back, while that
    /// stands: its lock file could not be opened or locked on the last try ([`retake_once`]). A
    /// request refused meanwhile is answered as the server's own fault, a `500`, not as a wait
    /// ([`drained_refusal`]). Each try sets or clears it.
    retake_fault: std::sync::Mutex<Option<String>>,

    /// Cancelled to cut every bundle download running from this handle, then replaced for the
    /// downloads that start after. A download takes the token in force before it opens the bundle.
    bundle_cut: std::sync::Mutex<tokio_util::sync::CancellationToken>,

    /// Whether a redaction run ([`run_redactions`]) is running or waiting to retry for this handle
    /// (never two at once).
    redacting: std::sync::atomic::AtomicBool,

    /// Whether the running redaction run must go round again: a ref write landed while it ran.
    redact_again: std::sync::atomic::AtomicBool,

    /// How many redaction rounds have been asked for ([`run_redactions`]).
    redactions_asked: std::sync::atomic::AtomicU64,

    /// Wakes a redaction run waiting to retry an owed deletion, when a ref write asks for a round.
    redaction_wake: Arc<tokio::sync::Notify>,

    /// The applies owed here, numbered in order, and the number up to which an apply has since
    /// discharged them ([`apply_discharging`]): while one is not discharged, a redaction the
    /// warehouse's scan would apply may be unapplied, and no content is served
    /// ([`await_applies`]). One is owed by each ref write here, from just before it may land
    /// ([`WarehouseHandle::owe_apply`]), and one by a served handle from the start, settled by its
    /// first run's apply: a ref write an earlier process took may have let a redaction apply.
    applies_owed: std::sync::atomic::AtomicU64,
    applies_discharged: std::sync::atomic::AtomicU64,

    /// The numbers of the applies owed by ref writes that have not returned yet: an apply
    /// discharges only those owed before the earliest of them, since its scan may miss what one
    /// still in flight writes. Each is numbered and added under this mutex.
    applies_in_flight: std::sync::Mutex<std::collections::BTreeSet<u64>>,

    /// The damage refusal ([`damage_refusal`]) the last apply stopped on, while it stands: an apply
    /// owed then waits for the operator's repair, not for time, so content is refused with it at
    /// once rather than after [`APPLY_WAIT`]. Each apply's outcome sets or clears it.
    apply_damage: std::sync::Mutex<Option<String>>,

    /// Wakes the requests waiting for the owed applies ([`await_applies`]), when an apply
    /// discharges some and when the warehouse is drained.
    applies_wake: tokio::sync::Notify,

    /// Which chunks are served as absent while a deletion is owed ([`withheld_among`]).
    chunk_gate: std::sync::Mutex<ChunkGate>,

    /// Held while [`withheld_among`] walks the live set, so one request walks at a time and the
    /// rest wait for its answer.
    chunk_gate_walk: std::sync::Mutex<()>,

    /// The ref writes this server has started here, and those it has finished, landed or not
    /// ([`RefWriteCounted`]): a withheld set is trusted only when walked with none in flight and
    /// none started since, so it never misses a head that names one of its chunks.
    ref_writes_started: std::sync::atomic::AtomicU64,
    ref_writes_finished: std::sync::atomic::AtomicU64,
}

/// The chunks a warehouse serves as absent while a deletion is owed (see
/// [`redaction_deleter::withheld_chunks`]), as last worked out.
#[derive(Default)]
struct ChunkGate {
    /// The applied redactions and withheld hashes `candidates` was read for; `None` until it is
    /// read, and once a deletion has run.
    basis: Option<AppliedSet>,

    /// The chunks of the removed recipes the store held, and the chunks the journal owes.
    candidates: std::collections::HashSet<String>,

    /// The candidates no other object names, with the count of ref writes started before the walk
    /// and when the walk began: kept only for a walk no ref write here overlapped.
    withheld: Option<(u64, std::time::Instant, std::collections::HashSet<String>)>,
}

/// How long a walked withheld set is trusted when no ref write here has landed since. A command
/// run on the served root itself writes refs this server does not count, so a chunk it makes
/// another file's is served again within this long.
const CHUNK_GATE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

impl WarehouseHandle {
    /// A handle with no serve lock — for test fixtures, which are not a live served warehouse. A
    /// served warehouse is built with [`WarehouseHandle::serving`].
    fn new(root: PathBuf) -> WarehouseHandle {
        WarehouseHandle {
            root,
            lifts_since_bundle: std::sync::atomic::AtomicU32::new(0),
            bundling: std::sync::atomic::AtomicBool::new(false),
            rebuild_again: std::sync::atomic::AtomicBool::new(false),
            rebuild_queued: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            rebuild_after_drain: std::sync::atomic::AtomicBool::new(false),
            _serve_lock: None,
            store_access: std::sync::Mutex::new(None),
            _format_lease: None,
            replaced: std::sync::atomic::AtomicBool::new(false),
            draining: std::sync::atomic::AtomicBool::new(false),
            retake_fault: std::sync::Mutex::new(None),
            bundle_cut: std::sync::Mutex::new(tokio_util::sync::CancellationToken::new()),
            redacting: std::sync::atomic::AtomicBool::new(false),
            redact_again: std::sync::atomic::AtomicBool::new(false),
            redactions_asked: std::sync::atomic::AtomicU64::new(0),
            redaction_wake: Arc::new(tokio::sync::Notify::new()),
            applies_owed: std::sync::atomic::AtomicU64::new(0),
            applies_discharged: std::sync::atomic::AtomicU64::new(0),
            applies_in_flight: std::sync::Mutex::new(std::collections::BTreeSet::new()),
            applies_wake: tokio::sync::Notify::new(),
            apply_damage: std::sync::Mutex::new(None),
            chunk_gate: std::sync::Mutex::new(ChunkGate::default()),
            chunk_gate_walk: std::sync::Mutex::new(()),
            ref_writes_started: std::sync::atomic::AtomicU64::new(0),
            ref_writes_finished: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// A handle for a warehouse this process is about to serve: acquires the serve lock and the
    /// shared store-access hold at `root` and keeps both in the handle for its lifetime. Errors if
    /// the root holds an unfinished clone, is already served by another process, or a `gc` or
    /// full repack is running against it — in each case serving it would be unsafe — or, never
    /// served before and not `wait`, a command holds its ref lock, so its served mark cannot be
    /// written yet. Every handle the server registers must come from here, in single and multi
    /// mode alike.
    ///
    /// The shared hold is tried, never waited for: a wait would keep one of the
    /// [`OPENINGS_AT_ONCE`] for as long as another process holds its lock.
    ///
    /// The root is marked as served (`tombstone_utils::mark_served`) before the handle is
    /// returned, durably, and a root whose mark cannot be written is refused. A first mark waits for
    /// a bay's ref lock only when `wait` (a single root, served once at startup, before any request);
    /// otherwise the root is refused as [`ServingRefusal::Changing`], and a later request serves
    /// it: from then on every ref removal there leaves a tombstone, which a client that freed its
    /// copy of a head this server listed relies on.
    ///
    /// A root that may lack content (one cloned with `--only` or `--cache`) is refused for
    /// good. Clients treat a served head as proof that the server took in its whole closure: an
    /// origin move relies on it alone, so such a root would let a client count on content the
    /// server cannot serve back. Checking once, here, is enough because a
    /// full root never turns into one: the warehouse marker records the mode when the warehouse is
    /// prepared and nothing rewrites it, and the fetch scope can be set only on a warehouse already
    /// recorded as sparse.
    ///
    /// So is a root whose sealed-object record holds anything, or cannot be read, whatever its
    /// marker says: each hash recorded there is an object it holds by hash alone, without its
    /// content. Only a cache records one in the normal course, but the record is read rather than
    /// inferred from the mode. And so is a root that records an origin, which only a partial
    /// warehouse is prepared with. Once is enough here too: a new claim is refused where no origin
    /// is recorded, and the push-downs that record without one start only from entries already
    /// there, or run only in a cache; with neither an entry nor an origin, nothing adds one. And so
    /// is a root that lacks content its unavailable record lists, which a fetch left out because
    /// its remote's host withholds it; an entry whose object it holds counts nothing. And so is a
    /// root whose record of withheld content a repair left with anything unaccounted that still is
    /// ([`withholding::unaccounted_count`]): a takedown whose entry was lost may be among it, and
    /// the handshake would not list it withheld. That one is read under the serve lock, which the
    /// repair holds while it writes, so a repair cannot land between the check and the serve.
    fn serving(root: PathBuf, wait: bool) -> Result<WarehouseHandle, ServingRefusal> {
        use forklift_core::error::RefusalCode;
        // Acquire inside the root's storage scope so the locks land at this warehouse's store
        // root (the scope is synchronous and never held across an `.await`; both guards keep an
        // absolute path or an open file, so they stay valid once the scope drops).
        let (serve_lock, store_access, format_lease) = {
            // An unfinished clone has not finished fetching, so even one marked full may lack
            // what its heads name: it is refused before anything it holds is trusted.
            franchise_utils::gate(&root)
                .map_err(|e| ServingRefusal::Unfinished(String::from(e)))?;

            // A `--warehouses` route reaches here having only classified the root, which takes any
            // format. Before anything in the warehouse is read as this build's format.
            let format_lease =
                warehouse_utils::hold_warehouse_format(&root, warehouse_utils::Head::Server)
                    .map_err(|e| match &e {
                        forklift_core::error::CoreError::Refusal {
                            code: RefusalCode::WarehouseUpgradeRunning,
                            ..
                        } => ServingRefusal::Upgrading(String::from(e)),
                        forklift_core::error::CoreError::Refusal {
                            code:
                                RefusalCode::WarehouseFormatOlder
                                | RefusalCode::WarehouseFormatNewer
                                | RefusalCode::WarehouseUpgradeIncomplete,
                            ..
                        } => ServingRefusal::OtherFormat(String::from(e)),
                        _ => ServingRefusal::Unreadable(String::from(e)),
                    })?;

            let _scope = StorageRootScope::enter(&root);

            // Before the locks, so a sparse root under a running scope prune is told it is partial,
            // not busy. By the mode alone, which says what the root holds whatever its fetch scope
            // file does: a partial root with a damaged one is still partial, not damaged. The
            // records read below without a lock are damage when they do not parse, which no wait
            // mends: the origin record is only ever replaced whole, and a sealed record appended to
            // meanwhile shows at most part of one frame past its end, which reads as a torn tail,
            // not damage.
            if warehouse_utils::warehouse_mode().map_err(ServingRefusal::Unreadable)?
                != warehouse_utils::WarehouseMode::Full
            {
                return Err(ServingRefusal::Partial);
            }
            // A full root holding a fetch scope is refused as that damage.
            scope_utils::content_may_be_absent().map_err(ServingRefusal::Unreadable)?;
            let sealed = sealed_utils::read_sealed().map_err(ServingRefusal::Unreadable)?;
            if !sealed.is_empty() {
                return Err(ServingRefusal::Sealed(sealed.len()));
            }
            if origin_utils::read_origin().map_err(ServingRefusal::Unreadable)?.is_some() {
                return Err(ServingRefusal::Origin);
            }
            // A trust file a newer Forklift wrote: every read of the anchor would refuse it,
            // uncoded, so a request would answer a 500 that tells the client only that the server
            // failed. So is its copy where a first serve would refuse one, uncoded
            // (`refuse_unsettled_trust`). A root served before serves beside such a copy; a trust
            // install there is refused on its own ([`refuse_newer_trust_copy`]). After the
            // refusals above, which hold whatever version wrote the trust file, and before the
            // locks. A file or a served state that cannot be read is left to the reads that judge it.
            let first = forklift_core::util::tombstone_utils::served_state().is_ok_and(|state| {
                state == forklift_core::util::tombstone_utils::ServedState::Never
            });
            if let Ok(Some(reason)) = office_utils::trust_written_by_newer(first) {
                return Err(ServingRefusal::NewerTrust(reason));
            }

            // Only a holder is busy (a 503 the client waits out). A lock file that cannot be opened
            // or locked is the server's own fault, a 500, even when it might clear: like every other
            // read here, and a failed open is not kept, so the next request tries again.
            let serve_lock = ServeLock::try_acquire()
                .map_err(ServingRefusal::Unreadable)?
                .map_err(|refused| ServingRefusal::Busy(refused.to_string()))?;
            let store_access = StoreAccessLock::try_shared_or_held()
                .map_err(ServingRefusal::Unreadable)?
                .map_err(ServingRefusal::Busy)?;

            // Until the store-access hold, another process could delete objects, so nothing cached
            // before it is trusted, such as the pack set an earlier refused attempt loaded.
            pack_utils::forget_warehouse();

            // An entry the store holds again is no gap: only the absent ones count.
            let unavailable = unavailable::absent_count().map_err(ServingRefusal::Unreadable)?;
            if unavailable > 0 {
                return Err(ServingRefusal::Unavailable(unavailable));
            }

            if !forklift_core::util::tombstone_utils::mark_served(wait)
                .map_err(ServingRefusal::Unreadable)?
            {
                return Err(ServingRefusal::Changing);
            }

            // After the serve lock, never before it: only a repair adds to the set, and it holds
            // that lock while it writes. So, while this handle lives, the count only falls.
            let unaccounted =
                withholding::unaccounted_count().map_err(ServingRefusal::Unreadable)?;
            if unaccounted > 0 {
                return Err(ServingRefusal::Unaccounted(unaccounted));
            }

            (serve_lock, store_access, format_lease)
        };
        let mut handle = WarehouseHandle::new(root);
        handle._serve_lock = Some(serve_lock);
        handle.store_access = std::sync::Mutex::new(Some(store_access));
        // A ref write an earlier process took may have let a redaction apply, and the process
        // stopped before applying it: the first run's apply is owed before any content is served.
        // With every redaction applied, that apply reads two records and settles it.
        handle.applies_owed = std::sync::atomic::AtomicU64::new(1);
        handle._format_lease = Some(format_lease);
        Ok(handle)
    }

    /// Whether the folder at `root` is known to have been replaced ([`WarehouseHandle::replaced`]),
    /// without looking at the disk.
    fn is_replaced(&self) -> bool {
        self.replaced.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether the folder at `root` is no longer the one this handle locked, by its serve lock's
    /// file. The first call to find it so marks the handle and cuts its bundle downloads, which
    /// would keep it from being let go. A test fixture's handle holds no lock and is never replaced.
    ///
    /// # Returns
    /// * `Err(String)` - The lock file could not be looked at: the handle stays as it was.
    fn look_replaced(&self) -> Result<bool, String> {
        let Some(serve_lock) = &self._serve_lock else {
            return Ok(false);
        };
        if self.is_replaced() {
            return Ok(true);
        }
        if serve_lock.is_in_place()? {
            return Ok(false);
        }

        if !self.replaced.swap(true, std::sync::atomic::Ordering::SeqCst) {
            tracing::error!(
                root = %self.root.display(),
                "the warehouse's folder was deleted or replaced while it was served, so the locks \
                held on it protect nothing; a --warehouses server serves the folder there now once \
                its running requests end, a --root server must be restarted"
            );
            cut_bundle_downloads(self);
        }

        Ok(true)
    }

    /// Refuse work on a folder this handle's locks no longer cover ([`look_replaced`]). Every
    /// storage task starts with this, before it reads or writes anything.
    ///
    /// [`look_replaced`]: WarehouseHandle::look_replaced
    fn check_folder(&self) -> Result<(), HandlerError> {
        match self.look_replaced().map_err(server_fault)? {
            true => Err(replaced_refusal()),
            false => Ok(()),
        }
    }

    /// Owe an apply ([`WarehouseHandle::applies_owed`]): taken just before a ref write here may
    /// land, and dropped once the write returns, landed or not. Content waits from the moment the
    /// write could let a redaction apply until an apply that began after it returned discharges it
    /// ([`apply_discharging`]).
    fn owe_apply(self: &Arc<Self>) -> OwedApply {
        let mut in_flight =
            self.applies_in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let number = self.applies_owed.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        in_flight.insert(number);

        OwedApply { warehouse: Arc::clone(self), number }
    }

    /// The number up to which an apply beginning now may discharge the applies owed: every one
    /// owed so far, less those of ref writes still in flight and any owed after them.
    fn dischargeable(&self) -> u64 {
        let in_flight =
            self.applies_in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner);

        match in_flight.first() {
            Some(earliest) => earliest - 1,
            None => self.applies_owed.load(std::sync::atomic::Ordering::SeqCst),
        }
    }

    /// Whether an apply is owed here that one beginning now would discharge: one no ref write
    /// still in flight owes, so nothing but an apply that is not under way will discharge it.
    fn apply_owed(&self) -> bool {
        self.applies_discharged.load(std::sync::atomic::Ordering::SeqCst) < self.dischargeable()
    }

    /// Whether an apply is owed here, so no content is served ([`await_applies`]).
    fn applies_closed(&self) -> bool {
        use std::sync::atomic::Ordering;

        self.applies_discharged.load(Ordering::SeqCst) < self.applies_owed.load(Ordering::SeqCst)
    }
}

/// An apply a ref write owes, while the write is in flight ([`WarehouseHandle::owe_apply`]).
struct OwedApply {
    warehouse: Arc<WarehouseHandle>,
    number: u64,
}

impl Drop for OwedApply {
    fn drop(&mut self) {
        self.warehouse
            .applies_in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.number);
    }
}

/// Why [`WarehouseHandle::serving`] would not serve a root.
#[derive(Debug)]
enum ServingRefusal {
    /// Another server holds it, or a `gc` or full repack is running against it: a process holds a
    /// lock serving needs. It can be served once that ends.
    Busy(String),

    /// It has never been served, and a command in it holds its ref lock (such as a ref write, a
    /// trust install, `heal`'s restage of a ref, a write of its held-heads, sealed-object or
    /// withheld record), so its served mark cannot be written yet. It can be served once that
    /// command finishes.
    Changing,

    /// It holds a clone that has not finished: it is resumed or deleted first.
    Unfinished(String),

    /// It is in a format this build does not read, or an upgrade of it stopped before it finished
    /// and none is running: only the operator ends either. One whose format could not be checked is
    /// [`ServingRefusal::Unreadable`]. The others this server holds are served all the same.
    OtherFormat(String),

    /// An upgrade holds its format lock right now. It can be served once the upgrade finishes, if
    /// the upgrade leaves it in the format this server reads.
    Upgrading(String),

    /// A newer Forklift wrote its trust file, or, in a root never served, the trust file's copy,
    /// which only a server of that version reads.
    NewerTrust(String),

    /// Its warehouse marker, fetch scope, sealed-object record, origin record or unavailable record
    /// could not be read, its served mark could not be read or written, or the file of its serve
    /// lock, store-access lock or ref lock could not be opened or locked.
    Unreadable(String),

    /// It is sparse or a cache, so it may lack content, and is never served.
    Partial,

    /// Its sealed-object record holds this many objects it has by hash alone, so it may lack
    /// content, and is never served.
    Sealed(usize),

    /// It records an origin, as only a partial warehouse does, so its files may come from one that
    /// lacks content, and it is never served. The message does not name the origin: a
    /// `--warehouses` server sends it to clients, and a URL can carry credentials.
    Origin,

    /// It lacks this many objects its unavailable record lists: content a fetch left out because
    /// its remote's host withholds it, so it may lack content its pallets reach, and it is not
    /// served until that content is back.
    Unavailable(usize),

    /// A repair of its damaged record of withheld content left this many files, folders or parts of
    /// history unaccounted, and they still are: a takedown whose entry was lost may be among them, so it is
    /// not served until the operator accounts for each.
    Unaccounted(usize),
}

impl ServingRefusal {
    /// The refusal as a message, naming the warehouse as `name`.
    fn message(self, name: &str) -> String {
        match self {
            ServingRefusal::Busy(reason)
            | ServingRefusal::Unfinished(reason)
            | ServingRefusal::OtherFormat(reason)
            | ServingRefusal::Upgrading(reason)
            | ServingRefusal::NewerTrust(reason)
            | ServingRefusal::Unreadable(reason) => reason,
            ServingRefusal::Changing => format!(
                "{} is not served yet: a command is writing to it. Try again once it finishes.",
                name
            ),
            ServingRefusal::Partial => format!(
                "{} is a partial warehouse: it was cloned with --only or --cache, so it may \
                lack content its pallets reach. A client trusts a server to hold the whole history \
                it serves, and could free local copies this one cannot send back. Serve a full \
                warehouse instead: clone the remote again without --only or --cache.",
                name
            ),
            ServingRefusal::Sealed(count) => format!(
                "{} records {} object{} it holds by hash alone, without the content, so it may lack \
                content its pallets reach. A client trusts a server to hold the whole history it \
                serves, and could free local copies this one cannot send back. A full warehouse records \
                nothing by hash, so this root may be a copy of a cache: clone \
                the warehouse it was copied from again, from its server, into a new root, without \
                --only or --cache, and serve that.",
                name,
                count,
                if count == 1 { "" } else { "s" }
            ),
            ServingRefusal::Origin => format!(
                "{} records an origin (.forklift/origin), which only a warehouse cloned with \
                --only or --cache has, so its files may come from one that lacks content its pallets \
                reach. A client trusts a server to hold the whole history it serves. Clone that \
                origin again into a new root, without --only or --cache, and serve that.",
                name
            ),
            ServingRefusal::Unavailable(count) => format!(
                "{} lacks {} file{} its record of unavailable content lists: {} remote's host withholds \
                the content, so a fetch left {} out (.forklift/unavailable). A client trusts a server \
                to hold the whole history it serves. Load the missing files' bytes into this \
                warehouse, or, if no pallet reaches them any more, run `forklift store compact --all` \
                there to drop their entries; then serve it again.",
                name,
                count,
                if count == 1 { "" } else { "s" },
                if count == 1 { "its" } else { "their" },
                if count == 1 { "it" } else { "them" },
            ),
            ServingRefusal::Unaccounted(count) => format!(
                "{} is not served: a repair of its damaged record of withheld content left {} file{}, \
                folder{} or part{} of history unaccounted. A takedown whose entry was lost may be among them, and a \
                client trusts a server to list every file it withholds. `forklift-server withhold list` \
                names each. For a file: put its bytes back from any copy, then run `forklift-server \
                withhold repair` again; or withhold it with `forklift-server withhold add`, if it was \
                taken down or is gone for good (a withholding is never lifted); or, once nothing a sweep keeps (pallets, hauls, bays, staged work) \
                names it, run `forklift-server withhold repair` again, which drops it. For a folder or \
                part of history: put it back from a copy and run the repair again; or run the repair \
                again once nothing a sweep keeps reaches it. Then serve it again.",
                name,
                count,
                if count == 1 { "" } else { "s" },
                if count == 1 { "" } else { "s" },
                if count == 1 { "" } else { "s" },
            ),
        }
    }
}

/// What the process serves.
enum ServeMode {
    /// One warehouse at `/v1/…`.
    Single(Arc<WarehouseHandle>),

    /// Every prepared subdirectory of a base folder, at `/warehouses/{id}/v1/…`.
    Multi { base: PathBuf },
}

/// The most warehouses a multi-warehouse server keeps live at once, whatever the open-file limit
/// allows. Above it, the least recently used idle warehouse is let go before another is served.
const MAX_LIVE_WAREHOUSES: usize = 1024;

/// The files a live warehouse keeps open for as long as it is live: its serve lock, its
/// store-access hold and its format lease ([`WarehouseHandle`]).
const FILES_PER_LIVE_WAREHOUSE: u64 = 3;

/// How many warehouses to keep live given the soft open-file limit (`None` where there is none to
/// read). Every request needs files of its own, so half the limit goes to the files live
/// warehouses hold, [`FILES_PER_LIVE_WAREHOUSE`] each, never more than [`MAX_LIVE_WAREHOUSES`]. An
/// unlimited soft limit (`RLIM_INFINITY`) is capped the same way.
fn live_warehouse_cap(open_file_limit: Option<u64>) -> usize {
    match open_file_limit {
        Some(limit) => usize::try_from(limit / 2 / FILES_PER_LIVE_WAREHOUSE)
            .unwrap_or(usize::MAX)
            .clamp(1, MAX_LIVE_WAREHOUSES),
        None => MAX_LIVE_WAREHOUSES,
    }
}

/// One live warehouse in the registry, and when it was last resolved.
struct RegistryEntry {
    handle: Arc<WarehouseHandle>,

    /// A tick of [`WarehouseRegistry::clock`], not a wall-clock time: only the order matters.
    last_used: u64,
}

/// The live handles of a multi-warehouse server, at most `cap` of them while any is idle.
///
/// A handle holds its warehouse's serve lock and shared store-access hold, so a live warehouse
/// costs an open file and keeps `gc` and a full repack off it. Serving a warehouse
/// that is not live lets the least recently used *idle* one go first (see
/// [`WarehouseRegistry::make_room`]). When none is idle the new one is admitted over the cap: a
/// request is never refused for the cap alone, and running out of files surfaces as
/// [`WarehouseHandle::serving`]'s refusal: a 503 when the clone gate cannot be checked, a 500
/// when a lock file cannot be opened, or the marker, fetch scope, sealed-object record or origin
/// record cannot be read.
///
/// Opening a warehouse reads its files, so it never runs under this registry's mutex, which every
/// request takes ([`resolve_warehouse`]).
struct WarehouseRegistry {
    entries: HashMap<String, RegistryEntry>,
    clock: u64,
    cap: usize,

    /// Held by the one opening running for an id, so an id never has two at once: the second would
    /// find the serve lock held. Weak, so a gate lives as long as an opening or its waiters.
    gates: HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>,

    /// One permit per opening running, of any warehouse ([`OPENINGS_AT_ONCE`]).
    openings: Arc<tokio::sync::Semaphore>,

    /// How long a request waits for its opening to start: [`OPENING_WAIT`], shorter in tests.
    opening_wait: std::time::Duration,
}

/// How many warehouses are opened at once. Each opening takes a blocking thread, and one on a
/// stalled disk keeps it, so this leaves the rest of the pool to requests for live warehouses. The
/// files an opening holds (its three locks and the one it reads) come on top of the live
/// warehouses' share of the limit ([`live_warehouse_cap`]). Uncalibrated.
const OPENINGS_AT_ONCE: usize = 16;

/// How long a request waits, in all, for another opening of its warehouse to end and for one of the
/// [`OPENINGS_AT_ONCE`], before it is refused with the `503` of [`opening_refusal`]. An opening
/// that has started is waited for to its end, so its own answer reaches the client.
const OPENING_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

impl WarehouseRegistry {
    fn new(cap: usize) -> WarehouseRegistry {
        WarehouseRegistry {
            entries: HashMap::new(),
            clock: 0,
            cap,
            gates: HashMap::new(),
            openings: Arc::new(tokio::sync::Semaphore::new(OPENINGS_AT_ONCE)),
            opening_wait: OPENING_WAIT,
        }
    }

    /// The gate of `id`'s openings. Adding one drops those nothing holds any more.
    fn gate(&mut self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        if let Some(gate) = self.gates.get(id).and_then(std::sync::Weak::upgrade) {
            return gate;
        }

        self.gates.retain(|_, gate| gate.strong_count() > 0);
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        self.gates.insert(id.to_string(), Arc::downgrade(&gate));

        gate
    }

    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    /// The live handle a request for `id` is served with, or its refusal while the handle is
    /// drained. `None` when the warehouse is not live: one whose folder was replaced is let go here
    /// once nothing else holds it, as [`WarehouseRegistry::make_room`] lets an idle one go, and is
    /// refused until then.
    fn live(&mut self, id: &str) -> Option<Result<Arc<WarehouseHandle>, HandlerError>> {
        let handle = &self.entries.get(id)?.handle;

        if handle.is_replaced() {
            if Arc::strong_count(handle) > 1 {
                return Some(Err(replaced_refusal()));
            }
            let_go(self.entries.remove(id)?.handle);

            return None;
        }

        self.get(id).map(undrained)
    }

    /// The live handle for `id`, marked as just used.
    fn get(&mut self, id: &str) -> Option<Arc<WarehouseHandle>> {
        let now = self.tick();
        let entry = self.entries.get_mut(id)?;
        entry.last_used = now;

        Some(Arc::clone(&entry.handle))
    }

    fn insert(&mut self, id: String, handle: Arc<WarehouseHandle>) {
        let last_used = self.tick();
        self.entries.insert(id, RegistryEntry { handle, last_used });
    }

    /// Let idle warehouses go, least recently used first, until there is room for one more under
    /// the cap or none is idle.
    ///
    /// Idle means the registry holds the only reference (`strong_count == 1`). Every other
    /// reference was cloned from the registry's under the registry mutex, which the caller holds,
    /// so no request, blocking task, bundle rebuild or download holds an idle handle and none can
    /// take one while it is let go: at most one handle per id stays true, and the next handle for
    /// the id finds its serve lock free. Each pass is a scan of the registry; it runs only for a
    /// warehouse that is not live while the registry is full.
    fn make_room(&mut self) {
        while self.entries.len() >= self.cap {
            let idle = self
                .entries
                .iter()
                .filter(|(_, entry)| Arc::strong_count(&entry.handle) == 1)
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(id, _)| id.clone());

            let Some(id) = idle else {
                return;
            };

            if let Some(entry) = self.entries.remove(&id) {
                let_go(entry.handle);
            }
        }
    }
}

/// Stop serving a warehouse whose handle nothing else holds: forget everything this process
/// caches about its objects, then drop the handle with its serve lock and store-access hold.
///
/// Forgetting the caches is what keeps letting go safe, not just tidy. Once the holds are released
/// `gc` or a full repack may delete objects, and the pack set, the object cache and the parsed-tree
/// cache all answer a hit without looking at the disk: kept, they would answer "present" for a
/// deleted object to the next request for this warehouse, both to a client deciding what to upload
/// and to the closure check a ref update must pass. The caller holds the registry mutex, so this
/// finishes before any request can serve the warehouse again.
///
/// Dropping the handle releases its serve lock, a kernel lock that leaves nothing behind: letting go
/// is what lets `gc` or a repack take it.
fn let_go(handle: Arc<WarehouseHandle>) {
    {
        let _scope = StorageRootScope::enter(&handle.root);
        pack_utils::forget_warehouse();
    }

    // The registry held the only reference; anything else is let go by its last holder's drop.
    drop(handle);
}

/// The shared server state.
struct AppState {
    mode: ServeMode,

    /// The bearer tokens accepted locally: the static token (full access) and per-operator
    /// tokens bound to office identifiers, as digests. What an operator may do derives from
    /// their role in the target warehouse's office (the tracked, signed metadata), not from the
    /// token itself.
    credentials: Credentials,

    /// Rebuild a warehouse's bundle after this many accepted lifts (`None` = never;
    /// `forklift-server bundle` stays the manual path).
    rebuild_after_lifts: Option<u32>,

    /// The live handles of the warehouses served (multi mode). Exactly one handle may ever exist
    /// per warehouse id — a second handle would need a second serve lock, which the first refuses,
    /// and would keep bundle-rebuild state of its own.
    warehouses: Mutex<WarehouseRegistry>,

    /// The configured hooks (`docs/format/HOOK_PROTOCOL.md`) — the typed seam a
    /// hosting provider plugs into. Only the soft surface is hookable; signature and
    /// privilege verification never are.
    authentication_hook: Option<HookEndpoint>,
    admission_hook: Option<HookEndpoint>,
    events_hook: Option<HookEndpoint>,
    resolution_hook: Option<HookEndpoint>,

    /// The outbound HTTP client of the hooks.
    http: reqwest::Client,

    /// Successful authentication-hook answers, cached per token (hot path). A revoked
    /// credential outlives its revocation by at most the TTL.
    authentication_cache: Mutex<HashMap<String, (String, std::time::Instant)>>,
    authentication_cache_ttl: std::time::Duration,

    /// The admission hook's allows for reads and fetches ([`AdmissionCache`]). A newly suspended
    /// caller is admitted new reads for at most the TTL; zero turns the cache off.
    admission_cache: Mutex<AdmissionCache>,
    admission_cache_ttl: std::time::Duration,

    /// The permits of Heavy requests in flight ([`acquire_heavy`]): one cap per serving process,
    /// shared by every warehouse it serves. Sized by [`heavy_capacity`].
    heavy: Arc<tokio::sync::Semaphore>,

    /// The permits of background bundle builds ([`queue_rebuild`]): [`REBUILD_SLOTS`] per serving
    /// process, shared by every warehouse it serves, apart from the Heavy cap so a build never
    /// refuses a request.
    rebuilds: Arc<tokio::sync::Semaphore>,

    /// How long a Heavy request waits for a permit: [`HEAVY_WAIT`] when served, shorter in tests.
    heavy_wait: std::time::Duration,

    /// Each caller's request budget per cost class, charged by the authentication layer
    /// ([`authenticate`]).
    limits: RequestLimits,

    /// The explicit opt-out of authentication — see [`ServeOptions::open`]. `check_auth` reads
    /// this, and only this, to decide whether an otherwise-empty auth config means `Open`;
    /// `serve` refuses to start rather than ever construct an `AppState` with this `false` and
    /// no token/operator tokens/hook configured (see the check right after this struct's
    /// construction below), so in a server built through `serve` this field being `false`
    /// guarantees at least one of those three is `Some`/non-empty.
    open: bool,
}

/// A handler error: a status code and the message for the JSON error body.
type HandlerError = (StatusCode, String);

/// The path parameters of a request; which keys exist depends on the route and the
/// serving mode (multi mode adds `warehouse` to every route).
type PathParams = HashMap<String, String>;

/// One configured hook endpoint. The secret is mandatory: every hook request is
/// signed (Blake3 keyed MAC over timestamp + body), because a spoofable
/// authentication hook is game over (§8.13).
///
/// `Debug` is hand-written, not derived, so that redaction is structural rather than a claim
/// about which paths happen to print this type today: a derived `Debug` here would print
/// `secret` in full the moment anything — a test's `unwrap_err()`, a future
/// `tracing::debug!(?options)`, a panic message — formats a value that contains one. `main.rs`'s
/// `ConfigFile` hand-writes its own `Debug` for the identical reason (PR #124 round 2, F3): it
/// used to derive `Debug` solely for a test's `unwrap_err()` trait bound, which round 2 replaced
/// once that derive was found to print `ConfigFile::token` — the higher-value secret of the two
/// — in full for the same reason. See `tests::hook_endpoint_debug_never_prints_the_secret` and
/// `main.rs::tests::config_file_debug_never_prints_the_token`.
#[derive(Clone)]
pub struct HookEndpoint {
    pub url: String,
    pub secret: String,
}

impl std::fmt::Debug for HookEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HookEndpoint")
            .field("url", &hook_url_shown(&self.url))
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// A hook's URL as logs and `Debug` print it: scheme, host and port of an http or https URL
/// only. A URL's userinfo, path or query may carry a credential, and a secret put under the URL's
/// key would otherwise be printed whole: `user:secret` parses as a URL of scheme `user`, so
/// nothing of a URL that is not http or https with a host is printed.
pub(crate) fn hook_url_shown(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(parsed) if hook_url_problem(url).is_none() => match (parsed.host_str(), parsed.port()) {
            (Some(host), Some(port)) => format!("{}://{}:{}", parsed.scheme(), host, port),
            (Some(host), None) => format!("{}://{}", parsed.scheme(), host),
            (None, _) => "a URL with no host".to_string(),
        },
        Ok(_) => "a URL that is not http or https with a host".to_string(),
        Err(_) => "an unparseable URL".to_string(),
    }
}

/// Why `url` cannot be a hook's URL, in fixed text that quotes nothing of it, or `None` when it
/// can: an http or https URL with a host, the only kind a hook request is sent to. Both
/// `main.rs::parse_config` and [`serve`] refuse with it. `url::ParseError`'s own text is a fixed
/// list (url 2.5.8, `simple_enum_error!` in `src/parser.rs`) and is kept as the reason.
pub(crate) fn hook_url_problem(url: &str) -> Option<String> {
    match reqwest::Url::parse(url) {
        Err(e) => Some(e.to_string()),
        Ok(parsed) if parsed.scheme() != "http" && parsed.scheme() != "https" => {
            Some("not http or https".to_string())
        }
        Ok(parsed) if parsed.host_str().is_none_or(str::is_empty) => Some("no host".to_string()),
        Ok(_) => None,
    }
}

/// `error`'s text followed by each of its sources', as `: `-joined text. `reqwest::Error`'s own
/// text names only the kind of failure (and, unless `without_url`, the URL); the cause, a timeout
/// or a reset, is in its sources.
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// Which place-valued settings of [`ServeOptions`] came from the config file rather than a flag.
/// A refusal names a flag's value, which was typed on the command line, by quoting it, and a
/// config file's by its key ([`config_place`]): a token or a hook secret put under the wrong key
/// would otherwise reach the log.
#[derive(Clone, Copy, Debug, Default)]
pub struct ConfigPlaces {
    pub root: bool,
    pub warehouses: bool,
    pub addr: bool,
    pub tokens: bool,
}

/// How a refusal names the `noun` that config-file key `key` gives.
fn config_place(noun: &str, key: &str) -> String {
    format!("the {} named by \"{}\" in the config file", noun, key)
}

/// `text` with its first letter in upper case, for a name that starts a sentence.
fn sentence_start(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// What to serve and how (the merged flags/config of the `serve` subcommand).
pub struct ServeOptions {
    /// The single warehouse root to serve at `/v1` (mutually exclusive with
    /// `warehouses`).
    pub root: Option<String>,

    /// The base folder whose subdirectories are served at `/warehouses/{id}/v1`.
    pub warehouses: Option<String>,

    /// The address to bind (port 0 picks a free port).
    pub addr: String,

    /// The static bearer token's digest (full access), if any.
    pub token_sha256: Option<TokenDigest>,

    /// The path of the per-operator token digest file, if any ([`parse_operator_tokens`]).
    pub tokens: Option<String>,

    /// Refuse request bodies over this size (MiB); `None` = the default cap
    /// (`object_utils::MAX_OBJECT_BYTES`, currently 64 MiB) applies — never unlimited. See
    /// `body_limit_bytes`.
    pub max_body_mb: Option<u64>,

    /// Rebuild a warehouse's bundle after this many accepted lifts; `None` = never.
    pub rebuild_after_lifts: Option<u32>,

    /// `authentication` hook: credential → operator identifier (hot, fail closed).
    pub authentication_hook: Option<HookEndpoint>,

    /// `admission` hook: soft policy gate on writes, reads and fetches (hot, fail closed). Every
    /// authenticated route but `PUT /trust` is put to it.
    pub admission_hook: Option<HookEndpoint>,

    /// `event` hook: lift/trust/revocation webhooks (cold, retried).
    pub events_hook: Option<HookEndpoint>,

    /// `resolution` hook: operator id → display name, behind `POST /v1/resolve`
    /// (cold, degrade to pseudonyms).
    pub resolution_hook: Option<HookEndpoint>,

    /// How long a positive authentication-hook answer is cached (seconds; default 60).
    pub authentication_cache_secs: Option<u64>,

    /// How long the admission hook's allow for a read or fetch is cached (seconds; default 60,
    /// 0 = never cached). Writes are never cached.
    pub admission_cache_secs: Option<u64>,

    /// How many costly requests (ref updates, pallet deletions, trust installs, batch fetches)
    /// run at once; `None` = the host's available parallelism. Zero is refused. See
    /// [`heavy_capacity`].
    pub max_heavy_requests: Option<u32>,

    /// How many cheap requests (every authenticated route but the costly ones above) each caller
    /// may send a minute; `None` = no limit. See [`RequestLimits`].
    pub light_requests_per_minute: Option<u32>,

    /// How many costly requests each caller may send a minute; `None` = no limit. See
    /// [`RequestLimits`].
    pub heavy_requests_per_minute: Option<u32>,

    /// The explicit opt-out of authentication (`--open` / `open = true`). This is the ONLY
    /// way [`check_auth`] ever returns [`Principal::Open`] — an empty auth config (no token, no
    /// operator tokens, no authentication hook) with this unset is a startup error, never a
    /// silent "serve openly". Mirrors `forklift-aws-lambda`'s `AuthConfig::Open`
    /// (`FORKLIFT_OPEN_ACCESS=1`): the explicit local/LocalStack opt-out, never inferred from
    /// an absent or malformed setting.
    pub open: bool,

    /// Which of `root`, `warehouses`, `addr` and `tokens` the config file gave.
    pub config_places: ConfigPlaces,
}

/// The flat request timeout this head arms on the `reqwest::Client` it calls every hook
/// through ([`build_hook_client`] builds from this constant and takes no figure of its own).
/// It bounds *every* hook that client carries — authentication, admission, events and
/// resolution — individually, not collectively: a request running two of them may wait twice
/// this long.
///
/// Which hooks a given request actually runs varies, and callers sizing anything against this
/// must not assume a fixed count: a mutating request may run authentication alone (`put_trust`)
/// or authentication and admission (`put_signature`, `put_object`). The authentication and
/// admission hooks fail closed on a transport failure, so a hook endpoint that never answers
/// must not wedge the request it gates forever — but 10s is generous enough that a hook doing
/// real work (a directory lookup, a policy check) never trips it under normal load.
///
/// Module-private, not `pub` — unlike its previous home in `forklift-core::model::hooks`. This
/// head's own outbound hook timeout is this head's own operational business, never a quantity a
/// client budget may read: `forklift-core::util::remote_utils`'s single-write allowance used to
/// import this exact constant to size a client-side deadline, which priced this head's specific
/// hook behavior into an arithmetic that has to be honest against every head, including
/// `forklift-aws-lambda`, which runs no hooks at all. Moving the constant here — so a
/// `forklift-core` budget can no longer reach it without adding a dependency this workspace does
/// not have and should not gain — is what makes that coupling a compile error instead of a
/// silent design defect.
const HOOK_CLIENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Build the outbound HTTP client `AppState.http` holds, armed at [`HOOK_CLIENT_TIMEOUT`] so a
/// hook endpoint that accepts a connection and then never answers cannot wedge the gated request
/// forever. [`serve`] and the test harness both construct `AppState.http` through it, and it takes
/// no argument, so `serve` has no figure to get wrong.
/// `tests::the_hook_client_is_armed_at_the_production_timeout` reads the armed figure off the
/// built client.
fn build_hook_client() -> Result<reqwest::Client, String> {
    hook_client_armed_at(HOOK_CLIENT_TIMEOUT)
}

/// The construction behind [`build_hook_client`]. The tests that watch a hook time out call it
/// with a short figure, so they build the same client production runs except for the timeout.
fn hook_client_armed_at(timeout: std::time::Duration) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(timeout)
        .build()
        .map_err(|e| format!("Error while building the hook HTTP client: {}", e))
}

/// Convert `max_body_mb` (MiB) to the byte count `axum`'s `DefaultBodyLimit` wants, refusing
/// rather than silently wrapping when the conversion overflows. This is the magnitude half of
/// the "an unsigned config value overflows the arithmetic built on it" class (PR #124 round 1
/// closed the sign half — a negative `max_body_mb` — in `main.rs::optional_non_negative_integer`,
/// which cannot reach this hole: it only ever runs against the config-file `max_body_mb` key, not
/// the `--max-body-mb` flag, which clap already parses straight into `u64`, and it only ever
/// checks the sign, never the magnitude after conversion). `mb.checked_mul(1024 * 1024)` catches
/// the arithmetic overflow directly (`mb >= 2^44` overflows a `u64` byte count); the
/// `usize::try_from` after it additionally catches a 32-bit target, where a byte count that fits
/// in `u64` may still not fit in `usize`. Left unguarded, `(mb as usize) * 1024 * 1024` — the
/// code this replaces — panics at startup on a debug build (what `bin/serve` runs, since
/// overflow checks are on by default in the dev profile) and silently wraps to a *smaller* limit
/// on a release build (`(1u64 << 44) as usize * 1024 * 1024` wraps to exactly `0` on a 64-bit
/// target, rejecting every request body).
///
/// Zero is refused outright, for the identical reason (PR #124 round 4, F6): `max_body_mb`'s own
/// sign check (`optional_non_negative_integer`) only ever rejected negative values, so `0` — a
/// value this comment used to argue was safe because it "needs no equivalent ceiling", true only
/// of the overflow half of the class — sailed through and reached `DefaultBodyLimit::max(0)`. The
/// server then starts normally and 413s every request carrying a body, a 1-byte lift included:
/// non-negative but nonsensical, the same class this PR already closed for
/// `authentication_cache_secs` (a value can be in-range and still make the field meaningless).
/// There is no legitimate deployment that wants every write refused this way — that is what
/// leaving `authentication`/`admission`/`tokens` unconfigured (or simply not running the write
/// paths) is for — so this is a refusal, not a default substitution: `Some(0)` almost certainly
/// means a config typo (`400` meant to be MiB, mistyped as `0`; a template value never filled
/// in), and silently swapping in a default would hide exactly that.
fn body_limit_bytes(max_body_mb: Option<u64>) -> Result<usize, String> {
    match max_body_mb {
        Some(0) => {
            Err("\"max_body_mb\" is 0, which would reject every request carrying a body (even a \
            1-byte lift); pick a real limit, or leave it unset to use the default."
                .to_string())
        }
        Some(mb) => mb
            .checked_mul(1024 * 1024)
            .and_then(|bytes| usize::try_from(bytes).ok())
            .ok_or_else(|| {
                format!(
                    "\"max_body_mb\" is {} MiB, which overflows converting to a byte count; pick a \
                smaller value.",
                    mb
                )
            }),
        None => Ok(object_utils::MAX_OBJECT_BYTES),
    }
}

/// The ceiling on `authentication_cache_secs` and `admission_cache_secs`, each a latency budget:
/// how long a revoked credential can keep authenticating after the hook stops vouching for it,
/// and how long a suspended caller can keep being admitted new reads (`docs/format/HOOK_PROTOCOL.md`: "a
/// revoked credential outlives its revocation by at most the TTL") — it is a revocation-latency
/// budget, not a general-purpose cache knob, and its documented default is 60 seconds. One day
/// is three orders of magnitude past that default — room for any legitimate "reduce hook
/// chatter" setting — while matching the one other day-scale staleness window this same binary
/// already accepts (`Gc`'s `--grace-hours`, default 24) rather than inventing an unrelated
/// number.
///
/// Defined here, not in `main.rs`, because this is the single source of truth both call sites
/// share (PR #124 round 5, F4): `main.rs::bounded_authentication_cache_secs` re-exports this
/// same value into its own, config-file-specific error message rather than keeping a second
/// copy of the number.
pub const MAX_HOOK_CACHE_SECS: u64 = 24 * 60 * 60;

/// [`body_limit_bytes`]'s sibling for `authentication_cache_secs`: enforced here, at the
/// `ServeOptions` boundary, not only in `main.rs::bounded_authentication_cache_secs` (the TOML
/// reader) (PR #124 round 5, F4). Every other bound this PR added is deliberately re-enforced
/// here — the blank-token filter above exists so "`ServeOptions`, which is `pub`, gives the
/// same guarantee to any other constructor of it", and `body_limit_bytes` just above is called
/// from `serve` for the identical reason — but this ceiling used to live only in the config-file
/// path, so SERVER.md's and HOOK_PROTOCOL.md's flat claim that the server refuses to start with
/// a value over 24 hours was true only of that one path: `ServeOptions { authentication_cache_secs:
/// Some(u64::MAX), .. }`, built directly (a future CLI flag, a test, another head embedding this
/// crate), sailed straight past `main.rs`'s check and reached `Duration::from_secs` uncontested,
/// making the cache TTL effectively infinite — the same "a revoked credential is never
/// re-checked again" hole `main.rs`'s sign and magnitude checks close for the config-file path.
fn authentication_cache_ttl(secs: Option<u64>) -> Result<std::time::Duration, String> {
    match secs {
        Some(v) if v > MAX_HOOK_CACHE_SECS => Err(format!(
            "\"authentication_cache_secs\" is {} seconds, which is over the {}-second (24h) \
            ceiling: a revoked credential must not be able to outlive its revocation by more \
            than about a day.",
            v, MAX_HOOK_CACHE_SECS
        )),
        _ => Ok(std::time::Duration::from_secs(secs.unwrap_or(60))),
    }
}

/// [`authentication_cache_ttl`]'s sibling for `admission_cache_secs`, enforced at the same
/// boundary for the same reason: a `ServeOptions` built directly must not get past the ceiling
/// the config file is held to.
fn admission_cache_ttl(secs: Option<u64>) -> Result<std::time::Duration, String> {
    match secs {
        Some(v) if v > MAX_HOOK_CACHE_SECS => Err(format!(
            "\"admission_cache_secs\" is {} seconds, which is over the {}-second (24h) ceiling: a \
            suspended caller must not keep being admitted for more than about a day.",
            v, MAX_HOOK_CACHE_SECS
        )),
        _ => Ok(std::time::Duration::from_secs(secs.unwrap_or(60))),
    }
}

/// Serve one warehouse root, or every warehouse under a base folder.
///
/// # Returns
/// * `Err(String)` - If the root is not a warehouse or the address cannot be bound
///   (serving itself runs until the process is stopped or receives
///   SIGINT/SIGTERM, which drains gracefully).
pub async fn serve(options: ServeOptions) -> Result<(), String> {
    // Structured request logs; RUST_LOG overrides (default: info). Coloured only on a terminal:
    // a log file or a service manager's journal would otherwise keep the escape sequences as text.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(std::io::stderr)
        .try_init();

    // Every live warehouse keeps an open file (its store-access hold), so the limit also sets how
    // many warehouses a multi-warehouse server keeps live.
    let open_file_limit = lock_utils::raise_open_file_limit();

    // Kept past the `match` below (which consumes `options.tokens`) so the startup refusal can
    // tell a tokens file with no entries from no tokens file at all.
    let tokens_supplied = options.tokens.is_some();

    let operator_tokens = match options.tokens {
        Some(path) => {
            let name = if options.config_places.tokens {
                config_place("token file", "tokens")
            } else {
                format!("the token file \"{}\"", path)
            };
            parse_operator_tokens(&path, &name)?
        }
        None => Vec::new(),
    };

    let credentials = Credentials::new(options.token_sha256, operator_tokens)
        .map_err(|e| format!("The configured bearer tokens are invalid: {}.", e))?;

    // Re-enforced here rather than trusting `main.rs::bounded_authentication_cache_secs` (the
    // TOML reader) to be the only path into this value: see `authentication_cache_ttl`'s doc.
    let authentication_cache_ttl = authentication_cache_ttl(options.authentication_cache_secs)?;
    let admission_cache_ttl = admission_cache_ttl(options.admission_cache_secs)?;
    let heavy_capacity = heavy_capacity(options.max_heavy_requests)?;
    let limits =
        RequestLimits::new(options.light_requests_per_minute, options.heavy_requests_per_minute)?;

    // Refuse to start rather than ever construct an `AppState` that would fall through to
    // `Principal::Open` by accident: `check_auth` only returns `Open` when `options.open` is
    // set, so an operator who forgot to configure a token/tokens file/hook — or who typo'd its
    // key name past `parse_config`'s strict readers — gets a startup error naming the remedy,
    // never a server that quietly serves the world unauthenticated (the fail-open finding this
    // check exists to close: a hand-edited `token = 12345` used to parse as "no token" and,
    // with nothing else configured, serve every request openly with no warning at all).
    let auth_configured = !credentials.is_empty() || options.authentication_hook.is_some();

    if !auth_configured && !options.open {
        let tokens_clause = if tokens_supplied {
            "a --tokens/tokens file whose [operators_sha256] table defines no entries"
        } else {
            "no --tokens/tokens file"
        };

        return Err(format!(
            "No authentication is configured: no --token-sha256/token_sha256, {}, and no \
            authentication hook. Refusing to start serving requests unauthenticated by accident \
            — set one of those, or pass --open (or `open = true` in the config file) to \
            explicitly run this server with no authentication at all.",
            tokens_clause
        ));
    }

    // Held until `serve` returns, i.e. until the server stops.
    let mut _base_lock: Option<BaseServeLock> = None;
    let mode = match (options.root, options.warehouses) {
        (Some(root), None) => {
            // Anything there but a warehouse is refused before any lock is taken.
            // Its lease is kept until the handle holds its own, so no upgrade starts in between.
            let name = if options.config_places.root {
                config_place("folder", "root")
            } else {
                format!("\"{}\"", root)
            };
            let opened = open_root_as(&root, &name)?;
            let root = opened.root.clone();

            // Hold the serve lock for the served root for the process lifetime: a second
            // server on the same root is refused here rather than silently breaking the CAS.
            let handle = WarehouseHandle::serving(root.clone(), true)
                .map_err(|refusal| refusal.message(&format!("\"{}\"", root.to_string_lossy())))?;
            drop(opened);
            ServeMode::Single(Arc::new(handle))
        }
        (None, Some(base)) => {
            let name = if options.config_places.warehouses {
                config_place("folder", "warehouses")
            } else {
                format!("\"{}\"", base)
            };
            let base = canonical_root_as(&base, &name)?;

            if !base.is_dir() {
                return Err(format!("\"{}\" is not a folder.", base.to_string_lossy()));
            }

            // One server per base folder, for the process lifetime: creation and the sweep below
            // assume no other server works in this folder.
            _base_lock = Some(BaseServeLock::try_acquire(&base)?);
            sweep_interrupted_creations(&base);

            ServeMode::Multi { base }
        }
        _ => return Err("Pass exactly one of --root and --warehouses.".to_string()),
    };

    // Blank (empty or whitespace-only) is treated as absent for both fields, applying the same
    // rule this PR unified everywhere else a string is checked for "is this configured at all"
    // (PR #124 round 4, F4). This is a config-completeness gate, not a credential comparison —
    // the secret is outbound MAC key material (`hook_utils::hook_request_headers`), never
    // compared against attacker-supplied input, so a whitespace-only one is merely weak, not
    // silently-absent the way a bearer credential is; a whitespace-only *url*, though, was worse
    // than weak: it made `auth_configured` (above) true, so the server believed authentication
    // was configured and started, only to 503 every request at `authenticate_via_hook` because
    // `reqwest` cannot build a client request against a blank/whitespace URL. Failing closed, so
    // not a hole — but a startup refusal here, naming the hook, beats a server that starts and
    // then always fails every request with no diagnostic at start time. Covers all four hook
    // endpoints (authentication, admission, events, resolution) via this one shared loop.
    //
    // The message below names the check that actually ran — "a blank URL or secret" — rather
    // than `parse_config::hook_of`'s own, superficially similar "only one of {name}_url and
    // {name}_secret" message: that one fires when a config-file operator sets only one of the
    // two keys at all, a different rule from this one, which fires when both keys are present
    // but one is blank (PR #124 round 5, F1). An operator who left `authentication_secret = ""`
    // behind from a template has both keys set and was, before this fix, told the hook "needs
    // both a URL and a secret" — sending them looking for a key they already have.
    for (name, hook) in [
        ("authentication", &options.authentication_hook),
        ("admission", &options.admission_hook),
        ("events", &options.events_hook),
        ("resolution", &options.resolution_hook),
    ] {
        if let Some(hook) = hook {
            if hook.url.trim().is_empty() || hook.secret.trim().is_empty() {
                return Err(format!(
                    "The {} hook has a blank URL or secret (an empty or whitespace-only \
                    string is not a hook credential): hook requests are signed, and an \
                    unsigned hook would be spoofable.",
                    name
                ));
            }

            // A non-blank URL that is not an http or https URL with a host (scheme omitted, as
            // in "provider.example/hooks/auth", or a secret of the form `user:value`) passes the
            // check above, yet `post_hook` cannot send to it, and every request would fail with a
            // 503. `main.rs::parse_config` refuses the same URL first, by its key; this check is
            // for a `ServeOptions` built directly. The URL is never quoted.
            if let Some(problem) = hook_url_problem(&hook.url) {
                return Err(format!(
                    "The {} hook's URL is not an http or https URL with a host ({}): hook \
                    requests are sent to it directly.",
                    name, problem
                ));
            }
        }
    }

    let http = build_hook_client()?;

    let state = Arc::new(AppState {
        mode,
        credentials,
        rebuild_after_lifts: options.rebuild_after_lifts,
        warehouses: Mutex::new(WarehouseRegistry::new(live_warehouse_cap(open_file_limit))),
        authentication_hook: options.authentication_hook,
        admission_hook: options.admission_hook,
        events_hook: options.events_hook,
        resolution_hook: options.resolution_hook,
        http,
        authentication_cache: Mutex::new(HashMap::new()),
        authentication_cache_ttl,
        admission_cache: Mutex::new(AdmissionCache::new(ADMISSION_CACHE_BYTES)),
        admission_cache_ttl,
        heavy: Arc::new(tokio::sync::Semaphore::new(heavy_capacity)),
        rebuilds: Arc::new(tokio::sync::Semaphore::new(REBUILD_SLOTS)),
        heavy_wait: HEAVY_WAIT,
        limits,
        open: options.open,
    });

    // A deletion owed when the warehouse was last served is carried out now, not at the first
    // ref write.
    if let ServeMode::Single(handle) = &state.mode {
        start_serving(&state, handle);
    }

    // `auth_configured` was computed above, before the startup refusal, and is still valid here
    // (a `bool` copy) — used only for the startup-bind warning once the address is actually
    // bound. Reaching this point at all means `auth_configured || options.open` held.

    // The hash check gates correctness; the body cap gates disk-fill abuse (§9.4b R9/D7). It now
    // defaults **on** at the whole-object ceiling: after chunking, the largest legitimate object a
    // client ever PUTs is a `MAX_OBJECT_BYTES` recipe or tree (a blob is below the chunk threshold,
    // a chunk is at most `MAX_CHUNK_BYTES`), so this is a principled default value rather than the
    // old "unlimited unless an operator remembers to cap it". An operator may still raise it for a
    // grandfathered-giant read path or lower it, via `max_body_mb`.
    let app = router(state, DefaultBodyLimit::max(body_limit_bytes(options.max_body_mb)?));

    let listener = tokio::net::TcpListener::bind(&options.addr).await.map_err(|e| {
        let name = if options.config_places.addr {
            config_place("address", "addr")
        } else {
            format!("\"{}\"", options.addr)
        };
        format!("Error while binding {}: {}", name, e)
    })?;

    let bound = listener
        .local_addr()
        .map_err(|e| format!("Error while reading the bound address: {}", e))?;

    if let Some(message) = startup_bind_warning(&bound, auth_configured) {
        tracing::warn!(%bound, "{}", message);
    }

    // The single startup line is machine-readable on purpose: tools (and the tests)
    // parse the port out of it, which is what makes `--addr 127.0.0.1:0` usable.
    println!("forklift-server listening on http://{}", bound);

    use std::io::Write;
    std::io::stdout().flush().ok();

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("The server failed: {}", e))
}

/// The method one [`RouteEntry`] answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Verb {
    Get,
    Put,
    Post,
    Delete,
}

impl Verb {
    fn filter(self) -> MethodFilter {
        match self {
            Verb::Get => MethodFilter::GET,
            Verb::Put => MethodFilter::PUT,
            Verb::Post => MethodFilter::POST,
            Verb::Delete => MethodFilter::DELETE,
        }
    }
}

/// Where a [`RouteEntry`]'s path is mounted: at the server's root, or under the protocol prefix,
/// which is [`SINGLE_PROTOCOL_PREFIX`] in single mode and [`MULTI_PROTOCOL_PREFIX`] in multi mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Mount {
    Root,
    Protocol,
}

/// The serving modes a [`RouteEntry`] is registered in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Modes {
    Both,
    Multi,
}

impl Modes {
    fn includes(self, multi: bool) -> bool {
        match self {
            Modes::Both => true,
            Modes::Multi => multi,
        }
    }
}

/// Whether a [`RouteEntry`] sits behind the authentication layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Access {
    Authenticated,
    /// Open to everyone: no layer runs, and a handler without `Extension<Principal>` serves any
    /// caller. The public routes are pinned by name in the tests.
    Public,
}

/// What a [`RouteEntry`]'s request costs the server: whether it is admitted under the cap of
/// costly requests ([`acquire_heavy`]), and which of its caller's buckets it is charged to
/// ([`RequestLimits`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Cost {
    /// Nothing unbounded on the request path: no history walk, no bundle built, or only a walk
    /// bounded otherwise (`post_holds`'s own cap, the chunk gate's one walk per warehouse).
    Light,
    /// An unbounded history walk, an in-memory bundle, or whole objects read back for as long as
    /// [`whole_objects::MAX_JUDGING_TIME`] on the request path, the redaction apply a ref write
    /// answers after included. Its handler calls [`acquire_heavy`]; a test holds the two
    /// to each other.
    Heavy,
}

/// How a route is put to the admission hook ([`check_admission`]). Each [`ROUTES`] entry states
/// one, so no route is added without that decision; a test holds the handlers to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admission {
    /// A question about the warehouse that hands out no stored content, asked as `read` by the
    /// authentication layer ([`admit_in_layer`]). `pallet_tail`: the path ends in a pallet name,
    /// which the layer parses and sends as the request's `pallet`.
    Read { pallet_tail: bool },
    /// A request for stored content, asked as `fetch` by the authentication layer.
    Fetch { pallet_tail: bool },
    /// The handler asks, with this action, once it has parsed what the hook is told.
    InHandler(&'static str),
    /// Never put to the admission hook.
    Unadmitted,
}

impl Admission {
    /// The action the authentication layer asks the hook, and whether the path ends in a pallet
    /// name; `None` for a route the layer does not admit.
    fn in_layer(self) -> Option<(&'static str, bool)> {
        match self {
            Admission::Read { pallet_tail } => Some(("read", pallet_tail)),
            Admission::Fetch { pallet_tail } => Some(("fetch", pallet_tail)),
            Admission::InHandler(_) | Admission::Unadmitted => None,
        }
    }
}

/// One method on one path the server answers. [`ROUTES`] holds every one of them.
struct RouteEntry {
    verb: Verb,
    path: &'static str,
    mount: Mount,
    modes: Modes,
    access: Access,
    /// The bucket the authentication layer charges the request to ([`authenticate`]). Admission
    /// under the Heavy cap is the handler's own call to [`acquire_heavy`], which a test holds to
    /// this field.
    cost: Cost,
    admission: Admission,
    /// Builds the entry's method router from the entry's own method, so an entry cannot answer a
    /// method it does not name.
    handler: fn(MethodFilter) -> MethodRouter<Arc<AppState>>,
}

const SINGLE_PROTOCOL_PREFIX: &str = "/v1";
const MULTI_PROTOCOL_PREFIX: &str = "/warehouses/{warehouse}/v1";

/// Every route the server answers, and the only place one is registered from: [`router`]
/// registers each entry and nothing else. `docs/format/REMOTE_PROTOCOL.md` carries the same list
/// as its route table, and a test holds the two to each other, holds the crate's source to
/// registering only through this list, and asks the built router which methods each path
/// answers.
const ROUTES: &[RouteEntry] = &[
    RouteEntry {
        verb: Verb::Get,
        path: "/warehouse",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Light,
        admission: Admission::Read { pallet_tail: false },
        handler: |method| on(method, get_warehouse),
    },
    RouteEntry {
        verb: Verb::Post,
        path: "/objects/missing",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Light,
        admission: Admission::Read { pallet_tail: false },
        handler: |method| on(method, post_missing),
    },
    RouteEntry {
        verb: Verb::Post,
        path: "/objects/intact",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Heavy,
        admission: Admission::Read { pallet_tail: false },
        handler: |method| on(method, post_objects_intact),
    },
    RouteEntry {
        verb: Verb::Post,
        path: "/objects/upload-targets",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Light,
        admission: Admission::Read { pallet_tail: false },
        handler: |method| on(method, post_upload_targets),
    },
    RouteEntry {
        verb: Verb::Post,
        path: "/objects/batch",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Heavy,
        admission: Admission::Fetch { pallet_tail: false },
        handler: |method| on(method, post_objects_batch),
    },
    RouteEntry {
        verb: Verb::Get,
        path: "/objects/{hash}",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Light,
        admission: Admission::Fetch { pallet_tail: false },
        handler: |method| on(method, get_object),
    },
    RouteEntry {
        verb: Verb::Put,
        path: "/objects/{hash}",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Light,
        admission: Admission::InHandler("upload"),
        handler: |method| on(method, put_object),
    },
    RouteEntry {
        verb: Verb::Put,
        path: "/withheld/{hash}/recipe",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Light,
        admission: Admission::InHandler("upload"),
        handler: |method| on(method, put_withheld_recipe),
    },
    RouteEntry {
        verb: Verb::Get,
        path: "/signatures/{hash}",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Light,
        admission: Admission::Fetch { pallet_tail: false },
        handler: |method| on(method, get_signature),
    },
    RouteEntry {
        verb: Verb::Put,
        path: "/signatures/{hash}",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Light,
        admission: Admission::InHandler("upload"),
        handler: |method| on(method, put_signature),
    },
    RouteEntry {
        verb: Verb::Put,
        path: "/trust",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Heavy,
        admission: Admission::Unadmitted,
        handler: |method| on(method, put_trust),
    },
    RouteEntry {
        verb: Verb::Post,
        path: "/pallets/{*name}",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Heavy,
        admission: Admission::InHandler("ref_update"),
        handler: |method| on(method, post_ref_update),
    },
    RouteEntry {
        verb: Verb::Delete,
        path: "/pallets/{*name}",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Heavy,
        admission: Admission::InHandler("ref_delete"),
        handler: |method| on(method, delete_ref),
    },
    RouteEntry {
        verb: Verb::Post,
        path: "/holds/{*name}",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Light,
        admission: Admission::Read { pallet_tail: true },
        handler: |method| on(method, post_holds),
    },
    RouteEntry {
        verb: Verb::Post,
        path: "/resolve",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Light,
        admission: Admission::Read { pallet_tail: false },
        handler: |method| on(method, post_resolve),
    },
    RouteEntry {
        verb: Verb::Get,
        path: "/bundles/latest",
        mount: Mount::Protocol,
        modes: Modes::Both,
        access: Access::Authenticated,
        cost: Cost::Light,
        admission: Admission::Fetch { pallet_tail: false },
        handler: |method| on(method, get_bundle),
    },
    RouteEntry {
        verb: Verb::Put,
        path: "/warehouses/{warehouse}",
        mount: Mount::Root,
        modes: Modes::Multi,
        access: Access::Authenticated,
        cost: Cost::Light,
        admission: Admission::InHandler("warehouse_create"),
        handler: |method| on(method, put_warehouse),
    },
    // Liveness only: unauthenticated and warehouse-free on purpose.
    RouteEntry {
        verb: Verb::Get,
        path: "/healthz",
        mount: Mount::Root,
        modes: Modes::Both,
        access: Access::Public,
        cost: Cost::Light,
        admission: Admission::Unadmitted,
        handler: |method| on(method, || async { "ok" }),
    },
];

/// Register every [`ROUTES`] entry for one mount and serving mode. An authenticated entry carries
/// the authentication layer on its own method router, so the layer runs before any extractor: a
/// refused caller's request body is never buffered. A handler that needs to know who is calling
/// takes the `Extension<Principal>` the layer leaves, and refuses without it. The tests pin this
/// shape: one `route(entry.path, answer)` inside a `for` loop over `ROUTES.iter().filter(…)`.
fn register(state: &Arc<AppState>, mount: Mount, multi: bool) -> Router<Arc<AppState>> {
    let mut registered = Router::new();

    for entry in ROUTES.iter().filter(|entry| entry.mount == mount && entry.modes.includes(multi)) {
        let mut answer = (entry.handler)(entry.verb.filter());

        if entry.access == Access::Authenticated {
            answer = answer.route_layer(middleware::from_fn_with_state(
                (Arc::clone(state), entry.cost, entry.admission),
                authenticate,
            ));
        }

        // axum merges a second method router on a path it already holds into the first.
        registered = registered.route(entry.path, answer);
    }

    registered
}

/// The server's router: [`ROUTES`], registered by [`register`], with the protocol mounted at its
/// serving mode's prefix.
fn router(state: Arc<AppState>, body_limit: DefaultBodyLimit) -> Router {
    let multi = matches!(state.mode, ServeMode::Multi { .. });
    let protocol = register(&state, Mount::Protocol, multi);
    let root = register(&state, Mount::Root, multi);

    let app = if multi {
        root.nest(MULTI_PROTOCOL_PREFIX, protocol)
    } else {
        root.nest(SINGLE_PROTOCOL_PREFIX, protocol)
    };

    let app = app
        .layer(body_limit)
        // Objects travel uncompressed on the wire by format (the hash covers the
        // uncompressed form, §4.4), so transport compression is nearly free wins;
        // bundle/batch responses are already zstd streams and mark themselves
        // `content-encoding: identity`, which the layer respects.
        .layer(tower_http::compression::CompressionLayer::new())
        .layer(tower_http::trace::TraceLayer::new_for_http());

    // Outermost, so a storage panic a request raises ends here whatever layer it came through.
    #[cfg(debug_assertions)]
    let app = app.layer(middleware::from_fn(storage_panic_boundary));

    app.with_state(state)
}

/// The authentication layer: refuse the request from its headers alone, or pass it on with its
/// [`Principal`] in the request extensions. A caller whose bucket for the route's cost class is
/// empty ([`RequestLimits`]) is refused here too, with a `429`, before its body is read. A request
/// admitted is charged whatever its handler then answers. A read or fetch route is then put to
/// the admission hook ([`admit_in_layer`]), its refusal also answered before the body is read.
/// See [`router`].
async fn authenticate(
    State((state, cost, admission)): State<(Arc<AppState>, Cost, Admission)>,
    mut request: Request,
    next: Next,
) -> Response {
    let principal = match check_auth(&state, request.headers()).await {
        Ok(principal) => principal,
        Err(error) => return refuse_unread(request, error_response(error)),
    };

    if let Err(throttled) = state.limits.charge(&principal, cost) {
        if throttled.log {
            tracing::warn!(
                caller = ?principal,
                class = ?cost,
                retry_after_secs = throttled.retry_after_secs,
                "a caller was refused for its request limit; further refusals of the same caller and \
                class this minute are not logged"
            );
        }

        return refuse_unread(request, throttled_response(throttled.retry_after_secs));
    }

    if let Some((action, pallet_tail)) = admission.in_layer() {
        if let Err(error) =
            admit_in_layer(&state, &mut request, &principal, action, pallet_tail).await
        {
            return refuse_unread(request, error_response(error));
        }
    }

    request.extensions_mut().insert(principal);
    next.run(request).await
}

/// Put a read or fetch to the admission hook, from the route's path parameters alone. What the
/// hook is told is checked first with the handlers' own pure checks, the warehouse id and, for a
/// route ending in a pallet name, the name, so the hook only ever sees a valid id and reference;
/// a failure is a `422` and the hook is not asked. The warehouse is not resolved here: resolving
/// takes a registry reference and may touch the disk, so a well-formed id naming no warehouse is
/// asked about, and a denied caller reads `403` where the handler would have answered `404`.
async fn admit_in_layer(
    state: &AppState,
    request: &mut Request,
    principal: &Principal,
    action: &'static str,
    pallet_tail: bool,
) -> Result<(), HandlerError> {
    if state.admission_hook.is_none() {
        return Ok(());
    }

    // A path that does not decode is the caller's: answered with the rejection's own status, the
    // one the handler's extractor answers when no hook is configured, and its text.
    let Path(params) = request
        .extract_parts::<Path<PathParams>>()
        .await
        .map_err(|rejection| (rejection.status(), rejection.body_text()))?;

    if let Some(id) = params.get("warehouse") {
        validate_warehouse_id(id)?;
    }

    let pallet = if pallet_tail {
        let name = param(&params, "name")?;
        pallet_utils::PalletRef::parse(&name).map_err(unprocessable)?;
        Some(name)
    } else {
        None
    };

    ask_admission(state, admission_request(&params, principal, action, pallet.as_deref()), true)
        .await
}

/// Answer `request` with `refusal` without reading its body first: a body still arriving is read
/// and thrown away in the background ([`discard_refused_body`]), so a client still writing reads
/// the refusal rather than a broken pipe.
fn refuse_unread(request: Request, refusal: Response) -> Response {
    let body = request.into_body();

    if !body.is_end_stream() {
        tokio::spawn(discard_refused_body(
            body,
            REFUSED_BODY_DISCARD_TIME,
            REFUSED_BODY_DISCARD_BYTES,
        ));
    }

    refusal
}

/// The `429` of a caller whose request limit is spent: `Retry-After` is the time its next request
/// takes to refill.
fn throttled_response(retry_after_secs: u64) -> Response {
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(error_body(
            "This caller has sent more requests than the server's request limit allows. Try again \
            after the time Retry-After gives."
                .to_string(),
        )),
    )
        .into_response();
    response
        .headers_mut()
        .insert(axum::http::header::RETRY_AFTER, HeaderValue::from(retry_after_secs));

    response
}

/// How long, and how many bytes, one refused request's body is read and thrown away.
const REFUSED_BODY_DISCARD_TIME: std::time::Duration = std::time::Duration::from_secs(5);
const REFUSED_BODY_DISCARD_BYTES: usize = 128 * 1024 * 1024;

/// Read a refused request's body and keep none of it. Closing the connection on a client still
/// writing would break its pipe before it reads the refusal, and it would report a network failure
/// instead of a bad token. Past either bound the connection closes and that client does see the
/// failure. The bounds are per request: a body finished inside them leaves the connection open for
/// the next request, as any refusal does, so limiting the request rate of a peer that fails
/// authentication stays the proxy's job ([`RequestLimits`] charges only authenticated callers).
async fn discard_refused_body(body: Body, time: std::time::Duration, bytes: usize) {
    use tokio_stream::StreamExt;

    let mut frames = body.into_data_stream();
    let mut discarded = 0;

    let _ = tokio::time::timeout(time, async {
        while let Some(Ok(chunk)) = frames.next().await {
            discarded += chunk.len();

            if discarded >= bytes {
                break;
            }
        }
    })
    .await;
}

/// The startup-log risk to warn about for a bound address, or `None` when there is nothing to
/// say. A loopback bind is never warned about regardless of auth (that is the ordinary
/// single-team self-host case this head is designed for); a non-loopback bind always is, on
/// either side of the auth question: with a token configured, requests — including the bearer
/// itself — still travel as plaintext HTTP unless the operator puts a TLS-terminating proxy in
/// front of this process; with none configured — which, since `serve`'s startup check above
/// refuses to bind at all otherwise, can only mean the operator passed `--open`/`open = true` —
/// every request is served as `Principal::Open` to whoever can reach the address at all.
fn startup_bind_warning(
    bound: &std::net::SocketAddr,
    auth_configured: bool,
) -> Option<&'static str> {
    if bound.ip().is_loopback() {
        return None;
    }

    if auth_configured {
        Some(
            "serving a non-loopback address: the bearer token still travels as plaintext HTTP \
            unless a TLS-terminating proxy sits in front of this process",
        )
    } else {
        Some(
            "serving a non-loopback address with no token, operator tokens, or authentication \
            hook configured, and `open` explicitly set: every request is served as \
            Principal::Open",
        )
    }
}

/// Resolve when the process should shut down (SIGINT/ctrl-c, or SIGTERM on Unix), so
/// in-flight transfers drain instead of being severed.
async fn shutdown_signal() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = interrupt => {}
        _ = terminate => {}
    }
}

/// Parse the operator-token file: a TOML `[operators_sha256]` table of `"<SHA-256 of the
/// token>" = "<office identifier>"` entries, in file order. The tokens are transport secrets;
/// only their digests live here, server-side, and never in the tracked office metadata.
/// [`Credentials::new`] refuses a blank identifier and a digest bound twice.
///
/// An `[operators]` table, the plaintext form this file had before, is refused by name rather
/// than ignored, and so is anything else outside the `[operators_sha256]` table: a token in the
/// wrong place is never read as no token.
///
/// Every refusal here is built from fixed text, `name` (how the file is named: by its quoted
/// path, or by the config key that gave it) and a line number, and never from the file's
/// content: no key, table name, value or parser message, since any of them may be a token in
/// the wrong place. The `the_token_file_never_echoes_its_content` canary grid pins it.
fn parse_operator_tokens(path: &str, name: &str) -> Result<Vec<(TokenDigest, String)>, String> {
    let named = sentence_start(name);
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("Error while reading {}: {}", name, e))?;

    let doc: toml_edit::DocumentMut = content
        .parse()
        .map_err(|e| format!("{} is not valid TOML{}.", named, toml_error_line(&content, &e)))?;

    if doc.contains_key("operators") {
        return Err(format!(
            "{} has an [operators] table of plaintext tokens, but \
            forklift-server holds no plaintext credential: move each entry to an \
            [operators_sha256] table, keyed by the token's SHA-256 digest (64 lowercase hex \
            characters).",
            named
        ));
    }

    if doc.as_table().iter().any(|(key, _)| key != "operators_sha256") {
        return Err(format!(
            "{} holds something other than an [operators_sha256] table, which is all it may \
            hold.",
            named
        ));
    }

    let Some(operators) = doc.get("operators_sha256").and_then(|item| item.as_table()) else {
        return Err(format!(
            "{} has no [operators_sha256] table (\"<SHA-256 of the token>\" = \
            \"<identifier>\").",
            named
        ));
    };

    let mut tokens = Vec::new();

    for (digest, identifier) in operators.iter() {
        let digest = TokenDigest::parse_hex(digest)
            .map_err(|e| format!("{} has an invalid key: {}.", named, e))?;

        // An identifier is kept untrimmed: `authority_utils::office_user_of` matches it by exact
        // equality against the office roster, so a trimmed one could never match again.
        let identifier = identifier
            .as_str()
            .ok_or(format!("{} maps a token digest to a non-string value.", named))?;

        tokens.push((digest, identifier.to_string()));
    }

    Ok(tokens)
}

/// Where a TOML parse error lies, as ` (line N)`, or nothing when the parser names no place. The
/// parser's own message is never used: it quotes the offending line, and a file holding a
/// secret, a token or a hook's MAC key, must not have that line printed. The no-place arm is
/// fixed text that no test reaches.
pub(crate) fn toml_error_line(content: &str, error: &toml_edit::TomlError) -> String {
    match error.span() {
        Some(span) => format!(" (line {})", line_of(content, span.start)),
        None => String::new(),
    }
}

/// The 1-based line of a byte offset into `content`.
pub(crate) fn line_of(content: &str, offset: usize) -> usize {
    content.as_bytes()[..offset.min(content.len())].iter().filter(|&&b| b == b'\n').count() + 1
}

/// Build the JSON error response of a handler error. A `503` says when to try again: each one is
/// a refusal for now (a warehouse drained for the redaction deleter, under maintenance, or not
/// yet servable), never for good. A [`damage_refusal`] is the exception: no retry mends it, so it
/// says no time, and a client takes it as an answer.
///
/// A `500` is the server's own fault, and its message is the reader's: it may name this host's
/// directories, a pack index among them, and a classified refusal's next step there is the
/// operator's, not the client's (a damaged ref's is `forklift heal`). So the client is told only
/// that the server failed, with no code, and the message is logged. A refusal meant for the
/// requester is answered at its own status by its handler ([`bundle_refusal`]).
fn error_response(error: HandlerError) -> Response {
    let status = error.0;
    let damaged = is_damage(&error.1);
    let body = if status == StatusCode::INTERNAL_SERVER_ERROR {
        tracing::error!(message = %error.1, "a request failed on a fault of the server's own");
        fault_body()
    } else {
        error_body(error.1)
    };
    let mut response = (status, Json(body)).into_response();

    if status == StatusCode::SERVICE_UNAVAILABLE && !damaged {
        response
            .headers_mut()
            .insert(axum::http::header::RETRY_AFTER, HeaderValue::from(RETRY_AFTER_SECONDS));
    }

    response
}

/// The JSON body of a `500` that is the server's own fault ([`error_response`]): a fixed text and
/// no code.
fn fault_body() -> ErrorResponse {
    ErrorResponse { error: FAULT_MESSAGE.to_string(), code: None, next_step: None }
}

/// The partial bundle of `hashes` a batch answers with, at most [`BATCH_BYTE_BUDGET`] and one
/// object, its failure classified by [`bundle_refusal`].
fn partial_bundle(hashes: &[String]) -> Result<bundle_utils::PartialBundle, HandlerError> {
    bundle_utils::build_partial_bundle(hashes, BATCH_BYTE_BUDGET).map_err(bundle_refusal)
}

/// A partial bundle that could not be built: a `422` when the request asked for an object over
/// the object ceiling, which no bundle may carry, since that refusal is the requester's and
/// repeats on every retry; else a fault of the server's own ([`internal`]).
fn bundle_refusal(error: String) -> HandlerError {
    match forklift_core::error::deframe(&error) {
        Some((code, _, _)) if code == scope_utils::CODE_OVERSIZED_TRANSPORT_UNSUPPORTED => {
            (StatusCode::UNPROCESSABLE_ENTITY, error)
        }
        _ => internal(error),
    }
}

/// What a client is told of a fault of the server's own ([`fault_body`]).
const FAULT_MESSAGE: &str =
    "The server failed to answer the request. Its operator can find the cause in the server's log.";

/// Build the JSON error body, threading a classified refusal's stable code (§7.4) onto the wire.
/// A `forklift-core` refusal reaches this head as a sentinel-framed message; decoding it here sets
/// the additive `code`/`next_step` fields machine-readably and puts the de-framed human text in
/// `error` — so a server-side refusal classifies on the client with the same code and exit code as
/// a local one, and the raw frame never leaks into the body. A plain message passes through with no
/// code (an older client simply ignores the absent fields).
///
/// Trust-boundary note: `deframe` decodes *any* handler message that happens to start with the
/// sentinel prefix, regardless of where that `String` originated. That is safe today only because
/// every framed message is refusal text minted by this codebase's own sanitized constructors
/// (`CoreError::refusal`/its bridge shim) and returned solely to the requester whose own action
/// triggered it — never third-party or attacker-supplied content. Keep it that way: a future error
/// path that let outside-influenced text reach byte zero of a handler's message could spoof a
/// `code`/`next_step` pair here.
fn error_body(message: String) -> ErrorResponse {
    match forklift_core::error::deframe(&message) {
        Some((code, human, next_step)) => ErrorResponse {
            error: human.to_string(),
            code: Some(code.to_string()),
            next_step: Some(next_step.to_string()),
        },
        None => ErrorResponse { error: message, code: None, next_step: None },
    }
}

/// The refusal for a ref update whose old head is not the pallet's head: classified, so the client
/// can branch to `lower`.
fn pallet_moved(current: Option<&str>, expected: Option<&str>) -> HandlerError {
    (StatusCode::CONFLICT, pallet_utils::pallet_moved_refusal(current, expected).into())
}

/// Whether user pallet `bare` is deleted at `head`: its tombstone holds that head. What a retried
/// delete whose first try landed finds.
fn already_deleted(bare: &str, head: &str) -> Result<bool, HandlerError> {
    let tombstones =
        forklift_core::util::tombstone_utils::read_tombstones().map_err(damage_refusal)?;

    Ok(tombstones.named.get(bare).map(String::as_str) == Some(head))
}

/// [`pallet_moved`], unless the pallet expected at a head is gone because it was deleted here: then
/// a refusal naming the deletion, since lowering cannot resolve it (a lift after a lower would be
/// a creation, which the tombstone binds).
fn pallet_moved_or_deleted(
    namespace: pallet_utils::PalletNamespace,
    bare: &str,
    current: Option<&str>,
    expected: Option<&str>,
) -> HandlerError {
    if current.is_some() || expected.is_none() || namespace != pallet_utils::PalletNamespace::User {
        return pallet_moved(current, expected);
    }

    match forklift_core::util::tombstone_utils::read_tombstones() {
        Ok(tombstones) => match tombstones.named.get(bare) {
            Some(head) => (
                StatusCode::CONFLICT,
                pallet_utils::pallet_deleted_refusal(bare, head, true).into(),
            ),
            None => pallet_moved(current, expected),
        },
        Err(error) => damage_refusal(error),
    }
}

/// The refusal for a creation of a pallet deleted on this head whose tombstone still stands: a `409`
/// unless the writer acknowledged the tombstone and the new head descends from its head.
fn pallet_deleted(pallet: &str, head: &str, acknowledged: bool) -> HandlerError {
    (
        StatusCode::CONFLICT,
        pallet_utils::pallet_recreation_refusal(pallet, head, acknowledged, true).into(),
    )
}

/// The refusal for a ref update whose audit consumed an office head that moved before the write:
/// the pallet did not move, but the office state the audit trusted did. The same wording as the
/// Lambda head's.
fn office_moved(current: Option<&str>) -> HandlerError {
    (
        StatusCode::CONFLICT,
        pallet_utils::remote_ahead_refusal(format!(
            "The office pallet moved during the audit: its head is now {}. Lower and retry.",
            current.unwrap_or("unborn")
        ))
        .into(),
    )
}

/// The refusal for a ref update whose audit consumed a trust anchor that changed before the
/// write (established, or replaced by a re-genesis). The same wording as the Lambda head's.
fn anchor_moved() -> HandlerError {
    (
        StatusCode::CONFLICT,
        "The trust anchor changed during the audit; re-read the warehouse and retry.".to_string(),
    )
}

/// Resolve a root the command line names to an absolute path, for entering it as a storage-root
/// scope. It judges nothing: [`open_root`] does, and prepare asks core's own check.
pub(crate) fn canonical_root(root: &str) -> Result<PathBuf, String> {
    canonical_root_as(root, &format!("\"{}\"", root))
}

/// [`canonical_root`], naming `root` in its refusal as `name`.
fn canonical_root_as(root: &str, name: &str) -> Result<PathBuf, String> {
    std::fs::canonicalize(root).map_err(|e| format!("Error while resolving {}: {}", name, e))
}

/// Open the warehouse at `root`, the one way `serve --root`, `bundle` and `gc` take their root:
/// resolved to an absolute path, then judged by core's gate before anything in it is read, written
/// or locked, so anything there but a warehouse is refused with a next step for this server. The
/// caller holds the result for as long as it works there.
pub(crate) fn open_root(root: &str) -> Result<warehouse_utils::OpenedWarehouse, String> {
    open_root_as(root, &format!("\"{}\"", root))
}

/// [`open_root`], naming `root` as `name` where it does not resolve. Past that, it is a real
/// path, and the refusals quote the path it resolved to.
fn open_root_as(root: &str, name: &str) -> Result<warehouse_utils::OpenedWarehouse, String> {
    let resolved = canonical_root_as(root, name)?;
    Ok(warehouse_utils::open_warehouse_root(&resolved, warehouse_utils::Head::Server)?)
}

/// Whether `root` holds a warehouse. A bay's working directory holds a `.forklift` folder too, so
/// the shared classifier decides, never the folder's mere presence: a bay is never served,
/// adopted or reported as an existing warehouse. A `.forklift` that cannot be classified (a
/// broken redirect, an unreadable entry) is not a warehouse either: it is never served, and a
/// creation finds the name taken.
fn holds_warehouse(root: &std::path::Path) -> bool {
    matches!(
        bay_utils::classify_forklift(&root.join(FOLDER_NAME_FORKLIFT_ROOT)),
        Ok(bay_utils::ForkliftKind::Warehouse)
    )
}

/// Whether nothing stands at `root`, or only an empty folder: what a creation would take.
///
/// # Returns
/// * `Ok(bool)`              - Whether a creation would take `root`.
/// * `Err(std::io::Error)`   - `root` could not be checked.
fn is_missing_or_empty_folder(root: &std::path::Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
        Ok(meta) if meta.is_dir() => Ok(std::fs::read_dir(root)?.next().is_none()),
        Ok(_) => Ok(false),
    }
}

/// Map a trust install that did not land to the answer a ref update gives for the same condition:
/// a `409` when the office or the anchor it was judged against moved, or when a pallet head here
/// stands outside the anchor's boundary (it wrote nothing), and a 500 when a write failed.
fn trust_install_refusal(error: RefUpdateError) -> HandlerError {
    match error {
        RefUpdateError::OfficeMoved { found } => office_moved(found.as_deref()),
        RefUpdateError::AnchorMoved => anchor_moved(),
        // The boundary is the client's, and whether its history holds this head is not known here,
        // so this names what is outside the listed heads and promises no way out.
        RefUpdateError::PalletsMoved { pallet, found } => (
            StatusCode::CONFLICT,
            format!(
                "Pallet \"{}\" here is at {}, which the trust anchor's boundary does not hold: \
            installing the anchor would leave that history outside trust. Nothing was written.",
                pallet.to_wire(),
                found
            ),
        ),
        moved @ (RefUpdateError::Moved(_)
        | RefUpdateError::Incomplete { .. }
        | RefUpdateError::WitnessMoved { .. }
        | RefUpdateError::Deleted { .. }
        | RefUpdateError::Backward { .. }) => (StatusCode::CONFLICT, moved.to_string()),
        // Refused however often it is sent, as a ref update naming redacted content is.
        refused @ RefUpdateError::Redacted { .. } => unprocessable(refused.into()),
        RefUpdateError::Failed(message) => damage_refusal(message),
    }
}

/// Refuse a re-genesis over a trust file copy that a newer Forklift wrote, which the install would
/// refuse uncoded and a request would answer as a 500: answered as a 409 that names the operator's
/// remedy (no wait ends it, so no `Retry-After`), the cause going to the log. A root never served with such a copy is not served at all ([`WarehouseHandle::serving`]),
/// and a first anchor is not reached over a standing copy: the anchor's read refuses it as lost.
fn refuse_newer_trust_copy() -> Result<(), HandlerError> {
    // A copy that does not read is left to the install, which refuses it with the read error.
    match office_utils::copy_written_by_newer().ok().flatten() {
        Some(reason) => {
            tracing::error!(%reason, "a trust install was refused: the trust file's copy");
            Err((StatusCode::CONFLICT, "The trust anchor cannot be installed here: a newer version of Forklift \
                wrote this warehouse's copy of its trust file. The server's operator has to upgrade this server."
                .to_string()))
        }
        None => Ok(()),
    }
}

/// The `409` for a trust anchor that would replace a different one without being its re-genesis.
fn trust_one_way_door() -> HandlerError {
    (
        StatusCode::CONFLICT,
        "This warehouse already has a different trust anchor; trust is a one-way \
        door and cannot be replaced."
            .to_string(),
    )
}

/// Whether `PUT /v1/trust` wrote `requested`, from what its install returned. An install found
/// already in place, or refused because the office or the anchor moved while the anchor on disk is
/// now the requested one, was an identical request's (or a bay's) doing: `Ok(false)`, the `200`
/// with no event a request arriving after it gets. One refused while the anchor on disk is now one
/// `requested` is no re-genesis of gets the answer such a later request gets, the one-way door. A
/// re-genesis of the held anchor that found the office elsewhere than it adopts is the `422` a
/// client may answer by lifting the office there.
/// Any other refusal is the request's own answer, as is a refusal whose anchor cannot be read back.
fn trust_install_outcome(
    installed: Result<office_utils::TrustInstalled, RefUpdateError>,
    requested: &TrustAnchorDto,
) -> Result<bool, HandlerError> {
    match installed {
        Ok(office_utils::TrustInstalled::Written) => Ok(true),
        Ok(office_utils::TrustInstalled::AlreadyInPlace(copy)) => {
            log_trust_copy(copy);
            Ok(false)
        }
        Err(error @ (RefUpdateError::OfficeMoved { .. } | RefUpdateError::AnchorMoved)) => {
            match office_utils::read_trust_anchor()
                .map(|held| held.as_ref().map(TrustAnchorDto::from))
            {
                Ok(Some(held)) if held == *requested => Ok(false),
                Ok(Some(held))
                    if requested.prior_genesis.as_deref() != Some(held.genesis.as_str()) =>
                {
                    Err(trust_one_way_door())
                }
                Ok(Some(_)) => Err(match error {
                    RefUpdateError::OfficeMoved { found } => {
                        unprocessable(office_utils::adopts_mismatch(
                            requested.adopts.as_deref(),
                            found.as_deref(),
                        ))
                    }
                    error => trust_install_refusal(error),
                }),
                _ => Err(trust_install_refusal(error)),
            }
        }
        Err(error) => Err(trust_install_refusal(error)),
    }
}

/// Tell the operator, in the log, that a trust anchor already in place stands beside a copy only
/// `forklift heal` settles, or one that was not checked. A request that finds it so is still
/// answered as in place: its anchor is, and its client can do nothing about the copy.
fn log_trust_copy(copy: office_utils::TrustCopyLevel) {
    let root = forklift_core::globals::warehouse_root();

    match copy {
        office_utils::TrustCopyLevel::Unchanged | office_utils::TrustCopyLevel::Written => {}
        office_utils::TrustCopyLevel::LeftForHeal => tracing::warn!(
            root = %root.display(),
            "the trust file's copy does not match the trust file, and it was not written; run \"forklift heal\" \
            in the warehouse's folder to see what stands"
        ),
        office_utils::TrustCopyLevel::Unread(reason) => tracing::warn!(
            root = %root.display(), reason = %forklift_core::error::rendered_frames(&reason),
            "the trust file's copy was not checked or written; once the reason is fixed, run \"forklift heal\" in \
            the warehouse's folder"
        ),
    }
}

/// Where each redaction on this warehouse's `@redactions` stands here, for the handshake. An applied
/// one is deleted once its object is gone from the store and the deletion owes none of its chunks
/// (a deletion cut short after its recipe went leaves them, for the next one to delete), and its
/// deletion is owed while a copy is still there: the deleter has yet to run, could not drain the
/// warehouse, or keeps a copy a bay here still holds. Nothing is walked: what holds a pending one
/// is the scan's business after each ref write, not every handshake's. A cell this build cannot
/// read is not reported.
///
/// While an apply is owed, `warehouse` serves no content ([`await_applies`]), and that apply may
/// still apply any unapplied one: each is reported undecided.
fn served_redactions(warehouse: &WarehouseHandle) -> Result<Vec<ServedRedaction>, HandlerError> {
    // The order matters. For a redaction pushed through this server, or recorded before it started,
    // an apply that has not decided it shows as owed below; one that applied it shows in the record
    // read after.
    let recorded = redaction_utils::read_redactions().map_err(internal)?;
    ref_write_test_checkpoint(HANDSHAKE_LISTED_SEAM);
    let unapplied = match warehouse.applies_closed() {
        true => ServedRedactionState::Undecided,
        false => ServedRedactionState::Pending,
    };
    ref_write_test_checkpoint(HANDSHAKE_OWED_SEAM);
    let applied = read_applied()?;
    // Deleted is claimed only on seeing the object and its owed chunks absent: a journal or a store
    // that cannot be read reports the deletion owed, as a handshake must not fail over one object.
    let owing_chunks = redaction_deleter::recipes_owing_chunks();

    recorded
        .redactions
        .iter()
        .map(|attributed| {
            let hash = attributed.redaction.hash.clone();
            let state = match applied.contains(&hash) {
                false => unapplied,
                true => match (file_utils::does_object_exist(&hash), &owing_chunks) {
                    (Ok(false), Ok(owing)) if !owing.contains(&hash) => {
                        ServedRedactionState::Deleted
                    }
                    _ => ServedRedactionState::DeletionOwed,
                },
            };

            Ok(ServedRedaction { hash, state })
        })
        .collect()
}

/// What this head withholds, for the handshake: each hash with the host's statement, its deletion
/// owed while the store still holds a copy, or while the deletion owes a chunk of it (as for an
/// applied redaction, see [`served_redactions`]). A store or a journal that cannot be read reports
/// the deletion owed, as a handshake must not fail over one object.
fn served_withheld() -> Result<Vec<ServedWithholding>, HandlerError> {
    let owing_chunks = redaction_deleter::recipes_owing_chunks();

    let withheld = read_withheld()?;

    Ok(withheld
        .entries()
        .map(|(hash, statement)| ServedWithholding {
            hash: hash.clone(),
            statement: statement.clone(),
            state: match (file_utils::does_object_exist(hash), &owing_chunks) {
                (Ok(false), Ok(owing)) if !owing.contains(hash) => ServedWithholdingState::Deleted,
                _ => ServedWithholdingState::DeletionOwed,
            },
            chunks: withheld.digest(hash).and_then(|digest| digest.known()).map(str::to_string),
        })
        .collect())
}

/// The redactions this warehouse applied, read for a request that serves or takes objects by hash.
fn read_applied() -> Result<AppliedSet, HandlerError> {
    applied_redactions::read_applied().map_err(internal)
}

/// What this head withholds ([`withholding`]), read for a request that serves or takes objects by
/// hash.
fn read_withheld() -> Result<WithheldSet, HandlerError> {
    withholding::read_withheld().map_err(internal)
}

/// Refuse a request naming `hash` with a `410`, when a redaction this warehouse applied names it,
/// or with a `451`, when its host withholds it: its bytes are not served or taken, whether or not
/// they are deleted yet. A redaction wins, since it is for good.
fn refuse_removed(
    applied: &AppliedSet,
    withheld: &WithheldSet,
    hash: &str,
) -> Result<(), HandlerError> {
    if applied.contains(hash) {
        return Err((StatusCode::GONE, applied_redactions::served_refusal(hash)));
    }

    match withheld.statement(hash) {
        Some(statement) => Err((
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
            withholding::served_refusal(hash, statement),
        )),
        None => Ok(()),
    }
}

/// Of `hashes`, the chunks `warehouse` serves as absent: those only removed recipes name (an
/// applied redaction's or a withheld one's), while their deletion is owed
/// ([`redaction_deleter::withheld_chunks`]). They are not refused (neither a ban nor a takedown
/// extends to a chunk), so they are answered as the deletion will leave them, absent. Run in a
/// request's blocking closure, beside its read of `removed`, the applied redactions and withheld
/// hashes ([`withholding::removed_from`]).
///
/// The candidates are read again whenever the removed set differs from theirs, which is cheap,
/// and not at all while nothing is removed: then no deletion ever ran, and no journal was written.
/// Only a request naming a candidate needs the live set, walked once per ref write here (a walk
/// a ref write overlapped is never kept) and at most every [`CHUNK_GATE_TTL`], one walk at a time.
fn withheld_among(
    warehouse: &WarehouseHandle,
    removed: &AppliedSet,
    hashes: &[String],
) -> Result<std::collections::HashSet<String>, HandlerError> {
    use std::sync::atomic::Ordering;

    if removed.is_empty() {
        return Ok(std::collections::HashSet::new());
    }

    // The withheld chunks among `hashes` when the gate knows them now, or else the candidates
    // for this removed set, which a walk is to judge.
    type Answer = Result<std::collections::HashSet<String>, std::collections::HashSet<String>>;
    let answer = |gate: &mut ChunkGate| -> Result<Answer, HandlerError> {
        if gate.basis.as_ref() != Some(removed) {
            gate.candidates = redaction_deleter::withheld_candidates(removed).map_err(internal)?;
            gate.basis = Some(removed.clone());
            gate.withheld = None;
        }

        let asked: Vec<&String> =
            hashes.iter().filter(|hash| gate.candidates.contains(*hash)).collect();
        if asked.is_empty() {
            return Ok(Ok(std::collections::HashSet::new()));
        }

        match &gate.withheld {
            Some((started, at, withheld))
                if *started == warehouse.ref_writes_started.load(Ordering::SeqCst)
                    && at.elapsed() < CHUNK_GATE_TTL =>
            {
                Ok(Ok(asked.into_iter().filter(|hash| withheld.contains(*hash)).cloned().collect()))
            }
            _ => Ok(Err(gate.candidates.clone())),
        }
    };

    if let Ok(withheld) = answer(&mut lock_gate(warehouse))? {
        return Ok(withheld);
    }

    let _walk = warehouse.chunk_gate_walk.lock().unwrap_or_else(std::sync::PoisonError::into_inner);

    // Another request may have walked while this one waited. The candidates come from the same
    // look, under the same lock, that matched them to this removed set.
    let candidates = match answer(&mut lock_gate(warehouse))? {
        Ok(withheld) => return Ok(withheld),
        Err(candidates) => candidates,
    };

    // Started read before finished: equal, no write was in flight once both were read.
    let started = warehouse.ref_writes_started.load(Ordering::SeqCst);
    let settled = started == warehouse.ref_writes_finished.load(Ordering::SeqCst);
    let at = std::time::Instant::now();

    let withheld =
        redaction_deleter::withheld_among_candidates(&candidates, removed).map_err(internal)?;
    let among = hashes.iter().filter(|hash| withheld.contains(*hash)).cloned().collect();

    let mut gate = lock_gate(warehouse);
    if settled && gate.basis.as_ref() == Some(removed) {
        gate.withheld = Some((started, at, withheld));
    }

    Ok(among)
}

/// The chunk gate of `warehouse`, locked.
fn lock_gate(warehouse: &WarehouseHandle) -> std::sync::MutexGuard<'_, ChunkGate> {
    warehouse.chunk_gate.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Counts a ref write here for the chunk gate ([`withheld_among`]): started when it is made, and
/// finished when the blocking closure making it drops this, landed or not, even if the request is
/// gone. Every handler that writes a pallet head or the office takes one: a ref update, a pallet
/// deletion and a trust install.
struct RefWriteCounted(Arc<WarehouseHandle>);

impl RefWriteCounted {
    fn start(warehouse: &Arc<WarehouseHandle>) -> Self {
        warehouse.ref_writes_started.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        RefWriteCounted(Arc::clone(warehouse))
    }
}

impl Drop for RefWriteCounted {
    fn drop(&mut self) {
        self.0.ref_writes_finished.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Map an internal storage error to a 500, unless it is a host record's damage: that is the `503`
/// of [`damage_refusal`], wherever it surfaced, so no read of a damaged record is answered as a
/// fault of the server's own.
fn internal(message: String) -> HandlerError {
    damage_refusal(message)
}

/// A 500 for `message`, with no regard for its code.
fn server_fault(message: String) -> HandlerError {
    (StatusCode::INTERNAL_SERVER_ERROR, message)
}

/// The refusal codes of a host record that is lost or damaged, or of an object its store cannot
/// read (a damaged pack file), which only the server's operator repairs: the set a client names the
/// remote's operator for, too.
const DAMAGE_CODES: &[forklift_core::error::RefusalCode] = forklift_core::error::SERVED_DAMAGE;

/// Whether `message` is a refusal of one of the [`DAMAGE_CODES`].
fn is_damage(message: &str) -> bool {
    forklift_core::error::deframe(message)
        .is_some_and(|(code, _, _)| DAMAGE_CODES.iter().any(|damage| damage.as_str() == code))
}

/// The operator's remedy for a damaged host record, as a client is told it: the server's own
/// directories are not named over the wire, so the warehouse is a placeholder. The sealed and
/// unavailable records name their step by damage class (`forklift heal` for the damage heal mends,
/// none for the rest), and that step, `own`, names no path, so it is kept. A served root is full,
/// so neither a stray fetch scope nor an origin record in one has a command that mends it: what
/// the operator does is in the message.
fn operator_remedy(code: forklift_core::error::RefusalCode, own: &str) -> String {
    use forklift_core::error::RefusalCode;
    match code {
        RefusalCode::TombstonesDamaged => {
            "forklift-server tombstone repair --root <warehouse>".to_string()
        }
        RefusalCode::WithheldDamaged => {
            "forklift-server withhold repair --root <warehouse>".to_string()
        }
        RefusalCode::ObjectUnreadable => "forklift heal".to_string(),
        // The served root's own position names heal; another bay's names nothing, since a heal in
        // the warehouse's root does not reach it.
        RefusalCode::SealedDamaged
        | RefusalCode::UnavailableDamaged
        | RefusalCode::RedactionsAppliedDamaged
        | RefusalCode::BayPositionDamaged => own.to_string(),
        // The trust file's own next step names no path.
        RefusalCode::TrustDamaged => own.to_string(),
        RefusalCode::FetchScopeStray
        | RefusalCode::OriginDamaged
        | RefusalCode::SignatureDamaged => String::new(),
        _ => unreachable!("not a damage code"),
    }
}

/// What a client is told of the damage: a fixed text per code, never the reader's own message. The
/// readers name the files they read, by their paths on this host, and no directory of the server's
/// is named over the wire; the reader's message is logged ([`damage_refusal`]).
fn damage_message(code: forklift_core::error::RefusalCode) -> String {
    use forklift_core::error::RefusalCode;
    match code {
        RefusalCode::ObjectUnreadable =>
            "An object this request needs cannot be read from the warehouse's store: it is missing there, or a pack file holding it is damaged.".to_string(),
        RefusalCode::FetchScopeStray =>
            "The warehouse is recorded as full but holds a fetch scope, which only a sparse warehouse has, so what it has fetched cannot be told, and the request was refused. Deleting the fetch scope file from the warehouse's configuration ends it.".to_string(),
        RefusalCode::SealedDamaged =>
            "The warehouse's record of the objects it holds by hash alone does not read, so which those are cannot be told, and the request was refused.".to_string(),
        RefusalCode::UnavailableDamaged =>
            "The warehouse's record of content it cannot get does not read, so what it lacks cannot be told, and the request was refused.".to_string(),
        RefusalCode::RedactionsAppliedDamaged =>
            "The warehouse's record of the redactions it applied does not read, so which content it removed cannot be told, and the request was refused.".to_string(),
        RefusalCode::OriginDamaged =>
            "The warehouse is recorded as full but holds an origin record, which only a partial warehouse has, so content its pallets reach may be absent; the record does not read, and the request was refused. Its operator can serve a full clone in its place.".to_string(),
        RefusalCode::BayPositionDamaged =>
            "A record of which pallet one of the warehouse's working trees stands on does not read, so the request was refused.".to_string(),
        RefusalCode::TombstonesDamaged =>
            "The warehouse's list of deleted pallets, or the mark beside it that records the warehouse as served, is missing or does not read, so which history it keeps for them cannot be told, and the request was refused.".to_string(),
        RefusalCode::WithheldDamaged =>
            "The warehouse's record of what its head withholds is missing or does not read, so what may be served cannot be told, and the request was refused.".to_string(),
        RefusalCode::TrustDamaged =>
            "The warehouse's trust file, or the copy beside it, is lost or does not read, so what it trusts cannot be told, and the request was refused.".to_string(),
        RefusalCode::SignatureDamaged =>
            "A signature the warehouse holds does not read, so what signed its parcel cannot be told, and the request was refused. Its operator restores the warehouse's objects from a backup.".to_string(),
        _ => unreachable!("not a damage code"),
    }
}

/// Map an error from a read of a host record: a `503` carrying its code and the operator's remedy
/// ([`operator_remedy`]) when the record is damaged (a frame of one of the [`DAMAGE_CODES`], at the
/// start of `message` or wrapped inside it), with no `Retry-After`
/// ([`error_response`]), since only the operator's repair mends it; any other error is a 500
/// ([`server_fault`]). The damage itself is logged, with the local next step.
fn damage_refusal(message: String) -> HandlerError {
    match damage_in(&message) {
        Some((code, step)) => {
            tracing::error!(%message, "a host record or the store is damaged");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                forklift_core::error::CoreError::refusal(
                    code,
                    damage_message(code),
                    operator_remedy(code, &step),
                )
                .into(),
            )
        }
        None => server_fault(message),
    }
}

/// Map a verification failure to a 422.
fn unprocessable(message: String) -> HandlerError {
    (StatusCode::UNPROCESSABLE_ENTITY, message)
}

/// Log the whole text of a 422 whose client is told less: it names the files read.
fn log_unread(cause: Option<String>) {
    if let Some(cause) = cause {
        tracing::warn!(%cause, "a request was refused over an object that could not be read");
    }
}

/// The answer to a ref update its closure check refused, with what the client is not told logged.
fn closure_refused(refusal: audit_utils::ClosureRefusal) -> HandlerError {
    match refusal.for_ref_update() {
        audit_utils::RefUpdateAnswer::Refused { message, log } => {
            log_unread(log);
            unprocessable(message)
        }
        audit_utils::RefUpdateAnswer::StoreDamaged(message) => damage_refusal(message),
    }
}

/// The first of the [`DAMAGE_CODES`] framed anywhere in `message`, with its step: a caller may have
/// wrapped the damage in its own words, and the frame inside still names it.
fn damage_in(message: &str) -> Option<(forklift_core::error::RefusalCode, String)> {
    forklift_core::error::frames_in(message).find_map(|(code, _, step)| {
        DAMAGE_CODES
            .iter()
            .find(|damage| damage.as_str() == code)
            .map(|code| (*code, step.to_string()))
    })
}

/// A verification of what the warehouse holds that refused: the operator's 503
/// ([`damage_refusal`]) when the refusal carries a damage frame anywhere in it, a 422 otherwise.
/// A read failure the reader did not frame as damage still goes out as the 422.
fn refused_or_damaged(message: String) -> HandlerError {
    match damage_in(&message) {
        Some(_) => damage_refusal(message),
        None => unprocessable(message),
    }
}

/// Map a lifted office chain that did not verify: a 403 when a parcel the lift brings
/// oversteps its signer's privileges, a 422 otherwise (see
/// `audit_utils::classify_office_lift_refusal`).
fn office_lift_refusal(
    error: audit_utils::OfficeChainError,
    held_head: Option<&str>,
) -> HandlerError {
    match audit_utils::classify_office_lift_refusal(error, held_head) {
        audit_utils::OfficeLiftRefusal::Overstep(message) => (StatusCode::FORBIDDEN, message),
        audit_utils::OfficeLiftRefusal::Unprocessable(message) => refused_or_damaged(message),
    }
}

/// Strip the `Bearer` auth-scheme token case-insensitively (RFC 7235 §2.1: `auth-scheme` is a
/// `token`, and the scheme name itself is case-insensitive — `bearer`, `Bearer`, `BEARER` all
/// name the same scheme), leaving the credentials (the token after the scheme and its one
/// separating space) untouched: still matched case-sensitively, by
/// [`Credentials::match_bearer`]. Only the 7-byte scheme prefix is matched loosely; a non-`Bearer` scheme
/// (`Basic …`) still fails to match at all.
fn strip_bearer_prefix(value: &str) -> Option<&str> {
    const SCHEME_LEN: usize = "bearer ".len();

    let prefix = value.get(..SCHEME_LEN)?;

    if prefix.eq_ignore_ascii_case("bearer ") { value.get(SCHEME_LEN..) } else { None }
}

/// Authenticate a request: who is this? Reads are open to every authenticated
/// principal; writes are further authorized against the office (see
/// `require_uploader` and the ref-update handler). Tokens unknown locally are asked
/// of the authentication hook, when one is configured (fail closed: a hook failure
/// refuses the request, it never waves it through).
///
/// `Principal::Open` is returned in exactly one case: no token, operator tokens, or
/// authentication hook is configured, AND `state.open` is explicitly `true`. It is never
/// inferred from the absence of auth config alone — `serve`'s startup check refuses to run a
/// server that would reach that state with `open` unset, so in practice this function's
/// `Open` branch and its `unauthorized` fallback are reachable only via the deliberately open
/// path or a test harness that builds an `AppState` directly. This is the fix for the fail-open
/// finding where a present-but-wrong-typed config value (e.g. an unquoted `token = 12345`) used
/// to parse as "no token", collapse into "nothing is configured", and serve every request as
/// `Principal::Open` with no warning at all.
async fn check_auth(state: &AppState, headers: &HeaderMap) -> Result<Principal, HandlerError> {
    let unauthorized =
        || (StatusCode::UNAUTHORIZED, "A valid bearer token is required.".to_string());

    if state.credentials.is_empty() && state.authentication_hook.is_none() {
        return if state.open { Ok(Principal::Open) } else { Err(unauthorized()) };
    }

    // A blank (empty or whitespace-only) credential is not a credential, and is never put to
    // the hook. This checkpoint cannot assume a transport trims trailing whitespace off header
    // values (axum also serves h2c, where HPACK does not), so `Bearer    ` is refused like
    // `Bearer `. [`Credentials::match_bearer`] refuses one too; this guard also covers the hook.
    let provided = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(strip_bearer_prefix)
        .filter(|token| !token.trim().is_empty());

    let Some(token) = provided else {
        return Err(unauthorized());
    };

    match state.credentials.match_bearer(token) {
        Some(Bearer::Static) => Ok(Principal::Static),
        Some(Bearer::Operator(identifier)) => Ok(Principal::Operator(identifier.to_string())),
        None => match &state.authentication_hook {
            Some(hook) => authenticate_via_hook(state, hook, token).await,
            None => Err(unauthorized()),
        },
    }
}

/// Ask the authentication hook who a token is; positive answers are cached for the
/// configured TTL. Failure policy: fail closed — a hook the server cannot reach
/// refuses the request (503), it never becomes an open door.
async fn authenticate_via_hook(
    state: &AppState,
    hook: &HookEndpoint,
    token: &str,
) -> Result<Principal, HandlerError> {
    if let Ok(cache) = state.authentication_cache.lock() {
        if let Some((identifier, at)) = cache.get(token) {
            if at.elapsed() < state.authentication_cache_ttl {
                return Ok(Principal::Operator(identifier.clone()));
            }
        }
    }

    let request = AuthenticationHookRequest { token: token.to_string() };

    let response = post_hook(state, hook, "authentication", &request).await.map_err(|reason| {
        tracing::warn!(reason, "the authentication hook is unreachable; failing closed");

        (
            StatusCode::SERVICE_UNAVAILABLE,
            "The authentication service is unavailable; try again later.".to_string(),
        )
    })?;

    if !response.status().is_success() {
        return Err((StatusCode::UNAUTHORIZED, "A valid bearer token is required.".to_string()));
    }

    let answer: AuthenticationHookResponse = body_utils::read_json_capped(
        response, body_utils::SMALL_BODY_CAP
    ).await.map_err(|e| {
        tracing::warn!(hook = %hook_url_shown(&hook.url), error = %hook_answer_error(e), "the authentication hook's answer is unreadable, oversized or malformed");

        (
            StatusCode::SERVICE_UNAVAILABLE,
            "The authentication service is unavailable; try again later.".to_string()
        )
    })?;

    // F4 of PR #124 round 2: a well-formed but blank identifier is exactly as unusable as
    // malformed JSON — fail closed the same way, before the cache insert below, so a blank
    // answer is never cached and repeatedly accepted for the TTL. Unlike the token this hook is
    // answering *for*, nothing later compares an identifier byte-exactly against a configured
    // value; it is recorded (`Principal::Operator`, then admission/event payloads,
    // `post_resolve`'s `caller`) as a legitimate-looking actor, so whitespace-only (`"   "`) is
    // rejected here too, not just the empty string.
    if answer.identifier.trim().is_empty() {
        tracing::warn!("the authentication hook answered a blank identifier; failing closed");

        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "The authentication service is unavailable; try again later.".to_string(),
        ));
    }

    if let Ok(mut cache) = state.authentication_cache.lock() {
        // The cache is bounded by the set of live tokens; expired entries are
        // dropped opportunistically so failed brute-force tokens cannot pile up
        // (they are never inserted — only successes are cached).
        cache.retain(|_, (_, at)| at.elapsed() < state.authentication_cache_ttl);
        cache.insert(token.to_string(), (answer.identifier.clone(), std::time::Instant::now()));
    }

    Ok(Principal::Operator(answer.identifier))
}

/// POST one signed hook request (see `hook_utils`: Blake3 keyed MAC over
/// timestamp + body).
async fn post_hook<T: serde::Serialize>(
    state: &AppState,
    hook: &HookEndpoint,
    kind: &str,
    payload: &T,
) -> Result<reqwest::Response, String> {
    let body = serde_json::to_vec(payload)
        .map_err(|e| format!("Error while encoding the {} hook request: {}", kind, e))?;

    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut request =
        state.http.post(&hook.url).header("content-type", "application/json").body(body.clone());

    for (name, value) in hook_utils::hook_request_headers(kind, &hook.secret, timestamp, &body) {
        request = request.header(name, value);
    }

    request.send().await.map_err(|e| hook_failure(kind, &hook.url, e))
}

/// Why a hook request failed, for the log: the hook's URL as [`hook_url_shown`] prints it, and
/// the transport error's text without the URL it carries.
fn hook_failure(kind: &str, url: &str, error: reqwest::Error) -> String {
    format!(
        "The {} hook at {} failed: {}",
        kind,
        hook_url_shown(url),
        error_chain(&error.without_url())
    )
}

/// Why a hook's answer could not be read, for the log: a transport error's text and causes
/// without the URL it carries (`reqwest::Error`'s `Debug` and `Display` both print it), and of a
/// JSON error only its category and place, since its text can quote the answer's values.
fn hook_answer_error(error: body_utils::JsonReadError) -> String {
    use body_utils::{BodyReadError, JsonReadError};

    match error {
        JsonReadError::Body(BodyReadError::Transport(e)) => error_chain(&e.without_url()),
        JsonReadError::Body(BodyReadError::OverCap { cap }) => {
            format!("the answer is over {} bytes", cap)
        }
        JsonReadError::Parse(e) => format!(
            "the answer is not the expected JSON ({:?} error at line {}, column {})",
            e.classify(),
            e.line(),
            e.column()
        ),
    }
}

/// Ask the admission hook whether a write may proceed (soft policy: quotas, plan limits,
/// suspensions), from the handler that makes it. Every write is asked, never answered from the
/// cache. Reads and fetches are asked by the authentication layer instead ([`admit_in_layer`]).
async fn check_admission(
    state: &AppState,
    params: &PathParams,
    principal: &Principal,
    action: &str,
    pallet: Option<&str>,
) -> Result<(), HandlerError> {
    ask_admission(state, admission_request(params, principal, action, pallet), false).await
}

/// What the admission hook is told: the action, the warehouse id the path names, the operator
/// a [`Principal::Operator`] is, and the pallet.
fn admission_request(
    params: &PathParams,
    principal: &Principal,
    action: &str,
    pallet: Option<&str>,
) -> AdmissionHookRequest {
    AdmissionHookRequest {
        action: action.to_string(),
        warehouse: params.get("warehouse").cloned(),
        operator: match principal {
            Principal::Operator(identifier) => Some(identifier.clone()),
            _ => None,
        },
        pallet: pallet.map(|name| name.to_string()),
    }
}

/// Put `request` to the admission hook. Fail closed on hook failure (`503`); a denial is a `403`
/// carrying the hook's reason. No hook configured = everything admitted (the default server).
/// With `cached`, an allow the hook gave for an equal request within the TTL is reused, and a
/// new allow is stored ([`AdmissionCache`]); a denial or a failure is never stored.
async fn ask_admission(
    state: &AppState,
    request: AdmissionHookRequest,
    cached: bool,
) -> Result<(), HandlerError> {
    let Some(hook) = &state.admission_hook else {
        return Ok(());
    };

    let cached = cached && !state.admission_cache_ttl.is_zero();

    if cached {
        if let Ok(cache) = state.admission_cache.lock() {
            if cache.allows(&request, state.admission_cache_ttl) {
                return Ok(());
            }
        }
    }

    // An allow is dated from when the question was sent, not when the answer came: a caller the
    // hook suspends meanwhile is then admitted from the cache for no longer than the TTL.
    let asked_at = std::time::Instant::now();
    let response = post_hook(state, hook, "admission", &request).await.map_err(|reason| {
        tracing::warn!(reason, "the admission hook is unreachable; failing closed");

        (
            StatusCode::SERVICE_UNAVAILABLE,
            "The admission service is unavailable; try again later.".to_string(),
        )
    })?;

    if !response.status().is_success() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "The admission service is unavailable; try again later.".to_string(),
        ));
    }

    let verdict: AdmissionHookResponse = body_utils::read_json_capped(
        response, body_utils::SMALL_BODY_CAP
    ).await.map_err(|e| {
        tracing::warn!(hook = %hook_url_shown(&hook.url), error = %hook_answer_error(e), "the admission hook's answer is unreadable, oversized or malformed");

        (
            StatusCode::SERVICE_UNAVAILABLE,
            "The admission service is unavailable; try again later.".to_string()
        )
    })?;

    if !verdict.allow {
        return Err((
            StatusCode::FORBIDDEN,
            verdict
                .reason
                .unwrap_or("The request was refused by the server's admission policy.".to_string()),
        ));
    }

    if cached {
        if let Ok(mut cache) = state.admission_cache.lock() {
            cache.store(request, asked_at, state.admission_cache_ttl);
        }
    }

    Ok(())
}

/// The memory [`AdmissionCache`] may use in production: at most 16,384 entries, whatever their size.
const ADMISSION_CACHE_BYTES: usize = 4 << 20;

/// What each [`AdmissionCache`] entry is charged on top of its key's string bytes: the map
/// entry, the key's four string headers and the time it was stored.
const ADMISSION_CACHE_ENTRY_BYTES: usize = 256;

/// The admission hook's allows for reads and fetches ([`ask_admission`]), keyed by the whole
/// request the hook was sent, with the time each was given. Bounded by a byte budget, so neither
/// the number of names a caller sends nor their length grows it: each entry is charged its key's
/// string bytes plus [`ADMISSION_CACHE_ENTRY_BYTES`]. Expired entries are dropped, and their
/// charge returned, only when a new entry would not fit; one that still does not fit is not
/// stored, and the request it answered is admitted all the same.
struct AdmissionCache {
    allowed: HashMap<AdmissionHookRequest, std::time::Instant>,
    charged: usize,
    budget: usize,
}

impl AdmissionCache {
    fn new(budget: usize) -> AdmissionCache {
        AdmissionCache { allowed: HashMap::new(), charged: 0, budget }
    }

    fn charge(request: &AdmissionHookRequest) -> usize {
        let text = |field: &Option<String>| field.as_ref().map_or(0, String::len);

        request.action.len()
            + text(&request.warehouse)
            + text(&request.operator)
            + text(&request.pallet)
            + ADMISSION_CACHE_ENTRY_BYTES
    }

    /// Whether the hook allowed an equal request less than `ttl` ago.
    fn allows(&self, request: &AdmissionHookRequest, ttl: std::time::Duration) -> bool {
        self.allowed.get(request).is_some_and(|at| at.elapsed() < ttl)
    }

    /// Record an allow the hook gave to a question sent at `asked_at`, when it fits the budget.
    fn store(
        &mut self,
        request: AdmissionHookRequest,
        asked_at: std::time::Instant,
        ttl: std::time::Duration,
    ) {
        let charge = AdmissionCache::charge(&request);

        if self.allowed.remove(&request).is_some() {
            self.charged -= charge;
        }

        if self.charged + charge > self.budget {
            let mut returned = 0;
            self.allowed.retain(|key, at| {
                let live = at.elapsed() < ttl;
                if !live {
                    returned += AdmissionCache::charge(key);
                }
                live
            });
            self.charged -= returned;
        }

        if self.charged + charge <= self.budget {
            self.charged += charge;
            self.allowed.insert(request, asked_at);
        }
    }
}

/// Deliver an event to the events hook, when one is configured: fire-and-forget
/// from the handler's perspective, best effort towards the hook — retried with
/// backoff, logged (never failed-on) when the hook stays down. The event lives only in
/// this task, so one not yet delivered when the process ends is lost, and nothing logs that.
/// docs/SERVER.md tells operators to alarm on the final error's message.
fn emit_event(state: &Arc<AppState>, event: HookEvent) {
    let Some(hook) = state.events_hook.clone() else {
        return;
    };

    let state = Arc::clone(state);

    tokio::spawn(async move {
        // ~1 + 5 + 25 + 125 seconds of patience before giving up.
        let mut delay = std::time::Duration::from_secs(1);

        for attempt in 1..=5 {
            match post_hook(&state, &hook, "event", &event).await {
                Ok(response) if response.status().is_success() => return,
                Ok(response) => tracing::warn!(
                    event = event.event,
                    status = %response.status(),
                    attempt,
                    "the events hook refused the event"
                ),
                Err(reason) => tracing::warn!(
                    event = event.event,
                    reason,
                    attempt,
                    "the events hook is unreachable"
                ),
            }

            if attempt < 5 {
                tokio::time::sleep(delay).await;
                delay *= 5;
            }
        }

        tracing::error!(event = event.event, "an event was dropped after 5 delivery attempts");
    });
}

/// Test-only seam (FORK-95 falsifier): a rendezvous, not a fixed sleep like
/// `remote_utils::test_retrieval_delay` — what a test needs to pin here is not a
/// duration but an ordering (a revocation landing after the authorization answer is
/// fixed and before the write), and a duration long enough to be safe against scheduling jitter would also
/// be long enough to slow every other test that happens to reach the ref update's move
/// gate while it runs. Keyed by identifier, not a bare on/off flag: several other tests
/// in this file exercise that gate concurrently (different threads, same process), and
/// an unkeyed seam would occasionally rendezvous with one of *their* requests instead of
/// the armed test's own, hanging it. `Mutex`, not thread-local: the gate runs on
/// whichever `spawn_blocking` thread tokio schedules the request onto, which is never
/// the thread a test arms this from. The gate reaches it for every operator decision,
/// allowed or refused; an upload never does.
///
/// The armed seam: the identifier to rendezvous on, the channel the checkpoint
/// signals it has been reached, and the gate it then waits on.
#[cfg(test)]
type OfficeLookupSeam =
    Option<(String, std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>;

#[cfg(test)]
static OFFICE_LOOKUP_TEST_SEAM: Mutex<OfficeLookupSeam> = Mutex::new(None);

#[cfg(test)]
fn office_lookup_test_checkpoint(identifier: &str) {
    let armed = {
        let mut slot = OFFICE_LOOKUP_TEST_SEAM.lock().unwrap_or_else(|e| e.into_inner());

        match slot.as_ref() {
            Some((armed_for, _, _)) if armed_for == identifier => slot.take(),
            _ => None,
        }
    };

    if let Some((_, reached, gate)) = armed {
        let _ = reached.send(());
        let _ = gate.recv();
    }
}

#[cfg(not(test))]
fn office_lookup_test_checkpoint(_identifier: &str) {}

/// The key [`REF_WRITE_TEST_SEAMS`] arms `PUT /v1/trust` under: no pallet name holds a `/`.
const TRUST_WRITE_SEAM: &str = "/v1/trust";

/// The key [`REF_WRITE_TEST_SEAMS`] arms a redaction apply's storage task under, at its start
/// ([`apply_redactions`]): no pallet name holds a `/`.
const APPLY_SEAM: &str = "/apply";

/// The keys [`REF_WRITE_TEST_SEAMS`] arms a handshake under, in [`served_redactions`]: once it read
/// the recorded redactions, and once it looked at whether an apply is owed.
const HANDSHAKE_LISTED_SEAM: &str = "/handshake/listed";
const HANDSHAKE_OWED_SEAM: &str = "/handshake/owed";

/// How many times a ref update decides at most: a further attempt runs only when the write found
/// that the office or the trust anchor its decision consumed moved meanwhile.
const REF_UPDATE_ATTEMPTS: u32 = 3;

/// The armed write seams: by the warehouse's forklift root and the name each is armed for, the
/// closure every checkpoint for that pair runs.
#[cfg(test)]
type RefWriteSeams = BTreeMap<(PathBuf, String), Box<dyn FnMut() + Send>>;

/// Test seam: a ref update for the armed pallet name (or `PUT /v1/trust`, armed as
/// [`TRUST_WRITE_SEAM`]) in the armed warehouse runs the armed closure after each decision and
/// before its write, so a test can move what the decision read in exactly that window, on every
/// attempt. The closure is taken out of the slot and run with the slot unlocked, then put back, so
/// a closure that parks never blocks another request's checkpoint (which finds the slot empty and
/// runs nothing). Keyed and a `Mutex` for the same reasons as [`OFFICE_LOOKUP_TEST_SEAM`]; keyed by
/// warehouse too, so tests arming the same name in their own warehouses never meet.
#[cfg(test)]
static REF_WRITE_TEST_SEAMS: Mutex<RefWriteSeams> = Mutex::new(BTreeMap::new());

#[cfg(test)]
fn ref_write_test_checkpoint(name: &str) {
    let key = (forklift_core::globals::forklift_root(), name.to_string());
    let armed = REF_WRITE_TEST_SEAMS.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);

    if let Some(mut run) = armed {
        run();

        REF_WRITE_TEST_SEAMS.lock().unwrap_or_else(|e| e.into_inner()).entry(key).or_insert(run);
    }
}

#[cfg(not(test))]
fn ref_write_test_checkpoint(_name: &str) {}

/// Test seam: a ref update for the armed pallet name runs the closure armed as `<name>/owed` once
/// the write owes its apply, just before it lands: a window no decision-time arm reaches. No
/// pallet name holds a `/`, so the key meets no other arm.
#[cfg(test)]
fn ref_write_owed_test_checkpoint(name: &str) {
    ref_write_test_checkpoint(&format!("{}/owed", name));
}

#[cfg(not(test))]
fn ref_write_owed_test_checkpoint(_name: &str) {}

/// Test counter: the decisions each ref update made, by warehouse forklift root and pallet name.
#[cfg(test)]
static REF_UPDATE_ATTEMPTS_TEST_COUNT: Mutex<BTreeMap<(PathBuf, String), u32>> =
    Mutex::new(BTreeMap::new());

#[cfg(test)]
fn ref_update_attempt_test_count(name: &str) {
    let key = (forklift_core::globals::forklift_root(), name.to_string());

    *REF_UPDATE_ATTEMPTS_TEST_COUNT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(key)
        .or_insert(0) += 1;
}

#[cfg(not(test))]
fn ref_update_attempt_test_count(_name: &str) {}

/// Derive the office state from a head **already read once by the caller** — the two
/// arms C9 requires, in one place so neither can be reinstated independently. `Some`
/// goes through the hash-taking accessor (content-addressed reads only, never a second
/// head lookup); `None` is the ordinary bootstrap window, trust established and the
/// office not yet lifted, which is not an error.
///
/// Derived at each use rather than eagerly: on a ref update by a non-operator principal
/// to a user pallet nothing consumes it, and the read costs one object per enrolled user
/// and per key, on every attempt the update decides.
fn office_state_at(
    office_head: &Option<String>,
) -> Result<office_utils::OfficeState, HandlerError> {
    match office_head {
        Some(head) => office_utils::read_office_state_of(head).map_err(internal),
        None => Ok(office_utils::OfficeState { users: Vec::new(), keys: Vec::new() }),
    }
}

/// An office authority rule's refusal, as the `403` it is.
fn forbidden(Denied(message): Denied) -> HandlerError {
    (StatusCode::FORBIDDEN, message)
}

/// Authorize an upload (objects, signatures) — runs under the warehouse's storage-root
/// scope. Unlike the ref update, this commits nothing and guards no audit, so it has no
/// consumed values to agree with — it reads the anchor and office state for itself,
/// deliberately, rather than threading them through from a caller that has none to give
/// it. Only an operator is judged against the office, so only an operator pays the reads.
fn require_uploader(principal: &Principal) -> Result<(), HandlerError> {
    if !matches!(principal, Principal::Operator(_)) {
        return Ok(());
    }

    let anchor = office_utils::read_trust_anchor().map_err(internal)?;
    let office_state = office_utils::read_office_state().map_err(internal)?;

    authority_utils::may_upload(principal, &anchor, &office_state).map_err(forbidden)
}

/// Get a path parameter of the matched route.
fn param(params: &PathParams, key: &str) -> Result<String, HandlerError> {
    params
        .get(key)
        .cloned()
        .ok_or_else(|| internal(format!("The \"{}\" path parameter is missing.", key)))
}

/// Get the `hash` path parameter, refused with a `422` unless it is an object hash
/// ([`require_object_hashes`]).
fn hash_param(params: &PathParams) -> Result<String, HandlerError> {
    let hash = param(params, "hash")?;
    require_object_hashes(std::slice::from_ref(&hash))?;
    Ok(hash)
}

/// Refuse a request naming anything but object hashes, with a `422`. The object store answers
/// for one spelling only, 64 lowercase hex characters, so a client-sent string is checked here
/// rather than reaching a presence check that fails on it as an internal error. The value is not
/// repeated back.
fn require_object_hashes(hashes: &[String]) -> Result<(), HandlerError> {
    if hashes.iter().all(|hash| object_utils::is_object_hash(hash)) {
        return Ok(());
    }

    Err(unprocessable(REFUSAL_NOT_AN_OBJECT_HASH.to_string()))
}

/// Validate a warehouse id (the one shared rule, [`warehouse_utils::validate_warehouse_id`]); a
/// refusal is a `422`.
fn validate_warehouse_id(id: &str) -> Result<(), HandlerError> {
    forklift_core::util::warehouse_utils::validate_warehouse_id(id).map_err(unprocessable)
}

/// Resolve the warehouse a request addresses, opening it first when it is not live
/// ([`open_warehouse`]).
///
/// At most one opening runs per warehouse, and [`OPENINGS_AT_ONCE`] in all. A request waits for
/// both on no thread, and is refused with a `503` when its opening has not started within
/// [`OPENING_WAIT`]. Each request that finds its warehouse still not live opens it itself, so no
/// refusal is shared. An opening that has started runs to its end though its client leaves.
async fn resolve_warehouse(
    state: &Arc<AppState>,
    params: &PathParams,
) -> Result<Arc<WarehouseHandle>, HandlerError> {
    let Opening { id, root, gate, openings, wait } = match look_up(state, params)? {
        Lookup::Live(handle) => return Ok(handle),
        Lookup::NotLive(opening) => opening,
    };
    let deadline = tokio::time::Instant::now() + wait;

    // The gate first: a permit is for an opening that can run.
    let Ok(gate) = tokio::time::timeout_at(deadline, gate.lock_owned()).await else {
        return Err(opening_refusal(&id));
    };
    if let Some(opened_meanwhile) = lock_registry(state)?.live(&id) {
        return opened_meanwhile;
    }
    let Ok(permit) = tokio::time::timeout_at(deadline, openings.acquire_owned()).await else {
        return Err(opening_refusal(&id));
    };

    let state = Arc::clone(state);
    request_blocking_unscoped(move || {
        let _until_it_ends = (gate, permit);
        let handle = open_warehouse(&state, &id, root)?;
        start_serving(&state, &handle);

        Ok(handle)
    })
    .await
}

/// The `503` of a request whose warehouse's opening did not start within [`OPENING_WAIT`].
fn opening_refusal(id: &str) -> HandlerError {
    tracing::warn!(
        warehouse = %id,
        "a request was refused: its warehouse's opening did not start in time, behind another \
        opening of it or too many of others"
    );

    (
        StatusCode::SERVICE_UNAVAILABLE,
        format!(
            "Warehouse \"{}\" is not open yet: the server is busy opening it or others. Try again \
            shortly.",
            id
        ),
    )
}

/// How long a client refused while a warehouse is drained, or otherwise unavailable for now, is
/// told to wait before trying again (the `Retry-After` of every `503` but a damage refusal).
const RETRY_AFTER_SECONDS: u64 = 10;

/// The refusal of a request for `warehouse`, drained for the redaction deleter: a `503` the client
/// waits out, or, while the drained warehouse's store-access hold cannot be taken back because its
/// lock file cannot be opened or locked ([`WarehouseHandle::retake_fault`]), a `500`. Only another
/// process's hold is a wait; that lock file is the server's own fault, which waiting does not mend.
///
/// The fault is taken while nothing but the drain holds the handle, and cleared before it ends, so
/// only a request resolving the handle meets it; the request-side checks (a Heavy permit's wait,
/// owed applies, a bundle download) answer for a drain that began under them.
fn drained_refusal(warehouse: &WarehouseHandle) -> HandlerError {
    if let Some(fault) =
        warehouse.retake_fault.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref()
    {
        return server_fault(format!(
            "The warehouse at {} stays drained: its shared store-access hold cannot be taken back: {}",
            warehouse.root.display(),
            fault
        ));
    }

    (
        StatusCode::SERVICE_UNAVAILABLE,
        "The warehouse is briefly unavailable while content redacted or withheld from it is deleted. \
        Try again shortly.".to_string(),
    )
}

/// The refusal of a request for a warehouse whose folder was replaced while it was served, until the
/// server serves the folder there now: a `503` the client waits out.
fn replaced_refusal() -> HandlerError {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "The warehouse's folder was removed or replaced on the server. Try again shortly."
            .to_string(),
    )
}

/// The refusal of a request to a `--root` server whose warehouse's folder was replaced: a `409`,
/// which carries no `Retry-After`, since no wait ends it.
fn restart_refusal() -> HandlerError {
    (
        StatusCode::CONFLICT,
        "The warehouse's folder was removed or replaced while the server ran. Its operator must \
        restart the server."
            .to_string(),
    )
}

/// `handle`, unless it is drained ([`drained_refusal`]).
fn undrained(handle: Arc<WarehouseHandle>) -> Result<Arc<WarehouseHandle>, HandlerError> {
    match handle.draining.load(std::sync::atomic::Ordering::SeqCst) {
        true => Err(drained_refusal(&handle)),
        false => Ok(handle),
    }
}

/// What [`look_up`] finds of the warehouse a request addresses.
enum Lookup {
    /// It is served, and this is a reference to it.
    Live(Arc<WarehouseHandle>),

    /// It has to be opened first.
    NotLive(Opening),
}

/// What [`resolve_warehouse`] opens a warehouse with.
struct Opening {
    id: String,
    root: PathBuf,
    gate: Arc<tokio::sync::Mutex<()>>,
    openings: Arc<tokio::sync::Semaphore>,
    wait: std::time::Duration,
}

fn lock_registry(
    state: &AppState,
) -> Result<std::sync::MutexGuard<'_, WarehouseRegistry>, HandlerError> {
    state
        .warehouses
        .lock()
        .map_err(|_| internal("The warehouse registry lock is poisoned.".to_string()))
}

/// Look up the warehouse a request addresses: the served one in single mode, the one named by the
/// `warehouse` path parameter in multi mode. One drained for the redaction deleter is refused
/// ([`drained_refusal`]), and so is one whose folder was replaced, until its handle is let go and
/// the folder there now is served.
///
/// Every reference to a served handle is taken under the registry mutex: here, in
/// [`still_served`], or by the request whose opening registers it ([`open_warehouse`]). That is
/// what lets the deleter's drain ([`drain`]) tell that nothing holds the handle but the registry
/// and itself.
fn look_up(state: &AppState, params: &PathParams) -> Result<Lookup, HandlerError> {
    let mut registry = lock_registry(state)?;

    let base = match &state.mode {
        ServeMode::Single(handle) if handle.is_replaced() => return Err(restart_refusal()),
        ServeMode::Single(handle) => return undrained(Arc::clone(handle)).map(Lookup::Live),
        ServeMode::Multi { base } => base,
    };

    let id = param(params, "warehouse")?;
    validate_warehouse_id(&id)?;

    if let Some(live) = registry.live(&id) {
        return live.map(Lookup::Live);
    }

    Ok(Lookup::NotLive(Opening {
        root: base.join(&id),
        gate: registry.gate(&id),
        openings: Arc::clone(&registry.openings),
        wait: registry.opening_wait,
        id,
    }))
}

/// Open the warehouse `id` at `root` and register its handle: judge the folder
/// ([`require_openable`]), take its locks ([`WarehouseHandle::serving`]), then make room for it.
/// The caller holds the id's gate ([`WarehouseRegistry::gate`]) and has found it not live. Blocking
/// work, all of it outside the registry mutex but the last step.
fn open_warehouse(
    state: &AppState,
    id: &str,
    root: PathBuf,
) -> Result<Arc<WarehouseHandle>, HandlerError> {
    require_openable(id, &root)?;
    let handle = WarehouseHandle::serving(root, false)
        .map(Arc::new)
        .map_err(|refusal| serving_refusal(id, refusal))?;

    // Only once it is served: a refused warehouse must not cost a live one its place.
    let mut registry = lock_registry(state)?;
    registry.make_room();
    registry.insert(id.to_string(), Arc::clone(&handle));

    Ok(handle)
}

/// Refuse a folder that holds no warehouse to open: a `404` where a create would take its name
/// (creation is explicit, `PUT /warehouses/{id}`, never a side effect), else a `409`.
fn require_openable(id: &str, root: &std::path::Path) -> Result<(), HandlerError> {
    // Only a name the create would take (nothing there, or an empty folder) is missing. Anything
    // else that is not a warehouse (a file, a folder with content but no marker, a bay's) would
    // refuse the create a 404 points at, so it is answered as unusable instead. One that cannot
    // be judged is a server fault, with no remedy offered. An unfinished clone, which may not
    // have marked its folder yet, goes on to `serving` and its 503.
    // A fault of the server's own: its cause is logged, never sent ([`error_response`]).
    let unchecked = |error: String| {
        server_fault(format!("Whether warehouse \"{}\" is one could not be checked: {}", id, error))
    };
    let missing = match bay_utils::classify_forklift(&root.join(FOLDER_NAME_FORKLIFT_ROOT)) {
        Ok(bay_utils::ForkliftKind::Warehouse) => None,
        Ok(bay_utils::ForkliftKind::Unprepared) if franchise_utils::gate(root).is_err() => None,
        Ok(bay_utils::ForkliftKind::Absent) => {
            Some(is_missing_or_empty_folder(root).map_err(|e| unchecked(e.to_string()))?)
        }
        Err(error) => return Err(unchecked(error)),
        Ok(_) => Some(false),
    };
    match missing {
        None => Ok(()),
        Some(true) => Err((
            StatusCode::NOT_FOUND,
            format!(
                "No warehouse \"{}\" exists on this server. Create it first: \
                PUT /warehouses/{}.",
                id, id
            ),
        )),
        Some(false) => Err((
            StatusCode::CONFLICT,
            format!(
                "\"{}\" exists on this server but is not a usable warehouse. The server's operator must \
                re-create it or remove it.",
                id
            ),
        )),
    }
}

/// The answer to a request whose warehouse `id` cannot be served. Each refusal's status is its
/// arm's.
fn serving_refusal(id: &str, refusal: ServingRefusal) -> HandlerError {
    match refusal {
        // Not the reader's words: a lock's names its path on this server and what holds it, a
        // process only the operator can stop. They go to the log. The holder may run on, so the
        // text promises nothing about when it ends.
        ServingRefusal::Busy(reason) => {
            tracing::error!(warehouse = %id, %reason, "the warehouse is busy: another process holds its locks");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    "Warehouse \"{}\" is temporarily unavailable: the server could not take its \
                    locks, which another process may hold. Its operator can find the cause in the \
                    server's log.",
                    id
                ),
            )
        }
        // The ref lock is held, not a lock serving keeps, and nothing is at fault: the first
        // serve waits for the command, which ends by itself, so the client is told to try
        // again. Logged, so the operator can tell this 503 from a held serve or store-access
        // lock's.
        ServingRefusal::Changing => {
            tracing::warn!(warehouse = %id, "the warehouse is not served yet: a command holds its ref lock at its first serve");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    "Warehouse \"{}\" is temporarily unavailable: a command on the server is \
                    writing to it. Try again once it finishes.",
                    id
                ),
            )
        }
        // Not the gate's own refusal: its code and next step name this server's directories,
        // and a client would read them as a clone of its own to resume.
        ServingRefusal::Unfinished(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "Warehouse \"{}\" is temporarily unavailable: it holds a clone that has not \
                finished, or that could not be checked. It is served once the clone is resumed \
                or deleted.",
                id
            ),
        ),
        // Not the gate's own refusal: its next step names this server's directories and a
        // command only its operator can run. The cause goes to the log for the same reason.
        // No wait ends it, so a 409, which carries no `Retry-After` (a 503 that is not damage
        // would, and a client would wait it out).
        ServingRefusal::OtherFormat(reason) => {
            tracing::error!(warehouse = %id, %reason, "the warehouse is not served: its format");
            (
                StatusCode::CONFLICT,
                format!(
                    "Warehouse \"{}\" is unavailable: it is not in the format this server reads, or \
                    an upgrade of it stopped before it finished. Only the server's operator can \
                    fix it, and the server's log says how.",
                    id
                ),
            )
        }
        // The upgrade ends by itself, so the client is told to try again: a 503, which carries
        // `Retry-After`. The message promises no serve after it: an upgrade to a format newer
        // than this server reads ends in the 409 above.
        ServingRefusal::Upgrading(reason) => {
            tracing::warn!(warehouse = %id, %reason, "the warehouse is not served: it is being upgraded");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    "Warehouse \"{}\" is unavailable while it is being upgraded. Try again once \
                    the upgrade finishes.",
                    id
                ),
            )
        }
        // Its trust file: upgrading the warehouse would not help, and no wait ends it, so a
        // 409, which carries no `Retry-After` (a 503 that is not damage would).
        ServingRefusal::NewerTrust(reason) => {
            tracing::error!(warehouse = %id, %reason, "the warehouse is not served: its trust file");
            (
                StatusCode::CONFLICT,
                format!(
                    "Warehouse \"{}\" is unavailable: a newer version of Forklift wrote its trust file or \
                    that file's copy. The server's operator has to upgrade this server.",
                    id
                ),
            )
        }
        ServingRefusal::Unreadable(reason) => damage_refusal(reason),
        refusal @ (ServingRefusal::Partial
        | ServingRefusal::Sealed(_)
        | ServingRefusal::Origin
        | ServingRefusal::Unavailable(_)
        | ServingRefusal::Unaccounted(_)) => {
            (StatusCode::CONFLICT, refusal.message(&format!("Warehouse \"{}\"", id)))
        }
    }
}

/// Run blocking storage work on the blocking pool, inside the warehouse's storage-root
/// scope. The scope is thread-local and the closure runs synchronously on one blocking
/// thread, so it can never leak into another request.
///
/// A task that did not finish, a panic included, comes back as an internal error in every build:
/// this is for work no request awaits, whose caller logs a failure and keeps its own state
/// straight. A request's handler uses [`request_blocking`] instead.
async fn blocking<T: Send + 'static>(
    warehouse: Arc<WarehouseHandle>,
    work: impl FnOnce() -> Result<T, HandlerError> + Send + 'static,
) -> Result<T, HandlerError> {
    scoped_storage_task(warehouse, work).await.unwrap_or_else(|error| {
        let (failure, panic) = storage_task_failed(error);
        drop(panic.map(disarm_storage_panic));

        Err(failure)
    })
}

/// [`blocking`] for a request's handler: a debug build raises a panic of the work again on the
/// awaiting task ([`reraise_storage_panic`]), so a test driving the handler fails on it.
async fn request_blocking<T: Send + 'static>(
    warehouse: Arc<WarehouseHandle>,
    work: impl FnOnce() -> Result<T, HandlerError> + Send + 'static,
) -> Result<T, HandlerError> {
    scoped_storage_task(warehouse, work)
        .await
        .unwrap_or_else(|error| Err(reported_request_failure(error)))
}

/// [`request_blocking`] outside any warehouse's scope — for work on the server's folders
/// themselves, such as creating a warehouse.
async fn request_blocking_unscoped<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, HandlerError> + Send + 'static,
) -> Result<T, HandlerError> {
    tokio::task::spawn_blocking(move || tag_storage_panic(work))
        .await
        .unwrap_or_else(|error| Err(reported_request_failure(error)))
}

/// The error a request's storage task that did not finish is answered with, once a debug build
/// has raised its panic again ([`reraise_storage_panic`]). What is left of the panic, a release
/// build's, is reported in the error.
fn reported_request_failure(error: tokio::task::JoinError) -> HandlerError {
    let (failure, _reported) = storage_task_failed(reraise_storage_panic(error));

    failure
}

/// Run blocking storage work inside the warehouse's scope, as [`blocking`] does, unless its folder
/// was replaced ([`WarehouseHandle::check_folder`]), handing back a task that did not finish as it
/// is, for a caller that has state to settle before it reports it or raises it again.
async fn scoped_storage_task<T: Send + 'static>(
    warehouse: Arc<WarehouseHandle>,
    work: impl FnOnce() -> Result<T, HandlerError> + Send + 'static,
) -> Result<Result<T, HandlerError>, tokio::task::JoinError> {
    tokio::task::spawn_blocking(move || {
        warehouse.check_folder()?;
        let _scope = StorageRootScope::enter(&warehouse.root);

        tag_storage_panic(work)
    })
    .await
}

/// What a panic raises: the value `resume_unwind` carries and a `JoinError` hands back.
type PanicPayload = Box<dyn std::any::Any + Send>;

/// Run a storage task's work. A debug build raises a panic of it again as a [`StoragePanic`], so
/// one dropped unraised and unreported ends the process; a release build runs it as it is.
fn tag_storage_panic<T>(work: impl FnOnce() -> T) -> T {
    #[cfg(debug_assertions)]
    {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)) {
            Ok(done) => done,
            Err(payload) => std::panic::resume_unwind(Box::new(StoragePanic(Some(payload)))),
        }
    }

    #[cfg(not(debug_assertions))]
    {
        work()
    }
}

/// A debug build's storage task panic, holding the payload it was raised with. It has to end at a
/// request's boundary ([`storage_panic_boundary`]) or a disposition of work no request awaits
/// ([`disarm_storage_panic`]): dropped holding its payload anywhere else while a runtime is
/// current, it was lost, so a reply may have hidden it, and it aborts the process. With no runtime
/// current it does nothing. That is where a panic raised to a thread's top is dropped, which is
/// reported there already, and also where a `JoinError` carried out of a `block_on` would be,
/// which is then not caught.
#[cfg(debug_assertions)]
struct StoragePanic(Option<PanicPayload>);

#[cfg(debug_assertions)]
impl Drop for StoragePanic {
    fn drop(&mut self) {
        use std::io::Write;

        let Some(payload) = &self.0 else { return };

        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }

        // Straight to stderr: a test's captured output is never shown for a process that aborts.
        let _ = writeln!(
            std::io::stderr(),
            "A storage task's panic was dropped, neither raised again nor reported: {}",
            panic_message(payload.as_ref()).unwrap_or("(a payload that is not a message)"),
        );
        std::process::abort();
    }
}

/// The message a panic was raised with, when its payload is one.
fn panic_message(payload: &(dyn std::any::Any + Send)) -> Option<&str> {
    payload
        .downcast_ref::<&'static str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
}

/// The message a storage task's panic was raised with, through its [`StoragePanic`] in a debug
/// build.
fn storage_panic_message(payload: &(dyn std::any::Any + Send)) -> Option<&str> {
    #[cfg(debug_assertions)]
    if let Some(StoragePanic(Some(inner))) = payload.downcast_ref::<StoragePanic>() {
        return panic_message(inner.as_ref());
    }

    panic_message(payload)
}

/// The payload a panic was raised with, a [`StoragePanic`]'s taken out of it so that it drops
/// as any payload does. For a panic that ends where it is caught or resumed as itself.
fn disarm_storage_panic(payload: PanicPayload) -> PanicPayload {
    #[cfg(debug_assertions)]
    let payload = match payload.downcast::<StoragePanic>() {
        Ok(mut tagged) => tagged.0.take().unwrap_or_else(|| Box::new(())),
        Err(other) => other,
    };

    payload
}

/// A request's boundary, outermost in [`router`] in a debug build: a [`StoragePanic`] unwinding
/// out of the request is resumed as its own payload, so it ends there with no reply, as any
/// panic of a request does.
#[cfg(debug_assertions)]
fn storage_panic_boundary(request: Request, next: Next) -> StoragePanicBoundary {
    StoragePanicBoundary(Box::pin(next.run(request)))
}

/// [`storage_panic_boundary`]'s future: the request's, polled under `catch_unwind`.
#[cfg(debug_assertions)]
struct StoragePanicBoundary(std::pin::Pin<Box<dyn std::future::Future<Output = Response> + Send>>);

#[cfg(debug_assertions)]
impl std::future::Future for StoragePanicBoundary {
    type Output = Response;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Response> {
        let request = self.0.as_mut();

        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| request.poll(context))) {
            Ok(poll) => poll,
            Err(payload) => std::panic::resume_unwind(disarm_storage_panic(payload)),
        }
    }
}

/// The internal error a storage task that did not finish is reported as, naming the message its
/// panic was raised with, and that panic, for the caller to raise again or dispose of.
fn storage_task_failed(error: tokio::task::JoinError) -> (HandlerError, Option<PanicPayload>) {
    let failed = error.to_string();

    if !error.is_panic() {
        return (internal(format!("A storage task failed: {}", failed)), None);
    }

    let payload = error.into_panic();
    // A JoinError names a payload's message only when the payload is the message itself.
    let failed = match (panic_message(payload.as_ref()), storage_panic_message(payload.as_ref())) {
        (None, Some(message)) => format!("{} with message {:?}", failed, message),
        _ => failed,
    };

    (internal(format!("A storage task failed: {}", failed)), Some(payload))
}

/// What a request's storage task that did not finish leaves for its caller to report. A debug build
/// raises a panic again on the caller's task instead: a reply would let a test that expects any
/// failure pass over it, the debug build's durable-path assertions included. A release
/// build reports it, so one request's panic never takes the server down. Only a request's task
/// calls it: a panic raised in a task nobody awaits is lost (a debug build's [`StoragePanic`]
/// aborts the process when tokio drops it), and the state that task keeps is left unsettled.
fn reraise_storage_panic(error: tokio::task::JoinError) -> tokio::task::JoinError {
    reraise_storage_panic_when(error, cfg!(debug_assertions))
}

/// [`reraise_storage_panic`], raising the panic again when `reraise` holds.
fn reraise_storage_panic_when(
    error: tokio::task::JoinError,
    reraise: bool,
) -> tokio::task::JoinError {
    if reraise && error.is_panic() {
        std::panic::resume_unwind(error.into_panic());
    }

    error
}

/// A storage task that failed after its failure was settled and reported, which its caller still
/// has to dispose of in one of two ways: a request's caller raises it again once it has settled
/// too ([`StorageFailure::raise`]); work no request awaits says it was reported and nothing more
/// ([`StorageFailure::reported`]). Which caller does which is pinned by
/// `storage_wrappers_are_named_where_this_test_pins_them`.
#[must_use = "a request's caller raises it (`raise`); work no request awaits marks it `reported`"]
struct StorageFailure(Option<PanicPayload>);

impl StorageFailure {
    /// Raise its panic again, as [`reraise_storage_panic`] does: in a debug build. A release build's
    /// was already reported.
    fn raise(self) {
        if let Some(payload) = self.0 {
            if cfg!(debug_assertions) {
                std::panic::resume_unwind(payload);
            }
        }
    }

    /// Dispose of it where no request awaits the work: it was reported where it was settled.
    fn reported(self) {
        drop(self.0.map(disarm_storage_panic));
    }
}

/// What a warehouse creation found.
#[derive(Debug, PartialEq, Eq)]
enum Creation {
    /// This call made the warehouse.
    Created,

    /// The warehouse was already there (a re-PUT, or a racing PUT got there first).
    Existed,
}

/// The prefix of the folder a warehouse is prepared in before it is moved into place. It starts
/// with a dot, which no warehouse id may, so a half-prepared warehouse is never served.
const CREATING_PREFIX: &str = ".creating-";

/// Numbers [`create_warehouse`]'s staging folders, which are unique per creation, not just per
/// process.
static NEXT_CREATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Make the warehouse `id` in `base`, or find it already made. The warehouse is prepared in a
/// folder of its own and renamed into place, so it appears complete or not at all, and the rename
/// decides which of several racing calls made it: exactly one sees [`Creation::Created`].
///
/// An empty folder at `base/id` is taken over (an operator's `mkdir`); anything else there that
/// is not a warehouse is refused with a `409`, never adopted.
///
/// Blocking: call it from blocking code.
fn create_warehouse(base: &std::path::Path, id: &str) -> Result<Creation, HandlerError> {
    create_warehouse_numbered(base, id, &NEXT_CREATION)
}

/// [`create_warehouse`] drawing its staging names from `counter`.
fn create_warehouse_numbered(
    base: &std::path::Path,
    id: &str,
    counter: &std::sync::atomic::AtomicU64,
) -> Result<Creation, HandlerError> {
    let target = base.join(id);
    if holds_warehouse(&target) {
        return Ok(Creation::Existed);
    }

    // A name taken by a killed earlier process with this one's id, which the startup sweep could
    // not remove, is stepped past rather than failing every creation of `id`.
    let candidates = file_utils::pid_numbered(counter, |pid, n| {
        base.join(format!("{}{}-{}-{}", CREATING_PREFIX, id, pid, n))
    });
    let staging = file_utils::create_first_new_folder(candidates)
        .map_err(|e| internal(format!("Error while creating the warehouse folder: {}", e)))?;

    // Synced whole before the rename (prepare builds `.forklift` synced and renames it into the
    // synced staging folder): a warehouse visible after a power loss with part of its preparation
    // missing would never be repaired, since a later `PUT` finds it and answers 200.
    let prepared = {
        let _scope = StorageRootScope::enter(&staging);
        warehouse_utils::prepare_warehouse(warehouse_utils::PrepareMode::Full).map(|_| ())
    };

    if let Err(error) = prepared {
        let _ = forklift_core::util::file_utils::remove_dir_all(&staging);
        return Err(internal(error));
    }

    let conflict = || {
        (
            StatusCode::CONFLICT,
            format!(
                "\"{}\" already exists on this server and is not a warehouse; remove it or choose \
            another id.",
                id
            ),
        )
    };

    // Unix renames over an empty folder and Windows over no folder at all; removing an empty one
    // first (and nothing else: `remove_dir` refuses a folder with anything in it) makes both agree.
    let _ = forklift_core::util::file_utils::remove_dir(&target);

    // Windows renames over a *file*, replacing it, so anything at the id that is not a folder is
    // refused here rather than left to the rename, which refuses it only on Unix.
    if std::fs::symlink_metadata(&target).is_ok_and(|metadata| !metadata.is_dir()) {
        let _ = forklift_core::util::file_utils::remove_dir_all(&staging);
        return Err(conflict());
    }

    match file_utils::rename(&staging, &target) {
        Ok(()) => {
            // The warehouse is visible from here on, so this is `Created` whatever the sync says:
            // a retry would find it and answer 200, and its creation would never be announced.
            if let Err(error) = file_utils::sync_dir(base) {
                tracing::error!(warehouse = id, error, "the new warehouse may not survive a crash");
            }

            Ok(Creation::Created)
        }
        Err(rename_error) => {
            let _ = forklift_core::util::file_utils::remove_dir_all(&staging);

            if holds_warehouse(&target) {
                Ok(Creation::Existed)
            } else if std::fs::symlink_metadata(&target).is_ok() {
                Err(conflict())
            } else {
                Err(internal(format!(
                    "The warehouse could not be moved into place, so it was not created: {}. \
                    Try again.",
                    rename_error
                )))
            }
        }
    }
}

/// Remove what interrupted warehouse creations left in `base`: the folders [`create_warehouse`]
/// prepares in, which only a crash between their creation and their rename leaves behind. Runs at
/// startup under the base-folder lock, when no creation can be in progress. Best-effort: anything
/// it cannot remove is logged and stays, and is never served either way.
fn sweep_interrupted_creations(base: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };

    for entry in entries.flatten() {
        if !entry.file_name().to_string_lossy().starts_with(CREATING_PREFIX) {
            continue;
        }

        let path = entry.path();
        let removed = entry
            .file_type()
            .or_else(|_| std::fs::symlink_metadata(&path).map(|metadata| metadata.file_type()))
            .and_then(|file_type| {
                forklift_core::util::file_utils::remove_entry_unfollowed(&path, file_type)
            });
        match removed {
            Ok(()) => {
                tracing::info!(path = %path.display(), "removed an interrupted warehouse creation")
            }
            Err(error) => tracing::warn!(
                path = %path.display(), %error, "could not remove an interrupted warehouse creation"
            ),
        }
    }
}

/// `PUT /warehouses/{id}` — create a warehouse (multi mode only). Explicitly gated:
/// only token-protected servers accept creation (an open server would be a junk farm),
/// and a lift can never create a warehouse by accident. Idempotent: `201` when
/// created, `200` when the warehouse already exists, `409` when something that is not a
/// warehouse holds its name.
async fn put_warehouse(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(params): Path<PathParams>,
) -> Response {
    let ServeMode::Multi { base } = &state.mode else {
        return error_response((
            StatusCode::NOT_FOUND,
            "This server serves a single warehouse; there is nothing to create.".to_string(),
        ));
    };

    // Creation is a server-administration act: only the static token qualifies (an
    // open server would be a junk farm, and operator tokens are warehouse-scoped
    // identities, not server admins).
    if principal != Principal::Static {
        return error_response((
            StatusCode::FORBIDDEN,
            "Warehouse creation requires the server's static token (start the server \
            with --token-sha256, or token_sha256 in the config file)."
                .to_string(),
        ));
    }

    let id = match param(&params, "warehouse").and_then(|id| validate_warehouse_id(&id).map(|_| id))
    {
        Ok(id) => id,
        Err(error) => return error_response(error),
    };

    if let Err(error) = check_admission(&state, &params, &principal, "warehouse_create", None).await
    {
        return error_response(error);
    }

    // Announced by the task that creates it, which a client that leaves does not stop: a retry
    // finds the warehouse existing, answers 200 and announces nothing.
    let result = request_blocking_unscoped({
        let (base, state) = (base.clone(), Arc::clone(&state));
        move || {
            let creation = create_warehouse(&base, &id)?;

            if creation == Creation::Created {
                let mut event = HookEvent::new(EVENT_WAREHOUSE_CREATED);
                event.warehouse = Some(id);
                emit_event(&state, event);
            }

            Ok(creation)
        }
    })
    .await;

    match result {
        Ok(creation) => {
            // Served as every request is, through the registry, never by `serving` directly: the
            // serve lock refuses even its own holder. The empty task finds a handle of the folder
            // that was here before, and one more resolve lets it go unless a request runs on it.
            let resolve_and_look = async || {
                request_blocking(resolve_warehouse(&state, &params).await?, || Ok(())).await
            };
            let mut served = resolve_and_look().await;
            if served.as_ref().is_err_and(|error| *error == replaced_refusal()) {
                served = resolve_and_look().await;
            }

            match served {
                Err(error) => error_response(error),
                Ok(_) if creation == Creation::Created => StatusCode::CREATED.into_response(),
                Ok(_) => StatusCode::OK.into_response(),
            }
        }
        Err(error) => error_response(error),
    }
}

/// `GET /v1/warehouse` — the handshake: protocol version, refs and trust.
async fn get_warehouse(
    State(state): State<Arc<AppState>>,
    Path(params): Path<PathParams>,
) -> Response {
    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    let applying = Arc::clone(&warehouse);
    let result = request_blocking(warehouse, move || {
        let mut pallets = std::collections::BTreeMap::new();

        // Both namespaces travel in one map, keyed by the qualified reference form: user
        // pallets bare, meta pallets as `@office` — so clients route by namespace, never by a
        // hard-coded name.
        for (pallet_ref, head) in pallet_utils::all_pallet_refs().map_err(internal)? {
            pallets.insert(pallet_ref.to_wire(), head);
        }

        Ok(WarehouseInfo {
            protocol: PROTOCOL_VERSION.to_string(),
            default_pallet: pallet_utils::read_position().map_err(internal)?.pallet,
            pallets,
            trust: office_utils::read_trust_anchor()
                .map_err(internal)?
                .map(|anchor| TrustAnchorDto::from(&anchor)),
            // This head serves and stores chunked large files as ordinary content-addressed
            // objects, and its ref-update closure audit descends recipes to presence-check chunks
            // before a ref moves. A chunk-aware client reads this to know it may lift chunked
            // content here (the byte plane is the local object store, so a chunk GET/PUT is served
            // whole like any other loose object).
            chunking: true,
            // This head deletes pallets, and every tombstone it keeps is listed, as widely as the
            // live refs are. A kept head has no name, so it is not listed: a name would be a guess.
            // A damaged list refuses the handshake rather than list part of the set.
            tombstones: Some(
                forklift_core::util::tombstone_utils::read_tombstones()
                    .map_err(damage_refusal)?
                    .named,
            ),
            redactions: Some(served_redactions(&applying)?),
            withheld: Some(served_withheld()?),
            // `PUT /v1/withheld/{hash}/recipe` records the digest of a withheld recipe this head
            // never held a copy of.
            withheld_intake: forklift_core::model::remote::WithheldIntake::Direct,
        })
    })
    .await;

    match result {
        Ok(info) => Json(info).into_response(),
        Err(error) => error_response(error),
    }
}

/// `POST /v1/objects/missing` — which of these objects does the remote lack?
async fn post_missing(
    State(state): State<Arc<AppState>>,
    Path(params): Path<PathParams>,
    Json(request): Json<MissingObjectsRequest>,
) -> Response {
    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    if request.hashes.len() > MAX_MISSING_BATCH {
        return error_response(unprocessable(format!(
            "At most {} hashes per request; batch larger sets.",
            MAX_MISSING_BATCH
        )));
    }

    if let Err(error) = require_object_hashes(&request.hashes) {
        return error_response(error);
    }

    let gate = Arc::clone(&warehouse);
    let result = request_blocking(warehouse, move || {
        pack_utils::refresh_cached_packs().map_err(internal)?;

        // A chunk an owed deletion withholds is missing here, as `GET` answers it: a lift naming
        // it uploads it. Content the host withholds is never missing, held or not: this head
        // takes none of it, and its ref writes tolerate its absence.
        let host_withheld = read_withheld()?;
        let removed = withholding::removed_from(&read_applied()?, &host_withheld);
        let owed_chunks = withheld_among(&gate, &removed, &request.hashes)?;
        let mut missing: Vec<String> = Vec::new();

        for hash in request.hashes {
            if host_withheld.contains(&hash) {
                continue;
            }
            if owed_chunks.contains(&hash)
                || !whole_objects::is_held_whole(&hash).map_err(internal)?
            {
                missing.push(hash);
            }
        }

        Ok(MissingObjectsResponse { missing })
    })
    .await;

    match result {
        Ok(body) => Json(body).into_response(),
        Err(error) => error_response(error),
    }
}

/// The most holds walks this server runs at once (see [`post_holds`]).
const MAX_CONCURRENT_HOLDS_WALKS: usize = 4;

static HOLDS_WALKS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_CONCURRENT_HOLDS_WALKS);

/// `POST /v1/holds/{name}` — which of these parcels does the pallet still hold, its head
/// or one of the head's ancestors? A bounded walk ([`merge_utils::holds`]): a candidate it
/// could not settle is answered `unknown`, never `not_held`. The admission hook is asked it as a
/// `read` naming the pallet, by the authentication layer. A pallet deleted here is walked from
/// the head its tombstone holds, which stays stored and served like a live ref's.
async fn post_holds(
    State(state): State<Arc<AppState>>,
    Path(params): Path<PathParams>,
    Json(request): Json<HoldsRequest>,
) -> Response {
    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    let name = match param(&params, "name") {
        Ok(name) => name,
        Err(error) => return error_response(error),
    };

    if let Err(error) =
        merge_utils::check_holds_candidates(&request.candidates).map_err(unprocessable)
    {
        return error_response(error);
    }

    if let Err(error) = require_object_hashes(&request.candidates) {
        return error_response(error);
    }

    // Refused before the cap is consulted, so whether a name is a `422` never depends on load.
    let pallet_ref = match pallet_utils::PalletRef::parse(&name).map_err(unprocessable) {
        Ok(pallet_ref) => pallet_ref,
        Err(error) => return error_response(error),
    };

    // A walk holds a blocking thread for up to its time bound, and the pool serves every other
    // request too. Past the cap the answer is `unknown` at once: correct, and only keeps more. The
    // permit moves into the walk, so a client that hangs up does not free it while the walk runs.
    let Ok(permit) = HOLDS_WALKS.try_acquire() else {
        let holds = request
            .candidates
            .into_iter()
            .map(|candidate| (candidate, HoldAnswer::Unknown))
            .collect();
        return Json(HoldsResponse { holds }).into_response();
    };

    let result = request_blocking(warehouse, move || {
        let _permit = permit;
        // A prune frees history on a `held`, so the walk must not read it from a pack that is gone.
        pack_utils::refresh_cached_packs().map_err(internal)?;

        let head = match pallet_utils::get_pallet_head_in(pallet_ref.namespace, &pallet_ref.name)
            .map_err(internal)?
        {
            Some(head) => Some(head),
            None if pallet_ref.namespace == pallet_utils::PalletNamespace::User => {
                forklift_core::util::tombstone_utils::read_tombstones()
                    .map_err(damage_refusal)?
                    .named
                    .remove(&pallet_ref.name)
            }
            None => None,
        };

        let holds = merge_utils::holds(head.as_deref(), &request.candidates, None, |round| {
            round
                .iter()
                .map(|hash| object_utils::load_parcel(hash).map(|parcel| parcel.parents))
                .collect()
        })
        .map_err(unprocessable)?;

        Ok(HoldsResponse { holds })
    })
    .await;

    match result {
        Ok(body) => Json(body).into_response(),
        Err(error) => error_response(error),
    }
}

/// `POST /v1/objects/upload-targets` — the body-less upload negotiation. The direct head
/// serves object bytes itself and verifies every `PUT` inline, so it has no staging prefix and
/// no presigned targets: it answers with what it already has (`present`) and every missing hash
/// in `direct` (upload those to `/v1/objects/{hash}` for inline verification), with `targets`
/// empty. That is exactly what lets one client code path serve both this head and a storage-
/// backed one (`REMOTE_PROTOCOL.md`), and it subsumes `missing` on the upload path. It reads what it
/// calls present, for up to [`whole_objects::MAX_JUDGING_TIME`] from when the request came in.
async fn post_upload_targets(
    State(state): State<Arc<AppState>>,
    Path(params): Path<PathParams>,
    Json(request): Json<UploadTargetsRequest>,
) -> Response {
    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    if request.hashes.len() > MAX_UPLOAD_TARGETS_BATCH {
        return error_response(unprocessable(format!(
            "At most {} hashes per upload-targets request; batch larger sets.",
            MAX_UPLOAD_TARGETS_BATCH
        )));
    }

    if let Err(error) = require_object_hashes(&request.hashes) {
        return error_response(error);
    }

    let asked_at = std::time::Instant::now();
    let is_time_up = move || asked_at.elapsed() >= whole_objects::MAX_JUDGING_TIME;
    let gate = Arc::clone(&warehouse);
    let result =
        request_blocking(warehouse, move || upload_targets_of(&gate, request.hashes, is_time_up))
            .await;

    match result {
        Ok(body) => Json(body).into_response(),
        Err(error) => error_response(error),
    }
}

/// The answer to [`post_upload_targets`], in the warehouse entered. The objects it holds and has not
/// read when `is_time_up` are answered `unjudged`, never `direct`: a lift also names objects its own
/// warehouse no longer holds, which it cannot upload.
fn upload_targets_of(
    gate: &Arc<WarehouseHandle>,
    hashes: Vec<String>,
    is_time_up: impl FnMut() -> bool,
) -> Result<UploadTargetsResponse, HandlerError> {
    pack_utils::refresh_cached_packs().map_err(internal)?;

    let (applied, withheld) = (read_applied()?, read_withheld()?);

    // A redacted hash refuses the lift: the client checks its history against its own
    // redactions first, so one asked about here is a client that did not.
    hashes.iter().try_for_each(|hash| refuse_removed(&applied, &WithheldSet::default(), hash))?;

    // A chunk an owed deletion withholds is answered `direct`, as `missing` lists it, so the
    // lift uploads it: should the deletion take the stored copy before the upload, the upload
    // stores it again. One the deletion takes between the upload and the ref write is gone,
    // and the ref write refuses the lift.
    let owed_chunks =
        withheld_among(gate, &withholding::removed_from(&applied, &withheld), &hashes)?;

    let asked =
        hashes.iter().filter(|hash| !withheld.contains(hash) && !owed_chunks.contains(*hash));
    let judged = whole_objects::judge(asked, is_time_up).map_err(internal)?;

    let mut response = UploadTargetsResponse {
        present: Vec::new(),
        targets: std::collections::BTreeMap::new(),
        direct: Vec::new(),
        withheld: Vec::new(),
        unjudged: Vec::new(),
    };

    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    for hash in hashes {
        if !seen.insert(hash.clone()) {
            continue;
        }

        // Content the host withholds is never taken, but a lift may name it: its ref write
        // tolerates the absence. So it is answered apart rather than refusing the lift.
        if withheld.contains(&hash) {
            response.withheld.push(hash);
        } else if judged.intact.contains(&hash) {
            response.present.push(hash);
        } else if judged.unjudged.contains(&hash) {
            response.unjudged.push(hash);
        } else {
            // No staging prefix here — the client PUTs the body and the head verifies it
            // inline (invariant 1 is upheld by the inline hash check, not a staging copy).
            response.direct.push(hash);
        }
    }

    Ok(response)
}

/// `POST /v1/objects/intact` — which of these objects can the server still read whole, and would
/// serve? Each is read back in full for the answer, so a client may free its own copy of what the
/// answer lists. No object is begun after [`whole_objects::MAX_JUDGING_TIME`] but the first. That time
/// is counted from the permit, so it covers the look at what the server withholds too.
async fn post_objects_intact(
    State(state): State<Arc<AppState>>,
    Path(params): Path<PathParams>,
    Json(request): Json<IntactObjectsRequest>,
) -> Response {
    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    if request.hashes.len() > MAX_INTACT_BATCH {
        return error_response(unprocessable(format!(
            "At most {} hashes per request; batch larger sets.",
            MAX_INTACT_BATCH
        )));
    }

    if let Err(error) = require_object_hashes(&request.hashes) {
        return error_response(error);
    }

    if let Err(error) = await_applies(&warehouse).await {
        return error_response(error);
    }

    let permit = match acquire_heavy(&state, &warehouse).await {
        Ok(permit) => permit,
        Err(error) => return error_response(error),
    };

    // As for a batch fetch: an apply owed since is not waited for holding the permit.
    match applies_settled(&warehouse) {
        Ok(true) => {}
        Ok(false) => return error_response(applying_refusal()),
        Err(error) => return error_response(error),
    }

    let gate = Arc::clone(&warehouse);
    let result = permit
        .run(
            "Reading objects back failed",
            request_blocking(warehouse, move || {
                let started = std::time::Instant::now();
                intact_of(&gate, &request.hashes, || {
                    started.elapsed() >= whole_objects::MAX_JUDGING_TIME
                })
            }),
        )
        .await;

    match result {
        Ok(response) => Json(response).into_response(),
        Err(error) => error_response(error),
    }
}

/// The answer to [`post_objects_intact`], in the warehouse entered. Content redacted here, content
/// the host withholds and chunks an owed deletion withholds are left out of the answer however
/// whole they are stored: the server does not serve them, and may be about to delete them. So is an
/// object it lacks, or cannot read back.
fn intact_of(
    gate: &Arc<WarehouseHandle>,
    hashes: &[String],
    is_time_up: impl FnMut() -> bool,
) -> Result<IntactObjectsResponse, HandlerError> {
    pack_utils::refresh_cached_packs().map_err(internal)?;

    let (applied, withheld) = (read_applied()?, read_withheld()?);
    let removed = withholding::removed_from(&applied, &withheld);
    let owed_chunks = withheld_among(gate, &removed, hashes)?;
    let asked =
        hashes.iter().filter(|hash| !removed.contains(hash) && !owed_chunks.contains(*hash));
    let judged = whole_objects::read_back(asked, is_time_up);

    Ok(IntactObjectsResponse {
        intact: judged.intact.into_iter().collect(),
        unjudged: judged.unjudged.into_iter().collect(),
    })
}

/// `POST /v1/objects/batch` — many objects in one round trip, as a bundle-format
/// stream (the incremental counterpart of `GET /v1/bundles/latest`). Objects the
/// warehouse lacks are simply absent from the stream; the client notices and falls
/// back to loose fetches.
///
/// The bundle is built whole in memory before the first response byte, so it stops at
/// [`BATCH_BYTE_BUDGET`] object bytes and the answer is then marked [`BATCH_CUT_BUDGET`]: the
/// client asks again for the rest. Building it whole is what lets a failure part way through still
/// be answered with its own status and code.
async fn post_objects_batch(
    State(state): State<Arc<AppState>>,
    Path(params): Path<PathParams>,
    Json(request): Json<MissingObjectsRequest>,
) -> Response {
    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    if request.hashes.len() > MAX_MISSING_BATCH {
        return error_response(unprocessable(format!(
            "At most {} hashes per request; batch larger sets.",
            MAX_MISSING_BATCH
        )));
    }

    if let Err(error) = require_object_hashes(&request.hashes) {
        return error_response(error);
    }

    if let Err(error) = await_applies(&warehouse).await {
        return error_response(error);
    }

    let permit = match acquire_heavy(&state, &warehouse).await {
        Ok(permit) => permit,
        Err(error) => return error_response(error),
    };

    // A ref write may have owed an apply while this request waited for its permit. The request
    // does not wait for it again holding the permit: it is refused for now.
    match applies_settled(&warehouse) {
        Ok(true) => {}
        Ok(false) => return error_response(applying_refusal()),
        Err(error) => return error_response(error),
    }

    let gate = Arc::clone(&warehouse);
    let result = permit
        .run(
            "A batch fetch failed",
            request_blocking(warehouse, move || {
                let removed = withholding::removed().map_err(internal)?;
                let withheld = withheld_among(&gate, &removed, &request.hashes)?;
                let hashes: Vec<String> =
                    request.hashes.into_iter().filter(|hash| !withheld.contains(hash)).collect();

                partial_bundle(&hashes)
            }),
        )
        .await;

    match result {
        Ok(bundle) => {
            let mut response = (
                [
                    (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
                    // The payload is already a zstd stream; the compression layer must
                    // not wrap it again.
                    (axum::http::header::CONTENT_ENCODING, "identity"),
                ],
                bundle.bytes,
            )
                .into_response();

            if bundle.cut {
                response
                    .headers_mut()
                    .insert(BATCH_HEADER, axum::http::HeaderValue::from_static(BATCH_CUT_BUDGET));
            }

            response
        }
        Err(error) => error_response(error),
    }
}

/// `GET /v1/objects/{hash}` — the raw object bytes.
///
/// This holds the whole object in memory. Downloads of an object the read cache holds share the
/// cache's buffer instead of each taking a copy. `put_object` below buffers the whole request body
/// too, and *that* side is bounded by the default-on body cap (`DefaultBodyLimit`, wired to
/// `MAX_OBJECT_BYTES` — 64 MiB — unless `max_body_mb` overrides it): a request larger than the cap
/// is rejected by the framework before this handler's body even runs. `get_object`'s bound is a
/// different, write-side guarantee: `store_object_bytes`/`store_object_stream` refuse to *write* an
/// over-ceiling object (W7), and post-chunking a blob is below the chunk threshold and a chunk is
/// `<=` 4 MiB — so any object *authored under this policy* that a healthy GET can reach is already
/// `<= MAX_OBJECT_BYTES` by construction, not because this handler enforces anything on the way
/// out. **The one exception, by design:** a grandfathered pre-ceiling blob (imported from an
/// old-version bundle before `MAX_OBJECT_BYTES` existed) stays readable forever — the ceiling gates
/// writes and imports, never reads — so `get_object` serves it whole and genuinely unbounded; that
/// is the documented cost of "old data stays readable," not an oversight here. True streaming of
/// these two handlers (to match the AWS head's presigned-URL data plane) is deliberately not done:
/// a streamed `GET` would have to bypass `retrieve_object_by_hash_shared`, which content-verifies
/// before returning and reconstructs packed/delta objects in memory — i.e. rework the store read
/// API, not just the handler — and a streamed `PUT` would need a new ceiling-enforcing,
/// EOF-terminated streaming store variant plus an async→sync body bridge. Neither is a
/// handler-local change, and neither closes the grandfathered-blob gap above, so the boundedness is
/// left as described rather than reworked here.
async fn get_object(
    State(state): State<Arc<AppState>>,
    Path(params): Path<PathParams>,
) -> Response {
    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    let hash = match hash_param(&params) {
        Ok(hash) => hash,
        Err(error) => return error_response(error),
    };

    if let Err(error) = await_applies(&warehouse).await {
        return error_response(error);
    }

    let gate = Arc::clone(&warehouse);
    let result = request_blocking(warehouse, move || {
        let (applied, withheld) = (read_applied()?, read_withheld()?);
        refuse_removed(&applied, &withheld, &hash)?;

        if !whole_objects::is_held_whole(&hash).map_err(unprocessable)?
            || !withheld_among(
                &gate,
                &withholding::removed_from(&applied, &withheld),
                std::slice::from_ref(&hash),
            )?
            .is_empty()
        {
            return Err((StatusCode::NOT_FOUND, format!("No object {} exists.", hash)));
        }

        file_utils::retrieve_object_by_hash_shared(&hash).map_err(internal)
    })
    .await;

    match result {
        Ok(object) => Bytes::from_owner(SharedObject(object)).into_response(),
        Err(error) => error_response(error),
    }
}

/// An object's bytes as the store shares them, in the form [`Bytes::from_owner`] takes: an
/// `Arc<Vec<u8>>` is not itself an `AsRef<[u8]>`.
struct SharedObject(Arc<Vec<u8>>);

impl AsRef<[u8]> for SharedObject {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// `PUT /v1/objects/{hash}` — store an object; the hash is verified before anything
/// becomes fetchable (the non-negotiable invariant of the protocol).
async fn put_object(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(params): Path<PathParams>,
    body: Bytes,
) -> Response {
    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    if let Err(error) = check_admission(&state, &params, &principal, "upload", None).await {
        return error_response(error);
    }

    let hash = match hash_param(&params) {
        Ok(hash) => hash,
        Err(error) => return error_response(error),
    };

    let result = request_blocking(warehouse, move || {
        require_uploader(&principal)?;

        // An upload that checked before a redaction applied, or before its host withheld it, and
        // stores after is never served: every read checks too.
        refuse_removed(&read_applied()?, &read_withheld()?, &hash)?;

        object_utils::store_object_bytes(&hash, &body).map_err(unprocessable)
    })
    .await;

    match result {
        Ok(true) => StatusCode::CREATED.into_response(),
        Ok(false) => StatusCode::OK.into_response(),
        Err(error) => error_response(error),
    }
}

/// `PUT /v1/withheld/{hash}/recipe` — the digest intake: the bytes of the withheld recipe `hash`,
/// sent by a client that holds it, so this head can record the chunk-list digest a chunk-list
/// redaction compares when it never held a copy to compute it from. The bytes must hash to `hash`
/// and parse as a recipe; nothing of them is stored or served. A hash not withheld, or withheld
/// with a digest already, is answered the same, with nothing changed.
async fn put_withheld_recipe(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(params): Path<PathParams>,
    body: Bytes,
) -> Response {
    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    if let Err(error) = check_admission(&state, &params, &principal, "upload", None).await {
        return error_response(error);
    }

    let hash = match hash_param(&params) {
        Ok(hash) => hash,
        Err(error) => return error_response(error),
    };

    let result = request_blocking(warehouse, move || {
        require_uploader(&principal)?;

        let digest = withholding::recipe_digest(&hash, &body).map_err(unprocessable)?;

        withholding::record_digest(&hash, &digest).map_err(internal)
    })
    .await;

    match result {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => error_response(error),
    }
}

/// `GET /v1/signatures/{hash}` — a parcel's signature sidecar.
async fn get_signature(
    State(state): State<Arc<AppState>>,
    Path(params): Path<PathParams>,
) -> Response {
    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    let hash = match hash_param(&params) {
        Ok(hash) => hash,
        Err(error) => return error_response(error),
    };

    let result = request_blocking(warehouse, move || {
        sign_utils::load_raw_parcel_signature(&hash).map_err(internal)
    })
    .await;

    match result {
        Ok(Some(bytes)) => bytes.into_response(),
        Ok(None) => {
            error_response((StatusCode::NOT_FOUND, "The parcel carries no signature.".to_string()))
        }
        Err(error) => error_response(error),
    }
}

/// `PUT /v1/signatures/{hash}` — store a signature sidecar. Structure is validated
/// here; whether the signature *verifies* is decided at ref update time. A conflicting
/// sidecar for an already-signed parcel is refused (signatures are immutable).
async fn put_signature(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(params): Path<PathParams>,
    body: Bytes,
) -> Response {
    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    if let Err(error) = check_admission(&state, &params, &principal, "upload", None).await {
        return error_response(error);
    }

    let hash = match hash_param(&params) {
        Ok(hash) => hash,
        Err(error) => return error_response(error),
    };

    let result = request_blocking(warehouse, move || {
        require_uploader(&principal)?;

        let existed = sign_utils::load_raw_parcel_signature(&hash).map_err(internal)?;

        match sign_utils::store_raw_parcel_signature(&hash, &body) {
            Ok(()) => Ok(existed.is_none()),
            Err(message) if message.contains("immutable") => Err((StatusCode::CONFLICT, message)),
            Err(message) => Err(unprocessable(message)),
        }
    })
    .await;

    match result {
        Ok(true) => StatusCode::CREATED.into_response(),
        Ok(false) => StatusCode::OK.into_response(),
        Err(error) => error_response(error),
    }
}

/// Refuse an anchor whose adopted office history this warehouse does not completely hold, since
/// every warehouse that takes the anchor fetches that history from here.
///
/// Strictly, nothing tolerated: content this head withholds or redacted has to be stored too. A
/// first anchor naming any is refused even so ([`require_served_history`]).
fn require_adopted_history(anchor: &TrustAnchorDto) -> Result<(), HandlerError> {
    // The closure check reads the packs this lists, which must be the ones on disk.
    pack_utils::refresh_cached_packs().map_err(internal)?;

    audit_utils::require_adopted_history(
        anchor.adopts.as_deref(),
        &audit_utils::verify_whole_closure,
    )
    .or_else(|refusal| {
        // Before the withheld content is read: that failing is another answer, and this one's cause
        // would be lost.
        log_unread(refusal.for_log());
        let refusal = audit_utils::withheld_beyond_files(refusal, &read_withheld()?);

        Err(unprocessable(refusal.for_client().to_string()))
    })
}

/// Refuse a first anchor whose adopted history, checked by [`require_adopted_history`], names
/// content this head withholds or redacted: the head never serves it, so no clone could complete.
///
/// A re-genesis is not held to it. It adopts the office this head holds already, which no clone can
/// fetch whether the reset lands or not, and a takedown is never lifted, so refusing would take away
/// the reset for good. An anchor that adopts nothing passes without a read.
fn require_served_history(anchor: &TrustAnchorDto) -> Result<(), HandlerError> {
    if anchor.adopts.is_none() {
        return Ok(());
    }

    let refusal = audit_utils::unserved_adopted_history(
        anchor.adopts.as_deref(),
        &read_applied()?,
        &read_withheld()?,
    )
    .map_err(internal)?;

    refusal.map_or(Ok(()), |refusal| Err(unprocessable(refusal)))
}

/// `PUT /v1/trust` — establish the trust anchor: the same one-way door it is locally.
/// The one sanctioned way through the door is a re-genesis anchor (§8.7), and only
/// the server's own operator authority (the static token — the authority *outside*
/// the dead chain) may sanction it; per-operator tokens may not, since their roles
/// come from exactly the chain being replaced.
async fn put_trust(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(params): Path<PathParams>,
    Json(anchor): Json<TrustAnchorDto>,
) -> Response {
    // Clients refuse a malformed anchor at the handshake, and trust here is a one-way door: one
    // stored would lock every client out of this warehouse for good.
    if let Err(problem) = anchor.validate() {
        return error_response(unprocessable(problem));
    }

    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    let warehouse_id = params.get("warehouse").cloned();

    // Trust establishment is a one-way door, held by the install's preconditions rather than by
    // ordering requests: two first contacts can both read "no anchor" below, and the second to
    // install finds the anchor no longer absent and is refused (or finds its own anchor in place).
    let permit = match acquire_heavy(&state, &warehouse).await {
        Ok(permit) => permit,
        Err(error) => return error_response(error),
    };

    let counted = RefWriteCounted::start(&warehouse);
    let install = request_blocking(warehouse, move || {
        let _counted = counted;

        match office_utils::read_trust_anchor_with_bytes().map_err(internal)? {
            Some((existing, existing_bytes)) => {
                if TrustAnchorDto::from(&existing) == anchor {
                    // A retry of an install that stopped before its copy write brings the copy
                    // level where heal would; it does not go through install_trust, whose
                    // preconditions refuse once the office has moved on.
                    let lock =
                        forklift_core::util::lock_utils::RefLock::acquire().map_err(internal)?;
                    log_trust_copy(
                        office_utils::level_trust_copy(&lock, &existing_bytes).map_err(internal)?,
                    );
                    return Ok(None);
                }

                // A re-genesis anchor: it must name the current genesis as its prior
                // and adopt the office head exactly as it stands — nothing of the old
                // chain may be silently dropped.
                let is_regenesis =
                    anchor.prior_genesis.as_deref() == Some(existing.genesis.as_str());

                if !is_regenesis {
                    return Err(trust_one_way_door());
                }

                authority_utils::may_regenesis(&principal).map_err(forbidden)?;

                refuse_newer_trust_copy()?;

                // Judged only where the office stands at the adopted head: a client that is
                // behind has not sent that history yet, and the install answers it below.
                if pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME).map_err(internal)?
                    == anchor.adopts
                {
                    require_adopted_history(&anchor)?;
                }

                ref_write_test_checkpoint(TRUST_WRITE_SEAM);

                // That the office stands where the anchor adopts it is the install's to check, and
                // its last check: a client told of that mismatch moves the office and sends the
                // anchor again, so every other refusal has to come first.
                // The anchor is installed as it arrived, so a list of replaced anchors the held one
                // carried is dropped, and gc may then free the office histories it named; a clone
                // fetches only the anchor's `adopts`. The AWS head, which stores the anchor in its
                // wire form, cannot keep such a list at all.
                let installed = office_utils::install_trust(&office_utils::TrustInstall {
                    anchor: &anchor.to_anchor(),
                    replaces: Some(&existing_bytes),
                    office: anchor.adopts.as_deref(),
                    new_office: None,
                    served: None,
                    pallets: PalletsPrecondition::WithinBoundary {
                        boundary: anchor.boundary.clone(),
                        scope: BoundaryScope::AllButOffice,
                    },
                    mode: office_utils::TrustReadMode::Checked,
                });

                if !trust_install_outcome(installed, &anchor)? {
                    return Ok(None);
                }

                tracing::warn!(
                    old_genesis = existing.genesis,
                    new_genesis = anchor.genesis,
                    adopts = anchor.adopts.as_deref().unwrap_or(""),
                    "TRUST RESET: the trust anchor was replaced by a re-genesis"
                );

                let mut event = HookEvent::new(EVENT_TRUST_RESET);
                event.detail = Some(anchor.genesis.clone());
                Ok(Some(event))
            }
            None => {
                // No anchor is held and nothing says one was ([`office_utils::read_trust_anchor`]
                // refuses a lost one). The install below conditions on the office still being
                // unborn, so a bay of this warehouse enrolling meanwhile refuses it.
                // A first anchor arrives over an unborn office, so nothing above ties its
                // `adopts` to held history — but every warehouse that adopts this anchor later
                // fetches that history from here. The client uploads it before the anchor.
                require_adopted_history(&anchor)?;
                require_served_history(&anchor)?;

                ref_write_test_checkpoint(TRUST_WRITE_SEAM);

                // Every pallet head but the office's must be inside the boundary: unsigned history
                // outside it — a meta pallet's included — would stand under the anchor unvouched.
                let installed = office_utils::install_trust(&office_utils::TrustInstall {
                    anchor: &anchor.to_anchor(),
                    replaces: None,
                    office: None,
                    new_office: None,
                    served: None,
                    pallets: PalletsPrecondition::WithinBoundary {
                        boundary: anchor.boundary.clone(),
                        scope: BoundaryScope::AllButOffice,
                    },
                    mode: office_utils::TrustReadMode::Checked,
                });

                if !trust_install_outcome(installed, &anchor)? {
                    return Ok(None);
                }

                let mut event = HookEvent::new(EVENT_TRUST_ESTABLISHED);
                event.detail = Some(anchor.genesis.clone());
                Ok(Some(event))
            }
        }
    });

    // Announced apart from the request, as a ref update's events are ([`post_ref_update`]): a
    // client that leaves does not stop the install, and a retry finds the anchor in place, answers
    // 200 and announces nothing.
    let result = permit
        .run("A trust install failed", async move {
            let Some(mut event) = install.await? else {
                return Ok(StatusCode::OK);
            };

            event.warehouse = warehouse_id;
            emit_event(&state, event);

            Ok(StatusCode::CREATED)
        })
        .await;

    match result {
        Ok(status) => status.into_response(),
        Err(error) => error_response(error),
    }
}

/// `POST /v1/pallets/{name}` — the CAS ref update: the commit point of a lift, and the
/// place where the server enforces everything (DESIGN.html §4.2 step 6): presence of
/// the full closure, fast-forward-ness, and — on trusted warehouses — the same audit
/// the CLI runs offline.
async fn post_ref_update(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(params): Path<PathParams>,
    Json(request): Json<RefUpdateRequest>,
) -> Response {
    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    let name = match param(&params, "name") {
        Ok(name) => name,
        Err(error) => return error_response(error),
    };

    // Parsed before the admission hook, so a hook only ever sees a valid reference.
    let pallet_ref = match pallet_utils::PalletRef::parse(&name).map_err(unprocessable) {
        Ok(pallet_ref) => pallet_ref,
        Err(error) => return error_response(error),
    };

    if let Err(error) =
        check_admission(&state, &params, &principal, "ref_update", Some(&name)).await
    {
        return error_response(error);
    }

    let warehouse_id = params.get("warehouse").cloned();

    let acting_operator = match &principal {
        Principal::Operator(identifier) => Some(identifier.clone()),
        _ => None,
    };

    let permit = match acquire_heavy(&state, &warehouse).await {
        Ok(permit) => permit,
        Err(error) => return error_response(error),
    };

    let counted = RefWriteCounted::start(&warehouse);
    // Whether the write reached the point where it may land, and so owes an apply.
    let took = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let took_owe = Arc::clone(&took);
    let write = scoped_storage_task(Arc::clone(&warehouse), move || {
        let counted = counted;
        // A meta pallet arrives as `@office`. The server routes by *namespace*, never by a
        // hard-coded name (DESIGN.html §3.3).
        let namespace = pallet_ref.namespace;
        let bare = pallet_ref.name.clone();
        let is_meta = namespace == pallet_utils::PalletNamespace::Meta;
        let is_office = is_meta && bare == OFFICE_PALLET_NAME;

        // A meta name this server does not know is refused outright, never stored unchecked.
        if is_meta {
            meta_tree::check_meta_pallet_name(&bare).map_err(unprocessable)?;
        }

        let pallet_rules = if is_meta { meta_tree::meta_rules(&bare) } else { None };

        // The closure check below reads the packs this lists, which must be the ones on disk.
        pack_utils::refresh_cached_packs().map_err(internal)?;

        // The closure check's proof, kept from the first attempt for the ones after it.
        let mut verified_closure: Option<pallet_utils::VerifiedClosure> = None;
        let mut attempt = 0;

        loop {
            attempt += 1;

            ref_update_attempt_test_count(&name);

            // The trust anchor and office state are read once per attempt, so transport
            // authorization below and the audit that follows consume exactly the same values.
            // Nothing holds another request or a local bay of the warehouse out meanwhile: the final
            // write conditions on the anchor's bytes and the office head being the ones read here,
            // so a writer moving either refuses the write rather than committing what a stale audit
            // settled, and the update then decides again from fresh reads.
            let (anchor, anchor_bytes) =
                match office_utils::read_trust_anchor_with_bytes().map_err(internal)? {
                    Some((anchor, bytes)) => (Some(anchor), Some(bytes)),
                    None => (None, None),
                };

            // The office head, read once, is an `Option`: `Some` derives the state
            // through the hash-taking accessor (content-addressed reads only, no second
            // head lookup); `None` is the ordinary bootstrap window — trust established
            // but the office not yet lifted — not an error.
            let office_head =
                pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME).map_err(internal)?;
            let office_head_read = office_head.clone();

            // Transport authorization: may this principal move this ref? The role and
            // the pallet grants come from the office — signed, tracked metadata — read
            // against the anchor and office state the audit below consumes, not a second,
            // independent read of them. Decided before the CAS and object-presence checks
            // below, as it always was: an unauthorized request is refused on authorization
            // and never leaks whether some other precondition also happened to fail.
            if let Principal::Operator(identifier) = &principal {
                let office_state = office_state_at(&office_head)?;
                let decision =
                    authority_utils::may_move(&principal, &anchor, &office_state, &pallet_ref);

                // No-op outside a test that has armed the seam for this identifier (see
                // `office_lookup_test_checkpoint`'s doc): a falsifier's rendezvous point, right
                // where this decision is fixed, whichever way it went, and before the write it
                // authorizes.
                office_lookup_test_checkpoint(identifier);
                decision.map_err(forbidden)?;
            }

            // An early refusal, before the audit below spends anything on a request that cannot
            // land. It is not the guard: the write at the end is the compare-and-set.
            let current = pallet_utils::get_pallet_head_in(namespace, &bare).map_err(internal)?;

            if current != request.old_head {
                return Err(pallet_moved_or_deleted(
                    namespace,
                    &bare,
                    current.as_deref(),
                    request.old_head.as_deref(),
                ));
            }

            // The head is stored as given; a spelling the ref reader refuses is the request's fault,
            // and on a case-insensitive filesystem the presence check below would not catch it.
            if !forklift_core::util::object_utils::is_object_hash(&request.new_head) {
                return Err(unprocessable(
                    "The new head is not an object hash (64 lowercase hex characters).".to_string(),
                ));
            }

            if !file_utils::does_object_exist(&request.new_head).map_err(internal)? {
                // The negotiation never asks for withheld content, so say why this one is absent.
                let why = match read_withheld()?.contains(&request.new_head) {
                    true => " This server's host withholds it, so it never takes it.",
                    false => "",
                };
                return Err(unprocessable(format!(
                    "The new head {} has not been uploaded.{}",
                    request.new_head, why
                )));
            }

            // A ref must never point at missing history. The write below takes this verification
            // rather than walking the history a second time, and a further attempt reuses it: it
            // covers the request's two heads, whose content no other writer can change.
            let verified = match verified_closure.take() {
                Some(verified) => verified,
                // An incomplete history is classified, so a lift can tell it apart and upload again.
                None => audit_utils::verify_parcel_closure_for_write(
                    &request.new_head,
                    request.old_head.as_deref(),
                )
                .map_err(closure_refused)?,
            };

            // An early refusal too, after the closure check, so its walk of the new history reads
            // only what is present: the ref write applies the same rule under its lock.
            let mut recreated: Option<String> = None;

            if request.old_head.is_none() && !is_meta {
                if let Some(head) = forklift_core::util::tombstone_utils::read_tombstones()
                    .map_err(damage_refusal)?
                    .named
                    .remove(&bare)
                {
                    let acknowledged = request.tombstone.as_deref() == Some(head.as_str());

                    let descends = acknowledged
                        && merge_utils::is_ancestor(&head, &request.new_head).map_err(internal)?;

                    if !acknowledged || !descends {
                        return Err(pallet_deleted(&bare, &head, acknowledged));
                    }

                    recreated = Some(head);
                }
            }

            if let Some(old_head) = &request.old_head {
                // The one sanctioned non-fast-forward: the office lift right after a
                // re-genesis, where the (already replaced) anchor adopts exactly the head
                // being moved away from — the old chain is pinned, not dropped.
                let adopted_reset = is_office
                    && anchor.as_ref().and_then(|anchor| anchor.adopts.as_deref())
                        == Some(old_head.as_str());

                if !adopted_reset
                    && !merge_utils::is_ancestor(old_head, &request.new_head).map_err(internal)?
                {
                    return Err((
                        StatusCode::CONFLICT,
                        "The update is not a fast-forward; the protocol has no force \
                        push. Lower, consolidate, and lift the merge."
                            .to_string(),
                    ));
                }
            }

            // Every head a user pallet takes can be checked out. Judged against the old head, or a
            // creation against the tombstone this warehouse itself stores, never the request's
            // tombstone field, which is free client data when none stands. A meta pallet's tree
            // carries `.forklift` by design, so the namespace decides, never the tree's shape.
            if !is_meta {
                let base = request.old_head.as_deref().or(recreated.as_deref());

                if let Some(path) = audit_utils::first_metadata_folder_path(
                    &request.new_head,
                    base,
                    &object_utils::load_parcel,
                    &object_utils::load_tree,
                    &object_utils::load_tree,
                )
                .map_err(internal)?
                {
                    return Err(unprocessable(audit_utils::head_not_materializable_message(&path)));
                }
            }

            // The events of this update (delivered after the commit): the ref move, plus
            // any revocations an office update carries — the old office state must be
            // read *before* the head moves.
            let mut events: Vec<HookEvent> = Vec::new();

            let mut ref_event = HookEvent::new(EVENT_PALLET_UPDATED);
            ref_event.warehouse = warehouse_id.clone();
            ref_event.operator = acting_operator.clone();
            ref_event.pallet = Some(name.clone());
            ref_event.old_head = request.old_head.clone();
            ref_event.new_head = Some(request.new_head.clone());
            events.push(ref_event);

            if is_office {
                // The office chain carries the keys; it must verify against the anchor.
                let anchor = anchor.ok_or(unprocessable(
                    "Establish the trust anchor (PUT /v1/trust) before lifting the office."
                        .to_string(),
                ))?;

                // Authentic is not authorized: the walk also holds every office parcel within
                // its *signer's* privileges (admins change anything; everyone else only their
                // own keys). That is a content invariant, so it holds no matter which token
                // transported the chain. Its refusal is a 403 when the lift brought the overstep,
                // and a 422 when the office already held it.
                let new_office_state =
                    audit_utils::verify_office_chain_memoized(&anchor, &request.new_head)
                        .map_err(|error| office_lift_refusal(error, office_head.as_deref()))?;

                // Newly revoked keys (active before, revoked after) become events. The
                // pre-lift roster is the office state already read above: on this branch
                // the office pallet *is* the target pallet, so its pre-lift head is
                // exactly the request's old head, which the pallet-head check above
                // already pinned this update to.
                let old_office_state = office_state_at(&office_head)?;

                for key in &new_office_state.keys {
                    let was_active = old_office_state
                        .find_key(&key.key_id)
                        .map(|old| old.is_active())
                        .unwrap_or(true);

                    if key.retired_at.is_some() && was_active {
                        let mut event = HookEvent::new(EVENT_KEY_REVOKED);
                        event.warehouse = warehouse_id.clone();
                        event.operator = Some(key.operator.clone());
                        event.key_id = Some(key.key_id.clone());
                        event.detail =
                            key.revocation_reason.map(|reason| reason.as_str().to_string());
                        events.push(event);
                    }
                }
            } else if let Some(rules) = pallet_rules {
                // A meta pallet is checked by the warehouse's trust state, never skipped: under
                // trust every new parcel must be signed by an office key, in a warehouse that
                // never enrolled it must be unsigned and declare one operator, and either way it
                // stamps only its own cells and keeps the pallet's rules. The content check
                // subsumes the signature audit below.
                meta_tree::verify_meta_update(
                    &bare,
                    rules,
                    meta_tree::Admission::Admit,
                    anchor.as_ref(),
                    office_head.as_deref(),
                    request.old_head.as_deref(),
                    &request.new_head,
                )
                .map_err(String::from)
                .map_err(refused_or_damaged)?;
            } else if let Some(anchor) = anchor {
                // A trusted warehouse accepts nothing a local audit would reject. This is the
                // user-pallet path (the office and the meta-tree pallets took the branches above). The office head is the one
                // already read above, not a second lookup.
                let office_head = office_head.ok_or(unprocessable(
                    "Trust is established but the office pallet is missing; lift the \
                    office first."
                        .to_string(),
                ))?;

                let office_state = audit_utils::verify_office_chain_memoized(&anchor, &office_head)
                    .map_err(|error| refused_or_damaged(error.into()))?;

                // Incremental: everything reachable from old_head was verified when
                // old_head was committed, so only the new slice is audited.
                audit_utils::verify_pallet_history(
                    &request.new_head,
                    &anchor,
                    &office_state,
                    request.old_head.as_deref().as_slice(),
                )
                .map_err(|refusal| refused_or_damaged(refusal.into()))?;
            }

            ref_write_test_checkpoint(&name);

            // The compare-and-set against the request's old head, under the warehouse's ref lock, so a
            // local bay's writer that moved the ref since the check above is refused, not overwritten;
            // and so is one that moved the office or the anchor the decision above consumed.
            let preconditions = RefPreconditions {
                office: OfficePrecondition::At(office_head_read),
                anchor: match anchor_bytes {
                    Some(bytes) => AnchorPrecondition::Bytes(bytes),
                    None => AnchorPrecondition::Absent,
                },
                pallets: PalletsPrecondition::NotConsumed,
            };

            // Owed from before the write may land until it returns; its apply discharges it.
            took_owe.store(true, std::sync::atomic::Ordering::SeqCst);
            let owed = counted.0.owe_apply();
            ref_write_owed_test_checkpoint(&name);
            let written = pallet_utils::update_pallet_head_verified(
                namespace,
                &bare,
                request.old_head.as_deref(),
                &request.new_head,
                &preconditions,
                &verified,
                request.tombstone.as_deref(),
            );
            drop(owed);

            match written {
                Ok(()) => return Ok(events),
                // The office or the anchor the decision consumed moved under it, the pallet did
                // not: decide again against what stands now, rather than tell the client to lower a
                // pallet that never moved. A grant revoked meanwhile is then refused as a later
                // request is.
                Err(RefUpdateError::OfficeMoved { .. } | RefUpdateError::AnchorMoved)
                    if attempt < REF_UPDATE_ATTEMPTS =>
                {
                    verified_closure = Some(verified);
                }
                Err(RefUpdateError::Moved(moved)) => {
                    return Err(pallet_moved_or_deleted(
                        namespace,
                        &bare,
                        moved.found.as_deref(),
                        request.old_head.as_deref(),
                    ));
                }
                Err(RefUpdateError::OfficeMoved { found }) => {
                    return Err(office_moved(found.as_deref()));
                }
                Err(RefUpdateError::AnchorMoved) => return Err(anchor_moved()),
                Err(
                    moved @ (RefUpdateError::PalletsMoved { .. }
                    | RefUpdateError::WitnessMoved { .. }),
                ) => {
                    return Err((StatusCode::CONFLICT, moved.to_string()));
                }
                // The fast-forward check above refuses such a move first; a conflict all the same.
                Err(backward @ RefUpdateError::Backward { .. }) => {
                    return Err((StatusCode::CONFLICT, backward.to_string()));
                }
                Err(refused @ RefUpdateError::Incomplete { .. }) => {
                    return Err(unprocessable(refused.to_string()));
                }
                // A head naming redacted content is refused however often it is sent: the client
                // must write a head without it. Framed, so the client reads its code.
                Err(refused @ RefUpdateError::Redacted { .. }) => {
                    return Err(unprocessable(refused.into()));
                }
                Err(RefUpdateError::Deleted { pallet, head, acknowledged }) => {
                    return Err(pallet_deleted(&pallet, &head, acknowledged));
                }
                Err(RefUpdateError::Failed(e)) => return Err(damage_refusal(e)),
            }
        }
    });

    // The write and what follows it run apart from the request, so a client that hangs up never
    // leaves an apply the write owed undischarged and unasked for. The permit goes with them, so
    // the Heavy slot stays taken until the apply the write answers after is done.
    let settled = permit
        .run("A ref write failed", {
            let state = Arc::clone(&state);
            async move {
                match write.await {
                    Ok(Ok(events)) => {
                        for event in events {
                            emit_event(&state, event);
                        }

                        after_ref_write(&state, warehouse).await;
                        Ok(())
                    }
                    failed => {
                        after_failed_ref_write(
                            &state,
                            warehouse,
                            took.load(std::sync::atomic::Ordering::SeqCst),
                        )
                        .await;
                        // Raised again only now, once the apply the write took is asked for again.
                        failed
                            .unwrap_or_else(|error| Err(reported_request_failure(error)))
                            .map(|_| ())
                    }
                }
            }
        })
        .await;

    match settled {
        Ok(()) => StatusCode::OK.into_response(),
        Err(error) => error_response(error),
    }
}

/// `DELETE /v1/pallets/{name}` — remove a user pallet's ref, conditioned on the head the client
/// read (`old_head`). The removal leaves a tombstone holding that head (this root is served, so
/// it carries the mark): gc keeps the history, the handshake lists it, and re-creating the name
/// must descend from it and acknowledge it. Framed as [`post_ref_update`] is: the same
/// authorization (deleting a ref is moving it), decided again when the office or the anchor moved
/// under the write. Refused, as the local delete is, for the pallet a bay of this root stands on
/// (the default pallet first, which a clone checks out) and for one an open haul names.
async fn delete_ref(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(params): Path<PathParams>,
    Query(request): Query<RefDeleteRequest>,
) -> Response {
    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    let name = match param(&params, "name") {
        Ok(name) => name,
        Err(error) => return error_response(error),
    };

    // Parsed before the admission hook, as in [`post_ref_update`].
    let pallet_ref = match pallet_utils::PalletRef::parse(&name).map_err(unprocessable) {
        Ok(pallet_ref) => pallet_ref,
        Err(error) => return error_response(error),
    };

    if let Err(error) =
        check_admission(&state, &params, &principal, "ref_delete", Some(&name)).await
    {
        return error_response(error);
    }

    let warehouse_id = params.get("warehouse").cloned();

    let acting_operator = match &principal {
        Principal::Operator(identifier) => Some(identifier.clone()),
        _ => None,
    };

    let permit = match acquire_heavy(&state, &warehouse).await {
        Ok(permit) => permit,
        Err(error) => return error_response(error),
    };

    let counted = RefWriteCounted::start(&warehouse);
    // Whether the write reached the point where it may land, and so owes an apply.
    let took = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let took_owe = Arc::clone(&took);
    let deletion = scoped_storage_task(Arc::clone(&warehouse), move || {
        let counted = counted;
        if pallet_ref.namespace == pallet_utils::PalletNamespace::Meta {
            return Err(unprocessable(format!(
                "Meta pallet \"{}\" cannot be deleted: it is tracked metadata, not a line of work.",
                name
            )));
        }

        let bare = pallet_ref.name.clone();
        let old_head = request.old_head.clone();
        let mut attempt = 0;

        loop {
            attempt += 1;

            // Read once per attempt, and pinned by the removal's preconditions below, as
            // post_ref_update reads and pins them.
            let (anchor, anchor_bytes) =
                match office_utils::read_trust_anchor_with_bytes().map_err(internal)? {
                    Some((anchor, bytes)) => (Some(anchor), Some(bytes)),
                    None => (None, None),
                };
            let office_head =
                pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME).map_err(internal)?;

            if let Principal::Operator(_) = &principal {
                let office_state = office_state_at(&office_head)?;
                authority_utils::may_move(&principal, &anchor, &office_state, &pallet_ref)
                    .map_err(forbidden)?;
            }

            let current =
                pallet_utils::get_pallet_head_in(pallet_utils::PalletNamespace::User, &bare)
                    .map_err(internal)?;

            if current.as_deref() != Some(old_head.as_str()) {
                // A retried delete whose first try landed (its answer lost) finds the tombstone it
                // wrote: the pallet is deleted at the head the client read, which is what it asked.
                if current.is_none() && already_deleted(&bare, &old_head)? {
                    return Ok(None);
                }

                return Err(pallet_moved_or_deleted(
                    pallet_utils::PalletNamespace::User,
                    &bare,
                    current.as_deref(),
                    Some(&old_head),
                ));
            }

            if pallet_utils::read_position().map_err(internal)?.pallet == bare {
                return Err((
                    StatusCode::CONFLICT,
                    format!(
                        "Pallet \"{}\" is this remote's default pallet, which a new warehouse checks \
                        out; it cannot be deleted. Nothing was deleted.",
                        bare
                    ),
                ));
            }

            if let Some((which, _)) =
                bay_utils::bays_on(&bare).map_err(internal)?.into_iter().next()
            {
                return Err((
                    StatusCode::CONFLICT,
                    format!(
                        "A bay of this remote ({}) stands on pallet \"{}\"; it cannot be deleted. \
                        Nothing was deleted.",
                        which, bare
                    ),
                ));
            }

            // A read-time check, as the local delete's is: a haul opened after it still holds its
            // proposed head, and the tombstone the target's last one.
            forklift_core::util::haul_utils::refuse_an_open_haul(
                &bare,
                &forklift_core::util::haul_utils::read_hauls().map_err(internal)?,
            )
            .map_err(|refusal| (StatusCode::CONFLICT, refusal))?;

            let preconditions = RefPreconditions {
                office: OfficePrecondition::At(office_head),
                anchor: match anchor_bytes {
                    Some(bytes) => AnchorPrecondition::Bytes(bytes),
                    None => AnchorPrecondition::Absent,
                },
                pallets: PalletsPrecondition::NotConsumed,
            };

            // Owed from before the removal may land until it returns, as for a ref update.
            took_owe.store(true, std::sync::atomic::Ordering::SeqCst);
            let owed = counted.0.owe_apply();
            let removal = pallet_utils::remove_pallet_head_in(
                pallet_utils::PalletNamespace::User,
                &bare,
                &old_head,
                &preconditions,
                None,
            );
            drop(owed);

            let removed = match removal {
                Ok(()) => true,
                Err(RefUpdateError::OfficeMoved { .. } | RefUpdateError::AnchorMoved)
                    if attempt < REF_UPDATE_ATTEMPTS =>
                {
                    false
                }
                // A retry racing the try that landed finds the ref gone under the lock: its
                // tombstone at the head the client read says it is done.
                Err(RefUpdateError::Moved(moved))
                    if moved.found.is_none() && already_deleted(&bare, &old_head)? =>
                {
                    return Ok(None);
                }
                Err(RefUpdateError::Moved(moved)) => {
                    return Err(pallet_moved_or_deleted(
                        pallet_utils::PalletNamespace::User,
                        &bare,
                        moved.found.as_deref(),
                        Some(&old_head),
                    ));
                }
                Err(RefUpdateError::OfficeMoved { found }) => {
                    return Err(office_moved(found.as_deref()));
                }
                Err(RefUpdateError::AnchorMoved) => return Err(anchor_moved()),
                // A failed removal can still have landed, and then its tombstone stands: what the
                // ref holds now decides.
                Err(RefUpdateError::Failed(e)) => match pallet_utils::get_pallet_head_in(
                    pallet_utils::PalletNamespace::User,
                    &bare,
                ) {
                    Ok(None) => true,
                    _ => return Err(damage_refusal(e)),
                },
                // Refused however often it is sent, as the ref update answers it; a removal names
                // no new head, so this is not reached today.
                Err(refused @ RefUpdateError::Redacted { .. }) => {
                    return Err(unprocessable(refused.into()));
                }
                Err(error) => return Err((StatusCode::CONFLICT, error.into())),
            };

            if removed {
                let mut event = HookEvent::new(EVENT_PALLET_DELETED);
                event.warehouse = warehouse_id.clone();
                event.operator = acting_operator.clone();
                event.pallet = Some(name.clone());
                event.old_head = Some(old_head.clone());

                return Ok(Some(event));
            }
        }
    });

    // Apart from the request, with its permit, as a ref update's is ([`post_ref_update`]).
    let settled = permit
        .run("A pallet deletion failed", {
            let state = Arc::clone(&state);
            async move {
                match deletion.await {
                    Ok(Ok(Some(event))) => {
                        emit_event(&state, event);

                        after_ref_write(&state, warehouse).await;
                        Ok(())
                    }
                    Ok(Ok(None)) => {
                        after_failed_ref_write(
                            &state,
                            warehouse,
                            took.load(std::sync::atomic::Ordering::SeqCst),
                        )
                        .await;
                        Ok(())
                    }
                    failed => {
                        after_failed_ref_write(
                            &state,
                            warehouse,
                            took.load(std::sync::atomic::Ordering::SeqCst),
                        )
                        .await;
                        // Raised again only now, once the apply the deletion took is asked for again.
                        failed
                            .unwrap_or_else(|error| Err(reported_request_failure(error)))
                            .map(|_| ())
                    }
                }
            }
        })
        .await;

    match settled {
        Ok(()) => StatusCode::OK.into_response(),
        Err(error) => error_response(error),
    }
}

/// What follows a ref write this warehouse took. The write's answer waits for the apply of every
/// redaction the write let apply ([`apply_redactions`]), so content a write let apply is refused
/// before the write is answered, then cuts the downloads of the bundle the apply withdrew. The
/// deletion after is a redaction run's ([`run_redactions`]), and is not waited for. So is the
/// bundle rebuild: the accepted-lift counter's, or, when the write applied a redaction, the run's
/// after its deletion, so no build runs beside the drain.
///
/// An apply that fails, or cannot decide a redaction, is logged, and the write is answered all
/// the same: the ref is written, and the apply the write owed ([`WarehouseHandle::owe_apply`])
/// stays owed, so no content is served until the run's retry or a later write's apply discharges
/// it.
async fn after_ref_write(state: &Arc<AppState>, warehouse: Arc<WarehouseHandle>) {
    let (applied, apply, failed) = apply_discharging(&warehouse).await;

    if applied {
        cut_bundle_downloads(&warehouse);
        warehouse.rebuild_after_drain.store(true, std::sync::atomic::Ordering::SeqCst);
    } else {
        maybe_rebuild_bundle(state, Arc::clone(&warehouse));
    }

    if let Err(error) = apply {
        tracing::error!(error, "applying the redactions failed; the redaction run retries it");
    }

    run_redactions(Arc::clone(state), warehouse);

    // Raised again only now, with the run that retries the apply already started.
    failed.raise();
}

/// What follows a ref write request here that moved no ref, answered with an error or as already
/// done. One that reached its write (`owed`) owes an apply ([`WarehouseHandle::owe_apply`]),
/// carried out here before the answer, as a write's is, so content is served again without
/// waiting for another write; one that fails asks for a redaction run, as a write does, and so
/// does one that settles it while a round has left the bundle rebuild for after it. One
/// refused before its write owes nothing and does nothing here: it neither scans the warehouse
/// nor cuts short the wait of a run retrying an apply or a deletion.
async fn after_failed_ref_write(
    state: &Arc<AppState>,
    warehouse: Arc<WarehouseHandle>,
    owed: bool,
) {
    if !owed || !warehouse.apply_owed() {
        return;
    }

    let (applied, apply, failed) = apply_discharging(&warehouse).await;

    if applied {
        cut_bundle_downloads(&warehouse);
        warehouse.rebuild_after_drain.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    if let Err(error) = apply {
        tracing::error!(error, "applying the redactions failed; the redaction run retries it");
    }

    // A rebuild a round left for after the apply ([`finish_round`]) is a run's to carry out.
    if applied
        || warehouse.apply_owed()
        || warehouse.rebuild_after_drain.load(std::sync::atomic::Ordering::SeqCst)
    {
        run_redactions(Arc::clone(state), warehouse);
    }

    // Raised again only now, with the run that retries the apply already started.
    failed.raise();
}

/// How long the redaction deleter waits for a drained warehouse's requests to end before it gives
/// up and lets the warehouse be served again, its deletion owed. Every request refused meanwhile
/// is a `503`, so this bounds how long a warehouse is unavailable for one attempt.
const DRAIN_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// How often a drain looks whether the warehouse's requests have ended.
const DRAIN_POLL: std::time::Duration = std::time::Duration::from_millis(20);

/// How long a redaction run waits for a running bundle rebuild to end before it drains anyway: a
/// rebuild holds the handle throughout and cannot be cut, so draining while one runs would only
/// make clients wait out a drain that cannot finish.
const REBUILD_WAIT: std::time::Duration = std::time::Duration::from_secs(600);

/// The first and longest wait before a redaction run retries a deletion it owes. Each owed
/// attempt doubles the wait; a ref write here starts a run at once.
const FIRST_RETRY: std::time::Duration = std::time::Duration::from_secs(30);
const LAST_RETRY: std::time::Duration = std::time::Duration::from_secs(3600);

/// The first and longest wait before a redaction run retries an apply it owes. Each owed attempt
/// doubles the wait, from shorter than a deletion's: no content is served while one is owed. One
/// owed for good (a head the scan cannot read) costs a scan every [`LAST_APPLY_RETRY`]; a ref
/// write here applies at once.
const APPLY_RETRY: std::time::Duration = std::time::Duration::from_secs(10);
const LAST_APPLY_RETRY: std::time::Duration = std::time::Duration::from_secs(300);

/// How long a content request waits for the applies owed here before it is refused with a `503`
/// ([`await_applies`]). Shorter than [`DRAIN_WAIT`], so a drain started meanwhile outlasts the
/// requests waiting here.
const APPLY_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
const _: () = assert!(APPLY_WAIT.as_secs() < DRAIN_WAIT.as_secs());

/// How many background bundle builds a serving process runs at once, across every warehouse it
/// serves, beside the requests the Heavy cap admits. Uncalibrated: a server whose warehouses'
/// bundles go stale waiting their turn could use more.
const REBUILD_SLOTS: usize = 1;

/// How long a Heavy request ([`Cost::Heavy`]) waits for one of the server's
/// [`AppState::heavy`] permits before it is refused with a `503` ([`acquire_heavy`]).
/// Uncalibrated policy: no benchmark of the Heavy routes exists.
///
/// The waiter holds its resolved warehouse, so it holds a drain open for at most this long on top
/// of whatever it waited for first. A batch fetch may first wait [`APPLY_WAIT`], and a ref write
/// first waits for the admission hook, up to [`HOOK_CLIENT_TIMEOUT`]. The two asserts below keep
/// either sum under [`DRAIN_WAIT`], so a drain started meanwhile outlasts the requests waiting here.
///
/// The wait also counts against the client's head budget for the attempt. In `forklift-core`'s
/// `remote_utils`, `PUT /v1/trust` and `DELETE /v1/pallets/{name}` ride `RETRYABLE_HEAD_PATIENCE`
/// (30 s past connect), as does [`post_objects_intact`]; a batch fetch rides `BATCH_HEAD_PATIENCE`
/// (45 s past connect), which is private there, so its sum is stated, not asserted. Of the two
/// writes the tightest is a pallet deletion: up to 10 s on the admission hook, 5 s for its warehouse's opening to
/// start where it is not live ([`OPENING_WAIT`]) and 5 s here leave about ten seconds for that
/// opening, the removal and the redaction apply it answers after. An overrun is an uncertain
/// outcome the client may safely retry: a retried removal that finds its first try landed is
/// answered as done ([`already_deleted`]). A batch fetch may wait [`APPLY_WAIT`] and this wait
/// before its build starts; one whose answer comes past its budget is abandoned, and the client
/// fetches the rest with loose object requests, while the build it left finishes on its permit.
const HEAVY_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
const _: () = assert!(APPLY_WAIT.as_secs() + HEAVY_WAIT.as_secs() < DRAIN_WAIT.as_secs());
const _: () = assert!(HOOK_CLIENT_TIMEOUT.as_secs() + HEAVY_WAIT.as_secs() < DRAIN_WAIT.as_secs());
// The waits a read-back always may meet, and its reading; what is left is for the one object it may
// still be reading when its time is up. The admission hook ([`HOOK_CLIENT_TIMEOUT`]) and its
// warehouse's opening ([`OPENING_WAIT`]) come on top, so when nearly every wait runs to its end the
// client gives up first. It then asks again, having freed nothing.
const _: () = assert!(
    APPLY_WAIT.as_secs() + HEAVY_WAIT.as_secs() + whole_objects::MAX_JUDGING_TIME.as_secs()
        < forklift_core::util::remote_utils::RETRYABLE_HEAD_PATIENCE.as_secs()
);

/// The number of Heavy requests a server runs at once when `max_heavy_requests` is not set: the
/// parallelism the host reports, or this when it reports none.
const FALLBACK_HEAVY_REQUESTS: usize = 4;

/// The `503` of a Heavy request that found no permit free within [`HEAVY_WAIT`].
fn at_capacity_refusal() -> HandlerError {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "The server is at capacity for costly requests. Try again shortly.".to_string(),
    )
}

/// The cap of Heavy requests in flight: how many permits [`serve`] gives [`AppState::heavy`], on
/// this host ([`heavy_capacity_when`]).
fn heavy_capacity(max_heavy_requests: Option<u32>) -> Result<usize, String> {
    let parallelism = std::thread::available_parallelism().ok().map(usize::from);

    heavy_capacity_when(max_heavy_requests, parallelism, tokio::sync::Semaphore::MAX_PERMITS)
}

/// [`heavy_capacity`] on a host reporting `parallelism`, whose semaphore holds at most
/// `max_permits`: `max_heavy_requests` when set, else `parallelism`, else
/// [`FALLBACK_HEAVY_REQUESTS`]. Zero is refused, here as well as in `main.rs`'s config reader,
/// because [`ServeOptions`] is `pub`: a cap of zero would refuse every Heavy request. A cap the
/// semaphore cannot hold is refused rather than left to panic it.
fn heavy_capacity_when(
    max_heavy_requests: Option<u32>,
    parallelism: Option<usize>,
    max_permits: usize,
) -> Result<usize, String> {
    match max_heavy_requests {
        Some(0) => Err(
            "--max-heavy-requests (\"max_heavy_requests\" in the config file) is 0, which would \
            refuse every ref update, pallet deletion, trust install, batch fetch and object \
            read-back; pick a real limit, or leave it unset to use the host's available parallelism."
                .to_string(),
        ),
        Some(cap) => match usize::try_from(cap) {
            Ok(cap) if cap <= max_permits => Ok(cap),
            _ => Err(format!(
                "--max-heavy-requests (\"max_heavy_requests\" in the config file) is {}, more than \
                this server can count; the most it accepts is {}.",
                cap, max_permits
            )),
        },
        None => Ok(parallelism.unwrap_or(FALLBACK_HEAVY_REQUESTS)),
    }
}

/// One of the server's Heavy permits ([`acquire_heavy`]). Its only use is [`HeavyPermit::run`],
/// which moves it into the task that runs the work, so the slot is freed when the work ends. A
/// permit held by the request's own future would be freed when a client hangs up, while the work
/// it started kept running on the blocking pool.
#[must_use = "a Heavy permit admits work only through HeavyPermit::run"]
struct HeavyPermit {
    /// Held, never read: dropping it is what frees the slot.
    _held: tokio::sync::OwnedSemaphorePermit,
}

impl HeavyPermit {
    /// Run `work` as its own task, holding this permit until the work ends, and answer with what
    /// it returned. A task that did not finish is the request's to raise or report, as a storage
    /// task's is ([`reraise_storage_panic`]): a debug build raises its panic again on the awaiting
    /// task, and a release build answers an internal error that starts with `failed`. Dropping the
    /// returned future, as a client hanging up does, detaches the task, which keeps running and
    /// keeps the permit. Its failure then reaches no request: a debug build's storage panic raised
    /// in it is dropped by tokio and aborts the process ([`StoragePanic`]), which is meant, since a
    /// debug build's storage panic is a bug whose loss should be loud.
    async fn run<T: Send + 'static>(
        self,
        failed: &str,
        work: impl std::future::Future<Output = Result<T, HandlerError>> + Send + 'static,
    ) -> Result<T, HandlerError> {
        self.run_when(failed, work, cfg!(debug_assertions)).await
    }

    /// [`HeavyPermit::run`], raising the panic of a task that did not finish again when `reraise`
    /// holds.
    async fn run_when<T: Send + 'static>(
        self,
        failed: &str,
        work: impl std::future::Future<Output = Result<T, HandlerError>> + Send + 'static,
        reraise: bool,
    ) -> Result<T, HandlerError> {
        tokio::spawn(async move {
            let _permit = self;

            work.await
        })
        .await
        .unwrap_or_else(|error| {
            Err(internal(format!("{}: {}", failed, reraise_storage_panic_when(error, reraise))))
        })
    }
}

/// Admit one Heavy request: wait, in arrival order, up to the state's wait ([`HEAVY_WAIT`] when
/// served) for a permit, then refuse with the `503` of [`at_capacity_refusal`], which carries
/// `Retry-After`. A Heavy handler calls this after it has resolved its warehouse, read its body,
/// heard the admission hook and waited for owed applies, and before it counts a ref write
/// ([`RefWriteCounted::start`]) or builds its work, so a refusal changes nothing and no permit sits
/// idle while a request is not yet working. A warehouse that started draining while the request
/// waited is answered as drained.
async fn acquire_heavy(
    state: &AppState,
    warehouse: &WarehouseHandle,
) -> Result<HeavyPermit, HandlerError> {
    use std::sync::atomic::Ordering;

    let deadline = tokio::time::Instant::now() + state.heavy_wait;
    // One acquire for the whole wait, so the request keeps its place in the queue across wakes.
    let acquire = Arc::clone(&state.heavy).acquire_owned();
    tokio::pin!(acquire);

    loop {
        // Listening before the flag is looked at, so a drain marked after the look wakes it: a
        // drain wakes this warehouse's waiters ([`drain`]), and a waiter would hold it open.
        let woken = warehouse.applies_wake.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();

        if warehouse.draining.load(Ordering::SeqCst) {
            return Err(drained_refusal(warehouse));
        }

        tokio::select! {
            biased;
            granted = &mut acquire => {
                let permit = granted.map_err(|closed| internal(format!("The Heavy request cap was closed: {}", closed)))?;

                // A drain marked as the permit was granted.
                if warehouse.draining.load(Ordering::SeqCst) {
                    return Err(drained_refusal(warehouse));
                }

                return Ok(HeavyPermit { _held: permit });
            }
            () = woken => {}
            () = tokio::time::sleep_until(deadline) => {
                tracing::warn!(
                    wait_secs = state.heavy_wait.as_secs(),
                    "a costly request was refused: every max_heavy_requests permit stayed taken for the whole wait"
                );

                return Err(at_capacity_refusal());
            }
        }
    }
}

/// Start a redaction run for `warehouse`, or, when one runs already, have it go round again.
///
/// A round applies every redaction the warehouse's scan now finds unheld ([`apply_redactions`])
/// when an apply is owed (the handle's first, or one a write could not carry out), cuts the
/// downloads of the bundle that apply withdrew, deletes the applied and withheld content no census
/// root holds ([`delete_applied_content`]) and rebuilds the bundle an apply or a takedown
/// withdrew. A deletion that could not be carried out — the warehouse could not be drained, other
/// maintenance holds its store, or a lock file or the deletion itself failed ([`NotDeleted`]) — is
/// owed, as is an apply that failed: the run tries again
/// later, waiting longer each time, while the warehouse is served. A run starts after each ref
/// write, once for each handle served, and when the withheld record gains a hash
/// ([`watch_withheld`]), so a deletion owed when a process stopped is carried out by the next one
/// to serve the warehouse.
fn run_redactions(state: Arc<AppState>, warehouse: Arc<WarehouseHandle>) {
    use std::sync::atomic::Ordering;

    // Asked for before the running run is looked at, so that run, ending, sees it. Only a run
    // waiting out a retry is woken: no permit is left behind to cut a later wait short.
    warehouse.redactions_asked.fetch_add(1, Ordering::SeqCst);
    warehouse.redact_again.store(true, Ordering::SeqCst);
    warehouse.redaction_wake.notify_waiters();

    if warehouse.redacting.swap(true, Ordering::SeqCst) {
        return;
    }

    tokio::spawn(async move {
        let mut warehouse = warehouse;
        let mut retry = FIRST_RETRY;
        let mut apply_retry = APPLY_RETRY;

        loop {
            warehouse.redact_again.store(false, Ordering::SeqCst);

            let owes = redaction_round(&state, &warehouse).await;
            let owed = owes.deletion || owes.apply;

            if !owes.deletion {
                retry = FIRST_RETRY;
            }
            if !owes.apply {
                apply_retry = APPLY_RETRY;
            }

            // Listening before the ask is looked at, so an ask after the look wakes the wait.
            let wake = Arc::clone(&warehouse.redaction_wake);
            let woken = wake.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();

            if warehouse.redact_again.load(Ordering::SeqCst) {
                continue;
            }

            if !owed {
                warehouse.redacting.store(false, Ordering::SeqCst);

                // Asked for between the look above and the store: the ask found this run still
                // marked, so this run serves it, unless another has started since.
                if !warehouse.redact_again.load(Ordering::SeqCst)
                    || warehouse.redacting.swap(true, Ordering::SeqCst)
                {
                    return;
                }

                continue;
            }

            // The wait holds no reference to the handle, so an idle warehouse may still be let go
            // meanwhile; the next handle served for it starts a run of its own.
            let weak = Arc::downgrade(&warehouse);
            drop(warehouse);

            // Owing nothing, the run ended above; so without a deletion, it owes an apply.
            let wait = match (owes.deletion, owes.apply) {
                (true, true) => retry.min(apply_retry),
                (true, false) => retry,
                (false, _) => apply_retry,
            };

            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = woken => {}
            }

            warehouse = match still_served(&state, &weak, false) {
                Served::Handle(warehouse) => warehouse,
                Served::Draining | Served::Gone => return,
            };

            if owes.deletion {
                retry = (retry * 2).min(LAST_RETRY);
            }
            if owes.apply {
                apply_retry = (apply_retry * 2).min(LAST_APPLY_RETRY);
            }
        }
    });
}

/// The handle `weak` names, when it is still the one served for its warehouse; one whose folder was
/// replaced is not, so the background work on it ends and it can be let go. Taken under the
/// registry mutex, as every reference to a served handle is (see [`look_up`]): a handle
/// being let go is never taken back. With `undrained`, a handle being drained is not taken either,
/// as no request's is ([`drain`]): it is found by the served reference alone, so no reference to
/// it is taken meanwhile.
fn still_served(
    state: &AppState,
    weak: &std::sync::Weak<WarehouseHandle>,
    undrained: bool,
) -> Served {
    let Ok(registry) = state.warehouses.lock() else {
        return Served::Gone;
    };

    let served = match &state.mode {
        ServeMode::Single(served) => {
            std::ptr::eq(Arc::as_ptr(served), weak.as_ptr()).then_some(served)
        }
        ServeMode::Multi { .. } => registry
            .entries
            .values()
            .map(|entry| &entry.handle)
            .find(|handle| std::ptr::eq(Arc::as_ptr(handle), weak.as_ptr())),
    };

    match served.filter(|handle| !handle.is_replaced()) {
        None => Served::Gone,
        Some(handle) if undrained && handle.draining.load(std::sync::atomic::Ordering::SeqCst) => {
            Served::Draining
        }
        Some(handle) => Served::Handle(Arc::clone(handle)),
    }
}

/// Let go of the handle `weak` names if its folder was replaced and nothing else holds it, so a
/// deleted warehouse's files are closed though no request asks for it again.
///
/// # Returns
/// * `bool` - Whether nothing is left to let go: false while something still holds the handle.
fn let_replaced_go(state: &AppState, weak: &std::sync::Weak<WarehouseHandle>) -> bool {
    let Ok(mut registry) = state.warehouses.lock() else {
        return true;
    };
    let served = registry
        .entries
        .iter()
        .find(|(_, entry)| std::ptr::eq(Arc::as_ptr(&entry.handle), weak.as_ptr()))
        .map(|(id, _)| id.clone());

    served.and_then(|id| registry.live(&id)).is_none()
}

/// What [`still_served`] finds of a handle.
enum Served {
    /// It is served, and this is a reference to it.
    Handle(Arc<WarehouseHandle>),

    /// It is served, and being drained.
    Draining,

    /// It is no longer served.
    Gone,
}

/// How often a served warehouse's watch ([`watch_withheld`]) reads its withheld record. The
/// record is written by `forklift-server withhold`, another process, so this bounds how long a
/// bundle download of content just withheld keeps streaming, and how long its deletion waits.
const WITHHELD_POLL: std::time::Duration = std::time::Duration::from_secs(5);

/// Start serving `handle`, a handle served just now: read its withheld record as its watch's
/// baseline, start its first redaction run, then watch the record ([`watch_withheld`]). The
/// baseline is read first, so a hash withheld after it is the watch's to act on, at worst asking
/// for one more round. Requests are served before it is read, so a hash in it may have been
/// withheld while a bundle download already ran: when its bundle is withdrawn, the downloads are
/// cut, as the watch cuts them. A run that finds something withheld and no bundle published
/// rebuilds it, since withholding withdrew it whether or not a copy is here to delete.
///
/// The trust file's copy is levelled beside all that ([`level_served_copy`]), in a task of its
/// own, since it may have to wait for the ref lock and content waits for the first redaction apply.
fn start_serving(state: &Arc<AppState>, handle: &Arc<WarehouseHandle>) {
    tokio::spawn(level_served_copy(
        Arc::clone(state),
        Arc::clone(handle),
        TRUST_COPY_TRIES,
        TRUST_COPY_RETRY,
    ));

    let state = Arc::clone(state);
    let handle = Arc::clone(handle);

    tokio::spawn(async move {
        let baseline = blocking(Arc::clone(&handle), || {
            let withheld = read_withheld()?;
            let withdrawn =
                !withheld.is_empty() && !bundle_utils::get_latest_bundle_path().exists();

            Ok((withheld_hashes(&withheld), withdrawn))
        })
        .await;

        let seen = match baseline {
            Ok((seen, withdrawn)) => {
                if withdrawn {
                    cut_bundle_downloads(&handle);
                    handle.rebuild_after_drain.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                Some(seen)
            }
            Err((_, error)) => {
                tracing::error!(
                    error,
                    "the withheld record could not be read; reading it again later"
                );
                None
            }
        };

        let weak = Arc::downgrade(&handle);
        run_redactions(Arc::clone(&state), handle);

        watch_withheld(state, weak, seen).await;
    });
}

/// How often [`level_served_copy`] tries the ref lock before it leaves the copy and says so. The
/// lock is held for moments, so one busy at every try is most likely held by something stuck.
const TRUST_COPY_TRIES: usize = 10;

/// How long [`level_served_copy`] waits between its tries.
const TRUST_COPY_RETRY: std::time::Duration = std::time::Duration::from_secs(1);

/// Bring the trust file's copy level for `warehouse`, a handle served just now, where `forklift
/// heal` would, and tell the operator of a copy left as it is. A re-genesis that stopped before its
/// copy write leaves the copy behind, and no client mends it: the anchor is in place, so none sends
/// it again.
///
/// A ref lock another holder has is tried again rather than waited for, `tries` times in all and
/// `wait` apart; then the copy is left, and the log says so. Between tries this holds no reference
/// to the handle, as [`watch_withheld`] holds none, so it holds up no drain, let-go or shutdown.
/// Time the handle spends draining counts as no try. It ends early once the handle is no longer
/// served.
async fn level_served_copy(
    state: Arc<AppState>,
    mut warehouse: Arc<WarehouseHandle>,
    tries: usize,
    wait: std::time::Duration,
) {
    let weak = Arc::downgrade(&warehouse);
    let root = warehouse.root.clone();

    for tried in 1..=tries {
        match blocking(warehouse, move || try_level_trust_copy(tried == 1)).await {
            Ok(true) => return,
            Ok(false) if tried == tries => break,
            Ok(false) => {}
            Err((_, error)) => {
                tracing::error!(
                    root = %root.display(), error = %forklift_core::error::rendered_frames(&error),
                    "the trust file's copy could not be brought level with the trust file; once the cause is \
                    fixed, run \"forklift heal\" in the warehouse's folder"
                );
                return;
            }
        }

        warehouse = loop {
            tokio::time::sleep(wait).await;

            match still_served(&state, &weak, true) {
                Served::Handle(warehouse) => break warehouse,
                Served::Draining => {}
                Served::Gone => return,
            }
        };
    }

    tracing::warn!(
        root = %root.display(),
        "the trust file's copy was not brought level with the trust file: the warehouse's ref lock was busy at \
        every try; once it is free, run \"forklift heal\" in the warehouse's folder"
    );
}

/// One try of [`level_served_copy`], in the warehouse's scope. The `first` judges the copy before it
/// takes the ref lock: a level one needs no lock, and office history that verifies is remembered, so
/// it is not walked again under the lock. History that does not verify is, once, as it is when a
/// trust install or `forklift heal` judges the copy.
///
/// # Returns
/// * `Ok(true)`          - Nothing is left to do: the copy matches, was written, or was left and
///   logged, or the root has no anchor that reads.
/// * `Ok(false)`         - Another holder has the ref lock.
/// * `Err(HandlerError)` - The ref lock could not be taken, or the copy could not be written.
fn try_level_trust_copy(first: bool) -> Result<bool, HandlerError> {
    let anchor_bytes = match office_utils::read_trust_anchor_with_bytes() {
        Ok(Some((_, bytes))) => bytes,
        Ok(None) => return Ok(true),
        Err(reason) => {
            tracing::warn!(
                root = %forklift_core::globals::warehouse_root().display(),
                reason = %forklift_core::error::rendered_frames(&reason),
                "the warehouse's trust anchor could not be read; requests that need it are refused until it can"
            );
            return Ok(true);
        }
    };

    if first
        && office_utils::judge_trust_copy(&anchor_bytes)
            == Some(office_utils::TrustCopyLevel::Unchanged)
    {
        return Ok(true);
    }

    let Some(lock) = forklift_core::util::lock_utils::RefLock::try_acquire().map_err(internal)?
    else {
        return Ok(false);
    };
    log_trust_copy(office_utils::level_trust_copy(&lock, &anchor_bytes).map_err(internal)?);

    Ok(true)
}

/// The hashes `withheld` names.
fn withheld_hashes(withheld: &WithheldSet) -> std::collections::BTreeSet<String> {
    withheld.entries().map(|(hash, _)| hash.clone()).collect()
}

/// Watch the withheld record of the handle `weak` names while it is served, every
/// [`WITHHELD_POLL`]. When the record withholds a hash `seen` did not (or, with no `seen`, when
/// it is first read withholding anything), the bundle downloads are cut, since a bundle published
/// before may hold the content, and a redaction round is asked for, which deletes the copies no
/// census root holds ([`delete_applied_content`]) and rebuilds the bundle after, as one after a
/// write that applied a redaction does.
///
/// Between reads the watch holds no reference to the handle, and it takes none while the handle is
/// drained, so a drain and an idle let-go are not held up by it; it ends once the handle is no
/// longer served, and lets go itself of one whose folder was replaced ([`let_replaced_go`]). A
/// record that cannot be read is read again at the next poll: the requests that read it are refused
/// meanwhile.
async fn watch_withheld(
    state: Arc<AppState>,
    weak: std::sync::Weak<WarehouseHandle>,
    mut seen: Option<std::collections::BTreeSet<String>>,
) {
    loop {
        tokio::time::sleep(WITHHELD_POLL).await;

        // A drained warehouse is skipped this poll; the round draining it deletes what it can.
        let warehouse = match still_served(&state, &weak, true) {
            Served::Handle(warehouse) => warehouse,
            Served::Draining => continue,
            Served::Gone if let_replaced_go(&state, &weak) => return,
            Served::Gone => continue,
        };

        let now = match blocking(Arc::clone(&warehouse), read_withheld).await {
            Ok(withheld) => withheld_hashes(&withheld),
            Err((_, error)) => {
                tracing::error!(
                    error,
                    "the withheld record could not be read; reading it again later"
                );
                continue;
            }
        };

        let gained = match &seen {
            Some(seen) => now.iter().any(|hash| !seen.contains(hash)),
            None => !now.is_empty(),
        };
        seen = Some(now);

        if gained {
            cut_bundle_downloads(&warehouse);
            warehouse.rebuild_after_drain.store(true, std::sync::atomic::Ordering::SeqCst);
            run_redactions(Arc::clone(&state), warehouse);
        }
    }
}

/// What a redaction round ([`redaction_round`]) leaves owed, for a later round to try again.
struct RoundOwes {
    /// A deletion: it could not be carried out.
    deletion: bool,

    /// An apply: one is owed that this round did not discharge.
    apply: bool,
}

/// One round of a redaction run ([`run_redactions`]).
async fn redaction_round(state: &Arc<AppState>, warehouse: &Arc<WarehouseHandle>) -> RoundOwes {
    use std::sync::atomic::Ordering;

    // A rebuild a write's apply called for, after this round's drain. Taken first, so the flag
    // set again by the end of the round says a write applied a redaction while it ran.
    let held_back = warehouse.rebuild_after_drain.swap(false, Ordering::SeqCst);

    // Only an apply owed: a write applies what it let apply before it is answered.
    let applied = match warehouse.apply_owed() {
        false => false,
        true => {
            // No request awaits this run, so a failed storage task is not raised again here.
            let (applied, apply, failed) = apply_discharging(warehouse).await;
            failed.reported();

            // Still owed: a later round retries it.
            if let Err(error) = apply {
                tracing::error!(error, "applying the redactions failed; retrying later");
            }

            applied
        }
    };

    // The apply withdrew the bundle, which may hold the content; downloads of it stop here.
    if applied {
        cut_bundle_downloads(warehouse);
    }

    let owed = delete_applied_content(state, warehouse).await;

    finish_round(state, warehouse, applied, held_back, owed);

    RoundOwes { deletion: owed, apply: warehouse.apply_owed() }
}

/// Rebuild the bundle after a redaction round's deletion, when it is due (the round `applied` a
/// redaction, or a write's apply called for it, `held_back`) or the drain held a rebuild back,
/// unless the run's next round would only find it in the way, and leaves it to that round:
/// - a write applied a redaction while the round ran, so the next round drains for it;
/// - an apply is owed, so no bundle is served until one settles it, and one that applies
///   withdraws the bundle again;
/// - the round applied a redaction and its deletion is `owed`, and a write asked for another
///   round, which drains for it at once. Only this round's own apply is left so: under traffic
///   that keeps both true, the next round rebuilds rather than leave the bundle withdrawn.
///
/// A write that applied nothing leaves the rebuild here, so a steady stream of them does not put
/// it off.
fn finish_round(
    state: &Arc<AppState>,
    warehouse: &Arc<WarehouseHandle>,
    applied: bool,
    held_back: bool,
    owed: bool,
) {
    use std::sync::atomic::Ordering;

    // An asked-for rebuild (`rebuild_again`) is carried on as one an apply calls for is: one the
    // drain held back, or one whose waiter is still queued for a slot. A queued one may build
    // before the round this leaves it to, which then builds once more; an extra build, never a
    // lost one.
    let due = applied || held_back || warehouse.rebuild_again.load(Ordering::SeqCst);

    // Each leaves a round to follow: the write asks for a run after setting the flag, and a run
    // asked again goes round again. That round's start takes the flag.
    let follows = warehouse.rebuild_after_drain.load(Ordering::SeqCst)
        || (applied && owed && warehouse.redact_again.load(Ordering::SeqCst));

    if follows || warehouse.apply_owed() {
        if due {
            warehouse.rebuild_after_drain.store(true, Ordering::SeqCst);

            // A refused write that settles the owed apply asks for a run when it sees the flag
            // ([`after_failed_ref_write`]); one settled before the flag was set leaves this run
            // to go round again for the rebuild.
            if !follows && !warehouse.apply_owed() {
                warehouse.redact_again.store(true, Ordering::SeqCst);
            }
        }
        return;
    }

    if due {
        rebuild_bundle(state, Arc::clone(warehouse), true);
    }
}

/// Delete the applied and withheld content this warehouse holds that no census root holds
/// ([`redaction_deleter::applied_copies`]), when there is any: take the store lock
/// ([`take_store_lock`]), drain the warehouse ([`drain`]), then delete it ([`delete_drained`])
/// and serve the warehouse again. The lock comes first, so a store lock another process holds, or
/// whose file is at fault, leaves the deletion owed without refusing any request. A handle that is
/// not a served warehouse's (a test fixture) holds no locks to delete under, and deletes nothing.
///
/// # Returns
/// Whether the deletion is owed: the census failed, or the warehouse could not be drained, or its
/// store was busy with other maintenance, or the deletion failed.
async fn delete_applied_content(state: &AppState, warehouse: &Arc<WarehouseHandle>) -> bool {
    if warehouse._serve_lock.is_none() {
        return false;
    }

    match blocking(Arc::clone(warehouse), || redaction_deleter::applied_copies().map_err(internal))
        .await
    {
        Ok(copies) if !copies.owes_deletion() => return false,
        Ok(_) => {}
        Err((_, error)) => {
            tracing::error!(
                error,
                "which redacted content is held could not be told; its deletion is owed"
            );
            return true;
        }
    }

    // A rebuild running now would hold the drain open; it ends first.
    let rebuilding = tokio::time::Instant::now() + REBUILD_WAIT;
    while warehouse.bundling.load(std::sync::atomic::Ordering::SeqCst)
        && tokio::time::Instant::now() < rebuilding
    {
        tokio::time::sleep(DRAIN_POLL).await;
    }

    // The store lock is taken before the drain, so a round that could not take it refuses no
    // request: another process's maintenance, or a lock file at fault, ends the attempt here.
    let store_lock = match blocking(Arc::clone(warehouse), || Ok(take_store_lock())).await {
        Ok(Ok(store_lock)) => store_lock,
        Ok(Err(not_deleted)) => return deletion_owed(not_deleted),
        Err((_, error)) => return deletion_owed(NotDeleted::Failed(error)),
    };

    if !drain(state, warehouse, DRAIN_WAIT).await {
        tracing::warn!(
            root = %warehouse.root.display(),
            "requests did not end in time to drain the warehouse; deleting its redacted content is owed"
        );
        return true;
    }

    let worker = Arc::clone(warehouse);
    let (deletion, holds_store) =
        tokio::task::spawn_blocking(move || delete_drained(&worker, store_lock))
            .await
            .unwrap_or_else(|error| {
                (Err(NotDeleted::Failed(format!("The deletion task failed: {}", error))), false)
            });

    let owed = match deletion {
        Ok(deletion) => {
            tracing::info!(
                objects = deletion.objects.len(),
                chunks = deletion.chunks,
                bytes_freed = deletion.bytes_freed,
                held = deletion.held.len(),
                "deleted redacted content"
            );
            false
        }
        Err(not_deleted) => deletion_owed(not_deleted),
    };

    if !holds_store {
        retake_store_access(warehouse).await;
    }

    undrain(state, warehouse);

    owed
}

/// Mark `warehouse` drained, cut its bundle downloads, and wait up to `wait` ([`DRAIN_WAIT`]) for
/// every request on it to end.
///
/// From the mark on, every request that resolves the warehouse is refused, and every reference to
/// its handle is taken under the registry mutex (see [`look_up`]), so once nothing holds
/// the handle but the registry (or single mode's own) and this run, nothing can again. A request
/// already answered whose body is in memory (an object or a batch) dropped its reference
/// when the body was read: those bytes already left, and nothing here can call them back.
///
/// # Returns
/// Whether the warehouse is drained. When it is not, the mark is withdrawn.
async fn drain(
    state: &AppState,
    warehouse: &Arc<WarehouseHandle>,
    wait: std::time::Duration,
) -> bool {
    use std::sync::atomic::Ordering;

    let Ok(registry) = state.warehouses.lock() else {
        return false;
    };
    warehouse.draining.store(true, Ordering::SeqCst);
    drop(registry);

    // Requests waiting for an apply are refused now rather than hold the drain open.
    warehouse.applies_wake.notify_waiters();
    cut_bundle_downloads(warehouse);

    let deadline = tokio::time::Instant::now() + wait;

    loop {
        // The registry's (or single mode's) reference and this run's.
        if Arc::strong_count(warehouse) == 2 {
            return true;
        }

        if tokio::time::Instant::now() >= deadline {
            undrain(state, warehouse);
            return false;
        }

        tokio::time::sleep(DRAIN_POLL).await;
    }
}

/// Serve a drained warehouse again.
fn undrain(state: &AppState, warehouse: &WarehouseHandle) {
    let _registry = state.warehouses.lock().unwrap_or_else(std::sync::PoisonError::into_inner);

    warehouse.draining.store(false, std::sync::atomic::Ordering::SeqCst);
}

/// Log why a deletion of redacted content did not land, and say it is owed: a holder is a warning,
/// a failure an error.
fn deletion_owed(not_deleted: NotDeleted) -> bool {
    match not_deleted {
        NotDeleted::Held(error) => tracing::warn!(error, "deleting redacted content is owed"),
        NotDeleted::Failed(error) => {
            tracing::error!(error, "deleting redacted content failed; a later round tries again")
        }
    }

    true
}

/// Take the store lock for a deletion of redacted content, inside the warehouse's scope, before
/// the warehouse is drained for it ([`delete_applied_content`]). The server's requests never take
/// it, so holding it through the drain holds no request up; another process's maintenance is
/// refused it meanwhile, as it is during the deletion.
fn take_store_lock() -> Result<lock_utils::StoreLock, NotDeleted> {
    // Readable text, not a frame: the reason goes to the log. A holder's message alone, without
    // its next step, which tells a command's user to run it again: the server retries by itself.
    match lock_utils::StoreLock::acquire() {
        Ok(lock) => Ok(lock),
        Err(forklift_core::error::CoreError::Refusal { message, .. }) => {
            Err(NotDeleted::Held(message))
        }
        Err(forklift_core::error::CoreError::Other(fault)) => Err(NotDeleted::Failed(fault)),
    }
}

/// Why a deletion of redacted content did not land ([`take_store_lock`], [`delete_drained`]). Either
/// way it stays owed and a later round tries again; only the log tells the two apart.
#[derive(Debug)]
enum NotDeleted {
    /// Another process holds the store lock or the store exclusively: a later round may find it
    /// free.
    Held(String),
    /// A lock file could not be opened or locked, or the deletion itself failed: waiting does not
    /// mend it, so it is logged as an error, naming what failed.
    Failed(String),
}

/// Delete the applied content of a drained warehouse that no bay here holds, under `store_lock`
/// (taken before the drain, [`take_store_lock`]) and exclusive store access: the handle's shared
/// store-access hold is traded for the exclusive side for the deletion and taken back after it.
/// The serve lock and the format lease stay held throughout, so no other server and no upgrade
/// comes in between. The caches of the warehouse's objects are forgotten after, so nothing
/// answers "present" for what was deleted.
///
/// # Returns
/// The deletion, or why it did not land ([`NotDeleted`]), and whether the handle holds its shared
/// store-access hold again: when it was released and another process took the exclusive side
/// before it was taken back, it does not.
fn delete_drained(
    warehouse: &WarehouseHandle,
    store_lock: lock_utils::StoreLock,
) -> (Result<redaction_deleter::Deletion, NotDeleted>, bool) {
    let _scope = StorageRootScope::enter(&warehouse.root);

    let Some(serve_lock) = warehouse._serve_lock.as_ref() else {
        return (Err(NotDeleted::Failed("The warehouse is not served.".to_string())), true);
    };
    // Before the shared hold is let go: on another folder, the exclusive side would be granted
    // beside whatever else works there.
    if let Err((_, error)) = warehouse.check_folder() {
        return (Err(NotDeleted::Failed(error)), true);
    }
    let mut store_access =
        warehouse.store_access.lock().unwrap_or_else(std::sync::PoisonError::into_inner);

    let deletion = (|| {
        // `store_lock` was taken before the shared hold is let go, so other maintenance refuses
        // this attempt without the hold ever being released for it. Released with the deletion.
        let store_lock = store_lock;

        *store_access = None;

        let exclusive = StoreAccessLock::try_exclusive_or_held()
            .map_err(NotDeleted::Failed)?
            .map_err(NotDeleted::Held)?;

        redaction_deleter::delete_applied(
            &store_lock,
            serve_lock,
            &exclusive,
            &progress_utils::Progress::NONE,
        )
        .map_err(NotDeleted::Failed)
    })();

    pack_utils::forget_warehouse();

    // What the deletion dropped and the journal it emptied change the candidates: read them again.
    *lock_gate(warehouse) = ChunkGate::default();

    if store_access.is_none() {
        match take_shared_back(warehouse, &mut store_access) {
            Ok(true) => {}
            Ok(false) => tracing::warn!(
                root = %warehouse.root.display(),
                "another process holds the store exclusively; the shared store-access hold could not be taken back yet"
            ),
            Err(error) => tracing::warn!(
                root = %warehouse.root.display(),
                error,
                "the shared store-access hold could not be taken back yet"
            ),
        }
    }

    (deletion, store_access.is_some())
}

/// Take a drained warehouse's shared store-access hold back, once whatever took the exclusive side
/// while it was let go is done. Until then the warehouse stays drained: serving it without the hold
/// would let that other process delete objects a request is relying on. The handle, with its serve
/// lock and format lease, is kept throughout, a lock-file fault included: letting it go would let
/// another server or an upgrade in before the deletion's round ends, and single mode has no handle
/// to serve in its place. Only a folder replaced meanwhile ends the wait without the hold: nothing
/// more is done under the handle then.
async fn retake_store_access(warehouse: &Arc<WarehouseHandle>) {
    for attempt in 1u64.. {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;

        let worker = Arc::clone(warehouse);
        let retaken =
            tokio::task::spawn_blocking(move || retake_once(&worker)).await.unwrap_or_else(|e| {
                let error = format!("The retake of the store-access hold did not finish: {}", e);
                *warehouse.retake_fault.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(error.clone());
                Err(error)
            });

        // Said at once and every minute after: the warehouse is refused until this ends, with a 503
        // while another process holds the store and a 500 while the sidecar is at fault
        // ([`drained_refusal`]). A sidecar that cannot be opened is no other process: its own reason
        // is said, and it is still retried, since it may be mended while the warehouse waits.
        match retaken {
            Ok(true) => return,
            Err(_) if warehouse.is_replaced() => return,
            Ok(false) if attempt % 60 == 1 => tracing::warn!(
                root = %warehouse.root.display(),
                seconds = attempt - 1,
                "another process holds the warehouse's store exclusively; it is refused until that ends"
            ),
            Err(error) if attempt % 60 == 1 => tracing::warn!(
                root = %warehouse.root.display(),
                seconds = attempt - 1,
                error,
                "the warehouse's shared store-access hold cannot be taken back; it is refused until it can"
            ),
            _ => {}
        }
    }
}

/// One try of [`retake_store_access`], on a blocking thread ([`take_shared_back`]).
///
/// # Returns
/// * `Ok(true)`     - The shared hold is the handle's again.
/// * `Ok(false)`    - Another process still holds the store exclusively.
/// * `Err(String)`  - The sidecar could not be opened or locked, or the folder was replaced.
fn retake_once(warehouse: &WarehouseHandle) -> Result<bool, String> {
    if let Err((_, error)) = warehouse.check_folder() {
        *warehouse.retake_fault.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            (!warehouse.is_replaced()).then(|| error.clone());
        return Err(error);
    }

    let _scope = StorageRootScope::enter(&warehouse.root);
    let mut store_access =
        warehouse.store_access.lock().unwrap_or_else(std::sync::PoisonError::into_inner);

    take_shared_back(warehouse, &mut store_access)
}

/// Try to take a drained warehouse's shared store-access hold back into `store_access` (its
/// handle's, locked by the caller, inside the root's scope). Every try, the deletion's own first
/// one included, sets the handle's [`WarehouseHandle::retake_fault`] to its error or clears it.
///
/// # Returns
/// * `Ok(true)`     - The shared hold is the handle's again.
/// * `Ok(false)`    - Another process still holds the store exclusively.
/// * `Err(String)`  - The sidecar could not be opened or locked.
fn take_shared_back(
    warehouse: &WarehouseHandle,
    store_access: &mut Option<StoreAccessLock>,
) -> Result<bool, String> {
    let tried = StoreAccessLock::try_shared_or_held();
    *warehouse.retake_fault.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
        tried.as_ref().err().cloned();

    match tried? {
        Ok(hold) => {
            // What the other process deleted is forgotten too.
            pack_utils::forget_warehouse();
            *store_access = Some(hold);
            Ok(true)
        }
        Err(_held) => Ok(false),
    }
}

/// Apply every redaction of this warehouse's `@redactions` that its scan now finds unheld: a write
/// that moved the last head naming the content, or that recorded the redaction, is what lets one
/// apply. Each applied one is refused on every surface from then on. A warehouse with a remote
/// configured applies none here: it applies only on its remote's report, which this run does not
/// read, so a command run in the root (`lower`, `redact apply`) that reads it applies them.
///
/// # Returns
/// * `Ok(ApplyOutcome)`  - What it applied, and whether it decided every redaction.
/// * `Err(HandlerError)` - The redactions, the applied record or the configuration could not be
///   read, or the apply could not be written.
/// * `Err(JoinError)`    - The storage task itself failed: the caller decides whether a panic is
///   raised again ([`apply_discharging`]).
async fn apply_redactions(
    warehouse: Arc<WarehouseHandle>,
) -> Result<Result<ApplyOutcome, HandlerError>, tokio::task::JoinError> {
    scoped_storage_task(warehouse, || {
        ref_write_test_checkpoint(APPLY_SEAM);

        let before = read_applied()?;
        let read = redaction_utils::read_redactions().map_err(internal)?;

        if read.redactions.iter().all(|attributed| before.contains(&attributed.redaction.hash)) {
            return Ok(ApplyOutcome { applied: false, undecided: None });
        }

        let statuses = applied_redactions::apply(&read, None, None).map_err(internal)?;

        // Damage leaves a redaction undecided until the operator repairs it, so it is answered as
        // the damage, coded, not as a scan to retry.
        if let Some(damage) = statuses.iter().find_map(|status| match &status.state {
            applied_redactions::RedactionState::Undecided(why) if is_damage(why) => {
                Some(why.clone())
            }
            _ => None,
        }) {
            return Err(damage_refusal(damage));
        }

        let undecided = statuses.iter().find_map(|status| match &status.state {
            applied_redactions::RedactionState::Undecided(why) => Some(format!(
                "Whether anything names the content of redaction {} could not be told: {}",
                status.hash, why
            )),
            _ => None,
        });

        Ok(ApplyOutcome {
            applied: read_applied()?.hashes().any(|hash| !before.contains(hash)),
            undecided,
        })
    })
    .await
}

/// What [`apply_redactions`] did.
struct ApplyOutcome {
    /// Whether it applied a redaction, which withdrew the bundle.
    applied: bool,

    /// Why it could not tell whether a redaction is still named here, when it could not for one:
    /// that redaction may be one the warehouse should apply, and is left unapplied.
    undecided: Option<String>,
}

/// Apply ([`apply_redactions`]), and when it decides every redaction, discharge the applies owed
/// by the ref writes that returned before it began ([`WarehouseHandle::owe_apply`]). Its scan read
/// the warehouse after each of those writes had landed or failed, so whatever they let apply, it
/// applied.
///
/// # Returns
/// Whether it applied a redaction; the error that left the applies owed, if one did; and the
/// apply's storage task, when it failed, which is settled here like any failed apply and handed
/// back for a request's caller to raise again once that caller has settled too
/// ([`StorageFailure`]).
async fn apply_discharging(
    warehouse: &Arc<WarehouseHandle>,
) -> (bool, Result<(), String>, StorageFailure) {
    use std::sync::atomic::Ordering;

    let owed = warehouse.dischargeable();

    let (outcome, failed) = match apply_redactions(Arc::clone(warehouse)).await {
        Ok(outcome) => (outcome, StorageFailure(None)),
        Err(error) => {
            let (failure, panic) = storage_task_failed(error);

            (Err(failure), StorageFailure(panic))
        }
    };

    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err((_, error)) => {
            let damage = is_damage(&error).then(|| error.clone());
            let wake = damage.is_some();
            *warehouse.apply_damage.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) =
                damage;

            if wake {
                warehouse.applies_wake.notify_waiters();
            }

            return (false, Err(error), failed);
        }
    };

    // Whatever stops this apply now, it is not the damage an earlier one stopped on.
    *warehouse.apply_damage.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;

    if let Some(why) = outcome.undecided {
        return (outcome.applied, Err(why), StorageFailure(None));
    }

    warehouse.applies_discharged.fetch_max(owed, Ordering::SeqCst);
    warehouse.applies_wake.notify_waiters();

    (outcome.applied, Ok(()), StorageFailure(None))
}

/// Wait, up to [`APPLY_WAIT`], until no apply is owed for `warehouse` (see
/// [`WarehouseHandle::applies_owed`]): content is answered only once every redaction a ref write
/// here may have let apply is applied, and so refused. Every request that answers with content
/// waits here first (an object, a batch and the bundle), and so does the question which objects read
/// back.
///
/// # Returns
/// * `Ok(())`            - No apply is owed.
/// * `Err(HandlerError)` - A `503`: one is still owed at the bound, or the last apply stopped on
///   damage ([`WarehouseHandle::apply_damage`]); or the warehouse is drained
///   ([`drained_refusal`]).
async fn await_applies(warehouse: &WarehouseHandle) -> Result<(), HandlerError> {
    let deadline = tokio::time::Instant::now() + APPLY_WAIT;

    loop {
        // Listening before the counters are looked at, so a discharge after the look wakes it.
        let woken = warehouse.applies_wake.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();

        if applies_settled(warehouse)? {
            return Ok(());
        }

        tokio::select! {
            () = tokio::time::sleep_until(deadline) => return Err(applying_refusal()),
            () = woken => {}
        }
    }
}

/// Whether content may be answered from `warehouse` now, without waiting.
///
/// # Returns
/// * `Ok(true)`          - No apply is owed.
/// * `Ok(false)`         - One is owed, which a discharge may end.
/// * `Err(HandlerError)` - The warehouse is drained ([`drained_refusal`]), or a `503`: the last
///   apply stopped on damage.
fn applies_settled(warehouse: &WarehouseHandle) -> Result<bool, HandlerError> {
    if warehouse.draining.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(drained_refusal(warehouse));
    }

    if !warehouse.applies_closed() {
        return Ok(true);
    }

    if let Some(damage) =
        warehouse.apply_damage.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
    {
        return Err(damage_refusal(damage));
    }

    Ok(false)
}

/// The `503` of a content request while an apply is owed ([`await_applies`]).
fn applying_refusal() -> HandlerError {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "The warehouse is unavailable while it settles which content redacted from it is no longer \
        served. Try again shortly; if this persists, the server's log says why.".to_string(),
    )
}

/// Kick off a background bundle rebuild when the accepted-lift counter reaches the
/// configured threshold. At most one rebuild runs per warehouse at a time; the bundle
/// is written atomically, so serving continues undisturbed throughout.
fn maybe_rebuild_bundle(state: &Arc<AppState>, warehouse: Arc<WarehouseHandle>) {
    use std::sync::atomic::Ordering;

    let Some(threshold) = state.rebuild_after_lifts else {
        return;
    };

    let lifts = warehouse.lifts_since_bundle.fetch_add(1, Ordering::SeqCst) + 1;

    if lifts < threshold {
        return;
    }

    rebuild_bundle(state, warehouse, false);
}

/// Ask for a background bundle rebuild, when rebuilds are configured. With `again` (a redaction
/// was just applied, and the bundle withdrawn), a rebuild already running is followed by another
/// once it ends: it began before the redaction, so it publishes nothing (see
/// `bundle_utils::build_bundle`). Without it (a lift past the threshold), a rebuild running already
/// serves the ask.
///
/// Each build holds one of the server's rebuild slots ([`AppState::rebuilds`]) until it ends, so
/// at most [`REBUILD_SLOTS`] builds run at once across every warehouse served. A build gets its
/// slot only through the warehouse's one waiter ([`queue_rebuild`]), which queues in arrival order
/// with the other warehouses' waiters and holds no reference to the warehouse while it waits, so
/// it never holds a drain open ([`drain`]). The slots are apart from the Heavy cap
/// ([`AppState::heavy`]): a build can run for minutes, and one holding a Heavy permit would refuse
/// costly requests for that long, every one of them at a cap of 1.
fn rebuild_bundle(state: &Arc<AppState>, warehouse: Arc<WarehouseHandle>, again: bool) {
    use std::sync::atomic::Ordering;

    if state.rebuild_after_lifts.is_none() {
        return;
    }

    // A rebuild would hold the drain open; the redaction run that drains asks again after.
    if warehouse.draining.load(Ordering::SeqCst) {
        warehouse.rebuild_again.store(true, Ordering::SeqCst);
        return;
    }

    if !again && warehouse.bundling.load(Ordering::SeqCst) {
        return;
    }

    // Asked for before the waiter is looked at, so a waiter granted after it sees it.
    warehouse.rebuild_again.store(true, Ordering::SeqCst);
    queue_rebuild(state, &warehouse);
}

/// Start `warehouse`'s rebuild waiter, unless one waits already: a task that waits for a rebuild
/// slot holding only a weak reference to the warehouse, then takes the handle back under the
/// registry mutex ([`still_served`]) and runs one build with that permit ([`run_rebuild`]). A
/// handle no longer served, or being drained, gets no build: a drain's redaction run serves the
/// ask after it ([`finish_round`]), and a handle let go takes its ask with it.
fn queue_rebuild(state: &Arc<AppState>, warehouse: &Arc<WarehouseHandle>) {
    use std::sync::atomic::Ordering;

    if warehouse.rebuild_queued.swap(true, Ordering::SeqCst) {
        return;
    }

    let queued = Arc::clone(&warehouse.rebuild_queued);
    let weak = Arc::downgrade(warehouse);
    let state = Arc::clone(state);

    tokio::spawn(async move {
        let permit = match Arc::clone(&state.rebuilds).acquire_owned().await {
            Ok(held) => held,
            Err(closed) => {
                queued.store(false, Ordering::SeqCst);
                tracing::error!(%closed, "a bundle rebuild could not wait for a rebuild slot");
                return;
            }
        };

        // Cleared before the ask is read, so an ask stored after this starts another waiter.
        queued.store(false, Ordering::SeqCst);

        let Served::Handle(warehouse) = still_served(&state, &weak, true) else {
            return;
        };

        // A build runs already; it looks for this ask when it ends.
        if warehouse.bundling.swap(true, Ordering::SeqCst) {
            return;
        }

        run_rebuild(&state, warehouse, permit).await;
    });
}

/// Run one build of `warehouse`'s bundle with `permit`, when one is still asked for, then give
/// the rebuild up ([`finish_rebuild`]). The caller set `bundling`.
async fn run_rebuild(
    state: &Arc<AppState>,
    warehouse: Arc<WarehouseHandle>,
    permit: tokio::sync::OwnedSemaphorePermit,
) {
    use std::sync::atomic::Ordering;

    // This build starts after whatever asked for it, so it serves that ask.
    if warehouse.rebuild_again.swap(false, Ordering::SeqCst) {
        warehouse.lifts_since_bundle.store(0, Ordering::SeqCst);

        let worker = Arc::clone(&warehouse);
        // The slot moves into the build, so it stays taken until the build ends.
        let result = tokio::task::spawn_blocking(move || {
            let _slot = permit;
            worker.check_folder().map_err(|(_, error)| error)?;
            let _scope = StorageRootScope::enter(&worker.root);
            bundle_build_test_checkpoint(&worker.root);

            bundle_utils::build_bundle()
        })
        .await;

        match result {
            Ok(Ok(stats)) => tracing::info!(
                objects = stats.objects,
                deltas = stats.deltas,
                signatures = stats.signatures,
                "rebuilt the bundle"
            ),
            Ok(Err(error)) => tracing::error!(error, "the bundle rebuild failed"),
            Err(error) => tracing::error!(%error, "the bundle rebuild task failed"),
        }
    } else {
        drop(permit);
    }

    finish_rebuild(state, &warehouse);
}

/// Give `warehouse`'s rebuild up (`bundling`), and queue another for an ask that came while it
/// ran: a waiter granted meanwhile found `bundling` set and left that ask to this rebuild. A drain
/// begun meanwhile leaves it to the redaction run that drains, which asks again after.
fn finish_rebuild(state: &Arc<AppState>, warehouse: &Arc<WarehouseHandle>) {
    use std::sync::atomic::Ordering;

    warehouse.bundling.store(false, Ordering::SeqCst);

    if warehouse.rebuild_again.load(Ordering::SeqCst) && !warehouse.draining.load(Ordering::SeqCst)
    {
        queue_rebuild(state, warehouse);
    }
}

/// `POST /v1/resolve` — operator identifiers → display names (DESIGN.html §8.12).
/// Resolution is server-mediated precisely so its policy is enforced and not
/// advisory: the server authenticates the caller, then asks its resolution hook (when
/// configured) which of the requested names this caller may see. No hook — or nothing
/// the caller may see — is an empty map, and the client shows the pseudonymous
/// identifiers. This only ever feeds display; it is never a verification input.
async fn post_resolve(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(params): Path<PathParams>,
    Json(request): Json<ResolveRequest<'static>>,
) -> Response {
    // A request against a warehouse that does not exist is a `404`, like every other
    // endpoint (resolution reads no warehouse state, but the route is warehouse-scoped).
    if let Err(error) = resolve_warehouse(&state, &params).await {
        return error_response(error);
    }

    // Asked once per distinct identifier, and never for more than one request may name — on every
    // server, hook or not, so the limit is part of the request's contract rather than of how a
    // server is configured. The hook answer's cap scales with these identifiers, so they are
    // what bounds it.
    let identifiers: Vec<String> = match distinct_resolve_identifiers(&request.identifiers) {
        Ok(identifiers) => identifiers.into_iter().cloned().collect(),
        Err(refusal) => {
            tracing::warn!(refusal = %refusal, "refused a resolve request naming too many identifiers");
            return error_response(unprocessable(refusal));
        }
    };

    let Some(hook) = &state.resolution_hook else {
        // No directory is configured: the server knows no names. The client degrades
        // to the pseudonymous identifiers — never an error.
        return Json(ResolveResponse { names: BTreeMap::new() }).into_response();
    };

    // The caller travels to the hook so a policy-aware directory can tier its answer
    // (§8.12: guests resolve nothing, members only shared-warehouse peers, admins
    // everyone). This is exactly what a client-held shared secret could never do —
    // the reason resolution is server-mediated.
    let caller = match &principal {
        Principal::Operator(identifier) => Some(identifier.clone()),
        _ => None,
    };

    // What a directory can legitimately answer for these identifiers.
    let answer_cap = resolve_answer_cap(&identifiers);
    let hook_request = ResolutionHookRequest { caller, identifiers };

    let names = match post_hook(&state, hook, "resolution", &hook_request).await {
        Ok(response) if response.status().is_success() => {
            match body_utils::read_json_capped::<ResolutionHookResponse>(response, answer_cap).await
            {
                // Only what was asked is answered: a directory naming identifiers outside the
                // request does not reach the client. The identifiers are sorted and distinct.
                Ok(answer) => answer
                    .names
                    .into_iter()
                    .filter(|(id, _)| hook_request.identifiers.binary_search(id).is_ok())
                    .collect(),
                Err(e) => {
                    tracing::warn!(hook = %hook_url_shown(&hook.url), error = %hook_answer_error(e),
                        "the resolution hook's answer is unreadable, oversized or malformed; showing pseudonyms");
                    BTreeMap::new()
                }
            }
        }
        // The resolution failure policy is "show pseudonyms": a hook that is down or
        // answers badly resolves to nothing, never a failed request (unlike the hot
        // authentication/admission hooks, which fail closed).
        Ok(response) => {
            tracing::warn!(status = %response.status(), "the resolution hook refused; showing pseudonyms");
            BTreeMap::new()
        }
        Err(reason) => {
            tracing::warn!(reason, "the resolution hook is unreachable; showing pseudonyms");
            BTreeMap::new()
        }
    };

    Json(ResolveResponse { names }).into_response()
}

/// The body of a bundle download: `length` bytes of `file`, read by a task of its own that holds
/// the warehouse's handle until its last byte, so the warehouse is never let go while it streams.
///
/// The task stops the moment `cut` is cancelled, whether it is reading the file or waiting for a
/// slow client to take the next chunk, and the body ends in an error ([`CutBody`]): an
/// applied redaction cuts every download of the bundle it withdrew, which may hold the content, and
/// the redaction deleter's drain cuts whatever still streams. The client sees a download cut off,
/// and its resume finds the bundle gone or replaced.
fn bundle_body(
    file: tokio::fs::File,
    length: u64,
    warehouse: Arc<WarehouseHandle>,
    cut: tokio_util::sync::CancellationToken,
) -> Body {
    use tokio_stream::StreamExt;

    let (sender, receiver) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(4);

    let body = CutBody { receiver, cut: Box::pin(cut.clone().cancelled_owned()), ended: false };

    tokio::spawn(async move {
        let _warehouse = warehouse;
        let mut chunks =
            tokio_util::io::ReaderStream::new(tokio::io::AsyncReadExt::take(file, length));

        loop {
            let chunk = tokio::select! {
                biased;
                () = cut.cancelled() => return,
                chunk = chunks.next() => match chunk {
                    Some(chunk) => chunk,
                    None => return,
                },
            };

            tokio::select! {
                biased;
                () = cut.cancelled() => return,
                sent = sender.send(chunk) => if sent.is_err() {
                    // The client went away.
                    return;
                },
            }
        }
    });

    Body::from_stream(body)
}

/// A bundle download's body ([`bundle_body`]): the chunks its task reads, until the cut. The cut
/// is looked at before every chunk, here on the side the client reads, so it ends the body in an
/// error however many chunks are waiting: the connection is aborted, never closed as if the
/// download were whole.
struct CutBody {
    receiver: tokio::sync::mpsc::Receiver<std::io::Result<Bytes>>,
    cut: std::pin::Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>,
    ended: bool,
}

impl tokio_stream::Stream for CutBody {
    type Item = std::io::Result<Bytes>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use std::future::Future;

        if self.ended {
            return std::task::Poll::Ready(None);
        }

        if self.cut.as_mut().poll(context).is_ready() {
            self.ended = true;
            return std::task::Poll::Ready(Some(Err(std::io::Error::other(
                "the bundle download was cut",
            ))));
        }

        self.receiver.poll_recv(context)
    }
}

/// Cut every bundle download running from `warehouse` ([`bundle_body`]); those that start after
/// take the fresh token.
fn cut_bundle_downloads(warehouse: &WarehouseHandle) {
    let mut cut = warehouse.bundle_cut.lock().unwrap_or_else(std::sync::PoisonError::into_inner);

    cut.cancel();
    *cut = tokio_util::sync::CancellationToken::new();
}

/// `GET /v1/bundles/latest` — the most recent bundle, when one was built. The file is
/// streamed, never read into memory: bundles grow with the warehouse. The open handle
/// keeps serving the old file even if a rebuild replaces it mid-transfer.
///
/// A cut-off download resumes with `Range: bytes=N-`: the answer is a `206` with the bytes from
/// `N` on, under the strong tag of the file the handle opened, or `416` when `N` is at or past the
/// end. An `If-Range` naming any other tag gets the whole current bundle as a `200` instead (see
/// [`requested_range`]). Every answer states its length.
///
/// A file in another version than this build writes — one built before an upgrade — is answered
/// `404`, as if none were built, with a warning naming the rebuild: a client would only download it
/// to refuse it, then fall back to fetching objects anyway.
async fn get_bundle(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(params): Path<PathParams>,
) -> Response {
    let warehouse = match resolve_warehouse(&state, &params).await {
        Ok(warehouse) => warehouse,
        Err(error) => return error_response(error),
    };

    if let Err(error) = await_applies(&warehouse).await {
        return error_response(error);
    }

    // Taken before the bundle is opened: an apply withdraws the bundle before it cuts the
    // downloads, so a download that takes the token after the cut finds no bundle to open.
    let cut =
        warehouse.bundle_cut.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();

    // Resolved before a drain's mark, but took the token after its cut: the drain waits for this
    // request, so it stops here rather than stream past the cut.
    if warehouse.draining.load(std::sync::atomic::Ordering::SeqCst) {
        return error_response(drained_refusal(&warehouse));
    }

    let path =
        request_blocking(Arc::clone(&warehouse), || Ok(bundle_utils::get_latest_bundle_path()));
    let path = match path.await {
        Ok(path) => path,
        Err(error) => return error_response(error),
    };
    let mut file = match tokio::fs::File::open(&path).await {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return error_response((
                StatusCode::NOT_FOUND,
                "No bundle has been built.".to_string(),
            ));
        }
        Err(e) => {
            return error_response(internal(format!("Error while opening the bundle: {}", e)));
        }
    };

    bundle_open_test_checkpoint(&warehouse.root);

    // The header is read from the handle that streams, so the version judged is the file sent.
    match bundle_is_current(&mut file).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(
                root = %warehouse.root.display(),
                "the bundle is not in the format this server writes (built before an upgrade, or cut \
                short); answering 404 until it is rebuilt with `forklift-server bundle --root <root>` \
                (or the next automatic rebuild, when --rebuild-after-lifts is set)"
            );
            return error_response((
                StatusCode::NOT_FOUND,
                "No bundle in the current format has been built.".to_string(),
            ));
        }
        Err(e) => {
            return error_response(internal(format!("Error while reading the bundle: {}", e)));
        }
    }

    // The validator and the length come from the handle that streams, never from the path: a
    // rebuild renamed over the path after the open must not lend this response its tag.
    let metadata = match file.metadata().await {
        Ok(metadata) => metadata,
        Err(e) => {
            return error_response(internal(format!("Error while reading the bundle: {}", e)));
        }
    };
    let length = metadata.len();
    let etag = bundle_etag(&metadata);
    let range = requested_range(&headers, etag.as_deref(), length);
    let offset = match range {
        BundleRange::Whole => 0,
        BundleRange::From(start) => start,
        BundleRange::Unsatisfiable => length,
    };

    if offset > 0 && offset < length {
        use tokio::io::AsyncSeekExt;

        if let Err(e) = file.seek(std::io::SeekFrom::Start(offset)).await {
            return error_response(internal(format!("Error while reading the bundle: {}", e)));
        }
    }

    // It never sends more than the length it announced.
    let mut response = bundle_body(file, length - offset, warehouse, cut).into_response();
    let response_headers = response.headers_mut();

    response_headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    // Its packs are already compressed; the compression layer must not re-wrap them.
    response_headers
        .insert(axum::http::header::CONTENT_ENCODING, HeaderValue::from_static("identity"));
    response_headers.insert(axum::http::header::CONTENT_LENGTH, HeaderValue::from(length - offset));
    response_headers.insert(axum::http::header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));

    if let Some(etag) = etag {
        response_headers.insert(
            axum::http::header::ETAG,
            HeaderValue::from_str(&etag).expect("a quoted run of hex digits"),
        );
    }

    let content_range = match range {
        BundleRange::Whole => None,
        BundleRange::Unsatisfiable => {
            *response.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
            Some(format!("bytes */{}", length))
        }
        BundleRange::From(start) => {
            *response.status_mut() = StatusCode::PARTIAL_CONTENT;
            Some(format!("bytes {}-{}/{}", start, length - 1, length))
        }
    };

    if let Some(content_range) = content_range {
        response.headers_mut().insert(
            axum::http::header::CONTENT_RANGE,
            HeaderValue::from_str(&content_range).expect("digits and punctuation"),
        );
    }

    response
}

/// The strong validator of the bundle `metadata` describes, as an opaque hash of its length, its
/// modification time at full precision and, on Unix, its inode: the tag names one built file
/// without showing a reader the store's inode numbers or build times. A rebuild publishes a newly
/// created file by rename and never rewrites the served one, so a rebuilt bundle gets a new tag
/// unless a reused inode meets an equal length and mtime; that costs a client one restart through
/// the bundle's digest, never a misread. `None` when the platform reports no modification time: no
/// tag is better than one a rebuild of equal length would share.
fn bundle_etag(metadata: &std::fs::Metadata) -> Option<String> {
    let modified = match metadata.modified().ok()?.duration_since(std::time::UNIX_EPOCH) {
        Ok(since) => format!("{}", since.as_nanos()),
        Err(before) => format!("-{}", before.duration().as_nanos()),
    };

    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt;

        metadata.ino().to_string()
    };
    #[cfg(not(unix))]
    let inode = String::new();

    let named = format!("{} {} {}", metadata.len(), modified, inode);
    let hex = blake3::hash(named.as_bytes()).to_hex();

    Some(format!("\"{}\"", &hex[..32]))
}

/// What part of the bundle a request is answered with.
#[derive(Debug, PartialEq)]
enum BundleRange {
    /// `200`, the whole file.
    Whole,
    /// `206`, the bytes from this offset on, which is inside the file.
    From(u64),
    /// `416`: the offset is at or past the end.
    Unsatisfiable,
}

/// The part of a bundle of `length` bytes, tagged `etag`, that a request asks for, by RFC 9110
/// §14.2 and §13.1.5. Only one range form is served: a single `Range: bytes=N-` (the unit in any
/// case, whitespace around the value ignored). It is honoured when there is no `If-Range`, or when
/// the one `If-Range` is exactly `etag`, the current strong tag. Anything else is `Whole`: a stale
/// or weak tag, a date, an `If-Range` with no tag to compare it with, another range form, or a
/// repeated `Range` or `If-Range` line.
fn requested_range(headers: &HeaderMap, etag: Option<&str>, length: u64) -> BundleRange {
    let mut ranges = headers.get_all(axum::http::header::RANGE).iter();
    let (Some(range), None) = (ranges.next(), ranges.next()) else {
        return BundleRange::Whole;
    };

    let mut conditions = headers.get_all(axum::http::header::IF_RANGE).iter();
    match (conditions.next(), conditions.next(), etag) {
        (None, _, _) => {}
        (Some(condition), None, Some(etag)) if condition.as_bytes() == etag.as_bytes() => {}
        _ => return BundleRange::Whole,
    }

    let Some(start) = range.to_str().ok().and_then(open_ended_range_start) else {
        return BundleRange::Whole;
    };

    if start < length { BundleRange::From(start) } else { BundleRange::Unsatisfiable }
}

/// `N` of a `bytes=N-` range value; `None` for any other value.
fn open_ended_range_start(value: &str) -> Option<u64> {
    let (unit, set) = value.trim().split_once('=')?;

    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return None;
    }

    let digits = set.trim().strip_suffix('-')?;

    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }

    digits.parse().ok()
}

/// Whether the bundle `file` opens is in the version this build writes, leaving the handle back at
/// its first byte so the whole file streams.
async fn bundle_is_current(file: &mut tokio::fs::File) -> std::io::Result<bool> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};

    let mut prefix = vec![0u8; bundle_utils::BUNDLE_HEADER.len() + 1];
    let current = match file.read_exact(&mut prefix).await {
        Ok(_) => bundle_utils::is_current_bundle_prefix(&prefix),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => false,
        Err(e) => return Err(e),
    };

    file.seek(std::io::SeekFrom::Start(0)).await?;
    Ok(current)
}

/// Test seam: a `GET /v1/bundles/latest` on the armed warehouse root runs the armed closure once,
/// right after it opened the bundle, so a test can rename a rebuilt bundle over the path in exactly
/// that window. Keyed by root so tests serving bundles concurrently never meet.
#[cfg(test)]
static BUNDLE_OPEN_TEST_SEAMS: Mutex<BTreeMap<PathBuf, Box<dyn FnOnce() + Send>>> =
    Mutex::new(BTreeMap::new());

#[cfg(test)]
fn bundle_open_test_checkpoint(root: &std::path::Path) {
    let armed = BUNDLE_OPEN_TEST_SEAMS.lock().unwrap_or_else(|e| e.into_inner()).remove(root);

    if let Some(run) = armed {
        run();
    }
}

#[cfg(not(test))]
fn bundle_open_test_checkpoint(_root: &std::path::Path) {}

/// Test seam: a bundle build of the armed warehouse root runs the armed closure once, on the
/// build's blocking thread before it builds, so a test can see what the build holds while it runs.
/// Keyed by root so tests rebuilding concurrently never meet.
#[cfg(test)]
static BUNDLE_BUILD_TEST_SEAMS: Mutex<BTreeMap<PathBuf, Box<dyn FnOnce() + Send>>> =
    Mutex::new(BTreeMap::new());

#[cfg(test)]
fn bundle_build_test_checkpoint(root: &std::path::Path) {
    let armed = BUNDLE_BUILD_TEST_SEAMS.lock().unwrap_or_else(|e| e.into_inner()).remove(root);

    if let Some(run) = armed {
        run();
    }
}

#[cfg(not(test))]
fn bundle_build_test_checkpoint(_root: &std::path::Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// FORK-449: an object the store cannot read is a `503` `object_unreadable` naming the
    /// operator's `forklift heal`, wherever its frame sits in the message, and the store's own
    /// pack paths are not passed on. Mutation: drop the code from `DAMAGE_CODES` → a `500` → red;
    /// pass the human message on → the pack path reaches the client → red.
    #[test]
    fn an_unreadable_object_is_a_503_naming_the_operators_heal() {
        let framed: String = forklift_core::error::CoreError::refusal(
            forklift_core::error::RefusalCode::ObjectUnreadable,
            "Object abc cannot be read: pack index \"/srv/wh/.forklift/objects/pack/x.idx\" is corrupt.",
            "forklift heal",
        ).into();

        for message in [framed.clone(), format!("Error while reading the tree: {}", framed)] {
            let (status, body) = internal(message);
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            let (code, human, next_step) =
                forklift_core::error::deframe(&body).expect("a framed refusal");
            assert_eq!((code, next_step), ("object_unreadable", "forklift heal"));
            assert!(!human.contains("/srv/wh"), "{}", human);
        }
    }
    use axum::routing::post;
    use forklift_core::globals::{FOLDER_NAME_FORKLIFT_ROOT, StorageRootScope};
    use forklift_core::model::operator::Operator;
    use forklift_core::model::tree_item::TreeItem;
    use forklift_core::util::office_utils::{
        IdentityClass, OfficeState, Role, TrustAnchor, UserRecord,
    };
    use forklift_core::util::{office_utils, scope_utils, warehouse_utils};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    /// Establish `anchor` over whatever office this warehouse holds, as a fixture would without
    /// an enrollment ceremony.
    fn plant_trust_anchor(anchor: &TrustAnchor) -> Result<(), RefUpdateError> {
        let office = forklift_core::util::pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME)?;

        office_utils::install_trust(&office_utils::TrustInstall {
            anchor,
            replaces: None,
            office: office.as_deref(),
            new_office: None,
            served: None,
            pallets: PalletsPrecondition::NotConsumed,
            // The fixtures move the office to its genesis before planting its anchor, where enroll
            // moves both in the install: the checked read would take that born office for a lost
            // anchor.
            mode: office_utils::TrustReadMode::Adopt,
        })
        .map(|_| ())
    }
    /// The durable-taint machinery (module `taint_utils` in `forklift_core`) is activation-gated
    /// all-or-nothing: a process that taints or gates existence checks without ever healing them
    /// is strictly worse than today's baseline (a permanent in-process wedge, or a disk taint
    /// nobody consumes — see that module's doc comment). `forklift-server` does not wire the
    /// entry-heal (a long-lived, multi-warehouse process needs a per-request chokepoint of its own
    /// design, scoped out as a follow-up — see DESIGN.html §3.1.1), so it must never
    /// call that module's activation entry point either. A compile-time grep is cheap and precise
    /// here: the whole crate is two files, and the forbidden call is an exact, unmistakable
    /// string — this fails the moment either file starts calling it, without needing a runtime
    /// scenario. (Deliberately not spelled with its own `::` path syntax anywhere in this doc
    /// comment or the test below — see the test body for why.)
    #[test]
    fn this_crate_never_activates_the_durable_taint_machinery() {
        // The forbidden calls are assembled at runtime from separate pieces, never written as one
        // contiguous "module::function" token anywhere in this file — including in comments and
        // string literals — because `include_str!("server.rs")` below necessarily embeds this
        // very test's own source, and a literal needle here would trip over itself.
        let activate_needle = ["taint_utils", "activate"].join("::");
        let heal_needle = ["heal_utils", "heal_if_tainted"].join("::");

        let main_rs = include_str!("main.rs");
        let server_rs = include_str!("server.rs");

        for (name, source) in [("main.rs", main_rs), ("server.rs", server_rs)] {
            assert!(
                !source.contains(&activate_needle),
                "{} must never activate the durable-taint machinery — forklift-server has not \
                wired the entry-heal, so activating half the taint machinery would be strictly \
                worse than today's baseline (see taint_utils's module doc comment)",
                name
            );
            assert!(
                !source.contains(&heal_needle),
                "{} must never call the entry-heal while this crate never activates the taint \
                machinery — an unactivated call is currently harmless (a documented no-op), but \
                wiring it in without activation would be misleading dead code implying a \
                guarantee this crate does not provide",
                name
            );
        }
    }

    /// `HookEndpoint`'s `Debug` is hand-written specifically so this holds structurally rather
    /// than by nobody happening to print one with the secret in scope: the derived `Debug` this
    /// replaces would print `secret` in full. Checks both fields' formatted output, so a future
    /// edit cannot "fix" the struct literal without noticing the field name is still there too.
    #[test]
    fn hook_endpoint_debug_never_prints_the_secret() {
        let hook = HookEndpoint {
            url: "https://user:url-pass@provider.example/hook-path?key=url-query".to_string(),
            secret: "s3cr3t-value".to_string(),
        };
        let formatted = format!("{:?}", hook);

        assert!(!formatted.contains("s3cr3t-value"), "{}", formatted);
        assert!(formatted.contains("redacted"), "{}", formatted);
        assert!(formatted.contains("url: \"https://provider.example\""), "{}", formatted);
    }

    /// A hook's URL is shown by scheme, host and port only: userinfo, path and query, each a place
    /// a credential can sit, are never printed, and a value that is no URL at all (a secret put
    /// under the URL's key) is never printed either.
    #[test]
    fn a_hook_url_is_shown_by_scheme_host_and_port() {
        for (url, shown) in [
            (
                "https://user:pw-7f3a@hooks.example:8443/path-7f3a?key=q-7f3a#f-7f3a",
                "https://hooks.example:8443",
            ),
            ("http://hooks.example/path-7f3a", "http://hooks.example"),
            ("https://hooks.example:443/", "https://hooks.example"),
            ("unix:/run/secret-7f3a", "a URL that is not http or https with a host"),
            ("svc-user:hunter2-7f3a", "a URL that is not http or https with a host"),
            ("ftp://files.example/x-7f3a", "a URL that is not http or https with a host"),
            ("s3cr3t-7f3a", "an unparseable URL"),
        ] {
            assert_eq!(hook_url_shown(url), shown, "{}", url);
        }
    }

    /// The log line of a failed hook request, and of a hook answer that could not be read, names
    /// the hook's URL only as [`hook_url_shown`] does, though `reqwest::Error` carries the whole
    /// URL in both its `Display` and its `Debug`.
    #[tokio::test]
    async fn a_failed_hook_request_logs_no_part_of_the_url_but_its_host() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let url = format!("http://user:pw-7f3a@127.0.0.1:{}/path-7f3a?key=q-7f3a", port);

        let error = reqwest::Client::new().post(&url).send().await.unwrap_err();
        assert!(
            format!("{}", error).contains("path-7f3a"),
            "the fixture's error carries the URL: {}",
            error
        );
        let failure = hook_failure("admission", &url, error);
        assert!(
            failure
                .starts_with(&format!("The admission hook at http://127.0.0.1:{} failed: ", port)),
            "{}",
            failure
        );
        assert!(!failure.contains("7f3a"), "{}", failure);

        assert!(
            failure.contains("error sending request: "),
            "the cause follows the kind: {}",
            failure
        );

        let error = reqwest::Client::new().post(&url).send().await.unwrap_err();
        let answer = hook_answer_error(body_utils::JsonReadError::Body(
            body_utils::BodyReadError::Transport(error),
        ));
        assert!(answer.starts_with("error sending request: "), "{}", answer);
        assert!(!answer.contains("7f3a"), "{}", answer);

        // A JSON error's text can quote the answer's values; only its category and place are kept.
        let Err(parse) = serde_json::from_str::<AuthenticationHookResponse>("\"7f3a\"") else {
            panic!("a JSON string is not an authentication answer");
        };
        assert!(
            parse.to_string().contains("7f3a"),
            "the fixture's error quotes the answer: {}",
            parse
        );
        let answer = hook_answer_error(body_utils::JsonReadError::Parse(parse));
        assert_eq!(answer, "the answer is not the expected JSON (Data error at line 1, column 6)");
    }

    /// A classified refusal a core operation raised reaches this head as a sentinel-framed message;
    /// `error_body` threads its stable code and next step onto the wire (additive) with the de-framed
    /// human text in `error` — the raw frame never leaks (fixing the latent leak where a framed
    /// refusal string went verbatim into the body).
    #[test]
    fn error_body_threads_a_refusal_code_onto_the_wire() {
        let framed: String = scope_utils::chunked_transport_refusal("big.bin").into();
        assert!(framed.contains('\u{1f}'), "the core error reaches the head framed");

        let body = error_body(framed);
        assert_eq!(body.code.as_deref(), Some(scope_utils::CODE_CHUNKED_TRANSPORT_UNSUPPORTED));
        assert!(body.next_step.is_some());
        assert!(body.error.contains("big.bin"), "the de-framed human message: {}", body.error);
        assert!(!body.error.contains('\u{1f}'), "the raw frame never leaks: {:?}", body.error);
    }

    /// A `500` carries a fixed text and no code, whether its message is plain or a classified
    /// refusal, so neither's words nor an operator's next step reach the client; any other status
    /// keeps the handler's own.
    ///
    /// Revert: answer a `500` with `error_body` → the path reaches the client → red. Pass a
    /// classified refusal through at `500` → its path and `forklift heal` reach the client → red.
    #[tokio::test]
    async fn a_500_answers_a_fixed_text_and_no_code() {
        let plain =
            "Error while reading \"/srv/wh/.forklift/objects/pack/x.idx\": denied".to_string();

        let body = body_text(error_response(server_fault(plain.clone()))).await;
        let error: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            error["error"],
            "The server failed to answer the request. Its operator can find the cause in the server's log.",
            "{}",
            body
        );
        assert!(error.get("code").is_none() && error.get("next_step").is_none(), "{}", body);
        assert!(!body.contains("/srv/wh"), "{}", body);

        let framed: String = forklift_core::error::CoreError::refusal(
            forklift_core::error::RefusalCode::RefDamaged,
            "The ref of pallet \"main\" (\"/srv/wh/.forklift/pallets/main\") is damaged.",
            "forklift heal",
        )
        .into();
        let body = body_text(error_response(server_fault(framed))).await;
        let error: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            error["error"],
            "The server failed to answer the request. Its operator can find the cause in the server's log.",
            "{}",
            body
        );
        assert!(error.get("code").is_none() && error.get("next_step").is_none(), "{}", body);
        assert!(!body.contains("/srv/wh") && !body.contains("heal"), "{}", body);

        let body = body_text(error_response((StatusCode::UNPROCESSABLE_ENTITY, plain))).await;
        assert!(
            body.contains("/srv/wh/.forklift/objects/pack/x.idx"),
            "another status keeps its message: {}",
            body
        );
    }

    /// A batch asking for an object over the ceiling (one stored before the ceiling existed) is
    /// the requester's refusal: a `422` with its code, which no retry changes. Any other bundle
    /// failure, a classified refusal included, is the server's own.
    ///
    /// Revert: map the batch's bundle error with `internal` → a `500` with no code → red. Answer
    /// every framed bundle error `422` → the damaged ref is not a `500` → red.
    #[tokio::test]
    async fn a_batch_over_the_object_ceiling_is_a_422_with_its_code() {
        let fixture = OfficeFixture::genesis("batch-giant");
        let state = Arc::new(single_mode_state(fixture.root.clone()));
        let giant =
            forklift_core::builder::object::loose_object_builder::LooseObjectBuilder::build_blob(
                &forklift_core::model::blob::Blob {
                    content: vec![0u8; object_utils::MAX_OBJECT_BYTES + 1],
                },
            );
        object_utils::store_object_stream(
            &giant.hash,
            &mut std::io::Cursor::new(&giant.content),
            giant.content.len() as u64,
        )
        .expect("the giant stores through the unchecked stream path");

        let response = post_objects_batch(
            State(state),
            Path(PathParams::new()),
            Json(MissingObjectsRequest { hashes: vec![giant.hash.clone()] }),
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = body_text(response).await;
        let error: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(error["code"], "oversized_transport_unsupported", "{}", body);

        let damaged: String = forklift_core::error::CoreError::refusal(
            forklift_core::error::RefusalCode::RefDamaged,
            "damaged",
            "forklift heal",
        )
        .into();
        assert_eq!(bundle_refusal(damaged).0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            bundle_refusal("Error while reading x".to_string()).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    /// A served batch stops at 32 MiB of object bytes, marked as cut at the budget, and the rest
    /// comes back when it is asked for again. One that carries everything the warehouse holds of
    /// what was asked for is not marked, though it reached the budget.
    ///
    /// Reverts: pass `u64::MAX` as the budget → the first answer carries all three, unmarked.
    /// Halve the budget → it carries only the first. Drop the header → "marked" is red.
    #[tokio::test]
    async fn a_served_batch_is_cut_at_32_mib_and_says_so() {
        let (root, _scope) = trust_warehouse("batch-budget");
        let store = |content: Vec<u8>| {
            let mut blob = forklift_core::builder::object::loose_object_builder::LooseObjectBuilder::build_blob(
                &forklift_core::model::blob::Blob { content },
            );
            blob.store().unwrap();
            blob.hash
        };
        // The first leaves 1 KiB of room, less its own header; the second crosses the line.
        let nearly = store(vec![0u8; 32 * 1024 * 1024 - 1024]);
        let crossing = store(vec![1u8; 2048]);
        let left_out = store(b"left out".to_vec());
        let absent = "0".repeat(64);
        let addr = serve_router(Arc::new(single_mode_state(root)), 1024 * 1024).await;

        // (what, asked for, carried, marked)
        for (what, asked, carried, marked) in [
            ("cut", vec![&nearly, &crossing, &left_out], vec![&nearly, &crossing], true),
            ("asked again", vec![&left_out], vec![&left_out], false),
            (
                "only absent ones left",
                vec![&nearly, &crossing, &absent],
                vec![&nearly, &crossing],
                false,
            ),
        ] {
            let request = MissingObjectsRequest {
                hashes: asked.iter().map(|hash| hash.to_string()).collect(),
            };
            let response = reqwest::Client::new()
                .post(format!("http://{}/v1/objects/batch", addr))
                .json(&request)
                .send()
                .await
                .unwrap();

            assert_eq!(response.status().as_u16(), 200, "{}", what);
            let mark = response
                .headers()
                .get("forklift-batch")
                .map(|value| value.to_str().unwrap().to_string());
            assert_eq!(mark.as_deref(), marked.then_some("budget"), "{}", what);

            let bytes = forklift_core::util::body_utils::read_body_capped(response, 1024 * 1024)
                .await
                .ok()
                .unwrap();
            let (_landing, _scope) = trust_warehouse("batch-budget-landing");
            bundle_utils::import_streamed_bundle(
                std::io::Cursor::new(&bytes),
                request.hashes.iter().cloned().collect(),
            )
            .unwrap();
            let landed: Vec<&String> = asked
                .into_iter()
                .filter(|hash| forklift_core::util::file_utils::does_object_exist(hash).unwrap())
                .collect();
            assert_eq!(landed, carried, "{}", what);
        }
    }

    /// A downloaded object is answered from the buffer the read cache holds, not from a copy of it.
    ///
    /// Revert: answer from an owned copy of the object → the body starts at another address → red.
    #[tokio::test]
    async fn an_object_download_shares_the_cached_buffer() {
        use tokio_stream::StreamExt;

        let (root, _scope) = trust_warehouse("object-shared");
        // Small enough for the read cache to keep: an object it does not keep has no shared buffer.
        let mut blob =
            forklift_core::builder::object::loose_object_builder::LooseObjectBuilder::build_blob(
                &forklift_core::model::blob::Blob { content: vec![7u8; 64 * 1024] },
            );
        blob.store().unwrap();
        let cached =
            forklift_core::util::file_utils::retrieve_object_by_hash_shared(&blob.hash).unwrap();
        let mut params = PathParams::new();
        params.insert("hash".to_string(), blob.hash.clone());

        let response = get_object(State(Arc::new(single_mode_state(root))), Path(params)).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], "application/octet-stream");
        let mut frames = response.into_body().into_data_stream();
        let body = frames.next().await.expect("the object's bytes").unwrap();
        assert_eq!(body.as_ref(), blob.content.as_slice());
        assert_eq!(body.as_ptr(), cached.as_ptr(), "the answer must share the cached buffer");
        assert!(frames.next().await.is_none(), "the whole object is one frame");
    }

    /// A plain (unframed) error passes through with no code — an older client ignores the absent
    /// field, and the body is byte-identical to before this change.
    #[test]
    fn error_body_leaves_a_plain_error_uncoded() {
        let body = error_body("something ordinary went wrong".to_string());
        assert_eq!(body.error, "something ordinary went wrong");
        assert!(body.code.is_none());
        assert!(body.next_step.is_none());
    }

    // ---------------------------------------------------------------------------------
    // Shared test plumbing
    // ---------------------------------------------------------------------------------

    /// Credentials accepting a static `token` and `(token, identifier)` operator tokens, built
    /// from the tokens themselves.
    fn credentials(static_token: Option<&str>, operators: &[(&str, &str)]) -> Credentials {
        Credentials::new(
            static_token.map(|token| TokenDigest::of_token(token).unwrap()),
            operators
                .iter()
                .map(|(token, identifier)| {
                    (TokenDigest::of_token(token).unwrap(), identifier.to_string())
                })
                .collect(),
        )
        .unwrap()
    }

    /// A fresh `AppState` for a given serving mode, with no auth/hooks configured (tests
    /// override individual fields with struct-update syntax). `http` is built through
    /// [`build_hook_client`] — the same function [`serve`] uses — rather than a bare
    /// `reqwest::Client::new()`, which carries no timeout at all, so the handler tests run against
    /// the client production runs. The two never-answering-hook tests replace it with a client
    /// armed at [`TEST_HOOK_TIMEOUT`] so they do not wait out the production figure.
    ///
    /// `open: true` here is a test-fixture convenience only, never the production default (see
    /// `ServeOptions::open`'s doc comment and `serve`'s startup refusal). The `check_auth` section
    /// below overrides this explicitly, in both directions, to test the actual auth decision.
    fn base_state(mode: ServeMode) -> AppState {
        AppState {
            mode,
            credentials: Credentials::default(),
            rebuild_after_lifts: None,
            warehouses: Mutex::new(WarehouseRegistry::new(MAX_LIVE_WAREHOUSES)),
            authentication_hook: None,
            admission_hook: None,
            events_hook: None,
            resolution_hook: None,
            http: build_hook_client().expect(
                "the hook HTTP client must build with this module's fixed config: only a \
                malformed TLS/proxy setting could fail this, and none is set here",
            ),
            authentication_cache: Mutex::new(HashMap::new()),
            authentication_cache_ttl: std::time::Duration::from_secs(60),
            admission_cache: Mutex::new(AdmissionCache::new(ADMISSION_CACHE_BYTES)),
            admission_cache_ttl: std::time::Duration::from_secs(60),
            heavy: Arc::new(tokio::sync::Semaphore::new(heavy_capacity(None).unwrap())),
            rebuilds: Arc::new(tokio::sync::Semaphore::new(REBUILD_SLOTS)),
            heavy_wait: HEAVY_WAIT,
            limits: RequestLimits::unlimited(),
            open: true,
        }
    }

    fn single_mode_state(root: PathBuf) -> AppState {
        base_state(ServeMode::Single(Arc::new(WarehouseHandle::new(root))))
    }

    /// What the authentication layer hands a handler for an operator token. The handler tests
    /// call handlers directly, so they start from the authenticated principal; the layer itself
    /// is tested through [`router`].
    fn as_operator(identifier: &str) -> Extension<Principal> {
        Extension(Principal::Operator(identifier.to_string()))
    }

    fn headers_with_bearer(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {}", token).parse().unwrap());
        headers
    }

    fn headers_with_raw(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", value.parse().unwrap());
        headers
    }

    /// A unique scratch directory for one test (never shared across tests, so parallel
    /// tests never collide on disk).
    fn scratch_dir(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);

        let path = std::env::temp_dir().join(format!(
            "forklift-server-test-{}-{}-{}",
            name,
            std::process::id(),
            id
        ));
        let _ = forklift_core::util::file_utils::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    /// Start an in-process HTTP server that answers every POST with a fixed status and
    /// body, recording the most recent request body it received and how many requests it
    /// has handled. The hook protocol is ordinary HTTP, so this is a faithful stand-in for
    /// a hosting provider's hook endpoint — no subprocess needed.
    async fn spawn_hook(
        status: StatusCode,
        body: &'static str,
    ) -> (String, Arc<Mutex<Vec<u8>>>, Arc<AtomicUsize>) {
        let received = Arc::new(Mutex::new(Vec::new()));
        let hits = Arc::new(AtomicUsize::new(0));

        let received_for_handler = Arc::clone(&received);
        let hits_for_handler = Arc::clone(&hits);

        let app = Router::new().route(
            "/hook",
            post(move |bytes: Bytes| {
                let received = Arc::clone(&received_for_handler);
                let hits = Arc::clone(&hits_for_handler);

                async move {
                    if let Ok(mut guard) = received.lock() {
                        *guard = bytes.to_vec();
                    }
                    hits.fetch_add(1, Ordering::SeqCst);

                    (status, body).into_response()
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        (format!("http://{}/hook", addr), received, hits)
    }

    /// A URL nothing listens on (bound, then immediately released) — a deterministic way
    /// to exercise the "hook unreachable" fail-closed path without depending on a magic
    /// port number staying free.
    fn unreachable_url() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        format!("http://{}/hook", addr)
    }

    /// A hook endpoint that accepts the connection, makes a best-effort read of at most 4096
    /// bytes of the request (not necessarily the whole body — draining it fully is not load-
    /// bearing for this fixture, only holding the connection open with no response is), and then
    /// never answers — distinct from [`unreachable_url`], which refuses the connection outright
    /// and so never exercises the response-side wait at all. This is the fixture that actually proves
    /// `AppState.http` is timeout-armed: against `unreachable_url`, a client with no timeout at
    /// all still fails fast, on connection refusal, so that fixture alone cannot separate an armed
    /// client from an unbounded one. Parks on a channel-recv rather than sleeping a fixed
    /// duration, the same shape `forklift-core`'s own `SilentRemote` uses, so the connection stays
    /// open for exactly as long as the test needs it and no longer.
    struct SilentHook {
        url: String,
        _park: std::sync::mpsc::Sender<()>,
    }

    impl SilentHook {
        fn start() -> SilentHook {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = std::sync::mpsc::channel::<()>();

            std::thread::spawn(move || {
                use std::io::Read;

                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 4096];
                    // Best-effort: draining the request is not load-bearing for this fixture
                    // (the client has already sent it by the time the server would notice a
                    // partial read), only holding the connection open with no response is.
                    let _ = stream.read(&mut buf);
                    let _ = rx.recv();
                    drop(stream);
                }
            });

            SilentHook { url: format!("http://{}/hook", addr), _park: tx }
        }
    }

    // ---------------------------------------------------------------------------------
    // The authentication layer — refused before the body is buffered
    // ---------------------------------------------------------------------------------

    /// Serve [`router`] on a real socket: what is under test is when the server stops waiting for
    /// bytes, which a request driven through the router in-process cannot show.
    async fn serve_router(state: Arc<AppState>, body_limit: usize) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(state, DefaultBodyLimit::max(body_limit));

        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        addr
    }

    /// Send a request head announcing `content_length` bytes, and none of them. Returns the open
    /// connection, so the caller decides what to send next.
    async fn send_head(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        token: Option<&str>,
        content_length: usize,
    ) -> tokio::net::TcpStream {
        use tokio::io::AsyncWriteExt;

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let authorization =
            token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: test\r\n{authorization}\
            Content-Type: application/json\r\nContent-Length: {content_length}\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();

        stream
    }

    /// The response's status line, failing the test if none comes while the request's body is
    /// still owed: that wait is exactly what a server reading the body first does.
    async fn status_line(stream: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt;

        let mut received = Vec::new();
        let mut chunk = [0u8; 1024];

        let read = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !received.windows(2).any(|pair| pair == b"\r\n") {
                let count = stream.read(&mut chunk).await.unwrap();
                assert!(count > 0, "the connection closed with no response");
                received.extend_from_slice(&chunk[..count]);
            }
        })
        .await;

        assert!(read.is_ok(), "no response while the body was owed: the server is waiting for it");

        let text = String::from_utf8_lossy(&received);
        text.lines().next().unwrap().to_string()
    }

    fn token_state(mode: ServeMode) -> Arc<AppState> {
        Arc::new(AppState {
            credentials: credentials(Some("the-token"), &[]),
            open: false,
            ..base_state(mode)
        })
    }

    fn verb_name(verb: Verb) -> &'static str {
        match verb {
            Verb::Get => "GET",
            Verb::Put => "PUT",
            Verb::Post => "POST",
            Verb::Delete => "DELETE",
        }
    }

    fn mount_name(mount: Mount) -> &'static str {
        match mount {
            Mount::Root => "root",
            Mount::Protocol => "protocol",
        }
    }

    fn modes_name(modes: Modes) -> &'static str {
        match modes {
            Modes::Both => "both",
            Modes::Multi => "multi",
        }
    }

    fn access_name(access: Access) -> &'static str {
        match access {
            Access::Authenticated => "authenticated",
            Access::Public => "public",
        }
    }

    /// A path a request can be sent to, with each `{name}` and `{*name}` filled in.
    fn concrete_path(path: &str) -> String {
        path.split('/')
            .map(|segment| match segment {
                s if s.starts_with("{*") => "a/b".to_string(),
                s if s.starts_with('{') => "x1".to_string(),
                s => s.to_string(),
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    /// Every entry registered in one serving mode, with the concrete path a request reaches it on.
    fn registered_routes(multi: bool) -> Vec<(&'static RouteEntry, String)> {
        let prefix = if multi { "/warehouses/w1/v1" } else { "/v1" };

        ROUTES
            .iter()
            .filter(|entry| entry.modes.includes(multi))
            .map(|entry| {
                let path = concrete_path(entry.path);
                match entry.mount {
                    Mount::Root => (entry, path),
                    Mount::Protocol => (entry, format!("{prefix}{path}")),
                }
            })
            .collect()
    }

    /// Reverts: the handler-level check, or an authenticated entry registered without the layer —
    /// then the request waits for its body (or, with no principal, answers 500) instead of a 401.
    /// The public entries are asked too, so a layer over everything is caught as well.
    #[tokio::test]
    async fn every_route_refuses_a_bad_caller_with_the_body_still_owed() {
        let single = scratch_dir("auth-layer-single");
        let multi = scratch_dir("auth-layer-multi");
        let cases = [
            (token_state(ServeMode::Single(Arc::new(WarehouseHandle::new(single)))), false),
            (token_state(ServeMode::Multi { base: multi }), true),
        ];
        let mut public = Vec::new();

        for (state, is_multi) in cases {
            let addr = serve_router(state, 1 << 20).await;

            for (entry, path) in registered_routes(is_multi) {
                let method = verb_name(entry.verb);

                if entry.access == Access::Public {
                    let mut stream = send_head(addr, method, &path, None, 0).await;
                    let status = status_line(&mut stream).await;

                    assert!(status.contains(" 200 "), "public {method} {path}: {status}");
                    public.push((is_multi, format!("{method} {path}")));
                    continue;
                }

                for token in [None, Some("not-the-token")] {
                    let mut stream = send_head(addr, method, &path, token, 1 << 19).await;
                    let status = status_line(&mut stream).await;

                    assert!(status.contains(" 401 "), "{method} {path} with {token:?}: {status}");
                }
            }
        }

        // A literal, not read from ROUTES or the table: making a route public is an edit here too.
        let expected = [(false, "GET /healthz"), (true, "GET /healthz")]
            .map(|(is_multi, route)| (is_multi, route.to_string()));

        assert_eq!(public, expected, "the public routes, asked in each mode");
    }

    /// The response's head, its status line and headers, read as [`status_line`] reads the line.
    async fn response_head(stream: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt;

        let mut received = Vec::new();
        let mut chunk = [0u8; 1024];

        let read = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !received.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut chunk).await.unwrap();
                assert!(count > 0, "the connection closed with no response");
                received.extend_from_slice(&chunk[..count]);
            }
        })
        .await;

        assert!(read.is_ok(), "no response while the body was owed: the server is waiting for it");

        String::from_utf8_lossy(&received).to_lowercase()
    }

    /// Served, the layer charges each request to its caller's bucket for the route's own cost
    /// class: a caller whose Heavy bucket is spent is refused on every Heavy route, with a `429`
    /// whose `Retry-After` is one request's refill and with its body still owed, and on no Light
    /// route; a caller whose Light bucket is spent is refused on every Light route and on no Heavy
    /// one; a caller that has spent nothing is refused nowhere. `/healthz` is charged to nobody.
    /// Each bucket is spent just before the request it must refuse, so no refill while the test
    /// runs can admit that request. The `Retry-After` value itself is pinned in `request_limits`'
    /// tests: a spent bucket refills between the spending and the answer, so only its bound is
    /// asserted here.
    ///
    /// Reverts: charge every request as Light (or as Heavy) → red on the other class's routes; key
    /// the bucket on the class alone → red on the fresh callers; charge after the handler reads its
    /// body → red, the refusal waits for the body.
    #[tokio::test]
    async fn the_layer_charges_each_route_to_its_own_class() {
        let single = scratch_dir("limits-layer-single");
        let multi = scratch_dir("limits-layer-multi");
        let state_for = |mode: ServeMode| {
            // alice and bob, and one fresh caller for each request that must be admitted, since
            // every admitted request spends from its caller's bucket.
            let operators = [
                ("tok-alice".to_string(), "alice".to_string()),
                ("tok-bob".to_string(), "bob".to_string()),
            ]
            .into_iter()
            .chain((0..64).map(|index| (format!("tok-{index}"), format!("fresh-{index}"))))
            .map(|(token, identifier)| (TokenDigest::of_token(&token).unwrap(), identifier))
            .collect();
            Arc::new(AppState {
                credentials: Credentials::new(None, operators).unwrap(),
                open: false,
                limits: RequestLimits::new(Some(6), Some(4)).unwrap(),
                ..base_state(mode)
            })
        };
        let cases = [
            (state_for(ServeMode::Single(Arc::new(WarehouseHandle::new(single)))), false),
            (state_for(ServeMode::Multi { base: multi }), true),
        ];
        let mut refused = Vec::new();

        for (state, is_multi) in cases {
            let addr = serve_router(Arc::clone(&state), 1 << 20).await;
            let mut fresh = (0..64).map(|index| format!("tok-{index}"));

            for (entry, path) in registered_routes(is_multi) {
                let method = verb_name(entry.verb);

                if entry.access == Access::Public {
                    for _ in 0..10 {
                        let mut stream = send_head(addr, method, &path, None, 0).await;
                        assert!(
                            status_line(&mut stream).await.contains(" 200 "),
                            "{method} {path}"
                        );
                    }
                    continue;
                }

                // At most one request's refill: 15 s at 4 a minute, 10 s at 6.
                let (spent, spender, unspent, most_wait) = match entry.cost {
                    Cost::Heavy => ("tok-alice", "alice", "tok-bob", 15),
                    Cost::Light => ("tok-bob", "bob", "tok-alice", 10),
                };
                let spender = Principal::Operator(spender.to_string());
                while state.limits.charge(&spender, entry.cost).is_ok() {}

                let mut stream = send_head(addr, method, &path, Some(spent), 1 << 19).await;
                let head = response_head(&mut stream).await;
                assert!(head.starts_with("http/1.1 429 "), "{method} {path} as {spent}: {head}");
                let wait: u64 = head
                    .lines()
                    .find_map(|line| line.strip_prefix("retry-after: "))
                    .unwrap_or_else(|| panic!("{method} {path}: no retry-after in {head}"))
                    .trim()
                    .parse()
                    .unwrap();
                assert!((1..=most_wait).contains(&wait), "{method} {path} as {spent}: {head}");
                refused.push((is_multi, entry.cost, format!("{method} {path}")));

                // The caller that spent only the other class's bucket, once per mode and class,
                // and a fresh caller on every route.
                let unspent_asks = refused
                    .iter()
                    .filter(|(multi, cost, _)| *multi == is_multi && *cost == entry.cost)
                    .count()
                    == 1;
                let tokens =
                    unspent_asks.then(|| unspent.to_string()).into_iter().chain(fresh.next());

                for token in tokens {
                    let mut stream = send_head(addr, method, &path, Some(&token), 0).await;
                    let status = status_line(&mut stream).await;
                    assert!(!status.contains(" 429 "), "{method} {path} as {token}: {status}");
                }
            }
        }

        let heavy = refused.iter().filter(|(_, cost, _)| *cost == Cost::Heavy).count();
        assert_eq!(heavy, 10, "the five Heavy routes, in each mode: {refused:?}");
        assert!(refused.len() > heavy, "some Light route was asked: {refused:?}");
    }

    /// A request its handler refuses for now, a `503` with `Retry-After`, is charged like any
    /// other: a drained warehouse answers every request so, and a caller with a budget of 4 a
    /// minute in each class is answered `503` four times in each, then `429`.
    ///
    /// Revert: give the token back on a `503` with `Retry-After` → every request is a `503` → red.
    #[tokio::test]
    async fn a_request_refused_for_now_spends_its_budget() {
        let handle = Arc::new(WarehouseHandle::new(scratch_dir("limits-refused-for-now")));
        handle.draining.store(true, std::sync::atomic::Ordering::SeqCst);
        let state = Arc::new(AppState {
            credentials: credentials(None, &[("tok-alice", "alice")]),
            open: false,
            limits: RequestLimits::new(Some(4), Some(4)).unwrap(),
            ..base_state(ServeMode::Single(handle))
        });
        let addr = serve_router(state, 1 << 20).await;

        let batch = br#"{"hashes":[]}"#;

        for (method, path, body) in
            [("POST", "/v1/objects/batch", &batch[..]), ("GET", "/v1/bundles/latest", &[][..])]
        {
            for attempt in 1..=5 {
                use tokio::io::AsyncWriteExt;

                let mut stream = send_head(addr, method, path, Some("tok-alice"), body.len()).await;
                stream.write_all(body).await.unwrap();
                let head = response_head(&mut stream).await;

                if attempt <= 4 {
                    assert!(
                        head.starts_with("http/1.1 503 "),
                        "{method} {path}, request {attempt}: {head}"
                    );
                    assert!(
                        head.contains("\r\nretry-after: "),
                        "{method} {path}, request {attempt}: {head}"
                    );
                } else {
                    assert!(
                        head.starts_with("http/1.1 429 "),
                        "{method} {path}, request {attempt}: {head}"
                    );
                }
            }
        }
    }

    const REMOTE_PROTOCOL: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/format/REMOTE_PROTOCOL.md");

    /// The rows of the table between `<!-- {name}:start -->` and `<!-- {name}:end -->`, each a list
    /// of its cells with the code quotes taken off. Panics when a marker is missing or a row does
    /// not have `columns` cells, so a damaged table is never read as a shorter one.
    fn delimited_rows(document: &str, name: &str, columns: usize) -> Vec<Vec<String>> {
        let start = format!("<!-- {name}:start -->");
        let end = format!("<!-- {name}:end -->");
        let begin =
            document.find(&start).unwrap_or_else(|| panic!("REMOTE_PROTOCOL.md has no {start}"));
        let body = &document[begin + start.len()..];
        let body =
            &body[..body.find(&end).unwrap_or_else(|| panic!("REMOTE_PROTOCOL.md has no {end}"))];

        body.lines()
            .filter(|line| line.starts_with('|'))
            .skip(2)
            .map(|line| {
                let cells: Vec<String> = line
                    .trim()
                    .trim_matches('|')
                    .split('|')
                    .map(|cell| cell.trim().trim_matches('`').to_string())
                    .collect();
                assert_eq!(
                    cells.len(),
                    columns,
                    "a {name} row with the wrong number of cells: {line}"
                );
                cells
            })
            .collect()
    }

    /// Reverts: a route added to `ROUTES` and not to the table, a table row with no route, or an
    /// entry whose access the table states the other way. Each is its own assertion.
    #[test]
    fn the_route_table_is_the_route_list() {
        let document = std::fs::read_to_string(REMOTE_PROTOCOL).unwrap();
        let mut table = BTreeMap::new();

        for row in delimited_rows(&document, "routes", 5) {
            let key = (row[0].clone(), row[1].clone(), row[2].clone(), row[3].clone());
            assert!(table.insert(key, row[4].clone()).is_none(), "a route listed twice: {row:?}");
        }

        let mut list = BTreeMap::new();

        for entry in ROUTES {
            let key = (
                verb_name(entry.verb).to_string(),
                entry.path.to_string(),
                mount_name(entry.mount).to_string(),
                modes_name(entry.modes).to_string(),
            );
            assert!(
                list.insert(key, access_name(entry.access).to_string()).is_none(),
                "ROUTES holds {} {} twice",
                verb_name(entry.verb),
                entry.path
            );
        }

        assert!(table.len() > 10 && list.len() > 10, "a table or list read as nearly empty");

        let unlisted: Vec<_> = list.keys().filter(|key| !table.contains_key(*key)).collect();
        assert!(unlisted.is_empty(), "routes the REMOTE_PROTOCOL.md table lacks: {unlisted:?}");

        let unregistered: Vec<_> = table.keys().filter(|key| !list.contains_key(*key)).collect();
        assert!(unregistered.is_empty(), "table rows no route registers: {unregistered:?}");

        let disagreeing: Vec<_> = list
            .iter()
            .filter(|(key, access)| table.get(*key) != Some(*access))
            .map(|(key, access)| (key, access, &table[key]))
            .collect();
        assert!(
            disagreeing.is_empty(),
            "routes whose access the table states differently \
            (route, list, table): {disagreeing:?}"
        );
    }

    /// Reverts: either prefix changed in the source and not in the mounts table, or the other way.
    #[test]
    fn the_mount_table_is_the_protocol_prefixes() {
        let document = std::fs::read_to_string(REMOTE_PROTOCOL).unwrap();
        let rows: BTreeSet<Vec<String>> =
            delimited_rows(&document, "mounts", 3).into_iter().collect();
        let expected: BTreeSet<Vec<String>> = [
            ["protocol", "single", SINGLE_PROTOCOL_PREFIX],
            ["protocol", "multi", MULTI_PROTOCOL_PREFIX],
        ]
        .iter()
        .map(|row| row.iter().map(|cell| cell.to_string()).collect())
        .collect();

        assert_eq!(rows, expected);
    }

    /// The axum version the registration method list below was read from: `Router`'s methods that
    /// register a route, a service, a nested router or a fallback, or reset one.
    const AXUM_VERSION_READ: &str = "0.8.9";
    const REGISTRATION_METHODS: &[&str] = &[
        "route",
        "route_service",
        "nest",
        "nest_service",
        "merge",
        "fallback",
        "fallback_service",
        "method_not_allowed_fallback",
        "reset_fallback",
    ];

    /// Every call of a registration method in non-test source, named by the function it is in. A
    /// call inside a `for` loop names the loop's iterable too (`route over ROUTES.iter.filter`), so
    /// the one allowed call is pinned to the list it reads, not only to where it sits. A macro's
    /// tokens are opaque to syn, so a registration method's name anywhere in a macro counts as a
    /// call, and so do `include!` and `#[path]`, which compile source this scan does not read.
    #[derive(Default)]
    struct Registrations {
        within: Vec<String>,
        iterables: Vec<String>,
        found: Vec<(String, String)>,
    }

    /// An expression as its chain of names: `ROUTES.iter.filter` for a method chain, `entry.path`
    /// for a field; `<expr>` for anything that is not a chain of calls and fields on a bare name.
    fn expression_shape(expression: &syn::Expr) -> String {
        match expression {
            syn::Expr::MethodCall(call) => {
                format!("{}.{}", expression_shape(&call.receiver), call.method)
            }
            syn::Expr::Field(field) => match &field.member {
                syn::Member::Named(name) => format!("{}.{name}", expression_shape(&field.base)),
                syn::Member::Unnamed(_) => "<expr>".to_string(),
            },
            syn::Expr::Path(path) if path.qself.is_none() && path.path.segments.len() == 1 => {
                path.path.segments[0].ident.to_string()
            }
            _ => "<expr>".to_string(),
        }
    }

    /// Every identifier in a token stream, groups included; literals and punctuation are not words.
    fn identifiers(buffer: syn::buffer::TokenBuffer) -> Vec<String> {
        fn walk(mut cursor: syn::buffer::Cursor, words: &mut Vec<String>) {
            while !cursor.eof() {
                if let Some((ident, next)) = cursor.ident() {
                    words.push(ident.to_string());
                    cursor = next;
                } else if let Some((inside, _, _, next)) = cursor.any_group() {
                    walk(inside, words);
                    cursor = next;
                } else if let Some((_, next)) = cursor.token_tree() {
                    cursor = next;
                } else {
                    break;
                }
            }
        }

        let mut words = Vec::new();
        walk(buffer.begin(), &mut words);
        words
    }

    fn is_test_only(attributes: &[syn::Attribute]) -> bool {
        attributes.iter().any(|attribute| {
            attribute.path().is_ident("cfg")
                && attribute
                    .parse_args::<syn::Meta>()
                    .is_ok_and(|meta| meta.path().is_ident("test"))
        })
    }

    impl Registrations {
        /// A registration call inside a `for` loop also names its arguments, so the call is pinned
        /// to what it registers as well as to the list it walks.
        fn note_call(&mut self, method: &syn::Ident, arguments: &[&syn::Expr]) {
            let method = method.to_string();

            if self.iterables.is_empty() || !REGISTRATION_METHODS.contains(&method.as_str()) {
                self.note(&method);
            } else {
                let arguments: Vec<String> =
                    arguments.iter().map(|argument| expression_shape(argument)).collect();
                self.record(format!("{method}({})", arguments.join(", ")));
            }
        }

        fn note(&mut self, method: &str) {
            if REGISTRATION_METHODS.contains(&method) {
                self.record(method.to_string());
            }
        }

        fn record(&mut self, what: String) {
            let within = self.within.last().cloned().unwrap_or_else(|| "<item>".to_string());
            let what = match self.iterables.last() {
                Some(iterable) => format!("{what} over {iterable}"),
                None => what,
            };
            self.found.push((within, what));
        }
    }

    impl<'ast> syn::visit::Visit<'ast> for Registrations {
        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            if !is_test_only(&item.attrs) {
                if item.attrs.iter().any(|attribute| attribute.path().is_ident("path")
                    || attribute.path().is_ident("cfg_attr") && matches!(&attribute.meta,
                        syn::Meta::List(list) if identifiers(syn::buffer::TokenBuffer::new2(list.tokens.clone())).iter().any(|word| word == "path")))
                {
                    self.record("#[path]".to_string());
                }
                syn::visit::visit_item_mod(self, item);
            }
        }

        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            if !is_test_only(&item.attrs) {
                syn::visit::visit_item_impl(self, item);
            }
        }

        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            if !is_test_only(&item.attrs) {
                self.within.push(item.sig.ident.to_string());
                syn::visit::visit_item_fn(self, item);
                self.within.pop();
            }
        }

        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            if !is_test_only(&item.attrs) {
                self.within.push(item.sig.ident.to_string());
                syn::visit::visit_impl_item_fn(self, item);
                self.within.pop();
            }
        }

        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            self.note_call(&call.method, &call.args.iter().collect::<Vec<_>>());
            syn::visit::visit_expr_method_call(self, call);
        }

        /// `use std::include as inc;` would hide an `inc!` from the `include` check.
        fn visit_use_rename(&mut self, rename: &'ast syn::UseRename) {
            if rename.ident == "include" {
                self.record("use include as".to_string());
            }
            syn::visit::visit_use_rename(self, rename);
        }

        /// `Router::route(router, …)`, `<Router>::route(router, …)`, or the method taken as a value.
        fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
            if path.qself.is_some() || path.path.segments.len() > 1 {
                self.note(&path.path.segments.last().unwrap().ident.to_string());
            }
            syn::visit::visit_expr_path(self, path);
        }

        fn visit_expr_for_loop(&mut self, looped: &'ast syn::ExprForLoop) {
            self.visit_expr(&looped.expr);
            self.iterables.push(expression_shape(&looped.expr));
            self.visit_pat(&looped.pat);
            self.visit_block(&looped.body);
            self.iterables.pop();
        }

        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            let words = identifiers(syn::buffer::TokenBuffer::new2(mac.tokens.clone()));

            // An `include!` written inside another macro's tokens, such as a `macro_rules!` body.
            if mac.path.segments.last().is_some_and(|segment| segment.ident == "include")
                || words.iter().any(|word| word == "include")
            {
                self.record("include!".to_string());
            }
            for word in words {
                self.note(&word);
            }
            syn::visit::visit_macro(self, mac);
        }
    }

    fn registrations_in(source: &str) -> Vec<(String, String)> {
        let file = syn::parse_file(source).unwrap();
        let mut registrations = Registrations::default();
        syn::visit::Visit::visit_file(&mut registrations, &file);
        registrations.found
    }

    /// The scan itself: each way a route can be registered is found, and test code is not.
    #[test]
    fn the_registration_scan_finds_every_form() {
        let source = r#"
            fn inline(router: Router) -> Router { router.route("/a", get(a)).merge(other()) }
            fn by_path(router: Router) -> Router { Router::fallback(router, f) }
            fn by_qself(router: Router) -> Router { <Router>::method_not_allowed_fallback(router, f) }
            impl Server { fn method(self) -> Router { self.router.nest_service("/b", s) } }
            fn looped(mut router: Router) -> Router {
                for entry in ROUTES.iter().chain(EXTRA) { router = router.route(entry.path, h()); }
                router
            }
            fn in_macro(router: Router) -> Router { wrap!(router.route("/c", get(c))) }
            fn in_message() { tracing::debug!("cannot merge or route {name}", name = "nest"); }
            include!("elsewhere.rs");
            macro_rules! pull { ($file:literal) => { include!($file) } }
            use std::include as inc;
            #[path = "elsewhere.rs"]
            mod elsewhere;
            #[cfg_attr(unix, path = "elsewhere.rs")]
            mod conditional;
            #[cfg(test)]
            mod tests { fn hook() -> Router { Router::new().route("/hook", post(h)) } }
        "#;

        let found = registrations_in(source);

        assert_eq!(
            found,
            [
                ("inline", "merge"),
                ("inline", "route"),
                ("by_path", "fallback"),
                ("by_qself", "method_not_allowed_fallback"),
                ("method", "nest_service"),
                ("looped", "route(entry.path, <expr>) over ROUTES.iter.chain"),
                ("in_macro", "route"),
                ("<item>", "include!"),
                ("<item>", "include!"),
                ("<item>", "use include as"),
                ("<item>", "#[path]"),
                ("<item>", "#[path]"),
            ]
            .map(|(within, what)| (within.to_string(), what.to_string()))
        );
    }

    /// Reverts: any route, service, nested router or fallback registered anywhere in the crate's
    /// non-test source other than `register`'s one call and `router`'s two nests. Nothing can list
    /// what a built axum router holds, so a registration outside `ROUTES` is found here or nowhere.
    #[test]
    fn routes_are_registered_only_from_the_route_list() {
        let source_root = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
        let mut pending = vec![PathBuf::from(source_root)];
        let mut found = Vec::new();
        let mut files = 0;

        while let Some(path) = pending.pop() {
            if path.is_dir() {
                pending
                    .extend(std::fs::read_dir(&path).unwrap().map(|entry| entry.unwrap().path()));
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                files += 1;
                let source = std::fs::read_to_string(&path).unwrap();

                for (within, method) in registrations_in(&source) {
                    found.push((
                        path.file_name().unwrap().to_string_lossy().into_owned(),
                        within,
                        method,
                    ));
                }
            }
        }

        assert!(files >= 2, "the scan read {files} source files");

        found.sort();
        let expected = [
            ("server.rs", "register", "route(entry.path, answer) over ROUTES.iter.filter"),
            ("server.rs", "router", "nest"),
            ("server.rs", "router", "nest"),
        ]
        .map(|(file, within, method)| (file.to_string(), within.to_string(), method.to_string()));

        assert_eq!(found, expected, "a route registered outside ROUTES");
    }

    /// Reverts: a Cargo.lock that moves axum without re-reading `REGISTRATION_METHODS` from the new
    /// version's `Router`.
    #[test]
    fn the_registration_methods_were_read_from_the_pinned_axum() {
        let lock =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"))
                .unwrap();
        let versions: Vec<&str> = lock
            .split("[[package]]")
            .filter(|package| package.lines().any(|line| line.trim() == "name = \"axum\""))
            .filter_map(|package| {
                package.lines().find_map(|line| line.trim().strip_prefix("version = "))
            })
            .map(|version| version.trim_matches('"'))
            .collect();

        assert_eq!(
            versions,
            [AXUM_VERSION_READ],
            "Cargo.lock pins another axum: re-read the methods \
            its Router registers through, update REGISTRATION_METHODS, then AXUM_VERSION_READ"
        );
    }

    /// Reverts: an entry whose handler answers more than its own method, such as a chained
    /// `get(a).put(b)` or an `any`. The answer to a method no entry lists is a 405 whose `Allow`
    /// names exactly the methods `ROUTES` holds on that path, `GET` bringing `HEAD`.
    #[tokio::test]
    async fn every_path_answers_exactly_its_listed_methods() {
        let single = scratch_dir("allow-single");
        let multi = scratch_dir("allow-multi");
        let cases = [
            (token_state(ServeMode::Single(Arc::new(WarehouseHandle::new(single)))), false),
            (token_state(ServeMode::Multi { base: multi }), true),
        ];
        let client = reqwest::Client::new();
        let unlisted = reqwest::Method::from_bytes(b"PROOFLOAD").unwrap();
        let mut asked = 0;

        for (state, is_multi) in cases {
            let addr = serve_router(state, 1 << 20).await;
            let mut listed: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();

            for (entry, path) in registered_routes(is_multi) {
                let methods = listed.entry(path).or_default();
                methods.insert(verb_name(entry.verb));

                if entry.verb == Verb::Get {
                    methods.insert("HEAD");
                }
            }

            for (path, methods) in listed {
                let response = client
                    .request(unlisted.clone(), format!("http://{addr}{path}"))
                    .send()
                    .await
                    .unwrap();
                let allow: BTreeSet<String> = response
                    .headers()
                    .get("allow")
                    .map(|value| {
                        value.to_str().unwrap().split(',').map(|m| m.trim().to_string()).collect()
                    })
                    .unwrap_or_default();
                let methods: BTreeSet<String> = methods.into_iter().map(str::to_string).collect();

                assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
                assert_eq!(allow, methods, "{path} answers other methods than ROUTES lists");
                asked += 1;
            }
        }

        assert!(asked > 20, "only {asked} paths asked");
    }

    /// Reverts: `register` registering an entry outside its mount or serving mode, such as a filter
    /// that drops `entry.modes.includes(multi)` (multi-only routes served by a single server) or
    /// `entry.mount == mount` (the protocol served at the root, `/healthz` under the prefix). Every
    /// listed path, asked with its own method at each place the list does not register it, is a 404.
    #[tokio::test]
    async fn no_path_answers_where_the_list_does_not_register_it() {
        let single = scratch_dir("absent-single");
        let multi = scratch_dir("absent-multi");
        let cases = [
            (token_state(ServeMode::Single(Arc::new(WarehouseHandle::new(single)))), false),
            (token_state(ServeMode::Multi { base: multi }), true),
        ];
        let client = reqwest::Client::new();
        let mut asked = 0;

        for (state, is_multi) in cases {
            let addr = serve_router(state, 1 << 20).await;
            let registered: BTreeSet<String> =
                registered_routes(is_multi).into_iter().map(|(_, path)| path).collect();

            for entry in ROUTES {
                let path = concrete_path(entry.path);

                for place in
                    [path.clone(), format!("/v1{path}"), format!("/warehouses/w1/v1{path}")]
                {
                    if registered.contains(&place) {
                        continue;
                    }
                    let method =
                        reqwest::Method::from_bytes(verb_name(entry.verb).as_bytes()).unwrap();
                    let response = client
                        .request(method, format!("http://{addr}{place}"))
                        .send()
                        .await
                        .unwrap();

                    assert_eq!(
                        response.status(),
                        StatusCode::NOT_FOUND,
                        "{} {place} answers in {} mode",
                        verb_name(entry.verb),
                        if is_multi { "multi" } else { "single" }
                    );
                    asked += 1;
                }
            }
        }

        assert!(asked > 40, "only {asked} places asked");
    }

    /// The other half of the same layer: the right caller gets through, and the server does wait
    /// for that caller's body. Without this, a server refusing everything would pass the test
    /// above. Reverts: a layer that drops the principal — the handler's extractor then refuses.
    #[tokio::test]
    async fn an_admitted_upload_is_read_in_full_and_stored() {
        use tokio::io::AsyncWriteExt;

        let root = scratch_dir("auth-layer-admitted");
        let _scope = StorageRootScope::enter(&root);
        let addr = serve_router(
            token_state(ServeMode::Single(Arc::new(WarehouseHandle::new(root)))),
            1 << 20,
        )
        .await;

        let bytes: &[u8] =
            &object_utils::blob_bytes(b"an object the admitted caller uploads in two writes");
        let hash = object_utils::hash_object_bytes(bytes);
        let path = format!("/v1/objects/{hash}");

        let mut stream = send_head(addr, "PUT", &path, Some("the-token"), bytes.len()).await;
        stream.write_all(&bytes[..10]).await.unwrap();
        stream.flush().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        stream.write_all(&bytes[10..]).await.unwrap();

        let status = status_line(&mut stream).await;
        assert!(status.contains(" 201 "), "{status}");
        assert!(file_utils::does_object_exist(&hash).unwrap());
    }

    /// The body cap still applies to admitted callers. Reverts: `body_limit` dropped from the stack.
    #[tokio::test]
    async fn an_admitted_upload_over_the_cap_is_refused() {
        use tokio::io::AsyncWriteExt;

        let root = scratch_dir("auth-layer-cap");
        let _scope = StorageRootScope::enter(&root);
        let addr = serve_router(
            token_state(ServeMode::Single(Arc::new(WarehouseHandle::new(root)))),
            1024,
        )
        .await;

        let hash = object_utils::hash_object_bytes(b"whatever");
        let mut stream =
            send_head(addr, "PUT", &format!("/v1/objects/{hash}"), Some("the-token"), 4096).await;
        stream.write_all(&[0u8; 4096]).await.unwrap();
        let status = status_line(&mut stream).await;

        assert!(status.contains(" 413 "), "{status}");
    }

    /// A client mid-upload must still be told why, not see a dead connection: the refusal arrives
    /// while it is writing a body the server will not keep. Reverts: the discard removed — the
    /// client's write can then break before it reads the 401; that is a race, so this may stay green.
    #[tokio::test]
    async fn a_client_uploading_with_a_bad_token_reads_the_refusal() {
        let root = scratch_dir("auth-layer-client");
        let addr = serve_router(
            token_state(ServeMode::Single(Arc::new(WarehouseHandle::new(root)))),
            64 << 20,
        )
        .await;
        let client = reqwest::Client::new();

        for _ in 0..20 {
            let response = client
                .put(format!("http://{addr}/v1/objects/abc"))
                .bearer_auth("not-the-token")
                .body(vec![0u8; 32 << 20])
                .send()
                .await
                .expect("the refusal must reach the client as a response, not a transport error");

            assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
        }
    }

    /// A refused caller who never sends the body it announced does not keep the connection.
    /// Reverts: the discard's time bound — the connection then stays open and this times out.
    #[tokio::test]
    async fn a_refused_connection_owing_its_body_is_closed() {
        use tokio::io::AsyncReadExt;

        let root = scratch_dir("auth-layer-close");
        let addr = serve_router(
            token_state(ServeMode::Single(Arc::new(WarehouseHandle::new(root)))),
            1 << 20,
        )
        .await;

        let mut stream = send_head(addr, "PUT", "/v1/objects/abc", None, 1 << 19).await;
        assert!(status_line(&mut stream).await.contains(" 401 "));

        let mut rest = Vec::new();
        let closed =
            tokio::time::timeout(REFUSED_BODY_DISCARD_TIME * 3, stream.read_to_end(&mut rest))
                .await;

        assert!(closed.is_ok(), "the connection outlived the discard's time bound");
    }

    /// A refused body is read past the socket's buffers, and the connection closes before an
    /// oversized one ends, by whichever bound comes first. Reverts: the discard removed — writes
    /// fail almost at once, under the lower limit; both bounds removed — every write succeeds.
    #[tokio::test]
    async fn a_refused_body_is_read_and_then_cut_off() {
        use tokio::io::AsyncWriteExt;

        const CHUNK: usize = 1 << 20;
        const ANNOUNCED: usize = 512 * CHUNK;

        let root = scratch_dir("auth-layer-cutoff");
        let addr = serve_router(
            token_state(ServeMode::Single(Arc::new(WarehouseHandle::new(root)))),
            1 << 20,
        )
        .await;

        let mut stream = send_head(addr, "PUT", "/v1/objects/abc", None, ANNOUNCED).await;
        assert!(status_line(&mut stream).await.contains(" 401 "));

        let chunk = vec![0u8; CHUNK];
        let mut written = 0;

        let cut_off = tokio::time::timeout(REFUSED_BODY_DISCARD_TIME * 6, async {
            while written < ANNOUNCED {
                if stream.write_all(&chunk).await.is_err() {
                    return true;
                }

                written += CHUNK;
            }

            false
        })
        .await;

        assert_eq!(cut_off, Ok(true), "wrote {written} bytes");
        assert!(
            written > 16 * CHUNK,
            "only {written} bytes were read before the connection closed"
        );
    }

    /// The byte bound stops a body that never ends. Reverts: the bound removed — this times out.
    #[tokio::test]
    async fn the_discard_stops_at_its_byte_bound() {
        let endless = tokio_stream::iter(std::iter::repeat_with(|| {
            Ok::<_, std::io::Error>(Bytes::from_static(b"0123456789"))
        }));
        let discard = discard_refused_body(
            Body::from_stream(endless),
            std::time::Duration::from_secs(3600),
            1000,
        );

        tokio::time::timeout(std::time::Duration::from_secs(10), discard)
            .await
            .expect("the discard must stop at its byte bound");
    }

    #[tokio::test]
    async fn healthz_stays_open() {
        let root = scratch_dir("auth-layer-healthz");
        let addr = serve_router(
            token_state(ServeMode::Single(Arc::new(WarehouseHandle::new(root)))),
            1024,
        )
        .await;

        let mut stream = send_head(addr, "GET", "/healthz", None, 0).await;
        let status = status_line(&mut stream).await;

        assert!(status.contains(" 200 "), "{status}");
    }

    // ---------------------------------------------------------------------------------
    // A storage task that panics
    // ---------------------------------------------------------------------------------

    /// The JoinError of a blocking task that panicked with `message`.
    async fn panicked_task(message: &'static str) -> tokio::task::JoinError {
        tokio::task::spawn_blocking::<_, ()>(move || panic!("{}", message))
            .await
            .expect_err("the task panicked")
    }

    /// Asked to, a storage task's panic is raised again with its own payload; not asked to, it is
    /// handed back as the error the caller reports. A task that was cancelled has no panic to raise,
    /// so it is handed back either way.
    ///
    /// Revert: drop the `reraise` test → the reported arm raises; drop the `is_panic` test → the
    /// cancelled task raises tokio's own panic instead of coming back.
    #[tokio::test]
    async fn a_storage_task_panic_is_raised_again_only_when_asked() {
        let reported =
            reraise_storage_panic_when(panicked_task("planted storage panic").await, false);
        assert!(reported.is_panic(), "{reported}");

        let error = panicked_task("planted storage panic").await;
        let raised = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            reraise_storage_panic_when(error, true)
        }))
        .expect_err("the panic is raised again");
        assert_eq!(
            raised.downcast_ref::<String>().map(String::as_str),
            Some("planted storage panic")
        );

        let cancelled = tokio::spawn(std::future::pending::<()>());
        cancelled.abort();
        let cancelled = cancelled.await.expect_err("the task was cancelled");
        let handed_back = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            reraise_storage_panic_when(cancelled, true)
        }))
        .expect("a cancelled task raises nothing");
        assert!(handed_back.is_cancelled(), "{handed_back}");
    }

    /// A Heavy permit of a cap of one, for driving [`HeavyPermit::run`] directly.
    async fn lone_heavy_permit() -> HeavyPermit {
        HeavyPermit {
            _held: Arc::new(tokio::sync::Semaphore::new(1)).acquire_owned().await.unwrap(),
        }
    }

    /// Heavy work whose task panics with a literal message.
    async fn planted_heavy_panic() -> Result<(), HandlerError> {
        panic!("planted heavy panic")
    }

    /// What a Heavy permit's task answers is the request's answer: work that finished, with what
    /// it returned; a panic, asked to, raised again on the awaiting task with its own payload, and
    /// not asked to, an internal error that starts with what the caller named. This is each Heavy
    /// handler's last arm, `delete_ref`'s included.
    ///
    /// Revert: never raise (`reraise_storage_panic_when(error, false)` in `run_when`) → the raised
    /// arm returns an error → "the panic is raised again" fails; always raise → the reported arm
    /// panics; format a fixed label for `failed`, or leave the task's error out → the message
    /// assertion fails; a debug build's `run` passing `false` → "a debug build's run raises the
    /// panic" fails. That a release build's `run` passes `false` is the cfg gate's, read in review:
    /// the suites run debug builds only.
    #[tokio::test]
    async fn a_heavy_permits_task_panic_is_raised_on_the_request_only_when_asked() {
        let finished = lone_heavy_permit()
            .await
            .run_when("A planted Heavy request failed", async { Ok::<_, HandlerError>(7) }, true)
            .await;
        assert_eq!(finished, Ok(7));

        let (status, message) = lone_heavy_permit()
            .await
            .run_when("A planted Heavy request failed", planted_heavy_panic(), false)
            .await
            .expect_err("the panic is an error");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            message.starts_with("A planted Heavy request failed: ")
                && message.contains("planted heavy panic"),
            "{message}"
        );

        let raising = tokio::spawn(lone_heavy_permit().await.run_when(
            "A planted Heavy request failed",
            planted_heavy_panic(),
            true,
        ));
        let raised = raising.await.expect_err("the panic is raised again").into_panic();
        assert_eq!(raised.downcast_ref::<&'static str>().copied(), Some("planted heavy panic"));

        // A debug build's `run` asks to, for any panic of its task, a storage panic or not.
        #[cfg(debug_assertions)]
        {
            let running = tokio::spawn(
                lone_heavy_permit()
                    .await
                    .run("A planted Heavy request failed", planted_heavy_panic()),
            );
            let raised =
                running.await.expect_err("a debug build's run raises the panic").into_panic();
            assert_eq!(raised.downcast_ref::<&'static str>().copied(), Some("planted heavy panic"));
        }
    }

    /// The literal message a storage task's panic was raised with, read through the
    /// [`StoragePanic`] a storage wrapper tags it as, which ends disarmed here; `None` when the
    /// payload is no such panic. A test that catches a storage panic itself, with no request
    /// boundary ([`storage_panic_boundary`]) to end it, ends it through this: dropped armed, it
    /// aborts the test binary.
    #[cfg(debug_assertions)]
    fn storage_panic_literal(raised: PanicPayload) -> Option<&'static str> {
        let mut tagged = raised.downcast::<StoragePanic>().ok()?;

        tagged.0.take()?.downcast_ref::<&'static str>().copied()
    }

    /// In a debug build, a panic in a request's storage work fails the request's own task with the
    /// work's own payload, tagged as a storage panic by either wrapper, so a test driving a handler
    /// fails on it rather than reading an internal-error reply.
    ///
    /// Revert: report every storage panic (`reraise_storage_panic_when(error, false)`) → the call
    /// returns an internal error → "the storage panic is raised again" fails; raise a new panic
    /// naming the JoinError instead of resuming → the payload is a `String` → the payload
    /// assertion fails; run either wrapper's work untagged (`work()` for `tag_storage_panic(work)`)
    /// → that payload is no `StoragePanic` → its payload assertion fails.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_debug_build_raises_a_storage_panic_on_the_requests_task() {
        let unscoped = tokio::spawn(request_blocking_unscoped(|| -> Result<(), HandlerError> {
            panic!("planted storage panic")
        }));
        let raised = unscoped.await.expect_err("the unscoped storage panic is raised again");
        assert_eq!(storage_panic_literal(raised.into_panic()), Some("planted storage panic"));

        let root = scratch_dir("storage-panic-scoped");
        let warehouse = Arc::new(WarehouseHandle::new(root.clone()));
        let scoped = tokio::spawn(request_blocking(warehouse, || -> Result<(), HandlerError> {
            panic!("planted storage panic")
        }));
        let raised = scoped.await.expect_err("the scoped storage panic is raised again");
        assert_eq!(storage_panic_literal(raised.into_panic()), Some("planted storage panic"));

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// Work no request awaits gets a storage panic back as an internal error in every build, so its
    /// caller logs it and keeps its own state straight; the error names the panic's message, as a
    /// failed redaction apply's does.
    ///
    /// Revert: raise it again in `blocking` (`Err(reported_request_failure(error))`) → the awaiting
    /// task panics → "a background caller gets an error back" fails; format the JoinError alone
    /// (`(None, Some(message))` arm dropped from `storage_task_failed`) → a tagged panic's message
    /// is not named → both message assertions fail.
    #[tokio::test]
    async fn work_no_request_awaits_gets_a_storage_panic_back_as_an_error() {
        let root = scratch_dir("storage-panic-background");
        let warehouse = Arc::new(WarehouseHandle::new(root.clone()));
        let background =
            tokio::spawn(blocking(Arc::clone(&warehouse), || -> Result<(), HandlerError> {
                panic!("planted storage panic")
            }));
        let (status, message) = background
            .await
            .expect("a background caller gets an error back")
            .expect_err("the panic is an error");

        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            message.starts_with("A storage task failed: ")
                && message.contains("planted storage panic"),
            "{message}"
        );

        let _seam = arm_write_seam(&root, APPLY_SEAM, || panic!("planted storage panic"));
        let (applied, apply, failed) = apply_discharging(&warehouse).await;
        drop(failed.0.map(disarm_storage_panic));
        let message = apply.expect_err("the apply failed");

        assert!(!applied);
        assert!(
            message.starts_with("A storage task failed: ")
                && message.contains("planted storage panic"),
            "{message}"
        );

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// What a child process of a test runs, set by [`run_child_test`]: a child test does nothing
    /// without it.
    #[cfg(debug_assertions)]
    const STORAGE_PANIC_CHILD: &str = "FORKLIFT_TEST_STORAGE_PANIC_CHILD";

    /// Run this binary's ignored test `name` of this module in a child process, with output
    /// capture left on, so a line that reaches its stderr was written past the capture. Fails
    /// unless the child started that one test: a filter matching none exits 0.
    #[cfg(debug_assertions)]
    fn run_child_test(name: &str) -> std::process::Output {
        let (_, module) = module_path!().split_once("::").unwrap();

        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([&format!("{module}::{name}"), "--exact", "--ignored", "--test-threads=1"])
            .env(STORAGE_PANIC_CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);

        assert!(stdout.contains("running 1 test\n"), "the child ran {name}: {stdout}");

        child
    }

    /// Whether a child process ended on an abort: on Unix, killed by SIGABRT; on Windows, the
    /// status `std::process::abort`'s fast fail exits with (`STATUS_STACK_BUFFER_OVERRUN`). A panic
    /// (exit 101) or a clean exit is neither.
    #[cfg(debug_assertions)]
    fn aborted(status: &std::process::ExitStatus) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;

            status.signal() == Some(6)
        }

        #[cfg(windows)]
        {
            status.code() == Some(0xC000_0409_u32 as i32)
        }
    }

    /// The line a storage panic dropped armed writes before it aborts.
    #[cfg(debug_assertions)]
    const LOST_STORAGE_PANIC_LINE: &str = "A storage task's panic was dropped, neither raised again nor reported: planted storage panic";

    /// In a debug build, a storage panic a reply swallows ends the process: the shape a name scan
    /// passes, an inner task that raises it again and an outer one that answers its `JoinError`.
    /// The line naming the panic reaches stderr though the child's output is captured.
    ///
    /// Revert: panic in the `StoragePanic` drop in place of the abort → the child exits 101 → "the
    /// child aborted" fails; write the line with `eprintln!` → it is captured → the stderr
    /// assertion fails.
    #[cfg(debug_assertions)]
    #[test]
    fn a_storage_panic_a_reply_swallows_aborts_the_process() {
        let child = run_child_test("child_swallows_a_storage_panic_into_a_reply");
        let stderr = String::from_utf8_lossy(&child.stderr);

        assert!(aborted(&child.status), "the child aborted: {:?}\n{stderr}", child.status);
        assert!(stderr.contains(LOST_STORAGE_PANIC_LINE), "{stderr}");
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    #[ignore = "the child of a_storage_panic_a_reply_swallows_aborts_the_process"]
    async fn child_swallows_a_storage_panic_into_a_reply() {
        if std::env::var_os(STORAGE_PANIC_CHILD).is_none() {
            return;
        }

        let inner = tokio::spawn(request_blocking_unscoped(|| -> Result<(), HandlerError> {
            panic!("planted storage panic")
        }));
        let error = inner.await.expect_err("the storage panic is raised again");
        let (status, _) = internal(format!("A request failed: {}", error));

        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// In a debug build, a storage panic a request served through [`router`] raises ends at the
    /// request's boundary, with no reply and no abort.
    ///
    /// Revert: drop the boundary layer from `router` → the connection task drops it armed → the
    /// child aborts → "the child exited cleanly" fails.
    #[cfg(debug_assertions)]
    #[test]
    fn a_storage_panic_a_request_raises_ends_at_the_requests_boundary() {
        let child = run_child_test("child_serves_a_storage_panic_through_the_router");

        assert!(
            child.status.success(),
            "the child exited cleanly: {:?}\n{}\n{}",
            child.status,
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    #[ignore = "the child of a_storage_panic_a_request_raises_ends_at_the_requests_boundary"]
    async fn child_serves_a_storage_panic_through_the_router() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        if std::env::var_os(STORAGE_PANIC_CHILD).is_none() {
            return;
        }

        let fixture = HeavyFixture::new(HeavyRoute::RefUpdate);
        let heavy = Arc::new(tokio::sync::Semaphore::new(1));
        let state =
            heavy_capped_state(fixture.root.clone(), &heavy, std::time::Duration::from_secs(30));
        let fired = Arc::new(AtomicUsize::new(0));
        let _seam = arm_write_seam(&fixture.root, "pushed/owed", {
            let fired = Arc::clone(&fired);
            move || {
                fired.fetch_add(1, Ordering::SeqCst);
                panic!("planted storage panic")
            }
        });
        let addr = serve_router(state, 1 << 20).await;

        let body = serde_json::to_vec(&RefUpdateRequest {
            old_head: None,
            new_head: fixture.pushed.clone(),
            tombstone: None,
        })
        .unwrap();
        let mut stream = send_head(addr, "POST", "/v1/pallets/pushed", None, body.len()).await;
        stream.write_all(&body).await.unwrap();
        let mut received = Vec::new();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            stream.read_to_end(&mut received),
        )
        .await;

        assert!(read.is_ok(), "the connection was not closed");
        assert_eq!(fired.load(Ordering::SeqCst), 1, "the push reached its planted panic");
        assert!(received.is_empty(), "a reply: {}", String::from_utf8_lossy(&received));

        // An armed drop after the connection closed would abort within this.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }

    /// In a debug build, a redaction run's storage panic, reported where no request awaits it, ends
    /// there with no abort.
    ///
    /// Revert: leave it armed in `reported` (`fn reported(self) {}`, so the payload drops as it
    /// is) → the child aborts → "the child exited cleanly" fails.
    #[cfg(debug_assertions)]
    #[test]
    fn a_redaction_runs_reported_storage_panic_ends_there() {
        let child = run_child_test("child_reports_a_redaction_rounds_storage_panic");

        assert!(
            child.status.success(),
            "the child exited cleanly: {:?}\n{}\n{}",
            child.status,
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    #[ignore = "the child of a_redaction_runs_reported_storage_panic_ends_there"]
    async fn child_reports_a_redaction_rounds_storage_panic() {
        if std::env::var_os(STORAGE_PANIC_CHILD).is_none() {
            return;
        }

        let root = scratch_dir("storage-panic-round");
        let state = Arc::new(single_mode_state(root.clone()));
        let warehouse = resolve_handle(&state, &PathParams::new()).unwrap();
        drop(warehouse.owe_apply());
        assert!(warehouse.apply_owed(), "an apply is owed, so the round runs one");

        let fired = Arc::new(AtomicUsize::new(0));
        let _seam = arm_write_seam(&root, APPLY_SEAM, {
            let fired = Arc::clone(&fired);
            move || {
                fired.fetch_add(1, Ordering::SeqCst);
                panic!("planted storage panic")
            }
        });
        let _ = redaction_round(&state, &warehouse).await;

        assert_eq!(fired.load(Ordering::SeqCst), 1, "the round's apply reached its planted panic");

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// In a debug build, a storage panic a test raises to its top fails it as a panic, with no
    /// abort: dropped outside every runtime, it was not lost.
    ///
    /// Revert: abort whether or not a runtime is current (the `try_current` test dropped) → the
    /// child aborts → "the child failed as a panic" fails.
    #[cfg(debug_assertions)]
    #[test]
    fn a_storage_panic_raised_to_a_tests_top_fails_it_without_an_abort() {
        let child = run_child_test("child_raises_a_storage_panic_to_its_top");
        let stderr = String::from_utf8_lossy(&child.stderr);

        assert_eq!(
            child.status.code(),
            Some(101),
            "the child failed as a panic: {:?}\n{stderr}",
            child.status
        );
        assert!(!stderr.contains(LOST_STORAGE_PANIC_LINE), "{stderr}");
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    #[ignore = "the child of a_storage_panic_raised_to_a_tests_top_fails_it_without_an_abort"]
    async fn child_raises_a_storage_panic_to_its_top() {
        if std::env::var_os(STORAGE_PANIC_CHILD).is_none() {
            return;
        }

        let _ = request_blocking_unscoped(|| -> Result<(), HandlerError> {
            panic!("planted storage panic")
        })
        .await;
    }

    /// Push `pushed` with `seam` armed to panic in its warehouse, and return the request's task's
    /// failure, the warehouse and the state. `observe` runs at the seam, before the panic.
    #[cfg(debug_assertions)]
    async fn push_with_a_planted_panic(
        fixture: &HeavyFixture,
        seam: &str,
        observe: impl Fn(&WarehouseHandle) + Send + 'static,
    ) -> (tokio::task::JoinError, Arc<WarehouseHandle>, Arc<AppState>) {
        let heavy = Arc::new(tokio::sync::Semaphore::new(1));
        let state =
            heavy_capped_state(fixture.root.clone(), &heavy, std::time::Duration::from_secs(30));
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();
        let _seam = arm_write_seam(&fixture.root, seam, {
            let handle = Arc::clone(&handle);
            move || {
                observe(&handle);
                panic!("planted storage panic")
            }
        });

        let push = tokio::spawn({
            let state = Arc::clone(&state);
            let pushed = fixture.pushed.clone();
            async move {
                post_ref_update(
                    State(state),
                    Extension(Principal::Open),
                    Path(ref_update_params("pushed")),
                    Json(RefUpdateRequest { old_head: None, new_head: pushed, tombstone: None }),
                )
                .await
                .into_response()
            }
        });
        let raised = push.await.expect_err("the storage panic is raised again");

        (raised, handle, state)
    }

    /// Wait, up to five seconds, until no redaction run is running for `handle`; a run is marked
    /// running before it is spawned ([`run_redactions`]), so one asked for has started by then.
    async fn redactions_settled(handle: &WarehouseHandle) {
        for _ in 0..500 {
            if !handle.redacting.load(Ordering::SeqCst) {
                return;
            }

            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        panic!("the redaction run did not end");
    }

    /// In a debug build, a storage panic in the redaction apply a landed write's answer waits for
    /// reaches the request's task too; and only once the run that retries the apply is started, so
    /// the warehouse is open to content again once that run ends.
    ///
    /// Revert: hand the apply's task back without raising it (`failed.reported()` in
    /// `after_ref_write`) → the push answers 200 → "the storage panic is raised again" fails; raise
    /// it before `run_redactions` → no run retries the apply → the last assertion fails.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_debug_build_raises_a_writes_apply_panic_once_its_retry_is_started() {
        let fixture = HeavyFixture::new(HeavyRoute::RefUpdate);
        let closed_at_the_panic = Arc::new(AtomicUsize::new(0));
        let closed = Arc::clone(&closed_at_the_panic);
        let (raised, handle, state) =
            push_with_a_planted_panic(&fixture, APPLY_SEAM, move |handle| {
                closed.store(usize::from(handle.applies_closed()) + 1, Ordering::SeqCst);
            })
            .await;

        assert_eq!(storage_panic_literal(raised.into_panic()), Some("planted storage panic"));
        assert!(fixture.changed(HeavyRoute::RefUpdate), "the push landed before its apply");
        assert_eq!(
            closed_at_the_panic.load(Ordering::SeqCst),
            2,
            "the write's apply was owed when it panicked"
        );
        redactions_settled(&handle).await;
        assert!(
            !handle.applies_closed(),
            "the run started before the panic was raised applied what the write owed"
        );

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&fixture.root);
    }

    /// In a debug build, a Heavy ref write's storage panic reaches the request's own task too, though
    /// the write runs in the permit's task; and only once the apply the write owed is settled, as a
    /// failed write's is, so the warehouse does not stay closed to content.
    ///
    /// Revert: report the permit task's panic (`reraise_storage_panic_when(error, false)` in
    /// [`HeavyPermit::run_when`]) → its armed [`StoragePanic`] is dropped → the test binary aborts,
    /// naming the planted message on stderr; raise it before
    /// `after_failed_ref_write` → the apply stays owed → the last assertion fails.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_debug_build_raises_a_ref_writes_storage_panic_once_its_apply_is_settled() {
        let fixture = HeavyFixture::new(HeavyRoute::RefUpdate);
        let closed_at_the_panic = Arc::new(AtomicUsize::new(0));
        let closed = Arc::clone(&closed_at_the_panic);
        let (raised, handle, state) =
            push_with_a_planted_panic(&fixture, "pushed/owed", move |handle| {
                closed.store(usize::from(handle.applies_closed()) + 1, Ordering::SeqCst);
            })
            .await;

        assert_eq!(storage_panic_literal(raised.into_panic()), Some("planted storage panic"));
        assert!(!fixture.changed(HeavyRoute::RefUpdate), "the push did not land");
        assert_eq!(
            closed_at_the_panic.load(Ordering::SeqCst),
            2,
            "the write owed its apply when it panicked"
        );
        assert!(
            !handle.applies_closed(),
            "the apply the write owed was settled before the panic was raised"
        );

        redactions_settled(&handle).await;
        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&fixture.root);
    }

    // ---------------------------------------------------------------------------------
    // check_auth
    // ---------------------------------------------------------------------------------

    #[tokio::test]
    async fn no_auth_configured_and_explicitly_open_is_fully_open() {
        let state = AppState { open: true, ..single_mode_state(PathBuf::from("/unused")) };
        let principal = check_auth(&state, &HeaderMap::new()).await.unwrap();
        assert!(principal == Principal::Open);
    }

    /// The fail-open finding this fix closes: an empty auth config (no token, no operator
    /// tokens, no authentication hook) must never be silently read as "serve openly" — that is
    /// exactly the state a present-but-wrong-typed config value (`token = 12345`) or a mistyped
    /// hook key used to collapse into via `parse_config`'s old lenient `.and_then(as_str)`
    /// readers. `check_auth` itself must refuse a request in this state unless `open` is
    /// explicitly `true`; `serve`'s startup check (this module, above) is the belt to this
    /// braces — it refuses to construct a server in this configuration at all.
    #[tokio::test]
    async fn no_auth_configured_and_not_open_is_unauthorized() {
        let state = AppState { open: false, ..single_mode_state(PathBuf::from("/unused")) };
        let error = check_auth(&state, &HeaderMap::new()).await.err().unwrap();
        assert_eq!(error.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn the_static_token_authenticates_as_static() {
        let state = AppState {
            credentials: credentials(Some("secret"), &[]),
            ..single_mode_state(PathBuf::from("/unused"))
        };
        let principal = check_auth(&state, &headers_with_bearer("secret")).await.unwrap();
        assert!(principal == Principal::Static);
    }

    /// Pins the equality semantics the constant-time compare must preserve: a same-length
    /// near-miss still refuses. This is the regression test for the review finding that the
    /// static-token compare was a naive (timing-leaky) `==`; a constant-time comparator that
    /// were subtly wrong (e.g. always agreeing once lengths match) would slip through every
    /// other test here, since they all use tokens of different lengths.
    #[tokio::test]
    async fn an_equal_length_near_miss_token_is_unauthorized() {
        let state = AppState {
            credentials: credentials(Some("secret"), &[]),
            ..single_mode_state(PathBuf::from("/unused"))
        };
        let error = check_auth(&state, &headers_with_bearer("secrft")).await.err().unwrap();
        assert_eq!(error.0, StatusCode::UNAUTHORIZED);
    }

    /// A blank bearer (empty, or whitespace-only: the h2c/HPACK case, where no transport trims
    /// it first) is refused locally and never put to the authentication hook. The hook here is
    /// a port this test bound and released, so nothing answers it, and a blank bearer that
    /// reached it would read `503`, not `401`; a real unknown token is the positive control that
    /// the hook is asked at all.
    #[tokio::test]
    async fn a_blank_bearer_is_unauthorized_and_never_reaches_the_authentication_hook() {
        let released = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let state = AppState {
            credentials: credentials(Some("secret"), &[]),
            authentication_hook: Some(HookEndpoint {
                url: format!("http://{}/", released),
                secret: "s".to_string(),
            }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        for blank in ["", "   "] {
            let error = check_auth(&state, &headers_with_bearer(blank)).await.err().unwrap();
            assert_eq!(error.0, StatusCode::UNAUTHORIZED, "{:?}", blank);
        }

        let asked = check_auth(&state, &headers_with_bearer("unknown")).await.err().unwrap();
        assert_eq!(asked.0, StatusCode::SERVICE_UNAVAILABLE, "an unknown token is put to the hook");
    }

    #[tokio::test]
    async fn a_known_operator_token_authenticates_as_that_operator() {
        let state = AppState {
            credentials: credentials(None, &[("tok-bob", "bob")]),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let principal = check_auth(&state, &headers_with_bearer("tok-bob")).await.unwrap();
        assert!(principal == Principal::Operator("bob".to_string()));
    }

    #[tokio::test]
    async fn an_unknown_token_with_no_hook_is_unauthorized() {
        let state = AppState {
            credentials: credentials(Some("secret"), &[]),
            ..single_mode_state(PathBuf::from("/unused"))
        };
        let error = check_auth(&state, &headers_with_bearer("guess")).await.err().unwrap();
        assert_eq!(error.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_missing_authorization_header_is_unauthorized_when_auth_is_configured() {
        let state = AppState {
            credentials: credentials(Some("secret"), &[]),
            ..single_mode_state(PathBuf::from("/unused"))
        };
        let error = check_auth(&state, &HeaderMap::new()).await.err().unwrap();
        assert_eq!(error.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_non_bearer_scheme_is_unauthorized() {
        let state = AppState {
            credentials: credentials(Some("secret"), &[]),
            ..single_mode_state(PathBuf::from("/unused"))
        };
        let error = check_auth(&state, &headers_with_raw("Basic secret")).await.err().unwrap();
        assert_eq!(error.0, StatusCode::UNAUTHORIZED);
    }

    /// RFC 7235 §2.1: `auth-scheme` is case-insensitive, so `bearer`/`BEARER`/mixed-case must
    /// authenticate exactly like `Bearer`. The credential (token) half stays case-sensitive — a
    /// same-length, wrong-case token must still refuse.
    #[tokio::test]
    async fn the_bearer_scheme_is_accepted_case_insensitively_but_the_token_stays_case_sensitive() {
        let state = AppState {
            credentials: credentials(Some("secret"), &[]),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        for scheme in ["bearer", "Bearer", "BEARER", "BeArEr"] {
            let principal = check_auth(&state, &headers_with_raw(&format!("{scheme} secret")))
                .await
                .unwrap_or_else(|_| panic!("scheme {} must authenticate", scheme));
            assert!(principal == Principal::Static);
        }

        let error = check_auth(&state, &headers_with_raw("Bearer SECRET")).await.err().unwrap();
        assert_eq!(error.0, StatusCode::UNAUTHORIZED, "the token's case must still matter");
    }

    #[tokio::test]
    async fn a_hook_answer_authenticates_and_is_cached() {
        let (url, _received, hits) = spawn_hook(StatusCode::OK, r#"{"identifier":"bob"}"#).await;
        let state = AppState {
            authentication_hook: Some(HookEndpoint { url, secret: "s".to_string() }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let first = check_auth(&state, &headers_with_bearer("tok")).await.unwrap();
        assert!(first == Principal::Operator("bob".to_string()));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // A second request with the same token must reuse the cached answer, not
        // re-consult the hook (the whole point of the cache on this hot path).
        let second = check_auth(&state, &headers_with_bearer("tok")).await.unwrap();
        assert!(second == Principal::Operator("bob".to_string()));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_zero_ttl_cache_never_serves_a_stale_answer() {
        let (url, _received, hits) = spawn_hook(StatusCode::OK, r#"{"identifier":"bob"}"#).await;
        let state = AppState {
            authentication_hook: Some(HookEndpoint { url, secret: "s".to_string() }),
            authentication_cache_ttl: std::time::Duration::from_secs(0),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        check_auth(&state, &headers_with_bearer("tok")).await.unwrap();
        check_auth(&state, &headers_with_bearer("tok")).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2, "a zero-second TTL must re-check every time");
    }

    #[tokio::test]
    async fn a_hook_non_success_status_is_unauthorized() {
        let (url, _received, _hits) = spawn_hook(StatusCode::FORBIDDEN, "nope").await;
        let state = AppState {
            authentication_hook: Some(HookEndpoint { url, secret: "s".to_string() }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let error = check_auth(&state, &headers_with_bearer("tok")).await.err().unwrap();
        assert_eq!(error.0, StatusCode::UNAUTHORIZED);
    }

    /// The bound the two never-answering-hook tests arm their client at, in place of
    /// [`HOOK_CLIENT_TIMEOUT`], so neither waits ten seconds.
    const TEST_HOOK_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(1_500);

    /// The client [`build_hook_client`] builds (the one [`serve`] uses) is armed at the production
    /// figure, read off the client itself rather than waited out: the tests that watch a hook time
    /// out arm [`TEST_HOOK_TIMEOUT`] instead, so this is the check on the production figure.
    /// `reqwest`'s `Debug` output names the armed timeout; if a `reqwest` upgrade changes that
    /// format, this fails rather than passing vacuously.
    #[test]
    fn the_hook_client_is_armed_at_the_production_timeout() {
        let client = format!("{:?}", build_hook_client().unwrap());
        assert!(
            client.contains("TotalTimeout: 10s"),
            "the hook client is not armed at 10s: {}",
            client
        );
    }

    #[tokio::test]
    async fn an_unreachable_authentication_hook_fails_closed() {
        let state = AppState {
            authentication_hook: Some(HookEndpoint {
                url: unreachable_url(),
                secret: "s".to_string(),
            }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let error = check_auth(&state, &headers_with_bearer("tok")).await.err().unwrap();
        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// `an_unreachable_authentication_hook_fails_closed` above pins the connection-refused path,
    /// which fails fast regardless of whether `AppState.http` carries any timeout at all. This pins
    /// the response-side wait instead: a hook that accepts the connection and then never answers
    /// must still fail closed when the client's timeout fires, rather than hang. Which figure
    /// production arms is `the_hook_client_is_armed_at_the_production_timeout`'s check, not this
    /// one's.
    ///
    /// The client is armed at [`TEST_HOOK_TIMEOUT`] through [`hook_client_armed_at`], the
    /// construction [`build_hook_client`] uses, so the test waits a second and a half rather than
    /// production's ten; `the_hook_client_is_armed_at_the_production_timeout` checks the
    /// production figure without waiting it out. `lower_bound`/`upper_bound` are literals, not
    /// derived from [`TEST_HOOK_TIMEOUT`], so a mutation to the armed figure moves the real
    /// elapsed time and not the bounds with it. `lower_bound` (1.2s) rejects a client armed at
    /// half the figure (0.75s), and `upper_bound` (5s) leaves 3.5s for a loaded runner's
    /// scheduling while still rejecting production's 10s; a client armed at a multiple of its
    /// figure is the production-timeout test's to catch. `outer_ceiling` (15s) is a backstop past both, so a
    /// genuinely unbounded regression fails this test's own panic (naming the real cause) rather
    /// than hanging the suite.
    #[tokio::test]
    async fn an_authentication_hook_that_never_answers_fails_closed_near_the_hook_timeout() {
        let hook = SilentHook::start();
        let state = AppState {
            authentication_hook: Some(HookEndpoint {
                url: hook.url.clone(),
                secret: "s".to_string(),
            }),
            http: hook_client_armed_at(TEST_HOOK_TIMEOUT).unwrap(),
            ..single_mode_state(PathBuf::from("/unused"))
        };
        let lower_bound = std::time::Duration::from_millis(1_200);
        let upper_bound = std::time::Duration::from_secs(5);
        let outer_ceiling = std::time::Duration::from_secs(15);

        let started = std::time::Instant::now();
        let outcome =
            tokio::time::timeout(outer_ceiling, check_auth(&state, &headers_with_bearer("tok")))
                .await;
        let elapsed = started.elapsed();

        let error = outcome
            .unwrap_or_else(|_| {
                panic!(
                    "check_auth hung past the test's own {:?} outer ceiling against a hook that \
                never answers — AppState.http is not timeout-armed",
                    outer_ceiling
                )
            })
            .expect_err("a hook that never answers must fail closed, not appear to succeed");

        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            elapsed >= lower_bound && elapsed < upper_bound,
            "elapsed {:?} is outside [{:?}, {:?}) — the client that fired was armed with some \
            other bound than the one `hook_client_armed_at` was given (TEST_HOOK_TIMEOUT, 1.5s)",
            elapsed,
            lower_bound,
            upper_bound
        );
    }

    #[tokio::test]
    async fn a_malformed_authentication_hook_answer_fails_closed() {
        let (url, _received, _hits) = spawn_hook(StatusCode::OK, "not json").await;
        let state = AppState {
            authentication_hook: Some(HookEndpoint { url, secret: "s".to_string() }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let error = check_auth(&state, &headers_with_bearer("tok")).await.err().unwrap();
        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// F4 of PR #124 round 2: a well-formed but blank identifier must fail closed exactly like
    /// malformed JSON — `Principal::Operator("")` is not a real identity, and unlike the token
    /// side (fail-closed via an exact, untrimmed byte comparison — see
    /// `an_empty_bearer_credential_never_authenticates_even_against_an_empty_static_token`),
    /// nothing later compares an identifier byte-exactly against a configured value; it is
    /// recorded (`caller`, `operator` in admission/event payloads) as if it were a legitimate
    /// actor.
    #[tokio::test]
    async fn a_hook_answer_with_an_empty_identifier_fails_closed() {
        let (url, _received, _hits) = spawn_hook(StatusCode::OK, r#"{"identifier":""}"#).await;
        let state = AppState {
            authentication_hook: Some(HookEndpoint { url, secret: "s".to_string() }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let error = check_auth(&state, &headers_with_bearer("tok")).await.err().unwrap();
        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// Whitespace-only is exactly as much "not an identity" as empty — this is the whitespace
    /// half the token side never needs (an exact byte comparison already refuses any
    /// whitespace-padded guess).
    #[tokio::test]
    async fn a_hook_answer_with_a_whitespace_only_identifier_fails_closed() {
        let (url, _received, _hits) = spawn_hook(StatusCode::OK, r#"{"identifier":"   "}"#).await;
        let state = AppState {
            authentication_hook: Some(HookEndpoint { url, secret: "s".to_string() }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let error = check_auth(&state, &headers_with_bearer("tok")).await.err().unwrap();
        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// The check must reject only *all-whitespace* identifiers, not merely trim and accept —
    /// an identifier with incidental leading/trailing whitespace around real content is still a
    /// real identity and must authenticate, verbatim (untrimmed): the office lookup matches an
    /// operator's identifier by exact equality against the tracked office roster, so silently
    /// trimming it here would make this check the reason a legitimately-enrolled " bob " never
    /// matches.
    #[tokio::test]
    async fn a_hook_answer_with_incidental_whitespace_around_a_real_identifier_still_authenticates()
    {
        let (url, _received, _hits) = spawn_hook(StatusCode::OK, r#"{"identifier":" bob "}"#).await;
        let state = AppState {
            authentication_hook: Some(HookEndpoint { url, secret: "s".to_string() }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let principal = check_auth(&state, &headers_with_bearer("tok")).await.unwrap();
        assert!(principal == Principal::Operator(" bob ".to_string()));
    }

    // ---------------------------------------------------------------------------------
    // check_admission
    // ---------------------------------------------------------------------------------

    #[tokio::test]
    async fn no_admission_hook_always_admits() {
        let state = single_mode_state(PathBuf::from("/unused"));
        let result = check_admission(
            &state,
            &PathParams::new(),
            &Principal::Operator("bob".to_string()),
            "upload",
            None,
        )
        .await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn the_admission_hook_can_allow() {
        let (url, _received, _hits) = spawn_hook(StatusCode::OK, r#"{"allow":true}"#).await;
        let state = AppState {
            admission_hook: Some(HookEndpoint { url, secret: "s".to_string() }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let result = check_admission(
            &state,
            &PathParams::new(),
            &Principal::Operator("bob".to_string()),
            "upload",
            None,
        )
        .await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn the_admission_hook_denies_with_its_reason() {
        let (url, _received, _hits) =
            spawn_hook(StatusCode::OK, r#"{"allow":false,"reason":"quota exceeded"}"#).await;
        let state = AppState {
            admission_hook: Some(HookEndpoint { url, secret: "s".to_string() }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let error = check_admission(
            &state,
            &PathParams::new(),
            &Principal::Operator("bob".to_string()),
            "upload",
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.0, StatusCode::FORBIDDEN);
        assert_eq!(error.1, "quota exceeded");
    }

    #[tokio::test]
    async fn a_denial_without_a_reason_uses_the_default_message() {
        let (url, _received, _hits) = spawn_hook(StatusCode::OK, r#"{"allow":false}"#).await;
        let state = AppState {
            admission_hook: Some(HookEndpoint { url, secret: "s".to_string() }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let error = check_admission(
            &state,
            &PathParams::new(),
            &Principal::Operator("bob".to_string()),
            "upload",
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.0, StatusCode::FORBIDDEN);
        assert!(error.1.contains("admission policy"), "{}", error.1);
    }

    #[tokio::test]
    async fn an_unreachable_admission_hook_fails_closed() {
        let state = AppState {
            admission_hook: Some(HookEndpoint { url: unreachable_url(), secret: "s".to_string() }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let error = check_admission(
            &state,
            &PathParams::new(),
            &Principal::Operator("bob".to_string()),
            "upload",
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// The admission-hook sibling of
    /// `an_authentication_hook_that_never_answers_fails_closed_near_the_hook_timeout` — same gap,
    /// same fixture, same literal bounds and the same reasoning for why they are literals rather
    /// than derived from [`TEST_HOOK_TIMEOUT`]; see that test's own doc.
    #[tokio::test]
    async fn an_admission_hook_that_never_answers_fails_closed_near_the_hook_timeout() {
        let hook = SilentHook::start();
        let state = AppState {
            admission_hook: Some(HookEndpoint { url: hook.url.clone(), secret: "s".to_string() }),
            http: hook_client_armed_at(TEST_HOOK_TIMEOUT).unwrap(),
            ..single_mode_state(PathBuf::from("/unused"))
        };
        let lower_bound = std::time::Duration::from_millis(1_200);
        let upper_bound = std::time::Duration::from_secs(5);
        let outer_ceiling = std::time::Duration::from_secs(15);

        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(
            outer_ceiling,
            check_admission(
                &state,
                &PathParams::new(),
                &Principal::Operator("bob".to_string()),
                "upload",
                None,
            ),
        )
        .await;
        let elapsed = started.elapsed();

        let error = outcome
            .unwrap_or_else(|_| panic!(
                "check_admission hung past the test's own {:?} outer ceiling against a hook that \
                never answers — AppState.http is not timeout-armed", outer_ceiling
            ))
            .unwrap_err();

        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            elapsed >= lower_bound && elapsed < upper_bound,
            "elapsed {:?} is outside [{:?}, {:?}) — the client that fired was armed with some \
            other bound than the one `hook_client_armed_at` was given (TEST_HOOK_TIMEOUT, 1.5s)",
            elapsed,
            lower_bound,
            upper_bound
        );
    }

    #[tokio::test]
    async fn a_non_success_admission_status_fails_closed() {
        let (url, _received, _hits) = spawn_hook(StatusCode::INTERNAL_SERVER_ERROR, "boom").await;
        let state = AppState {
            admission_hook: Some(HookEndpoint { url, secret: "s".to_string() }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let error = check_admission(
            &state,
            &PathParams::new(),
            &Principal::Operator("bob".to_string()),
            "upload",
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn malformed_admission_json_fails_closed() {
        let (url, _received, _hits) = spawn_hook(StatusCode::OK, "not json").await;
        let state = AppState {
            admission_hook: Some(HookEndpoint { url, secret: "s".to_string() }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let error = check_admission(
            &state,
            &PathParams::new(),
            &Principal::Operator("bob".to_string()),
            "upload",
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn the_admission_request_carries_the_tenant_operator_and_pallet() {
        let (url, received, _hits) = spawn_hook(StatusCode::OK, r#"{"allow":true}"#).await;
        let state = AppState {
            admission_hook: Some(HookEndpoint { url, secret: "s".to_string() }),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        let mut params = PathParams::new();
        params.insert("warehouse".to_string(), "tenant-a".to_string());

        check_admission(
            &state,
            &params,
            &Principal::Operator("bob".to_string()),
            "ref_update",
            Some("main"),
        )
        .await
        .unwrap();

        let body = received.lock().unwrap().clone();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["action"], "ref_update");
        assert_eq!(value["warehouse"], "tenant-a");
        assert_eq!(value["operator"], "bob");
        assert_eq!(value["pallet"], "main");
    }

    // ---------------------------------------------------------------------------------
    // Read admission: the authentication layer and the allow cache
    // ---------------------------------------------------------------------------------

    /// An admission hook whose answer the test switches: allow while `allow` holds, else a denial
    /// with the reason "reads are suspended". Every request body it receives is recorded, in order.
    struct SwitchedHook {
        url: String,
        allow: Arc<std::sync::atomic::AtomicBool>,
        delay_ms: Arc<std::sync::atomic::AtomicU64>,
        received: Arc<Mutex<Vec<serde_json::Value>>>,
    }

    impl SwitchedHook {
        async fn start(allow: bool) -> SwitchedHook {
            let allow = Arc::new(std::sync::atomic::AtomicBool::new(allow));
            let delay_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let received = Arc::new(Mutex::new(Vec::new()));
            let (allowing, delaying, recording) =
                (Arc::clone(&allow), Arc::clone(&delay_ms), Arc::clone(&received));

            let app = Router::new().route(
                "/hook",
                post(move |bytes: Bytes| {
                    let (allowing, delaying, recording) =
                        (Arc::clone(&allowing), Arc::clone(&delaying), Arc::clone(&recording));

                    async move {
                        recording.lock().unwrap().push(serde_json::from_slice(&bytes).unwrap());
                        tokio::time::sleep(std::time::Duration::from_millis(
                            delaying.load(Ordering::SeqCst),
                        ))
                        .await;

                        if allowing.load(Ordering::SeqCst) {
                            r#"{"allow":true}"#.into_response()
                        } else {
                            r#"{"allow":false,"reason":"reads are suspended"}"#.into_response()
                        }
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

            SwitchedHook { url: format!("http://{addr}/hook"), allow, delay_ms, received }
        }

        fn endpoint(&self) -> Option<HookEndpoint> {
            Some(HookEndpoint { url: self.url.clone(), secret: "s".to_string() })
        }

        fn asked(&self) -> usize {
            self.received.lock().unwrap().len()
        }

        fn last(&self) -> serde_json::Value {
            self.received.lock().unwrap().last().cloned().expect("the hook was asked")
        }
    }

    /// An admission request as the hook sees it, for the cache tests.
    fn admission(
        action: &str,
        warehouse: Option<&str>,
        operator: Option<&str>,
        pallet: Option<&str>,
    ) -> AdmissionHookRequest {
        AdmissionHookRequest {
            action: action.to_string(),
            warehouse: warehouse.map(str::to_string),
            operator: operator.map(str::to_string),
            pallet: pallet.map(str::to_string),
        }
    }

    /// I1. Every route the table admits in the layer, in both serving modes, is refused `403` with
    /// the hook's reason when the hook denies, and the hook was told that route's action, the
    /// warehouse the path names and, for a route ending in a pallet name, that name. The routes
    /// are read from `ROUTES`, so a new read route is covered the day it is listed.
    ///
    /// Reverts: the layer skipping one class (`Fetch` or `Read`) → that class's routes reach their
    /// handler instead → red; the hook told the wrong action or no pallet → red, against the
    /// literal set at the end.
    #[tokio::test]
    async fn every_read_and_fetch_route_is_refused_by_a_denying_admission_hook() {
        let hook = SwitchedHook::start(false).await;
        let single = scratch_dir("read-admission-single");
        let multi = scratch_dir("read-admission-multi");
        let cases = [
            (ServeMode::Single(Arc::new(WarehouseHandle::new(single))), false),
            (ServeMode::Multi { base: multi }, true),
        ];
        let client = reqwest::Client::new();
        let mut refused = BTreeSet::new();

        for (mode, is_multi) in cases {
            let state = Arc::new(AppState {
                credentials: credentials(Some("the-token"), &[]),
                open: false,
                admission_hook: hook.endpoint(),
                ..base_state(mode)
            });
            let addr = serve_router(state, 1 << 20).await;

            for (entry, path) in registered_routes(is_multi) {
                if entry.admission.in_layer().is_none() {
                    continue;
                }
                let asked = hook.asked();
                let method = reqwest::Method::from_bytes(verb_name(entry.verb).as_bytes()).unwrap();
                let response = client
                    .request(method, format!("http://{addr}{path}"))
                    .bearer_auth("the-token")
                    .header("content-type", "application/json")
                    .body("{}")
                    .send()
                    .await
                    .unwrap();
                let status = response.status();
                let body = String::from_utf8(
                    body_utils::read_body_capped(response, 1 << 16).await.unwrap(),
                )
                .unwrap();

                assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
                assert!(body.contains("reads are suspended"), "{path}: {body}");
                assert_eq!(hook.asked(), asked + 1, "{path}: the hook asked once");

                let told = hook.last();
                assert_eq!(
                    told["warehouse"],
                    if is_multi { serde_json::json!("w1") } else { serde_json::Value::Null },
                    "{path}"
                );
                refused.insert((
                    is_multi,
                    format!("{} {}", verb_name(entry.verb), entry.path),
                    told["action"].as_str().unwrap_or("").to_string(),
                    told["pallet"].as_str().map(str::to_string),
                ));
            }
        }

        // A literal, not read from ROUTES or the layer: the routes this test must have reached in
        // each mode, with the action and pallet the hook must have been told for each.
        let expected: BTreeSet<(bool, String, String, Option<String>)> = [
            ("GET /warehouse", "read", None),
            ("POST /objects/missing", "read", None),
            ("POST /objects/intact", "read", None),
            ("POST /objects/upload-targets", "read", None),
            ("POST /objects/batch", "fetch", None),
            ("GET /objects/{hash}", "fetch", None),
            ("GET /signatures/{hash}", "fetch", None),
            ("POST /holds/{*name}", "read", Some("a/b")),
            ("POST /resolve", "read", None),
            ("GET /bundles/latest", "fetch", None),
        ]
        .into_iter()
        .flat_map(|(route, action, pallet)| {
            [false, true].map(|is_multi| {
                (is_multi, route.to_string(), action.to_string(), pallet.map(str::to_string))
            })
        })
        .collect();
        assert_eq!(refused, expected);
    }

    /// I7. The layer checks what the hook would be told before asking: a warehouse id that is no
    /// valid id, and a holds tail that is no valid pallet name, are answered `422` and the hook is
    /// never asked. The control in [`every_read_and_fetch_route_is_refused_by_a_denying_admission_hook`]
    /// shows the same hook asked for valid ones.
    ///
    /// Reverts: drop the layer's warehouse-id check, or its pallet-name parse → the denying hook
    /// is asked and answers `403` → red.
    #[tokio::test]
    async fn the_layer_never_asks_the_admission_hook_about_an_invalid_id_or_name() {
        let hook = SwitchedHook::start(false).await;
        let client = reqwest::Client::new();
        let multi = scratch_dir("read-admission-invalid-multi");
        let single = scratch_dir("read-admission-invalid-single");
        let cases = [
            (
                ServeMode::Multi { base: multi },
                vec![
                    ("GET", "/warehouses/-flag/v1/warehouse"),
                    ("GET", "/warehouses/Acme/v1/objects/x1"),
                ],
            ),
            (
                ServeMode::Single(Arc::new(WarehouseHandle::new(single))),
                vec![
                    ("POST", "/v1/holds/..%2Fmain"),
                    ("POST", "/v1/holds/feature/X"),
                    ("GET", "/v1/objects/%FF"),
                ],
            ),
        ];

        for (mode, requests) in cases {
            let state = Arc::new(AppState {
                credentials: credentials(Some("the-token"), &[]),
                open: false,
                admission_hook: hook.endpoint(),
                ..base_state(mode)
            });
            let addr = serve_router(state, 1 << 20).await;

            for (method, path) in requests {
                let response = client
                    .request(
                        reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                        format!("http://{addr}{path}"),
                    )
                    .bearer_auth("the-token")
                    .header("content-type", "application/json")
                    .body("{}")
                    .send()
                    .await
                    .unwrap();

                // A path that does not decode is the extractor's 400, as without a hook; an
                // invalid id or name is the handlers' 422.
                let expected = if path.ends_with("%FF") {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::UNPROCESSABLE_ENTITY
                };
                assert_eq!(response.status(), expected, "{method} {path}");
            }
        }

        assert_eq!(hook.asked(), 0, "an invalid id or name was put to the hook");
    }

    /// I2 and I3. An allow for a read is reused within the TTL and asked again after it; a denial
    /// is never reused, so a caller the hook lets back in is admitted on its next read.
    ///
    /// Reverts: never expire → the third read is not asked → red; never cache → the second read
    /// is asked → red; cache a denial → the read after the hook flips is still refused → red.
    #[tokio::test]
    async fn a_read_allow_is_cached_for_the_ttl_and_a_denial_never_is() {
        let hook = SwitchedHook::start(true).await;
        let state = AppState {
            admission_hook: hook.endpoint(),
            admission_cache_ttl: std::time::Duration::from_secs(1),
            ..single_mode_state(PathBuf::from("/unused"))
        };
        let read = || admission("fetch", Some("w1"), Some("bob"), None);

        ask_admission(&state, read(), true).await.unwrap();
        ask_admission(&state, read(), true).await.unwrap();
        assert_eq!(hook.asked(), 1, "the second read within the TTL was asked");

        tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
        ask_admission(&state, read(), true).await.unwrap();
        assert_eq!(hook.asked(), 2, "a read past the TTL was not asked");

        let other = || admission("fetch", Some("w2"), Some("bob"), None);
        hook.allow.store(false, Ordering::SeqCst);
        let error = ask_admission(&state, other(), true).await.unwrap_err();
        assert_eq!(error, (StatusCode::FORBIDDEN, "reads are suspended".to_string()));

        hook.allow.store(true, Ordering::SeqCst);
        ask_admission(&state, other(), true).await.unwrap();
        assert_eq!(hook.asked(), 4, "the read after the denial was not asked");
    }

    /// An allow is dated from when the hook was asked, not from when it answered: with a hook
    /// taking 700 ms to answer and a TTL of 1 s, a read 500 ms after the answer is past the TTL
    /// and is asked again.
    ///
    /// Revert: date the allow when it is stored → the read is answered from the cache → red.
    #[tokio::test]
    async fn an_allow_is_dated_from_when_the_hook_was_asked() {
        let hook = SwitchedHook::start(true).await;
        hook.delay_ms.store(700, Ordering::SeqCst);
        let state = AppState {
            admission_hook: hook.endpoint(),
            admission_cache_ttl: std::time::Duration::from_secs(1),
            ..single_mode_state(PathBuf::from("/unused"))
        };
        let read = || admission("fetch", Some("w1"), Some("bob"), None);

        ask_admission(&state, read(), true).await.unwrap();
        hook.delay_ms.store(0, Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        ask_admission(&state, read(), true).await.unwrap();
        assert_eq!(hook.asked(), 2, "an allow was dated from its answer, not its question");
    }

    /// I4. The cache is keyed by every field the hook is told: requests that differ only in the
    /// action, only in the warehouse, only in the operator or only in the pallet each reach it.
    ///
    /// Reverts: drop any one field from the cache's comparison → the request differing only in it
    /// is answered from the cache → red.
    #[tokio::test]
    async fn requests_differing_in_any_one_field_each_reach_the_admission_hook() {
        let hook = SwitchedHook::start(true).await;
        let state = AppState {
            admission_hook: hook.endpoint(),
            ..single_mode_state(PathBuf::from("/unused"))
        };
        let requests = [
            admission("read", Some("w1"), Some("bob"), Some("main")),
            admission("fetch", Some("w1"), Some("bob"), Some("main")),
            admission("read", Some("w2"), Some("bob"), Some("main")),
            admission("read", Some("w1"), Some("eve"), Some("main")),
            admission("read", Some("w1"), Some("bob"), Some("dev")),
        ];

        for request in &requests {
            ask_admission(&state, request.clone(), true).await.unwrap();
        }
        assert_eq!(
            hook.asked(),
            requests.len(),
            "a request differing in one field was answered from the cache"
        );

        // The domain was not empty: each of them, asked again, is now cached.
        for request in &requests {
            ask_admission(&state, request.clone(), true).await.unwrap();
        }
        assert_eq!(hook.asked(), requests.len());
    }

    /// I5. A write is asked every time: two equal uploads through [`check_admission`] both reach
    /// the hook. Revert: cache writes → the second is answered from the cache → red.
    #[tokio::test]
    async fn equal_uploads_each_reach_the_admission_hook() {
        let hook = SwitchedHook::start(true).await;
        let state = AppState {
            admission_hook: hook.endpoint(),
            ..single_mode_state(PathBuf::from("/unused"))
        };
        let mut params = PathParams::new();
        params.insert("warehouse".to_string(), "w1".to_string());
        let bob = Principal::Operator("bob".to_string());

        check_admission(&state, &params, &bob, "upload", None).await.unwrap();
        check_admission(&state, &params, &bob, "upload", None).await.unwrap();
        assert_eq!(hook.asked(), 2);
        assert_eq!(hook.last()["action"], "upload");
    }

    /// I6. The cache keeps to its byte budget: with room for one entry, a second is admitted but
    /// not stored and the first stays cached; once the first has expired, its charge comes back
    /// and the next entry is stored. The budget is injected; each entry is charged its key's
    /// string bytes plus 256.
    ///
    /// Reverts: store past the budget → the second read is answered from the cache → red; never
    /// return an expired entry's charge → the read after expiry is never stored → red.
    #[tokio::test]
    async fn the_admission_cache_keeps_to_its_byte_budget() {
        let hook = SwitchedHook::start(true).await;
        let first = admission("read", Some("w1"), None, None);
        let second = admission("read", Some("w2"), None, None);
        // "read" + "w1": 6 bytes, plus 256.
        assert_eq!(AdmissionCache::charge(&first), 262);
        let state = AppState {
            admission_hook: hook.endpoint(),
            admission_cache: Mutex::new(AdmissionCache::new(262 + 100)),
            admission_cache_ttl: std::time::Duration::from_secs(1),
            ..single_mode_state(PathBuf::from("/unused"))
        };

        ask_admission(&state, first.clone(), true).await.unwrap();
        ask_admission(&state, second.clone(), true).await.unwrap();
        ask_admission(&state, second.clone(), true).await.unwrap();
        assert_eq!(hook.asked(), 3, "an entry past the budget was stored");
        ask_admission(&state, first.clone(), true).await.unwrap();
        assert_eq!(hook.asked(), 3, "the entry that fit was dropped");

        tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
        ask_admission(&state, second.clone(), true).await.unwrap();
        ask_admission(&state, second.clone(), true).await.unwrap();
        assert_eq!(hook.asked(), 4, "the expired entry's charge was never returned");
        assert_eq!(state.admission_cache.lock().unwrap().charged, 262);
    }

    /// The cache is off at a zero TTL: every read is asked, and nothing is stored.
    #[tokio::test]
    async fn a_zero_admission_cache_ttl_asks_every_read() {
        let hook = SwitchedHook::start(true).await;
        let state = AppState {
            admission_hook: hook.endpoint(),
            admission_cache_ttl: std::time::Duration::ZERO,
            ..single_mode_state(PathBuf::from("/unused"))
        };

        ask_admission(&state, admission("read", None, None, None), true).await.unwrap();
        ask_admission(&state, admission("read", None, None, None), true).await.unwrap();
        assert_eq!(hook.asked(), 2);
        assert_eq!(state.admission_cache.lock().unwrap().charged, 0);
    }

    // ---------------------------------------------------------------------------------
    // validate_warehouse_id / parse_operator_tokens
    // ---------------------------------------------------------------------------------

    #[test]
    fn validate_warehouse_id_rejects_the_obvious_bad_shapes() {
        assert!(validate_warehouse_id("").is_err(), "empty");
        assert!(validate_warehouse_id(&"a".repeat(101)).is_err(), "too long");
        assert!(validate_warehouse_id(".hidden").is_err(), "leading dot");
        assert!(validate_warehouse_id("-flag").is_err(), "leading dash");
        assert!(validate_warehouse_id("tenant/a").is_err(), "path separator");
        assert!(validate_warehouse_id("tenant a").is_err(), "space");
        assert!(validate_warehouse_id("Acme").is_err(), "uppercase");
        assert!(validate_warehouse_id("nul").is_err(), "reserved device name");
    }

    #[test]
    fn validate_warehouse_id_accepts_ordinary_ids() {
        assert!(validate_warehouse_id("tenant-a").is_ok());
        assert!(validate_warehouse_id("tenant_a.1").is_ok());
        assert!(validate_warehouse_id(&"a".repeat(100)).is_ok(), "exactly 100 is fine");
    }

    /// A token's digest, spelled as a deployer computes it: independently of [`TokenDigest`].
    fn hex_digest(token: &str) -> String {
        forklift_core::util::sign_utils::to_hex(&<sha2::Sha256 as sha2::Digest>::digest(
            token.as_bytes(),
        ))
    }

    /// The tokens file is an `[operators_sha256]` table of digest → identifier, read in file
    /// order with identifiers untrimmed. Everything else is refused: the plaintext `[operators]`
    /// table by name, any other key, a missing table, a key that is not a digest (never echoed,
    /// since it may be a plaintext token), the empty string's digest, and a non-string value.
    /// No tokens-file refusal quotes the file's content. A marker planted in every place a token
    /// could be written by mistake is refused by the arm named, and never appears in the message.
    /// The scratch path, which a refusal does name, holds no marker.
    #[test]
    fn the_token_file_never_echoes_its_content() {
        const MARK: &str = "CANARY-7f3a";
        let dir = scratch_dir("tokens-canary");
        let path = dir.join("tokens.toml");
        assert!(!path.to_str().unwrap().contains(MARK));
        let alice = hex_digest("tok-a");
        let outside = "holds something other than an [operators_sha256] table";
        let bad_key = "has an invalid key: a token digest must be 64 lowercase hex";
        let not_string = "maps a token digest to a non-string value";
        let no_table = "has no [operators_sha256] table";

        for (content, expected) in [
            (format!("{MARK} = \"a\"\n"), outside),
            (format!("\"{MARK}\" = \"a\"\n"), outside),
            (format!("[{MARK}]\nx = \"a\"\n"), outside),
            (format!("[[{MARK}]]\nx = \"a\"\n"), outside),
            (format!("{MARK}.x = \"a\"\n"), outside),
            (format!("x.{MARK} = \"a\"\n"), outside),
            (format!("[operators_sha256]\n\"{MARK}\" = \"a\"\n"), bad_key),
            (format!("[operators_sha256]\n{MARK} = \"a\"\n"), bad_key),
            (format!("[operators_sha256]\n\"{MARK}\".x = \"a\"\n"), bad_key),
            (format!("[operators_sha256.{MARK}]\nx = \"a\"\n"), bad_key),
            (format!("[operators_sha256]\n\"{alice}\" = [\"{MARK}\"]\n"), not_string),
            (format!("[operators_sha256]\n\"{alice}\" = {{ \"{MARK}\" = \"a\" }}\n"), not_string),
            (format!("operators_sha256 = \"{MARK}\"\n"), no_table),
            (format!("operators_sha256 = {{ \"{MARK}\" = \"a\" }}\n"), no_table),
            (format!("[operators_sha256]\n\"{MARK} = \"a\"\n"), "is not valid TOML (line 2)."),
            (format!("[operators_sha256]\n{MARK}+x = \"a\"\n"), "is not valid TOML (line 2)."),
            (
                format!("[operators_sha256]\n\"{MARK}\" = \"a\"\n\"{MARK}\" = \"b\"\n"),
                "is not valid TOML (line 3).",
            ),
        ] {
            std::fs::write(&path, &content).unwrap();
            let error =
                parse_operator_tokens(path.to_str().unwrap(), "the token file").unwrap_err();
            assert!(error.contains(expected), "{:?}: {}", content, error);
            assert!(!error.contains(MARK), "{:?}: the refusal quotes the file: {}", content, error);
        }

        let _ = forklift_core::util::file_utils::remove_dir_all(&dir);
    }

    #[test]
    fn the_operator_token_file_holds_only_digests_and_refuses_everything_else() {
        let dir = scratch_dir("tokens-file");
        let path = dir.join("tokens.toml");
        let parse = |content: &str| {
            std::fs::write(&path, content).unwrap();
            parse_operator_tokens(
                path.to_str().unwrap(),
                &format!("the token file \"{}\"", path.to_str().unwrap()),
            )
        };
        let alice = hex_digest("tok-a");
        let bob = hex_digest("tok-b");

        let tokens =
            parse(&format!("[operators_sha256]\n\"{alice}\" = \"alice\"\n\"{bob}\" = \" bob \"\n"))
                .unwrap();
        assert_eq!(
            tokens,
            vec![
                (TokenDigest::of_token("tok-a").unwrap(), "alice".to_string()),
                (TokenDigest::of_token("tok-b").unwrap(), " bob ".to_string()),
            ],
            "every entry, in order, its identifier untrimmed"
        );

        for (content, expected, why) in [
            (
                "[operators]\n\"tok-a\" = \"alice\"\n".to_string(),
                "has an [operators] table of plaintext tokens",
                "the plaintext table",
            ),
            (
                format!("[operators_sha256]\n\"{alice}\" = \"alice\"\n[operators]\n"),
                "[operators] table",
                "the plaintext table beside the digests",
            ),
            (
                format!("[operators_sha265]\n\"{alice}\" = \"alice\"\n"),
                "holds something other than an [operators_sha256] table",
                "a misnamed table",
            ),
            ("".to_string(), "has no [operators_sha256] table", "no table"),
            (
                "operators_sha256 = 1\n".to_string(),
                "has no [operators_sha256] table",
                "not a table",
            ),
            (
                "[operators_sha256]\n\"tok-a\" = \"alice\"\n".to_string(),
                "invalid key: a token digest must be 64 lowercase hex",
                "a plaintext key",
            ),
            (
                format!("[operators_sha256]\n\"{}\" = \"alice\"\n", hex_digest("")),
                "must not be the SHA-256 of the empty string",
                "the empty string's digest",
            ),
            (
                format!("[operators_sha256]\n\"{alice}\" = 42\n"),
                "maps a token digest to a non-string value",
                "a non-string value",
            ),
            ("not [ valid toml".to_string(), "is not valid TOML (line 1).", "invalid TOML"),
        ] {
            let error = parse(&content).unwrap_err();
            assert!(error.contains(expected), "{}: {}", why, error);
            assert!(
                !error.contains("tok-a"),
                "{}: the refusal must not echo a token: {}",
                why,
                error
            );
        }

        let _ = forklift_core::util::file_utils::remove_dir_all(&dir);

        let missing = parse_operator_tokens(
            dir.join("missing.toml").to_str().unwrap(),
            "the token file \"t\"",
        )
        .unwrap_err();
        assert!(missing.starts_with("Error while reading the token file \"t\": "), "{}", missing);
    }

    /// A refusal of the token file's content names it as its caller does, starting a sentence:
    /// by its key when the config file gave it, so a path that is a token put under the wrong key
    /// is never printed.
    #[test]
    fn a_token_file_refusal_names_the_file_as_given() {
        let dir = scratch_dir("tokens-file-named");
        let path = dir.join("tokens.toml");
        std::fs::write(&path, "").unwrap();
        let error =
            parse_operator_tokens(path.to_str().unwrap(), &config_place("token file", "tokens"))
                .unwrap_err();
        let _ = forklift_core::util::file_utils::remove_dir_all(&dir);

        assert!(error.starts_with("The token file named by \"tokens\" in the config file has no [operators_sha256] table"), "{}", error);
    }

    // ---------------------------------------------------------------------------------
    // resolve_warehouse
    // ---------------------------------------------------------------------------------

    #[test]
    fn single_mode_always_resolves_the_one_served_handle() {
        let root = scratch_dir("resolve-single");
        let state = single_mode_state(root.clone());

        let first = resolve_handle(&state, &PathParams::new()).unwrap();
        let second = resolve_handle(&state, &PathParams::new()).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(first.root, root);

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    #[test]
    fn multi_mode_404s_for_an_unknown_warehouse() {
        let base = scratch_dir("resolve-multi-404");
        let state = base_state(ServeMode::Multi { base: base.clone() });

        let mut params = PathParams::new();
        params.insert("warehouse".to_string(), "ghost".to_string());

        let error = resolve_handle(&state, &params).err().unwrap();
        assert_eq!(error.0, StatusCode::NOT_FOUND);

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A name whose folder cannot be listed is not judged empty or full: the lookup answers it as
    /// a check that failed, never with a remedy.
    ///
    /// Revert: an unreadable folder reads as not empty → 409 → red.
    #[cfg(unix)]
    #[test]
    fn multi_mode_500s_for_a_folder_it_cannot_list() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch_dir("resolve-multi-unlistable");
        let shut = base.join("shut");
        std::fs::create_dir_all(&shut).unwrap();
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o300)).unwrap();
        let state = base_state(ServeMode::Multi { base: base.clone() });

        let listable = std::fs::read_dir(&shut).is_ok();
        let error = resolve_handle(&state, &warehouse_params("shut")).err().unwrap();
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).unwrap();
        if !listable {
            assert_eq!(error.0, StatusCode::INTERNAL_SERVER_ERROR, "{}", error.1);
        }

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A trust file a newer Forklift wrote, and its copy in a root never served beside a trust file,
    /// are refused before the root is served: `serve --root` says why, naming the file, and a
    /// `--warehouses` server answers a 409, with no `Retry-After`, that names the operator's remedy
    /// and no path on this host. The root is not served
    /// and gets no served mark; once the file is gone it is served. A root served before, or whose
    /// first serve stopped, serves beside a newer copy, and a newer copy over a missing trust file
    /// is left to the lost anchor's coded refusal.
    ///
    /// Revert: drop the trust gate from `serving` → the first three rows answer 500 or are served
    /// → red. Answer it 503 → it carries `Retry-After` → red. Ask about the copy in every root → the "served before" and "first serve stopped"
    /// rows are refused → red. Ask about the copy with no trust file → the last row's refusal is
    /// the newer copy's → red.
    #[test]
    fn a_trust_file_a_newer_version_wrote_is_refused_until_the_server_is_upgraded() {
        use forklift_core::util::tombstone_utils;
        let current = forklift_core::util::office_utils::encode_trust_anchor(&TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: Vec::new(),
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        });
        let newer = current.replacen("version = 2", "version = 3", 1);
        assert_ne!(newer, current, "the fixture's anchor names its version");

        #[derive(PartialEq)]
        enum Served {
            Never,
            Before,
            Stopped,
        }
        // (what, the trust file, its copy, served, the file a refusal names)
        for (what, trust, copy, served, refused) in [
            ("newer trust file", Some(&newer), None, Served::Never, Some("trust")),
            (
                "newer trust file, served before",
                Some(&newer),
                Some(&current),
                Served::Before,
                Some("trust"),
            ),
            ("newer copy", Some(&current), Some(&newer), Served::Never, Some("trust-copy")),
            ("newer copy, served before", Some(&current), Some(&newer), Served::Before, None),
            (
                "newer copy, first serve stopped",
                Some(&current),
                Some(&newer),
                Served::Stopped,
                None,
            ),
            ("newer copy, no trust file", None, Some(&newer), Served::Never, None),
        ] {
            let base = scratch_dir(&format!(
                "resolve-multi-newer-trust-{}",
                what.replace([' ', ','], "-")
            ));
            let root = base.join("w");
            mark_warehouse(&root);
            let forklift = root.join(FOLDER_NAME_FORKLIFT_ROOT);
            if served != Served::Never {
                let _scope = StorageRootScope::enter(&root);
                assert!(tombstone_utils::mark_served(false).unwrap(), "{}", what);
                if served == Served::Stopped {
                    forklift_core::util::file_utils::remove_file(forklift.join("served")).unwrap();
                    assert!(
                        tombstone_utils::served_state().unwrap()
                            == tombstone_utils::ServedState::Unfinished,
                        "{}",
                        what
                    );
                }
            }
            for (name, bytes) in [("trust", trust), ("trust-copy", copy)] {
                if let Some(bytes) = bytes {
                    std::fs::write(forklift.join(name), bytes).unwrap();
                }
            }

            // What `serve --root` says, a served handle let go at once.
            let single = match WarehouseHandle::serving(root.clone(), false) {
                Err(ServingRefusal::NewerTrust(reason)) => Some(reason),
                _ => None,
            };
            // A probe that served the root wrote its mark: the stopped first serve is put back.
            if served == Served::Stopped {
                let _ = forklift_core::util::file_utils::remove_file(forklift.join("served"));
                let _scope = StorageRootScope::enter(&root);
                assert!(
                    tombstone_utils::served_state().unwrap()
                        == tombstone_utils::ServedState::Unfinished,
                    "{}",
                    what
                );
            }
            let state = base_state(ServeMode::Multi { base: base.clone() });
            let resolved = resolve_handle(&state, &warehouse_params("w"));

            let Some(file) = refused else {
                assert_eq!(single, None, "{}", what);
                match served {
                    Served::Never => {
                        // The lost anchor's coded refusal, not the newer copy's.
                        let (status, body) = resolved.err().expect(what);
                        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{}: {}", what, body);
                        assert!(
                            body.contains("trust file") && !body.contains("newer version"),
                            "{}: {}",
                            what,
                            body
                        );
                    }
                    _ => assert!(resolved.is_ok(), "{}: {:?}", what, resolved.err()),
                }
                let _ = forklift_core::util::file_utils::remove_dir_all(&base);
                continue;
            };
            // The refusal names the file.
            let reason = single.expect(what);
            let path = forklift.join(file).to_string_lossy().into_owned();
            assert!(reason.contains(&format!("\"{}\"", path)), "{}: {}", what, reason);
            let (status, body) = resolved.err().expect(what);
            assert_eq!(
                (status, body.as_str()),
                (
                    StatusCode::CONFLICT,
                    "Warehouse \"w\" is unavailable: a newer version of Forklift wrote its trust file or that \
                file's copy. The server's operator has to upgrade this server."
                ),
                "{}",
                what
            );
            let answered = error_response((status, body));
            assert_eq!(answered.status(), StatusCode::CONFLICT, "{}", what);
            assert!(
                !answered.headers().contains_key(axum::http::header::RETRY_AFTER),
                "{}: no wait ends it",
                what
            );
            assert!(!serve_lock_held(&base, "w"), "{}: the root is not served", what);
            assert_eq!(
                forklift.join("served").exists(),
                served == Served::Before,
                "{}: no served mark is written",
                what
            );

            // The refusal is the newer file's: with no trust file and no copy, the root is served.
            for name in ["trust", "trust-copy"] {
                let _ = forklift_core::util::file_utils::remove_file(forklift.join(name));
            }
            assert!(resolve_handle(&state, &warehouse_params("w")).is_ok(), "{}", what);

            let _ = forklift_core::util::file_utils::remove_dir_all(&base);
        }
    }

    /// A warehouse this server cannot read the format of is refused before it is served, and only a
    /// running upgrade, which ends by itself, is answered with a wait: a 503 with `Retry-After`. An
    /// older or newer format, or an upgrade that stopped before it finished, is a 409 with no
    /// `Retry-After`, which names the operator and no path on this host, since only the operator
    /// ends it. Every other warehouse is still served, and once the format is this server's and no
    /// upgrade runs, the warehouse is served too.
    ///
    /// Revert: answer the stopped formats 503 → they carry `Retry-After` → red. Map a running
    /// upgrade with the other formats → it is a 409 with no wait → red. Resolve past the format
    /// check → the other format is served as this build's → red.
    #[test]
    fn only_a_running_upgrade_answers_a_warehouse_in_another_format_with_a_wait() {
        let refused_for_good = "Warehouse \"w\" is unavailable: it is not in the format this server reads, or an \
            upgrade of it stopped before it finished. Only the server's operator can fix it, and the server's log says how.";
        // (what, the marker's entries, an upgrade holds the format lock, the status, `Retry-After`, the body)
        for (what, marker, upgrading, status, wait, body) in [
            (
                "older format",
                "format 0\nfull\n",
                false,
                StatusCode::CONFLICT,
                false,
                refused_for_good,
            ),
            (
                "newer format",
                "format 2\nfull\n",
                false,
                StatusCode::CONFLICT,
                false,
                refused_for_good,
            ),
            (
                "stopped upgrade",
                "format 1\nfull\nupgrading 2 0\n",
                false,
                StatusCode::CONFLICT,
                false,
                refused_for_good,
            ),
            // The marker an upgrade writes while it runs: only its lock tells it from a stopped one.
            (
                "running upgrade",
                "format 1\nfull\nupgrading 2 0\n",
                true,
                StatusCode::SERVICE_UNAVAILABLE,
                true,
                "Warehouse \"w\" is unavailable while it is being upgraded. Try again once the upgrade finishes.",
            ),
        ] {
            let base = scratch_dir(&format!("resolve-multi-format-{}", what.replace(' ', "-")));
            let state = capped_state(&base, 8, &["w", "fine"]);
            let forklift = base.join("w").join(FOLDER_NAME_FORKLIFT_ROOT);
            let marker_path = forklift.join(warehouse_utils::FILE_NAME_WAREHOUSE_MARKER);
            std::fs::write(&marker_path, warehouse_utils::framed_marker_bytes(marker)).unwrap();
            let upgrade = upgrading.then(|| {
                forklift_core::util::lock_utils::FormatLease::exclusive(&forklift).unwrap()
            });

            let (answered_status, answered_body) =
                resolve_handle(&state, &warehouse_params("w")).err().expect(what);
            assert_eq!((answered_status, answered_body.as_str()), (status, body), "{}", what);
            let answered = error_response((answered_status, answered_body));
            assert_eq!(answered.status(), status, "{}", what);
            assert_eq!(
                answered.headers().contains_key(axum::http::header::RETRY_AFTER),
                wait,
                "{}: Retry-After",
                what
            );
            assert!(!serve_lock_held(&base, "w"), "{}: the root is not served", what);
            // The others are served all the same.
            resolve_handle(&state, &warehouse_params("fine")).unwrap();
            assert_eq!(live_ids(&state), ["fine".to_string()].into(), "{}", what);

            // The refusal is the format's: in this server's format with no upgrade running, it is served.
            drop(upgrade);
            std::fs::write(&marker_path, warehouse_utils::framed_marker_bytes("format 1\nfull\n"))
                .unwrap();
            assert!(resolve_handle(&state, &warehouse_params("w")).is_ok(), "{}", what);

            drop(state);
            let _ = forklift_core::util::file_utils::remove_dir_all(&base);
        }
    }

    /// A tenant folder without a warehouse marker exists, so it is answered 409, never the 404
    /// whose "create it first" the create would then refuse; nothing about it is served.
    ///
    /// Revert: the lookup answers only an unmarked folder, or none → the rest fall to the 404 → red.
    #[test]
    fn multi_mode_409s_for_an_unmarked_warehouse() {
        let base = scratch_dir("resolve-multi-unmarked");
        std::fs::create_dir_all(base.join("old").join(FOLDER_NAME_FORKLIFT_ROOT).join("objects"))
            .unwrap();
        let state = base_state(ServeMode::Multi { base: base.clone() });

        let error = resolve_handle(&state, &warehouse_params("old")).err().unwrap();
        assert_eq!(error.0, StatusCode::CONFLICT, "{}", error.1);
        assert!(
            error.1.starts_with("\"old\" exists on this server but is not a usable warehouse"),
            "{}",
            error.1
        );
        assert!(
            !error.1.contains(&*base.to_string_lossy()),
            "no server path reaches the client: {}",
            error.1
        );
        assert!(!serve_lock_held(&base, "old"));

        // Nor is anything else there that is not a warehouse: a bay's folder, or a marker this
        // build cannot read.
        let bay = base.join("bay").join(FOLDER_NAME_FORKLIFT_ROOT);
        std::fs::create_dir_all(&bay).unwrap();
        std::fs::write(bay.join(bay_utils::FILE_NAME_BAY_REDIRECT), b"x").unwrap();
        mark_warehouse(&base.join("newer"));
        std::fs::write(
            base.join("newer")
                .join(FOLDER_NAME_FORKLIFT_ROOT)
                .join(warehouse_utils::FILE_NAME_WAREHOUSE_MARKER),
            b"/forklift-warehouse 99\n",
        )
        .unwrap();
        let error = resolve_handle(&state, &warehouse_params("bay")).err().unwrap();
        assert_eq!(error.0, StatusCode::CONFLICT, "{}", error.1);
        // One that cannot be judged is offered no remedy that would destroy it.
        let error = resolve_handle(&state, &warehouse_params("newer")).err().unwrap();
        assert_eq!(error.0, StatusCode::INTERNAL_SERVER_ERROR, "{}", error.1);

        // A file, or a folder with content, would refuse a creation too; an empty folder would not.
        std::fs::write(base.join("file"), b"x").unwrap();
        std::fs::create_dir_all(base.join("full")).unwrap();
        std::fs::write(base.join("full").join("data.txt"), b"x").unwrap();
        std::fs::create_dir_all(base.join("empty")).unwrap();
        for (id, status) in [
            ("file", StatusCode::CONFLICT),
            ("full", StatusCode::CONFLICT),
            ("empty", StatusCode::NOT_FOUND),
        ] {
            let error = resolve_handle(&state, &warehouse_params(id)).err().unwrap();
            assert_eq!(error.0, status, "{}: {}", id, error.1);
        }

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    #[test]
    fn multi_mode_422s_for_an_invalid_warehouse_id() {
        let base = scratch_dir("resolve-multi-422");
        let state = base_state(ServeMode::Multi { base: base.clone() });

        let mut params = PathParams::new();
        params.insert("warehouse".to_string(), "../escape".to_string());

        let error = resolve_handle(&state, &params).err().unwrap();
        assert_eq!(error.0, StatusCode::UNPROCESSABLE_ENTITY);

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    #[test]
    fn multi_mode_422s_for_a_mixed_case_warehouse_id() {
        let base = scratch_dir("resolve-multi-422-case");
        let state = base_state(ServeMode::Multi { base: base.clone() });

        let mut params = PathParams::new();
        params.insert("warehouse".to_string(), "Acme".to_string());

        let error = resolve_handle(&state, &params).err().unwrap();
        assert_eq!(error.0, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(error.1.contains("the lowercase \"acme\" is valid"), "{}", error.1);

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    #[test]
    fn multi_mode_caches_the_handle_across_requests() {
        let base = scratch_dir("resolve-multi-cache");
        mark_warehouse(&base.join("wh1"));
        let state = base_state(ServeMode::Multi { base: base.clone() });

        let mut params = PathParams::new();
        params.insert("warehouse".to_string(), "wh1".to_string());

        let first = resolve_handle(&state, &params).unwrap();
        let second = resolve_handle(&state, &params).unwrap();
        assert!(Arc::ptr_eq(&first, &second), "the same warehouse must reuse one handle");

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    #[test]
    fn multi_mode_keeps_tenants_isolated() {
        let base = scratch_dir("resolve-multi-tenants");
        mark_warehouse(&base.join("wh1"));
        mark_warehouse(&base.join("wh2"));
        let state = base_state(ServeMode::Multi { base: base.clone() });

        let mut params1 = PathParams::new();
        params1.insert("warehouse".to_string(), "wh1".to_string());
        let mut params2 = PathParams::new();
        params2.insert("warehouse".to_string(), "wh2".to_string());

        let handle1 = resolve_handle(&state, &params1).unwrap();
        let handle2 = resolve_handle(&state, &params2).unwrap();

        assert!(!Arc::ptr_eq(&handle1, &handle2), "two tenants must never share a handle");
        assert_ne!(handle1.root, handle2.root);
        assert_eq!(state.warehouses.lock().unwrap().entries.len(), 2);

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    // ---------------------------------------------------------------------------------
    // The live-warehouse cap: letting idle warehouses go
    // ---------------------------------------------------------------------------------

    /// [`resolve_warehouse`] without its waits, for a test with no runtime: no redaction run starts.
    fn resolve_handle(
        state: &AppState,
        params: &PathParams,
    ) -> Result<Arc<WarehouseHandle>, HandlerError> {
        match look_up(state, params)? {
            Lookup::Live(handle) => Ok(handle),
            Lookup::NotLive(Opening { id, root, gate, .. }) => {
                let _gate = gate.try_lock().expect("nothing else opens it");
                open_warehouse(state, &id, root)
            }
        }
    }

    /// Makes `root` a bare warehouse: its `.forklift` folder, holding only the marker.
    fn mark_warehouse(root: &std::path::Path) {
        mark_warehouse_as(root, "full");
    }

    /// Mark `root` as a bare warehouse whose marker records `mode` (or any other entry a test wants
    /// refused).
    fn mark_warehouse_as(root: &std::path::Path, mode: &str) {
        let forklift = root.join(FOLDER_NAME_FORKLIFT_ROOT);
        std::fs::create_dir_all(forklift.join("config")).unwrap();
        std::fs::write(
            forklift.join(warehouse_utils::FILE_NAME_WAREHOUSE_MARKER),
            warehouse_utils::framed_marker_bytes(&format!("format 1\n{}\n", mode)),
        )
        .unwrap();
    }

    /// A multi-mode state over `base` that keeps at most `cap` warehouses live while any is idle,
    /// with each of `ids` present as a (bare) warehouse.
    fn capped_state(base: &std::path::Path, cap: usize, ids: &[&str]) -> AppState {
        for id in ids {
            mark_warehouse(&base.join(id));
        }
        let state = base_state(ServeMode::Multi { base: base.to_path_buf() });
        *state.warehouses.lock().unwrap() = WarehouseRegistry::new(cap);
        state
    }

    fn warehouse_params(id: &str) -> PathParams {
        let mut params = PathParams::new();
        params.insert("warehouse".to_string(), id.to_string());
        params
    }

    fn live_ids(state: &AppState) -> std::collections::BTreeSet<String> {
        state.warehouses.lock().unwrap().entries.keys().cloned().collect()
    }

    /// Whether something holds the serve lock of warehouse `id`: the kernel refuses another
    /// handle's try. The sidecar stays once released, so its presence says nothing.
    fn serve_lock_held(base: &std::path::Path, id: &str) -> bool {
        root_serve_lock_held(&base.join(id))
    }

    /// [`serve_lock_held`] for the warehouse at `root`.
    fn root_serve_lock_held(root: &std::path::Path) -> bool {
        let Ok(sidecar) =
            std::fs::File::open(root.join(FOLDER_NAME_FORKLIFT_ROOT).join("serve.lock"))
        else {
            return false;
        };
        matches!(sidecar.try_lock(), Err(std::fs::TryLockError::WouldBlock))
    }

    /// A warehouse whose format cannot be checked is a server fault, never answered as another
    /// format: a lost format lock the server cannot make again is a 500.
    ///
    /// Revert: answer every failure of the format check as another format → 409 → red.
    #[test]
    #[cfg(unix)]
    fn a_format_that_cannot_be_checked_is_a_server_fault() {
        use std::os::unix::fs::PermissionsExt;

        let base = scratch_dir("format-unchecked");
        let state = capped_state(&base, 8, &["w"]);
        let forklift = base.join("w").join(FOLDER_NAME_FORKLIFT_ROOT);
        let _ = forklift_core::util::file_utils::remove_file(forklift.join("format.lock"));
        std::fs::set_permissions(&forklift, std::fs::Permissions::from_mode(0o555)).unwrap();

        let error = resolve_handle(&state, &warehouse_params("w")).err().unwrap();
        std::fs::set_permissions(&forklift, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(error.0, StatusCode::INTERNAL_SERVER_ERROR, "{}", error.1);

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A served warehouse keeps its format lease until it is let go: an upgrade cannot start under
    /// it, and can once the server has stopped serving it.
    ///
    /// Revert: let `serving` drop the lease it took → the exclusive lock lands while served → red.
    #[test]
    fn a_served_warehouse_holds_its_format_until_it_is_let_go() {
        let base = scratch_dir("format-lease");
        let state = capped_state(&base, 1, &["w1", "w2"]);
        let exclusive = |id: &str| {
            let file = std::fs::File::open(
                base.join(id).join(FOLDER_NAME_FORKLIFT_ROOT).join("format.lock"),
            )
            .unwrap();
            file.try_lock().is_ok()
        };

        drop(resolve_handle(&state, &warehouse_params("w1")).unwrap());
        assert!(!exclusive("w1"), "serving w1 holds its format");

        drop(resolve_handle(&state, &warehouse_params("w2")).unwrap());
        assert!(exclusive("w1"), "w1 was let go");
        assert!(!exclusive("w2"));

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A warehouse a request still holds is never let go, however full the registry; an idle one
    /// is, and letting it go releases its serve lock.
    ///
    /// Revert: `make_room` stops requiring `strong_count == 1` → the held `w1` is let go while its
    /// handle (and serve lock) lives on, so resolving `w1` again is refused by its own stale serve
    /// lock instead of returning the held handle → red.
    #[test]
    fn a_busy_warehouse_is_never_let_go_and_an_idle_one_is() {
        let base = scratch_dir("cap-busy-idle");
        let state = capped_state(&base, 1, &["w1", "w2", "w3"]);

        let held = resolve_handle(&state, &warehouse_params("w1")).unwrap();

        // Nothing is idle, so w2 is admitted over the cap rather than refused.
        drop(resolve_handle(&state, &warehouse_params("w2")).unwrap());
        assert_eq!(live_ids(&state), ["w1", "w2"].map(String::from).into());

        // w2 is idle now, w1 is not: serving w3 lets exactly w2 go.
        drop(resolve_handle(&state, &warehouse_params("w3")).unwrap());
        assert_eq!(live_ids(&state), ["w1", "w3"].map(String::from).into());
        assert!(!serve_lock_held(&base, "w2"), "a warehouse let go releases its serve lock");
        assert!(serve_lock_held(&base, "w1"));

        let again = resolve_handle(&state, &warehouse_params("w1"))
            .unwrap_or_else(|e| panic!("the busy warehouse must still be live: {:?}", e));
        assert!(Arc::ptr_eq(&held, &again), "one handle per warehouse, still the held one");

        // A warehouse that was let go is served again, under a new serve lock.
        drop((held, again));
        resolve_handle(&state, &warehouse_params("w2")).unwrap();
        assert!(serve_lock_held(&base, "w2"));

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A warehouse that cannot be served (here: under `gc`, which holds its serve lock) is refused
    /// without letting a live one go for it.
    ///
    /// Revert: `open_warehouse` makes room before serving → the idle `w1` is let go for a
    /// warehouse that is then refused → red.
    #[test]
    fn a_refused_warehouse_costs_no_live_one_its_place() {
        let base = scratch_dir("cap-refused");
        let state = capped_state(&base, 1, &["w1", "busy"]);
        let gc = {
            let _scope = StorageRootScope::enter(&base.join("busy"));
            ServeLock::acquire().unwrap()
        };

        drop(resolve_handle(&state, &warehouse_params("w1")).unwrap());
        let refused = resolve_handle(&state, &warehouse_params("busy")).err().expect("refused");
        assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE, "{}", refused.1);
        assert_eq!(live_ids(&state), ["w1"].map(String::from).into());

        drop((gc, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// Only a holder makes a warehouse busy. With its serve lock or its store held by another
    /// process it is refused as busy; with either sidecar unopenable (a folder in its place, which
    /// every platform refuses to open as a file) it is refused as unreadable, naming the sidecar,
    /// since no wait mends that. A client is answered a 500 whose body names no path on this host.
    ///
    /// Revert: map a serve-lock or store-access error to busy, whatever it is → the unopenable
    /// sidecar reads as busy → red.
    #[tokio::test]
    async fn only_a_held_lock_makes_a_warehouse_busy_and_an_unopenable_sidecar_is_unreadable() {
        let base = scratch_dir("lock-unopenable");
        let root = base.join("wh");
        mark_warehouse(&root);
        let forklift = root.join(FOLDER_NAME_FORKLIFT_ROOT);

        for sidecar in ["serve.lock", "store-access.lock"] {
            let held = {
                let _scope = StorageRootScope::enter(&root);
                match sidecar {
                    "serve.lock" => {
                        Box::new(ServeLock::acquire().unwrap()) as Box<dyn std::any::Any>
                    }
                    _ => Box::new(StoreAccessLock::try_exclusive().unwrap()),
                }
            };
            let refused = WarehouseHandle::serving(root.clone(), false)
                .err()
                .expect("a held lock is refused");
            assert!(matches!(refused, ServingRefusal::Busy(_)), "{}: {:?}", sidecar, refused);
            drop(held);

            let path = forklift.join(sidecar);
            let _ = forklift_core::util::file_utils::remove_file(&path);
            std::fs::create_dir(&path).unwrap();
            match WarehouseHandle::serving(root.clone(), false)
                .err()
                .expect("an unopenable sidecar is refused")
            {
                ServingRefusal::Unreadable(reason) => {
                    assert!(
                        reason.contains(&*path.to_string_lossy()),
                        "{}: the reason names the sidecar: {}",
                        sidecar,
                        reason
                    );
                    let response = error_response(damage_refusal(reason));
                    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR, "{}", sidecar);
                    let body = body_text(response).await;
                    assert!(
                        !body.contains(&*root.to_string_lossy())
                            && body.contains("operator can find the cause"),
                        "{}: the client is told the server failed, and no path: {}",
                        sidecar,
                        body
                    );
                }
                other => panic!(
                    "{}: an unopenable sidecar is refused as unreadable, not {:?}",
                    sidecar, other
                ),
            }
            forklift_core::util::file_utils::remove_dir(&path).unwrap();
        }
        // A drained handle's retake: a deleter's hold waits, an unopenable sidecar is its own error
        // naming the file, and once mended the hold is taken back.
        let handle = WarehouseHandle::serving(root.clone(), false)
            .expect("served once the sidecars open again");
        *handle.store_access.lock().unwrap() = None;
        let path = forklift.join("store-access.lock");
        let exclusive = {
            let _scope = StorageRootScope::enter(&root);
            StoreAccessLock::try_exclusive().unwrap()
        };
        assert_eq!(retake_once(&handle), Ok(false), "a deleter's hold is waited out");
        drop(exclusive);
        forklift_core::util::file_utils::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        match retake_once(&handle) {
            Err(error) => assert!(
                error.contains(&*path.to_string_lossy()),
                "the retake names the sidecar: {}",
                error
            ),
            other => panic!("an unopenable sidecar is no other process's hold: {:?}", other),
        }
        forklift_core::util::file_utils::remove_dir(&path).unwrap();
        assert_eq!(retake_once(&handle), Ok(true), "taken back once the sidecar opens");
        assert!(handle.store_access.lock().unwrap().is_some());
        drop(handle);

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// Restrict the fetch scope of the warehouse at `root`, as `clone --only src` does.
    fn make_sparse(root: &std::path::Path) {
        mark_warehouse_as(root, "sparse");
        let _scope = StorageRootScope::enter(root);
        scope_utils::set_fetch_scope(&scope_utils::PathScope::from_prefixes(["src"])).unwrap();
    }

    /// A sparse warehouse is never served, and the refusal is a 409 naming it as sparse rather than
    /// the 503 a busy one gets. A full warehouse beside it is served.
    ///
    /// Revert: drop the sparse check from `serving` → `sparse` is served and becomes live → red.
    #[test]
    fn a_sparse_warehouse_is_refused_with_a_409() {
        let base = scratch_dir("sparse-multi");
        let state = capped_state(&base, 4, &["full", "sparse"]);
        make_sparse(&base.join("sparse"));

        // A scope prune holding the store exclusively does not mask the answer as "busy".
        let pruning = {
            let _scope = StorageRootScope::enter(&base.join("sparse"));
            StoreAccessLock::try_exclusive().expect("exclusive hold")
        };
        let refused = resolve_handle(&state, &warehouse_params("sparse")).err().expect("refused");
        assert_eq!(refused.0, StatusCode::CONFLICT, "{}", refused.1);
        drop(pruning);

        let refused = resolve_handle(&state, &warehouse_params("sparse")).err().expect("refused");
        assert_eq!(refused.0, StatusCode::CONFLICT, "{}", refused.1);
        assert!(
            refused.1.starts_with("Warehouse \"sparse\" is a partial warehouse"),
            "{}",
            refused.1
        );
        assert!(refused.1.contains("without --only or --cache"), "{}", refused.1);
        assert!(!serve_lock_held(&base, "sparse"), "a refused warehouse keeps no serve lock");

        drop(resolve_handle(&state, &warehouse_params("full")).unwrap());
        assert_eq!(live_ids(&state), ["full"].map(String::from).into());

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// The single-root path gets the same refusal from the same funnel, for a sparse root and a
    /// cache, and a warehouse marker that cannot be read is refused rather than read as full. A
    /// sparse root is partial whatever its fetch scope holds.
    ///
    /// Revert: drop the sparse check from `serving` → the sparse root is served → red. Revert:
    /// refuse only a sparse mode → the cache root is served → red. Revert: read an unreadable
    /// marker as full → the cache is served → red. Revert: judge the root by its fetch scope rather
    /// than its mode → the garbled and `gone` roots are refused as unreadable → red.
    #[test]
    fn serving_refuses_a_partial_root_and_an_unreadable_scope_or_marker() {
        let base = scratch_dir("sparse-single");

        let full = base.join("full");
        mark_warehouse(&full);
        drop(WarehouseHandle::serving(full.clone(), false).expect("a full root is served"));

        let sparse = base.join("sparse");
        mark_warehouse(&sparse);
        make_sparse(&sparse);
        let refused = WarehouseHandle::serving(sparse.clone(), false)
            .err()
            .expect("a sparse root is refused");
        assert!(matches!(refused, ServingRefusal::Partial), "{:?}", refused);
        let message = refused.message("\"/srv/wh\"");
        assert!(message.starts_with("\"/srv/wh\" is a partial warehouse"), "{}", message);

        // A cache holds its full fetch scope, so only its marker says it may lack content.
        let cache = base.join("cache");
        mark_warehouse_as(&cache, "cache");
        let refused =
            WarehouseHandle::serving(cache.clone(), false).err().expect("a cache root is refused");
        assert!(matches!(refused, ServingRefusal::Partial), "{:?}", refused);

        // A marker whose mode this build cannot read is refused rather than read as full.
        mark_warehouse_as(&cache, "shallow");
        let refused =
            WarehouseHandle::serving(cache, false).err().expect("an unreadable marker is refused");
        assert!(matches!(refused, ServingRefusal::Unreadable(_)), "{:?}", refused);

        let garbled = base.join("garbled");
        mark_warehouse(&garbled);
        make_sparse(&garbled);
        {
            let _scope = StorageRootScope::enter(&garbled);
            std::fs::write(scope_utils::fetch_scope_path(), b"not a scope file").unwrap();
        }
        let refused =
            WarehouseHandle::serving(garbled, false).err().expect("an unreadable scope is refused");
        assert!(matches!(refused, ServingRefusal::Partial), "{:?}", refused);

        // The mode is recorded in the marker, so neither deleting a sparse root's fetch scope nor
        // placing one in a full root makes either servable or reads either as full. The sparse one
        // is partial still; the full one is damaged.
        let gone = base.join("gone");
        mark_warehouse(&gone);
        make_sparse(&gone);
        forklift_core::util::file_utils::remove_file(
            gone.join(FOLDER_NAME_FORKLIFT_ROOT).join("config").join("fetch-scope"),
        )
        .unwrap();
        let refused = WarehouseHandle::serving(gone, false)
            .err()
            .expect("a sparse root without its scope is refused");
        assert!(matches!(refused, ServingRefusal::Partial), "{:?}", refused);

        let stray = base.join("stray");
        mark_warehouse(&stray);
        std::fs::write(
            stray.join(FOLDER_NAME_FORKLIFT_ROOT).join("config").join("fetch-scope"),
            b"",
        )
        .unwrap();
        let refused = WarehouseHandle::serving(stray, false)
            .err()
            .expect("a full root with a fetch scope is refused");
        assert!(
            matches!(&refused, ServingRefusal::Unreadable(reason) if reason.contains("holds a fetch scope")
            && forklift_core::error::frames_code(reason, forklift_core::error::RefusalCode::FetchScopeStray)),
            "{:?}",
            refused
        );

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// Write the sealed-object record of the warehouse at `root` as the header and one frame per op,
    /// with no origin in sight: the record is read, never inferred from the mode.
    fn write_sealed(root: &std::path::Path, ops: &[(sealed_utils::SealOp, &str)]) {
        let _scope = StorageRootScope::enter(root);
        let mut bytes = sealed_utils::header_bytes();
        for (op, hash) in ops {
            bytes.extend(sealed_utils::encode_frame(*op, hash).unwrap());
        }
        std::fs::write(sealed_utils::sealed_path(), bytes).unwrap();
    }

    /// A root marked full whose sealed-object record holds an object is refused, as a partial one
    /// is: it holds that object by hash alone. One whose record replays to nothing is served, and
    /// one whose record cannot be read is refused rather than read as empty.
    ///
    /// Revert: drop the sealed check from `serving` → `sealed` is served → red. Revert: refuse a
    /// root that merely has a record file → `emptied` (a record and its removal) is refused → red.
    /// Revert: read an unreadable record as empty (`unwrap_or_default`) → `garbled` is served →
    /// red. Revert: drop the origin check → `origined` is served → red. A torn append after frames
    /// that replay to nothing reads as nothing recorded, so `emptied` is served with one.
    #[test]
    fn serving_refuses_a_full_root_whose_sealed_record_holds_an_object() {
        use sealed_utils::SealOp;
        let base = scratch_dir("sealed-single");
        let one = "1".repeat(64);
        let two = "2".repeat(64);

        let sealed = base.join("sealed");
        mark_warehouse(&sealed);
        write_sealed(
            &sealed,
            &[(SealOp::Record, &one), (SealOp::Record, &two), (SealOp::Remove, &two)],
        );
        let refused = WarehouseHandle::serving(sealed.clone(), false)
            .err()
            .expect("a sealed root is refused");
        assert!(matches!(refused, ServingRefusal::Sealed(1)), "{:?}", refused);
        let message = refused.message("\"/srv/wh\"");
        assert!(
            message.starts_with("\"/srv/wh\" records 1 object it holds by hash alone"),
            "{}",
            message
        );
        assert!(
            message.contains(
                "clone the warehouse it was copied from again, from its server, into a new root"
            ),
            "{}",
            message
        );
        assert!(!root_serve_lock_held(&sealed), "a refused root keeps no serve lock");

        let emptied = base.join("emptied");
        mark_warehouse(&emptied);
        write_sealed(&emptied, &[(SealOp::Record, &one), (SealOp::Remove, &one)]);
        {
            let _scope = StorageRootScope::enter(&emptied);
            let mut torn = sealed_utils::encode_frame(SealOp::Record, &two).unwrap();
            torn.truncate(torn.len() / 2);
            let mut bytes = std::fs::read(sealed_utils::sealed_path()).unwrap();
            bytes.extend(torn);
            std::fs::write(sealed_utils::sealed_path(), bytes).unwrap();
        }
        drop(
            WarehouseHandle::serving(emptied, false)
                .expect("a record that replays to nothing is served"),
        );

        let garbled = base.join("garbled");
        mark_warehouse(&garbled);
        {
            let _scope = StorageRootScope::enter(&garbled);
            std::fs::write(sealed_utils::sealed_path(), b"/forklift-sealed 999\n").unwrap();
        }
        let refused = WarehouseHandle::serving(garbled, false)
            .err()
            .expect("an unreadable record is refused");
        assert!(
            matches!(&refused, ServingRefusal::Unreadable(reason) if reason.contains("sealed-object record")),
            "{:?}",
            refused
        );

        // An origin is what lets a new entry be recorded, so a full root that records one is
        // refused even with nothing recorded yet.
        let origined = base.join("origined");
        mark_warehouse(&origined);
        {
            let _scope = StorageRootScope::enter(&origined);
            origin_utils::write_for_tests("http://origin.example");
        }
        let refused = WarehouseHandle::serving(origined, false)
            .err()
            .expect("a root recording an origin is refused");
        assert!(matches!(refused, ServingRefusal::Origin), "{:?}", refused);
        let message = refused.message("Warehouse \"origined\"");
        assert!(
            message.starts_with("Warehouse \"origined\" records an origin (.forklift/origin)"),
            "{}",
            message
        );
        assert!(message.contains("Clone that origin again into a new root"), "{}", message);
        assert!(
            !message.contains("origin.example"),
            "the origin URL never reaches a client: {}",
            message
        );

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A full root lacking content its unavailable record lists is refused, counting only the
    /// absent entries: one whose object it holds again is served. One whose record cannot be read
    /// is refused as unreadable, and a multi-warehouse server answers the refusal with a 409.
    ///
    /// Revert: drop the check → the root lacking the content is served → red; count every entry →
    /// the root holding its content is refused → red; read a garbled record as empty → served → red;
    /// map `Unavailable` to a 500 → red on its status.
    #[test]
    fn serving_refuses_a_root_lacking_content_its_unavailable_record_lists() {
        use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
        use forklift_core::model::blob::Blob;
        let base = scratch_dir("unavailable");
        let absent = "1".repeat(64);
        let entry = |hash: &str| (hash.to_string(), "DMCA notice 5".to_string());

        let lacking = base.join("lacking");
        mark_warehouse(&lacking);
        let present = {
            let _scope = StorageRootScope::enter(&lacking);
            let mut blob = LooseObjectBuilder::build_blob(&Blob { content: b"came back".to_vec() });
            blob.store().unwrap();
            unavailable::record([entry(&absent), entry(&blob.hash)]).unwrap();
            blob.hash
        };
        let refused = WarehouseHandle::serving(lacking.clone(), false)
            .err()
            .expect("a root lacking content is refused");
        assert!(matches!(refused, ServingRefusal::Unavailable(1)), "{:?}", refused);
        let message = refused.message("\"/srv/wh\"");
        assert!(
            message.starts_with("\"/srv/wh\" lacks 1 file its record of unavailable content lists"),
            "{}",
            message
        );
        assert!(
            message.contains("Load the missing files' bytes into this warehouse"),
            "{}",
            message
        );
        assert!(!root_serve_lock_held(&lacking), "a refused root keeps no serve lock");

        let back = base.join("back");
        mark_warehouse(&back);
        {
            let _scope = StorageRootScope::enter(&back);
            let mut blob = LooseObjectBuilder::build_blob(&Blob { content: b"came back".to_vec() });
            blob.store().unwrap();
            unavailable::record([entry(&present)]).unwrap();
        }
        drop(
            WarehouseHandle::serving(back, false)
                .expect("a root holding every listed object is served"),
        );

        let garbled = base.join("garbled");
        mark_warehouse(&garbled);
        std::fs::write(
            garbled.join(FOLDER_NAME_FORKLIFT_ROOT).join("unavailable"),
            b"/forklift-unavailable 999\n",
        )
        .unwrap();
        let refused = WarehouseHandle::serving(garbled, false)
            .err()
            .expect("an unreadable record is refused");
        assert!(
            matches!(&refused, ServingRefusal::Unreadable(reason) if reason.contains("cannot get")),
            "{:?}",
            refused
        );

        let multi = base.join("multi");
        let state = capped_state(&multi, 4, &["lacking"]);
        {
            let _scope = StorageRootScope::enter(&multi.join("lacking"));
            unavailable::record([entry(&absent)]).unwrap();
        }
        let refused = resolve_handle(&state, &warehouse_params("lacking")).err().expect("refused");
        assert_eq!(refused.0, StatusCode::CONFLICT, "{}", refused.1);
        assert!(refused.1.starts_with("Warehouse \"lacking\" lacks 1 file"), "{}", refused.1);

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A root whose record of withheld content a repair left with anything unaccounted that still
    /// is, is not served, and a multi-warehouse server answers that with a 409 naming no path of
    /// its own; a file that is back counts nothing. A root whose record is damaged is refused as
    /// unreadable before it is served, a 503 carrying the record's code.
    ///
    /// Revert: drop the check → the root is served → red; read it before the serve lock → no red
    /// here, pinned by review of where it sits; map `Unaccounted` to a 500 → red on its status.
    #[test]
    fn serving_refuses_a_root_a_repair_left_with_anything_unaccounted() {
        use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
        use forklift_core::model::blob::Blob;
        use forklift_core::util::record_utils;
        let base = scratch_dir("unaccounted");
        let absent = "1".repeat(64);
        let record = |root: &std::path::Path, lines: &[String]| {
            std::fs::write(
                root.join(FOLDER_NAME_FORKLIFT_ROOT).join("withheld"),
                record_utils::to_bytes("withheld", 4, lines),
            )
            .unwrap()
        };

        let unaccounted = base.join("unaccounted");
        mark_warehouse(&unaccounted);
        record(
            &unaccounted,
            &[format!("unaccounted {}", absent), format!("undescended {}", "2".repeat(64))],
        );
        let refused = WarehouseHandle::serving(unaccounted.clone(), false)
            .err()
            .expect("a root left unaccounted is refused");
        assert!(matches!(refused, ServingRefusal::Unaccounted(2)), "{:?}", refused);
        assert_eq!(
            refused.message("Warehouse \"wh\""),
            "Warehouse \"wh\" is not served: a repair of its damaged record of withheld \
            content left 2 files, folders or parts of history unaccounted. A takedown whose entry was lost may be among them, and a client \
            trusts a server to list every file it withholds. `forklift-server withhold list` names each. For a file: put its bytes \
            back from any copy, then run `forklift-server withhold repair` again; or withhold it with `forklift-server withhold add`, if it was taken down or is gone for good (a \
            withholding is never lifted); or, once nothing a sweep keeps (pallets, hauls, bays, staged work) names it, run \
            `forklift-server withhold repair` again, which drops it. For a folder or part of history: put it back from a copy and \
            run the repair again; or run the repair again once nothing a sweep keeps reaches it. Then serve it again."
        );
        assert!(!root_serve_lock_held(&unaccounted), "a refused root keeps no serve lock");

        let back = base.join("back");
        mark_warehouse(&back);
        {
            let _scope = StorageRootScope::enter(&back);
            let mut blob = LooseObjectBuilder::build_blob(&Blob { content: b"came back".to_vec() });
            blob.store().unwrap();
            record(&back, &[format!("unaccounted {}", blob.hash)]);
        }
        drop(
            WarehouseHandle::serving(back, false)
                .expect("a root holding every unaccounted file is served"),
        );

        let damaged = base.join("damaged");
        mark_warehouse(&damaged);
        std::fs::write(
            damaged.join(FOLDER_NAME_FORKLIFT_ROOT).join("withheld"),
            b"/forklift-withheld 4\n",
        )
        .unwrap();
        let refused =
            WarehouseHandle::serving(damaged, false).err().expect("a damaged record is refused");
        assert!(
            matches!(&refused, ServingRefusal::Unreadable(reason) if reason.contains("withheld_damaged")),
            "{:?}",
            refused
        );

        let multi = base.join("multi");
        let state = capped_state(&multi, 4, &["lacking", "damaged"]);
        record(&multi.join("lacking"), &[format!("unaccounted {}", absent)]);
        let refused = resolve_handle(&state, &warehouse_params("lacking")).err().expect("refused");
        assert_eq!(refused.0, StatusCode::CONFLICT, "{}", refused.1);
        assert!(refused.1.starts_with("Warehouse \"lacking\" is not served: a repair of its damaged record of withheld content \
            left 1 file, folder or part of history unaccounted."), "{}", refused.1);
        assert!(
            !refused.1.contains(&*multi.to_string_lossy()),
            "no path of the server's: {}",
            refused.1
        );
        std::fs::write(
            multi.join("damaged").join(FOLDER_NAME_FORKLIFT_ROOT).join("withheld"),
            b"garbage",
        )
        .unwrap();
        let refused = resolve_handle(&state, &warehouse_params("damaged")).err().expect("refused");
        assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE, "{}", refused.1);

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// Each record a handshake reads that does not parse in a full root is damage only the operator
    /// mends: a `503` carrying the record's code, with no `Retry-After`, no path of the server's,
    /// and `forklift heal` as the step only where heal mends that damage.
    ///
    /// Revert: frame none of them in their readers → a `500` with no code → red on each.
    /// Revert: name `forklift heal` for every sealed or unavailable failure → the other-version
    /// records carry it → red. Revert: keep the readers' own words (`damage_message`) → their paths
    /// reach the client → red. Revert: add `Retry-After` to every 503 → red.
    #[tokio::test]
    async fn a_root_whose_gate_records_do_not_parse_refuses_with_their_codes_and_no_retry() {
        use sealed_utils::SealOp;
        let base = scratch_dir("gate-damage");
        let one = "1".repeat(64);
        let forklift = |id: &str| base.join(id).join(FOLDER_NAME_FORKLIFT_ROOT);

        // (warehouse, the damage, its code, whether heal is the step)
        let cases: [(&str, &str, &str, bool); 8] = [
            ("stray", "a fetch scope in a full root", "fetch_scope_stray", false),
            ("sealed-cut", "a sealed record damaged past a frame", "sealed_damaged", true),
            ("sealed-newer", "a sealed record another version wrote", "sealed_damaged", false),
            (
                "unavailable-entry",
                "an unavailable record with a bad entry",
                "unavailable_damaged",
                true,
            ),
            (
                "unavailable-newer",
                "an unavailable record a newer version wrote",
                "unavailable_damaged",
                false,
            ),
            ("origin", "an origin record that does not parse", "origin_damaged", false),
            (
                "applied-entry",
                "a record of applied redactions with a bad entry",
                "redactions_applied_damaged",
                true,
            ),
            (
                "applied-newer",
                "a record of applied redactions a newer version wrote",
                "redactions_applied_damaged",
                false,
            ),
        ];
        let state = Arc::new(capped_state(&base, 8, &cases.map(|(id, ..)| id)));

        std::fs::write(forklift("stray").join("config").join("fetch-scope"), b"").unwrap();
        {
            let _scope = StorageRootScope::enter(&base.join("sealed-cut"));
            let mut bytes = sealed_utils::header_bytes();
            bytes.extend(sealed_utils::encode_frame(SealOp::Record, &one).unwrap());
            bytes.extend(vec![0xab; 70_000]);
            std::fs::write(sealed_utils::sealed_path(), bytes).unwrap();
        }
        {
            let _scope = StorageRootScope::enter(&base.join("sealed-newer"));
            std::fs::write(sealed_utils::sealed_path(), b"/forklift-sealed 999\n").unwrap();
        }
        {
            let _scope = StorageRootScope::enter(&base.join("unavailable-entry"));
            unavailable::record([(one.clone(), "DMCA notice 5".to_string())]).unwrap();
        }
        let mut entry = std::fs::read(forklift("unavailable-entry").join("unavailable")).unwrap();
        entry.extend(b"not an entry\n");
        std::fs::write(forklift("unavailable-entry").join("unavailable"), entry).unwrap();
        std::fs::write(
            forklift("unavailable-newer").join("unavailable"),
            forklift_core::util::record_utils::with_digest(b"/forklift-unavailable 999\n".to_vec()),
        )
        .unwrap();
        std::fs::write(forklift("origin").join("origin"), b"not a record").unwrap();
        for (id, text) in [
            ("applied-entry", "/forklift-redactions-applied 2\nnot a hash\n"),
            ("applied-newer", "/forklift-redactions-applied 999\n"),
        ] {
            std::fs::write(
                forklift(id).join("redactions-applied"),
                forklift_core::util::record_utils::with_digest(text.as_bytes().to_vec()),
            )
            .unwrap();
        }

        for (id, what, code, heal) in cases {
            let response = get_warehouse(State(Arc::clone(&state)), Path(warehouse_params(id)))
                .await
                .into_response();

            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{}", what);
            assert!(
                response.headers().get(axum::http::header::RETRY_AFTER).is_none(),
                "{}: no wait mends it",
                what
            );
            let body = body_text(response).await;
            let error: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(error["code"], code, "{}: {}", what, body);
            assert_eq!(
                error["next_step"],
                if heal { "forklift heal" } else { "" },
                "{}: {}",
                what,
                body
            );
            assert!(
                !body.contains(base.to_string_lossy().as_ref()),
                "{}: no server path: {}",
                what,
                body
            );
        }

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// The unavailable record reads, but the store cannot say whether an object it lists is held
    /// (an unparseable pack index might hold it): that is no damage to the record, so the refusal
    /// carries no `unavailable_damaged` frame and is answered as the store error it is.
    ///
    /// Revert: frame every `absent_count` failure as the record's damage → red.
    #[test]
    fn a_store_error_counting_unavailable_content_is_not_the_records_damage() {
        let root = scratch_dir("unavailable-store-error");
        mark_warehouse(&root);
        {
            let _scope = StorageRootScope::enter(&root);
            unavailable::record([("1".repeat(64), "DMCA notice 5".to_string())]).unwrap();
            let pack = forklift_core::util::file_utils::get_path_objects_root().join("pack");
            std::fs::create_dir_all(&pack).unwrap();
            std::fs::write(pack.join("pack-garbage.idx"), b"not an index").unwrap();
        }

        let refused =
            WarehouseHandle::serving(root.clone(), false).err().expect("the count cannot be made");
        let ServingRefusal::Unreadable(reason) = &refused else { panic!("{:?}", refused) };
        assert!(reason.contains("could not be parsed"), "{}", reason);
        assert!(
            !forklift_core::error::frames_code(
                reason,
                forklift_core::error::RefusalCode::UnavailableDamaged
            ),
            "{}",
            reason
        );
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// The same store error, met by a multi-warehouse server's gate, is answered as a `500` that
    /// names nothing of the server's: not the pack index the reader named, nor the warehouse's
    /// directory, and no code.
    ///
    /// The handler's own error is checked first, so the `500` is the gate's over this index and not
    /// any other.
    ///
    /// Revert: answer a `500` with the handler's message (`error_body`) → the index path reaches
    /// the client → red.
    #[tokio::test]
    async fn a_store_error_at_the_gate_is_a_500_that_names_no_server_path() {
        let base = scratch_dir("gate-store-error");
        let state = Arc::new(capped_state(&base, 4, &["w"]));
        {
            let _scope = StorageRootScope::enter(&base.join("w"));
            unavailable::record([("1".repeat(64), "DMCA notice 5".to_string())]).unwrap();
            let pack = forklift_core::util::file_utils::get_path_objects_root().join("pack");
            std::fs::create_dir_all(&pack).unwrap();
            std::fs::write(pack.join("pack-garbage.idx"), b"not an index").unwrap();
        }

        let probe = Arc::new(capped_state(&base, 4, &["w"]));
        let refused = resolve_handle(&probe, &warehouse_params("w")).map(|_| ()).unwrap_err();
        assert_eq!(refused.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            refused.1.contains("pack-garbage.idx") && refused.1.contains("could not be parsed"),
            "{}",
            refused.1
        );
        drop(probe);

        let response = get_warehouse(State(Arc::clone(&state)), Path(warehouse_params("w")))
            .await
            .into_response();

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = body_text(response).await;
        let error: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            error["error"],
            "The server failed to answer the request. Its operator can find the cause in the server's log.",
            "{}",
            body
        );
        assert!(error.get("code").is_none() && error.get("next_step").is_none(), "{}", body);
        assert!(
            !body.contains("pack-garbage") && !body.contains(base.to_string_lossy().as_ref()),
            "{}",
            body
        );

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A multi-warehouse server refused a warehouse's serve lock answers a `503` that names nothing
    /// of the server's: the lock's own words name its file and the process holding it.
    ///
    /// Revert: put the lock's reason in the `503` → the base directory reaches the client → red.
    #[test]
    fn a_busy_warehouse_is_refused_without_the_locks_words() {
        let base = scratch_dir("busy-no-path");
        let state = Arc::new(capped_state(&base, 4, &["w"]));
        let held = {
            let _scope = StorageRootScope::enter(&base.join("w"));
            ServeLock::acquire().unwrap()
        };

        let refused = resolve_handle(&state, &warehouse_params("w")).map(|_| ()).unwrap_err();

        assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            refused.1.starts_with(
                "Warehouse \"w\" is temporarily unavailable: the server could not take its locks"
            ),
            "{}",
            refused.1
        );
        assert!(!refused.1.contains(base.to_string_lossy().as_ref()), "{}", refused.1);

        drop((held, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A first serve that finds a command writing to the warehouse (a bay holding its ref lock)
    /// answers a `503` that says so, not one blaming the locks serving keeps: none was refused.
    ///
    /// Revert: map `mark_served`'s `false` back to `Busy` → the `503` blames the locks → red. The
    /// hold is taken on this thread: a second handle on the lock file conflicts with it all the same.
    #[test]
    fn a_first_serve_during_a_write_says_a_command_is_writing_to_it() {
        let base = scratch_dir("busy-changing");
        let state = Arc::new(capped_state(&base, 4, &["w"]));
        let held = {
            let _scope = StorageRootScope::enter(&base.join("w"));
            forklift_core::util::lock_utils::RefLock::acquire().unwrap()
        };

        let refused = resolve_handle(&state, &warehouse_params("w")).map(|_| ()).unwrap_err();

        assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            refused.1,
            "Warehouse \"w\" is temporarily unavailable: a command on the server is writing to it. \
            Try again once it finishes."
        );

        drop(held);
        drop(resolve_handle(&state, &warehouse_params("w")).expect("served once the command ends"));
        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A partial root is refused as partial before any record is read, so its damage is never
    /// answered as damage: its sealed record is appended to while it runs.
    ///
    /// Revert: read the sealed record before the mode → the cache's damaged record answers a
    /// `503` → red.
    #[test]
    fn a_partial_roots_damaged_sealed_record_is_refused_as_partial() {
        let root = scratch_dir("cache-sealed-damage");
        mark_warehouse_as(&root, "cache");
        {
            let _scope = StorageRootScope::enter(&root);
            std::fs::write(sealed_utils::sealed_path(), b"/forklift-sealed 999\n").unwrap();
        }

        let refused =
            WarehouseHandle::serving(root.clone(), false).err().expect("a cache root is refused");
        assert!(matches!(refused, ServingRefusal::Partial), "{:?}", refused);
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A multi-warehouse server refuses a sealed root, and one that records an origin, with the 409
    /// a partial one gets, keeps no serve lock for either and makes neither live; a full one beside
    /// them is served.
    ///
    /// Revert: map `Sealed` (or `Origin`) to the 500 of an unreadable root → red on its status.
    #[test]
    fn a_multi_server_refuses_a_sealed_warehouse_with_a_409() {
        let base = scratch_dir("sealed-multi");
        let state = capped_state(&base, 4, &["full", "sealed", "origined"]);
        write_sealed(&base.join("sealed"), &[(sealed_utils::SealOp::Record, &"3".repeat(64))]);
        {
            let _scope = StorageRootScope::enter(&base.join("origined"));
            origin_utils::write_for_tests("http://origin.example");
        }

        let refused = resolve_handle(&state, &warehouse_params("sealed")).err().expect("refused");
        assert_eq!(refused.0, StatusCode::CONFLICT, "{}", refused.1);
        assert!(
            refused.1.starts_with("Warehouse \"sealed\" records 1 object it holds by hash alone"),
            "{}",
            refused.1
        );
        assert!(!serve_lock_held(&base, "sealed"), "a refused warehouse keeps no serve lock");

        let refused = resolve_handle(&state, &warehouse_params("origined")).err().expect("refused");
        assert_eq!(refused.0, StatusCode::CONFLICT, "{}", refused.1);
        assert!(
            refused.1.starts_with("Warehouse \"origined\" records an origin (.forklift/origin)"),
            "{}",
            refused.1
        );
        assert!(!serve_lock_held(&base, "origined"), "a refused warehouse keeps no serve lock");

        drop(resolve_handle(&state, &warehouse_params("full")).unwrap());
        assert_eq!(live_ids(&state), ["full"].map(String::from).into());

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A multi-warehouse server refuses an unfinished clone (503) as single mode does: it has
    /// not finished fetching, so what it holds cannot be trusted yet. A sparse root whose fetch scope
    /// cannot be read is still partial: a 409.
    ///
    /// Revert: drop the clone gate from `serving` → `unfinished` is served → red.
    #[test]
    fn a_multi_server_refuses_an_unfinished_franchise_and_a_sparse_root_with_an_unreadable_scope() {
        let base = scratch_dir("unfinished-multi");
        let state = capped_state(&base, 4, &["unfinished", "garbled"]);

        let forklift = base.join("unfinished").join(FOLDER_NAME_FORKLIFT_ROOT);
        std::fs::write(franchise_utils::record_path(&forklift), b"torn").unwrap();
        let refused =
            resolve_handle(&state, &warehouse_params("unfinished")).err().expect("refused");
        assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE, "{}", refused.1);
        assert!(
            refused.1.starts_with("Warehouse \"unfinished\" is temporarily unavailable"),
            "{}",
            refused.1
        );
        assert!(
            !refused.1.contains(&*base.to_string_lossy()),
            "no server path reaches the client: {}",
            refused.1
        );
        assert!(!serve_lock_held(&base, "unfinished"), "a refused warehouse keeps no serve lock");

        make_sparse(&base.join("garbled"));
        {
            let _scope = StorageRootScope::enter(&base.join("garbled"));
            std::fs::write(scope_utils::fetch_scope_path(), b"not a scope file").unwrap();
        }
        let refused = resolve_handle(&state, &warehouse_params("garbled")).err().expect("refused");
        assert_eq!(refused.0, StatusCode::CONFLICT, "{}", refused.1);

        assert!(live_ids(&state).is_empty());
        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// The idle warehouse let go is the least recently resolved one.
    ///
    /// Revert: `get` stops marking the entry as used → `a` is the oldest insert and is let go
    /// instead of `b` → red.
    #[test]
    fn the_least_recently_used_idle_warehouse_goes_first() {
        let base = scratch_dir("cap-lru");
        let state = capped_state(&base, 2, &["a", "b", "c"]);

        drop(resolve_handle(&state, &warehouse_params("a")).unwrap());
        drop(resolve_handle(&state, &warehouse_params("b")).unwrap());
        drop(resolve_handle(&state, &warehouse_params("a")).unwrap());
        drop(resolve_handle(&state, &warehouse_params("c")).unwrap());

        assert_eq!(live_ids(&state), ["a", "c"].map(String::from).into());

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// The handshake reports a withheld hash's deletion owed while the store holds a copy, and
    /// done once it holds none.
    ///
    /// Revert: report every withheld hash deleted → the stored one is not `deletion_owed`.
    #[test]
    fn the_handshake_owes_a_withheld_deletion_while_a_copy_is_stored() {
        let root = scratch_dir("withheld-handshake");
        let _scope = StorageRootScope::enter(&root);
        warehouse_utils::prepare_warehouse(warehouse_utils::PrepareMode::Full).unwrap();

        let bytes: &[u8] = &object_utils::blob_bytes(b"a withheld copy still stored");
        let stored = object_utils::hash_object_bytes(bytes);
        object_utils::store_object_bytes(&stored, bytes).unwrap();
        let gone = object_utils::hash_object_bytes(&object_utils::blob_bytes(b"never stored here"));
        withholding::withhold(&stored, "statement").unwrap();
        withholding::withhold(&gone, "statement").unwrap();

        let states: HashMap<String, ServedWithholdingState> = served_withheld()
            .unwrap()
            .into_iter()
            .map(|served| (served.hash, served.state))
            .collect();
        assert!(matches!(states[&stored], ServedWithholdingState::DeletionOwed));
        assert!(matches!(states[&gone], ServedWithholdingState::Deleted));

        drop(_scope);
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A withheld recipe the store no longer holds is still owed while the chunk journal owes a
    /// chunk of it the store holds, as a deletion cut short between its passes leaves it.
    ///
    /// Revert: judge a withheld hash by its object alone → the recipe reads `deleted`.
    #[test]
    fn the_handshake_owes_a_withheld_deletion_while_a_chunk_of_it_is_owed() {
        let root = scratch_dir("withheld-handshake-chunks");
        let _scope = StorageRootScope::enter(&root);
        warehouse_utils::prepare_warehouse(warehouse_utils::PrepareMode::Full).unwrap();

        let chunk_bytes: &[u8] = &object_utils::blob_bytes(b"a chunk the journal still owes");
        let chunk = object_utils::hash_object_bytes(chunk_bytes);
        object_utils::store_object_bytes(&chunk, chunk_bytes).unwrap();
        let recipe =
            object_utils::hash_object_bytes(&object_utils::blob_bytes(b"a deleted recipe"));
        withholding::withhold(&recipe, "statement").unwrap();
        let journal = forklift_core::util::record_utils::to_bytes(
            "redactions-chunks-owed",
            2,
            [format!("{} {}", recipe, chunk)],
        );
        std::fs::write(
            root.join(FOLDER_NAME_FORKLIFT_ROOT).join("redactions-chunks-owed"),
            journal,
        )
        .unwrap();
        assert_eq!(redaction_deleter::recipes_owing_chunks().unwrap(), [recipe.clone()].into());

        let served = served_withheld().unwrap();

        assert_eq!(served.len(), 1);
        assert!(matches!(served[0].state, ServedWithholdingState::DeletionOwed));

        drop(_scope);
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// Letting a warehouse go forgets its cached packs. Once it is not live, another process may
    /// delete packed objects (a full repack), and a cached pack set is trusted on a hit, so a kept
    /// one would answer "present" for an object that is gone — to a client deciding what to
    /// upload, and to the closure check of a ref update.
    ///
    /// Revert: `let_go` stops calling `pack_utils::invalidate_cache` → the deleted object still
    /// reads present → red.
    #[test]
    fn a_warehouse_let_go_forgets_its_packs() {
        let base = scratch_dir("cap-packs");
        let state = capped_state(&base, 1, &["w1", "w2"]);
        let root = base.join("w1");

        let hash = {
            let _scope = StorageRootScope::enter(&root);
            warehouse_utils::prepare_warehouse(warehouse_utils::PrepareMode::Full).unwrap();
            let bytes: &[u8] = &object_utils::blob_bytes(b"an object only a pack holds");
            let hash = object_utils::hash_object_bytes(bytes);
            object_utils::store_object_bytes(&hash, bytes).unwrap();
            pack_utils::compact(
                false,
                false,
                false,
                &forklift_core::util::progress_utils::Progress::NONE,
            )
            .unwrap();
            hash
        };
        let pack_folder = root.join(FOLDER_NAME_FORKLIFT_ROOT).join("objects").join("pack");
        assert!(std::fs::read_dir(&pack_folder).unwrap().next().is_some(), "the object is packed");

        let present = |state: &AppState| {
            let handle = resolve_handle(state, &warehouse_params("w1")).unwrap();
            let _scope = StorageRootScope::enter(&handle.root);
            file_utils::does_object_exist(&hash).unwrap()
        };
        assert!(present(&state), "served, the packed object is present");

        // w1 is idle, so serving w2 lets it go; then its pack disappears, as a repack run by
        // another process would make it.
        drop(resolve_handle(&state, &warehouse_params("w2")).unwrap());
        assert!(!live_ids(&state).contains("w1"));
        for entry in std::fs::read_dir(&pack_folder).unwrap() {
            forklift_core::util::file_utils::remove_file(entry.unwrap().path()).unwrap();
        }

        assert!(!present(&state), "served again, the deleted object must read missing");

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// Letting a warehouse go forgets the objects and trees this process has read from it too: a
    /// ref update's closure check loads trees through those caches, and both answer a hit without
    /// looking at the disk.
    ///
    /// Revert: `pack_utils::forget_warehouse` stops calling `file_utils::forget_cached_objects`
    /// (or `object_utils::forget_cached_trees`) → the deleted blob (or tree) still loads → red.
    #[test]
    fn a_warehouse_let_go_forgets_the_objects_it_read() {
        let base = scratch_dir("cap-objects");
        let state = capped_state(&base, 1, &["w1", "w2"]);
        let root = base.join("w1");
        {
            let _scope = StorageRootScope::enter(&root);
            warehouse_utils::prepare_warehouse(warehouse_utils::PrepareMode::Full).unwrap();
        }

        let (blob, tree) = {
            let handle = resolve_handle(&state, &warehouse_params("w1")).unwrap();
            let _scope = StorageRootScope::enter(&handle.root);
            let bytes: &[u8] = &object_utils::blob_bytes(b"an object read while served");
            let blob = object_utils::hash_object_bytes(bytes);
            object_utils::store_object_bytes(&blob, bytes).unwrap();
            let tree = object_utils::empty_tree_hash().unwrap();
            file_utils::retrieve_object_by_hash(&blob).unwrap();
            object_utils::load_tree_shared(&tree).unwrap();
            (blob, tree)
        };

        // w1 goes idle and is let go; then its objects disappear, as `gc` would make them.
        drop(resolve_handle(&state, &warehouse_params("w2")).unwrap());
        assert!(!live_ids(&state).contains("w1"));
        let objects = root.join(FOLDER_NAME_FORKLIFT_ROOT).join("objects");
        forklift_core::util::file_utils::remove_dir_all(&objects).unwrap();
        std::fs::create_dir(&objects).unwrap();

        let handle = resolve_handle(&state, &warehouse_params("w1")).unwrap();
        let _scope = StorageRootScope::enter(&handle.root);
        assert!(
            file_utils::retrieve_object_by_hash(&blob).is_err(),
            "the deleted blob must not load"
        );
        assert!(object_utils::load_tree_shared(&tree).is_err(), "the deleted tree must not load");

        drop((_scope, handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// Pack every loose object of the current warehouse.
    fn pack_loose_objects() {
        pack_utils::compact(
            false,
            false,
            false,
            &forklift_core::util::progress_utils::Progress::NONE,
        )
        .unwrap();
    }

    /// Empty the pack folder of the warehouse at `root` behind the process's back, as restoring a
    /// backup in its place does.
    fn lose_the_packs(root: &std::path::Path) {
        let folder = root.join(FOLDER_NAME_FORKLIFT_ROOT).join("objects").join("pack");
        let packs: Vec<_> = std::fs::read_dir(&folder).unwrap().collect();
        assert!(!packs.is_empty(), "there is a pack to lose");
        for pack in packs {
            forklift_core::util::file_utils::remove_file(pack.unwrap().path()).unwrap();
        }
    }

    /// Delete the loose copy of `hash` in the warehouse at `root` behind the process's back.
    fn lose_the_loose_object(root: &std::path::Path, hash: &str) {
        let objects = root.join(FOLDER_NAME_FORKLIFT_ROOT).join("objects");
        forklift_core::util::file_utils::remove_file(objects.join(&hash[..2]).join(&hash[2..]))
            .unwrap();
    }

    /// A parcel of the warehouse at `root` that this process has read, its tree included, from a
    /// pack that is now gone. No part of it is loose: looking a loose object up revalidates the
    /// cached packs, which would hide a check that does not refresh them itself.
    fn parcel_read_from_a_lost_pack(root: &std::path::Path) -> String {
        let _scope = StorageRootScope::enter(root);
        let head = store_bare_parcel("read, then lost");
        pack_loose_objects();
        file_utils::retrieve_object_by_hash(&head).unwrap();
        let tree = object_utils::empty_tree_hash().unwrap();
        file_utils::retrieve_object_by_hash(&tree).unwrap();
        object_utils::load_tree_shared(&tree).unwrap();
        lose_the_packs(root);

        head
    }

    /// An object whose pack is gone from a served warehouse is asked for again, so a lift uploads
    /// it instead of leaving the client the only copy.
    ///
    /// Revert: `post_upload_targets` stops refreshing the cached packs → the object is `present` →
    /// red.
    #[tokio::test]
    async fn a_lift_is_asked_for_an_object_whose_pack_is_gone() {
        let root = scratch_dir("upload-targets-lost-pack");
        mark_warehouse(&root);
        let state = Arc::new(single_mode_state(root.clone()));
        let hash = {
            let _scope = StorageRootScope::enter(&root);
            let hash = store_bare_parcel("packed, then lost");
            pack_loose_objects();
            hash
        };
        let negotiated = || async {
            let response = post_upload_targets(
                State(Arc::clone(&state)),
                Path(PathParams::new()),
                Json(UploadTargetsRequest { session: "s".to_string(), hashes: vec![hash.clone()] }),
            )
            .await;
            let answer: UploadTargetsResponse =
                serde_json::from_str(&body_text(response).await).unwrap();
            (answer.present, answer.direct)
        };
        assert_eq!(negotiated().await, (vec![hash.clone()], vec![]), "the packed object is held");

        lose_the_packs(&root);

        assert_eq!(negotiated().await, (vec![], vec![hash.clone()]));

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// `missing` lists an object whose pack is gone, as the upload negotiation does.
    ///
    /// Revert: `post_missing` stops refreshing the cached packs → nothing is missing → red.
    #[tokio::test]
    async fn an_object_whose_pack_is_gone_is_missing() {
        let root = scratch_dir("missing-lost-pack");
        mark_warehouse(&root);
        let state = Arc::new(single_mode_state(root.clone()));
        let hash = {
            let _scope = StorageRootScope::enter(&root);
            let hash = store_bare_parcel("packed, then lost");
            pack_loose_objects();
            hash
        };
        let missing = || async {
            let response = post_missing(
                State(Arc::clone(&state)),
                Path(PathParams::new()),
                Json(MissingObjectsRequest { hashes: vec![hash.clone()] }),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let body: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
            body["missing"].clone()
        };
        assert_eq!(missing().await, serde_json::json!([]), "the packed object is held");

        lose_the_packs(&root);

        assert_eq!(missing().await, serde_json::json!([hash]));

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// Two versions of one file in the warehouse at `root`, the second packed as a delta on the
    /// first, whose own pack is then lost. Returns the second version's hash and bytes.
    fn delta_on_a_lost_base(root: &std::path::Path) -> (String, Vec<u8>) {
        use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
        use forklift_core::model::blob::Blob;
        use forklift_core::util::pack_utils::{IngestBase, IngestStored, StoreIngest};

        let _scope = StorageRootScope::enter(root);
        let mut content: Vec<u8> = (0..2000u32).flat_map(|n| n.to_le_bytes()).collect();
        let base = LooseObjectBuilder::build_blob(&Blob { content: content.clone() });
        content.extend_from_slice(b"a changed end");
        let target = LooseObjectBuilder::build_blob(&Blob { content });

        let mut ingest = StoreIngest::new().unwrap();
        ingest.store(&base).unwrap();
        ingest.finish().unwrap();
        lose_the_packs_after(root, || {
            let mut ingest = StoreIngest::new().unwrap();
            let on_base = IngestBase { hash: &base.hash, bytes: &base.content, depth: 0 };
            let stored = ingest.store_with_base(&target, Some(on_base)).unwrap();
            assert_eq!(stored, IngestStored::Delta { depth: 1 });
            ingest.finish().unwrap();
        });

        assert!(file_utils::does_object_exist(&target.hash).unwrap(), "the delta is still there");
        assert!(file_utils::retrieve_object_by_hash_uncached(&target.hash).is_err());
        (target.hash, target.content)
    }

    /// Run `step`, then delete the packs that were in the warehouse at `root` before it.
    fn lose_the_packs_after(root: &std::path::Path, step: impl FnOnce()) {
        let folder = root.join(FOLDER_NAME_FORKLIFT_ROOT).join("objects").join("pack");
        let packs: Vec<_> =
            std::fs::read_dir(&folder).unwrap().map(|entry| entry.unwrap().path()).collect();
        assert!(!packs.is_empty(), "there is a pack to lose");
        step();
        for pack in packs {
            forklift_core::util::file_utils::remove_file(pack).unwrap();
        }
    }

    /// A parcel whose loose file holds other bytes, in the warehouse at `root`. Returns
    /// its hash and its true bytes.
    fn damaged_parcel(root: &std::path::Path) -> (String, Vec<u8>) {
        let _scope = StorageRootScope::enter(root);
        let hash = store_bare_parcel("damaged on disk");
        let bytes = file_utils::retrieve_object_by_hash_uncached(&hash).unwrap();
        let path = file_utils::get_path_for_object_file(&hash).unwrap();
        std::fs::write(path, b"not what was stored").unwrap();
        assert!(file_utils::retrieve_object_by_hash_uncached(&hash).is_err());
        (hash, bytes)
    }

    /// The server confirms an object only when every byte of it reads back. File content damaged
    /// past its header, an object that cannot be opened and one that is gone with its pack are in
    /// neither list, and none of them keeps the others from an answer.
    ///
    /// Revert: judge as the upload negotiation does (`whole_objects::judge`) → the long damaged
    /// content is confirmed by its header, and the one that cannot be opened fails the request →
    /// red. Stop refreshing the cached packs → the lost one is confirmed → red.
    #[tokio::test]
    async fn only_objects_that_read_back_in_full_are_confirmed() {
        let root = scratch_dir("intact-answer");
        mark_warehouse(&root);
        let state = Arc::new(single_mode_state(root.clone()));
        let answer_for = |hashes: Vec<String>| async {
            let response = post_objects_intact(
                State(Arc::clone(&state)),
                Path(PathParams::new()),
                Json(IntactObjectsRequest { hashes }),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let answer: IntactObjectsResponse =
                serde_json::from_str(&body_text(response).await).unwrap();
            (answer.intact, answer.unjudged)
        };

        // Alone and before anything loose is looked up, which would refresh the packs by itself.
        let lost = parcel_read_from_a_lost_pack(&root);
        assert_eq!(answer_for(vec![lost.clone()]).await, (Vec::new(), Vec::new()));

        let (whole, damaged, unopened) = {
            let _scope = StorageRootScope::enter(&root);
            let path = |hash: &str| file_utils::get_path_for_object_file(hash).unwrap();
            let long = |fill: u8| {
                let bytes = object_utils::blob_bytes(&vec![fill; 2 * 1024 * 1024]);
                let hash = object_utils::hash_object_bytes(&bytes);
                object_utils::store_object_bytes(&hash, &bytes).unwrap();
                hash
            };
            // The same type and length, other content.
            let (whole, damaged) = (long(1), long(2));
            std::fs::copy(path(&whole), path(&damaged)).unwrap();
            let unopened = object_utils::hash_object_bytes(b"a folder stands in its place");
            std::fs::create_dir_all(path(&unopened)).unwrap();
            (whole, damaged, unopened)
        };
        let hashes = vec![unopened, damaged, lost, "0".repeat(64), whole.clone()];
        assert_eq!(answer_for(hashes).await, (vec![whole], Vec::new()));

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// Out of time, the server still settles one object, so a client that asks again about the rest
    /// always gets further, and it names the rest as not read.
    ///
    /// Revert: answer without the rest → the client takes them as not confirmed → red.
    #[test]
    fn a_read_back_out_of_time_settles_one_object_and_names_the_rest() {
        let root = scratch_dir("intact-out-of-time");
        mark_warehouse(&root);
        let state = Arc::new(single_mode_state(root.clone()));
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();
        let _scope = StorageRootScope::enter(&root);
        let hashes: Vec<String> = ["one", "two", "three"].map(store_bare_parcel).into();

        let answer = intact_of(&handle, &hashes, || true).map_err(|(_, error)| error).unwrap();

        assert_eq!((answer.intact.len(), answer.unjudged.len()), (1, 2));
        let mut named = [answer.intact, answer.unjudged].concat();
        named.sort();
        let mut asked = hashes;
        asked.sort();
        assert_eq!(named, asked);

        drop((_scope, handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// The question names at most as many objects as the client sends, in the one spelling of a
    /// hash.
    ///
    /// Revert: drop either check → `200` → red.
    #[tokio::test]
    async fn a_read_back_of_too_many_or_misspelled_objects_is_refused() {
        let root = scratch_dir("intact-refusals");
        mark_warehouse(&root);
        let state = Arc::new(single_mode_state(root.clone()));
        let many = (0..=1000).map(|n| format!("{n:064x}")).collect();

        for hashes in [many, vec!["A".repeat(64)]] {
            let response = post_objects_intact(
                State(Arc::clone(&state)),
                Path(PathParams::new()),
                Json(IntactObjectsRequest { hashes }),
            )
            .await;
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        }

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// An object the server holds and cannot read, for its delta base is lost or its bytes are
    /// damaged, is asked for by the upload negotiation, and the upload is stored, so a lift gives
    /// the server a copy it can read. `missing` reads no content, so it lists only the delta.
    ///
    /// Revert: the negotiation or the store asks `is_held_whole` → the damaged parcel is answered
    /// held, or its upload answers 200 and it stays unreadable → red. Any of the three asks
    /// `does_object_exist` → the same of the delta → red.
    #[tokio::test]
    async fn a_lift_repairs_an_object_the_server_cannot_read() {
        a_lift_repairs("lost-delta-base", delta_on_a_lost_base, true).await;
        a_lift_repairs("damaged-parcel", damaged_parcel, false).await;
    }

    async fn a_lift_repairs(
        name: &str,
        broken: fn(&std::path::Path) -> (String, Vec<u8>),
        is_listed_missing: bool,
    ) {
        let root = scratch_dir(name);
        mark_warehouse(&root);
        let state = Arc::new(single_mode_state(root.clone()));
        let (hash, bytes) = broken(&root);
        let negotiated = || async {
            let response = post_missing(
                State(Arc::clone(&state)),
                Path(PathParams::new()),
                Json(MissingObjectsRequest { hashes: vec![hash.clone()] }),
            )
            .await;
            let missing: MissingObjectsResponse =
                serde_json::from_str(&body_text(response).await).unwrap();
            let response = post_upload_targets(
                State(Arc::clone(&state)),
                Path(PathParams::new()),
                Json(UploadTargetsRequest { session: "s".to_string(), hashes: vec![hash.clone()] }),
            )
            .await;
            let targets: UploadTargetsResponse =
                serde_json::from_str(&body_text(response).await).unwrap();
            (missing.missing, targets.present, targets.direct)
        };
        let missing = if is_listed_missing { vec![hash.clone()] } else { vec![] };
        assert_eq!(negotiated().await, (missing, vec![], vec![hash.clone()]), "{}", name);

        let params = PathParams::from([("hash".to_string(), hash.clone())]);
        // Only the lost base shows without a read of the content.
        let unread = get_object(State(Arc::clone(&state)), Path(params.clone())).await.status();
        let absent = unread == StatusCode::NOT_FOUND;
        assert_eq!(absent, is_listed_missing, "{}: a fetch answers {}", name, unread);
        let response = put_object(
            State(Arc::clone(&state)),
            Extension(Principal::Open),
            Path(params.clone()),
            Bytes::from(bytes.clone()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let served = get_object(State(Arc::clone(&state)), Path(params)).await;
        assert_eq!(served.status(), StatusCode::OK);
        let served = axum::body::to_bytes(served.into_body(), usize::MAX).await.unwrap();
        assert_eq!(served, bytes);
        assert_eq!(negotiated().await, (vec![], vec![hash.clone()], vec![]), "held again");

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// The objects held and not read when the time is up are answered `unjudged`, the absent one
    /// `direct` all the same, and asking again about the rest settles them.
    ///
    /// Revert: answer the unread ones `present` or `direct` → red.
    #[tokio::test]
    async fn an_upload_negotiation_out_of_time_says_what_it_did_not_judge() {
        let root = scratch_dir("upload-targets-time");
        mark_warehouse(&root);
        let state = Arc::new(single_mode_state(root.clone()));
        let gate = resolve_warehouse(&state, &PathParams::new()).await.unwrap();
        let (damaged, _) = damaged_parcel(&root);
        let _scope = StorageRootScope::enter(&root);
        let (first, last) = (store_bare_parcel("first"), store_bare_parcel("last"));
        let absent = "a".repeat(64);

        let asked = vec![first.clone(), damaged.clone(), last.clone(), absent.clone()];
        let answer = upload_targets_of(&gate, asked, || true).unwrap();
        assert_eq!((answer.present, answer.direct), (vec![first], vec![absent]));
        assert_eq!(answer.unjudged, [damaged.clone(), last.clone()]);

        let answer = upload_targets_of(&gate, answer.unjudged, || false).unwrap();
        assert_eq!((answer.present, answer.direct), (vec![last], vec![damaged]));
        assert!(answer.unjudged.is_empty());

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// An object the server failed to read is its own fault, never one to send: the client may hold
    /// no copy. A folder in the object's place stands for the failed read.
    ///
    /// Revert: map the failure to `unprocessable` → a 422 naming the server's path → red.
    #[tokio::test]
    async fn an_upload_negotiation_over_a_failed_read_is_a_server_fault() {
        let root = scratch_dir("upload-targets-fault");
        mark_warehouse(&root);
        let state = Arc::new(single_mode_state(root.clone()));
        let gate = resolve_warehouse(&state, &PathParams::new()).await.unwrap();
        let _scope = StorageRootScope::enter(&root);
        let hash = "a".repeat(64);
        let path = forklift_core::util::file_utils::get_path_for_object_file(&hash).unwrap();
        std::fs::create_dir_all(path).unwrap();

        let error = upload_targets_of(&gate, vec![hash], || false).err().expect("no answer");
        assert_eq!(error.0, StatusCode::INTERNAL_SERVER_ERROR, "{}", error.1);

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A pallet does not hold history whose pack is gone, though this process has read it: a
    /// `scope prune` frees its own copy of what the server says it holds.
    ///
    /// Revert: `post_holds` stops refreshing the cached packs → the walk reads the lost head from
    /// memory and answers `held` → red.
    #[tokio::test]
    async fn history_whose_pack_is_gone_is_not_answered_as_held() {
        use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;

        let root = scratch_dir("holds-lost-pack");
        mark_warehouse(&root);
        let state = Arc::new(single_mode_state(root.clone()));
        let parent = {
            let _scope = StorageRootScope::enter(&root);
            let parent = store_bare_parcel("the parent");
            let mut head =
                LooseObjectBuilder::build_parcel(&forklift_core::model::parcel::Parcel {
                    tree_hash: object_utils::empty_tree_hash().unwrap(),
                    parents: vec![parent.clone()],
                    actions: Vec::new(),
                    description: Some("the head".to_string()),
                });
            head.store().unwrap();
            pallet_utils::update_pallet_head(
                "main",
                None,
                &head.hash,
                &pallet_utils::RefPreconditions::NONE,
            )
            .unwrap();
            pack_loose_objects();
            parent
        };
        let answer = || async {
            let response = post_holds(
                State(Arc::clone(&state)),
                Path(ref_update_params("main")),
                Json(HoldsRequest { candidates: vec![parent.clone()] }),
            )
            .await;
            let holds: HoldsResponse = serde_json::from_str(&body_text(response).await).unwrap();
            holds.holds.get(&parent).cloned()
        };
        assert_eq!(answer().await, Some(HoldAnswer::Held), "the packed history is held");

        lose_the_packs(&root);

        assert_eq!(answer().await, Some(HoldAnswer::Unknown));

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A ref update over history whose pack is gone is refused, though this process has read that
    /// history before: a ref must never point at content the server does not hold.
    ///
    /// Revert: `post_ref_update` stops refreshing the cached packs, or the closure check stops
    /// entering `FreshReads` → the ref lands → red.
    #[tokio::test]
    async fn a_ref_update_over_a_pack_that_is_gone_is_refused() {
        let root = scratch_dir("ref-lost-pack");
        mark_warehouse(&root);
        let state = Arc::new(single_mode_state(root.clone()));
        let head = parcel_read_from_a_lost_pack(&root);
        let update = || {
            post_ref_update(
                State(Arc::clone(&state)),
                Extension(Principal::Open),
                Path(ref_update_params("main")),
                Json(RefUpdateRequest { old_head: None, new_head: head.clone(), tombstone: None }),
            )
        };

        let refused = update().await.into_response();
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = body_text(refused).await;
        assert!(body.contains(&head[2..]), "the refusal names the lost parcel: {}", body);

        // With the parcel uploaded again but not its tree, what was read of the tree before the
        // pack was lost does not stand in for it.
        let tree = {
            let _scope = StorageRootScope::enter(&root);
            store_bare_parcel("read, then lost");
            object_utils::empty_tree_hash().unwrap()
        };
        lose_the_loose_object(&root, &tree);
        let refused = update().await.into_response();
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = body_text(refused).await;
        assert!(body.contains(&tree[2..]), "the refusal names the lost tree: {}", body);

        // Uploaded whole, the same update lands.
        {
            let _scope = StorageRootScope::enter(&root);
            store_bare_parcel("read, then lost");
        }
        assert_eq!(update().await.into_response().status(), StatusCode::OK);

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// The same for a tree that was never packed: no pack is lost with it, so nothing tells the
    /// process that what it cached of the tree is out of date.
    ///
    /// Revert: the closure check stops entering `FreshReads` → the ref lands → red.
    #[tokio::test]
    async fn a_ref_update_over_a_loose_tree_that_is_gone_is_refused() {
        let root = scratch_dir("ref-lost-loose-tree");
        mark_warehouse(&root);
        let state = Arc::new(single_mode_state(root.clone()));
        let (head, tree) = {
            let _scope = StorageRootScope::enter(&root);
            let head = store_bare_parcel("its tree is read, then lost");
            let tree = object_utils::empty_tree_hash().unwrap();
            object_utils::load_tree_shared(&tree).unwrap();
            (head, tree)
        };
        lose_the_loose_object(&root, &tree);

        let refused = post_ref_update(
            State(state),
            Extension(Principal::Open),
            Path(ref_update_params("main")),
            Json(RefUpdateRequest { old_head: None, new_head: head, tombstone: None }),
        )
        .await
        .into_response();

        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = body_text(refused).await;
        assert!(body.contains(&tree[2..]), "the refusal names the lost tree: {}", body);

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A lift on top of a head whose parcel or root tree the server has lost is refused, though
    /// everything the lift itself brings is there: the pallet would name history no clone can
    /// fetch. The refusal is the server's damage, for its operator: no lift can repair it, and the
    /// client is told no path of the server's.
    ///
    /// Revert: the closure check trusts the old head without reading its tree → that ref lands →
    /// red. It answers the walk's own refusal → a 422 telling the client to lift again → red.
    #[tokio::test]
    async fn a_ref_update_on_top_of_a_lost_head_is_refused() {
        use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
        use forklift_core::enums::dir_entry_type::DirEntryType;

        for lost_tree in [false, true] {
            let root = scratch_dir(&format!("ref-lost-old-head-{}", lost_tree));
            mark_warehouse(&root);
            let state = Arc::new(single_mode_state(root.clone()));
            let (old_head, new_head, lost) = {
                let _scope = StorageRootScope::enter(&root);
                let mut old_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
                old_tree.add_child(TreeItem::new(
                    "folder".to_string(),
                    object_utils::empty_tree_hash().unwrap(),
                    DirEntryType::Tree,
                ));
                let mut old_tree = LooseObjectBuilder::build_tree(&old_tree);
                old_tree.store().unwrap();
                let mut old_head =
                    LooseObjectBuilder::build_parcel(&forklift_core::model::parcel::Parcel {
                        tree_hash: old_tree.hash.clone(),
                        parents: Vec::new(),
                        actions: Vec::new(),
                        description: Some("the old head".to_string()),
                    });
                old_head.store().unwrap();
                pallet_utils::update_pallet_head(
                    "main",
                    None,
                    &old_head.hash,
                    &pallet_utils::RefPreconditions::NONE,
                )
                .unwrap();

                let new_head = store_child_parcel(&old_head.hash, "the new head");
                let lost = if lost_tree { old_tree.hash } else { old_head.hash.clone() };
                (old_head.hash, new_head, lost)
            };
            lose_the_loose_object(&root, &lost);

            let refused = post_ref_update(
                State(state),
                Extension(Principal::Open),
                Path(ref_update_params("main")),
                Json(RefUpdateRequest {
                    old_head: Some(old_head.clone()),
                    new_head,
                    tombstone: None,
                }),
            )
            .await
            .into_response();

            assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE, "tree: {}", lost_tree);
            let body = body_text(refused).await;
            assert!(body.contains(r#""code":"object_unreadable""#), "{}", body);
            assert!(!body.contains(&*root.to_string_lossy()), "no path of the server's: {}", body);
            {
                let _scope = StorageRootScope::enter(&root);
                let stands = pallet_utils::get_pallet_head("main").unwrap();
                assert_eq!(stands.as_deref(), Some(old_head.as_str()), "the pallet has not moved");
            }

            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }
    }

    /// An incomplete history whose absence the server cannot judge, because its own record of
    /// withheld content does not read, is the server's damage and not the lift's.
    ///
    /// Revert: the unreadable record is answered as the client's refusal → 422 → red.
    #[tokio::test]
    async fn a_ref_update_judged_by_a_damaged_record_is_the_servers_damage() {
        let root = scratch_dir("ref-damaged-record");
        mark_warehouse(&root);
        let state = Arc::new(single_mode_state(root.clone()));
        let head = {
            let _scope = StorageRootScope::enter(&root);
            store_bare_parcel("its tree is lost")
        };
        lose_the_loose_object(&root, &object_utils::empty_tree_hash().unwrap());
        std::fs::write(
            root.join(FOLDER_NAME_FORKLIFT_ROOT).join("withheld"),
            b"/forklift-withheld 4\n",
        )
        .unwrap();

        let refused = post_ref_update(
            State(state),
            Extension(Principal::Open),
            Path(ref_update_params("main")),
            Json(RefUpdateRequest { old_head: None, new_head: head, tombstone: None }),
        )
        .await
        .into_response();

        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_text(refused).await;
        assert!(body.contains(r#""code":"withheld_damaged""#), "{}", body);

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// What this process read of a warehouse before it held its locks decides nothing: an object
    /// deleted since then counts as absent, so the root that lacks it is refused.
    ///
    /// Revert: `serving` counts the absent entries before it forgets the cached packs, or never
    /// forgets them → the root is served → red.
    #[test]
    fn serving_trusts_nothing_cached_before_its_locks() {
        let root = scratch_dir("serving-stale-packs");
        mark_warehouse(&root);
        {
            let _scope = StorageRootScope::enter(&root);
            let listed = store_bare_parcel("packed, listed, then deleted");
            pack_loose_objects();
            unavailable::record([(listed.clone(), "DMCA notice 5".to_string())]).unwrap();
            assert_eq!(unavailable::absent_count().unwrap(), 0, "the packed object is held");
        }

        lose_the_packs(&root);

        let refused = WarehouseHandle::serving(root.clone(), false)
            .err()
            .expect("a root lacking content is refused");
        assert!(matches!(refused, ServingRefusal::Unavailable(1)), "{:?}", refused);

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// Wait, up to five seconds, until nothing but the registry holds warehouse `id`'s handle and
    /// no redaction run is running for it: the tasks a request leaves behind (a download's, a
    /// redaction run's) let go of it only once they are scheduled.
    async fn settle(state: &AppState, id: &str) {
        for _ in 0..500 {
            let settled = state.warehouses.lock().unwrap().entries.get(id).is_none_or(|entry| {
                Arc::strong_count(&entry.handle) == 1
                    && !entry.handle.redacting.load(Ordering::SeqCst)
            });

            if settled {
                return;
            }

            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        panic!("warehouse {} did not settle", id);
    }

    /// A bundle download holds its warehouse until the body is dropped, so the warehouse is not
    /// let go mid-stream.
    ///
    /// Revert: `get_bundle` streams the bare file again → the handle drops when the handler
    /// returns and `w1` is let go while its body is alive → red.
    #[tokio::test]
    async fn a_bundle_download_keeps_its_warehouse_live() {
        let base = scratch_dir("cap-bundle");
        let state = Arc::new(capped_state(&base, 1, &["w1", "w2", "w3"]));
        {
            let _scope = StorageRootScope::enter(&base.join("w1"));
            let path = bundle_utils::get_latest_bundle_path();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, format!("{}\nbundle bytes", bundle_utils::BUNDLE_HEADER))
                .unwrap();
        }

        // Its first redaction run, which also holds it, ends before the download starts.
        drop(resolve_warehouse(&state, &warehouse_params("w1")).await.unwrap());
        settle(&state, "w1").await;

        let response =
            get_bundle(State(Arc::clone(&state)), HeaderMap::new(), Path(warehouse_params("w1")))
                .await;
        assert_eq!(response.status(), StatusCode::OK);

        drop(resolve_handle(&state, &warehouse_params("w2")).unwrap());
        assert!(live_ids(&state).contains("w1"), "a streaming download keeps its warehouse live");

        drop(response);
        settle(&state, "w1").await;
        drop(resolve_handle(&state, &warehouse_params("w3")).unwrap());
        assert!(!live_ids(&state).contains("w1"), "once the body is gone, the warehouse is idle");

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A drained warehouse is refused with a `503` that says when to try again, and served again
    /// once the drain ends. While its store-access hold cannot be taken back because the lock file
    /// cannot be opened, it is refused as the server's own fault, a `500`, and once the file opens
    /// again, with the `503` again.
    ///
    /// Revert: resolve without looking at the drain mark → the request is served → red. Drop the
    /// `Retry-After` → red. Leave the retake's fault unrecorded → a `503` → red. Never clear it → a
    /// `500` after the mend → red.
    #[tokio::test]
    async fn a_drained_warehouse_is_refused_until_it_is_served_again() {
        let base = scratch_dir("drain-refused");
        let state = capped_state(&base, 4, &["w1"]);
        let handle = resolve_handle(&state, &warehouse_params("w1")).unwrap();

        assert!(
            drain(&state, &handle, std::time::Duration::from_secs(5)).await,
            "nothing else holds it"
        );
        let refused =
            resolve_handle(&state, &warehouse_params("w1")).err().expect("refused while drained");
        assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE);
        let response = error_response(refused);
        assert_eq!(
            response.headers().get(axum::http::header::RETRY_AFTER).unwrap(),
            &RETRY_AFTER_SECONDS.to_string()
        );

        // The deleter let the shared hold go, and its lock file can no longer be opened.
        *handle.store_access.lock().unwrap() = None;
        let sidecar = base.join("w1").join(FOLDER_NAME_FORKLIFT_ROOT).join("store-access.lock");
        forklift_core::util::file_utils::remove_file(&sidecar).unwrap();
        std::fs::create_dir(&sidecar).unwrap();
        assert!(retake_once(&handle).is_err(), "the folder in its place cannot be opened");
        let refused = resolve_handle(&state, &warehouse_params("w1"))
            .err()
            .expect("refused while the hold is not back");
        assert_eq!(
            refused.0,
            StatusCode::INTERNAL_SERVER_ERROR,
            "a lock-file fault is the server's own: {:?}",
            refused
        );
        assert!(
            refused.1.contains(&*sidecar.to_string_lossy()),
            "the log names the lock file: {}",
            refused.1
        );
        let response = error_response(refused);
        assert!(
            response.headers().get(axum::http::header::RETRY_AFTER).is_none(),
            "no wait is promised"
        );
        let body = body_text(response).await;
        assert!(
            !body.contains(&*base.to_string_lossy())
                && body.contains("operator can find the cause"),
            "the client is told the server failed, and no path: {}",
            body
        );

        forklift_core::util::file_utils::remove_dir(&sidecar).unwrap();
        assert_eq!(retake_once(&handle), Ok(true), "taken back once the lock file opens");
        let refused = resolve_handle(&state, &warehouse_params("w1")).err().expect("still drained");
        assert_eq!(
            refused.0,
            StatusCode::SERVICE_UNAVAILABLE,
            "the fault is cleared once the hold is back"
        );

        undrain(&state, &handle);
        let again = resolve_handle(&state, &warehouse_params("w1")).expect("served again");
        assert!(Arc::ptr_eq(&again, &handle), "the same handle, never a second one");

        drop((again, handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A drain waits for the requests holding the warehouse, and past its bound gives up and serves
    /// the warehouse again; once they end, it drains.
    ///
    /// Revert: drain without waiting for the handle to go idle → the first drain succeeds → red.
    /// Keep the mark when the drain gives up → the warehouse stays refused → red.
    #[tokio::test]
    async fn a_drain_waits_for_requests_and_gives_up_at_its_bound() {
        let base = scratch_dir("drain-bound");
        let state = capped_state(&base, 4, &["w1"]);
        let handle = resolve_handle(&state, &warehouse_params("w1")).unwrap();
        let request = resolve_handle(&state, &warehouse_params("w1")).unwrap();

        assert!(
            !drain(&state, &handle, std::time::Duration::from_millis(100)).await,
            "a request holds it"
        );
        drop(
            resolve_handle(&state, &warehouse_params("w1"))
                .expect("served again after the drain gave up"),
        );

        drop(request);
        assert!(
            drain(&state, &handle, std::time::Duration::from_secs(5)).await,
            "the request ended"
        );
        undrain(&state, &handle);

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// The deleter trades the served warehouse's shared store-access hold for the exclusive side,
    /// and takes the shared hold back after: from then on another process's deleter is refused
    /// again. While another holder shares the store, the deletion is owed and the hold is kept. A
    /// lock file that cannot be opened fails it instead, naming the file.
    ///
    /// Revert: read a store-access-lock fault as a holder → `Held` → red.
    /// Revert: leave the shared hold released after the deletion → a deleter runs beside the served
    /// warehouse → red. Keep the shared hold while trying the exclusive side → the deletion is
    /// always owed → red. Take the hold back after the deletion without recording a lock-file fault
    /// → the drained refusal is a `503` → red.
    #[tokio::test]
    async fn the_deleter_takes_the_shared_hold_back_after_it() {
        let base = scratch_dir("deleter-hold");
        std::fs::create_dir_all(base.join("w1")).unwrap();
        {
            let _scope = StorageRootScope::enter(&base.join("w1"));
            warehouse_utils::prepare_warehouse(warehouse_utils::PrepareMode::Full).unwrap();
        }
        let state = capped_state(&base, 4, &[]);
        let handle = resolve_handle(&state, &warehouse_params("w1")).unwrap();
        let _scope = StorageRootScope::enter(&handle.root);
        let store_lock = || take_store_lock().expect("nothing else holds the store lock");

        let (deletion, holds_store) = delete_drained(&handle, store_lock());
        deletion.expect("nothing else holds the store");
        assert!(holds_store);
        assert!(
            StoreAccessLock::try_exclusive().is_err(),
            "the served warehouse holds the store again"
        );

        let other = StoreAccessLock::try_shared().unwrap();
        let (deletion, holds_store) = delete_drained(&handle, store_lock());
        assert!(
            matches!(deletion, Err(NotDeleted::Held(_))),
            "owed while another holder shares the store: {:?}",
            deletion
        );
        assert!(holds_store);
        drop(other);
        assert!(
            StoreAccessLock::try_exclusive().is_err(),
            "the served warehouse still holds the store"
        );

        // A lock file that cannot be opened: the deletion's own try to take the hold back records
        // the fault at once, so a request is not told to wait in the second before the retake loop.
        let store_lock = store_lock();
        *handle.store_access.lock().unwrap() = None;
        let sidecar = handle.root.join(FOLDER_NAME_FORKLIFT_ROOT).join("store-access.lock");
        forklift_core::util::file_utils::remove_file(&sidecar).unwrap();
        std::fs::create_dir(&sidecar).unwrap();
        let (deletion, holds_store) = delete_drained(&handle, store_lock);
        assert!(
            matches!(&deletion, Err(NotDeleted::Failed(why)) if why.contains("store-access.lock\"")),
            "an unopenable store-access lock is a failure: {:?}",
            deletion
        );
        assert!(!holds_store, "nothing is held on a lock file that cannot be opened");
        let refused = drained_refusal(&handle);
        assert_eq!(
            refused.0,
            StatusCode::INTERNAL_SERVER_ERROR,
            "the deletion's retake records the fault: {:?}",
            refused
        );
        forklift_core::util::file_utils::remove_dir(&sidecar).unwrap();
        assert_eq!(retake_once(&handle), Ok(true));

        drop((_scope, handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A deletion that cannot take the store lock, held by another process's maintenance or with a
    /// lock file at fault, is owed without draining the warehouse: a request on it holds no drain
    /// open and the next is served. The lock is told apart: a holder is `Held`, a fault `Failed`,
    /// naming the file, and the shared store-access hold is kept for either. With the lock free,
    /// the round holds it through the drain and, once the request ends, deletes the copy.
    ///
    /// Revert: take the store lock after the drain → each owed leg waits out the drain behind the
    /// running request → the timeout → red. Read a store-lock fault as a holder → `Held` → red.
    /// Probe the lock and let it go before the drain → it is free while draining → red. Log a
    /// holder's refusal with its next step → red.
    #[tokio::test]
    async fn a_deletion_that_cannot_take_the_store_lock_drains_nothing() {
        let base = scratch_dir("deleter-store-lock");
        std::fs::create_dir_all(base.join("w1")).unwrap();
        {
            let _scope = StorageRootScope::enter(&base.join("w1"));
            warehouse_utils::prepare_warehouse(warehouse_utils::PrepareMode::Full).unwrap();
        }
        let state = capped_state(&base, 4, &[]);
        let handle = resolve_handle(&state, &warehouse_params("w1")).unwrap();
        let store_lock_path = handle.root.join(FOLDER_NAME_FORKLIFT_ROOT).join("store.lock");

        {
            let _scope = StorageRootScope::enter(&handle.root);
            let bytes: &[u8] = &object_utils::blob_bytes(b"a withheld copy the round deletes");
            let stored = object_utils::hash_object_bytes(bytes);
            object_utils::store_object_bytes(&stored, bytes).unwrap();
            withholding::withhold(&stored, "statement").unwrap();
        }
        // The census the round deletes by: whether a withheld copy is held.
        let still_stored = || {
            let _scope = StorageRootScope::enter(&handle.root);
            redaction_deleter::applied_copies().unwrap().owes_deletion()
        };

        // A request runs throughout the owed legs: a drain would wait for it.
        let request = resolve_handle(&state, &warehouse_params("w1")).unwrap();
        let bounded = std::time::Duration::from_secs(5);

        // The served warehouse still holds its shared store-access hold: no deleter runs beside it.
        let keeps_shared_hold = || {
            let _scope = StorageRootScope::enter(&handle.root);
            StoreAccessLock::try_exclusive().is_err()
        };

        // Another holder of the store lock.
        let holder = {
            let _scope = StorageRootScope::enter(&handle.root);
            let holder = lock_utils::StoreLock::acquire().expect("the store lock is free");
            let held = take_store_lock();
            assert!(
                matches!(&held, Err(NotDeleted::Held(why)) if why.contains("maintaining the object store")
                    && !why.contains("run the command again")),
                "a holder is held, its reason without a command's next step: {:?}",
                held.as_ref().err()
            );
            holder
        };
        let owed = tokio::time::timeout(bounded, delete_applied_content(&state, &handle))
            .await
            .expect("owed at once, with no drain behind the request");
        assert!(owed, "the deletion is owed while another process holds the store lock");
        drop(resolve_handle(&state, &warehouse_params("w1")).expect("never drained"));
        assert!(keeps_shared_hold(), "the shared hold is never let go for a held store lock");
        drop(holder);

        // A store lock file that cannot be opened.
        if store_lock_path.exists() {
            forklift_core::util::file_utils::remove_file(&store_lock_path).unwrap();
        }
        std::fs::create_dir(&store_lock_path).unwrap();
        {
            let _scope = StorageRootScope::enter(&handle.root);
            let fault = take_store_lock();
            assert!(
                matches!(&fault, Err(NotDeleted::Failed(why)) if why.contains("store.lock\"")),
                "an unopenable store lock is a failure, naming it: {:?}",
                fault.as_ref().err()
            );
        }
        let owed = tokio::time::timeout(bounded, delete_applied_content(&state, &handle))
            .await
            .expect("owed at once, with no drain behind the request");
        assert!(owed, "the deletion is owed while the store lock file is at fault");
        drop(resolve_handle(&state, &warehouse_params("w1")).expect("never drained"));
        assert!(keeps_shared_hold(), "the shared hold is never let go for a store lock at fault");
        forklift_core::util::file_utils::remove_dir(&store_lock_path).unwrap();
        assert!(still_stored(), "nothing was deleted while the lock could not be taken");

        // The lock free: the round holds it through the drain, so no other process's maintenance
        // comes in while the request ends; then it deletes.
        let (deleted, ()) = tokio::join!(delete_applied_content(&state, &handle), async {
            let deadline = tokio::time::Instant::now() + bounded;
            while !handle.draining.load(std::sync::atomic::Ordering::SeqCst) {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the round drains behind the request"
                );
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            {
                let _scope = StorageRootScope::enter(&handle.root);
                assert!(
                    matches!(
                        lock_utils::StoreLock::acquire(),
                        Err(forklift_core::error::CoreError::Refusal { .. })
                    ),
                    "the round holds the store lock while it drains"
                );
            }
            drop(request);
        });
        assert!(!deleted, "deleted");
        assert!(!still_stored(), "the withheld copy is gone");
        drop(
            resolve_handle(&state, &warehouse_params("w1"))
                .expect("served again after the deletion"),
        );

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// Cutting a warehouse's bundle downloads ends one whose client takes nothing in an error,
    /// never as if it were whole; one started after the cut is whole.
    ///
    /// Revert: stream the file without the cut → the stalled download is whole → red. End the cut
    /// body quietly → it reads as complete → red.
    #[tokio::test]
    async fn a_cut_ends_a_stalled_bundle_download_short() {
        let base = scratch_dir("bundle-cut");
        let state = Arc::new(capped_state(&base, 4, &["w1"]));
        let bundle = {
            let _scope = StorageRootScope::enter(&base.join("w1"));
            let path = bundle_utils::get_latest_bundle_path();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let mut bundle = format!("{}\n", bundle_utils::BUNDLE_HEADER).into_bytes();
            bundle.resize(4 * 1024 * 1024, b'x');
            std::fs::write(&path, &bundle).unwrap();
            bundle
        };

        let stalled =
            get_bundle(State(Arc::clone(&state)), HeaderMap::new(), Path(warehouse_params("w1")))
                .await;
        assert_eq!(stalled.status(), StatusCode::OK);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        cut_bundle_downloads(&resolve_handle(&state, &warehouse_params("w1")).unwrap());
        let received = axum::body::to_bytes(stalled.into_body(), usize::MAX).await;
        assert!(received.is_err(), "the cut download ends in an error, never as if whole");

        let whole =
            get_bundle(State(Arc::clone(&state)), HeaderMap::new(), Path(warehouse_params("w1")))
                .await;
        assert_eq!(
            axum::body::to_bytes(whole.into_body(), usize::MAX).await.unwrap().len(),
            bundle.len()
        );

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A handle served for the first time starts a redaction run of its own, once, so a deletion
    /// owed when the warehouse was last served is carried out without waiting for a ref write. It
    /// starts once the withheld record's watch has read its baseline ([`start_serving`]).
    ///
    /// Revert: start runs only after ref writes → no round is asked → red.
    #[tokio::test]
    async fn a_warehouse_served_anew_starts_one_redaction_run() {
        let base = scratch_dir("first-run");
        let state = Arc::new(capped_state(&base, 4, &["w1"]));

        let handle = resolve_warehouse(&state, &warehouse_params("w1")).await.unwrap();
        drop(resolve_warehouse(&state, &warehouse_params("w1")).await.unwrap());
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while handle.redactions_asked.load(Ordering::SeqCst) == 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(
            handle.redactions_asked.load(Ordering::SeqCst),
            1,
            "one run, at the first serve"
        );

        drop(handle);
        settle(&state, "w1").await;
        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// An apply that fails is owed to the redaction run, from a ref write's and from a round's
    /// own: the run retries it rather than leave the content served until another write.
    ///
    /// Revert: discharge a failed apply's owes → nothing is owed after the write → red. Report a
    /// round's apply as settled whatever it did → the failed round owes nothing → red.
    #[tokio::test]
    async fn a_failed_apply_is_owed_to_the_redaction_run() {
        let root = scratch_dir("apply-owed");
        mark_warehouse(&root);
        // A record this build cannot read fails every apply.
        std::fs::write(
            root.join(FOLDER_NAME_FORKLIFT_ROOT).join("redactions-applied"),
            b"/forklift-redactions-applied 2\n",
        )
        .unwrap();
        let state =
            Arc::new(base_state(ServeMode::Single(Arc::new(WarehouseHandle::new(root.clone())))));
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();
        // A run is under way, so the write starts none.
        handle.redacting.store(true, Ordering::SeqCst);

        drop(handle.owe_apply());
        after_ref_write(&state, Arc::clone(&handle)).await;
        assert!(handle.applies_closed(), "the write's failed apply is owed");

        assert!(
            redaction_round(&state, &handle).await.apply,
            "the round that fails it again owes it"
        );
        assert!(handle.applies_closed(), "and it stays owed for the next round");

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A handshake never lists a redaction `pending` that was recorded, or applied, while it was
    /// being answered: one recorded after the list was read is left out, and one applied after the
    /// handshake saw the apply owed is listed applied.
    ///
    /// Revert: swap the list and the look at whether an apply is owed, around the checkpoint between
    /// them → the first is `pending` → red. Read the applied record before looking → the second is
    /// `undecided` → red.
    #[test]
    fn a_handshake_lists_no_redaction_pending_that_moved_meanwhile() {
        use forklift_core::util::redaction_utils::{Redaction, record_redaction};

        let root = scratch_dir("handshake-order");
        mark_warehouse(&root);
        let handle = Arc::new(WarehouseHandle::new(root.clone()));
        let _scope = StorageRootScope::enter(&root);

        let pushing = Arc::clone(&handle);
        let seam = arm_write_seam(&root, HANDSHAKE_LISTED_SEAM, move || {
            drop(pushing.owe_apply());
            let redaction = Redaction {
                hash: "a".repeat(64),
                reason: "leaked".to_string(),
                redacted_at: 0,
                chunks: None,
            };
            let operator = forklift_core::model::operator::Operator { identifier: "ann".into() };
            record_redaction(
                &redaction,
                &forklift_core::util::meta_tree::MetaWriter::Unsigned,
                &operator,
            )
            .unwrap();
        });
        assert_eq!(served_redactions(&handle).unwrap(), [], "recorded after the list was read");
        drop(seam);

        let applying = Arc::clone(&handle);
        let _seam = arm_write_seam(&root, HANDSHAKE_OWED_SEAM, move || {
            let read = redaction_utils::read_redactions().unwrap();
            applied_redactions::apply(&read, None, None).unwrap();
            let owed = applying.applies_owed.load(Ordering::SeqCst);
            applying.applies_discharged.store(owed, Ordering::SeqCst);
        });
        assert!(handle.applies_closed(), "the push's apply is owed");
        let states: Vec<_> =
            served_redactions(&handle).unwrap().into_iter().map(|served| served.state).collect();
        assert_eq!(states, [ServedRedactionState::Deleted], "applied after the look");

        drop((_seam, _scope, handle));
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// An apply discharges only the owes of writes that returned before it began: one still
    /// writing may land after the apply read the warehouse, so its owe outlives that apply.
    ///
    /// Revert: discharge every owe taken (`applies_owed` alone) → the write still in flight is
    /// discharged → red.
    #[tokio::test]
    async fn an_apply_leaves_a_write_in_flight_owed() {
        let root = scratch_dir("apply-in-flight");
        mark_warehouse(&root);
        let handle = Arc::new(WarehouseHandle::new(root.clone()));

        drop(handle.owe_apply());
        let writing = handle.owe_apply();
        let (_, applied, _) = apply_discharging(&handle).await;
        applied.unwrap();
        assert!(handle.applies_closed(), "the write in flight is still owed");

        drop(writing);
        apply_discharging(&handle).await.1.unwrap();
        assert!(!handle.applies_closed(), "an apply after it returned discharges it");

        drop(handle);
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A content request waiting on an owed apply is answered as soon as one discharges it, and a
    /// drain answers it at once rather than at the wait's bound.
    ///
    /// Revert: leave the waiters unwoken by a discharge → it waits out the bound and is refused →
    /// red. Leave them unwoken by the drain → it waits past the 1 s the test allows → red.
    #[tokio::test]
    async fn a_content_wait_ends_on_a_discharge_or_a_drain() {
        let root = scratch_dir("apply-wait");
        mark_warehouse(&root);
        let state =
            Arc::new(base_state(ServeMode::Single(Arc::new(WarehouseHandle::new(root.clone())))));
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();
        let bound = std::time::Duration::from_secs(1);

        drop(handle.owe_apply());
        let waiting = tokio::spawn({
            let handle = Arc::clone(&handle);
            async move { await_applies(&handle).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        apply_discharging(&handle).await.1.unwrap();
        let answered = tokio::time::timeout(bound, waiting).await.expect("woken by the discharge");
        assert!(answered.unwrap().is_ok(), "content is served once nothing is owed");

        drop(handle.owe_apply());
        let waiting = tokio::spawn({
            let handle = Arc::clone(&handle);
            async move { await_applies(&handle).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // The drain waits for the waiter to let go of the handle, which it does once woken.
        let (_, refused) = tokio::join!(
            drain(&state, &handle, std::time::Duration::from_millis(200)),
            tokio::time::timeout(bound, waiting)
        );
        let refused = refused.expect("woken by the drain").unwrap().unwrap_err();
        assert_eq!(refused, drained_refusal(&handle));

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// Asking for a redaction round wakes only a run waiting out a retry: it leaves no permit that
    /// would cut the run's next wait short.
    ///
    /// Revert: wake with `notify_one` → the permit stays and a later wait ends at once → red.
    #[tokio::test]
    async fn an_ask_leaves_no_wake_behind() {
        let root = scratch_dir("wake-permit");
        mark_warehouse(&root);
        let state =
            Arc::new(base_state(ServeMode::Single(Arc::new(WarehouseHandle::new(root.clone())))));
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();
        handle.redacting.store(true, Ordering::SeqCst);

        run_redactions(Arc::clone(&state), Arc::clone(&handle));

        let waited = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            handle.redaction_wake.notified(),
        )
        .await;
        assert!(waited.is_err(), "no wake was left behind");

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A bundle in another version than this build writes is answered `404`, so a client falls
    /// back to its object walk without downloading it; a current one is served whole, from its
    /// first byte, although its header was read to judge it.
    ///
    /// Revert: serve whatever file is there → the previous-version file answers `200` → red. Drop
    /// the seek back to the start → the current file's body loses its header line → red.
    #[tokio::test]
    async fn a_bundle_in_a_previous_version_is_answered_not_found() {
        let base = scratch_dir("bundle-version");
        let state = Arc::new(capped_state(&base, 2, &["w1"]));
        let path = {
            let _scope = StorageRootScope::enter(&base.join("w1"));
            bundle_utils::get_latest_bundle_path()
        };
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();

        for previous in [
            "forklift-bundle 2026-07-13\nnative packs",
            "forklift-bundle 2026-07-11\nrecords",
            "short",
        ] {
            std::fs::write(&path, previous).unwrap();
            let response = get_bundle(
                State(Arc::clone(&state)),
                HeaderMap::new(),
                Path(warehouse_params("w1")),
            )
            .await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{:?}", previous);
        }

        let current = format!("{}\nthe rest of the bundle", bundle_utils::BUNDLE_HEADER);
        std::fs::write(&path, &current).unwrap();
        let response =
            get_bundle(State(Arc::clone(&state)), HeaderMap::new(), Path(warehouse_params("w1")))
                .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&body[..], current.as_bytes(), "the whole file is served from its first byte");

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// One bundle warehouse `w1` under `base`, and the path its bundle is served from.
    fn bundle_state(base: &std::path::Path) -> (Arc<AppState>, PathBuf) {
        let state = Arc::new(capped_state(base, 2, &["w1"]));
        let path = {
            let _scope = StorageRootScope::enter(&base.join("w1"));
            bundle_utils::get_latest_bundle_path()
        };
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        (state, path)
    }

    /// Publishes `bytes` as the bundle the way a rebuild does: a new file renamed over the path.
    fn publish_bundle(path: &std::path::Path, bytes: &[u8]) {
        let temp = path.with_extension("rebuild");
        std::fs::write(&temp, bytes).unwrap();
        file_utils::rename(&temp, path).unwrap();
    }

    /// `GET /v1/bundles/latest` with `headers` (name, value), answered: status, headers and body.
    async fn get_bundle_with(
        state: &Arc<AppState>,
        headers: &[(&'static str, &str)],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut request = HeaderMap::new();
        for (name, value) in headers {
            request.append(*name, HeaderValue::from_str(value).unwrap());
        }

        let response =
            get_bundle(State(Arc::clone(state)), request, Path(warehouse_params("w1"))).await;
        let status = response.status();
        let headers = response.headers().clone();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, headers, body.to_vec())
    }

    fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
        headers.get(name).map(|value| value.to_str().unwrap())
    }

    /// A whole bundle carries a strong tag, its length and `Accept-Ranges`; a `Range: bytes=N-`
    /// under that tag, or under no `If-Range` at all, gets a `206` with exactly bytes `N..` of the
    /// file, `Content-Range` and the length of what is left.
    ///
    /// Revert: ignore `Range` → the resumed request answers `200` with the whole file → red.
    #[tokio::test]
    async fn a_ranged_bundle_request_under_the_current_tag_gets_the_rest() {
        let base = scratch_dir("bundle-range");
        let (state, path) = bundle_state(&base);
        let bundle =
            format!("{}\nthe rest of the bundle", bundle_utils::BUNDLE_HEADER).into_bytes();
        let length = bundle.len();
        publish_bundle(&path, &bundle);

        let (status, headers, body) = get_bundle_with(&state, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, bundle);
        assert_eq!(header(&headers, "content-length"), Some(length.to_string().as_str()));
        assert_eq!(header(&headers, "accept-ranges"), Some("bytes"));
        assert_eq!(header(&headers, "content-range"), None);
        let etag = header(&headers, "etag").expect("a whole bundle carries a tag").to_string();
        assert!(
            etag.len() == 34
                && etag.starts_with('"')
                && etag.ends_with('"')
                && etag[1..33].bytes().all(|byte| byte.is_ascii_hexdigit()),
            "a strong tag of 32 hex digits: {}",
            etag
        );

        let start = 7;
        let range = format!("bytes={}-", start);
        let (status, headers, body) =
            get_bundle_with(&state, &[("range", &range), ("if-range", &etag)]).await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(body, &bundle[start..], "exactly the bytes from the offset asked for");
        assert_eq!(
            header(&headers, "content-range"),
            Some(format!("bytes {}-{}/{}", start, length - 1, length).as_str())
        );
        assert_eq!(header(&headers, "content-length"), Some((length - start).to_string().as_str()));
        assert_eq!(header(&headers, "etag"), Some(etag.as_str()));

        // The last byte alone is still a range, and so is the whole file asked for from byte 0; so
        // is one asked for with no `If-Range`, and one spelled with another case and spaces.
        let last = format!("bytes={}-", length - 1);
        let spelled = format!(" Bytes = {}- ", start);
        type Headers<'a> = &'a [(&'static str, &'a str)];
        let unconditional: [(&str, Headers, usize); 4] = [
            ("the last byte", &[("range", &last), ("if-range", &etag)], length - 1),
            ("the first byte on", &[("range", "bytes=0-"), ("if-range", &etag)], 0),
            ("no If-Range", &[("range", "bytes=5-")], 5),
            ("another spelling", &[("range", &spelled), ("if-range", &etag)], start),
        ];

        for (case, request, from) in unconditional {
            let (status, headers, body) = get_bundle_with(&state, request).await;
            assert_eq!(status, StatusCode::PARTIAL_CONTENT, "{}", case);
            assert_eq!(body, &bundle[from..], "{}", case);
            assert_eq!(
                header(&headers, "content-range"),
                Some(format!("bytes {}-{}/{}", from, length - 1, length).as_str()),
                "{}",
                case
            );
        }

        // An offset at or past the end, under the current tag or none, is not satisfiable.
        let at_end = format!("bytes={}-", length);
        let past_end = format!("bytes={}-", length + 5);
        for request in [
            &[("range", at_end.as_str()), ("if-range", etag.as_str())][..],
            &[("range", past_end.as_str())][..],
        ] {
            let (status, headers, body) = get_bundle_with(&state, request).await;
            assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE, "{:?}", request);
            assert!(body.is_empty(), "{:?}", request);
            assert_eq!(
                header(&headers, "content-range"),
                Some(format!("bytes */{}", length).as_str())
            );
            assert_eq!(header(&headers, "content-length"), Some("0"));
            assert_eq!(header(&headers, "etag"), Some(etag.as_str()));
        }

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// An `If-Range` must name the current tag: after a rebuild, under a stale or weak tag, past
    /// the end under a stale tag, in another range form, or with a repeated `Range` or `If-Range`
    /// line, the answer is `200` with the whole current bundle and its own tag.
    ///
    /// Revert: honour `Range` without comparing `If-Range` → the stale-tag request answers `206`
    /// → red.
    #[tokio::test]
    async fn a_ranged_bundle_request_under_another_tag_gets_the_whole_current_bundle() {
        let base = scratch_dir("bundle-stale-range");
        let (state, path) = bundle_state(&base);
        let first = format!("{}\nthe first build", bundle_utils::BUNDLE_HEADER).into_bytes();
        publish_bundle(&path, &first);
        let (_, headers, _) = get_bundle_with(&state, &[]).await;
        let first_tag = header(&headers, "etag").unwrap().to_string();

        let rebuilt =
            format!("{}\nthe rebuilt bundle, longer", bundle_utils::BUNDLE_HEADER).into_bytes();
        publish_bundle(&path, &rebuilt);

        let weak = format!("W/{}", first_tag);
        let (_, headers, _) = get_bundle_with(&state, &[]).await;
        let current_tag = header(&headers, "etag").unwrap().to_string();
        assert_ne!(current_tag, first_tag, "a rebuild gets a new tag");
        let weak_current = format!("W/{}", current_tag);
        let past_end = format!("bytes={}-", rebuilt.len());
        let cases: [(&str, &[(&'static str, &str)]); 10] = [
            ("the tag before the rebuild", &[("range", "bytes=5-"), ("if-range", &first_tag)]),
            ("a tag never served", &[("range", "bytes=5-"), ("if-range", "\"stale\"")]),
            ("a weak tag", &[("range", "bytes=5-"), ("if-range", &weak)]),
            ("the current tag, weak", &[("range", "bytes=5-"), ("if-range", &weak_current)]),
            ("a date", &[("range", "bytes=5-"), ("if-range", "Sun, 25 Oct 2026 08:53:01 GMT")]),
            ("past the end under a stale tag", &[("range", &past_end), ("if-range", &first_tag)]),
            ("a closed range", &[("range", "bytes=5-9"), ("if-range", &current_tag)]),
            ("two ranges", &[("range", "bytes=5-,7-"), ("if-range", &current_tag)]),
            ("a repeated Range", &[("range", "bytes=5-"), ("range", "bytes=7-")]),
            (
                "a repeated If-Range",
                &[("range", "bytes=5-"), ("if-range", &current_tag), ("if-range", &current_tag)],
            ),
        ];

        for (case, request) in cases {
            let (status, headers, body) = get_bundle_with(&state, request).await;
            assert_eq!(status, StatusCode::OK, "{}", case);
            assert_eq!(body, rebuilt, "{}: the whole current bundle", case);
            assert_eq!(header(&headers, "etag"), Some(current_tag.as_str()), "{}", case);
            assert_eq!(
                header(&headers, "content-length"),
                Some(rebuilt.len().to_string().as_str()),
                "{}",
                case
            );
            assert_eq!(header(&headers, "content-range"), None, "{}", case);
        }

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// With no tag to compare an `If-Range` with, a conditional range is never honoured; an
    /// unconditional one still is.
    ///
    /// Revert: skip the `If-Range` check when there is no tag → the conditional range is honoured
    /// → red.
    #[test]
    fn a_conditional_range_without_a_tag_gets_the_whole_bundle() {
        let mut headers = HeaderMap::new();
        headers.insert("range", HeaderValue::from_static("bytes=4-"));
        assert_eq!(requested_range(&headers, None, 10), BundleRange::From(4));

        headers.insert("if-range", HeaderValue::from_static("\"any\""));
        assert_eq!(requested_range(&headers, None, 10), BundleRange::Whole);
        assert_eq!(requested_range(&headers, Some("\"any\""), 10), BundleRange::From(4));
    }

    /// When a rebuild of equal length is renamed over the path after `get_bundle` opened the old
    /// file, the response streams the old file under the old file's tag, which differs from the
    /// rebuild's. On Unix the two files share their modification time as well, so only the inode
    /// tells them apart.
    ///
    /// Reverts: take the tag from the path's metadata → the response carries the rebuild's tag →
    /// red. Take it from the length alone → the two tags are equal → red. Drop the inode (Unix) →
    /// equal length and mtime give equal tags → red.
    #[tokio::test]
    async fn a_bundle_rebuilt_while_its_request_is_served_keeps_the_tag_of_the_bytes_sent() {
        let base = scratch_dir("bundle-swap");
        let (state, path) = bundle_state(&base);
        let old = format!("{}\nthe old build", bundle_utils::BUNDLE_HEADER).into_bytes();
        let new = format!("{}\nthe new build", bundle_utils::BUNDLE_HEADER).into_bytes();
        assert_eq!(old.len(), new.len());
        publish_bundle(&path, &old);
        let (_, headers, _) = get_bundle_with(&state, &[]).await;
        let old_tag = header(&headers, "etag").unwrap().to_string();

        let root = resolve_handle(&state, &warehouse_params("w1")).unwrap().root.clone();
        let swap_path = path.clone();
        let swap = move || {
            let old_modified = std::fs::metadata(&swap_path).unwrap().modified().unwrap();
            let temp = swap_path.with_extension("rebuild");
            std::fs::write(&temp, &new).unwrap();
            // Unix: the same mtime, so only the inode separates the files. Elsewhere there is no
            // inode term, so the rebuild is a second later, as any real rebuild is.
            let modified = if cfg!(unix) {
                old_modified
            } else {
                old_modified + std::time::Duration::from_secs(1)
            };
            std::fs::File::options()
                .write(true)
                .open(&temp)
                .unwrap()
                .set_modified(modified)
                .unwrap();
            file_utils::rename(&temp, &swap_path).unwrap();
        };
        BUNDLE_OPEN_TEST_SEAMS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(root, Box::new(swap));

        let (status, headers, body) = get_bundle_with(&state, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, old, "the open handle streams the old file");
        assert_eq!(header(&headers, "etag"), Some(old_tag.as_str()), "under the old file's tag");

        let (_, headers, body) = get_bundle_with(&state, &[]).await;
        assert_eq!(body, format!("{}\nthe new build", bundle_utils::BUNDLE_HEADER).into_bytes());
        assert_ne!(
            header(&headers, "etag"),
            Some(old_tag.as_str()),
            "the rebuild has a tag of its own"
        );

        drop(state);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    #[test]
    fn the_live_warehouse_files_take_half_the_open_file_limit_within_bounds() {
        // Three files a warehouse: 256 / 2 / 3 = 42, whose 126 files fit in half of 256.
        assert_eq!(live_warehouse_cap(Some(256)), 42);
        assert_eq!(live_warehouse_cap(Some(1000)), 166);
        assert_eq!(live_warehouse_cap(Some(6144)), MAX_LIVE_WAREHOUSES);
        assert_eq!(live_warehouse_cap(Some(6138)), MAX_LIVE_WAREHOUSES - 1);
        assert_eq!(live_warehouse_cap(Some(1_048_576)), MAX_LIVE_WAREHOUSES);
        assert_eq!(live_warehouse_cap(Some(u64::MAX)), MAX_LIVE_WAREHOUSES, "RLIM_INFINITY");
        assert_eq!(live_warehouse_cap(Some(1)), 1, "never zero");
        assert_eq!(live_warehouse_cap(None), MAX_LIVE_WAREHOUSES);
    }

    // ---------------------------------------------------------------------------------
    // create_warehouse
    // ---------------------------------------------------------------------------------

    fn creation_litter(base: &std::path::Path) -> Vec<String> {
        std::fs::read_dir(base)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(CREATING_PREFIX))
            .collect()
    }

    #[test]
    fn a_new_warehouse_is_created_once_and_then_exists() {
        let base = scratch_dir("create-new");

        assert_eq!(create_warehouse(&base, "w").unwrap(), Creation::Created);
        assert!(base.join("w").join(FOLDER_NAME_FORKLIFT_ROOT).is_dir());
        {
            let _scope = StorageRootScope::enter(&base.join("w"));
            assert_eq!(
                pallet_utils::read_position().unwrap().pallet,
                pallet_utils::DEFAULT_PALLET_NAME,
                "the warehouse arrives fully prepared"
            );
        }
        assert_eq!(create_warehouse(&base, "w").unwrap(), Creation::Existed);
        assert!(
            creation_litter(&base).is_empty(),
            "nothing is left behind: {:?}",
            creation_litter(&base)
        );

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// An empty folder at the id is taken over; a folder with anything in it, or a file, is refused
    /// and left as it was. The file case is the Windows one: a rename there replaces a file, which
    /// is how this test failed on Windows before the check ahead of the rename.
    #[test]
    fn an_empty_folder_is_taken_over_and_anything_else_is_refused() {
        let base = scratch_dir("create-existing");

        std::fs::create_dir(base.join("empty")).unwrap();
        assert_eq!(create_warehouse(&base, "empty").unwrap(), Creation::Created);
        assert!(base.join("empty").join(FOLDER_NAME_FORKLIFT_ROOT).is_dir());

        std::fs::create_dir(base.join("busy")).unwrap();
        std::fs::write(base.join("busy").join("notes.txt"), b"keep me").unwrap();
        let error = create_warehouse(&base, "busy").unwrap_err();
        assert_eq!(error.0, StatusCode::CONFLICT, "{}", error.1);
        assert_eq!(std::fs::read(base.join("busy").join("notes.txt")).unwrap(), b"keep me");
        assert!(!base.join("busy").join(FOLDER_NAME_FORKLIFT_ROOT).exists(), "never adopted");

        // A `.forklift` without a warehouse marker, empty or not, is neither an existing warehouse
        // nor marked into one. Revert: `holds_warehouse` taking an unmarked folder → `Existed` → red.
        for (id, content) in [("hollow", None), ("old", Some("objects"))] {
            let forklift = base.join(id).join(FOLDER_NAME_FORKLIFT_ROOT);
            std::fs::create_dir_all(
                content.map_or(forklift.clone(), |content| forklift.join(content)),
            )
            .unwrap();
            let error = create_warehouse(&base, id)
                .err()
                .unwrap_or_else(|| panic!("{} must not read as a warehouse", id));
            assert_eq!(error.0, StatusCode::CONFLICT, "{}: {}", id, error.1);
            assert!(
                !forklift.join(warehouse_utils::FILE_NAME_WAREHOUSE_MARKER).exists(),
                "{}: never marked",
                id
            );
        }

        std::fs::write(base.join("file"), b"not a folder").unwrap();
        assert_eq!(
            create_warehouse(&base, "file").expect_err("a file is refused").0,
            StatusCode::CONFLICT
        );
        assert_eq!(std::fs::read(base.join("file")).unwrap(), b"not a folder", "never replaced");

        assert!(
            creation_litter(&base).is_empty(),
            "nothing is left behind: {:?}",
            creation_litter(&base)
        );

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A bay's working directory holds a `.forklift` folder too. The multi-mode lookup does not
    /// serve it, and creation neither reports it as an existing warehouse nor adopts it. Neither
    /// answers 404: that would send the client to a creation that refuses.
    #[test]
    fn a_bay_under_the_base_is_neither_served_nor_taken_for_a_warehouse() {
        let base = scratch_dir("bay-under-base");
        let forklift = base.join("bay").join(FOLDER_NAME_FORKLIFT_ROOT);
        std::fs::create_dir_all(&forklift).unwrap();
        std::fs::write(forklift.join(bay_utils::FILE_NAME_BAY_REDIRECT), b"redirect").unwrap();
        let state = base_state(ServeMode::Multi { base: base.clone() });

        let error = resolve_handle(&state, &warehouse_params("bay"))
            .err()
            .expect("a bay must not be served");
        assert_eq!(error.0, StatusCode::CONFLICT, "{}", error.1);

        let error = create_warehouse(&base, "bay")
            .expect_err("a bay must not read as an existing warehouse");
        assert_eq!(error.0, StatusCode::CONFLICT, "{}", error.1);
        assert_eq!(
            std::fs::read_dir(&forklift).unwrap().count(),
            1,
            "the bay's folder is left as it was"
        );
        assert!(
            creation_litter(&base).is_empty(),
            "nothing is left behind: {:?}",
            creation_litter(&base)
        );

        // A `.forklift` that is neither (a redirect that is a folder) cannot be judged: a lookup
        // answers it as a server fault with no remedy, and a creation finds the name taken.
        std::fs::create_dir_all(
            base.join("broken")
                .join(FOLDER_NAME_FORKLIFT_ROOT)
                .join(bay_utils::FILE_NAME_BAY_REDIRECT),
        )
        .unwrap();
        let error = resolve_handle(&state, &warehouse_params("broken"))
            .err()
            .expect("a broken entry must not be served");
        assert_eq!(error.0, StatusCode::INTERNAL_SERVER_ERROR, "{}", error.1);
        let error = create_warehouse(&base, "broken")
            .expect_err("a broken entry must not read as a warehouse");
        assert_eq!(error.0, StatusCode::CONFLICT, "{}", error.1);

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// A killed earlier process with this one's id can leave its staging folder at the very name
    /// the next creation draws, when the startup sweep could not remove it. The creation steps
    /// past it, and the litter is neither adopted nor touched.
    #[test]
    fn a_dead_process_s_staging_folder_at_the_next_name_is_stepped_past() {
        let base = scratch_dir("create-litter");
        // A counter of the test's own: other tests drawing from the shared one would move the
        // next name past the litter, and the test would pass without stepping past anything.
        let counter = std::sync::atomic::AtomicU64::new(0);
        let litter: Vec<_> = (0..8)
            .map(|n| base.join(format!("{}w-{}-{}", CREATING_PREFIX, std::process::id(), n)))
            .collect();
        for folder in &litter {
            std::fs::create_dir(folder).unwrap();
            std::fs::write(folder.join("left.txt"), b"litter").unwrap();
        }

        assert_eq!(create_warehouse_numbered(&base, "w", &counter).unwrap(), Creation::Created);
        assert!(base.join("w").join(FOLDER_NAME_FORKLIFT_ROOT).is_dir());
        assert!(!base.join("w").join("left.txt").exists(), "the litter was adopted");
        for folder in &litter {
            assert_eq!(
                std::fs::read(folder.join("left.txt")).unwrap(),
                b"litter",
                "litter is left as it was"
            );
        }

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// Of many creations racing for one new id, exactly one reports `Created`. Supplementary to
    /// the rename deciding it: a check-then-prepare implementation fails this most runs, not
    /// every run.
    #[test]
    fn racing_creations_of_one_id_create_it_exactly_once() {
        let base = scratch_dir("create-race");
        let barrier = Arc::new(std::sync::Barrier::new(16));

        let outcomes: Vec<Creation> = (0..16)
            .map(|_| {
                let (base, barrier) = (base.clone(), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    create_warehouse(&base, "raced").unwrap()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();

        assert_eq!(
            outcomes.iter().filter(|o| **o == Creation::Created).count(),
            1,
            "{:?}",
            outcomes
        );
        assert!(
            creation_litter(&base).is_empty(),
            "nothing is left behind: {:?}",
            creation_litter(&base)
        );

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// Poll `request` once and drop it, as a client hanging up does, then wait for the events hook's
    /// `nth` event and return it. The caller keeps the blocking pool busy until `release` is
    /// dropped, so the request is dropped before its work has begun.
    async fn event_of_a_hung_up_request(
        request: impl std::future::Future<Output = Response>,
        release: std::sync::mpsc::Sender<()>,
        (received, hits): (&Mutex<Vec<u8>>, &AtomicUsize),
        nth: usize,
    ) -> serde_json::Value {
        {
            let mut request = std::pin::pin!(request);
            let waiting = std::future::poll_fn(|context| {
                std::task::Poll::Ready(request.as_mut().poll(context).is_pending())
            })
            .await;
            assert!(waiting, "the request waits for its blocking work when its client leaves");
        }
        assert_eq!(hits.load(Ordering::SeqCst), nth - 1, "nothing is announced yet");
        drop(release);

        eventually("the change is announced though its client left", || {
            hits.load(Ordering::SeqCst) >= nth
        })
        .await;

        serde_json::from_slice(&received.lock().unwrap()).unwrap()
    }

    /// A client that hangs up while its warehouse is created, or its trust anchor installed, does
    /// not stop the work, and a retry answers `200` and announces nothing. So the event is sent by
    /// what does the work, not by the request.
    ///
    /// Reverts: announce the creation, or the install, after the handler's await → that event never
    /// arrives → red. Announce what a retry finds done → a second event → red.
    #[test]
    fn a_change_whose_client_hangs_up_is_still_announced() {
        // One blocking thread, so holding it keeps a request's work from starting.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let hold_the_pool = || {
            let (release, held) = std::sync::mpsc::channel::<()>();
            drop(tokio::task::spawn_blocking(move || {
                let _ = held.recv();
            }));
            release
        };
        let base = scratch_dir("hung-up-announced");

        runtime.block_on(async {
            let (url, received, hits) = spawn_hook(StatusCode::OK, "").await;
            let state = Arc::new(AppState {
                events_hook: Some(HookEndpoint { url, secret: "s".to_string() }),
                ..base_state(ServeMode::Multi { base: base.clone() })
            });
            let params = PathParams::from([("warehouse".to_string(), "w".to_string())]);
            // Sent after a retry, so an event the retry announced is delivered about when this is.
            let announced_with_a_marker = async || {
                let marker = || received.lock().unwrap().windows(6).any(|part| part == b"marker");
                emit_event(&state, HookEvent::new("marker"));
                eventually("the marker is delivered", marker).await;
                hits.load(Ordering::SeqCst)
            };

            let create = || {
                put_warehouse(
                    State(Arc::clone(&state)),
                    Extension(Principal::Static),
                    Path(params.clone()),
                )
            };
            let release = hold_the_pool();
            let event = event_of_a_hung_up_request(create(), release, (&received, &hits), 1).await;
            assert_eq!(event["event"], "warehouse_created");
            assert_eq!(event["warehouse"], "w");
            assert_eq!(create().await.status(), StatusCode::OK, "a retry finds it existing");
            let announced = announced_with_a_marker().await;
            assert_eq!(announced, 2, "a retry of the creation announces nothing");

            let anchor = first_anchor(Vec::new());
            let trust = || {
                put_trust(
                    State(Arc::clone(&state)),
                    Extension(Principal::Static),
                    Path(params.clone()),
                    Json(anchor.clone()),
                )
            };
            let release = hold_the_pool();
            let event = event_of_a_hung_up_request(trust(), release, (&received, &hits), 3).await;
            assert_eq!(event["event"], "trust_established");
            assert_eq!(event["warehouse"], "w");
            assert_eq!(event["detail"], anchor.genesis);
            assert_eq!(trust().await.status(), StatusCode::OK, "a retry finds it in place");
            let announced = announced_with_a_marker().await;
            assert_eq!(announced, 4, "a retry of the install announces nothing");
        });

        drop(runtime);
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    #[test]
    fn the_startup_sweep_removes_only_interrupted_creations() {
        let base = scratch_dir("create-sweep");
        std::fs::create_dir_all(
            base.join(format!("{}w-1-0", CREATING_PREFIX)).join(FOLDER_NAME_FORKLIFT_ROOT),
        )
        .unwrap();
        mark_warehouse(&base.join("w"));
        std::fs::write(base.join(format!("{}stray", CREATING_PREFIX)), b"").unwrap();
        std::fs::write(base.join(lock_utils::FILE_NAME_BASE_SERVE_LOCK), b"").unwrap();

        sweep_interrupted_creations(&base);

        assert!(creation_litter(&base).is_empty());
        assert!(base.join("w").join(FOLDER_NAME_FORKLIFT_ROOT).is_dir());
        assert!(base.join(lock_utils::FILE_NAME_BASE_SERVE_LOCK).exists());

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    // ---------------------------------------------------------------------------------
    // the office lookup / require_uploader (transport authorization)
    // ---------------------------------------------------------------------------------

    /// Serializes every test that touches key generation/signing: `sign_utils` resolves
    /// its private-key directory from the `FORKLIFT_KEYS_DIR` environment variable on
    /// every call, which is process-global (not scoped by `StorageRootScope`). Holding
    /// this lock for such a test's whole body keeps two tests from ever pointing the
    /// same process at different key directories at once. Tests that never sign
    /// anything (most of this file) never take it and run fully in parallel.
    static KEYS_ENV_LOCK: Mutex<()> = Mutex::new(());

    /// A real, cryptographically valid office chain: a genesis admin (self-endorsed
    /// identity root, exactly like `office enroll`), with trust established. Building it
    /// through the same `office_utils`/`sign_utils` calls the CLI uses means the chain
    /// this produces is exactly as verifiable as a real one — not a shortcut that only
    /// happens to satisfy the office lookup.
    struct OfficeFixture {
        root: PathBuf,
        _scope: StorageRootScope,
        // `None` when a caller is holding `KEYS_ENV_LOCK` itself in an outer scope
        // that must outlive this fixture (see `build`'s doc comment) — otherwise
        // `Some`, and the fixture releases the lock as part of its own drop, in field
        // order, right after `Drop::drop` restores `FORKLIFT_KEYS_DIR`.
        _keys_lock: Option<std::sync::MutexGuard<'static, ()>>,
        admin: Operator,
        admin_key_id: String,
        // What `FORKLIFT_KEYS_DIR` held before this fixture pointed it at its own
        // (about-to-be-deleted) directory — restored in `Drop` so a later test in this
        // binary never inherits a path this fixture already removed. `FORKLIFT_KEYS_DIR`
        // is process-global (see `KEYS_ENV_LOCK`), so leaving it pointed at a removed
        // directory would flake the next signer that runs without the lock.
        previous_keys_dir: Option<String>,
    }

    impl OfficeFixture {
        fn genesis(name: &str) -> OfficeFixture {
            let keys_lock = KEYS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            OfficeFixture::build(name, Some(keys_lock))
        }

        /// The body of `genesis`, taking the `KEYS_ENV_LOCK` guard as a parameter
        /// instead of acquiring one itself, so a caller can choose who ends up
        /// owning it:
        ///
        /// - `genesis` passes `Some(lock)` (the normal case): the fixture takes
        ///   ownership and holds it for its own lifetime, releasing it in
        ///   field-drop order right after `Drop::drop` restores `FORKLIFT_KEYS_DIR`
        ///   — unchanged from before.
        /// - A caller that must keep observing `FORKLIFT_KEYS_DIR` (both its own
        ///   writes and this fixture's) after the fixture is gone passes `None` and
        ///   keeps its own guard alive in an outer scope instead. This is what the
        ///   restore-on-drop falsifier below does: it asserts on `FORKLIFT_KEYS_DIR`
        ///   both right after construction and after `drop(fixture)`, and every one
        ///   of those assertions — not just construction — needs the lock held, or
        ///   a concurrent fixture from another test in this binary can be
        ///   mid-flight and change the value out from under the assertion. Handing
        ///   the fixture `None` means `drop(fixture)` only drops the fixture, not
        ///   the lock; the caller's own guard, still alive in its own scope, keeps
        ///   every assertion covered and is released only when that scope ends.
        fn build(
            name: &str,
            keys_lock: Option<std::sync::MutexGuard<'static, ()>>,
        ) -> OfficeFixture {
            let root = scratch_dir(name);
            let keys_dir = root.join("keys");
            std::fs::create_dir_all(&keys_dir).unwrap();
            let previous_keys_dir = std::env::var("FORKLIFT_KEYS_DIR").ok();
            std::env::set_var("FORKLIFT_KEYS_DIR", &keys_dir);

            let scope = StorageRootScope::enter(&root);
            warehouse_utils::prepare_warehouse(warehouse_utils::PrepareMode::Full).unwrap();

            let admin = Operator { identifier: "alice".to_string() };
            let (key_id, public_key) =
                forklift_core::util::sign_utils::generate_keypair(&admin.identifier).unwrap();
            let pop = office_utils::sign_key_pop(&key_id, &public_key, &admin.identifier).unwrap();
            let root_key = office_utils::endorse_key(
                &public_key,
                &admin.identifier,
                &key_id,
                &pop,
                1_700_000_000,
            )
            .unwrap();

            let state = OfficeState {
                users: vec![UserRecord {
                    identifier: admin.identifier.clone(),
                    enrolled_at: 1_700_000_000,
                    role: Role::Admin,
                    pallets: Vec::new(),
                    identity_root: key_id.clone(),
                    class: IdentityClass::Human,
                    supervisor: None,
                }],
                keys: vec![root_key],
            };

            let genesis = office_utils::stack_office_parcel(
                &state,
                &admin,
                "genesis".to_string(),
                &key_id,
                forklift_core::util::pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME)
                    .unwrap()
                    .as_deref(),
                &RefPreconditions::NONE,
            )
            .unwrap();

            plant_trust_anchor(&TrustAnchor {
                genesis,
                enabled_at: 1_700_000_000,
                boundary: Vec::new(),
                prior_genesis: None,
                adopts: None,
                replaced: Vec::new(),
            })
            .unwrap();

            OfficeFixture {
                root,
                _scope: scope,
                _keys_lock: keys_lock,
                admin,
                admin_key_id: key_id,
                previous_keys_dir,
            }
        }

        /// Admit an additional user onto the chain (mirrors `office admit`).
        /// Returns the admitted user's own key id, so a caller that needs to sign as
        /// them (a falsifier pushing a real parcel under their identity) doesn't have
        /// to re-derive it.
        fn admit(
            &self,
            identifier: &str,
            role: Role,
            pallets: Vec<String>,
            class: IdentityClass,
            supervisor: Option<String>,
        ) -> String {
            let mut state = office_utils::read_office_state().unwrap();

            let (key_id, public_key) =
                forklift_core::util::sign_utils::generate_keypair(identifier).unwrap();
            let pop = office_utils::sign_key_pop(&key_id, &public_key, identifier).unwrap();
            let key = office_utils::endorse_key(
                &public_key,
                identifier,
                &self.admin_key_id,
                &pop,
                1_700_000_001,
            )
            .unwrap();

            state.users.push(UserRecord {
                identifier: identifier.to_string(),
                enrolled_at: 1_700_000_001,
                role,
                pallets,
                identity_root: key_id.clone(),
                class,
                supervisor,
            });
            state.keys.push(key);

            office_utils::stack_office_parcel(
                &state,
                &self.admin,
                format!("admit {}", identifier),
                &self.admin_key_id,
                forklift_core::util::pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME)
                    .unwrap()
                    .as_deref(),
                &RefPreconditions::NONE,
            )
            .unwrap();

            key_id
        }
    }

    impl Drop for OfficeFixture {
        fn drop(&mut self) {
            match &self.previous_keys_dir {
                Some(previous) => std::env::set_var("FORKLIFT_KEYS_DIR", previous),
                None => std::env::remove_var("FORKLIFT_KEYS_DIR"),
            }
            let _ = forklift_core::util::file_utils::remove_dir_all(&self.root);
        }
    }

    /// Falsifies the leak this fixture used to have: `FORKLIFT_KEYS_DIR` is
    /// process-global, and this fixture points it at a directory its own `Drop`
    /// deletes. Without restoring the prior value first, the process would be left
    /// with `FORKLIFT_KEYS_DIR` pointing at a removed path after the fixture goes
    /// away — flaking any later signer in this binary that runs without
    /// `KEYS_ENV_LOCK`. Covers both directions: a prior value to restore, and no
    /// prior value (must end up unset again, not set to `""`).
    ///
    /// Every assertion below — including the ones after `drop(fixture)` — runs while
    /// this test's own `keys_lock` is held. Passing `OfficeFixture::build` `None`
    /// keeps that guard here instead of handing it to the fixture, so `drop(fixture)`
    /// releases only the fixture, not the lock: a concurrent fixture from another
    /// test in this binary cannot become mid-flight and change `FORKLIFT_KEYS_DIR`
    /// out from under an assertion. (An earlier version of this test handed the lock
    /// to the fixture and read `FORKLIFT_KEYS_DIR` after dropping it — unlocked. That
    /// version's own assertions could flake for the exact reason this test exists.)
    #[test]
    fn dropping_office_fixture_restores_the_previous_keys_dir_env_var() {
        const SENTINEL: &str = "/does/not/exist/forklift-restore-sentinel";

        // Case 1: FORKLIFT_KEYS_DIR pointed somewhere else before the fixture.
        {
            let keys_lock = KEYS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            std::env::set_var("FORKLIFT_KEYS_DIR", SENTINEL);
            let fixture = OfficeFixture::build("restore-check-was-set", None);
            assert_ne!(
                std::env::var("FORKLIFT_KEYS_DIR").ok(),
                Some(SENTINEL.to_string()),
                "fixture construction should have repointed FORKLIFT_KEYS_DIR at its own directory"
            );
            drop(fixture);
            assert_eq!(
                std::env::var("FORKLIFT_KEYS_DIR").ok(),
                Some(SENTINEL.to_string()),
                "dropping the fixture must restore FORKLIFT_KEYS_DIR to what it held before construction"
            );
            drop(keys_lock);
        }

        // Case 2: FORKLIFT_KEYS_DIR was not set at all before the fixture.
        {
            let keys_lock = KEYS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            std::env::remove_var("FORKLIFT_KEYS_DIR");
            let fixture = OfficeFixture::build("restore-check-was-unset", None);
            drop(fixture);
            assert!(
                std::env::var("FORKLIFT_KEYS_DIR").is_err(),
                "dropping the fixture must leave FORKLIFT_KEYS_DIR unset if it started unset"
            );
            drop(keys_lock);
        }
    }

    /// The office lookup does not read the anchor and office state for itself — its
    /// production callers pass in the values their own audit consumed. These tests
    /// have no audit of their own to agree with, so they read fresh, exactly as
    /// `require_uploader` now does, and pass the result straight through.
    fn office_user_of_now(
        identifier: &str,
    ) -> Result<Option<office_utils::UserRecord>, HandlerError> {
        let anchor = office_utils::read_trust_anchor().map_err(internal)?;
        let office_state = office_utils::read_office_state().map_err(internal)?;
        authority_utils::office_user_of(identifier, &anchor, &office_state).map_err(forbidden)
    }

    #[test]
    fn no_trust_anchor_means_office_user_of_is_none() {
        let root = scratch_dir("office-none-anchor");
        let _scope = StorageRootScope::enter(&root);
        std::fs::create_dir_all(root.join(FOLDER_NAME_FORKLIFT_ROOT)).unwrap();

        assert!(office_user_of_now("anyone").unwrap().is_none());
        assert!(require_uploader(&Principal::Operator("anyone".to_string())).is_ok());

        drop(_scope);
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    #[test]
    fn an_established_anchor_with_no_office_yet_is_the_bootstrap_window() {
        // Trust set, but the office pallet itself has not been lifted (no key generation
        // involved, so this test needs no `FORKLIFT_KEYS_DIR` scoping).
        let root = scratch_dir("office-bootstrap-window");
        let _scope = StorageRootScope::enter(&root);
        std::fs::create_dir_all(root.join(FOLDER_NAME_FORKLIFT_ROOT)).unwrap();

        plant_trust_anchor(&TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: Vec::new(),
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();

        assert!(office_user_of_now("anyone").unwrap().is_none());
        assert!(require_uploader(&Principal::Operator("anyone".to_string())).is_ok());

        drop(_scope);
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    #[test]
    fn require_uploader_bypasses_the_office_for_static_and_open_principals() {
        // No storage scope at all: neither variant ever reaches the office.
        assert!(require_uploader(&Principal::Static).is_ok());
        assert!(require_uploader(&Principal::Open).is_ok());
    }

    #[test]
    fn an_enrolled_reader_is_found_with_their_role_and_identity_class() {
        let fixture = OfficeFixture::genesis("office-reader");
        fixture.admit(
            "bob",
            Role::Reader,
            Vec::new(),
            IdentityClass::Agent,
            Some("alice".to_string()),
        );

        let user = office_user_of_now("bob").unwrap().expect("bob must be enrolled");
        assert_eq!(user.role, Role::Reader);
        assert_eq!(user.class, IdentityClass::Agent);
        assert_eq!(user.supervisor.as_deref(), Some("alice"));

        let error = require_uploader(&Principal::Operator("bob".to_string())).unwrap_err();
        assert_eq!(error.0, StatusCode::FORBIDDEN);
        assert!(error.1.contains("readers cannot upload"), "{}", error.1);
    }

    #[test]
    fn an_unenrolled_operator_is_forbidden_once_an_office_exists() {
        let fixture = OfficeFixture::genesis("office-unenrolled");

        let error = office_user_of_now("mallory").err().unwrap();
        assert_eq!(error.0, StatusCode::FORBIDDEN);
        assert!(error.1.contains("is not enrolled"), "{}", error.1);

        drop(fixture);
    }

    #[test]
    fn require_uploader_allows_writers_and_admins() {
        let fixture = OfficeFixture::genesis("office-writer-admin");
        fixture.admit("carol", Role::Writer, vec!["main".to_string()], IdentityClass::Bot, None);

        assert!(require_uploader(&Principal::Operator("carol".to_string())).is_ok());
        assert!(require_uploader(&Principal::Operator(fixture.admin.identifier.clone())).is_ok());
    }

    /// An operator whose token authenticates but whom the office does not enroll may not upload:
    /// the office lookup's refusal is the upload's refusal, before any byte is stored. The same
    /// object then lands for an enrolled writer, so the 403 is the gate and not the object.
    // Revert: `require_uploader` swallows the lookup's refusal (`Err(_) => Ok(())`) → 201 → red.
    #[tokio::test]
    async fn an_unenrolled_operator_may_not_upload_an_object() {
        let fixture = OfficeFixture::genesis("put-object-unenrolled");
        fixture.admit("carol", Role::Writer, vec!["main".to_string()], IdentityClass::Human, None);

        let state = Arc::new(single_mode_state(fixture.root.clone()));

        let bytes = object_utils::blob_bytes(b"an object an unenrolled operator tries to upload");
        let hash = object_utils::hash_object_bytes(&bytes);
        let mut params = PathParams::new();
        params.insert("hash".to_string(), hash.clone());

        let response = put_object(
            State(Arc::clone(&state)),
            as_operator("mallory"),
            Path(params.clone()),
            Bytes::from(bytes.clone()),
        )
        .await;

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = body_text(response).await;
        assert!(body.contains("is not enrolled in this warehouse's office."), "{}", body);
        assert!(
            !file_utils::does_object_exist(&hash).unwrap(),
            "a refused upload must store nothing"
        );

        let response =
            put_object(State(state), as_operator("carol"), Path(params), Bytes::from(bytes)).await;

        assert_eq!(response.status(), StatusCode::CREATED);
    }

    // ---------------------------------------------------------------------------------
    // post_ref_update — the transport-authorization gate
    // ---------------------------------------------------------------------------------

    fn ref_update_params(name: &str) -> PathParams {
        let mut params = PathParams::new();
        params.insert("name".to_string(), name.to_string());
        params
    }

    #[tokio::test]
    async fn a_reader_may_not_transport_the_office_meta_pallet() {
        let fixture = OfficeFixture::genesis("post-ref-reader-office");
        fixture.admit("dana", Role::Reader, Vec::new(), IdentityClass::Human, None);

        let state = Arc::new(single_mode_state(fixture.root.clone()));
        let params = ref_update_params("@office");
        let body = RefUpdateRequest { old_head: None, new_head: "a".repeat(64), tombstone: None };

        let response =
            post_ref_update(State(state), as_operator("dana"), Path(params), Json(body)).await;

        assert_eq!(response.into_response().status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_writer_outside_their_grant_may_not_move_a_pallet() {
        let fixture = OfficeFixture::genesis("post-ref-writer-outside-grant");
        fixture.admit(
            "erin",
            Role::Writer,
            vec!["only-this-one".to_string()],
            IdentityClass::Human,
            None,
        );

        let state = Arc::new(single_mode_state(fixture.root.clone()));

        let params = ref_update_params("someone-elses-pallet");
        let body = RefUpdateRequest { old_head: None, new_head: "a".repeat(64), tombstone: None };

        let response =
            post_ref_update(State(state), as_operator("erin"), Path(params), Json(body)).await;

        assert_eq!(response.into_response().status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_writer_inside_their_grant_clears_the_authorization_gate() {
        let fixture = OfficeFixture::genesis("post-ref-writer-inside-grant");
        fixture.admit("frank", Role::Writer, vec!["main".to_string()], IdentityClass::Human, None);

        let state = Arc::new(single_mode_state(fixture.root.clone()));

        let params = ref_update_params("main");
        // A `new_head` that was never uploaded: this must fail *later*, on object
        // presence, never on authorization — the FORBIDDEN branch must not fire for an
        // operator who is allowed to write this pallet.
        let body = RefUpdateRequest { old_head: None, new_head: "b".repeat(64), tombstone: None };

        let response =
            post_ref_update(State(state), as_operator("frank"), Path(params), Json(body)).await;

        let status = response.into_response().status();
        assert_ne!(status, StatusCode::FORBIDDEN, "an in-grant writer must clear the auth gate");
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "it must instead fail on the missing object"
        );
    }

    /// FORK-77: a pallet name outside the portable grammar never reaches the store. `Main`
    /// would alias `main` on a case-folding disk, so the ref update is refused by name before
    /// authorization or object presence is even consulted.
    #[tokio::test]
    async fn a_ref_update_to_a_mixed_case_pallet_is_refused() {
        let fixture = OfficeFixture::genesis("post-ref-mixed-case");
        fixture.admit("frank", Role::Writer, vec!["main".to_string()], IdentityClass::Human, None);

        let state = Arc::new(single_mode_state(fixture.root.clone()));

        let body = RefUpdateRequest { old_head: None, new_head: "b".repeat(64), tombstone: None };
        let response = post_ref_update(
            State(state),
            as_operator("frank"),
            Path(ref_update_params("Main")),
            Json(body),
        )
        .await
        .into_response();

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let message = error["error"].as_str().unwrap_or_default();
        assert!(message.contains("\"Main\" is not a valid pallet name"), "{}", message);
        assert!(message.contains("the lowercase \"main\" is valid"), "{}", message);
    }

    /// Lift an office parcel promoting "bob" (a writer) to admin, signed by `signer`'s key and
    /// stacked on the fixture's current office head, as the admin, and return the
    /// status. The admin may transport the office, so any refusal comes from its content check.
    async fn lift_bob_promotion(
        fixture: &OfficeFixture,
        signer: &Operator,
        signer_key_id: &str,
    ) -> StatusCode {
        let head = forklift_core::util::pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME)
            .unwrap()
            .expect("the fixture's office head");

        let mut state = office_utils::read_office_state().unwrap();
        state.users.iter_mut().find(|user| user.identifier == "bob").unwrap().role = Role::Admin;

        let promotion = office_utils::build_and_sign_office_parcel(
            &state,
            signer,
            "promote bob".to_string(),
            signer_key_id,
            vec![head.clone()],
        )
        .unwrap();

        post_ref_update(
            State(office_state(fixture)),
            as_operator(&fixture.admin.identifier),
            Path(ref_update_params("@office")),
            Json(RefUpdateRequest { old_head: Some(head), new_head: promotion, tombstone: None }),
        )
        .await
        .into_response()
        .status()
    }

    /// FORK-220: an office parcel that oversteps its signer's privileges is a 403, even now that
    /// the chain walk (not a second check) finds it. The admin-signed control shows the domain is
    /// non-empty and the 403 is not the transport gate.
    #[tokio::test]
    async fn a_writer_promoting_themselves_is_forbidden_and_an_admin_promoting_them_is_not() {
        let fixture = OfficeFixture::genesis("post-ref-self-promotion");
        let bob_key_id = fixture.admit("bob", Role::Writer, Vec::new(), IdentityClass::Human, None);
        let bob = Operator { identifier: "bob".to_string() };

        assert_eq!(lift_bob_promotion(&fixture, &bob, &bob_key_id).await, StatusCode::FORBIDDEN);
        assert_eq!(
            lift_bob_promotion(&fixture, &fixture.admin, &fixture.admin_key_id).await,
            StatusCode::OK
        );
    }

    /// FORK-220: a 403 names the lifter's own overstep, so an overstep the warehouse already
    /// held is not pinned on a legitimate lift on top of it: that refusal is a 422. The held
    /// self-promotion is planted past the server, as a store written before the check would be.
    #[tokio::test]
    async fn a_held_overstep_under_a_legitimate_lift_is_unprocessable_not_forbidden() {
        let fixture = OfficeFixture::genesis("post-ref-held-overstep");
        let bob_key_id = fixture.admit("bob", Role::Writer, Vec::new(), IdentityClass::Human, None);
        let bob = Operator { identifier: "bob".to_string() };

        let mut promoted = office_utils::read_office_state().unwrap();
        promoted.users.iter_mut().find(|user| user.identifier == "bob").unwrap().role = Role::Admin;
        let base =
            forklift_core::util::pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME).unwrap();
        let held = office_utils::stack_office_parcel(
            &promoted,
            &bob,
            "bob promotes himself".to_string(),
            &bob_key_id,
            base.as_deref(),
            &RefPreconditions::NONE,
        )
        .unwrap();

        // The admin demotes Bob again: legitimate in itself.
        let mut demoted = promoted.clone();
        demoted.users.iter_mut().find(|user| user.identifier == "bob").unwrap().role = Role::Writer;
        let lifted = office_utils::build_and_sign_office_parcel(
            &demoted,
            &fixture.admin,
            "demote bob".to_string(),
            &fixture.admin_key_id,
            vec![held.clone()],
        )
        .unwrap();

        let response = post_ref_update(
            State(office_state(&fixture)),
            as_operator(&fixture.admin.identifier),
            Path(ref_update_params("@office")),
            Json(RefUpdateRequest {
                old_head: Some(held.clone()),
                new_head: lifted,
                tombstone: None,
            }),
        )
        .await
        .into_response();

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let message = String::from_utf8_lossy(&body);
        assert!(message.contains(&held), "{}", message);
        assert!(message.contains("already in this warehouse's office"), "{}", message);
    }

    /// FORK-220: an office parcel that is not authentic stays a 422: one signed by a key the office
    /// does not track.
    #[tokio::test]
    async fn an_office_parcel_signed_by_an_untracked_key_is_unprocessable() {
        let fixture = OfficeFixture::genesis("post-ref-untracked-office-signer");
        fixture.admit("bob", Role::Writer, Vec::new(), IdentityClass::Human, None);

        let stranger = Operator { identifier: "mallory".to_string() };
        let (stranger_key_id, _) =
            forklift_core::util::sign_utils::generate_keypair("mallory").unwrap();

        assert_eq!(
            lift_bob_promotion(&fixture, &stranger, &stranger_key_id).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    // ---------------------------------------------------------------------------------
    // FORK-95 slice 1 falsifiers: the move gate consumes the audit's own values
    // instead of reading a second, independent copy of its own.
    // ---------------------------------------------------------------------------------

    /// Build, store and sign a minimal (empty-tree) parcel — content the audit will
    /// accept without needing a real working copy — and return its hash. Unlike
    /// `office_utils::stack_office_parcel`, this never advances any ref: a falsifier
    /// needs the object *present* (so `does_object_exist` and the deep audit have
    /// something real to check) without the pallet already having moved, so it can
    /// drive the move itself through `post_ref_update`.
    fn store_signed_parcel(
        actor: &Operator,
        signing_key_id: &str,
        parents: Vec<String>,
        description: &str,
    ) -> String {
        use forklift_core::enums::dir_entry_type::DirEntryType;

        let root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        store_signed_parcel_over(actor, signing_key_id, parents, description, &root_tree)
    }

    /// [`store_signed_parcel`] over `root_tree`, stored with it.
    fn store_signed_parcel_over(
        actor: &Operator,
        signing_key_id: &str,
        parents: Vec<String>,
        description: &str,
        root_tree: &TreeItem,
    ) -> String {
        use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
        use forklift_core::enums::parcel_action_type::ParcelActionType;
        use forklift_core::model::parcel::Parcel;
        use forklift_core::model::parcel_action::ParcelAction;

        let mut root_object = LooseObjectBuilder::build_tree(root_tree);
        root_object.store().unwrap();

        let timestamp = chrono::Utc::now();
        let parcel = Parcel {
            tree_hash: root_object.hash,
            parents,
            actions: vec![
                ParcelAction {
                    operator: actor.clone(),
                    action: ParcelActionType::Author,
                    description: None,
                    timestamp,
                },
                ParcelAction {
                    operator: actor.clone(),
                    action: ParcelActionType::Stack,
                    description: None,
                    timestamp,
                },
            ],
            description: Some(description.to_string()),
        };

        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();

        let signature =
            forklift_core::util::sign_utils::sign_parcel_hash(signing_key_id, &parcel_object.hash)
                .unwrap();
        forklift_core::util::sign_utils::store_parcel_signature(&parcel_object.hash, &signature)
            .unwrap();

        parcel_object.hash
    }

    /// A push of a head whose root holds the metadata folder is refused, under trust too: every
    /// client command that would check it out refuses, so the pallet would be stuck there.
    // Revert: drop the materializable-head gate from `post_ref_update` → the crafted head lands.
    #[tokio::test]
    async fn a_ref_update_to_a_head_holding_the_metadata_folder_is_refused() {
        use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
        use forklift_core::enums::dir_entry_type::DirEntryType;

        let fixture = OfficeFixture::genesis("post-ref-metadata-root");
        let quinn_key_id = fixture.admit(
            "quinn",
            Role::Writer,
            vec!["crafted".to_string()],
            IdentityClass::Human,
            None,
        );
        let quinn = Operator { identifier: "quinn".to_string() };
        let state = single_mode_state(fixture.root.clone());

        let metadata = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        let mut metadata_object = LooseObjectBuilder::build_tree(&metadata);
        metadata_object.store().unwrap();
        let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root_tree.add_child(TreeItem::new(
            FOLDER_NAME_FORKLIFT_ROOT.to_string(),
            metadata_object.hash,
            DirEntryType::Tree,
        ));
        let crafted =
            store_signed_parcel_over(&quinn, &quinn_key_id, Vec::new(), "crafted", &root_tree);

        let response = post_ref_update(
            State(Arc::new(state)),
            as_operator("quinn"),
            Path(ref_update_params("crafted")),
            Json(RefUpdateRequest { old_head: None, new_head: crafted.clone(), tombstone: None }),
        )
        .await
        .into_response();

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = body_text(response).await;
        assert!(body.contains(r#"holds \".forklift\""#), "{}", body);
        assert_eq!(forklift_core::util::pallet_utils::get_pallet_head("crafted").unwrap(), None);
        let _ = crafted;
    }

    /// Store an unsigned parcel over an empty tree and return its hash: a pallet head whose history
    /// is complete, for a test that needs only some head.
    fn store_bare_parcel(description: &str) -> String {
        use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
        use forklift_core::enums::dir_entry_type::DirEntryType;
        use forklift_core::model::parcel::Parcel;

        let mut root_object = LooseObjectBuilder::build_tree(&TreeItem::new(
            String::new(),
            String::new(),
            DirEntryType::Tree,
        ));
        root_object.store().unwrap();

        let mut parcel_object = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: root_object.hash,
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some(description.to_string()),
        });
        parcel_object.store().unwrap();
        parcel_object.hash
    }

    /// Restores `FORKLIFT_KEYS_DIR` when the test's scope ends, including on panic.
    /// A falsifier that does its job *fails*, and a straight-line restore placed after
    /// the assertion never runs on the one path that matters — leaving the process-global
    /// key directory pointing at a scratch root that is about to be deleted, for every
    /// later test in this binary. `OfficeFixture` carries the same guard for the same
    /// reason; this test cannot use the fixture because it must run with the office
    /// *not* lifted.
    struct KeysDirRestore(Option<String>);

    impl Drop for KeysDirRestore {
        fn drop(&mut self) {
            match self.0.take() {
                Some(previous) => std::env::set_var("FORKLIFT_KEYS_DIR", previous),
                None => std::env::remove_var("FORKLIFT_KEYS_DIR"),
            }
        }
    }

    /// Clears the armed seam when the test's scope ends — including on panic, so a
    /// timed-out or failed rendezvous cannot leave a live arm for the next test in
    /// this binary to consume silently.
    struct OfficeLookupSeamGuard;

    impl Drop for OfficeLookupSeamGuard {
        fn drop(&mut self) {
            *OFFICE_LOOKUP_TEST_SEAM.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    /// Arm the move gate's checkpoint for one identifier, returning a disarm
    /// guard plus the "reached" receiver and "proceed" sender the test drives the
    /// rendezvous with. Keyed by identifier so an unrelated concurrent lookup cannot
    /// consume the arm — but the key is only sound while no other test pushes as the
    /// same operator, so seam tests use an identifier of their own.
    fn arm_office_lookup_checkpoint(
        identifier: &str,
    ) -> (OfficeLookupSeamGuard, std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (reached_tx, reached_rx) = std::sync::mpsc::channel();
        let (gate_tx, gate_rx) = std::sync::mpsc::channel();

        *OFFICE_LOOKUP_TEST_SEAM.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((identifier.to_string(), reached_tx, gate_rx));

        (OfficeLookupSeamGuard, reached_rx, gate_tx)
    }

    /// Falsifier: a push whose grant is revoked while it is audited is refused, as a request
    /// arriving after the revocation would be, rather than committed on the office it read.
    ///
    /// Not a wall-clock race: the revocation is driven into the checkpoint the move gate reaches
    /// right after fixing its authorization answer, a real admin-signed office parcel moving the
    /// office ref while quinn's push holds a decision that still grants her "main". Her write then
    /// finds the office moved, and the update decides again against the office that stands now,
    /// in which she is a reader.
    ///
    /// A fake, never-uploaded `new_head` (the trick several sibling tests use to stop short of the
    /// deep audit) can't stand in here: it fails on object presence before authorization would ever
    /// matter, so a wrong implementation would be refused too. This needs a push that can really
    /// commit if authorization wrongly lets it through — hence a real, signed, uploaded parcel.
    // Reverts: answer the write's `OfficeMoved` without deciding again → the office-moved 409;
    // the final write passes `OfficePrecondition::NotConsumed` → 200 on a revoked grant.
    //
    // Multi-threaded runtime, not the default current-thread one: the test body below blocks its
    // own thread synchronously on `reached.recv_timeout` while `push` (spawned, not awaited yet)
    // needs an executor thread free to poll it — on a current-thread runtime the test's own
    // blocking wait would starve the only thread able to make `push` progress at all, and the
    // checkpoint would never fire.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_grant_revoked_while_its_push_is_audited_is_refused_on_the_new_office() {
        let fixture = OfficeFixture::genesis("post-ref-revoke-race");
        let quinn_key_id = fixture.admit(
            "quinn-seam",
            Role::Writer,
            vec!["main".to_string()],
            IdentityClass::Human,
            None,
        );
        let quinn = Operator { identifier: "quinn-seam".to_string() };
        let new_head = store_signed_parcel(&quinn, &quinn_key_id, Vec::new(), "quinn-seam's push");

        let state = Arc::new(single_mode_state(fixture.root.clone()));

        let (_seam, reached, gate) = arm_office_lookup_checkpoint("quinn-seam");

        let params = ref_update_params("main");
        let body = RefUpdateRequest { old_head: None, new_head, tombstone: None };
        let push = tokio::spawn(post_ref_update(
            State(Arc::clone(&state)),
            as_operator("quinn-seam"),
            Path(params),
            Json(body),
        ));

        reached
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the move gate must reach its test checkpoint");

        let mut office_state = office_utils::read_office_state().unwrap();
        office_state
            .users
            .iter_mut()
            .find(|user| user.identifier == "quinn-seam")
            .expect("quinn-seam must be enrolled")
            .role = Role::Reader;
        office_utils::stack_office_parcel(
            &office_state,
            &fixture.admin,
            "revoke quinn".to_string(),
            &fixture.admin_key_id,
            forklift_core::util::pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME)
                .unwrap()
                .as_deref(),
            &RefPreconditions::NONE,
        )
        .unwrap();

        gate.send(()).expect("the push's checkpoint must still be waiting on the gate");
        let response = push.await.unwrap().into_response();

        assert_eq!(
            forklift_core::util::pallet_utils::get_pallet_head("main").unwrap(),
            None,
            "a revoked grant must not move the pallet"
        );
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = body_text(response).await;
        assert!(
            body.contains("\\\"quinn-seam\\\" (reader) may not move pallet \\\"main\\\"."),
            "{}",
            body
        );
        assert_eq!(
            ref_update_attempts(&fixture.root, "main"),
            2,
            "the refusal comes from deciding again against the new office"
        );
    }

    /// Falsifier 2 (reverted → red): the office-head `Option` this fix reads once has
    /// two arms, and the `None` arm — trust established, office not yet lifted, the
    /// ordinary bootstrap window reached on every enrollment — must still let that
    /// first office lift commit. C9's own prose names the wrong implementation this
    /// guards against: naming only the hash-taking accessor leaves nothing to call in
    /// the `None` case, tempting an unwrap that panics right where the bootstrap
    /// window is not an error at all.
    ///
    /// This is the "must still commit" half of the over-tightened direction: nothing
    /// races here (there is no concurrent writer), so a naive implementation cannot
    /// blame a stale read — the only way to make this push fail is to get the `None`
    /// arm itself wrong, which is exactly the mistake this test is built to catch.
    // `KEYS_ENV_LOCK` is deliberately held across the request under test: it serialises
    // mutation of the process-global `FORKLIFT_KEYS_DIR`, so dropping it before the await
    // would let a concurrent test in this binary swap the key directory mid-request. The
    // guard protects an env var, never an async resource, so it cannot deadlock the runtime.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn the_bootstrap_window_office_lift_still_commits() {
        let root = scratch_dir("post-ref-bootstrap-lift");
        let _scope = StorageRootScope::enter(&root);
        let _keys_lock = KEYS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let keys_dir = root.join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();
        // Declared after `keys_lock`, so it restores while the lock is still held.
        let _keys_restore = KeysDirRestore(std::env::var("FORKLIFT_KEYS_DIR").ok());
        std::env::set_var("FORKLIFT_KEYS_DIR", &keys_dir);

        warehouse_utils::prepare_warehouse(warehouse_utils::PrepareMode::Full).unwrap();

        let admin = Operator { identifier: "alice".to_string() };
        let (key_id, public_key) =
            forklift_core::util::sign_utils::generate_keypair(&admin.identifier).unwrap();
        let pop = office_utils::sign_key_pop(&key_id, &public_key, &admin.identifier).unwrap();
        let root_key =
            office_utils::endorse_key(&public_key, &admin.identifier, &key_id, &pop, 1_700_000_000)
                .unwrap();

        // Trust is established; the office pallet itself has never been lifted —
        // `get_meta_pallet_head(OFFICE_PALLET_NAME)` is `None` here, the bootstrap
        // window this test targets. `build_and_sign_office_parcel` builds the same
        // tree shape a real `office enroll` produces, stored and signed, without
        // `stack_office_genesis`'s side effect of also advancing the ref — this test
        // must drive that move itself, through `post_ref_update`, to exercise its own
        // handling of the bootstrap window. The anchor names this parcel as its
        // genesis (built first, exactly as `OfficeFixture::build` orders it), or the
        // office-chain audit refuses a chain that does not descend from it.
        let genesis_state = OfficeState {
            users: vec![UserRecord {
                identifier: admin.identifier.clone(),
                enrolled_at: 1_700_000_000,
                role: Role::Admin,
                pallets: Vec::new(),
                identity_root: key_id.clone(),
                class: IdentityClass::Human,
                supervisor: None,
            }],
            keys: vec![root_key],
        };
        let genesis_hash = office_utils::build_and_sign_office_parcel(
            &genesis_state,
            &admin,
            "genesis".to_string(),
            &key_id,
            Vec::new(),
        )
        .unwrap();

        plant_trust_anchor(&TrustAnchor {
            genesis: genesis_hash.clone(),
            enabled_at: 1_700_000_000,
            boundary: Vec::new(),
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();

        let state = Arc::new(single_mode_state(root.clone()));

        let params = ref_update_params("@office");
        let body = RefUpdateRequest { old_head: None, new_head: genesis_hash, tombstone: None };

        let response =
            post_ref_update(State(state), as_operator("alice"), Path(params), Json(body)).await;

        assert_eq!(
            response.into_response().status(),
            StatusCode::OK,
            "the first office lift, in the ordinary bootstrap window, must commit"
        );

        drop(_scope);
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        // `_keys_lock` is NOT dropped here. It must outlive `_keys_restore`, which runs at
        // scope end — releasing the lock first would let another test acquire it and set
        // its own FORKLIFT_KEYS_DIR, only for this test's restore to clobber it mid-run.
        // Declaration order (lock, then restore) gives the reverse drop order that is
        // correct on both the passing and the panicking path.
    }

    /// Clears one armed write seam when the test's scope ends, including on panic, so a failed
    /// test cannot leave a live arm behind.
    struct WriteSeamGuard((PathBuf, String));

    impl Drop for WriteSeamGuard {
        fn drop(&mut self) {
            REF_WRITE_TEST_SEAMS.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    /// Arm the write seam for `name` in the warehouse at `root` with `run`, which every checkpoint
    /// for that pair runs until the returned guard drops.
    fn arm_write_seam(
        root: &std::path::Path,
        name: &str,
        run: impl FnMut() + Send + 'static,
    ) -> WriteSeamGuard {
        let key = (root.join(FOLDER_NAME_FORKLIFT_ROOT), name.to_string());
        REF_WRITE_TEST_SEAMS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone(), Box::new(run));

        WriteSeamGuard(key)
    }

    /// Arm the write seam for `name` in the warehouse at `root` to park its first checkpoint until
    /// the returned sender sends (or drops), signalling the returned receiver when it parks. Later
    /// checkpoints run through.
    fn park_first_write(
        root: &std::path::Path,
        name: &str,
    ) -> (WriteSeamGuard, std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (reached_tx, reached_rx) = std::sync::mpsc::channel();
        let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
        let mut parked = false;

        let guard = arm_write_seam(root, name, move || {
            if !std::mem::replace(&mut parked, true) {
                let _ = reached_tx.send(());
                let _ = gate_rx.recv_timeout(std::time::Duration::from_secs(30));
            }
        });

        (guard, reached_rx, gate_tx)
    }

    /// How many times ref updates to `name` in the warehouse at `root` decided.
    fn ref_update_attempts(root: &std::path::Path, name: &str) -> u32 {
        let key = (root.join(FOLDER_NAME_FORKLIFT_ROOT), name.to_string());

        REF_UPDATE_ATTEMPTS_TEST_COUNT
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .copied()
            .unwrap_or(0)
    }

    async fn body_text(response: Response) -> String {
        String::from_utf8(
            axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap()
    }

    // Reverts: the final write passes `OfficePrecondition::NotConsumed` → the push lands on the
    // first attempt, judged against an office that no longer stands; the attempt bound raised to
    // four → four attempts.
    #[tokio::test]
    async fn a_push_whose_office_moves_after_every_audit_is_refused_after_three_attempts() {
        let fixture = OfficeFixture::genesis("post-ref-office-moved");
        let quinn_key_id = fixture.admit(
            "quinn",
            Role::Writer,
            vec!["office-moved".to_string()],
            IdentityClass::Human,
            None,
        );
        let quinn = Operator { identifier: "quinn".to_string() };
        let new_head = store_signed_parcel(&quinn, &quinn_key_id, Vec::new(), "quinn's push");
        let state = Arc::new(single_mode_state(fixture.root.clone()));

        // A local bay of this warehouse stacks a real office parcel between every audit and its
        // write, so each decision reads an office that verifies and is gone by the write.
        let admin = fixture.admin.clone();
        let admin_key_id = fixture.admin_key_id.clone();
        let _seam = arm_write_seam(&fixture.root, "office-moved", move || {
            let office_state = office_utils::read_office_state().unwrap();
            office_utils::stack_office_parcel(
                &office_state,
                &admin,
                "a bay moves the office".to_string(),
                &admin_key_id,
                forklift_core::util::pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME)
                    .unwrap()
                    .as_deref(),
                &RefPreconditions::NONE,
            )
            .unwrap();
        });

        let response = post_ref_update(
            State(state),
            as_operator("quinn"),
            Path(ref_update_params("office-moved")),
            Json(RefUpdateRequest { old_head: None, new_head, tombstone: None }),
        )
        .await
        .into_response();

        assert_eq!(
            forklift_core::util::pallet_utils::get_pallet_head("office-moved").unwrap(),
            None,
            "the pallet must be unchanged"
        );
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let moved = forklift_core::util::pallet_utils::get_meta_pallet_head(OFFICE_PALLET_NAME)
            .unwrap()
            .unwrap();
        let body = body_text(response).await;
        assert!(
            body.contains(&format!(
                "The office pallet moved during the audit: its head is now {}.",
                moved
            )),
            "{}",
            body
        );
        assert_eq!(ref_update_attempts(&fixture.root, "office-moved"), 3);
    }

    // Revert: the final write passes `AnchorPrecondition::NotConsumed` → the push lands, judged
    // against an anchor that no longer stands.
    #[tokio::test]
    async fn a_push_whose_anchor_changes_after_every_audit_is_refused_after_three_attempts() {
        let fixture = OfficeFixture::genesis("post-ref-anchor-moved");
        let quinn_key_id = fixture.admit(
            "quinn",
            Role::Writer,
            vec!["anchor-moved".to_string()],
            IdentityClass::Human,
            None,
        );
        let quinn = Operator { identifier: "quinn".to_string() };
        let new_head = store_signed_parcel(&quinn, &quinn_key_id, Vec::new(), "quinn's push");
        let state = Arc::new(single_mode_state(fixture.root.clone()));

        // The anchor's bytes change between every audit and its write.
        let trust = fixture.root.join(FOLDER_NAME_FORKLIFT_ROOT).join("trust");
        let _seam = arm_write_seam(&fixture.root, "anchor-moved", move || {
            let mut bytes = std::fs::read(&trust).unwrap();
            bytes.extend_from_slice(b"# changed\n");
            std::fs::write(&trust, bytes).unwrap();
        });

        let response = post_ref_update(
            State(state),
            as_operator("quinn"),
            Path(ref_update_params("anchor-moved")),
            Json(RefUpdateRequest { old_head: None, new_head, tombstone: None }),
        )
        .await
        .into_response();

        assert_eq!(
            forklift_core::util::pallet_utils::get_pallet_head("anchor-moved").unwrap(),
            None,
            "the pallet must be unchanged"
        );
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = body_text(response).await;
        assert!(
            body.contains(
                "The trust anchor changed during the audit; re-read the warehouse and retry."
            ),
            "{}",
            body
        );
        assert_eq!(ref_update_attempts(&fixture.root, "anchor-moved"), 3);
    }

    /// A ref update to `name` from an unborn head, by an open principal, as a spawned task.
    fn spawn_open_push(
        state: &Arc<AppState>,
        name: &str,
        new_head: String,
    ) -> tokio::task::JoinHandle<Response> {
        tokio::spawn(post_ref_update(
            State(Arc::clone(state)),
            Extension(Principal::Open),
            Path(ref_update_params(name)),
            Json(RefUpdateRequest { old_head: None, new_head, tombstone: None }),
        ))
    }

    // Revert: a mutex shared by every ref update around post_ref_update's blocking closure → the
    // second push waits behind the parked one and the bounded wait runs out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_parked_push_does_not_hold_up_a_push_to_another_pallet() {
        let (root, _scope) = trust_warehouse("post-ref-parked-other-pallet");
        let parked_head = store_bare_parcel("parked");
        let free_head = store_bare_parcel("free");
        let state = Arc::new(single_mode_state(root.clone()));

        let (_seam, reached, gate) = park_first_write(&root, "parked");
        let parked = spawn_open_push(&state, "parked", parked_head.clone());
        reached
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the first push must park at its write");

        let free = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            spawn_open_push(&state, "free", free_head.clone()),
        )
        .await
        .expect("a push to another pallet must not wait for the parked one")
        .unwrap();
        assert_eq!(free.status(), StatusCode::OK);

        gate.send(()).unwrap();
        assert_eq!(parked.await.unwrap().status(), StatusCode::OK);
        assert_eq!(
            forklift_core::util::pallet_utils::get_pallet_head("parked").unwrap(),
            Some(parked_head)
        );
        assert_eq!(
            forklift_core::util::pallet_utils::get_pallet_head("free").unwrap(),
            Some(free_head)
        );
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A ref write whose client hangs up while it is under way still discharges the apply it owed
    /// once it lands, so content is served again without waiting for another write. Its Heavy
    /// permit stays taken until that work ends, not until the request is dropped.
    ///
    /// Reverts: settle the write in the request's own future → the dropped request never applies,
    /// and the apply stays owed → red. Keep the permit in the request's future rather than in the
    /// spawned task → the hang-up frees it while the write is parked → red.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_write_whose_client_hangs_up_still_discharges_its_apply() {
        let (root, _scope) = trust_warehouse("post-ref-hung-up");
        let head = store_bare_parcel("hung-up");
        let heavy = Arc::new(tokio::sync::Semaphore::new(1));
        let state = heavy_capped_state(root.clone(), &heavy, HEAVY_WAIT);
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();

        let (_seam, reached, gate) = park_first_write(&root, "hung-up");
        let push = spawn_open_push(&state, "hung-up", head.clone());
        reached
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the push must park at its write");
        push.abort();
        assert!(push.await.unwrap_err().is_cancelled());
        assert_eq!(
            heavy.available_permits(),
            0,
            "the hung-up write keeps its permit while it runs"
        );
        gate.send(()).unwrap();

        let mut open = false;
        for _ in 0..250 {
            if forklift_core::util::pallet_utils::get_pallet_head("hung-up").unwrap().is_some()
                && !handle.applies_closed()
                && heavy.available_permits() == 1
            {
                open = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(open, "the write landed, its apply was discharged, and its permit came back");

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A round reports no apply owed for an owe only a ref write still in flight holds: that
    /// write's own apply discharges it, so the run does not poll for it.
    ///
    /// Revert: report the round's apply owed while any owe is open → red.
    #[tokio::test]
    async fn a_round_owes_no_apply_a_write_in_flight_owes() {
        let root = scratch_dir("round-in-flight");
        mark_warehouse(&root);
        let state =
            Arc::new(base_state(ServeMode::Single(Arc::new(WarehouseHandle::new(root.clone())))));
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();
        handle.redacting.store(true, Ordering::SeqCst);

        let writing = handle.owe_apply();
        assert!(!redaction_round(&state, &handle).await.apply, "the write in flight owes it");
        assert!(handle.applies_closed(), "and it is not discharged");

        drop((writing, handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A round rebuilds the bundle a write's apply called for even when another round follows, as a
    /// steady stream of writes makes one follow every round; it carries the rebuild on to the next
    /// round only when that round drains or applies first: a write applied a redaction while it
    /// ran, its deletion is owed with another round asked for, or an apply is owed.
    ///
    /// A refused write that settles an owed apply asks for the run a carried rebuild needs.
    ///
    /// Revert: leave the rebuild to the next round whenever one follows → the first round does not
    /// rebuild → red. Ignore a write's apply, an owed deletion or an owed apply → that case
    /// rebuilds → red. Drop the call on deferring → it is not carried on → red. Carry a carried
    /// rebuild on again → red. A refused write ignoring the carried rebuild → no run → red. Carry
    /// only an apply's rebuild → the held-back one is not carried → red.
    #[tokio::test]
    async fn a_round_rebuilds_the_bundle_unless_a_write_applied_meanwhile() {
        let root = scratch_dir("round-rebuild");
        mark_warehouse(&root);
        let mut state = base_state(ServeMode::Single(Arc::new(WarehouseHandle::new(root.clone()))));
        state.rebuild_after_lifts = Some(1000);
        let state = Arc::new(state);
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();
        handle.redacting.store(true, Ordering::SeqCst);
        handle.bundling.store(true, Ordering::SeqCst);

        // A write applied before the round and another asked for a run: the round rebuilds. The
        // rebuild marked running is asked again, so the round's ask shows as `rebuild_again`.
        handle.rebuild_after_drain.store(true, Ordering::SeqCst);
        handle.redact_again.store(true, Ordering::SeqCst);
        redaction_round(&state, &handle).await;
        assert!(handle.rebuild_again.swap(false, Ordering::SeqCst), "the round rebuilds");
        assert!(!handle.rebuild_after_drain.load(Ordering::SeqCst), "and settles the write's call");

        // A write applied while the round ran: its rebuild is the next round's.
        handle.rebuild_after_drain.store(true, Ordering::SeqCst);
        finish_round(&state, &handle, true, false, false);
        assert!(!handle.rebuild_again.load(Ordering::SeqCst), "the next round rebuilds");
        assert!(handle.rebuild_after_drain.load(Ordering::SeqCst), "and is still called for");

        // The round applied, its deletion is owed and another round follows at once: that round
        // drains first. A rebuild already carried on to the round is not carried again.
        handle.rebuild_after_drain.store(false, Ordering::SeqCst);
        finish_round(&state, &handle, true, false, true);
        assert!(!handle.rebuild_again.load(Ordering::SeqCst), "the drain goes first");
        assert!(
            handle.rebuild_after_drain.swap(false, Ordering::SeqCst),
            "and the rebuild is carried on"
        );
        finish_round(&state, &handle, false, true, true);
        assert!(
            handle.rebuild_again.swap(false, Ordering::SeqCst),
            "a carried rebuild is not put off again"
        );

        // An apply is owed: no bundle is served until one settles it.
        handle.rebuild_after_drain.store(false, Ordering::SeqCst);
        handle.redact_again.store(false, Ordering::SeqCst);
        let owe = handle.owe_apply();
        drop(owe);
        finish_round(&state, &handle, true, false, false);
        assert!(!handle.rebuild_again.load(Ordering::SeqCst), "the apply goes first");
        assert!(handle.rebuild_after_drain.load(Ordering::SeqCst), "and the rebuild is carried on");
        assert!(!handle.redact_again.load(Ordering::SeqCst), "for the run settling the apply");

        // So is one the drain held back, with nothing applied.
        handle.rebuild_after_drain.store(false, Ordering::SeqCst);
        handle.rebuild_again.store(true, Ordering::SeqCst);
        finish_round(&state, &handle, false, false, false);
        assert!(
            handle.rebuild_after_drain.load(Ordering::SeqCst),
            "a held-back rebuild is carried on"
        );
        handle.rebuild_again.store(false, Ordering::SeqCst);

        // A refused write that settles the apply without applying anything asks for that run.
        handle.redacting.store(true, Ordering::SeqCst);
        handle.redactions_asked.store(0, Ordering::SeqCst);
        after_failed_ref_write(&state, Arc::clone(&handle), true).await;
        assert!(!handle.apply_owed(), "the write settles the apply");
        assert_eq!(handle.redactions_asked.load(Ordering::SeqCst), 1, "and asks for the run");

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A ref write refused or answered as done asks for a redaction run only when it reached its
    /// write and the apply it carries out fails: one with nothing owed, with only another write's
    /// owe in flight, or refused before its write while an apply stays owed, never wakes a run
    /// waiting out a retry.
    ///
    /// Revert: ask for a run whenever an owe is open → the refusal beside a write in flight asks →
    /// red. Ignore whether the request reached its write → the early refusal asks → red. Ask for
    /// none after a failed apply → nothing retries it → red.
    #[tokio::test]
    async fn a_refused_write_asks_for_a_run_only_when_its_apply_fails() {
        let root = scratch_dir("refused-write");
        mark_warehouse(&root);
        let state =
            Arc::new(base_state(ServeMode::Single(Arc::new(WarehouseHandle::new(root.clone())))));
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();
        handle.redacting.store(true, Ordering::SeqCst);

        after_failed_ref_write(&state, Arc::clone(&handle), true).await;
        let writing = handle.owe_apply();
        after_failed_ref_write(&state, Arc::clone(&handle), true).await;
        assert_eq!(handle.redactions_asked.load(Ordering::SeqCst), 0, "nothing for a run to apply");
        drop(writing);

        // A record this build cannot read fails every apply, so one stays owed.
        std::fs::write(
            root.join(FOLDER_NAME_FORKLIFT_ROOT).join("redactions-applied"),
            b"/forklift-redactions-applied 2\n",
        )
        .unwrap();
        after_failed_ref_write(&state, Arc::clone(&handle), false).await;
        assert_eq!(
            handle.redactions_asked.load(Ordering::SeqCst),
            0,
            "a request refused before its write"
        );
        after_failed_ref_write(&state, Arc::clone(&handle), true).await;
        assert_eq!(
            handle.redactions_asked.load(Ordering::SeqCst),
            1,
            "the failed apply is the run's"
        );
        assert!(handle.applies_closed());

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A content request refused for what it asks is refused at once, owed apply or not: only a
    /// request that would be answered with content waits for one.
    ///
    /// Revert: wait for the applies before the request is checked → it waits out the bound and is
    /// answered `503` → red.
    #[tokio::test]
    async fn a_malformed_content_request_is_refused_without_waiting_for_an_apply() {
        let root = scratch_dir("malformed-wait");
        mark_warehouse(&root);
        let state =
            Arc::new(base_state(ServeMode::Single(Arc::new(WarehouseHandle::new(root.clone())))));
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();
        drop(handle.owe_apply());

        let mut params = PathParams::new();
        params.insert("hash".to_string(), "not-a-hash".to_string());
        let answer = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            get_object(State(Arc::clone(&state)), Path(params)),
        )
        .await
        .expect("refused at once");
        assert_eq!(answer.status(), StatusCode::UNPROCESSABLE_ENTITY);

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    // Revert: one mutex around both post_ref_update's and put_trust's blocking closures → the trust
    // PUT waits behind the parked push and the bounded wait runs out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_parked_push_does_not_hold_up_trust_establishment() {
        let (root, _scope) = trust_warehouse("post-ref-parked-trust");
        let parked_head = store_bare_parcel("parked");
        let state = Arc::new(single_mode_state(root.clone()));

        let (_seam, reached, gate) = park_first_write(&root, "parked");
        let parked = spawn_open_push(&state, "parked", parked_head);
        reached
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the push must park at its write");

        let trust = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            put_trust(
                State(Arc::clone(&state)),
                Extension(Principal::Open),
                Path(PathParams::new()),
                Json(first_anchor(Vec::new())),
            ),
        )
        .await
        .expect("trust establishment must not wait for the parked push")
        .into_response();
        assert_eq!(trust.status(), StatusCode::CREATED);

        gate.send(()).unwrap();
        parked.await.unwrap();
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    // Reverts: the final write expects the pallet's current head instead of the request's old head
    // → the loser overwrites the winner (200); the loop also deciding again on `Moved` → a second
    // attempt for the loser.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_loser_of_two_pushes_from_one_head_is_refused_after_one_attempt() {
        let (root, _scope) = trust_warehouse("post-ref-same-pallet");
        let loser_head = store_bare_parcel("loser");
        let winner_head = store_bare_parcel("winner");
        let state = Arc::new(single_mode_state(root.clone()));

        let (_seam, reached, gate) = park_first_write(&root, "contested");
        let loser = spawn_open_push(&state, "contested", loser_head);
        reached
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the loser must park at its write");

        let winner = spawn_open_push(&state, "contested", winner_head.clone()).await.unwrap();
        assert_eq!(winner.status(), StatusCode::OK);

        gate.send(()).unwrap();
        let loser = loser.await.unwrap();

        assert_eq!(
            forklift_core::util::pallet_utils::get_pallet_head("contested").unwrap(),
            Some(winner_head.clone()),
            "the winner's head must stand"
        );
        assert_eq!(loser.status(), StatusCode::CONFLICT);
        let body = body_text(loser).await;
        assert!(body.contains(&winner_head), "the refusal names the head that won: {}", body);
        assert_eq!(ref_update_attempts(&root, "contested"), 2, "one attempt each");
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A first anchor for an empty warehouse, adopting nothing.
    fn first_anchor(boundary: Vec<String>) -> TrustAnchorDto {
        TrustAnchorDto {
            genesis: "0".repeat(64),
            enabled_at: 1,
            boundary,
            prior_genesis: None,
            adopts: None,
        }
    }

    /// A parcel on `parent`, so a head on it descends from `parent`.
    fn store_child_parcel(parent: &str, description: &str) -> String {
        use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
        use forklift_core::enums::dir_entry_type::DirEntryType;
        use forklift_core::model::parcel::Parcel;

        let mut root_object = LooseObjectBuilder::build_tree(&TreeItem::new(
            String::new(),
            String::new(),
            DirEntryType::Tree,
        ));
        root_object.store().unwrap();

        let mut parcel_object = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: root_object.hash,
            parents: vec![parent.to_string()],
            actions: Vec::new(),
            description: Some(description.to_string()),
        });
        parcel_object.store().unwrap();
        parcel_object.hash
    }

    #[cfg(unix)]
    mod opening;
    mod replaced_folder;

    /// Deleting a pallet over the protocol, the tombstone it leaves, and what that tombstone
    /// changes for the handshake, holds and a re-creation.
    mod pallet_delete {
        use super::*;
        use forklift_core::util::tombstone_utils;

        /// A served root (marked as `serving` marks it) whose bay stands on "main", with pallet
        /// "side" at a head of its own; returns that head.
        fn served_with_side(name: &str) -> (PathBuf, StorageRootScope, String) {
            let (root, scope) = trust_warehouse(name);
            let main = store_bare_parcel("main");
            let side = store_bare_parcel("side");
            pallet_utils::update_pallet_head("main", None, &main, &RefPreconditions::NONE).unwrap();
            pallet_utils::update_pallet_head("side", None, &side, &RefPreconditions::NONE).unwrap();
            pallet_utils::write_position(&pallet_utils::BayPosition::new("main", Some(main)))
                .unwrap();
            assert!(tombstone_utils::mark_served(false).unwrap());

            (root, scope, side)
        }

        async fn delete(root: &std::path::Path, name: &str, old_head: &str) -> Response {
            delete_ref(
                State(Arc::new(single_mode_state(root.to_path_buf()))),
                Extension(Principal::Open),
                Path(ref_update_params(name)),
                Query(RefDeleteRequest { old_head: old_head.to_string() }),
            )
            .await
            .into_response()
        }

        async fn create(
            root: &std::path::Path,
            name: &str,
            new_head: &str,
            tombstone: Option<&str>,
        ) -> Response {
            post_ref_update(
                State(Arc::new(single_mode_state(root.to_path_buf()))),
                Extension(Principal::Open),
                Path(ref_update_params(name)),
                Json(RefUpdateRequest {
                    old_head: None,
                    new_head: new_head.to_string(),
                    tombstone: tombstone.map(str::to_string),
                }),
            )
            .await
            .into_response()
        }

        /// Revert: drop the `mark_served` call from `serving` → the served root carries no mark →
        /// red.
        #[test]
        fn serving_a_root_marks_it_served() {
            let root = scratch_dir("serving-marks");
            mark_warehouse(&root);

            drop(WarehouseHandle::serving(root.clone(), false).expect("a full root is served"));

            let _scope = StorageRootScope::enter(&root);
            assert!(tombstone_utils::is_served().unwrap(), "a served root carries the mark");
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// Revert: read an absent served mark as never served → the gate serves the root and
        /// writes a fresh mark over the tombstones → red. Revert: answer damage as `internal` in
        /// `damage_refusal` → a 500 → red.
        #[tokio::test]
        async fn a_root_whose_mark_was_lost_beside_its_tombstones_is_not_served() {
            let (root, scope, side) = served_with_side("mark-lost");
            assert_eq!(delete(&root, "side", &side).await.status(), StatusCode::OK);
            forklift_core::util::file_utils::remove_file(
                forklift_core::globals::forklift_root().join("served"),
            )
            .unwrap();
            drop(scope);

            let refused =
                WarehouseHandle::serving(root.clone(), false).err().expect("the root is refused");
            assert!(
                matches!(&refused, ServingRefusal::Unreadable(reason) if reason.contains("served mark")),
                "{:?}",
                refused
            );

            let (status, message) = damage_refusal(match refused {
                ServingRefusal::Unreadable(reason) => reason,
                _ => unreachable!(),
            });
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert!(
                forklift_core::error::deframe(&message)
                    .is_some_and(|(code, _, _)| code == "tombstones_damaged"),
                "{}",
                message
            );

            let _scope = StorageRootScope::enter(&root);
            assert!(
                !forklift_core::globals::forklift_root().join("served").exists(),
                "no mark is written over the damage"
            );
            drop(_scope);
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        #[tokio::test]
        async fn a_delete_removes_the_ref_and_the_handshake_lists_its_tombstone() {
            let (root, _scope, side) = served_with_side("delete-lands");

            let response = delete(&root, "side", &side).await;

            assert_eq!(response.status(), StatusCode::OK, "{}", body_text(response).await);
            assert_eq!(pallet_utils::get_pallet_head("side").unwrap(), None);

            let info = get_warehouse(
                State(Arc::new(single_mode_state(root.clone()))),
                Path(PathParams::new()),
            )
            .await
            .into_response();
            let info: WarehouseInfo = serde_json::from_str(&body_text(info).await).unwrap();
            assert_eq!(info.tombstones, Some(BTreeMap::from([("side".to_string(), side)])));
            assert!(!info.pallets.contains_key("side"), "a deleted pallet is not listed");
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// Every damage code a served root can refuse with has a client message and an operator's
        /// remedy, so none reaches a handler's `unreachable!`.
        /// Revert: drop one code's `damage_message` arm → it panics → red.
        #[test]
        fn every_served_damage_code_has_a_client_message_and_a_remedy() {
            for code in forklift_core::error::SERVED_DAMAGE {
                assert!(!super::super::damage_message(*code).is_empty(), "{:?}", code);
                super::super::operator_remedy(*code, "forklift heal");
            }
        }

        /// A damaged tombstone list or served mark is a 503 naming the operator's repair, and the
        /// message names no file of the server's: the client is told which record is damaged, not
        /// where it lives.
        ///
        /// Revert: map the handshake's list read through `internal` → a 500 with no code → red.
        /// Revert: add `Retry-After` to every 503 → the damage answer tells the client to wait →
        /// red. Revert: pass the reader's own message through `damage_message` → every case carries the
        /// server's path → red.
        #[tokio::test]
        async fn a_handshake_over_damaged_tombstones_refuses_with_its_code_and_no_retry() {
            use forklift_core::util::record_utils;
            let (root, _scope, side) = served_with_side("handshake-damaged");
            let list = forklift_core::globals::forklift_root().join("tombstones");
            let mark = forklift_core::globals::forklift_root().join("served");
            let (good_list, good_mark) =
                (std::fs::read(&list).unwrap(), std::fs::read(&mark).unwrap());
            let (first, second) = (format!("{} gone", side), format!("{} gone", "b".repeat(64)));
            let holding = record_utils::to_bytes("tombstones", 3, [first.as_str()]);

            // (what, the list's bytes, the mark's bytes), `None` for an absent file.
            let damages = [
                ("a list not text", Some(b"\xff\xfe not text".to_vec()), Some(good_mark.clone())),
                (
                    "a bad entry",
                    Some(record_utils::to_bytes("tombstones", 3, ["nothash gone"])),
                    Some(good_mark.clone()),
                ),
                (
                    "a duplicate",
                    Some(record_utils::to_bytes(
                        "tombstones",
                        3,
                        [first.as_str(), second.as_str()],
                    )),
                    Some(good_mark.clone()),
                ),
                ("an absent list", None, Some(good_mark.clone())),
                ("a mark not text", Some(good_list.clone()), Some(b"\xff\xfe not text".to_vec())),
                (
                    "a mark with no digest",
                    Some(good_list.clone()),
                    Some(b"/forklift-served 2\n".to_vec()),
                ),
                ("a lost mark beside a tombstone", Some(holding), None),
            ];

            for (what, list_bytes, mark_bytes) in damages {
                for (path, bytes) in [(&list, list_bytes), (&mark, mark_bytes)] {
                    match bytes {
                        Some(bytes) => std::fs::write(path, bytes).unwrap(),
                        None => forklift_core::util::file_utils::remove_file(path).unwrap(),
                    }
                }

                let response = get_warehouse(
                    State(Arc::new(single_mode_state(root.clone()))),
                    Path(PathParams::new()),
                )
                .await
                .into_response();

                assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{}", what);
                assert!(
                    response.headers().get(axum::http::header::RETRY_AFTER).is_none(),
                    "{}: no wait mends it",
                    what
                );
                let body = body_text(response).await;
                assert!(body.contains(r#""code":"tombstones_damaged""#), "{}: {}", what, body);
                assert!(
                    body.contains("forklift-server tombstone repair --root <warehouse>"),
                    "{}: {}",
                    what,
                    body
                );
                let absolute = std::path::absolute(&root).unwrap();
                assert!(
                    !body.contains(&*absolute.to_string_lossy()) && !body.contains(".forklift"),
                    "{}: no server path: {}",
                    what,
                    body
                );
            }
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// A trust file that does not parse, or one missing beside its standing copy, is a 503
        /// trust_damaged with the fixed message, naming no file of the server's. Its operator is
        /// told `forklift heal` exactly where heal restores the trust file from a usable copy (a
        /// served root's office still unborn makes any copy that parses usable).
        /// Revert: drop TrustDamaged from SERVED_DAMAGE → a 500 with no code → red.
        #[tokio::test]
        async fn a_handshake_over_a_damaged_trust_file_refuses_with_its_code() {
            let (root, _scope, _side) = served_with_side("handshake-trust");
            let trust = forklift_core::globals::forklift_root().join("trust");
            let copy = forklift_core::globals::forklift_root().join("trust-copy");
            let usable = office_utils::encode_trust_anchor(&TrustAnchor {
                genesis: "0".repeat(64),
                enabled_at: 0,
                boundary: Vec::new(),
                prior_genesis: None,
                adopts: None,
                replaced: Vec::new(),
            });

            for (what, trust_bytes, copy_bytes, step) in [
                ("garbled", Some(&b"version = 2\ngenesis = \""[..]), None, ""),
                ("missing beside its copy", None, Some(&b"a copy"[..]), ""),
                ("missing beside a usable copy", None, Some(usable.as_bytes()), "forklift heal"),
            ] {
                for (path, bytes) in [(&trust, trust_bytes), (&copy, copy_bytes)] {
                    match bytes {
                        Some(bytes) => std::fs::write(path, bytes).unwrap(),
                        None => {
                            let _ = forklift_core::util::file_utils::remove_file(path);
                        }
                    }
                }

                let response = get_warehouse(
                    State(Arc::new(single_mode_state(root.clone()))),
                    Path(PathParams::new()),
                )
                .await
                .into_response();

                assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{}", what);
                let body = body_text(response).await;
                assert!(body.contains(r#""code":"trust_damaged""#), "{}: {}", what, body);
                assert!(body.contains("The warehouse's trust file, or the copy beside it, is lost or does not read"), "{}: {}", what, body);
                let value: serde_json::Value = serde_json::from_str(&body).unwrap();
                assert_eq!(value["next_step"].as_str().unwrap_or(""), step, "{}: {}", what, body);
                let absolute = std::path::absolute(&root).unwrap();
                assert!(
                    !body.contains(&*absolute.to_string_lossy()) && !body.contains(".forklift"),
                    "{}: no server path: {}",
                    what,
                    body
                );
            }
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// The served root's own position is what a new clone checks out: lost or damaged, the
        /// handshake refuses with its code and names heal, and never the position file's path.
        /// Revert: drop BayPositionDamaged from SERVED_DAMAGE → a 500 with no code → red.
        #[tokio::test]
        async fn a_handshake_over_a_damaged_position_refuses_with_its_code() {
            let (root, _scope, _side) = served_with_side("handshake-position");
            let position = forklift_core::globals::bay_root()
                .join(forklift_core::util::pallet_utils::FILE_NAME_POSITION);
            let bytes = std::fs::read(&position).unwrap();

            for (what, damaged) in
                [("cut", Some(bytes[..bytes.len() / 2].to_vec())), ("missing", None)]
            {
                match damaged {
                    Some(damaged) => std::fs::write(&position, damaged).unwrap(),
                    None => forklift_core::util::file_utils::remove_file(&position).unwrap(),
                }

                let response = get_warehouse(
                    State(Arc::new(single_mode_state(root.clone()))),
                    Path(PathParams::new()),
                )
                .await
                .into_response();

                assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{}", what);
                let body = body_text(response).await;
                assert!(body.contains(r#""code":"bay_position_damaged""#), "{}: {}", what, body);
                assert!(body.contains("forklift heal"), "{}: {}", what, body);
                assert!(!body.contains(".forklift"), "{}: no server path: {}", what, body);
            }
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// Revert: map the moved ref to `pallet_moved` alone → the refusal says "Lower and retry"
        /// → red.
        #[tokio::test]
        async fn a_lift_onto_a_pallet_deleted_here_names_the_deletion_not_a_lower() {
            let (root, _scope, side) = served_with_side("delete-then-lift");
            let on_it = store_child_parcel(&side, "on side");
            assert_eq!(delete(&root, "side", &side).await.status(), StatusCode::OK);

            let response = post_ref_update(
                State(Arc::new(single_mode_state(root.clone()))),
                Extension(Principal::Open),
                Path(ref_update_params("side")),
                Json(RefUpdateRequest {
                    old_head: Some(side.clone()),
                    new_head: on_it,
                    tombstone: None,
                }),
            )
            .await
            .into_response();

            assert_eq!(response.status(), StatusCode::CONFLICT);
            let body = body_text(response).await;
            assert!(
                body.contains("was deleted on this remote") && !body.contains("Lower and retry"),
                "{}",
                body
            );
            assert!(body.contains("tombstone drop --root <warehouse> side"), "{}", body);
            assert!(body.contains(r#""code":"pallet_deleted_on_remote""#), "{}", body);
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// Revert: drop the replay's tombstone check → the retry reads as a moved ref → red.
        #[tokio::test]
        async fn a_retried_delete_that_already_landed_answers_ok_and_another_head_still_conflicts()
        {
            let (root, _scope, side) = served_with_side("delete-replay");
            let main = pallet_utils::get_pallet_head("main").unwrap().unwrap();
            assert_eq!(delete(&root, "side", &side).await.status(), StatusCode::OK);

            let replay = delete(&root, "side", &side).await;
            assert_eq!(replay.status(), StatusCode::OK, "{}", body_text(replay).await);

            let other = delete(&root, "side", &main).await;
            assert_eq!(
                other.status(),
                StatusCode::CONFLICT,
                "a delete at a head the tombstone does not hold is refused"
            );
            assert_eq!(
                tombstone_utils::read_tombstones().unwrap().named,
                BTreeMap::from([("side".to_string(), side)])
            );
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// Revert: drop the meta refusal → `@tags` is removed (or the request fails otherwise) →
        /// red. Revert: drop the default-pallet refusal → "main" is deleted → red.
        #[tokio::test]
        async fn a_delete_refuses_a_meta_pallet_a_moved_ref_and_the_default_pallet() {
            let (root, _scope, side) = served_with_side("delete-refusals");
            let tags = store_bare_parcel("tags");
            pallet_utils::update_meta_pallet_head("tags", None, &tags, &RefPreconditions::NONE)
                .unwrap();
            let main = pallet_utils::get_pallet_head("main").unwrap().unwrap();

            let meta = delete(&root, "@tags", &tags).await;
            assert_eq!(meta.status(), StatusCode::UNPROCESSABLE_ENTITY);

            let moved = delete(&root, "side", &main).await;
            assert_eq!(moved.status(), StatusCode::CONFLICT);
            assert_eq!(
                pallet_utils::get_pallet_head("side").unwrap(),
                Some(side),
                "a moved ref stays"
            );

            let default = delete(&root, "main", &main).await;
            assert_eq!(default.status(), StatusCode::CONFLICT);
            assert!(body_text(default).await.contains("default pallet"));
            assert_eq!(pallet_utils::get_pallet_head("main").unwrap(), Some(main));

            assert_eq!(pallet_utils::get_meta_pallet_head("tags").unwrap(), Some(tags));
            assert!(
                tombstone_utils::read_tombstones().unwrap().is_empty(),
                "no refusal leaves a tombstone"
            );
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// Revert: drop the early refusal and pass no tombstone to the write → the unacknowledged
        /// creation lands → red. Revert: drop only the early refusal → the write refuses it all the
        /// same (the rule lives in the ref core), so this stays green: the early refusal is not
        /// the guard.
        #[tokio::test]
        async fn re_creating_a_deleted_pallet_must_acknowledge_its_tombstone_and_descend_from_it() {
            let (root, _scope, side) = served_with_side("delete-recreate");
            assert_eq!(delete(&root, "side", &side).await.status(), StatusCode::OK);
            let on_it = store_child_parcel(&side, "on side");
            let unrelated = store_bare_parcel("unrelated");

            let unacknowledged = create(&root, "side", &on_it, None).await;
            assert_eq!(unacknowledged.status(), StatusCode::CONFLICT);
            let body = body_text(unacknowledged).await;
            assert!(body.contains("acknowledge the deletion"), "{}", body);
            assert!(
                body.contains(r#""code":"pallet_deleted_on_remote""#),
                "a client branches on the code: {}",
                body
            );

            let unrelated = create(&root, "side", &unrelated, Some(&side)).await;
            assert_eq!(unrelated.status(), StatusCode::CONFLICT);
            assert!(body_text(unrelated).await.contains("does not descend"));
            assert_eq!(pallet_utils::get_pallet_head("side").unwrap(), None);

            let acknowledged = create(&root, "side", &on_it, Some(&side)).await;
            assert_eq!(acknowledged.status(), StatusCode::OK, "{}", body_text(acknowledged).await);
            assert_eq!(pallet_utils::get_pallet_head("side").unwrap(), Some(on_it));
            assert!(
                tombstone_utils::read_tombstones().unwrap().is_empty(),
                "the re-creation clears the tombstone"
            );
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// A re-creation whose history is not all uploaded is refused as missing history (`422`),
        /// before any walk of it.
        ///
        /// Revert: run the early tombstone check before the closure check → the walk fails on the
        /// absent parent → `500` → red.
        #[tokio::test]
        async fn a_re_creation_with_missing_history_is_a_422() {
            let (root, _scope, side) = served_with_side("delete-recreate-missing");
            assert_eq!(delete(&root, "side", &side).await.status(), StatusCode::OK);
            let absent = store_child_parcel(&side, "never uploaded");
            let on_absent = store_child_parcel(&absent, "uploaded");
            let (folder, file) = file_utils::get_path_for_object(&absent).unwrap();
            forklift_core::util::file_utils::remove_file(std::path::Path::new(&folder).join(file))
                .unwrap();

            let response = create(&root, "side", &on_absent, Some(&side)).await;

            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
            // Revert: answer the closure refusal as plain text → no code → a lift cannot tell it
            // apart and never uploads again → red.
            let body = body_text(response).await;
            assert!(
                body.contains(r#""code":"remote_history_incomplete""#),
                "a client branches on the code: {}",
                body
            );
            // Revert: send the read's own error → it names the object's file → red.
            assert!(body.contains(&absent) && !body.contains(".forklift"), "{}", body);

            // What it is not told is logged. Called here, as the handler answers on another thread.
            // Revert: drop the log → the operator never learns which file → red.
            let refusal = audit_utils::verify_parcel_closure_for_write(&on_absent, None)
                .expect_err("its parent is absent");
            let log = root.join("log");
            let logging = log_to(&log);
            let refused = closure_refused(refusal);
            drop(logging);
            assert_eq!(refused.0, StatusCode::UNPROCESSABLE_ENTITY, "{}", refused.1);
            let logged = std::fs::read_to_string(&log).unwrap();
            assert!(logged.contains(".forklift") && logged.contains(&absent[2..]), "{}", logged);
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// Revert: walk nothing for an absent ref in `post_holds` → the deleted head reads as not
        /// held → red.
        #[tokio::test]
        async fn holds_are_answered_from_a_deleted_pallets_tombstone() {
            let (root, _scope, side) = served_with_side("delete-holds");
            assert_eq!(delete(&root, "side", &side).await.status(), StatusCode::OK);

            let response = post_holds(
                State(Arc::new(single_mode_state(root.clone()))),
                Path(ref_update_params("side")),
                Json(HoldsRequest { candidates: vec![side.clone()] }),
            )
            .await
            .into_response();

            let holds: HoldsResponse = serde_json::from_str(&body_text(response).await).unwrap();
            assert_eq!(holds.holds.get(&side), Some(&HoldAnswer::Held));
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }
    }

    /// The push gate on a user pallet's head: a name no client can check out is refused, judged
    /// against the old head or the tombstone this warehouse itself stores.
    mod materializable_heads {
        use super::*;
        use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
        use forklift_core::enums::dir_entry_type::DirEntryType;
        use forklift_core::model::blob::Blob;
        use forklift_core::model::parcel::Parcel;
        use forklift_core::util::tombstone_utils;

        fn file(name: &str, content: &str) -> TreeItem {
            let mut blob =
                LooseObjectBuilder::build_blob(&Blob { content: content.as_bytes().to_vec() });
            blob.store().unwrap();
            TreeItem::new(name.to_string(), blob.hash, DirEntryType::Normal)
        }

        /// A stored tree named `name` holding `children`.
        fn dir(name: &str, children: Vec<TreeItem>) -> TreeItem {
            let mut tree = TreeItem::new(name.to_string(), String::new(), DirEntryType::Tree);
            for child in children {
                tree.add_child(child);
            }
            let mut object = LooseObjectBuilder::build_tree(&tree);
            object.store().unwrap();
            tree.hash = object.hash;
            tree
        }

        /// A stored parcel on `parents` whose root holds `children`.
        fn parcel(parents: &[&str], children: Vec<TreeItem>) -> String {
            let root = dir("", children);
            let mut object = LooseObjectBuilder::build_parcel(&Parcel {
                tree_hash: root.hash,
                parents: parents.iter().map(|parent| parent.to_string()).collect(),
                actions: Vec::new(),
                description: Some("gate".to_string()),
            });
            object.store().unwrap();
            object.hash
        }

        /// A stored office parcel of no users and no keys.
        pub(super) fn office_parcel() -> String {
            let records = vec![dir("keys", Vec::new()), dir("users", Vec::new())];

            parcel(&[], vec![dir(".forklift", vec![dir("tracked", records)])])
        }

        /// A served root whose bay stands on "main".
        fn served(name: &str) -> (PathBuf, StorageRootScope) {
            let (root, scope) = trust_warehouse(name);
            let main = store_bare_parcel("main");
            pallet_utils::update_pallet_head("main", None, &main, &RefPreconditions::NONE).unwrap();
            pallet_utils::write_position(&pallet_utils::BayPosition::new("main", Some(main)))
                .unwrap();
            assert!(tombstone_utils::mark_served(false).unwrap());

            (root, scope)
        }

        /// Plant `head` on user pallet `name` past the gate, as a writer from before it would have.
        fn plant(name: &str, head: &str) {
            pallet_utils::update_pallet_head(name, None, head, &RefPreconditions::NONE).unwrap();
        }

        async fn update(
            root: &std::path::Path,
            name: &str,
            old_head: Option<&str>,
            new_head: &str,
            tombstone: Option<&str>,
        ) -> (StatusCode, String) {
            let response = post_ref_update(
                State(Arc::new(single_mode_state(root.to_path_buf()))),
                Extension(Principal::Open),
                Path(ref_update_params(name)),
                Json(RefUpdateRequest {
                    old_head: old_head.map(str::to_string),
                    new_head: new_head.to_string(),
                    tombstone: tombstone.map(str::to_string),
                }),
            )
            .await
            .into_response();
            let status = response.status();

            (status, body_text(response).await)
        }

        /// Revert: drop the gate → both crafted heads land → red. A clean head beside them lands,
        /// so the refusals are the names', not the fixture's.
        #[tokio::test]
        async fn a_head_holding_the_metadata_folder_at_any_depth_is_refused() {
            let (root, _scope) = served("gate-any-depth");
            let at_root = parcel(&[], vec![dir(".forklift", vec![file("config", "x")])]);
            let below =
                parcel(&[], vec![dir("docs", vec![file("a", "1"), file(".ForkLift", "x")])]);
            let clean = parcel(&[], vec![dir("docs", vec![file("a", "1")])]);

            let (status, body) = update(&root, "side", None, &at_root, None).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{}", body);
            assert!(body.contains(r#"holds \".forklift\""#), "{}", body);

            let (status, body) = update(&root, "side", None, &below, None).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{}", body);
            assert!(
                body.contains(r#"holds \"docs/.ForkLift\""#),
                "the path is named whole: {}",
                body
            );
            assert_eq!(pallet_utils::get_pallet_head("side").unwrap(), None);

            let (status, body) = update(&root, "side", None, &clean, None).await;
            assert_eq!(status, StatusCode::OK, "{}", body);
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// A creation names a wedged parcel as its tombstone when none stands, and builds on it
        /// without changing its tree. Judged against the request's field, nothing would be loaded.
        ///
        /// Revert: take the base from `request.tombstone` → the creation lands → red.
        #[tokio::test]
        async fn a_creation_is_judged_against_the_stored_tombstone_never_the_request() {
            let (root, _scope) = served("gate-free-tombstone");
            let wedged_tree = vec![file(".forklift", "x"), file("a", "1")];
            let wedged = parcel(&[], wedged_tree.clone());
            let on_it = parcel(&[&wedged], wedged_tree);

            let (status, body) = update(&root, "side", None, &on_it, Some(&wedged)).await;

            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{}", body);
            assert!(body.contains(r#"holds \".forklift\""#), "{}", body);
            assert_eq!(pallet_utils::get_pallet_head("side").unwrap(), None);
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// A wedged head deleted here comes back by a restore, whose tree is its stored tombstone's,
        /// so nothing is loaded; the pallet is then repaired like any wedged head.
        ///
        /// Revert: judge a creation against nothing even when a tombstone stands → the restore is
        /// refused → red.
        #[tokio::test]
        async fn a_restore_of_a_wedged_tombstone_head_is_accepted() {
            let (root, _scope) = served("gate-restore");
            let wedged = parcel(&[], vec![file(".forklift", "x")]);
            plant("side", &wedged);
            let deleted = delete_ref(
                State(Arc::new(single_mode_state(root.clone()))),
                Extension(Principal::Open),
                Path(ref_update_params("side")),
                Query(RefDeleteRequest { old_head: wedged.clone() }),
            )
            .await
            .into_response();
            assert_eq!(deleted.status(), StatusCode::OK);

            let (status, body) = update(&root, "side", None, &wedged, Some(&wedged)).await;

            assert_eq!(status, StatusCode::OK, "{}", body);
            assert_eq!(pallet_utils::get_pallet_head("side").unwrap(), Some(wedged));
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// A pallet planted with a bad name in `d`: an edit in `d` is refused until a repair removes
        /// it, and an edit in `e` passes.
        ///
        /// Revert: skip a name the base already held → the edit in `d` lands → red. Revert: load
        /// every subtree whatever the base → the edit in `e` is refused → red.
        #[tokio::test]
        async fn an_edit_beside_an_old_bad_name_is_refused_and_one_elsewhere_passes() {
            let (root, _scope) = served("gate-old-name");
            let e = dir("e", vec![file("g", "1")]);
            let wedged = parcel(
                &[],
                vec![dir("d", vec![file(".forklift", "x"), file("f", "1")]), e.clone()],
            );
            plant("side", &wedged);

            let beside =
                parcel(&[&wedged], vec![dir("d", vec![file(".forklift", "x"), file("f", "2")]), e]);
            let (status, body) = update(&root, "side", Some(&wedged), &beside, None).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{}", body);
            assert!(body.contains(r#"holds \"d/.forklift\""#), "{}", body);

            let elsewhere = parcel(
                &[&wedged],
                vec![
                    dir("d", vec![file(".forklift", "x"), file("f", "1")]),
                    dir("e", vec![file("g", "2")]),
                ],
            );
            let (status, body) = update(&root, "side", Some(&wedged), &elsewhere, None).await;
            assert_eq!(status, StatusCode::OK, "{}", body);
            assert_eq!(pallet_utils::get_pallet_head("side").unwrap(), Some(elsewhere));
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// A merge over a repaired head that takes its older, wedged parent's tree. The closure walk
        /// skips that tree as its parent's; the gate judges it against the old head alone.
        ///
        /// Revert: also skip a tree equal to a parent's → the merge lands → red.
        #[tokio::test]
        async fn a_merge_carrying_an_older_wedged_tree_is_refused() {
            let (root, _scope) = served("gate-merge");
            let wedged_tree = vec![file(".forklift", "x"), file("a", "1")];
            let wedged = parcel(&[], wedged_tree.clone());
            let repaired = parcel(&[&wedged], vec![file("a", "1")]);
            plant("side", &repaired);
            let merge = parcel(&[&repaired, &wedged], wedged_tree);

            let (status, body) = update(&root, "side", Some(&repaired), &merge, None).await;

            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{}", body);
            assert_eq!(pallet_utils::get_pallet_head("side").unwrap(), Some(repaired));
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }

        /// A changed tree copied to a second path: at `a` its unchanged subtree `s` is the base's,
        /// at `b` there is no base, so the bad name inside `s` is new there.
        ///
        /// Revert: remember checked trees by hash alone → `b` is skipped as already checked → the
        /// head lands → red.
        #[tokio::test]
        async fn a_copied_tree_owes_what_its_new_path_never_held() {
            let (root, _scope) = served("gate-copy");
            let s = dir("s", vec![file(".forklift", "x")]);
            let wedged = parcel(&[], vec![dir("a", vec![s.clone(), file("x", "1")])]);
            plant("side", &wedged);
            let copied = parcel(
                &[&wedged],
                vec![dir("a", vec![s.clone(), file("x", "2")]), dir("b", vec![s, file("x", "2")])],
            );

            let (status, body) = update(&root, "side", Some(&wedged), &copied, None).await;

            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{}", body);
            assert!(body.contains(r#"holds \"b/s/.forklift\""#), "{}", body);
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }
    }

    /// A storage-only warehouse entered on this thread, for a test of `PUT /v1/trust`.
    fn trust_warehouse(name: &str) -> (PathBuf, StorageRootScope) {
        let root = scratch_dir(name);
        mark_warehouse(&root);
        let scope = StorageRootScope::enter(&root);

        (root, scope)
    }

    /// A repeated `PUT /v1/trust` of the anchor held writes a copy an install stopped before
    /// writing left missing, and leaves one heal would not write over, answering in place either way.
    // Revert: drop `level_trust_copy` from `put_trust`'s equal-anchor answer → the "missing" copy
    // stays missing. Write the copy unjudged there → the "differ" copy is lost.
    #[tokio::test]
    async fn a_trust_put_retried_levels_its_copy_only_where_heal_would() {
        let differing = office_utils::encode_trust_anchor(
            &TrustAnchorDto { enabled_at: 2, ..first_anchor(Vec::new()) }.to_anchor(),
        )
        .into_bytes();

        // (what, the copy left, whether the retry writes it)
        for (what, left, written) in [
            ("missing", None, true),
            ("differ", Some(differing), false),
            ("newer", Some(b"version = 999\n".to_vec()), false),
        ] {
            let (root, _scope) = trust_warehouse(&format!("put-trust-copy-{}", what));
            let forklift = root.join(".forklift");
            // A server marks its root served before it answers anything.
            assert!(forklift_core::util::tombstone_utils::mark_served(false).unwrap());

            let put = || {
                put_trust(
                    State(Arc::new(single_mode_state(root.clone()))),
                    Extension(Principal::Open),
                    Path(PathParams::new()),
                    Json(first_anchor(Vec::new())),
                )
            };
            assert_eq!(put().await.into_response().status(), StatusCode::CREATED, "{}", what);
            let (trust, copy) = (forklift.join("trust"), forklift.join("trust-copy"));
            let anchor = std::fs::read(&trust).unwrap();
            assert_eq!(
                std::fs::read(&copy).unwrap(),
                anchor,
                "{}: the install writes its copy",
                what
            );

            match &left {
                Some(left) => std::fs::write(&copy, left).unwrap(),
                // The install stopped after its trust write, before its copy write.
                None => forklift_core::util::file_utils::remove_file(&copy).unwrap(),
            }

            assert_eq!(put().await.into_response().status(), StatusCode::OK, "{}", what);
            assert_eq!(std::fs::read(&trust).unwrap(), anchor, "{}: the anchor is unchanged", what);
            assert_eq!(
                std::fs::read(&copy).ok(),
                if written { Some(anchor) } else { left },
                "{}: the copy",
                what
            );
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }
    }

    /// A root served again writes the copy a re-genesis that stopped left behind, with no request
    /// asking, and leaves one heal would not write over. While another holder has the ref lock, the
    /// handle is left idle, so it can be drained or let go, and the copy is written once it is free;
    /// a lock still held at the last try ends the tries, with the root named in the log.
    // Revert: drop the levelling from `start_serving` → the "missing" copy stays missing. Write the
    // copy unjudged there → the "differ" copy is lost. Wait for the lock → the "lock held" root does
    // not settle. Give up on a held lock at once → its copy stays missing. Say nothing after the
    // last try → no line names the root.
    #[tokio::test]
    async fn serving_a_root_levels_its_trust_copy_only_where_heal_would() {
        let encode = |enabled_at| {
            office_utils::encode_trust_anchor(
                &TrustAnchorDto { enabled_at, ..first_anchor(Vec::new()) }.to_anchor(),
            )
            .into_bytes()
        };
        let anchor = encode(1);

        // (what, the copy left, the copy once served)
        for (what, left, levelled) in [
            ("missing", None, anchor.clone()),
            ("lock held", None, anchor.clone()),
            ("differ", Some(encode(2)), encode(2)),
            ("newer", Some(b"version = 999\n".to_vec()), b"version = 999\n".to_vec()),
        ] {
            let base = scratch_dir(&format!("serve-trust-copy-{}", what.replace(' ', "-")));
            let state = Arc::new(capped_state(&base, 4, &["w1"]));
            let forklift = base.join("w1").join(FOLDER_NAME_FORKLIFT_ROOT);
            let copy = forklift.join("trust-copy");
            let held = {
                let _scope = StorageRootScope::enter(&base.join("w1"));
                assert!(forklift_core::util::tombstone_utils::mark_served(false).unwrap());
                std::fs::write(forklift.join("trust"), &anchor).unwrap();
                if let Some(left) = &left {
                    std::fs::write(&copy, left).unwrap();
                }
                (what == "lock held")
                    .then(|| forklift_core::util::lock_utils::RefLock::acquire().unwrap())
            };

            drop(resolve_warehouse(&state, &warehouse_params("w1")).await.unwrap());
            settle(&state, "w1").await;

            if held.is_some() {
                // The log is taken on this thread alone, where the last try's line is written.
                let log = base.join("log");
                let logging = tracing::subscriber::set_default(
                    tracing_subscriber::fmt()
                        .with_ansi(false)
                        .with_writer(Arc::new(std::fs::File::create(&log).unwrap()))
                        .finish(),
                );
                let handle = resolve_warehouse(&state, &warehouse_params("w1")).await.unwrap();
                tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    level_served_copy(
                        Arc::clone(&state),
                        handle,
                        3,
                        std::time::Duration::from_millis(1),
                    ),
                )
                .await
                .expect("the tries must end while the lock stays held");
                drop(logging);
                let logged = std::fs::read_to_string(&log).unwrap();
                assert!(
                    logged.lines().any(|line| line.contains("ref lock was busy at every try")
                        && line.contains("w1")
                        && line.contains("forklift heal")),
                    "{}: the log: {}",
                    what,
                    logged
                );

                assert!(!copy.exists(), "{}: nothing is written without the lock", what);
                // Idle again once its first try found the lock held: what writes the copy is a later one.
                let handle = resolve_warehouse(&state, &warehouse_params("w1")).await.unwrap();
                let levelling = tokio::spawn(level_served_copy(
                    Arc::clone(&state),
                    handle,
                    usize::MAX,
                    std::time::Duration::from_millis(10),
                ));
                settle(&state, "w1").await;
                drop(held);
                tokio::time::timeout(std::time::Duration::from_secs(30), levelling)
                    .await
                    .expect("the tries must end once the lock is free")
                    .unwrap();
                settle(&state, "w1").await;
            }

            assert_eq!(
                std::fs::read(forklift.join("trust")).unwrap(),
                anchor,
                "{}: the anchor is unchanged",
                what
            );
            assert_eq!(std::fs::read(&copy).ok(), Some(levelled), "{}: the copy", what);
            drop(state);
            let _ = forklift_core::util::file_utils::remove_dir_all(&base);
        }
    }

    // Revert: drop the office-shape check from `require_adopted_history` → the anchor is stored.
    #[tokio::test]
    async fn a_first_anchor_adopting_anything_but_office_history_is_refused_and_writes_nothing() {
        use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
        use forklift_core::enums::dir_entry_type::DirEntryType;
        use forklift_core::model::parcel::Parcel;

        let (root, _scope) = trust_warehouse("put-trust-adopts-non-office");
        let state = Arc::new(single_mode_state(root.clone()));

        let mut tree = LooseObjectBuilder::build_tree(&TreeItem::new(
            String::new(),
            String::new(),
            DirEntryType::Tree,
        ));
        tree.store().unwrap();
        let mut parcel = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree.hash,
            parents: Vec::new(),
            actions: Vec::new(),
            description: None,
        });
        parcel.store().unwrap();

        let anchor =
            TrustAnchorDto { adopts: Some(parcel.hash.clone()), ..first_anchor(Vec::new()) };
        let response = put_trust(
            State(state),
            Extension(Principal::Open),
            Path(PathParams::new()),
            Json(anchor),
        )
        .await
        .into_response();

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = body_text(response).await;
        assert!(body.contains("not office history") && body.contains(&parcel.hash), "{}", body);
        assert!(!root.join(".forklift").join("trust").exists(), "nothing is written");

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A first anchor whose adopted history names content this head holds but never serves is
    /// refused, for a record only a parcel behind the adopted head names too. A re-genesis over the
    /// same office lands, and so does a first anchor while nothing is removed or adopted.
    // Revert: drop `require_served_history` from the first anchor → the anchor lands → red.
    // Revert: run it on the re-genesis too → the reset is refused → red.
    // Revert: judge only one of the two sets in `unserved_adopted_history` → red.
    // Revert: stop `unserved_adopted_history` at the adopted head → red.
    #[tokio::test]
    async fn a_first_anchor_adopting_history_this_head_never_serves_is_refused() {
        let fixture = OfficeFixture::genesis("put-trust-unserved-keys");
        let without_bob = office_utils::read_office_state().unwrap();
        fixture.admit("bob", Role::Writer, Vec::new(), IdentityClass::Human, None);
        let with_bob = office_utils::read_office_state().unwrap();

        for case in ["nothing", "withheld", "applied"] {
            let (root, _scope) = trust_warehouse(&format!("put-trust-unserved-{}", case));
            let forklift = root.join(FOLDER_NAME_FORKLIFT_ROOT);
            let stack = |state: &OfficeState, parents: Vec<String>| {
                office_utils::build_and_sign_office_parcel(
                    state,
                    &fixture.admin,
                    case.to_string(),
                    &fixture.admin_key_id,
                    parents,
                )
                .unwrap()
            };
            let older = stack(&with_bob, Vec::new());
            let head = stack(&without_bob, vec![older.clone()]);
            let records = |parcel: &str| {
                let mut files = std::collections::BTreeSet::new();
                redaction_utils::walk_files(
                    &object_utils::load_parcel(parcel).unwrap().tree_hash,
                    &redaction_utils::LocalObjects::default(),
                    &mut std::collections::HashSet::new(),
                    &mut |file| {
                        files.insert(file.to_string());
                        None::<()>
                    },
                )
                .unwrap();
                files
            };
            let record = records(&older).difference(&records(&head)).next().unwrap().clone();

            let why = match case {
                "nothing" => None,
                "withheld" => {
                    withholding::withhold(&record, "statement").unwrap();
                    Some(format!("This server's host withholds {}.", record))
                }
                _ => {
                    let applied = forklift_core::util::record_utils::to_bytes(
                        "redactions-applied",
                        2,
                        [&record],
                    );
                    std::fs::write(forklift.join("redactions-applied"), applied).unwrap();
                    Some(format!("An applied redaction names {}.", record))
                }
            };

            let state = Arc::new(single_mode_state(root.clone()));
            let put = |anchor| {
                put_trust(
                    State(Arc::clone(&state)),
                    Extension(Principal::Open),
                    Path(PathParams::new()),
                    Json(anchor),
                )
            };
            let adopting =
                TrustAnchorDto { adopts: Some(head.clone()), ..first_anchor(Vec::new()) };

            let Some(why) = why else {
                let tree = object_utils::load_parcel(&older).unwrap().tree_hash;
                for hash in [&older, &tree] {
                    let withheld = withholding::WithheldSet::of([(
                        hash.clone(),
                        "statement".to_string(),
                        withholding::ChunkDigest::Unknown,
                    )]);
                    let refusal = audit_utils::unserved_adopted_history(
                        Some(&head),
                        &AppliedSet::default(),
                        &withheld,
                    )
                    .unwrap()
                    .expect("a parcel or a tree withheld before it was stored counts too");
                    assert!(
                        refusal.ends_with(&format!("This server's host withholds {}.", hash)),
                        "{}",
                        refusal
                    );
                }

                let response = put(adopting).await.into_response();
                assert_eq!(response.status(), StatusCode::CREATED, "nothing is removed");
                let _ = forklift_core::util::file_utils::remove_dir_all(&root);
                continue;
            };

            let response = put(adopting.clone()).await.into_response();
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{}", case);
            let body = body_text(response).await;
            let refusal = format!(
                "The trust anchor adopts office head {}, but no warehouse could fetch that \
                history from this server. {}",
                head, why
            );
            assert!(body.contains(&refusal), "{}: {}", case, body);
            assert!(!forklift.join("trust").exists(), "{}: nothing is written", case);

            // A record of what is removed that does not read is no pass either.
            let removed = forklift.join(match case {
                "withheld" => "withheld",
                _ => "redactions-applied",
            });
            let held = std::fs::read(&removed).unwrap();
            std::fs::write(&removed, "damaged").unwrap();
            let refused = require_served_history(&adopting).expect_err("the record does not read");
            assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE, "{}: {}", case, refused.1);
            require_served_history(&first_anchor(Vec::new())).expect("it adopts nothing");
            std::fs::write(&removed, held).unwrap();

            let first = first_anchor(Vec::new());
            let response = put(first.clone()).await.into_response();
            assert_eq!(response.status(), StatusCode::CREATED, "{}: it adopts nothing", case);
            forklift_core::util::pallet_utils::update_meta_pallet_head(
                OFFICE_PALLET_NAME,
                None,
                &head,
                &RefPreconditions::NONE,
            )
            .unwrap();
            let reset = TrustAnchorDto {
                genesis: "1".repeat(64),
                prior_genesis: Some(first.genesis),
                ..adopting
            };
            let response = put(reset).await.into_response();
            assert_eq!(response.status(), StatusCode::CREATED, "{}: the reset lands", case);
            assert!(object_utils::load_blob(&record).is_ok(), "{}: stored throughout", case);

            drop(state);
            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }
    }

    /// Log this thread's events to the file at `path`, until the guard is dropped.
    fn log_to(path: &std::path::Path) -> tracing::subscriber::DefaultGuard {
        tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(Arc::new(std::fs::File::create(path).unwrap()))
                .finish(),
        )
    }

    /// An anchor adopting history whose pack is gone is refused for that history, though this
    /// process has read it before: every warehouse that adopts the anchor fetches it from here.
    ///
    /// Revert: `require_adopted_history` stops refreshing the cached packs → the history reads as
    /// complete, and the refusal is that it is not office history → red.
    #[tokio::test]
    async fn an_anchor_adopting_history_whose_pack_is_gone_is_refused() {
        for regenesis in [false, true] {
            let (root, _scope) =
                trust_warehouse(&format!("put-trust-lost-pack-regenesis-{}", regenesis));
            let state = Arc::new(single_mode_state(root.clone()));
            let put = |anchor| {
                put_trust(
                    State(Arc::clone(&state)),
                    Extension(Principal::Open),
                    Path(PathParams::new()),
                    Json(anchor),
                )
            };
            let held = first_anchor(Vec::new());
            if regenesis {
                let first = put(held.clone()).await.into_response();
                assert_eq!(first.status(), StatusCode::CREATED);
            }
            let head = parcel_read_from_a_lost_pack(&root);
            let anchor = if regenesis {
                forklift_core::util::pallet_utils::update_meta_pallet_head(
                    OFFICE_PALLET_NAME,
                    None,
                    &head,
                    &RefPreconditions::NONE,
                )
                .unwrap();
                TrustAnchorDto {
                    genesis: "1".repeat(64),
                    prior_genesis: Some(held.genesis.clone()),
                    adopts: Some(head.clone()),
                    ..held
                }
            } else {
                TrustAnchorDto { adopts: Some(head.clone()), ..held }
            };

            // What the client is not told is logged, on this thread alone.
            // Revert: drop the log → the operator never learns which file → red.
            // Revert: read the withheld content before logging → over a record of it that does not
            // read, this refusal's cause is lost → red.
            let withheld = root.join(FOLDER_NAME_FORKLIFT_ROOT).join("withheld");
            for (record, status) in [
                (None, StatusCode::UNPROCESSABLE_ENTITY),
                (Some("/forklift-withheld 4\n"), StatusCode::SERVICE_UNAVAILABLE),
            ] {
                if let Some(damaged) = record {
                    std::fs::write(&withheld, damaged).unwrap();
                }
                let log = root.join("log");
                let logging = log_to(&log);
                let refused = require_adopted_history(&anchor).expect_err("history is gone");
                drop(logging);
                let logged = std::fs::read_to_string(&log).unwrap();
                assert_eq!(refused.0, status, "{}", refused.1);
                assert!(logged.contains(".forklift") && logged.contains(&head), "{}", logged);
            }
            forklift_core::util::file_utils::remove_file(&withheld).unwrap();

            let response = put(anchor).await.into_response();

            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let body = body_text(response).await;
            assert!(
                body.contains("does not hold that history completely")
                    && body.contains(&head)
                    && !body.contains(".forklift"),
                "re-genesis {}: {}",
                regenesis,
                body
            );

            let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        }
    }

    /// A first lift that stopped between its anchor and its office leaves an anchor over an unborn
    /// office. A re-genesis that adopts nothing matches that office, but no client could ever accept
    /// it.
    // Revert: drop the `adopts` check from `TrustAnchorDto::validate` → the install's own
    // refusal answers, as a 500.
    #[tokio::test]
    async fn a_re_genesis_adopting_no_office_head_is_refused_over_an_unborn_office() {
        let (root, _scope) = trust_warehouse("put-trust-adopts-nothing");
        let put = |anchor| {
            put_trust(
                State(Arc::new(single_mode_state(root.clone()))),
                Extension(Principal::Static),
                Path(PathParams::new()),
                Json(anchor),
            )
        };
        let held = first_anchor(Vec::new());
        assert_eq!(put(held.clone()).await.into_response().status(), StatusCode::CREATED);
        let trust = std::fs::read(root.join(".forklift").join("trust")).unwrap();

        let reset = TrustAnchorDto {
            genesis: "1".repeat(64),
            prior_genesis: Some(held.genesis.clone()),
            ..held
        };
        let response = put(reset).await.into_response();

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = body_text(response).await;
        assert!(body.contains("adopts no office head"), "{}", body);
        assert_eq!(
            std::fs::read(root.join(".forklift").join("trust")).unwrap(),
            trust,
            "the held anchor stands"
        );
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// The `422` for an office that does not stand where a re-genesis adopts it is the last answer:
    /// a client that gets it moves the office and sends the anchor again, so whatever else refuses
    /// the anchor is answered first, over an unborn office and one that stands elsewhere alike.
    // Revert: check the office first in `install_trust` → every obstacle row answers the mismatch.
    // Revert: drop the copy's judgement before the office check → the "unjudged copy" rows do.
    // Revert: drop `refuse_newer_trust_copy` from the re-genesis → the "newer copy" rows answer a 500.
    // Answer it 503 → it carries `Retry-After`.
    #[tokio::test]
    async fn a_re_genesis_is_told_of_an_office_elsewhere_only_when_nothing_else_refuses_it() {
        let adopted = "a".repeat(64);
        let elsewhere = "e".repeat(64);

        for office in [None, Some(&elsewhere)] {
            for (obstacle, status, words) in [
                (
                    "none",
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "The re-genesis anchor adopts office head",
                ),
                ("unvouched pallet", StatusCode::CONFLICT, "boundary does not hold"),
                ("copy not a file", StatusCode::SERVICE_UNAVAILABLE, "\"code\":\"trust_damaged\""),
                (
                    "unjudged copy",
                    StatusCode::SERVICE_UNAVAILABLE,
                    "\"code\":\"tombstones_damaged\"",
                ),
                (
                    "newer copy",
                    StatusCode::CONFLICT,
                    "The trust anchor cannot be installed here: a newer version of \
                    Forklift wrote this warehouse's copy of its trust file. The server's operator has to upgrade this server.",
                ),
            ] {
                let row = format!("{}, office {:?}", obstacle, office);
                let (root, _scope) = trust_warehouse(&format!(
                    "put-trust-last-{}-{}",
                    obstacle.replace(' ', "-"),
                    office.is_some()
                ));
                let folder = root.join(".forklift");
                let put = |anchor| {
                    put_trust(
                        State(Arc::new(single_mode_state(root.clone()))),
                        Extension(Principal::Static),
                        Path(PathParams::new()),
                        Json(anchor),
                    )
                };
                let held = first_anchor(Vec::new());
                assert_eq!(
                    put(held.clone()).await.into_response().status(),
                    StatusCode::CREATED,
                    "{}",
                    row
                );

                if let Some(office) = office {
                    forklift_core::util::pallet_utils::update_meta_pallet_head(
                        OFFICE_PALLET_NAME,
                        None,
                        office,
                        &RefPreconditions::NONE,
                    )
                    .unwrap();
                }

                let copy = folder.join("trust-copy");
                match obstacle {
                    "unvouched pallet" => {
                        let head = store_bare_parcel("main");
                        forklift_core::util::pallet_utils::update_pallet_head(
                            "main",
                            None,
                            &head,
                            &RefPreconditions::NONE,
                        )
                        .unwrap();
                    }
                    "copy not a file" => {
                        forklift_core::util::file_utils::remove_file(&copy).unwrap();
                        std::fs::create_dir(&copy).unwrap();
                    }
                    "newer copy" => std::fs::write(&copy, "version = 999\n").unwrap(),
                    // What heal would do with a missing copy depends on whether the root was served.
                    "unjudged copy" => {
                        forklift_core::util::file_utils::remove_file(&copy).unwrap();
                        std::fs::write(folder.join("served"), "not a record").unwrap();
                    }
                    _ => {}
                }

                let trust = std::fs::read(folder.join("trust")).unwrap();
                let reset = TrustAnchorDto {
                    genesis: "1".repeat(64),
                    prior_genesis: Some(held.genesis.clone()),
                    adopts: Some(adopted.clone()),
                    ..held
                };
                let response = put(reset).await.into_response();
                let answered = response.status();
                let retry_after = response.headers().contains_key(axum::http::header::RETRY_AFTER);
                let body = body_text(response).await;

                assert_eq!(answered, status, "{}: {}", row, body);
                assert!(body.contains(words), "{}: {}", row, body);
                assert!(
                    !body.contains(&*root.to_string_lossy()),
                    "{}: no server path: {}",
                    row,
                    body
                );
                if obstacle == "newer copy" {
                    assert!(!retry_after, "{}: no wait ends it", row);
                }
                assert_eq!(
                    std::fs::read(folder.join("trust")).unwrap(),
                    trust,
                    "{}: the held anchor stands",
                    row
                );
                let _ = forklift_core::util::file_utils::remove_dir_all(&root);
            }
        }
    }

    /// An office that moves while a re-genesis is being installed is the same mismatch as one that
    /// stood elsewhere from the start, and gets the same answer.
    // Revert: answer `OfficeMoved` through `trust_install_refusal` for a re-genesis too → 409.
    #[tokio::test]
    async fn a_re_genesis_whose_office_moved_meanwhile_is_told_of_the_mismatch() {
        let (root, _scope) = trust_warehouse("put-trust-regenesis-office-moved");
        let state = Arc::new(single_mode_state(root.clone()));
        let put = |anchor| {
            put_trust(
                State(Arc::clone(&state)),
                Extension(Principal::Static),
                Path(PathParams::new()),
                Json(anchor),
            )
        };
        let held = first_anchor(Vec::new());
        let adopted = materializable_heads::office_parcel();
        assert_eq!(put(held.clone()).await.into_response().status(), StatusCode::CREATED);
        forklift_core::util::pallet_utils::update_meta_pallet_head(
            OFFICE_PALLET_NAME,
            None,
            &adopted,
            &RefPreconditions::NONE,
        )
        .unwrap();

        let stood = adopted.clone();
        let _seam = arm_write_seam(&root, TRUST_WRITE_SEAM, move || {
            forklift_core::util::pallet_utils::update_meta_pallet_head(
                OFFICE_PALLET_NAME,
                Some(&stood),
                &"e".repeat(64),
                &RefPreconditions::NONE,
            )
            .unwrap();
        });
        let reset = TrustAnchorDto {
            genesis: "1".repeat(64),
            prior_genesis: Some(held.genesis.clone()),
            adopts: Some(adopted),
            ..held.clone()
        };
        let response = put(reset).await.into_response();

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = body_text(response).await;
        assert!(body.contains(&"e".repeat(64)) && body.contains("would drop history"), "{}", body);
        assert!(
            office_utils::read_trust_anchor()
                .unwrap()
                .is_some_and(|anchor| TrustAnchorDto::from(&anchor) == held),
            "the held anchor stands"
        );
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    // Revert: the first anchor installs with `OfficePrecondition::NotConsumed` → the anchor lands
    // over an office it never saw.
    #[tokio::test]
    async fn a_first_anchor_whose_office_was_born_meanwhile_is_refused_and_writes_nothing() {
        let (root, _scope) = trust_warehouse("put-trust-office-born");
        let state = Arc::new(single_mode_state(root.clone()));
        let _seam = arm_write_seam(&root, TRUST_WRITE_SEAM, || {
            forklift_core::util::pallet_utils::update_meta_pallet_head(
                OFFICE_PALLET_NAME,
                None,
                &"e".repeat(64),
                &RefPreconditions::NONE,
            )
            .unwrap();
        });

        let response = put_trust(
            State(state),
            Extension(Principal::Open),
            Path(PathParams::new()),
            Json(first_anchor(Vec::new())),
        )
        .await
        .into_response();

        // The office is born now, so the checked read refuses the missing file: look for the file.
        assert!(!root.join(".forklift").join("trust").exists(), "no anchor may be written");
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    // Revert: the first anchor installs with `PalletsPrecondition::NotConsumed` → the anchor lands
    // with a boundary that does not vouch for "main".
    #[tokio::test]
    async fn a_first_anchor_whose_boundary_misses_a_head_is_refused_and_writes_nothing() {
        let (root, _scope) = trust_warehouse("put-trust-boundary");
        let head = store_bare_parcel("main");
        forklift_core::util::pallet_utils::update_pallet_head(
            "main",
            None,
            &head,
            &RefPreconditions::NONE,
        )
        .unwrap();
        let state = Arc::new(single_mode_state(root.clone()));

        let response = put_trust(
            State(state),
            Extension(Principal::Open),
            Path(PathParams::new()),
            Json(first_anchor(vec!["2".repeat(64)])),
        )
        .await
        .into_response();

        assert_eq!(office_utils::read_trust_anchor().unwrap(), None, "no anchor may be written");
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = body_text(response).await;
        assert!(
            body.contains("Pallet \\\"main\\\" here is at")
                && body.contains("boundary does not hold"),
            "{}",
            body
        );

        let accepted = put_trust(
            State(Arc::new(single_mode_state(root.clone()))),
            Extension(Principal::Open),
            Path(PathParams::new()),
            Json(first_anchor(vec![head])),
        )
        .await
        .into_response();
        assert!(
            accepted.status().is_success(),
            "a boundary holding every head installs: {}",
            accepted.status()
        );
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// Two first-contact trust PUTs, the first (of [`first_anchor`]) parked at its install while
    /// the second (of `second_anchor`) installs; with `move_office`, a bay then also stacks the
    /// office before the first resumes, so its install is refused rather than found in place.
    /// Returns the parked PUT's status and body, and the second's status.
    async fn racing_first_contacts(
        name: &str,
        second_anchor: TrustAnchorDto,
        move_office: bool,
    ) -> (StatusCode, String, StatusCode) {
        let (root, _scope) = trust_warehouse(name);
        let state = Arc::new(single_mode_state(root.clone()));

        let (_seam, reached, gate) = park_first_write(&root, TRUST_WRITE_SEAM);
        let parked = tokio::spawn(put_trust(
            State(Arc::clone(&state)),
            Extension(Principal::Open),
            Path(PathParams::new()),
            Json(first_anchor(Vec::new())),
        ));
        reached
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the first PUT must park at its install");

        let second = put_trust(
            State(Arc::clone(&state)),
            Extension(Principal::Open),
            Path(PathParams::new()),
            Json(second_anchor.clone()),
        )
        .await
        .into_response()
        .status();

        if move_office {
            forklift_core::util::pallet_utils::update_meta_pallet_head(
                OFFICE_PALLET_NAME,
                None,
                &"e".repeat(64),
                &RefPreconditions::NONE,
            )
            .unwrap();
        }

        gate.send(()).unwrap();
        let parked = parked.await.unwrap().into_response();
        let parked_status = parked.status();
        let parked_body = body_text(parked).await;

        assert!(
            office_utils::read_trust_anchor()
                .unwrap()
                .is_some_and(|anchor| TrustAnchorDto::from(&anchor) == second_anchor),
            "the second PUT's anchor must be installed"
        );
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);

        (parked_status, parked_body, second)
    }

    /// Two identical first-contact trust PUTs: [`racing_first_contacts`]'s statuses.
    async fn identical_first_contacts(name: &str, move_office: bool) -> (StatusCode, StatusCode) {
        let (parked, _, second) =
            racing_first_contacts(name, first_anchor(Vec::new()), move_office).await;

        (parked, second)
    }

    // Only a `201` emits EVENT_TRUST_ESTABLISHED (put_trust emits it where it decides the `201`),
    // so one `201` between the two is exactly one event.
    // Revert: put_trust answers `TrustInstalled::AlreadyInPlace` as it answers `Written` → the
    // parked PUT also answers 201, a second event.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn identical_racing_first_contacts_establish_trust_once() {
        assert_eq!(
            identical_first_contacts("put-trust-identical", false).await,
            (StatusCode::OK, StatusCode::CREATED)
        );
    }

    // Revert: put_trust answers a refused install without re-reading the anchor → the parked PUT
    // gets the office-moved 409 for an anchor that is the one it asked for.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn identical_racing_first_contacts_establish_trust_once_when_the_office_moves_between() {
        assert_eq!(
            identical_first_contacts("put-trust-identical-moved", true).await,
            (StatusCode::OK, StatusCode::CREATED)
        );
    }

    // The loser of two different first contacts gets the answer a request arriving after the
    // winner gets, not an invitation to retry.
    // Revert: put_trust answers a refused install whose re-read anchor it is no re-genesis of with
    // the install's own refusal → the anchor-moved "retry" 409.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_loser_of_two_different_first_contacts_meets_the_one_way_door() {
        let other = TrustAnchorDto { enabled_at: 2, ..first_anchor(Vec::new()) };
        let (parked, body, second) =
            racing_first_contacts("put-trust-different", other, false).await;

        assert_eq!((parked, second), (StatusCode::CONFLICT, StatusCode::CREATED));
        assert!(body.contains("trust is a one-way door"), "{}", body);
    }

    /// The office fixture's state, for the meta-pallet falsifiers.
    fn office_state(fixture: &OfficeFixture) -> Arc<AppState> {
        Arc::new(single_mode_state(fixture.root.clone()))
    }

    /// Falsifier: a meta pallet name outside the known list is refused, even when its history
    /// is signed by an admin and would pass the signature-only check older names get.
    #[tokio::test]
    async fn an_unknown_meta_pallet_name_is_refused() {
        let fixture = OfficeFixture::genesis("post-ref-unknown-meta");
        let new_head =
            store_signed_parcel(&fixture.admin, &fixture.admin_key_id, Vec::new(), "@foo");

        let response = post_ref_update(
            State(office_state(&fixture)),
            as_operator(&fixture.admin.identifier),
            Path(ref_update_params("@foo")),
            Json(RefUpdateRequest { old_head: None, new_head, tombstone: None }),
        )
        .await;

        assert_eq!(response.into_response().status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    /// Falsifier: a `@kv` head whose cell is stamped with a key other than the one that signed
    /// its parcel is refused by the content check, though every signature in it verifies.
    #[tokio::test]
    async fn a_kv_cell_stamped_by_another_key_is_refused() {
        use forklift_core::util::{kv_utils, meta_tree};

        let fixture = OfficeFixture::genesis("post-ref-kv-forged-stamp");
        let bob_key_id = fixture.admit("bob", Role::Writer, Vec::new(), IdentityClass::Human, None);
        let office = audit_utils::verified_local_office().unwrap();

        // Signed by alice, stamped as bob: the writer's own check refuses it after the parcel
        // is stored, so the signing closure keeps the hash for the push.
        let forged = std::cell::RefCell::new(None);
        let signer = meta_tree::MetaSigner::new(&fixture.admin_key_id, |hash| {
            *forged.borrow_mut() = Some(hash.to_string());
            forklift_core::util::sign_utils::sign_parcel_hash(&fixture.admin_key_id, hash)
        });
        let edit = meta_tree::set_cell(
            &kv_utils::cell_path(&"c".repeat(64), "ci"),
            &meta_tree::Stamp::Signer(bob_key_id.clone()),
            kv_utils::KV_TEXT_SCHEMA,
            &kv_utils::text_value("green"),
        )
        .unwrap();

        let writer = meta_tree::MetaWriter::Signed { office: Box::new(office), signer };
        let refused = meta_tree::stack_meta_edits(
            kv_utils::KV_PALLET_NAME,
            &kv_utils::KvRules,
            &writer,
            &[edit],
            &fixture.admin,
            "forged",
        );
        assert!(refused.is_err(), "the writer must refuse its own forged stamp");
        drop(writer);

        let new_head = forged.into_inner().expect("the forged parcel was signed");
        let response = post_ref_update(
            State(office_state(&fixture)),
            as_operator(&fixture.admin.identifier),
            Path(ref_update_params("@kv")),
            Json(RefUpdateRequest { old_head: None, new_head, tombstone: None }),
        )
        .await;

        assert_eq!(response.into_response().status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    /// Falsifier: a remote without an office refuses `@kv`, where any other meta pallet would be
    /// taken unverified.
    // `KEYS_ENV_LOCK` is held across the request for the reason the bootstrap test gives.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn kv_without_an_office_is_refused() {
        let root = scratch_dir("post-ref-kv-no-office");
        let _scope = StorageRootScope::enter(&root);
        let _keys_lock = KEYS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let keys_dir = root.join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();
        let _keys_restore = KeysDirRestore(std::env::var("FORKLIFT_KEYS_DIR").ok());
        std::env::set_var("FORKLIFT_KEYS_DIR", &keys_dir);

        warehouse_utils::prepare_warehouse(warehouse_utils::PrepareMode::Full).unwrap();

        let actor = Operator { identifier: "alice".to_string() };
        let (key_id, _) =
            forklift_core::util::sign_utils::generate_keypair(&actor.identifier).unwrap();
        let new_head = store_signed_parcel(&actor, &key_id, Vec::new(), "@kv without an office");

        let response = post_ref_update(
            State(Arc::new(single_mode_state(root.clone()))),
            Extension(Principal::Open),
            Path(ref_update_params("@kv")),
            Json(RefUpdateRequest { old_head: None, new_head, tombstone: None }),
        )
        .await;

        assert_eq!(response.into_response().status(), StatusCode::UNPROCESSABLE_ENTITY);

        drop(_scope);
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        // The lock outlives `_keys_restore` by declaration order, as in the bootstrap test.
    }

    /// Coverage (over-tightened direction, second half): two writers pushing to two
    /// *different* pallets, concurrently, must each commit on their own — neither
    /// push's audit may be forced to re-run, or refused, because of the other's
    /// activity. `office_head`/`office_state`/`anchor` are read fresh into local
    /// variables inside each request's own closure (never shared or cached across
    /// requests), so there is no channel through which one push could observe or be
    /// refused for another's *unrelated* pallet: both must land as 200s. (That neither
    /// waits for the other is pinned by `a_parked_push_does_not_hold_up_a_push_to_another_pallet`.)
    ///
    /// Unlike the other two falsifiers, this one is not known to discriminate a
    /// plausible wrong implementation of *this* diff — see this test's mention in the
    /// handoff report for why: slice 1 never introduces anything shared across
    /// requests or pallets for a mistake to leak through, so there is no "revert this
    /// hunk" story that turns it red. It stands as coverage against a *different*
    /// class of regression (a cache or shared state introduced by a future change).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_pushes_to_different_pallets_do_not_force_each_other_into_a_re_audit() {
        let fixture = OfficeFixture::genesis("post-ref-unrelated-pallets");
        let quinn_key_id = fixture.admit(
            "quinn",
            Role::Writer,
            vec!["main".to_string()],
            IdentityClass::Human,
            None,
        );
        let roger_key_id = fixture.admit(
            "roger",
            Role::Writer,
            vec!["side".to_string()],
            IdentityClass::Human,
            None,
        );

        let quinn = Operator { identifier: "quinn".to_string() };
        let roger = Operator { identifier: "roger".to_string() };
        let quinn_head = store_signed_parcel(&quinn, &quinn_key_id, Vec::new(), "quinn's push");
        let roger_head = store_signed_parcel(&roger, &roger_key_id, Vec::new(), "roger's push");

        let state = Arc::new(single_mode_state(fixture.root.clone()));

        let quinn_push = tokio::spawn(post_ref_update(
            State(Arc::clone(&state)),
            as_operator("quinn"),
            Path(ref_update_params("main")),
            Json(RefUpdateRequest { old_head: None, new_head: quinn_head, tombstone: None }),
        ));
        let roger_push = tokio::spawn(post_ref_update(
            State(Arc::clone(&state)),
            as_operator("roger"),
            Path(ref_update_params("side")),
            Json(RefUpdateRequest { old_head: None, new_head: roger_head, tombstone: None }),
        ));

        let quinn_status = quinn_push.await.unwrap().into_response().status();
        let roger_status = roger_push.await.unwrap().into_response().status();

        assert_eq!(quinn_status, StatusCode::OK, "quinn's push to \"main\" must commit on its own");
        assert_eq!(roger_status, StatusCode::OK, "roger's push to \"side\" must commit on its own");
    }

    // ---------------------------------------------------------------------------------
    // serve: the startup refusal to ever infer Principal::Open
    // ---------------------------------------------------------------------------------

    /// A minimal `ServeOptions` with no auth of any kind and `open: false` — every field a
    /// test overrides with struct-update syntax to exercise one dimension of the startup
    /// auth gate at a time.
    fn bare_serve_options() -> ServeOptions {
        ServeOptions {
            root: Some("/does/not/exist/and/does/not/matter".to_string()),
            warehouses: None,
            addr: "127.0.0.1:0".to_string(),
            token_sha256: None,
            tokens: None,
            max_body_mb: None,
            rebuild_after_lifts: None,
            authentication_hook: None,
            admission_hook: None,
            events_hook: None,
            resolution_hook: None,
            authentication_cache_secs: None,
            admission_cache_secs: None,
            max_heavy_requests: None,
            light_requests_per_minute: None,
            heavy_requests_per_minute: None,
            open: false,
            config_places: ConfigPlaces::default(),
        }
    }

    /// The startup half of the fail-open fix: `serve` must refuse before ever binding a
    /// listener or constructing an `AppState` when no auth is configured and `open` is not
    /// set — naming the remedy, not silently starting `Principal::Open`. The auth gate runs
    /// before root resolution (see `serve`'s ordering), so an invalid root does not mask this:
    /// if the gate were bypassed, this would fail with "Error while resolving" instead.
    #[tokio::test]
    async fn serve_refuses_to_start_with_no_auth_and_no_open() {
        let error = serve(bare_serve_options()).await.unwrap_err();

        assert!(error.contains("No authentication is configured"), "{}", error);
        assert!(error.contains("--open"), "{}", error);
        assert!(
            error.contains("no --token-sha256/token_sha256, no --tokens/tokens file"),
            "{}",
            error
        );
    }

    /// The explicit opt-in must still work: `open: true` with nothing else configured must
    /// pass the auth gate rather than be refused. Distinguished from a refusal by which error
    /// comes back — the deliberately-invalid root's resolution error, not the auth one — since
    /// fully starting the server (binding, serving, shutting down) is out of scope for a fast
    /// unit test.
    #[tokio::test]
    async fn serve_with_open_true_passes_the_auth_gate() {
        let options = ServeOptions { open: true, ..bare_serve_options() };
        let error = serve(options).await.unwrap_err();

        assert!(!error.contains("No authentication is configured"), "{}", error);
        assert!(error.contains("Error while resolving"), "{}", error);
    }

    /// The same bypass, via a configured static token instead of `open` — confirms the gate
    /// looks at all three auth sources (token, operator tokens, hook), not just `open`.
    #[tokio::test]
    async fn serve_with_a_token_passes_the_auth_gate_even_without_open() {
        let options = ServeOptions {
            token_sha256: Some(TokenDigest::of_token("secret").unwrap()),
            ..bare_serve_options()
        };
        let error = serve(options).await.unwrap_err();

        assert!(!error.contains("No authentication is configured"), "{}", error);
        assert!(error.contains("Error while resolving"), "{}", error);
    }

    /// The assembled credentials are refused at startup, before anything is bound, when the
    /// static token's digest is also an operator's: that operator would match as the static
    /// token, an administrator.
    #[tokio::test]
    async fn serve_refuses_an_operator_token_that_is_also_the_static_token() {
        let dir = scratch_dir("serve-static-operator");
        let path = dir.join("tokens.toml");
        std::fs::write(
            &path,
            format!("[operators_sha256]\n\"{}\" = \"alice\"\n", hex_digest("shared")),
        )
        .unwrap();

        let options = ServeOptions {
            token_sha256: Some(TokenDigest::of_token("shared").unwrap()),
            tokens: Some(path.to_str().unwrap().to_string()),
            ..bare_serve_options()
        };
        let error = serve(options).await.unwrap_err();

        assert!(
            error.contains("The configured bearer tokens are invalid: an operator token's digest is also the shared bearer's."),
            "{}", error
        );

        let _ = forklift_core::util::file_utils::remove_dir_all(&dir);
    }

    /// The empty-`[operators_sha256]`-table case must be named distinctly from "no --tokens/tokens
    /// file" (F4): the operator did pass `--tokens`, the file just defines no entries. Telling
    /// them to pass a flag they already passed sends them looking in the wrong place.
    #[tokio::test]
    async fn serve_with_an_empty_tokens_file_names_that_case_distinctly() {
        let dir = scratch_dir("serve-empty-tokens-file");
        let path = dir.join("tokens.toml");
        std::fs::write(&path, "[operators_sha256]\n").unwrap();

        let options = ServeOptions {
            tokens: Some(path.to_str().unwrap().to_string()),
            ..bare_serve_options()
        };
        let error = serve(options).await.unwrap_err();

        assert!(error.contains("No authentication is configured"), "{}", error);
        assert!(error.contains("defines no entries"), "{}", error);
        assert!(!error.contains("no --tokens/tokens file"), "{}", error);

        let _ = forklift_core::util::file_utils::remove_dir_all(&dir);
    }

    /// PR #124 round 4, F4: a whitespace-only `authentication_url` used to pass the hook
    /// completeness gate (`is_empty()` only), which then made `auth_configured` true and let the
    /// server start believing authentication was configured — only to 503 every request at
    /// `authenticate_via_hook`, since a blank URL can never be posted to. Fail-closed, so not a
    /// hole, but the wrong refusal point: this must be caught here, at startup, naming the hook,
    /// rather than at the first request with no diagnostic at start time.
    ///
    /// Uses `--warehouses` (an existing, empty scratch folder) rather than `bare_serve_options`'s
    /// deliberately-nonexistent `--root`: the hook-completeness gate runs *after* root/warehouses
    /// resolution (see `serve`'s ordering), so a fake root would fail with "Error while
    /// resolving" before ever reaching the check this test targets.
    ///
    /// PR #124 round 5, F3: because this test (unlike almost every other `serve` test in this
    /// file) points at a real, existing `--warehouses` folder, the blank-hook refusal is the
    /// only thing standing between `serve` and actually binding and entering the axum server
    /// loop — if that refusal ever regressed, `.unwrap_err()` below would never be reached and
    /// this test would hang forever instead of failing, so a regression here would show up in CI
    /// as a timeout, not a red assertion. Verified empirically (PR #124 round 5 review): with
    /// the guard removed, this test hangs rather than failing. `tokio::time::timeout` turns that
    /// hang into a fast, named failure in both directions.
    #[tokio::test]
    async fn serve_refuses_a_whitespace_only_hook_url() {
        let base = scratch_dir("serve-hook-url-whitespace");
        let options = ServeOptions {
            root: None,
            warehouses: Some(base.to_str().unwrap().to_string()),
            authentication_hook: Some(HookEndpoint {
                url: "   ".to_string(),
                secret: "s".to_string(),
            }),
            ..bare_serve_options()
        };
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), serve(options)).await;

        let error = outcome
            .unwrap_or_else(|_| {
                panic!(
                    "serve() did not return within 5s — the blank-hook-URL startup refusal has \
                regressed and serve is binding and running the axum server loop instead"
                )
            })
            .unwrap_err();
        assert!(error.contains("has a blank URL or secret"), "{}", error);

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// The secret-side sibling: a whitespace-only secret is weaker than a real one but must
    /// still be refused as "not configured", the same rule the URL side now gets (F4 above).
    /// Same hang-shape hazard as `serve_refuses_a_whitespace_only_hook_url` above (F3): a real
    /// `--warehouses` folder means a regressed guard hangs the test instead of failing it.
    #[tokio::test]
    async fn serve_refuses_a_whitespace_only_hook_secret() {
        let base = scratch_dir("serve-hook-secret-whitespace");
        let options = ServeOptions {
            root: None,
            warehouses: Some(base.to_str().unwrap().to_string()),
            authentication_hook: Some(HookEndpoint {
                url: "https://provider.example/hooks/auth".to_string(),
                secret: "   ".to_string(),
            }),
            ..bare_serve_options()
        };
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), serve(options)).await;

        let error = outcome
            .unwrap_or_else(|_| {
                panic!(
                    "serve() did not return within 5s — the blank-hook-secret startup refusal has \
                regressed and serve is binding and running the axum server loop instead"
                )
            })
            .unwrap_err();
        assert!(error.contains("has a blank URL or secret"), "{}", error);

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    /// PR #124 round 5, F2: a non-blank but non-absolute hook URL (scheme omitted) passes the
    /// blank check above yet produces exactly the failure that check exists to catch at
    /// startup — `reqwest::Url::parse` (called both here and, transitively, by `post_hook` via
    /// `state.http.post`) rejects a schemeless string as a relative URL without a base. Same
    /// real-`--warehouses`-folder hang hazard as the two tests above (F3): wrapped in a timeout
    /// so a regressed guard fails fast instead of hanging.
    #[tokio::test]
    async fn serve_refuses_a_non_absolute_hook_url() {
        let base = scratch_dir("serve-hook-url-non-absolute");
        let options = ServeOptions {
            root: None,
            warehouses: Some(base.to_str().unwrap().to_string()),
            authentication_hook: Some(HookEndpoint {
                url: "provider.example/hooks/auth".to_string(),
                secret: "s".to_string(),
            }),
            ..bare_serve_options()
        };
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), serve(options)).await;

        let error = outcome
            .unwrap_or_else(|_| {
                panic!(
                    "serve() did not return within 5s — the non-absolute-hook-URL startup refusal \
                has regressed and serve is binding and running the axum server loop instead"
                )
            })
            .unwrap_err();
        assert!(error.contains("The authentication hook's URL is not an http or https URL with a host (relative URL without a base)"), "{}", error);
        assert!(!error.contains("provider.example"), "the refusal quotes the URL: {}", error);

        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
    }

    // ---------------------------------------------------------------------------------
    // startup_bind_warning
    // ---------------------------------------------------------------------------------

    #[test]
    fn a_loopback_bind_never_warns_regardless_of_auth() {
        let v4: std::net::SocketAddr = "127.0.0.1:9418".parse().unwrap();
        let v6: std::net::SocketAddr = "[::1]:9418".parse().unwrap();

        assert!(startup_bind_warning(&v4, true).is_none());
        assert!(startup_bind_warning(&v4, false).is_none());
        assert!(startup_bind_warning(&v6, true).is_none());
        assert!(startup_bind_warning(&v6, false).is_none());
    }

    #[test]
    fn a_non_loopback_bind_warns_whether_or_not_a_token_is_configured() {
        let bound: std::net::SocketAddr = "0.0.0.0:9418".parse().unwrap();

        let with_auth = startup_bind_warning(&bound, true).expect("a warning with auth configured");
        assert!(with_auth.contains("plaintext"), "{}", with_auth);

        let without_auth = startup_bind_warning(&bound, false).expect("a warning with no auth");
        assert!(without_auth.contains("Principal::Open"), "{}", without_auth);
    }

    // ---------------------------------------------------------------------------------
    // body_limit_bytes (F5 of PR #124 round 2): the magnitude half of the overflow class
    // ---------------------------------------------------------------------------------

    #[test]
    fn body_limit_bytes_converts_an_ordinary_value() {
        assert_eq!(body_limit_bytes(Some(4096)).unwrap(), 4096 * 1024 * 1024);
    }

    #[test]
    fn body_limit_bytes_defaults_to_the_object_ceiling_when_unset() {
        assert_eq!(body_limit_bytes(None).unwrap(), object_utils::MAX_OBJECT_BYTES);
    }

    /// The exact boundary the finding names: `2^44` MiB is the smallest `max_body_mb` whose
    /// byte count overflows a `u64` (`2^44 * 2^20 == 2^64`). `(mb as usize) * 1024 * 1024` — the
    /// code this replaces — silently wraps to exactly `0` here on a 64-bit target (rejecting
    /// every request body) instead of refusing to start.
    #[test]
    fn body_limit_bytes_refuses_an_overflowing_value_naming_the_key() {
        let error = body_limit_bytes(Some(1u64 << 44)).unwrap_err();
        assert!(error.contains("max_body_mb"), "{}", error);
    }

    #[test]
    fn body_limit_bytes_accepts_the_largest_value_that_does_not_overflow() {
        // The largest `mb` whose `* 1024 * 1024` still fits in a `u64` (one MiB short of the
        // overflowing boundary above) must still convert cleanly, not be caught by an
        // off-by-one in the overflow check.
        let mb = (1u64 << 44) - 1;
        assert_eq!(body_limit_bytes(Some(mb)).unwrap(), (mb as usize) * 1024 * 1024);
    }

    /// PR #124 round 4, F6: `max_body_mb`'s sign check only ever rejected negative values, so
    /// `Some(0)` sailed through, round-tripped losslessly through the cast, and reached
    /// `DefaultBodyLimit::max(0)` — the server starts normally and then 413s every request
    /// carrying a body, a 1-byte lift included. Non-negative but nonsensical, the same class
    /// `authentication_cache_secs`'s ceiling closes for that field.
    #[test]
    fn body_limit_bytes_refuses_zero_naming_the_key() {
        let error = body_limit_bytes(Some(0)).unwrap_err();
        assert!(error.contains("max_body_mb"), "{}", error);
    }

    #[test]
    fn body_limit_bytes_accepts_the_smallest_nonzero_value() {
        // The boundary right above the refusal above: `1` MiB must still convert cleanly, not be
        // caught by an off-by-one in the zero check.
        assert_eq!(body_limit_bytes(Some(1)).unwrap(), 1024 * 1024);
    }

    // ---------------------------------------------------------------------------------
    // authentication_cache_ttl (PR #124 round 5, F4): the ceiling re-enforced at the
    // `ServeOptions` boundary, not just in `main.rs`'s TOML reader
    // ---------------------------------------------------------------------------------

    #[test]
    fn authentication_cache_ttl_defaults_to_60s_when_unset() {
        assert_eq!(authentication_cache_ttl(None).unwrap(), std::time::Duration::from_secs(60));
    }

    #[test]
    fn authentication_cache_ttl_accepts_the_ceiling() {
        assert_eq!(
            authentication_cache_ttl(Some(MAX_HOOK_CACHE_SECS)).unwrap(),
            std::time::Duration::from_secs(MAX_HOOK_CACHE_SECS)
        );
    }

    #[test]
    fn authentication_cache_ttl_refuses_a_value_over_the_ceiling() {
        let error = authentication_cache_ttl(Some(MAX_HOOK_CACHE_SECS + 1)).unwrap_err();
        assert!(error.contains("authentication_cache_secs"), "{}", error);
        assert!(error.contains("ceiling"), "{}", error);
    }

    /// The finding itself: a `ServeOptions` built directly (not through `main.rs`'s TOML
    /// reader — the only path `bounded_authentication_cache_secs` guards) with an
    /// over-the-ceiling `authentication_cache_secs` must still be refused, by `serve` itself.
    /// Before this fix, this construction sailed straight past every check and reached
    /// `Duration::from_secs` uncontested, making SERVER.md's and HOOK_PROTOCOL.md's "refuses to
    /// start over 24h" claim false for any caller other than the config-file path. Uses
    /// `bare_serve_options`'s deliberately-nonexistent `--root`: this check runs before root
    /// resolution, so no real warehouse folder — and no hang risk — is needed to observe it.
    #[tokio::test]
    async fn serve_refuses_an_authentication_cache_secs_over_the_ceiling() {
        let options = ServeOptions {
            authentication_cache_secs: Some(MAX_HOOK_CACHE_SECS + 1),
            ..bare_serve_options()
        };
        let error = serve(options).await.unwrap_err();

        assert!(error.contains("authentication_cache_secs"), "{}", error);
        assert!(error.contains("ceiling"), "{}", error);
        assert!(!error.contains("No authentication is configured"), "{}", error);
    }

    /// `admission_cache_secs` is bounded at the `ServeOptions` boundary as well as in the config
    /// file: its default is 60 seconds, the ceiling is accepted, and `serve` refuses a value past
    /// it whatever built the options.
    #[tokio::test]
    async fn admission_cache_secs_is_bounded_at_the_serve_options_boundary() {
        assert_eq!(admission_cache_ttl(None).unwrap(), std::time::Duration::from_secs(60));
        assert_eq!(admission_cache_ttl(Some(7)).unwrap(), std::time::Duration::from_secs(7));
        assert_eq!(
            admission_cache_ttl(Some(86_400)).unwrap(),
            std::time::Duration::from_secs(86_400)
        );

        let options = ServeOptions { admission_cache_secs: Some(86_401), ..bare_serve_options() };
        let error = serve(options).await.unwrap_err();

        assert!(error.contains("admission_cache_secs"), "{}", error);
        assert!(error.contains("ceiling"), "{}", error);
    }

    // ---------------------------------------------------------------------------------
    // The cap on Heavy requests (acquire_heavy)
    // ---------------------------------------------------------------------------------

    /// How long a Heavy request waits for a permit in these tests: short, so a refusal is quick.
    const HEAVY_TEST_WAIT: std::time::Duration = std::time::Duration::from_millis(200);

    /// A single-mode state on `root` whose Heavy cap is `heavy`, waiting `wait` for a permit.
    fn heavy_capped_state(
        root: PathBuf,
        heavy: &Arc<tokio::sync::Semaphore>,
        wait: std::time::Duration,
    ) -> Arc<AppState> {
        Arc::new(AppState { heavy: Arc::clone(heavy), heavy_wait: wait, ..single_mode_state(root) })
    }

    /// The five Heavy routes, asked through their handlers.
    #[derive(Clone, Copy, Debug)]
    enum HeavyRoute {
        RefUpdate,
        RefDelete,
        Trust,
        Batch,
        Intact,
    }

    /// A served warehouse whose bay stands on "main", with pallet "side" at a head of its own, and
    /// a parcel stored for a push: what every [`HeavyRoute`] needs to change something.
    struct HeavyFixture {
        root: PathBuf,
        _scope: StorageRootScope,
        side: String,
        pushed: String,
    }

    impl HeavyFixture {
        fn new(route: HeavyRoute) -> Self {
            let (root, scope) = trust_warehouse(&format!("heavy-cap-{route:?}"));

            // A first trust anchor with an empty boundary is refused over pallets outside it, so
            // the trust case keeps its warehouse bare.
            let (side, pushed) = match route {
                HeavyRoute::Trust => (String::new(), String::new()),
                _ => {
                    let main = store_bare_parcel("main");
                    let side = store_bare_parcel("side");
                    pallet_utils::update_pallet_head("main", None, &main, &RefPreconditions::NONE)
                        .unwrap();
                    pallet_utils::update_pallet_head("side", None, &side, &RefPreconditions::NONE)
                        .unwrap();
                    pallet_utils::write_position(&pallet_utils::BayPosition::new(
                        "main",
                        Some(main),
                    ))
                    .unwrap();
                    assert!(forklift_core::util::tombstone_utils::mark_served(false).unwrap());

                    (side, store_bare_parcel("pushed"))
                }
            };

            HeavyFixture { root, _scope: scope, side, pushed }
        }

        async fn send(&self, route: HeavyRoute, state: &Arc<AppState>) -> Response {
            let state = State(Arc::clone(state));

            match route {
                HeavyRoute::RefUpdate => post_ref_update(
                    state,
                    Extension(Principal::Open),
                    Path(ref_update_params("pushed")),
                    Json(RefUpdateRequest {
                        old_head: None,
                        new_head: self.pushed.clone(),
                        tombstone: None,
                    }),
                )
                .await
                .into_response(),
                HeavyRoute::RefDelete => delete_ref(
                    state,
                    Extension(Principal::Open),
                    Path(ref_update_params("side")),
                    Query(RefDeleteRequest { old_head: self.side.clone() }),
                )
                .await
                .into_response(),
                HeavyRoute::Trust => put_trust(
                    state,
                    Extension(Principal::Open),
                    Path(PathParams::new()),
                    Json(first_anchor(Vec::new())),
                )
                .await
                .into_response(),
                HeavyRoute::Batch => {
                    post_objects_batch(
                        state,
                        Path(PathParams::new()),
                        Json(MissingObjectsRequest { hashes: vec![self.pushed.clone()] }),
                    )
                    .await
                }
                HeavyRoute::Intact => {
                    post_objects_intact(
                        state,
                        Path(PathParams::new()),
                        Json(IntactObjectsRequest { hashes: vec![self.pushed.clone()] }),
                    )
                    .await
                }
            }
        }

        /// Whether the change `route` makes is in place.
        fn changed(&self, route: HeavyRoute) -> bool {
            match route {
                HeavyRoute::RefUpdate => {
                    pallet_utils::get_pallet_head("pushed").unwrap() == Some(self.pushed.clone())
                }
                HeavyRoute::RefDelete => pallet_utils::get_pallet_head("side").unwrap().is_none(),
                HeavyRoute::Trust => office_utils::read_trust_anchor().unwrap().is_some(),
                // A read changes nothing; its answer is checked by status alone.
                HeavyRoute::Batch | HeavyRoute::Intact => false,
            }
        }
    }

    /// At capacity, each Heavy route waits its bounded wait and is refused with a `503` that
    /// carries `Retry-After`, before it changes anything or counts a ref write. With the permit
    /// free again, the same request goes through, so the refusal is the cap's and not the fixture's.
    ///
    /// Reverts: drop `acquire_heavy` from a handler → that route's request lands (or answers 200)
    /// at capacity → red. Count the ref write before `acquire_heavy` → `ref_writes_started` moves
    /// on the refusal → red.
    #[tokio::test]
    async fn a_heavy_request_at_capacity_is_refused_for_now_and_changes_nothing() {
        let heavy = Arc::new(tokio::sync::Semaphore::new(1));
        let cases = [
            (HeavyRoute::RefUpdate, StatusCode::OK),
            (HeavyRoute::RefDelete, StatusCode::OK),
            (HeavyRoute::Trust, StatusCode::CREATED),
            (HeavyRoute::Batch, StatusCode::OK),
            (HeavyRoute::Intact, StatusCode::OK),
        ];

        for (route, served) in cases {
            let fixture = HeavyFixture::new(route);
            let state = heavy_capped_state(fixture.root.clone(), &heavy, HEAVY_TEST_WAIT);
            let handle = resolve_handle(&state, &PathParams::new()).unwrap();
            let started = handle.ref_writes_started.load(Ordering::SeqCst);

            let held = Arc::clone(&heavy).try_acquire_owned().unwrap();
            let refused = fixture.send(route, &state).await;

            assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE, "{route:?} at capacity");
            assert_eq!(
                refused
                    .headers()
                    .get(axum::http::header::RETRY_AFTER)
                    .map(|value| value.to_str().unwrap()),
                Some("10"),
                "{route:?}: a refusal for now says when to try again"
            );
            let body = body_text(refused).await;
            assert!(
                body.contains("The server is at capacity for costly requests. Try again shortly."),
                "{route:?}: {body}"
            );
            assert!(!fixture.changed(route), "{route:?}: the refused request changed nothing");
            assert_eq!(
                handle.ref_writes_started.load(Ordering::SeqCst),
                started,
                "{route:?}: no ref write was counted"
            );

            drop(held);
            let answered = fixture.send(route, &state).await;
            assert_eq!(answered.status(), served, "{route:?} with a permit free");
            assert!(
                fixture.changed(route) || matches!(route, HeavyRoute::Batch | HeavyRoute::Intact),
                "{route:?}: the admitted request made its change"
            );
            assert_eq!(heavy.available_permits(), 1, "{route:?}: the permit came back");

            drop((handle, state));
            let _ = forklift_core::util::file_utils::remove_dir_all(&fixture.root);
        }
    }

    /// A request that waited for a permit while its warehouse started draining is answered as
    /// drained once it is granted one, and changes nothing.
    ///
    /// Revert: drop the draining re-check from `acquire_heavy` → the push lands → red.
    #[tokio::test]
    async fn a_heavy_request_granted_while_its_warehouse_drains_is_refused_as_drained() {
        let fixture = HeavyFixture::new(HeavyRoute::RefUpdate);
        let heavy = Arc::new(tokio::sync::Semaphore::new(1));
        let state =
            heavy_capped_state(fixture.root.clone(), &heavy, std::time::Duration::from_secs(30));
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();
        let held = Arc::clone(&heavy).try_acquire_owned().unwrap();

        let push = tokio::spawn({
            let state = Arc::clone(&state);
            let pushed = fixture.pushed.clone();
            async move {
                post_ref_update(
                    State(state),
                    Extension(Principal::Open),
                    Path(ref_update_params("pushed")),
                    Json(RefUpdateRequest { old_head: None, new_head: pushed, tombstone: None }),
                )
                .await
                .into_response()
            }
        });

        // The request holds the warehouse once it has resolved it; on this one-thread runtime it
        // then runs until it waits for the permit.
        while Arc::strong_count(&handle) < 3 {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;

        handle.draining.store(true, Ordering::SeqCst);
        drop(held);
        let response = push.await.unwrap();
        handle.draining.store(false, Ordering::SeqCst);

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_text(response).await;
        assert!(
            body.contains(
                "briefly unavailable while content redacted or withheld from it is deleted"
            ),
            "{body}"
        );
        assert!(!fixture.changed(HeavyRoute::RefUpdate), "the push did not land");

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&fixture.root);
    }

    /// A request waiting for a permit on a warehouse that starts draining is refused at once, with
    /// the permit still taken, so it does not hold the drain open for the rest of its wait.
    ///
    /// Revert: wait for the permit without listening for the drain's wake → the request waits
    /// until a permit is free → the bounded join times out → red.
    #[tokio::test]
    async fn a_heavy_request_waiting_when_its_warehouse_drains_is_refused_at_once() {
        let fixture = HeavyFixture::new(HeavyRoute::RefUpdate);
        let heavy = Arc::new(tokio::sync::Semaphore::new(1));
        let state =
            heavy_capped_state(fixture.root.clone(), &heavy, std::time::Duration::from_secs(30));
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();
        let held = Arc::clone(&heavy).try_acquire_owned().unwrap();

        let push = tokio::spawn({
            let state = Arc::clone(&state);
            let pushed = fixture.pushed.clone();
            async move {
                post_ref_update(
                    State(state),
                    Extension(Principal::Open),
                    Path(ref_update_params("pushed")),
                    Json(RefUpdateRequest { old_head: None, new_head: pushed, tombstone: None }),
                )
                .await
                .into_response()
            }
        });

        while Arc::strong_count(&handle) < 3 {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;

        // What `drain` does to the warehouse's waiters.
        handle.draining.store(true, Ordering::SeqCst);
        handle.applies_wake.notify_waiters();
        let response = tokio::time::timeout(std::time::Duration::from_secs(5), push)
            .await
            .expect("the waiting request is refused without waiting for a permit")
            .unwrap();
        handle.draining.store(false, Ordering::SeqCst);

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_text(response).await;
        assert!(
            body.contains(
                "briefly unavailable while content redacted or withheld from it is deleted"
            ),
            "{body}"
        );
        assert!(!fixture.changed(HeavyRoute::RefUpdate), "the push did not land");
        assert_eq!(heavy.available_permits(), 0, "the permit is still the holder's");

        drop((held, handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&fixture.root);
    }

    /// A read of objects that waited for its permit while a ref write came to owe an apply is
    /// refused for now once it is granted one: it answers no content, and vouches for none, while
    /// an apply is owed, though it found none owed before it waited.
    ///
    /// Revert: drop either handler's check after its permit → it answers `200` → red.
    #[tokio::test]
    async fn a_read_granted_while_an_apply_is_owed_is_refused_for_now() {
        for route in [HeavyRoute::Batch, HeavyRoute::Intact] {
            a_read_granted_while_an_apply_is_owed(route).await;
        }
    }

    async fn a_read_granted_while_an_apply_is_owed(route: HeavyRoute) {
        let fixture = HeavyFixture::new(route);
        let heavy = Arc::new(tokio::sync::Semaphore::new(1));
        let state =
            heavy_capped_state(fixture.root.clone(), &heavy, std::time::Duration::from_secs(30));
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();
        assert!(!handle.applies_closed(), "no apply is owed before it waits");
        let held = Arc::clone(&heavy).try_acquire_owned().unwrap();

        let waiting = tokio::spawn({
            let state = Arc::clone(&state);
            let hashes = vec![fixture.pushed.clone()];
            async move {
                let (state, path) = (State(state), Path(PathParams::new()));
                match route {
                    HeavyRoute::Intact => {
                        post_objects_intact(state, path, Json(IntactObjectsRequest { hashes }))
                            .await
                    }
                    _ => {
                        post_objects_batch(state, path, Json(MissingObjectsRequest { hashes }))
                            .await
                    }
                }
            }
        });

        while Arc::strong_count(&handle) < 3 {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;

        // A ref write's apply owed, as `owe_apply` counts it.
        handle.applies_owed.fetch_add(1, Ordering::SeqCst);
        drop(held);
        let response = waiting.await.unwrap();
        handle
            .applies_discharged
            .fetch_max(handle.applies_owed.load(Ordering::SeqCst), Ordering::SeqCst);

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_text(response).await;
        assert!(
            body.contains(
                "unavailable while it settles which content redacted from it is no longer served"
            ),
            "{body}"
        );
        assert_eq!(heavy.available_permits(), 1, "the refused read gave its permit back");

        // The same question with nothing owed is answered.
        let answered = fixture.send(route, &state).await;
        assert_eq!(answered.status(), StatusCode::OK);

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&fixture.root);
    }

    /// A single-mode state on `root` that rebuilds its bundle after `lifts` lifts, whose Heavy cap
    /// is `heavy` and whose rebuild slots are `slots`.
    fn rebuilding_state(
        root: PathBuf,
        heavy: &Arc<tokio::sync::Semaphore>,
        slots: &Arc<tokio::sync::Semaphore>,
        lifts: u32,
    ) -> Arc<AppState> {
        Arc::new(AppState {
            heavy: Arc::clone(heavy),
            rebuilds: Arc::clone(slots),
            heavy_wait: HEAVY_TEST_WAIT,
            rebuild_after_lifts: Some(lifts),
            ..single_mode_state(root)
        })
    }

    /// Wait, bounded, until `done` holds.
    async fn eventually(what: &str, done: impl Fn() -> bool) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        while !done() {
            assert!(tokio::time::Instant::now() < deadline, "{what}");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// Whether `handle` has no rebuild running, waiting or asked for.
    fn rebuilds_settled(handle: &WarehouseHandle) -> bool {
        !handle.bundling.load(Ordering::SeqCst)
            && !handle.rebuild_queued.load(Ordering::SeqCst)
            && !handle.rebuild_again.load(Ordering::SeqCst)
    }

    /// With every rebuild slot taken, a lift past `rebuild_after_lifts` starts no build: its
    /// rebuild waits for a slot holding no reference to the warehouse, so a drain completes
    /// meanwhile. It waits in arrival order: a waiter queued after it (another warehouse's) gets
    /// the slot only after this build has started.
    ///
    /// Reverts: take a slot only when one is free → the rebuild never starts → red. Hold the
    /// warehouse while waiting → the drain times out → red.
    #[tokio::test]
    async fn a_rebuild_at_capacity_waits_its_turn_without_holding_the_warehouse() {
        let root = scratch_dir("rebuild-at-capacity");
        mark_warehouse(&root);
        let (heavy, slots) =
            (Arc::new(tokio::sync::Semaphore::new(4)), Arc::new(tokio::sync::Semaphore::new(1)));
        let state = rebuilding_state(root.clone(), &heavy, &slots, 2);
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();
        let held = Arc::clone(&slots).try_acquire_owned().unwrap();

        maybe_rebuild_bundle(&state, Arc::clone(&handle));
        maybe_rebuild_bundle(&state, Arc::clone(&handle));
        // The waiter's task runs and queues for the slot.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }

        assert!(!handle.bundling.load(Ordering::SeqCst), "no build started at capacity");
        assert!(handle.rebuild_queued.load(Ordering::SeqCst), "the rebuild waits for a slot");
        assert_eq!(handle.lifts_since_bundle.load(Ordering::SeqCst), 2, "the lift count is kept");
        assert!(
            drain(&state, &handle, std::time::Duration::from_secs(2)).await,
            "a drain completes"
        );
        undrain(&state, &handle);

        let later = Arc::clone(&slots).acquire_owned();
        tokio::pin!(later);
        assert!(
            tokio::time::timeout(std::time::Duration::ZERO, &mut later).await.is_err(),
            "the later waiter queues"
        );
        drop(held);
        let granted = tokio::time::timeout(std::time::Duration::from_secs(30), &mut later)
            .await
            .expect("the later waiter gets the slot after the build")
            .unwrap();

        assert_eq!(
            handle.lifts_since_bundle.load(Ordering::SeqCst),
            0,
            "the build started before the later waiter"
        );
        eventually("the rebuild settles", || rebuilds_settled(&handle)).await;
        drop(granted);
        assert_eq!(slots.available_permits(), 1, "the build gave its slot back");

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// At a Heavy cap of 1, a lift past `rebuild_after_lifts` asks for its rebuild while it holds
    /// the only Heavy permit itself, and the rebuild runs: it needs a rebuild slot, not that permit.
    /// End to end only; the build's use of the rebuild slots and not the Heavy cap is pinned by
    /// `an_ask_met_by_a_running_build_is_queued_when_that_build_ends`.
    #[tokio::test]
    async fn a_lift_with_the_only_permit_still_gets_its_rebuild() {
        let fixture = HeavyFixture::new(HeavyRoute::RefUpdate);
        let (heavy, slots) =
            (Arc::new(tokio::sync::Semaphore::new(1)), Arc::new(tokio::sync::Semaphore::new(1)));
        let state = rebuilding_state(fixture.root.clone(), &heavy, &slots, 1);
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();

        let response = fixture.send(HeavyRoute::RefUpdate, &state).await;
        assert_eq!(response.status(), StatusCode::OK);

        eventually("the lift's rebuild ran", || {
            handle.lifts_since_bundle.load(Ordering::SeqCst) == 0 && rebuilds_settled(&handle)
        })
        .await;
        assert_eq!(slots.available_permits(), 1, "the build gave its slot back");

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&fixture.root);
    }

    /// A rebuild asked again while a build runs gets a build of its own once the build ends, and
    /// waits for its slot behind a waiter queued before it (another warehouse's), holding no
    /// reference to the warehouse, so a drain completes meanwhile.
    ///
    /// Reverts: hold the warehouse while waiting → the waiter keeps the warehouse → red. Take a
    /// slot only when one is free → no build starts → red.
    #[tokio::test]
    async fn a_rebuild_asked_again_waits_its_turn_without_holding_the_warehouse() {
        let root = scratch_dir("rebuild-again-at-capacity");
        mark_warehouse(&root);
        let (heavy, slots) =
            (Arc::new(tokio::sync::Semaphore::new(4)), Arc::new(tokio::sync::Semaphore::new(1)));
        let state = rebuilding_state(root.clone(), &heavy, &slots, 1000);
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();
        let held = Arc::clone(&slots).try_acquire_owned().unwrap();

        rebuild_bundle(&state, Arc::clone(&handle), false);
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let other = Arc::clone(&slots).acquire_owned();
        tokio::pin!(other);
        assert!(
            tokio::time::timeout(std::time::Duration::ZERO, &mut other).await.is_err(),
            "the other waiter queues"
        );
        drop(held);

        // The first build has started; asked again now, its build waits behind the other waiter,
        // whether or not the first build has ended by then.
        eventually("the first build started", || {
            handle.lifts_since_bundle.load(Ordering::SeqCst) == 0
                && !handle.rebuild_again.load(Ordering::SeqCst)
        })
        .await;
        handle.lifts_since_bundle.store(7, Ordering::SeqCst);
        rebuild_bundle(&state, Arc::clone(&handle), true);
        let granted = tokio::time::timeout(std::time::Duration::from_secs(30), &mut other)
            .await
            .expect("the other waiter gets the slot after the first build")
            .unwrap();

        eventually("the first build let the warehouse go", || {
            !handle.bundling.load(Ordering::SeqCst) && Arc::strong_count(&handle) == 2
        })
        .await;
        assert!(
            handle.rebuild_queued.load(Ordering::SeqCst),
            "the second rebuild waits for a slot"
        );
        assert!(
            drain(&state, &handle, std::time::Duration::from_secs(2)).await,
            "a drain completes while the other waiter holds the slot"
        );
        undrain(&state, &handle);

        drop(granted);
        eventually("the second build ran", || {
            handle.lifts_since_bundle.load(Ordering::SeqCst) == 0 && rebuilds_settled(&handle)
        })
        .await;

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// A waiter granted while a build runs leaves its ask to that build, and the build's end
    /// queues it, so the ask gets a build of its own. That build holds its rebuild slot while it
    /// runs, and no Heavy permit: nothing else contends for either here, so a build that gave its
    /// slot back would see it free, and one that took a Heavy permit would see one fewer. The Heavy
    /// cap (3) separates from the slot count (1).
    ///
    /// Reverts: drop the re-check after a rebuild ends → the ask stays with no waiter and no
    /// build → red. Give the slot back before the build → red. Take the slot from the Heavy cap
    /// → red.
    #[tokio::test]
    async fn an_ask_met_by_a_running_build_is_queued_when_that_build_ends() {
        let root = scratch_dir("rebuild-ask-during-build");
        mark_warehouse(&root);
        let (heavy, slots) =
            (Arc::new(tokio::sync::Semaphore::new(3)), Arc::new(tokio::sync::Semaphore::new(1)));
        let state = rebuilding_state(root.clone(), &heavy, &slots, 1000);
        let handle = resolve_handle(&state, &PathParams::new()).unwrap();

        // A build runs, and has served the ask it started for.
        handle.bundling.store(true, Ordering::SeqCst);
        handle.lifts_since_bundle.store(7, Ordering::SeqCst);
        rebuild_bundle(&state, Arc::clone(&handle), true);
        eventually("the waiter was granted and stepped aside", || {
            !handle.rebuild_queued.load(Ordering::SeqCst) && slots.available_permits() == 1
        })
        .await;
        assert!(
            handle.rebuild_again.load(Ordering::SeqCst),
            "the ask is left to the running build"
        );
        assert_eq!(handle.lifts_since_bundle.load(Ordering::SeqCst), 7, "and no build served it");

        let free_during_build = Arc::new(std::sync::Mutex::new(None));
        {
            let (heavy, slots, seen) =
                (Arc::clone(&heavy), Arc::clone(&slots), Arc::clone(&free_during_build));
            BUNDLE_BUILD_TEST_SEAMS.lock().unwrap().insert(
                root.clone(),
                Box::new(move || {
                    *seen.lock().unwrap() =
                        Some((slots.available_permits(), heavy.available_permits()));
                }),
            );
        }

        // That build ends.
        finish_rebuild(&state, &handle);
        eventually("the ask got a build of its own", || {
            handle.lifts_since_bundle.load(Ordering::SeqCst) == 0 && rebuilds_settled(&handle)
        })
        .await;
        let (free_slots, free_heavy) = free_during_build.lock().unwrap().expect("the build ran");
        assert_eq!(free_slots, 0, "the build holds its slot while it runs");
        assert_eq!(free_heavy, 3, "the build holds no Heavy permit");

        drop((handle, state));
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    }

    /// Every function in non-test source that names `acquire_heavy`, by the function it is in.
    /// With them, every such function that calls `.run` on a binding named `permit`.
    #[derive(Default)]
    struct HeavyCallers {
        within: Vec<String>,
        found: BTreeSet<String>,
        running: BTreeSet<String>,
    }

    impl HeavyCallers {
        fn record(&mut self) {
            self.found.insert(self.within.last().cloned().unwrap_or_else(|| "<item>".to_string()));
        }
    }

    impl<'ast> syn::visit::Visit<'ast> for HeavyCallers {
        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            if !is_test_only(&item.attrs) {
                syn::visit::visit_item_mod(self, item);
            }
        }

        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            if !is_test_only(&item.attrs) {
                syn::visit::visit_item_impl(self, item);
            }
        }

        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            if !is_test_only(&item.attrs) {
                self.within.push(item.sig.ident.to_string());
                syn::visit::visit_item_fn(self, item);
                self.within.pop();
            }
        }

        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            if !is_test_only(&item.attrs) {
                self.within.push(item.sig.ident.to_string());
                syn::visit::visit_impl_item_fn(self, item);
                self.within.pop();
            }
        }

        fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
            if path.path.segments.last().is_some_and(|segment| segment.ident == "acquire_heavy") {
                self.record();
            }
            syn::visit::visit_expr_path(self, path);
        }

        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if call.method == "run"
                && matches!(&*call.receiver, syn::Expr::Path(path) if path.path.is_ident("permit"))
            {
                self.running
                    .insert(self.within.last().cloned().unwrap_or_else(|| "<item>".to_string()));
            }
            syn::visit::visit_expr_method_call(self, call);
        }

        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            if identifiers(syn::buffer::TokenBuffer::new2(mac.tokens.clone()))
                .iter()
                .any(|word| word == "acquire_heavy")
            {
                self.record();
            }
            syn::visit::visit_macro(self, mac);
        }
    }

    /// Every call to `check_admission` in non-test source, as the function it is in and the action
    /// it passes: the string literal, or `<expr>` for anything else. A mention inside a macro is
    /// recorded with the action `<macro>`, so a call hidden there is never missed.
    #[derive(Default)]
    struct AdmissionCallers {
        within: Vec<String>,
        found: BTreeSet<(String, String)>,
        /// Every function calling (or naming in a macro) `ask_admission` or `admit_in_layer`, with
        /// the one it calls: the two other ways to reach the hook.
        askers: BTreeSet<(String, String)>,
    }

    impl AdmissionCallers {
        fn here(&self) -> String {
            self.within.last().cloned().unwrap_or_else(|| "<item>".to_string())
        }

        fn record(&mut self, action: String) {
            let within = self.here();
            self.found.insert((within, action));
        }
    }

    impl<'ast> syn::visit::Visit<'ast> for AdmissionCallers {
        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            if !is_test_only(&item.attrs) {
                syn::visit::visit_item_mod(self, item);
            }
        }

        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            if !is_test_only(&item.attrs) {
                syn::visit::visit_item_impl(self, item);
            }
        }

        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            if !is_test_only(&item.attrs) {
                self.within.push(item.sig.ident.to_string());
                syn::visit::visit_item_fn(self, item);
                self.within.pop();
            }
        }

        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            if !is_test_only(&item.attrs) {
                self.within.push(item.sig.ident.to_string());
                syn::visit::visit_impl_item_fn(self, item);
                self.within.pop();
            }
        }

        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if matches!(&*call.func, syn::Expr::Path(path)
                if path.path.segments.last().is_some_and(|segment| segment.ident == "check_admission"))
            {
                let action = match call.args.iter().nth(3) {
                    Some(syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(action), .. })) => {
                        action.value()
                    }
                    _ => "<expr>".to_string(),
                };
                self.record(action);
            }
            if let syn::Expr::Path(path) = &*call.func {
                if let Some(callee) = path
                    .path
                    .segments
                    .last()
                    .map(|segment| segment.ident.to_string())
                    .filter(|callee| callee == "ask_admission" || callee == "admit_in_layer")
                {
                    let within = self.here();
                    self.askers.insert((within, callee));
                }
            }
            syn::visit::visit_expr_call(self, call);
        }

        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            let words = identifiers(syn::buffer::TokenBuffer::new2(mac.tokens.clone()));
            if words.iter().any(|word| word == "check_admission") {
                self.record("<macro>".to_string());
            }
            for callee in ["ask_admission", "admit_in_layer"] {
                if words.iter().any(|word| word == callee) {
                    let within = self.here();
                    self.askers.insert((within, format!("{callee} <macro>")));
                }
            }
            syn::visit::visit_macro(self, mac);
        }
    }

    /// I8. Each route's admission matches its shape and its handler: a public route is never
    /// admitted; a route the layer admits is authenticated, and ends in a pallet name exactly when
    /// its entry says so; and the handlers calling `check_admission`, with the action each passes,
    /// are exactly the `InHandler` routes' handlers with their actions. The scan reads server.rs
    /// alone: `check_admission` is private to it.
    ///
    /// Reverts: flip holds' `pallet_tail` → red; mark an `InHandler` route `Unadmitted` → red;
    /// pass another action from a handler, or call `check_admission` from a read handler → red;
    /// a handler asking through `ask_admission` itself → red.
    #[test]
    fn a_route_is_admitted_as_its_entry_says() {
        let source =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/server.rs")).unwrap();
        let file = syn::parse_file(&source).unwrap();
        let handlers = route_handlers(&file);
        let handler = |entry: &RouteEntry| {
            handlers[&(format!("{:?}", entry.verb), entry.path.to_string())].clone()
        };

        for entry in ROUTES {
            if entry.access == Access::Public {
                assert_eq!(entry.admission, Admission::Unadmitted, "public {}", entry.path);
            }

            if let Some((_, pallet_tail)) = entry.admission.in_layer() {
                assert_eq!(entry.access, Access::Authenticated, "{}", entry.path);
                assert_eq!(
                    pallet_tail,
                    entry.path.ends_with("/{*name}"),
                    "{} {:?}",
                    entry.path,
                    entry.admission
                );
            }
        }

        let mut callers = AdmissionCallers::default();
        syn::visit::Visit::visit_file(&mut callers, &file);

        let in_handler: BTreeSet<(String, String)> = ROUTES
            .iter()
            .filter_map(|entry| match entry.admission {
                Admission::InHandler(action) => Some((handler(entry), action.to_string())),
                _ => None,
            })
            .collect();
        assert_eq!(
            in_handler, callers.found,
            "InHandler routes' handlers and actions (left), check_admission calls (right)"
        );

        // The hook is reached only through those two doors: the layer through `admit_in_layer`,
        // called by `authenticate` alone, and a handler through `check_admission`, which never
        // caches. A handler calling `ask_admission` itself could cache a write.
        let askers: BTreeSet<(String, String)> = [
            ("authenticate", "admit_in_layer"),
            ("admit_in_layer", "ask_admission"),
            ("check_admission", "ask_admission"),
        ]
        .into_iter()
        .map(|(within, callee)| (within.to_string(), callee.to_string()))
        .collect();
        assert_eq!(callers.askers, askers, "the callers of ask_admission and admit_in_layer");

        // A literal, not read from ROUTES: changing how a route is admitted is an edit here too.
        let admissions: BTreeMap<String, Admission> = ROUTES
            .iter()
            .map(|entry| (format!("{} {}", verb_name(entry.verb), entry.path), entry.admission))
            .collect();
        let read = Admission::Read { pallet_tail: false };
        let fetch = Admission::Fetch { pallet_tail: false };
        let expected: BTreeMap<String, Admission> = [
            ("GET /warehouse", read),
            ("POST /objects/missing", read),
            ("POST /objects/intact", read),
            ("POST /objects/upload-targets", read),
            ("POST /objects/batch", fetch),
            ("GET /objects/{hash}", fetch),
            ("PUT /objects/{hash}", Admission::InHandler("upload")),
            ("PUT /withheld/{hash}/recipe", Admission::InHandler("upload")),
            ("GET /signatures/{hash}", fetch),
            ("PUT /signatures/{hash}", Admission::InHandler("upload")),
            ("PUT /trust", Admission::Unadmitted),
            ("POST /pallets/{*name}", Admission::InHandler("ref_update")),
            ("DELETE /pallets/{*name}", Admission::InHandler("ref_delete")),
            ("POST /holds/{*name}", Admission::Read { pallet_tail: true }),
            ("POST /resolve", read),
            ("GET /bundles/latest", fetch),
            ("PUT /warehouses/{warehouse}", Admission::InHandler("warehouse_create")),
            ("GET /healthz", Admission::Unadmitted),
        ]
        .into_iter()
        .map(|(route, admission)| (route.to_string(), admission))
        .collect();
        assert_eq!(admissions, expected);
    }

    /// Each `ROUTES` literal's handler, by its verb and path as the source spells them: the
    /// function `on(method, …)` is given, or `<closure>` for an inline one.
    fn route_handlers(file: &syn::File) -> BTreeMap<(String, String), String> {
        let routes = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Const(constant) if constant.ident == "ROUTES" => Some(constant),
                _ => None,
            })
            .expect("server.rs declares ROUTES");
        let syn::Expr::Reference(reference) = &*routes.expr else {
            panic!("ROUTES is not a slice literal")
        };
        let syn::Expr::Array(array) = &*reference.expr else {
            panic!("ROUTES is not an array literal")
        };
        let last_name = |path: &syn::ExprPath| path.path.segments.last().unwrap().ident.to_string();

        array
            .elems
            .iter()
            .map(|element| {
                let syn::Expr::Struct(entry) = element else {
                    panic!("a ROUTES entry that is not a struct literal")
                };
                let field = |name: &str| {
                    &entry.fields.iter()
                .find(|field| matches!(&field.member, syn::Member::Named(ident) if ident == name))
                .unwrap_or_else(|| panic!("a ROUTES entry with no {name}"))
                .expr
                };

                let syn::Expr::Path(verb) = field("verb") else {
                    panic!("a verb that is not a path")
                };
                let syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(path), .. }) = field("path")
                else {
                    panic!("a path that is not a string")
                };
                let syn::Expr::Closure(closure) = field("handler") else {
                    panic!("a handler that is not a closure")
                };
                let syn::Expr::Call(call) = &*closure.body else {
                    panic!("a handler closure that is not a call")
                };
                let handler = match call.args.last() {
                    Some(syn::Expr::Path(handler)) => last_name(handler),
                    _ => "<closure>".to_string(),
                };

                ((last_name(verb), path.value()), handler)
            })
            .collect()
    }

    /// The cost class each route declares matches its handler: a route is `Heavy` exactly when its
    /// handler calls `acquire_heavy`, and nothing but a Heavy route's handler calls it. Each of them
    /// also calls `.run` on a binding named `permit`, the one use [`HeavyPermit`] has, so its
    /// work runs with the permit inside. The scan reads server.rs alone: `acquire_heavy` is private
    /// to it, so no other file can call it. It checks that the calls are there, not where they sit
    /// or that the running permit is the one acquired; the capacity, drain and hang-up tests do.
    ///
    /// Reverts: mark `delete_ref` Light → red; drop `acquire_heavy` from a Heavy handler → red;
    /// call it from a Light one → red; run a Heavy handler's work with `tokio::spawn`, keeping the
    /// permit in the request → red.
    #[test]
    fn a_route_is_heavy_exactly_when_its_handler_calls_acquire_heavy() {
        let source =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/server.rs")).unwrap();
        let file = syn::parse_file(&source).unwrap();
        let handlers = route_handlers(&file);
        assert_eq!(handlers.len(), ROUTES.len(), "every ROUTES entry read from the source once");

        let mut callers = HeavyCallers::default();
        syn::visit::Visit::visit_file(&mut callers, &file);

        let heavy: BTreeSet<String> = ROUTES
            .iter()
            .filter(|entry| entry.cost == Cost::Heavy)
            .map(|entry| handlers[&(format!("{:?}", entry.verb), entry.path.to_string())].clone())
            .collect();

        assert_eq!(
            heavy, callers.found,
            "Heavy routes' handlers (left), functions calling acquire_heavy (right)"
        );
        assert_eq!(
            callers.found, callers.running,
            "functions calling acquire_heavy (left), functions running on `permit` (right)"
        );

        // A literal, not read from ROUTES: making a route Heavy or Light is an edit here too.
        let expected: BTreeSet<String> = [
            "delete_ref",
            "post_objects_batch",
            "post_objects_intact",
            "post_ref_update",
            "put_trust",
        ]
        .map(str::to_string)
        .into();
        assert_eq!(heavy, expected, "the Heavy routes");
    }

    /// The functions outside tests in server.rs that name each path or method: a path's last
    /// segment (a call, or a function passed by name), `tokio::spawn` under that key whatever the
    /// path spells between, and a method call under `.<name>`.
    #[derive(Default)]
    struct NamedBy {
        within: Vec<String>,
        names: BTreeMap<String, BTreeSet<String>>,
    }

    impl NamedBy {
        fn of(file: &syn::File) -> Self {
            let mut named = NamedBy::default();
            syn::visit::Visit::visit_file(&mut named, file);
            named
        }

        fn record(&mut self, name: String) {
            let within = self.within.last().cloned().unwrap_or_else(|| "<item>".to_string());
            self.names.entry(name).or_default().insert(within);
        }

        fn by(&self, name: &str) -> BTreeSet<String> {
            self.names.get(name).cloned().unwrap_or_default()
        }
    }

    impl<'ast> syn::visit::Visit<'ast> for NamedBy {
        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            if !is_test_only(&item.attrs) {
                syn::visit::visit_item_mod(self, item);
            }
        }

        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            if !is_test_only(&item.attrs) {
                syn::visit::visit_item_impl(self, item);
            }
        }

        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            if !is_test_only(&item.attrs) {
                self.within.push(item.sig.ident.to_string());
                syn::visit::visit_item_fn(self, item);
                self.within.pop();
            }
        }

        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            if !is_test_only(&item.attrs) {
                self.within.push(item.sig.ident.to_string());
                syn::visit::visit_impl_item_fn(self, item);
                self.within.pop();
            }
        }

        fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
            let segments: Vec<String> =
                path.path.segments.iter().map(|segment| segment.ident.to_string()).collect();

            if let Some(last) = segments.last() {
                let name = match segments.first().is_some_and(|first| first == "tokio")
                    && last == "spawn"
                {
                    true => "tokio::spawn".to_string(),
                    false => last.clone(),
                };
                self.record(name);
            }
            syn::visit::visit_expr_path(self, path);
        }

        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            self.record(format!(".{}", call.method));
            syn::visit::visit_expr_method_call(self, call);
        }

        // syn leaves a macro's tokens unparsed, so a call inside `format!` would go unseen. Its
        // arguments are read as expressions where they parse as a comma-separated list, as every
        // formatting and logging macro's do. One whose do not (`tokio::select!`) has every
        // identifier in its tokens recorded as a name, so nothing in it goes unseen: a method
        // there is recorded under its bare name, not `.<name>`.
        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            type Args = syn::punctuated::Punctuated<syn::Expr, syn::Token![,]>;

            match mac.parse_body_with(Args::parse_terminated) {
                Ok(args) => {
                    let mut inner = NamedBy {
                        within: self.within.clone(),
                        names: std::mem::take(&mut self.names),
                    };

                    for arg in &args {
                        syn::visit::Visit::visit_expr(&mut inner, arg);
                    }
                    self.names = inner.names;
                }
                Err(_) => {
                    for word in identifiers(syn::buffer::TokenBuffer::new2(mac.tokens.clone())) {
                        self.record(word);
                    }
                }
            }
            syn::visit::visit_macro(self, mac);
        }
    }

    /// Which function names each storage wrapper is a literal here, so a new site of one is an
    /// edit to this test that has to choose between them: the functions naming `spawn_blocking`,
    /// `scoped_storage_task` and the background `blocking`, none of the last a route handler; the
    /// request wrappers named only by handlers and by `resolve_warehouse`, itself named by handlers only; `reraise_storage_panic` named only by
    /// `reported_request_failure`, and its `_when` only by it and [`HeavyPermit::run_when`], so no
    /// handler answers a task's failure itself; and a redaction apply's failure disposed of (`raise` or `reported`) by every
    /// caller of `apply_discharging`. Macro tokens are read too.
    ///
    /// It pins names, not flow, and proves no absence of masking: a task boundary between a
    /// handler and its wrapper (a `tokio::spawn` whose `JoinError` the handler answers, a helper
    /// in between) passes it. A debug build's [`StoragePanic`] catches that shape at run time
    /// instead, when the swallowed panic is dropped still armed (`a_storage_panic_a_reply_swallows_…`);
    /// what may disarm one, or format a storage task's failure, is pinned here. That a raise comes
    /// after its settling is the behavioural tests' (`a_debug_build_raises_…`).
    ///
    /// Reverts: a handler on `blocking` → its literal set fails; a bare `spawn_blocking` in a
    /// handler → the `spawn_blocking` set fails; a redaction round that drops the apply's failure
    /// with `_` → the `.reported` set fails; arguments that parse left unvisited (the fallback is
    /// not reached for them) → `run_when`'s raise inside `format!` is unseen → red; a handler
    /// raising a `JoinError` itself, or `run_when` formatting one without raising → a raising set
    /// fails;
    /// `blocking` named only inside a `tokio::select!` in a handler → its literal set fails; with
    /// the unparsed-macro fallback removed as well, the same plant passes unseen; a helper that
    /// formats and disarms a storage panic on a handler's path → the two disarm/format sets fail.
    #[test]
    fn storage_wrappers_are_named_where_this_test_pins_them() {
        let source =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/server.rs")).unwrap();
        let file = syn::parse_file(&source).unwrap();
        let handlers: BTreeSet<String> = route_handlers(&file).into_values().collect();
        let named = NamedBy::of(&file);
        let set = |names: &[&str]| -> BTreeSet<String> {
            names.iter().map(|name| name.to_string()).collect()
        };

        assert_eq!(
            named.by("spawn_blocking"),
            set(&[
                "delete_applied_content",
                "request_blocking_unscoped",
                "retake_store_access",
                "run_rebuild",
                "scoped_storage_task",
            ]),
            "the functions spawning blocking work"
        );
        assert_eq!(
            named.by("scoped_storage_task"),
            set(&[
                "apply_redactions",
                "blocking",
                "delete_ref",
                "post_ref_update",
                "request_blocking",
            ]),
            "the functions taking a storage task's raw result"
        );
        assert_eq!(
            named.by("blocking"),
            set(&[
                "delete_applied_content",
                "level_served_copy",
                "start_serving",
                "watch_withheld",
            ]),
            "the functions reporting a storage task's panic"
        );
        assert!(
            named.by("blocking").is_disjoint(&handlers),
            "no route handler reports a storage panic"
        );

        let request_wrapped: BTreeSet<String> = named
            .by("request_blocking")
            .union(&named.by("request_blocking_unscoped"))
            .cloned()
            .collect();
        assert!(
            named.by("resolve_warehouse").is_subset(&handlers),
            "only route handlers resolve a warehouse"
        );
        let raising: BTreeSet<String> =
            handlers.union(&set(&["resolve_warehouse"])).cloned().collect();
        assert!(
            !request_wrapped.is_empty() && request_wrapped.is_subset(&raising),
            "only route handlers raise through a request wrapper: {request_wrapped:?}"
        );

        assert_eq!(
            named.by("reraise_storage_panic"),
            set(&["reported_request_failure"]),
            "the functions raising a request's storage task's panic"
        );
        assert_eq!(
            named.by("reraise_storage_panic_when"),
            set(&["reraise_storage_panic", "run_when"]),
            "the functions raising a request's task's panic: a storage task's and a Heavy permit's"
        );

        // A redaction apply's failure: raised where a write's answer waits for it, reported where
        // a run's does, and dropped nowhere.
        assert_eq!(named.by("apply_redactions"), set(&["apply_discharging"]));
        assert_eq!(named.by(".raise"), set(&["after_failed_ref_write", "after_ref_write"]));
        assert_eq!(named.by(".reported"), set(&["redaction_round"]));
        let disposed: BTreeSet<String> =
            named.by(".raise").union(&named.by(".reported")).cloned().collect();
        assert_eq!(
            named.by("apply_discharging"),
            disposed,
            "every apply's caller disposes of its failure"
        );
        let raising_callers: BTreeSet<String> = named
            .by("after_ref_write")
            .union(&named.by("after_failed_ref_write"))
            .cloned()
            .collect();
        assert!(
            raising_callers.is_subset(&handlers),
            "only route handlers await an apply they raise: {raising_callers:?}"
        );

        // A storage panic disarmed only at a request's boundary (its future's `poll`) and by the
        // background dispositions; formatted only where it is then raised or disposed of.
        assert_eq!(
            named.by("disarm_storage_panic"),
            set(&["blocking", "poll", "reported"]),
            "the functions disarming a storage panic"
        );
        assert_eq!(
            named.by("storage_task_failed"),
            set(&["apply_discharging", "blocking", "reported_request_failure"]),
            "the functions formatting a storage task's failure"
        );
    }

    /// `serve`'s capacity: a set value is used as given; zero, and more than the semaphore can
    /// hold, are refused naming the flag and the key; unset is the host's parallelism, or 4 on a
    /// host that reports none. The host's 7 and the limit's 9 separate from the fallback 4 and from
    /// every set value here, so no arm passes on another's value.
    ///
    /// Reverts: accept zero → no error → red; default to a constant → `Ok(4)` for the host's 7 →
    /// red; drop the semaphore bound → `Ok(10)` → red; read the host in place of the given
    /// parallelism → `heavy_capacity`'s wiring is the last assertion.
    #[test]
    fn the_heavy_capacity_is_the_setting_or_the_hosts_parallelism() {
        assert_eq!(heavy_capacity_when(Some(3), Some(7), 9), Ok(3));
        assert_eq!(heavy_capacity_when(Some(9), Some(7), 9), Ok(9));
        assert_eq!(heavy_capacity_when(None, Some(7), 9), Ok(7));
        assert_eq!(heavy_capacity_when(None, None, 9), Ok(4));

        let error = heavy_capacity_when(Some(0), Some(7), 9).unwrap_err();
        assert!(
            error.starts_with(
                "--max-heavy-requests (\"max_heavy_requests\" in the config file) is 0, \
            which would refuse every ref update"
            ),
            "{error}"
        );

        let error = heavy_capacity_when(Some(10), Some(7), 9).unwrap_err();
        assert_eq!(
            error,
            "--max-heavy-requests (\"max_heavy_requests\" in the config file) is 10, more than \
            this server can count; the most it accepts is 9."
        );

        // On this host: its own parallelism, read where `serve` reads it.
        let parallelism = std::thread::available_parallelism().map(usize::from).ok();
        assert_eq!(heavy_capacity(None), Ok(parallelism.unwrap_or(4)));
    }

    /// Reached through a `ServeOptions` built directly, not only through `main.rs`'s readers.
    ///
    /// Revert: drop the `heavy_capacity` call from `serve` → the zero passes and the root is
    /// resolved instead → red.
    #[tokio::test]
    async fn serve_refuses_a_max_heavy_requests_of_zero() {
        let options =
            ServeOptions { max_heavy_requests: Some(0), open: true, ..bare_serve_options() };
        let error = serve(options).await.unwrap_err();

        assert!(
            error.starts_with(
                "--max-heavy-requests (\"max_heavy_requests\" in the config file) is 0"
            ),
            "{error}"
        );
    }

    /// Each request limit of a `ServeOptions` reaches the server's limits as its own class: a
    /// limit under the minimum is refused at startup, naming the flag it came from.
    ///
    /// Reverts: build the limits from neither option → both start → red; swap the two → each names
    /// the other's flag → red.
    #[tokio::test]
    async fn serve_builds_its_request_limits_from_its_options() {
        let light =
            ServeOptions { light_requests_per_minute: Some(2), open: true, ..bare_serve_options() };
        let error = serve(light).await.unwrap_err();
        assert!(error.starts_with("--light-requests-per-minute (\"light_requests_per_minute\" in the config file) is 2"), "{error}");

        let heavy =
            ServeOptions { heavy_requests_per_minute: Some(3), open: true, ..bare_serve_options() };
        let error = serve(heavy).await.unwrap_err();
        assert!(error.starts_with("--heavy-requests-per-minute (\"heavy_requests_per_minute\" in the config file) is 3"), "{error}");
    }
}
