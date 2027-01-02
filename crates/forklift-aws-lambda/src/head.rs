//! The protocol handler: one method per `REMOTE_PROTOCOL.md` endpoint, generic over the
//! two stores. This is the "real handler logic" the whole protocol suite exercises — the
//! same code the AWS Lambda control-plane function calls, only over S3 + DynamoDB instead
//! of the in-memory fakes.
//!
//! The methods return provider-agnostic outcomes ([`Status`](crate::Status) via
//! [`HeadError`](crate::HeadError), or a redirect URL); the runtime adapter — `lambda_http`
//! for AWS — maps them onto HTTP. Byte-plane endpoints (`GET`/`PUT` object) can answer
//! with a `307` redirect to a presigned storage URL when the [`ObjectStore`] is S3-backed,
//! exactly as the protocol's redirect room allows.
//!
//! Authentication is the adapter's concern (`entrypoint::authenticate`, with an optional API
//! Gateway authorizer on top of it): it resolves who is calling to a [`Principal`], which every
//! mutating method here takes. Authorization is this type's: each mutating method judges its caller
//! with the office authority rules shared with `forklift-server`
//! (`forklift_core::util::authority_utils`), against the office state it reads for itself. An
//! upload (`upload_targets`, `object_put`, `signature_put`, `commit_lift`) is refused to an
//! operator the office does not enroll and to a reader; a ref update is refused to an operator
//! whose role and pallet grants do not admit that pallet, and so is a pallet delete; a trust
//! re-genesis is refused to every operator, since its authority comes from the very chain being
//! replaced. The shared bearer ([`Principal::Static`]) and an open head ([`Principal::Open`]) are
//! the deployment's own credential, and pass every rule.
//!
//! The content invariants hold on top of that, for every caller alike: hash-verified objects, a
//! fast-forward-only CAS (a delete moves no head: it leaves a tombstone at the head it removes),
//! and — on a trusted warehouse — the full offline audit (the signed office chain, and for any
//! non-office pallet its pushed history's own signature validity) before a ref moves. See
//! [`Head::ref_update`]'s own doc comment and `docs/DEPLOYMENT.md`'s "What the bearer tokens do —
//! and do not — control".
//!
//! **Every method here is synchronous and must be called from a blocking thread**
//! (`tokio::task::spawn_blocking`), exactly as `forklift-server` runs its handlers' storage
//! work. It mirrors objects into a thread-local-scoped scratch and runs `forklift_core`'s
//! audit inside that scope, so the call must never migrate between threads mid-flight; and
//! tokio refuses to let a runtime worker block on the futures an SDK-backed store bridges.
//! See `blocking.rs`.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use forklift_core::enums::object_type::ObjectType;
use forklift_core::error::{CoreError, RefusalCode};
use forklift_core::model::parcel::Parcel;
use forklift_core::model::remote::{
    BATCH_BYTE_BUDGET, HoldAnswer, IntactObjectsResponse, MAX_MISSING_BATCH, PROTOCOL_VERSION,
    REFUSAL_NOT_AN_OBJECT_HASH, RefUpdateRequest, TrustAnchorDto, UploadTargetsResponse,
    WarehouseInfo, WithheldIntake,
};
use forklift_core::model::tree_item::TreeItem;
use forklift_core::util::audit_utils::{ChunkProbe, ObjectProbe};
use forklift_core::util::authority_utils::{self, Denied, Principal};
use forklift_core::util::file_utils::{Decided, ReadFault};
use forklift_core::util::haul_utils::{self, HAUL_PALLET_NAME};
use forklift_core::util::office_utils::{self, OFFICE_PALLET_NAME, OfficeState, TrustAnchor};
use forklift_core::util::pallet_utils::{PalletNamespace, PalletRef, RefUpdateError};
use forklift_core::util::redaction_utils::{self, REDACTIONS_PALLET_NAME};
use forklift_core::util::sealed_utils::Tolerated;
use forklift_core::util::{
    audit_utils, bundle_utils, file_utils, merge_utils, meta_tree, object_utils, pallet_utils,
    sign_utils,
};

use crate::deadline::Deadline;
use crate::error::{HeadError, HeadResult};
use crate::format::fenced;
use crate::reissue::{affords_attempt, reissue};
use crate::scratch::{
    Mirror, MirroredObjects, Scratch, forget_unreadable, is_unreadable, materialize,
    materialize_state,
};
use crate::store::{
    CasOutcome, ExpectedHead, ObjectAccess, ObjectStore, OfficePrecondition, OffloadedResponse,
    PromoteOutcome, PutTarget, RedactionsPrecondition, RefHead, RefStore, SealLift,
    SignatureOutcome, TransientCause, TrustOutcome, TrustWriteOutcome,
};

mod chunks;
mod read_ahead;
mod redaction;
mod seal;
mod withholding;

use read_ahead::ReadAhead;

pub use chunks::{
    ROUND_RETRY_AFTER_SECONDS, Withheld, fixture_items as chunk_fixture_items,
    items_read as chunk_items_read, refuses_promotion as chunk_promotion_refused,
};
pub use redaction::{
    AppliedCopies, delete_if_applied_served as delete_if_redaction_applied,
    is_applied as redaction_applied, record_state as redaction_record,
};
pub use seal::{
    SEAL_CLOCK_SKEW_SECONDS, SEAL_INSTALL_RESERVE, SEAL_LIFT_RESERVE, TRUST_SEAL_LEASE_SECONDS,
    fixture_item as trust_seal_fixture_item, reads_lifted as trust_seal_reads_lifted,
    sealed_item as trust_seal_sealed_item,
};

/// The `genesis` of a stored anchor's bytes.
///
/// Used only to name the incumbent in a refusal message. Bytes that will not decode yield `None`
/// rather than an error: the refusal is already decided by the time this is called, so a
/// malformed incumbent must degrade the message, never the outcome.
fn genesis_of(json: &str) -> Option<String> {
    serde_json::from_str::<TrustAnchorDto>(json).ok().map(|dto| dto.genesis)
}

/// An office authority rule's refusal, as the `403` it is.
fn forbidden(Denied(message): Denied) -> HeadError {
    HeadError::forbidden(message)
}

/// How the head answers a byte read: the bytes, or a redirect to a storage URL.
#[derive(Debug)]
pub enum ObjectReadResult {
    /// The object bytes (the head serves them itself).
    Bytes(Vec<u8>),
    /// Follow this presigned URL for the bytes (`307`).
    Redirect(String),
}

/// How the head answers an object upload: it was stored, or the bytes go to a storage URL.
#[derive(Debug)]
pub enum ObjectWriteResult {
    /// The head stored the bytes directly; `true` if newly created.
    Stored { created: bool },
    /// Upload the bytes to this presigned URL (`307`).
    Redirect(String),
}

/// How the head answers a `batch` request.
#[derive(Debug)]
pub struct BatchResult {
    /// Where the bundle is.
    pub delivery: BatchDelivery,
    /// Why the head stopped before looking for every requested object, if it did. The router
    /// marks the answer with it (`Forklift-Batch`).
    pub cut: Option<BatchCut>,
}

/// Why a `batch` answer stopped before looking for every requested object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchCut {
    /// The bundle reached [`BATCH_BYTE_BUDGET`]; the client asks again for the rest.
    Budget,
    /// The invocation deadline came within [`BATCH_ANSWER_RESERVE`]; the client fetches the rest
    /// one object at a time.
    Deadline,
}

/// Where a `batch` bundle is: the bytes themselves, or a presigned `GET` for them.
#[derive(Debug)]
pub enum BatchDelivery {
    /// The bundle-format stream (the head serves it itself).
    Bundle(Vec<u8>),
    /// Follow this presigned URL for the bundle. The router answers `303` (not `307`/`308`):
    /// this request was a `POST`, but the target is always a presigned `GET`, so the client
    /// must switch methods rather than replay the `POST` — which would fail signature
    /// verification against a `GET`-only presigned URL.
    Redirect(String),
}

/// The outcome of establishing (or resetting) trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustResult {
    /// A new anchor was planted, or a re-genesis replaced the old one (`201`).
    Established,
    /// The identical anchor was already present (`200`).
    Unchanged,
}

/// What adopts the office history an anchor names ([`Head::require_adopted_history`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Adopting {
    /// A first anchor: every clone of this warehouse fetches that history from here, so each record
    /// of it has to be one this head serves.
    FirstAnchor,

    /// A re-genesis over the office this head holds already, which no clone can fetch whether the
    /// reset lands or not where a record of it was taken down. A takedown is never lifted, so
    /// refusing would take away the reset for good.
    Regenesis,
}

/// Where a request's scratch warehouse comes from.
enum ScratchSource {
    /// A fresh directory per request, removed when the request ends.
    Ephemeral,
    /// The process-global scratch for this warehouse, reused across warm invocations.
    Pooled(String),
}

/// Office states the authority rules have read, by office head. An office head is a content
/// hash, so the state at one is the same in every warehouse and at every later time: an entry is
/// never stale, only evicted. It spares an operator's every upload the office tree walk.
static OFFICE_STATES: OnceLock<Mutex<HashMap<String, OfficeState>>> = OnceLock::new();

/// How many office states [`OFFICE_STATES`] keeps; past it, one is dropped to make room.
const MAX_CACHED_OFFICE_STATES: usize = 32;

/// How long before the invocation deadline a holds walk stops, leaving the time to answer and one
/// read round already in flight to finish.
const HOLDS_ANSWER_RESERVE: std::time::Duration = std::time::Duration::from_secs(3);

/// How long before the invocation deadline a `batch` stops reading objects from the store, leaving
/// the time to finish the round of reads already in flight, carry the objects in hand and those the
/// scratch holds, offload the bundle and answer. A 37.5 MiB answer took about 1.4 s cold on a
/// 512 MB function (docs/DEPLOYMENT.md "Memory sizing"), so this covers the byte budget plus one
/// maximal object more than twice over.
pub const BATCH_ANSWER_RESERVE: std::time::Duration = std::time::Duration::from_secs(10);

/// How long before the invocation deadline [`Head::intact`] starts no further round of reads,
/// leaving the time to finish one. A round is at most 16 MiB, or one object of up to 64 MiB. A
/// 37.5 MiB answer took about 1.4 s cold on a 512 MB function (docs/DEPLOYMENT.md "Memory sizing"),
/// so the largest object takes an estimated 2.4 s, and this is twice that. Not measured.
pub const INTACT_ANSWER_RESERVE: std::time::Duration = std::time::Duration::from_secs(5);

/// How many times a pallet delete decides afresh when its commit is refused because the office or
/// the anchor moved underneath it — the direct head's bound for the same loop. Only the last
/// attempt's refusal is answered.
const DELETE_ATTEMPTS: usize = 3;

/// How many times a ref update checks its new head against `@redactions` again because a
/// redaction was recorded between the check and the commit, before it answers `409` (sooner when
/// the invocation's window affords no other).
const REDACTION_ATTEMPTS: usize = 3;

/// The time a ref update keeps, past another redaction check's own, to answer in before the
/// invocation deadline.
const REDACTION_ANSWER_RESERVE: std::time::Duration = std::time::Duration::from_secs(3);

/// The serverless protocol handler over an [`ObjectStore`] and a [`RefStore`].
pub struct Head<O: ObjectStore, R: RefStore> {
    pub objects: O,
    pub refs: R,
    scratch: ScratchSource,
    /// When the invocation this head serves must have answered by. A transient refusal is
    /// re-issued only while what remains covers the wait and one more attempt (see
    /// `reissue.rs`); `None` keeps the attempt cap and skips that check.
    deadline: Option<Deadline>,
    /// When a `batch` answer stops: past this many object bytes, or this close to `deadline`.
    batch_byte_budget: u64,
    batch_answer_reserve: std::time::Duration,
    /// When set, how many object reads one request's redaction scans may spend in all: a test's
    /// knob, so a scan spans requests. `None` bounds them by `deadline` alone.
    scan_step_limit: Option<usize>,
    /// How long an announced chunk round waits before its census, in seconds: `chunks::ROUND_WAIT`
    /// but in a test.
    chunk_round_wait: u64,
}

impl<O: ObjectStore, R: RefStore> Head<O, R> {
    /// Assemble a head over the two stores, mirroring into a fresh scratch per request.
    ///
    /// It has no invocation deadline, so a transient refusal is re-issued up to the attempt cap
    /// without a window check; [`with_deadline`](Self::with_deadline) adds one.
    pub fn new(objects: O, refs: R) -> Head<O, R> {
        Head {
            objects,
            refs,
            scratch: ScratchSource::Ephemeral,
            deadline: None,
            batch_byte_budget: BATCH_BYTE_BUDGET,
            batch_answer_reserve: BATCH_ANSWER_RESERVE,
            scan_step_limit: None,
            chunk_round_wait: chunks::ROUND_WAIT,
        }
    }

    /// Assemble a head that reuses one scratch warehouse across warm invocations, so the
    /// audit mirror is paid once per container rather than once per request.
    ///
    /// `warehouse_id` must identify the warehouse these stores serve, and nothing else: an
    /// object found in the scratch is treated as present in the object store, and that
    /// inference is only sound within one warehouse (see [`Scratch::shared`]).
    ///
    /// `deadline` is when the invocation must have answered by — on Lambda, the runtime
    /// context's deadline. It is required here, unlike on [`new`](Self::new), because this is the
    /// constructor the deployed function uses, and a head re-issuing transactions blind to its
    /// window could spend it and leave the gateway to answer `504` instead of this head a `503`.
    pub fn pooled(
        objects: O,
        refs: R,
        warehouse_id: impl Into<String>,
        deadline: SystemTime,
    ) -> Head<O, R> {
        Head {
            objects,
            refs,
            scratch: ScratchSource::Pooled(warehouse_id.into()),
            deadline: Some(deadline.into()),
            batch_byte_budget: BATCH_BYTE_BUDGET,
            batch_answer_reserve: BATCH_ANSWER_RESERVE,
            scan_step_limit: None,
            chunk_round_wait: chunks::ROUND_WAIT,
        }
    }

    /// The same head, bounded by an invocation deadline.
    pub fn with_deadline(self, deadline: impl Into<Deadline>) -> Head<O, R> {
        Head { deadline: Some(deadline.into()), ..self }
    }

    /// The same head, with its `batch` answers bounded by `byte_budget` object bytes and stopping
    /// `answer_reserve` before the invocation deadline, in place of [`BATCH_BYTE_BUDGET`] and
    /// [`BATCH_ANSWER_RESERVE`].
    pub fn with_batch_limits(
        self,
        byte_budget: u64,
        answer_reserve: std::time::Duration,
    ) -> Head<O, R> {
        Head { batch_byte_budget: byte_budget, batch_answer_reserve: answer_reserve, ..self }
    }

    /// The scratch warehouse this request mirrors into.
    fn scratch(&self) -> Result<Arc<Scratch>, String> {
        match &self.scratch {
            ScratchSource::Ephemeral => Scratch::new().map(Arc::new),
            ScratchSource::Pooled(warehouse_id) => Scratch::shared(warehouse_id),
        }
    }

    /// The office pallet's live head, or `None` while it is unborn. Meta pallets are never
    /// deleted, so the office has no tombstone to read.
    fn read_office_head(&self) -> HeadResult<Option<String>> {
        Ok(self
            .refs
            .get_head(PalletNamespace::Meta, OFFICE_PALLET_NAME)
            .map_err(HeadError::internal)?
            .live()
            .map(str::to_string))
    }

    /// The office state at an office head **already read once by the caller**, for the
    /// authority rules: the head's whole tree is mirrored into the scratch and read there, the
    /// stored state as `forklift-server` reads it (no chain verification — the ref update's
    /// audit verifies the chain it commits on), then kept in [`OFFICE_STATES`]. An unborn
    /// office, and an untrusted warehouse (whose office the rules never consult), are the empty
    /// state.
    fn office_state_at(
        &self,
        anchor: &Option<TrustAnchor>,
        office_head: Option<&str>,
    ) -> HeadResult<OfficeState> {
        let empty = OfficeState { users: Vec::new(), keys: Vec::new() };

        let (Some(_), Some(office_head)) = (anchor, office_head) else {
            return Ok(empty);
        };

        let states = OFFICE_STATES.get_or_init(|| Mutex::new(HashMap::new()));

        if let Some(state) =
            states.lock().map_err(|e| HeadError::internal(e.to_string()))?.get(office_head)
        {
            return Ok(state.clone());
        }

        let scratch = self.scratch().map_err(HeadError::internal)?;

        let state = scratch.scoped(|| {
            materialize_state(&self.objects, office_head, &mut Mirror::default())?;
            office_utils::read_office_state_of(office_head).map_err(HeadError::internal)
        })?;

        let mut states = states.lock().map_err(|e| HeadError::internal(e.to_string()))?;
        if states.len() >= MAX_CACHED_OFFICE_STATES {
            if let Some(evicted) = states.keys().next().cloned() {
                states.remove(&evicted);
            }
        }
        states.insert(office_head.to_string(), state.clone());

        Ok(state)
    }

    /// Authorize an upload: may this caller put bytes (objects, signatures, a staged lift) into
    /// this warehouse at all? Only an operator is judged against the office, so only an operator
    /// pays the reads. Nothing here is committed against the state read, so it is read fresh.
    fn require_uploader(&self, caller: &Principal) -> HeadResult<()> {
        if !matches!(caller, Principal::Operator(_)) {
            return Ok(());
        }

        let anchor = self.refs.get_trust().map_err(HeadError::internal)?.map(|(anchor, _)| anchor);

        let office_head = match anchor {
            Some(_) => self.read_office_head()?,
            None => None,
        };

        let office_state = self.office_state_at(&anchor, office_head.as_deref())?;

        authority_utils::may_upload(caller, &anchor, &office_state).map_err(forbidden)
    }

    /// `GET /v1/warehouse` — the handshake: protocol version, refs and trust.
    pub fn handshake(&self) -> HeadResult<WarehouseInfo> {
        let withholding = self.withholding()?;
        let redactions = self.served_redactions()?;

        // A withheld recipe settling journaled starts its chunk round too; the redactions advanced
        // it already when there are any.
        if redactions.is_empty() && withholding.has_recipe() {
            self.advance_round_logged();
        }

        let listing = self.refs.list_refs().map_err(HeadError::internal)?;
        let pallets: BTreeMap<String, String> = listing
            .live
            .into_iter()
            .map(|(pallet_ref, head)| (pallet_ref.to_wire(), head))
            .collect();
        let tombstones: BTreeMap<String, String> = listing
            .tombstones
            .into_iter()
            .map(|(pallet_ref, head)| (pallet_ref.to_wire(), head))
            .collect();

        Ok(WarehouseInfo {
            protocol: PROTOCOL_VERSION.to_string(),
            default_pallet: self.refs.default_pallet().map_err(HeadError::internal)?,
            pallets,
            trust: self
                .refs
                .get_trust()
                .map_err(HeadError::internal)?
                .map(|(anchor, _bytes)| TrustAnchorDto::from(&anchor)),
            // This head serves and stores chunked large files: chunks and recipes ride the byte
            // plane as ordinary content-addressed objects, and the commit-gate closure audit
            // (`ref_update`) descends a recipe to presence-check its chunks before a ref moves. A
            // chunk-aware client reads this to know it may lift chunked content here.
            chunking: true,
            // Always present, empty or not: this head deletes pallets, and a client reads an absent
            // map as a head that keeps no tombstones.
            tombstones: Some(tombstones),
            // Every redaction `@redactions` records, each judged first.
            redactions: Some(redactions),
            // Every withheld item that applies, each settled first but for one whose object's header
            // cannot be read. Always present, empty or not: a client reads an absent list as a head
            // that reports nothing.
            withheld: Some(withholding.served()),
            // A withheld recipe's bytes never cross the control plane: the client uploads them to
            // an intake target in the store, and the head reads them from there.
            withheld_intake: WithheldIntake::Staged,
        })
    }

    /// `POST /v1/objects/missing` — which of these hashes does the store lack, or not serve as a
    /// chunk of a redacted or withheld file?
    ///
    /// One bulk probe (`ObjectStore::objects_missing`) rather than one `exists` per hash: on
    /// the AWS head this is the bounded-concurrency S3 `HeadObject` batch, not up to
    /// [`MAX_MISSING_BATCH`] (10,000) serial round trips behind API Gateway's 29 s ceiling —
    /// the same fix the ref-update chunk descent needed. The bulk probe's answer may come
    /// back in any order (a parallel backend finishes out of order) and may not preserve
    /// duplicates, so the result is a membership test: the response is built by walking the
    /// *input* `hashes` in order and keeping every one the probe reported absent — identical
    /// to what the old per-hash loop returned (order and duplicate hashes both preserved).
    pub fn missing(&self, hashes: &[String]) -> HeadResult<Vec<String>> {
        self.reject_malformed_batch(hashes)?;

        // Settled first, so a withheld recipe's chunks are gated below. Content its host
        // withholds is never listed: this head takes no copy of it.
        let withholding = self.withholding()?;
        let withheld_content = withholding.applying();

        // A chunk withheld for a round is listed, one not yet decided too: a client takes what is
        // not listed as held here to stay, and the round may still delete it. Read before the
        // probe: after it, a round that ended in between would leave a chunk it deleted both found
        // and no longer withheld.
        let withheld =
            chunks::withheld(&self.objects, &self.refs, hashes).map_err(HeadError::internal)?;

        let mut absent: HashSet<String> = self
            .objects
            .objects_missing(hashes)
            .map_err(HeadError::internal)?
            .into_iter()
            .collect();
        absent.extend(withheld.into_keys());

        Ok(hashes
            .iter()
            .filter(|hash| absent.contains(hash.as_str()) && !withheld_content.contains(hash))
            .cloned()
            .collect())
    }

    /// `POST /v1/holds/{name}` — which of `candidates` the pallet still holds, its head or
    /// one of the head's ancestors ([`merge_utils::holds`], the bounds both heads share). The walk
    /// reads each round of parcels straight from the object store in one concurrent batch, with no
    /// scratch mirror; a straight chain's rounds hold one parcel each, so there it reads serially.
    /// It stops [`HOLDS_ANSWER_RESERVE`] before this invocation's deadline when that comes sooner
    /// than the walk's own time bound, so a short configured timeout still gets an answer; a
    /// candidate it could not settle is `unknown`, never `not_held`.
    pub fn holds(
        &self,
        name: &str,
        candidates: &[String],
    ) -> HeadResult<BTreeMap<String, HoldAnswer>> {
        merge_utils::check_holds_candidates(candidates).map_err(HeadError::unprocessable)?;
        candidates.iter().try_for_each(|hash| require_object_hash(hash))?;

        let pallet_ref = PalletRef::parse(name).map_err(HeadError::unprocessable)?;
        // A deleted pallet still holds the history its tombstone names: a client restoring it, or
        // re-creating it from work that descends from it, asks what it holds.
        let head = match self
            .refs
            .get_head(pallet_ref.namespace, &pallet_ref.name)
            .map_err(HeadError::internal)?
        {
            RefHead::Live(head) | RefHead::Deleted(head) => Some(head),
            RefHead::Absent => None,
        };

        let deadline = self.deadline.as_ref().map(|deadline| {
            let left = deadline.left();

            std::time::Instant::now() + left.saturating_sub(HOLDS_ANSWER_RESERVE)
        });

        merge_utils::holds(head.as_deref(), candidates, deadline, |round| {
            self.objects
                .get_many(round)
                .into_iter()
                .zip(round)
                .map(|(bytes, hash)| {
                    let bytes = bytes?.ok_or_else(|| format!("Parcel {} is missing.", hash))?;

                    object_utils::parse_parcel_bytes(hash, &bytes).map(|parcel| parcel.parents)
                })
                .collect()
        })
        .map_err(HeadError::unprocessable)
    }

    /// `POST /v1/objects/upload-targets` — the body-less upload negotiation (additive).
    ///
    /// One round trip, no object bodies: for every hash the client learns whether the
    /// remote already has it (`present`), where to `PUT` it straight into storage
    /// (`targets`, a presigned staging URL), or that it must go through the control plane
    /// (`direct`). Without it a client uploading to a staging head has to send each body to
    /// the control plane only to be told `307` — paying for the bytes twice, and on Lambda
    /// paying for them through a request-size limit the byte plane exists to avoid.
    ///
    /// A direct head answers with every missing hash in `direct`, so one client code path
    /// serves both heads.
    pub fn upload_targets(
        &self,
        caller: &Principal,
        session: &str,
        hashes: &[String],
    ) -> HeadResult<UploadTargetsResponse> {
        self.require_uploader(caller)?;
        self.reject_malformed_batch(hashes)?;

        let mut response = UploadTargetsResponse {
            present: Vec::new(),
            targets: BTreeMap::new(),
            direct: Vec::new(),
            withheld: Vec::new(),
            unjudged: Vec::new(),
        };

        // Dedupe, keeping first-occurrence order — the order `present`/`direct` are built in
        // below, unchanged from the old per-hash loop.
        let mut seen: HashSet<&str> = HashSet::new();
        let unique: Vec<String> =
            hashes.iter().filter(|hash| seen.insert(hash.as_str())).cloned().collect();

        // Redacted content is never accepted again, and undecided content not yet: refused before
        // any probe or presign, so no target is ever handed out for it.
        self.refuse_redacted(&unique)?;

        // Content the host withholds is never taken, but a lift may name it: its ref update
        // tolerates the absence. So it is answered apart, never probed or given a target.
        let withheld = self.withholding()?.applying();
        let (withheld_hashes, unique): (Vec<String>, Vec<String>) =
            unique.into_iter().partition(|hash| withheld.contains(hash));
        response.withheld = withheld_hashes;

        // One bulk probe instead of one `exists` per unique hash: on the AWS head this is the
        // bounded-concurrency S3 `HeadObject` batch, not up to a thousand serial round trips for
        // a large negotiation. `put_target` (a local presign, no network round trip) still runs
        // once per missing hash, exactly as before — only the presence check is batched.
        let absent: HashSet<String> = self
            .objects
            .objects_missing(&unique)
            .map_err(HeadError::internal)?
            .into_iter()
            .collect();

        for hash in &unique {
            if !absent.contains(hash.as_str()) {
                response.present.push(hash.clone());
                continue;
            }

            match self.objects.put_target(Some(session), hash).map_err(HeadError::internal)? {
                PutTarget::Staged(url) => {
                    response.targets.insert(hash.clone(), url);
                }
                PutTarget::Direct => response.direct.push(hash.clone()),
                // The session was named, so a store that still demands one is broken.
                PutTarget::SessionRequired => {
                    return Err(HeadError::internal(format!(
                        "The object store refused a staging target for {} despite a named lift \
                        session.",
                        hash
                    )));
                }
            }
        }

        Ok(response)
    }

    /// `GET /v1/objects/{hash}` — the raw object bytes, or a redirect to storage.
    pub fn object_get(&self, hash: &str) -> HeadResult<ObjectReadResult> {
        require_object_hash(hash)?;
        self.refuse_redacted(&[hash.to_string()])?;
        // Settled before the chunk gate, so a withheld recipe's chunks are gated.
        let withholding = self.withholding()?;
        self.refuse_withheld(&withholding, &[hash.to_string()])?;
        self.refuse_withheld_chunk(hash)?;

        match self.objects.access(hash).map_err(HeadError::internal)? {
            Some(ObjectAccess::Direct(bytes)) => Ok(ObjectReadResult::Bytes(bytes)),
            Some(ObjectAccess::Redirect(url)) => Ok(ObjectReadResult::Redirect(url)),
            None => Err(HeadError::not_found(format!("No object {} exists.", hash))),
        }
    }

    /// `PUT /v1/objects/{hash}?session={id}` — store the object (hash-verified before it is
    /// fetchable), or redirect the upload to a presigned staging URL.
    ///
    /// On a direct head the bytes are verified inline and `session` is irrelevant. On a
    /// staging head the bytes never pass through here: the `307` sends them to a staging
    /// key under `session`, from which `commit_lift` promotes them. Such a head refuses a
    /// session-less upload (`422`) — bytes staged under no session could never be promoted,
    /// and the alternative (staging at the hash key) is exactly the invariant-1 hole.
    pub fn object_put(
        &self,
        caller: &Principal,
        session: Option<&str>,
        hash: &str,
        bytes: &[u8],
    ) -> HeadResult<ObjectWriteResult> {
        self.require_uploader(caller)?;
        require_object_hash(hash)?;
        self.refuse_redacted(&[hash.to_string()])?;
        let withholding = self.withholding()?;
        self.refuse_withheld(&withholding, &[hash.to_string()])?;

        match self.objects.put_target(session, hash).map_err(HeadError::internal)? {
            PutTarget::Staged(url) => Ok(ObjectWriteResult::Redirect(url)),
            PutTarget::SessionRequired => Err(HeadError::unprocessable(
                "This warehouse stages uploads in object storage; name the lift session \
                (`?session=…`) so the upload can be verified and promoted to its hash key."
                    .to_string(),
            )),
            PutTarget::Direct => {
                if chunks::refuses_promotion(&self.objects, &self.refs, &[hash.to_string()])
                    .map_err(HeadError::internal)?
                    .is_some()
                {
                    return Err(chunks::promotion_refused(hash));
                }

                // A hash mismatch is a client error (`422`): nothing unverified is stored.
                let outcome =
                    self.objects.put_verified(hash, bytes).map_err(HeadError::unprocessable)?;

                Ok(ObjectWriteResult::Stored {
                    created: outcome == crate::store::PutOutcome::Created,
                })
            }
        }
    }

    /// `GET /v1/signatures/{hash}` — a parcel's signature sidecar.
    pub fn signature_get(&self, parcel_hash: &str) -> HeadResult<Vec<u8>> {
        require_object_hash(parcel_hash)?;

        self.objects
            .get_signature(parcel_hash)
            .map_err(HeadError::internal)?
            .ok_or_else(|| HeadError::not_found("The parcel carries no signature.".to_string()))
    }

    /// `PUT /v1/signatures/{hash}` — store a signature sidecar. The structure is validated
    /// here (`422` when malformed); whether it *verifies* is decided at ref-update time.
    /// A conflicting sidecar for an already-signed parcel is refused (`409`).
    pub fn signature_put(
        &self,
        caller: &Principal,
        parcel_hash: &str,
        bytes: &[u8],
    ) -> HeadResult<SignatureOutcome> {
        self.require_uploader(caller)?;
        require_object_hash(parcel_hash)?;

        sign_utils::validate_raw_parcel_signature(bytes, parcel_hash)
            .map_err(HeadError::unprocessable)?;

        let outcome =
            self.objects.put_signature(parcel_hash, bytes).map_err(HeadError::internal)?;

        if outcome == SignatureOutcome::Conflict {
            return Err(HeadError::conflict(format!(
                "Parcel {} already carries a different signature; signatures are immutable.",
                parcel_hash
            )));
        }

        Ok(outcome)
    }

    /// `PUT /v1/trust` — establish the trust anchor (the same one-way door it is locally),
    /// with the one sanctioned replacement: a re-genesis (§8.7), which only the deployment's
    /// own credential may make (`authority_utils::may_regenesis`), exactly as the server head
    /// restricts it to its static token. Establishing a first anchor is not restricted.
    ///
    /// Either install is refused while a live pallet head other than `@office`'s lies outside the
    /// anchor's boundary, as forklift-server refuses it. The heads are listed under the trust seal
    /// (`seal.rs`), which this install sets once every check that reads no pallet head has passed,
    /// and its anchor write lifts the seal in the same transaction, on condition that the seal is
    /// still its own. So no head moves between the listing and the anchor.
    pub fn put_trust(
        &self,
        caller: &Principal,
        anchor: &TrustAnchorDto,
    ) -> HeadResult<TrustResult> {
        // Clients refuse a malformed anchor at the handshake, and trust here is a one-way door:
        // one stored would lock every client out of this warehouse for good.
        anchor.validate().map_err(HeadError::unprocessable)?;

        let existing = self.refs.get_trust().map_err(HeadError::internal)?;

        // The stored bytes travel with `get_trust` so a write can condition on exactly what was
        // read (FORK-95, claim C13). This path is a read-validate-write, and validating is not
        // holding: the incumbent read here is the value the chain-of-custody test below runs
        // against, and `replace_trust` conditions the write on it being unmoved.
        let existing_bytes = match existing {
            None => {
                // No anchor but an office: the anchor was lost, and whichever client lifts first
                // would otherwise plant its own over a chain it never verified. No head lifts an
                // office without an anchor, so the office cannot appear after this read.
                if self.read_office_head()?.is_some() {
                    return Err(Self::anchor_lost());
                }
                self.require_adopted_history(anchor, Adopting::FirstAnchor)?;

                None
            }
            Some((existing, existing_bytes)) => {
                if TrustAnchorDto::from(&existing) == *anchor {
                    return Ok(TrustResult::Unchanged);
                }

                // A re-genesis anchor names the current genesis as its prior and adopts the
                // office head exactly as it stands — nothing of the old chain may be silently
                // dropped.
                if anchor.prior_genesis.as_deref() != Some(existing.genesis.as_str()) {
                    return Err(self.trust_one_way_door());
                }

                authority_utils::may_regenesis(caller).map_err(forbidden)?;

                // Judged only where the office stands at the adopted head: a client that is behind
                // has not sent that history yet, and is answered under the seal. Walked before the
                // seal, which holds every ref update off.
                if self.read_office_head()? == anchor.adopts {
                    self.require_adopted_history(anchor, Adopting::Regenesis)?;
                }

                Some(existing_bytes)
            }
        };

        let sealed = self.seal_for_install()?;
        let installed = self.install_under_seal(anchor, existing_bytes.as_deref(), &sealed);

        // Every exit lifts the seal unless the anchor write did, `?` exits included. After a
        // write of unknown fate the lift is worth more than tidiness: landing first, it makes the
        // write that is still in flight fail on its seal condition.
        match installed {
            Ok((result, true)) => Ok(result),
            Ok((result, false)) => {
                self.lift_install_seal(&sealed, seal::SealWrite::Settled);
                Ok(result)
            }
            Err(error) => {
                self.lift_install_seal(&sealed, seal::SealWrite::Settled);
                Err(error)
            }
        }
    }

    /// The steps of [`put_trust`](Self::put_trust) under its seal, whose bytes are `sealed`:
    /// list the heads, check the boundary, check what the anchor adopts on a re-genesis
    /// (`existing_bytes`, the incumbent's), and write the anchor, lifting the seal. Returns the
    /// answer and whether the anchor write committed, which lifted the seal.
    ///
    /// Every step runs against the invocation deadline shortened by `SEAL_LIFT_RESERVE`, so the
    /// lift that follows a refusal has its own time; an anchor write that cannot start inside it is
    /// skipped and answered `503`.
    fn install_under_seal(
        &self,
        anchor: &TrustAnchorDto,
        existing_bytes: Option<&str>,
        sealed: &str,
    ) -> HeadResult<(TrustResult, bool)> {
        let deadline = self.deadline.as_ref().map(|deadline| deadline.sooner_by(SEAL_LIFT_RESERVE));
        let deadline = deadline.as_ref();

        // Another install may have written its anchor between `put_trust`'s read and this seal,
        // and that anchor may not reach the heads listed now. So the anchor is read again first and
        // answered as the anchor write would answer it, as forklift-server checks the anchor before
        // the heads. No other install can write it before this one's anchor write: it would need
        // the seal.
        let current = self.refs.get_trust().map_err(HeadError::internal)?;
        let current_bytes = current.as_ref().map(|(_, bytes)| bytes.as_str());

        if current_bytes != existing_bytes {
            if current.as_ref().is_some_and(|(stored, _)| TrustAnchorDto::from(stored) == *anchor) {
                return Ok((TrustResult::Unchanged, false));
            }

            return Err(match existing_bytes {
                None => self.trust_one_way_door(),
                Some(_) => self.regenesis_lost_the_race(current_bytes),
            });
        }

        self.require_within_boundary(anchor)?;

        // Minted once, so every re-issue under one request token sends identical items.
        let lifted = seal::lifted_for_install()?;
        let seal = SealLift { sealed, lifted: &lifted };

        let Some(existing_bytes) = existing_bytes else {
            // Fenced on the warehouse's format like every write, and so a transaction re-issued
            // like every other: under one token, an attempt of unknown fate that landed makes the
            // next one find the identical anchor.
            let planted = anchor.to_anchor();
            let uncertain = Cell::new(false);
            let outcome = fenced(
                &self.refs,
                |fence| {
                    // Checked after the gate's read, on every pass, since `reissue` does not check
                    // its first attempt: the lift's reserve stays whole.
                    if !affords_attempt(deadline) {
                        return Err(self.install_out_of_time());
                    }

                    reissue(
                        deadline,
                        |token| self.refs.put_trust_if_absent(&planted, seal, fence, token),
                        |outcome| match outcome {
                            TrustOutcome::Transient(cause) => {
                                Some(noting_uncertainty(&uncertain, *cause))
                            }
                            _ => None,
                        },
                    )
                    .or_else(|error| {
                        settled_as_transient(&uncertain, error, TrustOutcome::Transient)
                    })
                },
                |outcome| *outcome == TrustOutcome::FormatMoved,
            )?;

            return match outcome {
                TrustOutcome::Established => Ok((TrustResult::Established, true)),
                TrustOutcome::AlreadyIdentical => Ok((TrustResult::Unchanged, false)),
                TrustOutcome::Conflict => Err(self.trust_one_way_door()),
                TrustOutcome::SealMoved => Err(self.install_seal_moved()),
                TrustOutcome::Transient(_) => Err(self.trust_plant_contention(uncertain.get())),
                TrustOutcome::FormatMoved => unreachable!("`fenced` answers a moved format itself"),
            };
        };

        // Last of the checks, as forklift-server places it: a client told of this mismatch moves
        // the office and resends, so every other refusal has to come first.
        let office_head = self.read_office_head()?;

        if anchor.adopts.as_deref() != office_head.as_deref() {
            return Err(self.adopts_mismatch(anchor.adopts.as_deref(), office_head.as_deref()));
        }

        // The tests above ran against values that can move underneath them, so the write
        // conditions on each and this match is where those refusals land. Before FORK-95 the
        // write was a bare unconditional `put_item`: two concurrent re-geneses could each pass
        // the `prior_genesis` test and both write, one genesis silently overwriting another
        // through a door this code calls one-way; and the office head could move between the
        // `adopts` test and the write, planting an anchor that drops precisely the history that
        // test protects.
        //
        // A transient refusal is re-issued, alone and under one request token, before it is
        // answered (see `reissue.rs`); what reaches this match is the last attempt's outcome, or a
        // transient end of unknown fate standing in for a fault that followed one.
        // Whether *any* attempt may have landed is kept apart from it: under one token, an
        // earlier attempt of unknown fate can still commit after a later one is refused.
        let replacement = anchor.to_anchor();
        let uncertain = Cell::new(false);
        let outcome = fenced(
            &self.refs,
            |fence| {
                if !affords_attempt(deadline) {
                    return Err(self.install_out_of_time());
                }

                reissue(
                    deadline,
                    |token| {
                        self.refs.replace_trust(
                            &replacement,
                            existing_bytes,
                            office_head.as_deref(),
                            seal,
                            fence,
                            token,
                        )
                    },
                    |outcome| match outcome {
                        TrustWriteOutcome::Transient(cause) => {
                            Some(noting_uncertainty(&uncertain, *cause))
                        }
                        _ => None,
                    },
                )
                .or_else(|error| {
                    settled_as_transient(&uncertain, error, TrustWriteOutcome::Transient)
                })
            },
            |outcome| *outcome == TrustWriteOutcome::FormatMoved,
        )?;

        match outcome {
            TrustWriteOutcome::Replaced => Ok((TrustResult::Established, true)),
            // Someone else planted the identical anchor inside this request's window. The
            // read-side identical-anchor check in `put_trust` answers exactly this case with
            // `Unchanged` when the anchor was already identical when read; answering it any
            // differently here would make the documented idempotency of `PUT /v1/trust` hold
            // only when no one else is asking for the same thing at the same time.
            TrustWriteOutcome::AlreadyIdentical => Ok((TrustResult::Unchanged, false)),
            // The same `409` the read-side test gives, but *not* the same message. This arm is
            // reached by a re-genesis that was authorized and validated correctly and merely lost
            // a race; `trust_one_way_door` says the replacement is impossible, which would tell
            // an operator to stop when the remedy is to re-read and re-run.
            TrustWriteOutcome::AnchorMoved { current } => {
                Err(self.regenesis_lost_the_race(current.as_deref()))
            }
            // Same `422`, from the same helper, as the read-side `adopts` test — a caller cannot
            // tell whether the mismatch was there when it arrived or opened underneath it, and
            // does not need to: the remedy is identical.
            TrustWriteOutcome::OfficeMoved { current } => {
                Err(self.adopts_mismatch(anchor.adopts.as_deref(), current.as_deref()))
            }
            TrustWriteOutcome::SealMoved => Err(self.install_seal_moved()),
            TrustWriteOutcome::Transient(_) => Err(self.anchor_write_contention(uncertain.get())),
            TrustWriteOutcome::FormatMoved => {
                unreachable!("`fenced` answers a moved format itself")
            }
        }
    }

    /// Refuse an anchor whose boundary leaves out a live pallet head, `@office`'s aside, with
    /// forklift-server's `409` (`trust_install_refusal`): that history would stand under the
    /// anchor unvouched. The heads are listed strongly consistently; a tombstoned pallet has no
    /// live head and is not checked.
    fn require_within_boundary(&self, anchor: &TrustAnchorDto) -> HeadResult<()> {
        let listing = self.refs.list_refs().map_err(HeadError::internal)?;
        let boundary: HashSet<&str> = anchor.boundary.iter().map(String::as_str).collect();

        let outside = listing.live.iter().find(|(pallet, head)| {
            let office =
                pallet.namespace == PalletNamespace::Meta && pallet.name == OFFICE_PALLET_NAME;

            !office && !boundary.contains(head.as_str())
        });

        match outside {
            None => Ok(()),
            // The boundary is the client's, and whether its history holds this head is not known
            // here, so this names what is outside the listed heads and promises no way out.
            Some((pallet, found)) => Err(HeadError::conflict(format!(
                "Pallet \"{}\" here is at {}, which the trust anchor's boundary does not hold: \
                installing the anchor would leave that history outside trust. Nothing was written.",
                pallet.to_wire(),
                found
            ))),
        }
    }

    /// A re-genesis refused because another one replaced the incumbent it validated against.
    ///
    /// Deliberately not [`trust_one_way_door`](Self::trust_one_way_door), which this arm used to
    /// share. That message says trust "cannot be replaced" — true of an unsanctioned anchor
    /// arriving at an established warehouse, and false here: this caller *was* entitled to
    /// replace, and the only thing wrong with its request is that it names an incumbent that is
    /// one re-genesis out of date. Telling it the door is closed points at giving up; the
    /// actionable answer is to re-read and re-run.
    /// `current` is the incumbent's stored bytes as the refused write found them, or `None` when
    /// no anchor is present at all.
    ///
    /// Three states, three **remedies** — which is the point of separating them, and the reason
    /// they cannot share a tail. Only the replaced case can be answered by re-running: an absent
    /// anchor has nothing to re-read, and an undecodable one cannot even be read, because both
    /// stores' `get_trust` returns `Err` on bytes that will not decode, so `put_trust` would map
    /// a re-run to a `500` rather than reaching this path again. Telling an operator to re-run in
    /// either case is advice that provably cannot be followed.
    fn regenesis_lost_the_race(&self, current: Option<&str>) -> HeadError {
        let Some(bytes) = current else {
            return HeadError::conflict(
                "This warehouse's trust anchor is no longer the one this re-genesis was \
                validated against, and no anchor is present now. Nothing was changed. \
                Establish trust rather than re-running the re-genesis."
                    .to_string(),
            );
        };

        let Some(genesis) = genesis_of(bytes) else {
            return HeadError::conflict(
                "This warehouse's trust anchor changed while this re-genesis was being \
                validated, and the anchor now stored cannot be decoded. Nothing was changed. \
                Re-running will not help — reading a trust anchor that will not decode fails \
                outright — so the warehouse's stored trust needs repairing before any \
                re-genesis can proceed."
                    .to_string(),
            );
        };

        HeadError::conflict(format!(
            "Another re-genesis replaced this warehouse's trust anchor while this one was \
            being validated; its genesis is now {}. Nothing was changed. Re-read the anchor \
            and re-run the re-genesis against the new incumbent if it should still be \
            replaced.",
            genesis
        ))
    }

    /// A first trust anchor whose plant stayed refused for a transient reason through every attempt.
    fn trust_plant_contention(&self, uncertain: bool) -> HeadError {
        if uncertain {
            return HeadError::service_unavailable(format!(
                "The trust anchor could not be confirmed planted: {} Run the request again: it \
                finds the anchor planted, or plants it.",
                UNCONFIRMED
            ));
        }

        HeadError::service_unavailable(
            "The trust anchor could not be planted: the warehouse's storage stayed busy through \
            every attempt this request could afford. Nothing was changed; run the request again."
                .to_string(),
        )
    }

    /// The transient refusal of the *anchor write*, as opposed to a ref-update commit.
    ///
    /// Separate from [`transient_contention`](Self::transient_contention) because that message
    /// names a push, a commit and a ref update, and this path is none of the three — a client
    /// told to "run the push again" for a re-genesis it issued would be looking for an operation
    /// it never performed.
    ///
    /// Reached only once the head's own re-issues are spent, the invocation window cannot afford
    /// another, or one faulted after an attempt of unknown fate, so the message says the head
    /// already retried rather than inviting the operator to wonder whether it did.
    ///
    /// When `uncertain` — some attempt of this request may yet land — the message claims nothing
    /// about what was changed and sends the operator to read the anchor first.
    fn anchor_write_contention(&self, uncertain: bool) -> HeadError {
        if uncertain {
            return HeadError::service_unavailable(format!(
                "The trust anchor write could not be confirmed: {} Read the warehouse's trust \
                anchor before running the re-genesis again — if it is already the new anchor, the \
                re-genesis succeeded.",
                UNCONFIRMED
            ));
        }

        HeadError::service_unavailable(
            "The trust anchor could not be replaced: the warehouse's storage stayed busy \
            through every attempt this request could afford, most likely another request \
            touching its office pallet at the same time. Neither the anchor nor the office head \
            is known to have moved, and nothing was changed. Run the re-genesis again once the \
            other request has settled."
                .to_string(),
        )
    }

    /// The re-genesis refusal for an anchor whose `adopts` does not name the warehouse's office
    /// head — `422`, since the reset would silently drop history.
    ///
    /// One helper for both the read-side test and the write's own `OfficeMoved` refusal: they are
    /// the same refusal about the same mismatch, in the words `forklift-server` uses.
    fn adopts_mismatch(&self, adopts: Option<&str>, office_head: Option<&str>) -> HeadError {
        HeadError::unprocessable(office_utils::adopts_mismatch(adopts, office_head))
    }

    /// `POST /v1/pallets/{name}` — the CAS ref update, the commit point of a lift and the
    /// place the head enforces everything (DESIGN.html §4.2 step 6). Two layers, both always:
    ///
    /// * **Who may move this ref** — the caller, judged by `authority_utils::may_move`: an
    ///   operator the office enrolls moves a meta pallet unless a reader, and a working pallet
    ///   only as `may_write_pallet` admits; an operator the office does not enroll moves nothing
    ///   once the office has a roster. The shared bearer and an open head pass. It is decided
    ///   first, before the stale-head, hash-spelling and presence checks, so a refused caller
    ///   never learns which of those would also have failed.
    /// * **What the history may contain** — content-level, exactly what the CLI's own offline
    ///   audit checks, and it differs by pallet: for the office pallet, every office-modifying
    ///   parcel's *signer* is checked against the office role it held as of that parcel's own
    ///   signing (`verify_office_chain`); for a meta pallet (`meta_tree::meta_rules`), every new
    ///   parcel passes `verify_meta_content` by the trust state — against the verified office,
    ///   or as unsigned in a warehouse that never enrolled; for any other pallet, a parcel is accepted when it is
    ///   either validly signed by a key the office currently tracks and has not revoked, or
    ///   unsigned/untracked-key but reachable from the trust boundary (tolerated as legacy), or
    ///   signed by a revoked key but reachable from that revocation's own distrust boundary
    ///   (`verify_pallet_history` → `classify_signature_trust`).
    ///
    /// The two layers judge different people: the first the caller who transports the request,
    /// the second whoever signed the history. Holding the shared bearer remains full authority
    /// over every pallet, the office included; it is the deployment's administrator credential.
    ///
    /// The trust anchor and the office head are each read once, and those reads serve the
    /// authority decision, the stale check (the office's own head *is* the office head read),
    /// the audit, and the commit's conditions alike: a grant revoked after the decision moves
    /// the office head, and the commit refuses it. The audit runs against a scratch warehouse
    /// mirrored from the object store; the atomic CAS is the DynamoDB conditional write of
    /// [`RefStore::compare_and_set_head`].
    pub fn ref_update(
        &self,
        caller: &Principal,
        name: &str,
        request: &RefUpdateRequest,
    ) -> HeadResult<()> {
        let pallet_ref = PalletRef::parse(name).map_err(HeadError::unprocessable)?;
        let namespace = pallet_ref.namespace;
        let bare = pallet_ref.name.clone();
        let is_meta = namespace == PalletNamespace::Meta;
        let is_office = is_meta && bare == OFFICE_PALLET_NAME;

        // A meta name this head does not know is refused outright, never stored unchecked.
        if is_meta {
            meta_tree::check_meta_pallet_name(&bare).map_err(HeadError::unprocessable)?;
        }

        let pallet_rules = if is_meta { meta_tree::meta_rules(&bare) } else { None };

        // Every movable input the update consumes is read once, here. The anchor's stored bytes
        // travel alongside the decoded value: the commit below conditions on exactly what was
        // read, never a re-serialization of it (FORK-95 design memo, claim C13) — a `serde` field
        // reorder must never fail a push's anchor check for no anchor that actually moved.
        let (anchor, anchor_bytes) = match self.refs.get_trust().map_err(HeadError::internal)? {
            Some((anchor, bytes)) => (Some(anchor), Some(bytes)),
            None => (None, None),
        };

        let office_head = self.read_office_head()?;

        // The pallet's own ref. For the office that is the office head just read: one read, so
        // the authority decision and the stale check can never see two different offices.
        let current = if is_office {
            office_head.clone().map_or(RefHead::Absent, RefHead::Live)
        } else {
            self.refs.get_head(namespace, &bare).map_err(HeadError::internal)?
        };

        // Who may move this ref, against the anchor and office head read above — the same values
        // the audit consumes and the commit conditions on. With trust and an office, the commit
        // is conditioned on this office head, so a grant revoked after this decision refuses the
        // commit. With no office yet there is no roster and the rule admits everyone (the token
        // is the gate); an office lifted meanwhile cannot let that decision carry over to a commit,
        // because a trusted working or meta pallet is refused without an office, and the office's
        // own creation is conditioned on it still being unborn.
        if matches!(caller, Principal::Operator(_)) {
            let office_state = self.office_state_at(&anchor, office_head.as_deref())?;

            authority_utils::may_move(caller, &anchor, &office_state, &pallet_ref)
                .map_err(forbidden)?;
        }

        // Fail fast on an obviously stale request; the conditional write below is the
        // authoritative gate that also catches a head that moves during the audit. A pallet
        // deleted here answers an update with the deletion, since lowering cannot resolve it, and
        // binds a creation to its tombstone: the commit expects the tombstone, and the audit below
        // decides whether this creation may lift over it.
        let expected = match (request.old_head.as_deref(), &current) {
            (Some(old), RefHead::Live(head)) if old == head => ExpectedHead::At(old),
            (Some(_), RefHead::Deleted(tombstone)) => return Err(self.deleted(&bare, tombstone)),
            (None, RefHead::Absent) => ExpectedHead::Unborn,
            (None, RefHead::Deleted(tombstone)) => ExpectedHead::Deleted(tombstone),
            _ => return Err(self.moved(&current.live().map(str::to_string), &request.old_head)),
        };

        // The head is stored as given; refuse a spelling the ref reader would refuse, the same
        // answer the self-hosted server gives, before presence decides it by S3's key casing.
        if !object_utils::is_object_hash(&request.new_head) {
            return Err(HeadError::unprocessable(
                "The new head is not an object hash (64 lowercase hex characters).",
            ));
        }

        // The new head must be present — a ref never points at a missing parcel.
        if !self.objects.exists(&request.new_head).map_err(HeadError::internal)? {
            // The negotiation never asks for withheld content, so say why this one is absent. Read
            // only on this refusal; a listing that fails leaves the plain one, logged, but for a
            // damaged item, which is the answer: the plain refusal would hide it.
            let why = match self.withheld_listing() {
                Ok(listed) if withholding::applying(&listed).contains(&request.new_head) => {
                    " This warehouse's host withholds it, so it never takes it."
                }
                Ok(_) => "",
                Err(error) if is_withheld_damage(&error.message) => return Err(error),
                Err(error) => {
                    eprintln!(
                        "ref update: the withheld items could not be listed for a refusal: {}",
                        error
                    );
                    ""
                }
            };

            return Err(HeadError::unprocessable(format!(
                "The new head {} has not been uploaded.{}",
                request.new_head, why
            )));
        }

        // A redacted-chunk round's census judges which chunks no head names, and its delete acts on
        // that: no head may commit across it. Read before the closure audit, so the commit fails
        // when a round's census starts after this read.
        let chunk_fence = self.chunk_fence_for_update()?;

        // An install of a trust anchor seals the warehouse while it lists the pallet heads: no head
        // may commit across that listing. Read before the closure audit too, so the commit fails
        // when a seal is set after this read.
        let trust_seal = self.trust_seal_for_update()?;

        // An office is the chain an anchor verifies; one lifted without an anchor is a state
        // clients read as a stripped anchor, so it is never created. Same as the server, and
        // decided before any audit work. The commit conditions on the anchor still being absent.
        if is_office && anchor.is_none() {
            return Err(HeadError::unprocessable(
                "Establish the trust anchor (PUT /v1/trust) before lifting the office.".to_string(),
            ));
        }

        // Mirror the objects the audit reads into a scratch `.forklift`, then run the exact
        // `forklift_core` audit inside its scope. Working blobs are never mirrored — their
        // presence is answered by the object store (an S3 HEAD).
        let scratch = self.scratch().map_err(HeadError::internal)?;

        // The current head the new one must be built on: any but the office head that a re-genesis
        // adopted, which the next office lift moves away from (§8.7).
        let built_on = request.old_head.as_deref().filter(|old_head| {
            !is_office || anchor.as_ref().and_then(|a| a.adopts.as_deref()) != Some(*old_head)
        });

        scratch.scoped(|| -> HeadResult<()> {
            let mut mirror =
                Mirror::until(self.deadline.clone()).with_signatures(anchor.is_some() || is_meta);

            // On a trusted warehouse the office chain must be readable (it carries the keys
            // that verify every other pallet). Its "blobs" are tracked-metadata records the
            // audit reads, so they are mirrored too — and never bounded, because
            // `verify_office_chain` walks from the head to the genesis every time.
            if anchor.is_some() {
                if let Some(office_head) = &office_head {
                    materialize(&self.objects, office_head, true, None, &mut mirror)?;
                }
            }

            // Everything reachable from the pallet's current head was audited when that head
            // was committed, so the target mirror stops expanding trees there. The office is
            // the exception (see above); a creation has no bound at all.
            let known_complete = if is_office { None } else { request.old_head.as_deref() };

            // The target closure: a meta pallet's blobs are records (mirror them); a
            // working pallet's blobs are file content (leave them in the object store).
            materialize(&self.objects, &request.new_head, is_meta, known_complete, &mut mirror)?;

            // A meta pallet's content check diffs each new parcel against its parent, so
            // the current head's state is read too.
            if let (Some(_), Some(old_head)) = (pallet_rules, &request.old_head) {
                materialize_state(&self.objects, old_head, &mut mirror)?;
            }

            // 1. Closure presence and kind. A working blob and a chunked file's recipe are probed
            // one hash at a time via `probe`, which reads the kind each object's metadata
            // records, so an entry naming an object of another kind is refused; a chunked file's
            // recipe is read from the object store too (it is a file-entry object, so
            // `materialize` above never mirrored it into the scratch), and its chunks are probed
            // non-tolerantly — a ref must never advance over a chunked file whose chunks never
            // reached storage (§9.4b W4), nor over one naming something else as a chunk.
            let probe = |hash: &str| self.objects.kind(hash).map(ObjectProbe::kind);
            // The chunk-presence seam (§9.4b W4): a changed chunked file's *whole* chunk list is
            // probed in one bulk call, which the S3 store answers with a bounded-concurrency batch
            // of HeadObjects. Walked serially (one HEAD per chunk), a 1–2 GiB file's ~1–2k chunks
            // already crowd API Gateway's 29 s integration ceiling; in parallel they clear in a
            // second or two. Still non-tolerant: any missing chunk refuses the ref.
            let chunks_probe = |chunks: &[String]| {
                chunk_probe(&self.objects, chunks).map_err(|error| (None, error))
            };
            let load_recipe_chunks =
                |hash: &str| stored_recipe_chunks(hash, self.objects.get(hash));
            // The subtree prune (§9.4b W1) reads a candidate base's trees to skip subtrees some
            // candidate already carries at that path. The candidates are the prior head's tree and
            // each parcel's own immediate parents' — the first already-audited history, the second
            // audited earlier in the same call by the parents-first order.
            //
            // The prior head's tree is *not* in the audit scratch, so that read has to come from
            // the object store. `materialize` clears `full` at the bound *hash*, not at the fresh
            // frontier — so it stops expanding along paths through the bound and nowhere else. A
            // merge's second parent is below no bound, so it and its whole ancestry are expanded
            // full; the property this seam rests on is only ever about `known_complete` itself.
            //
            // An in-segment parent's trees, by contrast, are mirrored (such a parcel is expanded
            // `full`), so those reads re-fetch bytes already on local disk. That waste is accepted
            // rather than special-cased: reading a parent's base locally and the bound's remotely
            // would make this one seam two, and the local one would be correct only for as long as
            // `materialize` keeps expanding every in-segment parent. One seam, one rule.
            //
            // The prune's point, either way: an unchanged large chunked file below such a subtree
            // is skipped whole, sparing the ~million per-chunk S3 `HEAD`s its recipe descent would
            // otherwise cost per push. Reads must stay on this seam: a direct
            // object_utils::load_tree would pass every self-host test, and pass or fail here by
            // container history rather than by anything a test can name — the pool is keyed per
            // warehouse and per process, so whether the bound's tree happens to be on disk depends
            // on which pushes this container served before, not on "cold" versus "warm". The prune
            // then turns the failures it does hit into a silent full walk, reopening on this head
            // the very asymmetry the prune closes. There is no environment class that reliably
            // catches it, which is why the rule is the seam and not a test.
            let load_base_tree = |hash: &str| self.stored_tree(hash);
            let unsettled: RefCell<Option<HeadError>> = RefCell::new(None);
            audit_utils::verify_parcel_closure_with(
                &request.new_head,
                request.old_head.as_deref(),
                audit_utils::ClosureReads {
                    probe: &probe,
                    chunks_probe: &chunks_probe,
                    load_recipe_chunks: &load_recipe_chunks,
                    load_base_tree: &load_base_tree,
                    // The expected head's parcel, read from object storage as its trees are, for the
                    // judgement of withheld content the new history names at a chunked entry: such
                    // content is tolerated only where its digest is recorded, by settling or by the
                    // digest intake, or the expected head already names it so.
                    load_parcel: &|hash| self.stored_parcel(hash),
                },
                // Its applied redactions and the content its host withholds, each item settled
                // first. Settling that does not finish within the request is its own `503`, never
                // the walk's `422`.
                &|| {
                    let withholding =
                        self.settled_withholding(&mut self.scan_budget()).map_err(|error| {
                            let message = error.message.clone();
                            unsettled.replace(Some(error));
                            message
                        })?;

                    Ok(Tolerated::removed_only(self.applied_set()?, withholding.applying()))
                },
            )
            // An incomplete history is classified, so a lift can tell it apart and upload again. Over
            // a current head this store lost, that could only send the same again, so the loss is
            // the answer; but a mis-kind is the lift's own fault whatever is lost.
            .map_err(|refusal| {
                let blames_the_lift = matches!(refusal, audit_utils::ClosureRefusal::MisKinded(_));
                let lost_head = || {
                    let old_head = built_on.filter(|_| !blames_the_lift)?;
                    self.check_current_head(old_head).err()
                };

                unsettled.take().unwrap_or_else(|| match refusal.for_ref_update() {
                    audit_utils::RefUpdateAnswer::Refused { message, log } => lost_head()
                        .unwrap_or_else(|| {
                            log_unread("ref update", log);
                            HeadError::unprocessable(message)
                        }),
                    audit_utils::RefUpdateAnswer::StoreDamaged(message) => {
                        HeadError::internal(message)
                    }
                })
            })?;

            // A creation over a tombstone lifts only when it acknowledged the deletion and its
            // new head descends from the deleted one. Checked after the closure, so the walk of
            // the new history reads only what is present, and in the order `forklift-server`
            // checks it.
            if let ExpectedHead::Deleted(tombstone) = expected {
                let acknowledged = request.tombstone.as_deref() == Some(tombstone);
                let descends = acknowledged
                    && merge_utils::is_ancestor(tombstone, &request.new_head)
                        .map_err(HeadError::internal)?;

                if !descends {
                    return Err(self.recreation_refused(&bare, tombstone, acknowledged));
                }
            }

            // 2. Fast-forward.
            if let Some(old_head) = built_on {
                if !merge_utils::is_ancestor(old_head, &request.new_head)
                    .map_err(HeadError::internal)?
                {
                    return Err(HeadError::conflict(
                        "The update is not a fast-forward; the protocol has no force push. \
                        Lower, consolidate, and lift the merge."
                            .to_string(),
                    ));
                }
                // The checks skip what the new history shares with the old head, so none may have
                // noticed that it is lost.
                self.check_current_head(old_head)?;
            }

            // Every head a user pallet takes can be checked out, judged against the old head or a
            // creation against the tombstone this warehouse stores, never the request's tombstone
            // field; the order and the rule are `forklift-server`'s. The base's trees are read
            // through the object store, as `load_base_tree` is: they are not in the audit scratch.
            // The new head's are, since `materialize` mirrored what the closure check just walked,
            // so they are read there first and from the store only on a miss: one GET per changed
            // directory, in series, would crowd the integration ceiling on a large first lift.
            if !is_meta {
                let base = match expected {
                    ExpectedHead::At(old) | ExpectedHead::Deleted(old) => Some(old),
                    ExpectedHead::Unborn => None,
                };
                let load_head_tree = |hash: &str| -> Result<TreeItem, String> {
                    object_utils::load_tree(hash).or_else(|_| load_base_tree(hash))
                };

                if let Some(path) = audit_utils::first_metadata_folder_path(
                    &request.new_head,
                    base,
                    &|hash| self.stored_parcel(hash),
                    &load_head_tree,
                    &load_base_tree,
                )
                .map_err(HeadError::internal)?
                {
                    return Err(HeadError::unprocessable(
                        audit_utils::head_not_materializable_message(&path),
                    ));
                }
            }

            // 3. Trust: a trusted warehouse accepts nothing a local audit would reject. A
            // meta pallet is checked by the warehouse's trust state, even without an anchor:
            // under trust every new parcel is signed by an office key, in a warehouse that never
            // enrolled it is unsigned and declares one operator, and either way it stamps only
            // its own cells and keeps the pallet's rules. The content check subsumes the
            // signature audit.
            if let Some(rules) = pallet_rules {
                meta_tree::verify_meta_update(
                    &bare,
                    rules,
                    meta_tree::Admission::Admit,
                    anchor.as_ref(),
                    office_head.as_deref(),
                    request.old_head.as_deref(),
                    &request.new_head,
                )
                .map_err(HeadError::unprocessable)?;
            } else if let Some(anchor) = &anchor {
                if is_office {
                    // The office chain carries the keys; verify it against the anchor, and
                    // that every parcel stayed within its signer's privileges.
                    audit_utils::verify_office_chain_memoized(anchor, &request.new_head)
                        .map_err(|error| HeadError::office_lift(error, office_head.as_deref()))?;
                } else {
                    // Any non-office pallet: audit its new history against the office state.
                    let office_head = office_head.as_deref().ok_or_else(|| {
                        HeadError::unprocessable(
                            "Trust is established but the office pallet is missing; lift the \
                            office first."
                                .to_string(),
                        )
                    })?;

                    let office_state =
                        audit_utils::verify_office_chain_memoized(anchor, office_head)
                            .map_err(HeadError::unprocessable)?;

                    audit_utils::verify_pallet_history(
                        &request.new_head,
                        anchor,
                        &office_state,
                        request.old_head.as_deref().as_slice(),
                    )
                    .map_err(|refusal| HeadError::unprocessable(String::from(refusal)))?;
                }
            }

            // 4. A meta pallet's update newly names no withheld content its late step may delete:
            // after the trust and rules checks, so an update they refuse is answered by them.
            if is_meta {
                self.refuse_meta_naming_withheld(
                    &request.new_head,
                    request.old_head.as_deref(),
                    &MirroredObjects::new(&self.objects),
                )?;
            }

            Ok(())
        })?;

        // The commit conditions on the office head only when the audit above actually
        // consumed it — an untrusted warehouse's audit never reads it (both the office-chain
        // mirror and the whole trust block are gated on `anchor.is_some()`), so conditioning
        // on it unconditionally would refuse a push for an office move the audit never
        // depended on, or worse: an untrusted office pallet may carry a real, unaudited head,
        // and treating "not consumed" as "must be unborn" would refuse *every* such push, race
        // or not. `OfficePrecondition`'s own docs (`store.rs`) record why `NotConsumed` and
        // "the office pallet is unborn" cannot be the same value.
        let office_head_for_commit = match (anchor.is_some(), office_head.as_deref()) {
            (true, Some(head)) => OfficePrecondition::At(head),
            _ => OfficePrecondition::NotConsumed,
        };

        // Redaction: the new head may name no content `@redactions` records, judged as
        // forklift-server judges a write it receives — a user pallet's whole tree (never pruned at
        // `old_head`, since a redaction recorded after it was committed binds it too), a meta
        // pallet's parcels by what each adds. The commit conditions on the `@redactions` head this
        // read, so a redaction recorded between the check and the commit refuses the commit, and
        // the check runs again from a fresh read, up to [`REDACTION_ATTEMPTS`] times and while the
        // invocation's window affords another. A write to
        // `@redactions` itself is judged against the head it replaces, already conditioned on.
        let is_redactions = is_meta && bare == REDACTIONS_PALLET_NAME;

        // One mirror across the attempts: a `@redactions` head read again holds every object the
        // previous one did but those it adds.
        let mut redactions_mirror = Mirror::until(self.deadline.clone());

        for attempt in 1..=REDACTION_ATTEMPTS {
            let started = std::time::Instant::now();
            let redactions_head = if is_redactions {
                request.old_head.clone()
            } else {
                self.refs
                    .get_head(PalletNamespace::Meta, REDACTIONS_PALLET_NAME)
                    .map_err(HeadError::internal)?
                    .live()
                    .map(str::to_string)
            };

            scratch.scoped(|| -> HeadResult<()> {
                if let Some(head) = &redactions_head {
                    materialize_state(&self.objects, head, &mut redactions_mirror)?;
                }

                redaction_utils::check_received_head_write(
                    namespace,
                    &bare,
                    request.old_head.as_deref(),
                    &request.new_head,
                    redactions_head.as_deref(),
                    &MirroredObjects::new(&self.objects),
                )
                .map_err(|error| match error {
                    RefUpdateError::Redacted { .. } => {
                        HeadError::unprocessable(String::from(error))
                    }
                    other => HeadError::internal(String::from(other)),
                })
            })?;

            let redactions_for_commit = if is_redactions {
                RedactionsPrecondition::NotConsumed
            } else {
                RedactionsPrecondition::read(redactions_head.as_deref())
            };

            let (outcome, uncertain) = self.commit_ref_update(
                namespace,
                &bare,
                expected,
                request,
                office_head_for_commit,
                redactions_for_commit,
                anchor_bytes.as_deref(),
                chunk_fence.as_deref(),
                trust_seal.as_deref(),
            )?;

            match outcome {
                CasOutcome::RedactionsMoved
                    if attempt < REDACTION_ATTEMPTS && self.affords_another(started.elapsed()) =>
                {
                    continue;
                }
                CasOutcome::RedactionsMoved => {
                    return Err(HeadError::conflict(
                        "A redaction was recorded while this update was checked; retry it."
                            .to_string(),
                    ));
                }
                CasOutcome::Committed => {
                    self.judge_after_write();
                    return Ok(());
                }
                CasOutcome::Conflict { current } => {
                    return Err(self.moved_or_deleted(&bare, &current, &request.old_head));
                }
                CasOutcome::OfficeMoved { current } => return Err(self.office_moved(&current)),
                CasOutcome::AnchorMoved => return Err(self.anchor_moved()),
                // A round's census started after the fence read above; the audit is not run again
                // against a round that blocks every commit until its delete is done.
                CasOutcome::ChunkFenceMoved => return Err(self.chunk_fence_moved()),
                // A seal was set after the read above; the audit is not run again while it holds.
                CasOutcome::TrustSealMoved => return Err(self.trust_seal_moved()),
                CasOutcome::Transient(_) => return Err(self.transient_contention(uncertain)),
                CasOutcome::FormatMoved => unreachable!("`fenced` answers a moved format itself"),
            }
        }

        unreachable!("the last attempt answers every outcome")
    }

    /// Refuse, as this head's own damage, when the store cannot give `old_head`'s parcel or root
    /// tree. The store is asked, not the scratch: a pooled one may hold what the store has lost.
    fn check_current_head(&self, old_head: &str) -> HeadResult<()> {
        let read = self.stored_parcel(old_head).and_then(|old| self.stored_tree(&old.tree_hash));

        read.map(|_| ()).map_err(|error| {
            HeadError::internal(format!(
                "The pallet's current head {} cannot be read: {}",
                old_head, error
            ))
        })
    }

    /// The parcel `hash`, read from the object store itself, never from a scratch.
    fn stored_parcel(&self, hash: &str) -> Result<Parcel, String> {
        let bytes =
            self.objects.get(hash)?.ok_or_else(|| format!("Parcel {} is missing.", hash))?;

        object_utils::parse_parcel_bytes(hash, &bytes)
    }

    /// The tree `hash`, read as [`stored_parcel`](Self::stored_parcel) reads a parcel.
    fn stored_tree(&self, hash: &str) -> Result<TreeItem, String> {
        let bytes = self.objects.get(hash)?.ok_or_else(|| format!("Tree {} is missing.", hash))?;

        object_utils::parse_tree_bytes(hash, &bytes)
    }

    /// Whether this invocation's window can take another attempt that took `attempt`, with as
    /// much again to spare and [`REDACTION_ANSWER_RESERVE`] to answer in, so a ref update that keeps
    /// losing to new redactions answers its `409`, and a lift commit promoting large objects its
    /// not-ready, rather than run out of time with no answer. Without a deadline, always.
    fn affords_another(&self, attempt: std::time::Duration) -> bool {
        self.deadline
            .as_ref()
            .is_none_or(|deadline| deadline.left() > attempt * 2 + REDACTION_ANSWER_RESERVE)
    }

    /// A ref update's commit: one DynamoDB transaction conditioned on every movable input the
    /// audit consumed — the pallet's own head, the office head (when read), the `@redactions`
    /// head (when read), the trust anchor, the trust seal and the chunk fence — so a concurrent office lift or re-genesis refuses
    /// this update exactly as a concurrent lift to this same pallet always has (FORK-95 design
    /// memo, "Two instantiations of one invariant" / claim C13). A refusal that shows no input
    /// moved is re-issued — the transaction alone, never the audit — under one request token and
    /// one bounded budget before it is answered (claim C14, arm two; see `reissue.rs`). As for the
    /// anchor write, whether any attempt may have landed is tracked across all of them: the
    /// answer's `bool`.
    #[allow(clippy::too_many_arguments)]
    fn commit_ref_update(
        &self,
        namespace: PalletNamespace,
        bare: &str,
        expected: ExpectedHead<'_>,
        request: &RefUpdateRequest,
        office_head: OfficePrecondition<'_>,
        redactions: RedactionsPrecondition<'_>,
        anchor_bytes: Option<&str>,
        chunk_fence: Option<&str>,
        trust_seal: Option<&str>,
    ) -> HeadResult<(CasOutcome, bool)> {
        let uncertain = Cell::new(false);
        let outcome = fenced(
            &self.refs,
            |fence| {
                reissue(
                    self.deadline.as_ref(),
                    |token| {
                        self.refs.compare_and_set_head(
                            namespace,
                            bare,
                            expected,
                            &request.new_head,
                            office_head,
                            redactions,
                            anchor_bytes,
                            chunk_fence,
                            trust_seal,
                            fence,
                            token,
                        )
                    },
                    |outcome| match outcome {
                        CasOutcome::Transient(cause) => {
                            Some(noting_uncertainty(&uncertain, *cause))
                        }
                        _ => None,
                    },
                )
                .or_else(|error| settled_as_transient(&uncertain, error, CasOutcome::Transient))
            },
            |outcome| *outcome == CasOutcome::FormatMoved,
        )?;

        Ok((outcome, uncertain.get()))
    }

    /// `DELETE /v1/pallets/{name}?old_head=` — delete a user pallet the caller saw at `old_head`,
    /// leaving a tombstone of that head in its place.
    ///
    /// The checks run in the direct head's order and answer with its codes: a meta pallet is
    /// `422`; an operator whose role and grants do not admit the pallet is `403`; a pallet not at
    /// `old_head` is the moved refusal, or the deleted one when it was deleted at another head —
    /// and `200` with nothing written when it is already deleted at `old_head`, the state a delete
    /// whose answer was lost left behind; the warehouse's default pallet is `409`, and so is a
    /// pallet an open haul names (a read-time check, as on every head).
    ///
    /// The commit conditions on the pallet's head, on the office as the authority check read it
    /// (unborn included, on every warehouse: in the trust-bootstrap window the check admits every
    /// operator *because* no office exists, so an office lifted before the commit must refuse it),
    /// and on the anchor's stored bytes. A refusal because the office or the anchor moved decides
    /// again from fresh reads, up to [`DELETE_ATTEMPTS`] times; a transient refusal is re-issued as
    /// a ref update's is.
    pub fn delete_pallet(&self, caller: &Principal, name: &str, old_head: &str) -> HeadResult<()> {
        let pallet_ref = PalletRef::parse(name).map_err(HeadError::unprocessable)?;

        if pallet_ref.namespace == PalletNamespace::Meta {
            return Err(HeadError::unprocessable(format!(
                "Meta pallet \"{}\" cannot be deleted: it is tracked metadata, not a line of work.",
                name
            )));
        }

        require_object_hash(old_head)?;

        let bare = pallet_ref.name.clone();

        for attempt in 1..=DELETE_ATTEMPTS {
            let last = attempt == DELETE_ATTEMPTS;

            // Read once per attempt; the commit conditions on exactly these values.
            let (anchor, anchor_bytes) = match self.refs.get_trust().map_err(HeadError::internal)? {
                Some((anchor, bytes)) => (Some(anchor), Some(bytes)),
                None => (None, None),
            };
            let office_head = self.read_office_head()?;

            if matches!(caller, Principal::Operator(_)) {
                let office_state = self.office_state_at(&anchor, office_head.as_deref())?;

                authority_utils::may_move(caller, &anchor, &office_state, &pallet_ref)
                    .map_err(forbidden)?;
            }

            match self.refs.get_head(PalletNamespace::User, &bare).map_err(HeadError::internal)? {
                RefHead::Live(head) if head == old_head => {}
                RefHead::Deleted(tombstone) if tombstone == old_head => return Ok(()),
                RefHead::Deleted(tombstone) => return Err(self.deleted(&bare, &tombstone)),
                current => {
                    return Err(self
                        .moved(&current.live().map(str::to_string), &Some(old_head.to_string())));
                }
            }

            if bare == self.refs.default_pallet().map_err(HeadError::internal)? {
                return Err(HeadError::conflict(format!(
                    "Pallet \"{}\" is this remote's default pallet, which a new warehouse checks \
                    out; it cannot be deleted. Nothing was deleted.",
                    bare
                )));
            }

            haul_utils::refuse_an_open_haul(&bare, &self.read_hauls()?)
                .map_err(HeadError::conflict)?;

            let office_precondition = match office_head.as_deref() {
                Some(head) => OfficePrecondition::At(head),
                None => OfficePrecondition::Unborn,
            };

            let uncertain = Cell::new(false);
            let outcome = fenced(
                &self.refs,
                |fence| {
                    reissue(
                        self.deadline.as_ref(),
                        |token| {
                            self.refs.delete_head(
                                PalletNamespace::User,
                                &bare,
                                old_head,
                                office_precondition,
                                anchor_bytes.as_deref(),
                                fence,
                                token,
                            )
                        },
                        |outcome| match outcome {
                            CasOutcome::Transient(cause) => {
                                Some(noting_uncertainty(&uncertain, *cause))
                            }
                            _ => None,
                        },
                    )
                    .or_else(|error| settled_as_transient(&uncertain, error, CasOutcome::Transient))
                },
                |outcome| *outcome == CasOutcome::FormatMoved,
            )?;

            match outcome {
                CasOutcome::Committed => {
                    self.judge_after_write();
                    return Ok(());
                }
                CasOutcome::OfficeMoved { .. } | CasOutcome::AnchorMoved if !last => continue,
                // Two deletes racing from the same head: the loser finds the tombstone the winner
                // wrote, which is what it asked for.
                CasOutcome::Conflict { current: RefHead::Deleted(tombstone) }
                    if tombstone == old_head =>
                {
                    return Ok(());
                }
                CasOutcome::Conflict { current } => {
                    return Err(self.moved_or_deleted(
                        &bare,
                        &current,
                        &Some(old_head.to_string()),
                    ));
                }
                CasOutcome::OfficeMoved { current } => return Err(self.office_moved(&current)),
                CasOutcome::AnchorMoved => return Err(self.anchor_moved()),
                CasOutcome::FormatMoved => unreachable!("`fenced` answers a moved format itself"),
                CasOutcome::ChunkFenceMoved => {
                    return Err(HeadError::internal(
                        "A pallet delete was refused on a chunk fence \
                        precondition it never built.",
                    ));
                }
                CasOutcome::RedactionsMoved => {
                    return Err(HeadError::internal(
                        "A pallet delete was refused on a @redactions \
                        precondition it never built.",
                    ));
                }
                CasOutcome::TrustSealMoved => {
                    return Err(HeadError::internal(
                        "A pallet delete was refused on a trust seal \
                        precondition it never built.",
                    ));
                }
                CasOutcome::Transient(_) => {
                    // Under one token an earlier attempt may still have landed: the ref decides.
                    // A ref that left `old_head` some other way is answered as the commit's
                    // conflict would have been, not as contention that moved nothing.
                    // A read that fails too leaves the fate where the attempts left it.
                    return match self.refs.get_head(PalletNamespace::User, &bare) {
                        Ok(RefHead::Deleted(tombstone)) if tombstone == old_head => Ok(()),
                        Ok(RefHead::Live(head)) if head == old_head => {
                            Err(self.delete_contention(&bare, old_head, uncertain.get(), None))
                        }
                        Ok(current) => {
                            Err(self.moved_or_deleted(&bare, &current, &Some(old_head.to_string())))
                        }
                        Err(error) => Err(self.delete_contention(
                            &bare,
                            old_head,
                            uncertain.get(),
                            Some(&error),
                        )),
                    };
                }
            }
        }

        unreachable!("the last attempt answers every outcome")
    }

    /// The hauls at the warehouse's `@haul` head, mirrored into the scratch and read there; empty
    /// while `@haul` is unborn. A delete needs only each haul's source, target and status, so no
    /// signer is attributed.
    fn read_hauls(&self) -> HeadResult<haul_utils::HaulsRead> {
        let Some(haul_head) = self
            .refs
            .get_head(PalletNamespace::Meta, HAUL_PALLET_NAME)
            .map_err(HeadError::internal)?
            .live()
            .map(str::to_string)
        else {
            return Ok(haul_utils::HaulsRead::default());
        };

        let scratch = self.scratch().map_err(HeadError::internal)?;

        scratch.scoped(|| {
            materialize_state(&self.objects, &haul_head, &mut Mirror::default())?;
            haul_utils::read_hauls_at(&haul_head, &|_| String::new()).map_err(HeadError::internal)
        })
    }

    /// `POST /v1/objects/intact` — which of these objects does the store still hold whole, and
    /// would this head serve? Each is read from the store and hashed for the answer, never taken
    /// from the scratch, so a client may free its own copy of what is confirmed. One that is
    /// absent, damaged, not served (as [`batch`](Head::batch) judges it) or whose read failed is in
    /// neither list.
    ///
    /// The first round of reads always runs. Once the invocation deadline is within
    /// [`INTACT_ANSWER_RESERVE`] no other starts: the objects already in hand are still judged, and
    /// the rest are named `unjudged` for the client to ask about again.
    pub fn intact(&self, hashes: &[String]) -> HeadResult<IntactObjectsResponse> {
        self.reject_malformed_batch(hashes)?;

        let withheld = self.not_served(hashes)?;
        let mut seen: HashSet<&str> = HashSet::new();
        let asked: Vec<&String> = hashes
            .iter()
            .filter(|hash| seen.insert(hash.as_str()) && !withheld.contains(hash.as_str()))
            .collect();
        let mut ahead =
            ReadAhead::new(&self.objects, asked.iter().map(|hash| (*hash).clone()).collect());
        let mut answer = IntactObjectsResponse { intact: Vec::new(), unjudged: Vec::new() };

        for (index, hash) in asked.into_iter().enumerate() {
            let is_out_of_time = || {
                self.deadline
                    .as_ref()
                    .is_some_and(|deadline| deadline.left() < INTACT_ANSWER_RESERVE)
            };
            if index > 0 && !ahead.holds(hash) && is_out_of_time() {
                answer.unjudged.push(hash.clone());
                continue;
            }

            match ahead.take(hash, u64::MAX) {
                Ok(Some(bytes)) if object_utils::verify_object_bytes(hash, &bytes).is_ok() => {
                    answer.intact.push(hash.clone())
                }
                _ => {}
            }
        }

        Ok(answer)
    }

    /// Of `hashes`, those a [`batch`](Head::batch) leaves out and [`intact`](Head::intact) never
    /// confirms, whatever the store holds: content an applied or undecided redaction names, content
    /// the host withholds, and the chunks of either. Withheld content is settled before the chunk
    /// gate, so a withheld recipe's chunks are gated.
    fn not_served<'a>(&self, hashes: &'a [String]) -> HeadResult<HashSet<&'a str>> {
        let verdicts = self.judge_hashes(hashes)?;
        let host_withheld = self.withholding()?.applying();
        let chunks_withheld =
            chunks::withheld(&self.objects, &self.refs, hashes).map_err(HeadError::internal)?;

        Ok(hashes
            .iter()
            .map(String::as_str)
            .filter(|hash| {
                matches!(
                    verdicts.get(*hash),
                    Some(redaction::Verdict::Applied { .. } | redaction::Verdict::Undecided(_))
                ) || host_withheld.contains(*hash)
                    || chunks_withheld.contains_key(*hash)
            })
            .collect())
    }

    /// `POST /v1/objects/batch` — many objects in one bundle-format stream (forklift's
    /// packfile moment). Objects the store lacks are simply absent; the client falls back
    /// to loose fetches. Objects are read from the store several at a time ([`ReadAhead`]), then
    /// each but a chunk is mirrored into the scratch, and each is written into the bundle, in
    /// request order. A bundle carries no signatures, so none are read here.
    ///
    /// The answer stops early, with what it has, once the bundle holds [`BATCH_BYTE_BUDGET`]
    /// object bytes or the invocation deadline is within [`BATCH_ANSWER_RESERVE`] — a request
    /// may name 512 objects of up to 64 MiB each, and the function has neither the memory nor the
    /// time for that. It always looks for the first requested object, and the byte budget never
    /// stops an answer that carries nothing. The deadline stops it only where it would read from
    /// the store again: up to there, objects already read and those the scratch may give are still
    /// carried. An answer that stopped before looking for every requested object is marked with why
    /// it stopped — whether or not the store holds the ones it skipped, which it did not stop to
    /// find out. A budget cut sends the client back for the rest; a deadline cut sends it to
    /// fetching the rest one object at a time.
    ///
    /// The bundle is the one *response* that has no small bound — it is as large as the
    /// objects asked for, up to that budget — so a store that can offload it hands back a
    /// presigned `GET` rather than squeezing megabytes back through the control plane. Same
    /// medicine as the upload path, in the other direction — except the router answers `303`,
    /// not `307`, since this request is a `POST` and the presigned target only ever accepts `GET`.
    pub fn batch(&self, hashes: &[String]) -> HeadResult<BatchResult> {
        self.reject_malformed_batch(hashes)?;

        // Left out of the bundle, as an object the store lacks is.
        let withheld = self.not_served(hashes)?;

        let scratch = self.scratch().map_err(HeadError::internal)?;

        let (bundle, cut) = scratch.scoped(|| -> HeadResult<(Vec<u8>, Option<BatchCut>)> {
            let mut bundle = bundle_utils::BundleWriter::new().map_err(HeadError::internal)?;
            let mut seen: HashSet<&str> = HashSet::new();
            let wanted: Vec<&String> = hashes
                .iter()
                .filter(|hash| seen.insert(hash.as_str()) && !withheld.contains(hash.as_str()))
                .collect();
            let mut unread = VecDeque::new();
            for hash in &wanted {
                if !file_utils::does_object_exist(hash).map_err(HeadError::internal)? {
                    unread.push_back((*hash).clone());
                }
            }
            let mut ahead = ReadAhead::new(&self.objects, unread);
            let mut cut = None;

            for (index, hash) in wanted.into_iter().enumerate() {
                cut = self.batch_answer_cut(&bundle, false);
                if cut.is_some() {
                    break;
                }

                // The scratch verified what it holds when it stored it, and `check_and_mirror`
                // verifies what the store gives, so no unverified bytes enter the bundle.
                let mirrored = mirrored_copy(hash).map_err(HeadError::internal)?;

                // No copy to carry from the scratch and none in hand: it takes another read from
                // the store.
                if mirrored.is_none() && index > 0 && !ahead.holds(hash) {
                    cut = self.batch_answer_cut(&bundle, true);
                    if cut.is_some() {
                        break;
                    }
                }

                let object = match mirrored {
                    Some(bytes) => Some(bytes),
                    None => match ahead
                        .take(hash, bundle.room(self.batch_byte_budget))
                        .map_err(HeadError::internal)?
                    {
                        Some(bytes) => {
                            check_and_mirror(hash, &bytes)?;
                            Some(bytes)
                        }
                        // The store lacks it: it is simply not in the bundle — the documented
                        // contract.
                        None => None,
                    },
                };

                if let Some(object) = object {
                    bundle.push(hash, &object).map_err(HeadError::internal)?;
                }
            }

            Ok((bundle.finish().map_err(HeadError::internal)?, cut))
        })?;

        let delivery = match self.objects.offload_response(bundle).map_err(HeadError::internal)? {
            OffloadedResponse::Url(url) => BatchDelivery::Redirect(url),
            OffloadedResponse::Inline(bundle) => BatchDelivery::Bundle(bundle),
        };

        Ok(BatchResult { delivery, cut })
    }

    /// Whether a `batch` answer holding `bundle` stops here, and why: it carries an object and is
    /// past the byte budget, or its next object `needs_read` from the store and the invocation
    /// deadline is within the answer reserve. The deadline counts lookups of objects the store
    /// lacks too, since on a slow store those spend the time as surely as reads do. An answer that
    /// meets both bounds says it ran short of time — the cut that tells the client not to ask
    /// again.
    fn batch_answer_cut(
        &self,
        bundle: &bundle_utils::BundleWriter,
        needs_read: bool,
    ) -> Option<BatchCut> {
        let short_of_time = self
            .deadline
            .as_ref()
            .is_some_and(|deadline| deadline.left() < self.batch_answer_reserve);

        match (bundle.is_full(self.batch_byte_budget), short_of_time) {
            (true, false) => Some(BatchCut::Budget),
            (true, true) => Some(BatchCut::Deadline),
            (false, true) if needs_read => Some(BatchCut::Deadline),
            (false, _) => None,
        }
    }

    /// `GET /v1/bundles/latest` — the whole-warehouse bundle. Building it is periodic ECS
    /// work in the hosted deployment (DESIGN.html §4.3/§4.6); until a builder runs, this
    /// is a spec-compliant `404` and clients fall back to loose/batch fetches.
    pub fn bundle_latest(&self) -> HeadResult<Vec<u8>> {
        Err(HeadError::not_found("No bundle has been built.".to_string()))
    }

    /// `POST /lift/{session}/commit` — the additive session-commit step (the split-verify
    /// decision, 2026-07-06). In the AWS deployment the client uploads straight to a staging
    /// prefix, so the control plane never saw the bytes. This is where the small
    /// control-plane objects of `session` are **verified and promoted** to their hash keys
    /// (synchronously, via [`ObjectStore::verify_and_promote`]) — until it runs they are not
    /// fetchable, and a corrupt or malformed one is discarded and stops the lift rather than
    /// ever becoming visible.
    ///
    /// Large blobs are only checked for *presence at their canonical key*, which is itself
    /// the proof they were verified: the staging verifier promotes a blob only after the
    /// same hash and form checks. A blob absent there is probed in the session's
    /// staging area: still staged means the verifier has not caught up, answered as a `503`
    /// with `Forklift-Commit: not-ready` that the client retries; gone from both places means
    /// the upload was discarded (the verifier rejected it) or never sent, a terminal `422`
    /// whose next step is running the lift again.
    ///
    /// Promotion is idempotent, so a retried commit is safe. A commit whose promotions would not
    /// fit the invocation's window answers not-ready once it has promoted what it can, and its
    /// retry carries on from there. Once everything is promoted the
    /// session's staging prefix is swept — but only on the **final** batch (`more == false`). A
    /// lift touching a maximal chunked file lists too many chunk hashes for one request, so the
    /// client paginates and sets `more: true` on every batch but the last; an early batch verifies
    /// and presence-checks its slice without sweeping, because the sweep is session-wide and would
    /// otherwise discard chunks a later batch still needs staged. An old client never sets `more`
    /// (it defaults to `false`), so a single-shot lift verifies, presence-checks, and sweeps
    /// exactly as before.
    pub fn commit_lift(
        &self,
        caller: &Principal,
        session: &str,
        control_plane: &[String],
        blobs: &[String],
        more: bool,
    ) -> HeadResult<()> {
        self.require_uploader(caller)?;

        // Redacted content is never promoted, and the commit is refused: its staged copy is
        // deleted, and so is a canonical copy an earlier attempt of this commit promoted. So is
        // content its host withholds, refused `451`, its staged copy deleted. Settled first, so a
        // withheld recipe's chunks are gated below.
        let withholding = self.withholding()?;
        let named: Vec<String> = control_plane.iter().chain(blobs.iter()).cloned().collect();
        self.refuse_applied_staged(session, &named, &withholding)?;

        // While a redacted-chunk round runs, none of its recipes' chunks is promoted.
        if let Some(hash) = chunks::refuses_promotion(&self.objects, &self.refs, control_plane)
            .map_err(HeadError::internal)?
        {
            return Err(chunks::promotion_refused(&hash));
        }

        let mut promoted = Vec::new();
        let mut slowest = std::time::Duration::ZERO;

        for hash in control_plane {
            // A large tree, parcel or recipe is read and parsed here, one at a time, so a batch
            // of them may not fit the invocation's window. What is promoted stays promoted: the
            // commit answers not-ready while it still has time, and its retry carries on from there.
            if !promoted.is_empty() && !self.affords_another(slowest) {
                self.refuse_applied_promoted(session, &promoted, &withholding)?;

                return Err(HeadError::commit_not_ready(format!(
                    "The remote promoted {} of the lift's {} objects before running short of time; \
                    the lift session is not ready to commit.",
                    promoted.len(),
                    control_plane.len()
                )));
            }

            let started = SystemTime::now();
            let outcome =
                self.objects.verify_and_promote(session, hash).map_err(HeadError::internal)?;
            slowest = slowest.max(started.elapsed().unwrap_or_default());

            match outcome {
                PromoteOutcome::Promoted | PromoteOutcome::AlreadyPresent => {
                    promoted.push(hash.clone())
                }
                PromoteOutcome::Missing => {
                    // Not "never arrived": an earlier attempt of this commit whose answer was
                    // lost may have discarded it as corrupt or too large.
                    return Err(upload_discarded(format!(
                        "Object {} is not on the remote: its upload was discarded (rejected as \
                        corrupt, malformed or too large) or never arrived. The lift session cannot commit.",
                        hash
                    )));
                }
                PromoteOutcome::Corrupt { actual } => {
                    return Err(upload_discarded(format!(
                        "Staged object {} is corrupt (it hashes to {}); it was discarded, not \
                        promoted, and the lift session cannot commit.",
                        hash, actual
                    )));
                }
                // Not `upload_discarded`: the same client would upload the same bytes again. The
                // refusal is the one a native head gives these bytes on upload.
                PromoteOutcome::Malformed { reason } => {
                    return Err(HeadError::unprocessable(format!(
                        "{} The staged copy was discarded, and the lift session cannot commit.",
                        reason
                    )));
                }
                // The head's store holds every object it promotes; only the verifier's leaves one.
                PromoteOutcome::LeftStaged => {
                    return Err(HeadError::internal(format!(
                        "The object store left staged object {} unpromoted.",
                        hash
                    )));
                }
            }
        }

        // A redaction that applied between the check above and a promotion's write found no
        // object to delete: the copy just written is deleted here instead.
        self.refuse_applied_promoted(session, &promoted, &withholding)?;

        self.check_blobs_promoted(session, blobs)?;

        // Sweep the session's staging prefix only when this is the final batch. An intermediate
        // batch (`more`) leaves staging intact so a later batch's still-staged chunks survive to
        // be presence-checked; the final batch (or the only batch of a single-shot lift) sweeps.
        //
        // A client that never sends a final (`more: false`) batch — crashed, killed, or simply
        // abandoned mid-lift — leaves its staged objects unswept forever: no code path here ever
        // revisits a session it was not explicitly told is done, and paginating widens the window
        // (§9.4b Stage 3, W2). This is an operational gap, not a code one: the deploying operator
        // MUST configure an S3 lifecycle rule expiring the `staging/` prefix (see the "Operational
        // requirement" section of `aws::s3`'s module docs for the full reasoning and the suggested
        // age).
        if !more {
            self.objects.discard_session(session).map_err(HeadError::internal)?;
        }

        Ok(())
    }

    /// Whether every one of a lift commit's `blobs` is at its canonical key, and if not, which
    /// answer the commit gets: a terminal `422` (`staged_upload_discarded`) when some blob is in
    /// neither place, else the retriable `503` not-ready while some blob is still staged. Each
    /// names the first such blob in `blobs` order.
    ///
    /// The probes run canonical, then staged, then canonical again for the blobs found in neither,
    /// and the last probe is what makes "in neither" sound: a blob promoted between the first two
    /// probes has left staging, and would otherwise read as discarded. That needs promotion to
    /// write the canonical key before it drops the staged copy, which S3's `verify_and_promote`
    /// does on every promoting path; the in-memory store does both under the `objects` lock.
    ///
    /// Bulk probes, not one `exists` per blob: a large chunked commit batch can name thousands of
    /// blobs, and a serial walk of them is exactly the pattern that blows API Gateway's 29 s
    /// ceiling. The staging and re-probe passes cost nothing unless some blob is missing.
    fn check_blobs_promoted(&self, session: &str, blobs: &[String]) -> HeadResult<()> {
        let missing = self.objects.objects_missing(blobs).map_err(HeadError::internal)?;

        if missing.is_empty() {
            return Ok(());
        }

        let staged: HashSet<String> = self
            .objects
            .objects_staged(session, &missing)
            .map_err(HeadError::internal)?
            .into_iter()
            .collect();

        let unstaged: Vec<String> =
            missing.into_iter().filter(|hash| !staged.contains(hash)).collect();

        let gone: HashSet<String> = self
            .objects
            .objects_missing(&unstaged)
            .map_err(HeadError::internal)?
            .into_iter()
            .collect();

        if let Some(hash) = blobs.iter().find(|hash| gone.contains(hash.as_str())) {
            return Err(upload_discarded(format!(
                "Blob {} is not on the remote: its upload was discarded (rejected as corrupt, malformed or too \
                large) or never arrived. The lift session cannot commit.",
                hash
            )));
        }

        if let Some(hash) = blobs.iter().find(|hash| staged.contains(hash.as_str())) {
            return Err(HeadError::commit_not_ready(format!(
                "Blob {} is uploaded but the remote has not accepted it into the warehouse yet; \
                the lift session is not ready to commit.",
                hash
            )));
        }

        // Every blob missing at the first probe was promoted before the re-probe.
        Ok(())
    }

    /// The `422` for a batch request over the protocol cap, or naming anything but object hashes
    /// ([`require_object_hash`]).
    fn reject_malformed_batch(&self, hashes: &[String]) -> HeadResult<()> {
        if hashes.len() > MAX_MISSING_BATCH {
            return Err(HeadError::unprocessable(format!(
                "At most {} hashes per request; batch larger sets.",
                MAX_MISSING_BATCH
            )));
        }

        hashes.iter().try_for_each(|hash| require_object_hash(hash))
    }

    /// The `409` for a ref that is not where the client expected it.
    fn moved(&self, current: &Option<String>, expected: &Option<String>) -> HeadError {
        HeadError::conflict(String::from(forklift_core::util::pallet_utils::pallet_moved_refusal(
            current.as_deref(),
            expected.as_deref(),
        )))
    }

    /// The `409` for a creation over the tombstone at `tombstone` that did not acknowledge it
    /// (`acknowledged` false), or whose new head does not descend from it.
    fn recreation_refused(&self, bare: &str, tombstone: &str, acknowledged: bool) -> HeadError {
        HeadError::conflict(String::from(pallet_utils::pallet_recreation_refusal(
            bare,
            tombstone,
            acknowledged,
            false,
        )))
    }

    /// The `409` for a ref found deleted at `tombstone` by a request that expected it live.
    fn deleted(&self, bare: &str, tombstone: &str) -> HeadError {
        HeadError::conflict(String::from(pallet_utils::pallet_deleted_refusal(
            bare, tombstone, false,
        )))
    }

    /// The `409` for a commit whose pallet precondition failed: [`Self::deleted`] when the ref
    /// is now a tombstone, else [`Self::moved`].
    fn moved_or_deleted(
        &self,
        bare: &str,
        current: &RefHead,
        expected: &Option<String>,
    ) -> HeadError {
        match current {
            RefHead::Deleted(tombstone) => self.deleted(bare, tombstone),
            RefHead::Live(head) => self.moved(&Some(head.clone()), expected),
            RefHead::Absent => self.moved(&None, expected),
        }
    }

    /// The `503` for a delete whose fate this request could not settle: with `uncertain` false
    /// every attempt was refused for a reason showing no input moved, so nothing did whatever the
    /// ref read back says or whether it could be read; with it true an attempt may have landed,
    /// and neither the attempts nor the ref read back confirmed it. `read_fault` is why the ref
    /// could not be read back, when it could not. Both state only what this request knows — the
    /// head it was for and, when it read the pallet back, that it was still live there — and send
    /// the caller to look before deleting again. What a listing then means is the protocol's to
    /// say, not this message's.
    fn delete_contention(
        &self,
        bare: &str,
        old_head: &str,
        uncertain: bool,
        read_fault: Option<&str>,
    ) -> HeadError {
        let what = match uncertain {
            true => format!("The delete could not be confirmed: {}", UNCONFIRMED),
            false => "The delete could not complete: the warehouse's storage stayed busy through \
                every attempt this request could afford, most likely a push touching its office \
                pallet at the same time. None of its attempts was applied."
                .to_string(),
        };
        let target = format!("The delete was for \"{}\" at {}.", bare, old_head);
        let next = format!(
            "Check the pallet's head now (\"forklift pallet list --remote\" shows it) before deleting \
            \"{}\" again.",
            bare
        );

        let fault = read_fault.map(|fault| fault.split_whitespace().collect::<Vec<_>>().join(" "));
        let read = match fault.as_deref().map(|fault| fault.strip_suffix('.').unwrap_or(fault)) {
            Some(fault) if !fault.is_empty() => {
                format!(" Reading the pallet back failed too ({}).", fault)
            }
            Some(_) => " Reading the pallet back failed too.".to_string(),
            None => format!(" It was still live at {} when this request read it back.", old_head),
        };

        HeadError::service_unavailable(format!("{} {}{} {}", what, target, read, next))
    }

    /// The `409` for an office lift landing between the audit and the commit: the pallet
    /// itself did not move, but the office state the audit trusted did.
    fn office_moved(&self, current: &Option<String>) -> HeadError {
        HeadError::conflict(String::from(forklift_core::util::pallet_utils::remote_ahead_refusal(
            format!(
                "The office pallet moved during the audit: its head is now {}. Lower and retry.",
                current.as_deref().unwrap_or("unborn")
            ),
        )))
    }

    /// The `409` for the trust anchor changing between the audit and the commit (established,
    /// or replaced by a re-genesis).
    fn anchor_moved(&self) -> HeadError {
        HeadError::conflict(
            "The trust anchor changed during the audit; re-read the warehouse and retry."
                .to_string(),
        )
    }

    /// The `503` for a commit refused for a reason that shows no input moved — most often
    /// DynamoDB's own concurrency control (`TransactionConflict`) with another push racing this
    /// one for the shared office item. Unlike `moved`/`office_moved`/`anchor_moved`, this does not
    /// claim any value changed, so it must never be worded as one of those: a later attempt may
    /// succeed with nothing having moved at all.
    ///
    /// Reached only after the head has re-issued the commit itself as many times as one budget
    /// and the invocation window allow, or a re-issue faulted after an attempt of unknown fate
    /// (claim C14, arm two; `reissue.rs`). The client's
    /// `update_ref` has no retry path of its own for this status, so the wording says "run the
    /// push again" — an instruction a person or a script can act on — and never "retry" bare,
    /// which would imply a client-side mechanism that does not exist.
    ///
    /// When `uncertain` — some attempt of this request may yet land — running the identical push
    /// again could be refused as the pallet having moved, to the client's own new head. So that
    /// message says the outcome is unknown and how to tell, rather than "nothing moved".
    fn transient_contention(&self, uncertain: bool) -> HeadError {
        if uncertain {
            return HeadError::service_unavailable(format!(
                "The commit could not be confirmed: {} Fetch the warehouse before pushing again — \
                if the pallet is already at the pushed head, the push succeeded.",
                UNCONFIRMED
            ));
        }

        HeadError::service_unavailable(
            "The commit could not complete: the warehouse's storage stayed busy through every \
            attempt this request could afford, most likely another push touching its office \
            pallet at the same time. No input is known to have moved. Run the push again once \
            the other push has settled."
                .to_string(),
        )
    }

    /// Refuse an anchor whose `adopts` names history this warehouse does not completely hold:
    /// every warehouse that takes the anchor later fetches that history from here.
    ///
    /// The whole closure is walked, as the lift audit walks it: the adopted chain is an office
    /// chain, so its parcels, trees and record blobs are mirrored into the scratch and checked
    /// there, with the chunk and recipe seams answered by the object store. A
    /// [`pooled`](Self::pooled) scratch may hold what the store has lost since, so the store is
    /// asked about everything the mirror met, in one bulk probe.
    ///
    /// A first anchor is refused too where that history names content this head redacted or
    /// withholds, stored or not ([`Adopting`]).
    fn require_adopted_history(
        &self,
        anchor: &TrustAnchorDto,
        adopting: Adopting,
    ) -> Result<(), HeadError> {
        let Some(adopts) = anchor.adopts.as_deref() else {
            return Ok(());
        };

        let scratch = self.scratch().map_err(HeadError::internal)?;

        scratch.scoped(|| -> HeadResult<()> {
            let mut mirror = Mirror::until(self.deadline.clone()).with_signatures(false);
            materialize(&self.objects, adopts, true, None, &mut mirror)?;

            let stored: BTreeMap<String, Option<ObjectType>> = self
                .objects
                .kinds(&mirror.met())
                .map_err(HeadError::internal)?
                .into_iter()
                .collect();
            let absent: Vec<&str> = stored
                .iter()
                .filter(|(_, kind)| kind.is_none())
                .map(|(hash, _)| hash.as_str())
                .collect();

            // A store that fails to answer the walk is this head's failure, never the walk's `422`.
            let unanswered: RefCell<Option<String>> = RefCell::new(None);
            let note = |error: String| {
                unanswered.replace(Some(error.clone()));
                error
            };

            let verify_closure = |head: &str| {
                if !absent.is_empty() {
                    return Err(audit_utils::WalkFailure::told(format!(
                        "absent objects: {}, starting with {}",
                        absent.len(),
                        absent[..absent.len().min(3)].join(", ")
                    ))
                    .about(absent.iter().map(|hash| hash.to_string()).collect()));
                }

                audit_utils::verify_parcel_closure_with(
                    head,
                    None,
                    audit_utils::ClosureReads {
                        // A record the mirror could not read was not met, so the store is asked.
                        probe: &|hash| match stored.get(hash) {
                            Some(kind) => Ok(ObjectProbe::kind(*kind)),
                            None => self.objects.kind(hash).map(ObjectProbe::kind).map_err(note),
                        },
                        chunks_probe: &|chunks| {
                            chunk_probe(&self.objects, chunks).map_err(|error| (None, note(error)))
                        },
                        load_recipe_chunks: &|hash| {
                            stored_recipe_chunks(hash, self.objects.get(hash).map_err(note))
                        },
                        // A creation (`known_complete: None`) takes no prune candidates.
                        load_base_tree: &|hash| {
                            Err(format!(
                                "Tree {} was read as a prune base, but nothing bounds this walk.",
                                hash
                            ))
                        },
                        // Nothing is tolerated, so no withheld content is judged and no expected head
                        // is read.
                        load_parcel: &|hash| {
                            Err(format!(
                                "Parcel {} was read as an expected head, but this walk has none.",
                                hash
                            ))
                        },
                    },
                    // Strictly, nothing tolerated, as on the served root: content this head
                    // redacted or withholds has to be stored too.
                    &|| Ok(Tolerated::default()),
                )
                .map_err(audit_utils::WalkFailure::from)
            };

            // A refusal naming withheld content says so. Listed only on the refusal, without
            // settling: the note names what the host lists, and a listing that fails leaves the
            // plain refusal, logged, but for a damaged item, which is the answer.
            audit_utils::require_adopted_history(Some(adopts), &verify_closure).map_err(
                |refusal| {
                    if let Some(error) = unanswered.take() {
                        return HeadError::internal(error);
                    }

                    log_unread("trust", refusal.for_log());
                    let told = |refusal: audit_utils::WalkFailure| {
                        HeadError::unprocessable(refusal.for_client().to_string())
                    };

                    match self.withheld_listing() {
                        Ok(listed) => told(audit_utils::withheld_beyond_files(
                            refusal,
                            &withholding::applying(&listed),
                        )),
                        Err(error) if is_withheld_damage(&error.message) => error,
                        Err(error) => {
                            eprintln!(
                                "trust: the withheld items could not be listed for a refusal: {}",
                                error
                            );
                            told(refusal)
                        }
                    }
                },
            )?;

            if adopting == Adopting::Regenesis {
                return Ok(());
            }

            // In the scratch the walk above filled, and read after it. Settled, as a `GET` reads it:
            // one that names a tree or a parcel held when it was settled never applies.
            let refusal = audit_utils::unserved_adopted_history(
                Some(adopts),
                &self.applied_set().map_err(HeadError::internal)?,
                &self.settled_withholding(&mut self.scan_budget())?.applying(),
            )
            .map_err(HeadError::internal)?;

            refusal.map_or(Ok(()), |refusal| Err(HeadError::unprocessable(refusal)))
        })
    }

    /// The `409` for planting an anchor over an office whose own anchor was lost: the chain was
    /// never verified against the anchor offered, so no client may supply one.
    fn anchor_lost() -> HeadError {
        HeadError::conflict(
            "This warehouse holds an office but no trust anchor: its anchor was lost. The \
            server operator must restore it; a client cannot re-establish it."
                .to_string(),
        )
    }

    /// The `409` for trying to replace an established trust anchor.
    fn trust_one_way_door(&self) -> HeadError {
        HeadError::conflict(
            "This warehouse already has a different trust anchor; trust is a one-way door \
            and cannot be replaced."
                .to_string(),
        )
    }
}

/// The copy of `hash` a `batch` may carry from the current scratch: `None` for an object it lacks,
/// for a copy that no longer reads, which is dropped, and for any chunk.
///
/// A chunk is carried from the store alone. Once a round has deleted a removed file's chunks,
/// nothing refuses them by hash for good, since another file may name them again: only the store
/// tells whether they are gone, and a scratch may outlive the round.
fn mirrored_copy(hash: &str) -> Result<Option<Vec<u8>>, String> {
    if !file_utils::does_object_exist(hash)? {
        return Ok(None);
    }

    match file_utils::retrieve_object_by_hash_uncached(hash) {
        Err(error) if is_unreadable(&error) => forget_unreadable(hash, &error).map(|()| None),
        read => read.map(|bytes| (!is_chunk(&bytes)).then_some(bytes)),
    }
}

/// Check `bytes`, which the store holds as `hash`, and mirror them into the current scratch unless
/// they are a chunk, which [`mirrored_copy`] would never give back.
///
/// Bytes core would not take in are refused by name, not answered as a failure of this head's own.
fn check_and_mirror(hash: &str, bytes: &[u8]) -> HeadResult<()> {
    let failed = match is_chunk(bytes) {
        true => None,
        // Mirroring checks them too, so they are checked again only to tell why it failed.
        false => match object_utils::store_object_bytes(hash, bytes) {
            Ok(_) => return Ok(()),
            Err(error) => Some(error),
        },
    };

    object_utils::validate_imported_object(hash, bytes).map_err(held_object_refused)?;
    failed.map_or(Ok(()), |error| Err(HeadError::internal(error)))
}

/// Whether the header of `bytes` says they are a chunk of a chunked file.
fn is_chunk(bytes: &[u8]) -> bool {
    matches!(object_utils::peek_object_type(bytes), Ok(ObjectType::Chunk))
}

/// Log the whole text of a refusal whose client is told less: it names the scratch's files.
fn log_unread(request: &str, cause: Option<String>) {
    if let Some(cause) = cause {
        eprintln!("{}: refused over an object that could not be read: {}", request, cause);
    }
}

/// The chunk hashes of recipe `hash`, from what the object store `read` at it, which no store here
/// checks against the hash.
fn stored_recipe_chunks(
    hash: &str,
    read: Result<Option<Vec<u8>>, String>,
) -> Result<Vec<String>, (String, ReadFault)> {
    let bytes = read.map_err(|error| (error, ReadFault::Untold))?.ok_or_else(|| {
        (format!("Recipe {} is missing.", hash), ReadFault::Decided(Decided::Absent))
    })?;
    object_utils::verify_object_bytes(hash, &bytes)
        .map_err(|error| (error, ReadFault::Decided(Decided::Damaged)))?;
    let recipe = object_utils::parse_recipe_bytes_faulted(hash, &bytes)?;

    Ok(recipe.chunks.into_iter().map(|chunk| chunk.hash).collect())
}

/// The closure walk's bulk probe of a recipe's chunks over `objects`: the absent ones, and those
/// present as another kind.
fn chunk_probe<O: ObjectStore>(objects: &O, chunks: &[String]) -> Result<ChunkProbe, String> {
    Ok(ChunkProbe::from_kinds(objects.kinds(chunks)?))
}

/// The `422` for a client-sent hash spelled any way but the store's own, 64 lowercase hex
/// characters: the same refusal the self-hosted server gives, rather than a miss decided by S3's
/// key casing. The value is not repeated back.
fn require_object_hash(hash: &str) -> HeadResult<()> {
    if object_utils::is_object_hash(hash) {
        return Ok(());
    }

    Err(HeadError::unprocessable(REFUSAL_NOT_AN_OBJECT_HASH))
}

/// The refusal for an object this warehouse's store holds that core does not take in: a copy
/// promoted before its form was checked, or written to the bucket by hand.
fn held_object_refused(reason: String) -> HeadError {
    HeadError::unprocessable(format!("This remote holds an object it cannot serve: {}", reason))
}

/// A lift commit's terminal refusal for an upload the remote does not hold: discarded by
/// verification, or never received. Retrying the commit cannot help; running the lift again
/// uploads it afresh.
fn upload_discarded(message: String) -> HeadError {
    HeadError::unprocessable(String::from(CoreError::refusal(
        RefusalCode::StagedUploadDiscarded,
        message,
        "Run the lift again; it uploads the object afresh.",
    )))
}

/// Why an uncertain transaction's `503` cannot say what happened, shared by the commit's, the
/// anchor write's and the delete's.
const UNCONFIRMED: &str = "an attempt timed out, failed inside the warehouse's storage, or was \
    still being applied when this request stopped trying, so it may or may not have been \
    applied.";

/// A re-issue that faulted, answered as the transient end it would otherwise have had when an
/// earlier attempt under its token was of unknown fate: that attempt may still have landed, so
/// the fault says nothing about the write and must not answer `500` as if it did. With no attempt
/// in doubt the fault is the answer. So is a damaged pallet or withheld item, attempt in doubt or
/// not: waiting does not mend it, and answered as transient it would be retried with no word of
/// the damage.
fn settled_as_transient<T>(
    uncertain: &Cell<bool>,
    error: String,
    transient: fn(TransientCause) -> T,
) -> Result<T, HeadError> {
    let damaged = [RefusalCode::TombstonesDamaged, RefusalCode::WithheldDamaged]
        .into_iter()
        .any(|code| forklift_core::error::frames_code(&error, code));

    match uncertain.get() && !damaged {
        true => Ok(transient(TransientCause::FateUnknown)),
        false => Err(HeadError::internal(error)),
    }
}

/// Whether `message` carries a `withheld_damaged` refusal frame, at its start or wrapped inside it.
fn is_withheld_damage(message: &str) -> bool {
    forklift_core::error::frames_code(message, RefusalCode::WithheldDamaged)
}

/// Pass `cause` through to the re-issue loop, first noting in `uncertain` whether this attempt
/// may yet land. Only a refusal for contention shows the attempt did not: an unknown fate may
/// have committed, and an attempt in progress is one still being applied.
fn noting_uncertainty(uncertain: &Cell<bool>, cause: TransientCause) -> TransientCause {
    if cause != TransientCause::Contended {
        uncertain.set(true);
    }

    cause
}

#[cfg(test)]
mod tests {
    use super::*;
    use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
    use forklift_core::model::recipe::{Recipe, RecipeChunk};

    /// Recipe bytes that are not the ones of their hash are damaged, whether or not they parse.
    ///
    /// Revert: read them without the hash check → a damaged list is taken for the file's → red.
    #[test]
    fn a_stored_recipe_damaged_in_place_is_never_read_as_the_recipe() {
        let recipe = LooseObjectBuilder::build_recipe(&Recipe {
            content_hash: "0".repeat(64),
            total_size: 5,
            chunks: vec![RecipeChunk { hash: "9".repeat(64), size: 5 }],
        });
        let read = |hash: &str, bytes: &[u8]| stored_recipe_chunks(hash, Ok(Some(bytes.to_vec())));

        assert_eq!(read(&recipe.hash, &recipe.content).ok(), Some(vec!["9".repeat(64)]));
        for (case, bytes) in
            [("another recipe", recipe.content.as_slice()), ("no recipe", b"not one")]
        {
            let (error, fault) = read(&"1".repeat(64), bytes).expect_err(case);
            assert!(matches!(fault, ReadFault::Decided(Decided::Damaged)), "{}: {}", case, error);
        }
    }
}
