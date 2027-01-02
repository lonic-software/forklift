//! The two narrow traits the head's protocol logic runs over.
//!
//! [`ObjectStore`] is the byte plane (canonical objects and signature sidecars); on AWS
//! it is S3, and object bytes reach it directly from the client via presigned URLs. Its
//! reads and existence checks funnel the same access `forklift_core::util::file_utils`
//! makes on a local warehouse (`retrieve_object_by_hash`, `does_object_exist`,
//! `store_object_bytes`); its `access`/`put_target` hooks decide whether the head serves
//! bytes itself (the fake, the self-host equivalent) or hands out a `307` to a storage
//! URL (the S3-backed deployment).
//!
//! When bytes bypass the head they land in a **staging prefix** keyed by the lift session,
//! not at the object's hash key. Only [`ObjectStore::verify_and_promote`] — which checks
//! `Blake3(bytes) == hash`, and the object's form as core's own store checks it — moves them to the
//! canonical key, and that is the moment they become fetchable. So invariant 1 ("nothing unverified is ever fetchable") holds for the
//! presigned path structurally, not by a later audit: there is no window in which a client
//! can write arbitrary bytes to a hash key. The staging round trip is the whole reason
//! `put_target` needs a session.
//!
//! [`RefStore`] is the single consistency point — pallet heads and the trust anchor. On AWS it is
//! DynamoDB, and its pallet writes, [`RefStore::compare_and_set_head`] and
//! [`RefStore::delete_head`], are conditional writes: exactly the CAS that lets the serverless head
//! scale horizontally, where the server head's compare-and-set rests on a file lock on one
//! machine's filesystem (§4.5, §4.6). Each conditions on the movable inputs its decision read —
//! the pallet's own head, and, where the caller asks for them, the office head and the trust
//! anchor — as one DynamoDB transaction, so nothing this store cannot see move can make a commit
//! outlive the checks it followed: a ref update's audit, a delete's authority (FORK-95 design
//! memo, "The invariant" / claim C6). Unlike the filesystem, object
//! storage has no directory walk, so ref enumeration is an explicit primitive
//! ([`RefStore::list_refs`]).
//!
//! Every ref and trust write is also fenced on the warehouse's format item (FORK-337): it carries a
//! [`FormatFence`], the format state the request's gate read, so an upgrade that marks the item
//! refuses every write prepared before it, and nothing a request writes ever rewrites the mark.
//!
//! Every method returns `Result<_, String>`: storage failures are opaque strings that the
//! [`Head`](crate::Head) turns into a `500`. The verification and CAS *semantics* live in
//! the head, not the stores — a store only persists and reports.
//!
//! Both traits are **synchronous, deliberately**, even though S3
//! and DynamoDB are async: the audit these stores feed *is* `forklift_core`, which is
//! synchronous to its roots and scoped by a thread-local that must never cross an `.await`.
//! The async boundary therefore lives in the runtime adapter, which runs the whole `Head`
//! call on a blocking thread; an SDK-backed store bridges each future with
//! [`AsyncBridge`](crate::blocking::AsyncBridge). See `blocking.rs` for the full argument.

use forklift_core::enums::object_type::ObjectType;
use forklift_core::util::object_utils;
use forklift_core::util::office_utils::TrustAnchor;
use forklift_core::util::pallet_utils::{PalletNamespace, PalletRef};

/// The outcome of storing an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcome {
    /// The object was newly stored.
    Created,
    /// The object was already present (immutable, so equal hash means equal content).
    AlreadyPresent,
}

/// The outcome of storing a signature sidecar (immutable, like an object, but a
/// *conflicting* sidecar for an already-signed parcel is refused rather than deduplicated).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureOutcome {
    /// The sidecar was newly stored.
    Created,
    /// The identical sidecar was already present.
    AlreadyPresent,
    /// A *different* sidecar already exists — signatures are immutable (`409`).
    Conflict,
}

/// How the head answers a request for an object's bytes.
pub enum ObjectAccess {
    /// The store served the bytes; the head returns them directly (self-host / fake).
    Direct(Vec<u8>),
    /// Follow this URL (a presigned S3 GET) for the bytes — the head answers `307`.
    Redirect(String),
}

/// Where an object upload should go.
pub enum PutTarget {
    /// The head accepts and verifies the bytes itself (self-host / fake).
    Direct,
    /// Upload the bytes to this URL (a presigned S3 PUT); the head answers `307`. The URL
    /// addresses a **staging key**, never the object's hash key: bytes written there are
    /// invisible to [`ObjectStore::exists`]/[`get`](ObjectStore::get) and become fetchable
    /// only once [`ObjectStore::verify_and_promote`] has checked `Blake3(bytes) == hash` and
    /// the object's form, and copied them to the canonical key. That ordering is what upholds invariant 1
    /// against a client that uploads straight to storage (DESIGN.html §4.2 / §4.6).
    Staged(String),
    /// The store stages uploads, but the request named no lift session to stage under —
    /// the head answers `422`. A session-less upload has nowhere to be promoted from.
    SessionRequired,
}

/// Where a large response body went (see [`ObjectStore::offload_response`]).
#[derive(Debug)]
pub enum OffloadedResponse {
    /// Parked in storage; the client fetches it from this presigned `GET`.
    Url(String),
    /// Not parked: the head serves these bytes itself.
    Inline(Vec<u8>),
}

/// The outcome of verifying a staged object and promoting it to its canonical hash key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromoteOutcome {
    /// The staged bytes hashed to `hash` and now live at the canonical key: fetchable.
    Promoted,
    /// The canonical object was already present, so the staged copy (if any) was dropped.
    /// Promotion is idempotent — a retried commit lands here.
    AlreadyPresent,
    /// Nothing is staged under `(session, hash)` and no canonical object exists: the
    /// client never uploaded it.
    Missing,
    /// The staged bytes do **not** hash to `hash`. They are discarded, never promoted;
    /// nothing unverified becomes fetchable. Carries the hash the bytes actually have.
    Corrupt {
        /// What the staged bytes actually hash to.
        actual: String,
    },
    /// The staged bytes hash to `hash` but are not an object core's store would take in
    /// ([`object_utils::check_object_form`](forklift_core::util::object_utils::check_object_form)):
    /// a second spelling of an object, an unknown version, an over-size chunk. They are discarded,
    /// never promoted, so no object gets a second name.
    Malformed {
        /// Core's refusal, naming the object and why.
        reason: String,
    },
    /// The staged object is a large tree, parcel or recipe, which this store does not hold to
    /// parse: it is still staged, unpromoted, for a store that does (the lift commit's). Only the
    /// verifier's store answers it.
    LeftStaged,
}

/// Whether a commit's decision (a ref update's audit, or a delete's authorization) consumed the
/// office head at all, and what it consumed if so.
///
/// Before this type existed, `compare_and_set_head` took a plain `office_head: Option<&str>`
/// alongside `anchor: Option<&str>` — two adjacent parameters of the same type, but `None`
/// meant opposite things on each: for `anchor`, "the trust item must be absent"; for
/// `office_head`, "this commit's own audit never looked at the office head at all", which is
/// not the same claim as "the office pallet is unborn" (a warehouse can have a real, if
/// unaudited, office head that this particular commit simply never consumed — an untrusted
/// push, principally). A future caller reading `office_head: None` as "unborn" rather than
/// "not consumed" would compile clean and fail only at runtime, refusing pushes it should not.
/// This type makes the two readings separate variants — [`NotConsumed`](Self::NotConsumed)
/// and [`Unborn`](Self::Unborn) — so neither can be mistaken for the other.
///
/// `anchor` keeps its plain `Option<&str>` shape rather than getting the same treatment,
/// because the asymmetry it would paper over is real: the office head is *conditionally*
/// consumed (only once trust is established — see `ref_update`'s own gates in `head.rs`),
/// while the anchor is *unconditionally* consumed by every ref update, trusted or not — an
/// untrusted commit's own precondition is exactly "the anchor is still absent". There is no
/// "anchor not consumed" state to represent: the anchor's `None` already means one thing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfficePrecondition<'a> {
    /// The caller's audit never read an office head (an untrusted warehouse's audit touches
    /// nothing office-related). No office precondition is built at all — not "expect unborn".
    NotConsumed,
    /// The caller's decision read the office pallet and found it unborn; the commit must
    /// condition on it still being unborn. A pallet delete builds this whenever the office is
    /// unborn, with or without an anchor. Where it matters is the trust-bootstrap window (anchor
    /// planted, office not yet lifted): there the authority check admitted the caller *because* no
    /// office head existed, so an office lift landing before the commit could deny them, and the
    /// commit must not outlive it. `ref_update` never builds it: an untrusted
    /// audit consumes no office head, and a trusted one refuses an unborn office first.
    Unborn,
    /// The caller's audit read this office head; the commit must condition on it unchanged.
    At(&'a str),
}

/// The `@redactions` head a ref update's redaction check read, as the commit conditions on it.
///
/// A head checked against one set of redactions must not commit once another has landed, so the
/// commit conditions on the `@redactions` head being what the check read: a redaction recorded in
/// between refuses it with [`CasOutcome::RedactionsMoved`], and the head checks again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactionsPrecondition<'a> {
    /// The write checked nothing against the redactions, or is a write of `@redactions` itself,
    /// whose own expected head already pins the item. No condition is built.
    NotConsumed,
    /// The check found `@redactions` unborn; the commit conditions on it still being unborn.
    Unborn,
    /// The check read this `@redactions` head; the commit conditions on it unchanged.
    At(&'a str),
}

impl<'a> RedactionsPrecondition<'a> {
    /// The precondition for a check that read `head`, `None` meaning unborn.
    pub fn read(head: Option<&'a str>) -> RedactionsPrecondition<'a> {
        head.map_or(RedactionsPrecondition::Unborn, RedactionsPrecondition::At)
    }
}

/// What a pallet's ref holds: a live head, a tombstone, or nothing at all.
///
/// A delete keeps the pallet's entry and turns it into a tombstone carrying the head it held
/// (`deleted_head`), so a stale client's lift can be told "deleted on the remote" with a way back
/// rather than recreating the pallet silently, and the handshake can list what was deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefHead {
    /// The pallet is live at this head.
    Live(String),
    /// The pallet was deleted from this head; it is the head the pallet held when it was.
    Deleted(String),
    /// The pallet never existed here.
    Absent,
}

impl RefHead {
    /// The live head, or `None` for a tombstone or an absent pallet.
    pub fn live(&self) -> Option<&str> {
        match self {
            RefHead::Live(head) => Some(head),
            RefHead::Deleted(_) | RefHead::Absent => None,
        }
    }
}

/// What [`RefStore::compare_and_set_head`] expects the pallet's ref to hold — the three states
/// of [`RefHead`], each a different condition on the stored entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedHead<'a> {
    /// The pallet must have no entry at all — neither a head nor a tombstone. A creation that
    /// finds a tombstone conflicts, so a pallet deleted since the caller read it is never
    /// recreated by a request that did not acknowledge the delete.
    Unborn,
    /// The pallet must be a tombstone of exactly this head: an acknowledged re-creation.
    Deleted(&'a str),
    /// The pallet must be live at exactly this head.
    At(&'a str),
}

/// The outcome of [`RefStore::put_items`] and [`RefStore::put_redaction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactionWrite {
    /// Every item now holds its new state.
    Written,
    /// An item no longer held what the caller expected; nothing was written.
    Moved,
    /// The format item no longer held what the fence names; nothing was written.
    FormatMoved,
    /// Refused for a reason that shows nothing moved, or with an unknown fate: read the item
    /// again to learn which.
    Transient(TransientCause),
}

/// One of the items, beside the pallet heads, that a head writes with
/// [`RefStore::put_items`]: each holds one versioned JSON state, read and written whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKey<'a> {
    /// The redaction item of this hash: where that redaction stands.
    Redaction(&'a str),
    /// The withheld item of this hash: the host's statement, and how far withholding it has got
    /// (`crate::withheld`).
    Withheld(&'a str),
    /// The witness of this hash's withheld item: that the host ever withheld it. It is written with
    /// the item, in one transaction, and neither is ever removed, so one without the other is
    /// damage (`crate::withheld`).
    WithheldWitness(&'a str),
    /// The chunk fence: which round of chunk deletion runs, and how far it is. Every ref update
    /// conditions on it.
    ChunkFence,
    /// The chunk ledger: each applied recipe whose chunks or object a round still owes.
    ChunkLedger,
    /// The trust seal: whether a trust anchor's install holds every ref update off, and until
    /// when. Every ref update conditions on it. Each write of it carries a fresh token and is
    /// conditioned on the exact bytes it replaces, and none removes it, so no state of it repeats
    /// an earlier one's bytes.
    TrustSeal,
}

/// One write of [`RefStore::put_items`]: `state` replaces the item at `key`, on condition that
/// it still holds `expected`, the bytes [`RefStore::get_item`] returned (`None`: no item yet).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemWrite<'a> {
    pub key: ItemKey<'a>,
    pub state: &'a str,
    pub expected: Option<&'a str>,
}

/// One row of [`RefStore::list_withheld`], as the table holds it: its whole sort key and its
/// state, `None` when it carries none that is a string. What the row means, and whether it is
/// damage, is `crate::withheld`'s to judge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithheldRow {
    pub entity: String,
    pub state: Option<String>,
}

/// The outcome of [`RefStore::get_items_together`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemsRead {
    /// What each item held at one moment, in the order of the keys: its stored state, or `None`
    /// when there was no such item.
    Read([Option<String>; 2]),
    /// The read was cancelled or refused by contention or throttling, which says nothing of the
    /// items: read again after a pause.
    Contended,
}

/// The trust seal's part in an anchor write: the write lands only while the seal item still holds
/// `sealed`, the bytes the installer wrote, and replaces them with `lifted` in the same
/// transaction. So no anchor lands under a seal that another writer broke, and none leaves its
/// seal standing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealLift<'a> {
    pub sealed: &'a str,
    pub lifted: &'a str,
}

/// Every pallet with an entry, across both namespaces: those live, and those deleted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefListing {
    /// Each live pallet and its head.
    pub live: Vec<(PalletRef, String)>,
    /// Each deleted pallet and the head it held when it was deleted.
    pub tombstones: Vec<(PalletRef, String)>,
}

/// The warehouse's format item, as a write conditions on it. Every ref and trust write carries
/// one, built from the state the request's gate read (`format::gate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatFence {
    /// The item holds this state, the deployment's format, and must still hold it. A check only:
    /// a write never rewrites the item, so it can never erase an upgrade's mark.
    At(String),
    /// The item is absent and the warehouse's partition was empty: a new warehouse. The write
    /// stamps the item with this state, on condition that it is still absent.
    Stamp(String),
}

/// The outcome of a commit that conditions on every movable input a ref update's checks
/// consumed — the pallet's own head, the office head, the `@redactions` head, and the trust
/// anchor (FORK-95 design memo, "The movable inputs" / claim C6). A caller needs to know *which*
/// precondition failed, not just that one did: a moved office head means the pallet itself
/// never budged but something it was audited against did, and the client-facing refusal
/// differs accordingly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CasOutcome {
    /// Every precondition held; the head moved from `expected` to the new value.
    Committed,
    /// The pallet's own ref did not hold what was expected; nothing moved. Carries what it
    /// actually holds, tombstone included, so the caller can tell a pallet that moved from one
    /// that was deleted.
    Conflict { current: RefHead },
    /// The office head the audit consumed has since moved (or the office pallet was born or
    /// retired underneath it). Carries the office pallet's actual current head.
    OfficeMoved { current: Option<String> },
    /// The `@redactions` head the redaction check read has since moved: a redaction was recorded
    /// between the check and the commit. The caller checks the head again against the new one.
    RedactionsMoved,
    /// The trust anchor the audit consumed has since moved: established, replaced by a
    /// re-genesis, or (unreachable today, since nothing deletes it) removed. Nothing at this
    /// call site needs the anchor's new bytes — the caller re-reads and re-decides — so
    /// unlike `Conflict` and `OfficeMoved` this variant carries no payload.
    AnchorMoved,
    /// The format item no longer holds what the [`FormatFence`] expected: an upgrade marked it,
    /// or a concurrent first write stamped it. The caller reads it again.
    FormatMoved,
    /// The chunk fence no longer holds what the ref update read before its audit: a round of
    /// chunk deletion moved on, and what the audit found present may be deleted.
    ChunkFenceMoved,
    /// The trust seal no longer holds what the ref update read before its audit: an install may
    /// be listing the pallet heads. When the anchor moved too, the outcome is
    /// [`AnchorMoved`](CasOutcome::AnchorMoved).
    TrustSealMoved,
    /// The commit was refused for a reason that establishes nothing about whether any of its
    /// inputs actually moved — on DynamoDB, `TransactionConflict` (another transaction
    /// concurrently touching one of this commit's items, the shared office item principally).
    /// A retry may succeed with nothing having changed, unlike the variants above, each
    /// of which asserts a specific value differs from what was consumed. The head re-issues the
    /// identical transaction under the same request token, within one bounded budget per
    /// request, and answers `503` only once that budget is spent (FORK-95 design memo, claim
    /// C14, arm two). `MemoryRefStore` never produces this: its single mutex makes every commit
    /// either succeed or lose to a real, attributable mismatch, never a transaction-level
    /// conflict with no value to blame.
    Transient(TransientCause),
}

/// The outcome of the trust anchor's own conditional write — [`RefStore::replace_trust`].
///
/// This exists for the same reason [`CasOutcome`] does, and its absence was the more serious
/// half of the defect: conditions that detect a race but have nowhere to report it collapse into
/// a `500`, so the writer would refuse correctly and describe the refusal as a server fault.
/// `replace_trust` was the one ref-store writer returning `Result<(), String>` while both its
/// siblings returned classified outcomes (FORK-95 design memo, "The anchor's own writer": *"a
/// mechanism whose refusal has nowhere to go"*).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustWriteOutcome {
    /// Both preconditions held; the incumbent anchor was replaced by the re-genesis anchor.
    Replaced,
    /// Nothing was written because the incumbent is *already* the anchor this call was asked to
    /// plant — a concurrent request planted the identical one first.
    ///
    /// This is not a race the caller lost; it is the state it wanted, reached by someone else.
    /// `put_trust` documents itself as idempotent for an identical anchor
    /// (`docs/format/REMOTE_PROTOCOL.md`), and its read-side `existing_dto == *anchor` check
    /// honours that only when the incumbent is already identical *at the time of the read*.
    /// Without this variant the same request answered `409 "trust cannot be replaced silently"`
    /// whenever the identical anchor landed inside the window instead of before it — a refusal
    /// naming a conflict that does not exist, for a request whose desired state holds.
    ///
    /// The comparison is on **decoded values**, matching the three other places that answer the
    /// same question — [`put_trust_if_absent`](RefStore::put_trust_if_absent) in both stores, and
    /// `put_trust`'s own read-side check. Two byte strings that decode equal but differ (an
    /// anchor written by some other encoder, or by a build whose `serde` field order differs) are
    /// therefore *identical* here and answer `200`. An earlier revision compared bytes; it was
    /// strictly narrower, so it answered `409` for an incumbent that differed only in encoding —
    /// a smaller instance of the spurious refusal this variant exists to remove.
    AlreadyIdentical,
    /// The incumbent anchor is no longer the one the chain-of-custody check validated against —
    /// a concurrent re-genesis won this race. Carries the incumbent's actual current stored
    /// bytes, or `None` if the anchor is now absent entirely (unreachable today, since nothing
    /// deletes it, but representable and so not guessed at).
    ///
    /// This is the state that made the one-way door a door only by convention: two re-geneses
    /// reading the same incumbent both passed the `prior_genesis` test, and both wrote, so one
    /// genesis silently overwrote another.
    AnchorMoved { current: Option<String> },
    /// The office head moved between the `adopts` check and this write — the state that would
    /// have planted an anchor dropping precisely the history that check exists to protect.
    /// Carries the office pallet's actual current head.
    OfficeMoved { current: Option<String> },
    /// The format item moved, as for [`CasOutcome::FormatMoved`].
    FormatMoved,
    /// The trust seal no longer holds the installer's sealed bytes: a ref update or another
    /// install broke it after its lease ended. Nothing was written. Checked after the anchor and
    /// the office, so a re-issue that finds its own anchor landed is still
    /// [`AlreadyIdentical`](Self::AlreadyIdentical).
    SealMoved,
    /// Refused for a reason establishing nothing about whether either input moved — on DynamoDB,
    /// `TransactionConflict` principally. Note this write condition-checks the *same* shared
    /// office item every trusted lift now touches, so a re-genesis merely running alongside an
    /// ordinary push can land here having raced nothing that matters.
    ///
    /// The head answers it exactly as it answers [`CasOutcome::Transient`] — the same re-issue
    /// loop, the same budget, the same token rule — so neither transaction site has a recovery
    /// the other lacks. `MemoryRefStore` never produces this, for the reason that variant gives.
    Transient(TransientCause),
}

/// Why a transaction was refused without any input being shown to have moved — which decides
/// only how long the head waits before re-issuing it, never *whether* it does (FORK-95 design
/// memo, claim C14, arm two: one budget per request, whatever mix of causes spends it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransientCause {
    /// Contention or throttling: another transaction touched one of this one's items
    /// (`TransactionConflict`), or the table or account is over its throughput. Waited out on
    /// a short jittered schedule.
    Contended,
    /// An earlier attempt carrying the same request token is still running
    /// (`TransactionInProgressException`). Waited out on the longer schedule DynamoDB's own
    /// model recommends for it.
    InProgress,
    /// The attempt may or may not have been applied: it timed out, its response was lost or
    /// unparseable, or DynamoDB reported an internal error. A re-issue under the same request
    /// token is safe precisely because of that token — it is idempotent if the attempt landed,
    /// and the first attempt if it did not.
    FateUnknown,
}

/// The longest a single transaction attempt may run before it is abandoned as
/// [`TransientCause::FateUnknown`]. It is what the head's remaining-window check budgets for
/// "one more transaction", so the store's per-attempt timeout and that check must read the same
/// value — which is why it lives here rather than in either. One second is the request timeout
/// DynamoDB's model recommends for `TransactWriteItems` alongside its four-attempt timeline.
pub const TRANSACTION_ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// The outcome of establishing the trust anchor (a one-way door, §4.4 / §8.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustOutcome {
    /// No anchor existed; this one was planted.
    Established,
    /// The identical anchor was already present (idempotent).
    AlreadyIdentical,
    /// A *different* anchor already exists; trust cannot be replaced silently (`409`).
    /// The one sanctioned replacement, a re-genesis, goes through
    /// [`RefStore::replace_trust`].
    Conflict,
    /// The format item moved, as for [`CasOutcome::FormatMoved`]; nothing was planted.
    FormatMoved,
    /// The trust seal no longer holds the installer's sealed bytes, as for
    /// [`TrustWriteOutcome::SealMoved`]; nothing was planted. Checked after the anchor.
    SealMoved,
    /// Refused for a reason establishing nothing, as for [`CasOutcome::Transient`], and re-issued
    /// the same way.
    Transient(TransientCause),
}

/// The byte plane: canonical objects and signature sidecars, addressed by hash.
///
/// Object bytes are the *uncompressed* wire form — the verifiable form the hash covers
/// (`REMOTE_PROTOCOL.md` invariant 3). What the backend does at rest (the fake keeps
/// bytes as-is; a filesystem mirror re-compresses via `store_object_bytes`; S3 stores
/// what it is given) is its own business.
pub trait ObjectStore {
    /// Whether an object is present at its hash. On S3 this is a `HEAD`; it is the seam
    /// the closure walk uses for the (large, many) working blobs it never reads.
    fn exists(&self, hash: &str) -> Result<bool, String>;

    /// Which of `hashes` the store lacks — the bulk presence probe the commit-gate closure audit
    /// hands a chunked file's whole chunk list to (`audit_utils`'s recipe descent). Returns the
    /// absent subset in an unspecified order (a parallel backend finishes its probes out of order).
    ///
    /// The default answers it serially with [`exists`](ObjectStore::exists), which is right for a
    /// store whose presence check is cheap — the in-memory fake, a filesystem mirror. The S3 backend
    /// overrides it with a bounded-concurrency batch of `HEAD`s: there a probe is a network round
    /// trip and a changed multi-gigabyte file lists thousands of chunks, so a serial walk of them
    /// would blow API Gateway's hard 29-second integration timeout while a parallel one clears in a
    /// second or two.
    fn objects_missing(&self, hashes: &[String]) -> Result<Vec<String>, String> {
        let mut missing = Vec::new();

        for hash in hashes {
            if !self.exists(hash)? {
                missing.push(hash.clone());
            }
        }

        Ok(missing)
    }

    /// The kind of the object at `hash`, or `None` when it is absent: the probe a ref update's
    /// closure walk puts to every object a file entry names, so a write cannot name an object as a
    /// kind it is not.
    ///
    /// The default reads the object and its header, which is right for a store holding its objects
    /// in memory or on local disk. The S3 backend overrides it to read the kind its writers record
    /// on every object, so a probe stays one `HEAD` however large the object.
    fn kind(&self, hash: &str) -> Result<Option<ObjectType>, String> {
        let Some(bytes) = self.get(hash)? else {
            return Ok(None);
        };

        object_utils::peek_object_type(&bytes).map(Some).map_err(|reason| {
            format!("Object {} has a header this head cannot read: {}", hash, reason)
        })
    }

    /// [`kind`](ObjectStore::kind) for each of `hashes`, in any order: the bulk probe of a
    /// recipe's chunks, as [`objects_missing`](ObjectStore::objects_missing) is the bulk presence
    /// probe. The default asks serially; the S3 backend batches its `HEAD`s.
    fn kinds(&self, hashes: &[String]) -> Result<Vec<(String, Option<ObjectType>)>, String> {
        hashes.iter().map(|hash| Ok((hash.clone(), self.kind(hash)?))).collect()
    }

    /// Which of `hashes` still have a staged upload under lift `session` — the probe a lift commit
    /// runs for the blobs it found absent at their canonical key, to tell "the verifier has not
    /// caught up" (staged: retry) from "the upload is gone" (discarded or never sent: terminal).
    /// Returns the staged subset in an unspecified order.
    ///
    /// Deliberately without a default: a store that answered "nothing staged" without looking
    /// would turn every blob the verifier has not caught up on into a terminal refusal. A store
    /// that never stages says so itself, with `Ok(Vec::new())`.
    fn objects_staged(&self, session: &str, hashes: &[String]) -> Result<Vec<String>, String>;

    /// The uncompressed object bytes, or `None` if absent.
    fn get(&self, hash: &str) -> Result<Option<Vec<u8>>, String>;

    /// [`get`](ObjectStore::get) for several objects: one result per hash, in the order given. The
    /// holds walk reads a round of parcels through it. The default reads serially, which is right
    /// for a store whose read is cheap; the S3 backend overrides it with a bounded-concurrency
    /// batch, so a round as wide as a merge-heavy history costs one round trip rather than one per
    /// parcel.
    fn get_many(&self, hashes: &[String]) -> Vec<Result<Option<Vec<u8>>, String>> {
        hashes.iter().map(|hash| self.get(hash)).collect()
    }

    /// The leading objects of `hashes` that are at most `byte_limit` bytes together, read as
    /// [`get_many`](ObjectStore::get_many) reads them: one result per object looked for, in the
    /// order given. The first is always answered for, whatever its size, and an answer shorter
    /// than `hashes` stopped at an object that did not fit, for the caller to ask again. An absent
    /// or failed object counts as no bytes.
    ///
    /// The default reads serially and drops the object that did not fit, which is right for a
    /// store whose read is cheap. The S3 backend overrides it to read concurrently, and learns each
    /// size before it reads the body.
    fn get_within(
        &self,
        hashes: &[String],
        byte_limit: u64,
    ) -> Vec<Result<Option<Vec<u8>>, String>> {
        let mut held = 0;
        let mut answers = Vec::new();

        for hash in hashes {
            let read = self.get(hash);
            held +=
                read.as_ref().ok().and_then(Option::as_ref).map_or(0, |bytes| bytes.len() as u64);

            if held > byte_limit && !answers.is_empty() {
                break;
            }
            answers.push(read);
        }

        answers
    }

    /// Verify `Blake3(bytes) == hash` and the object's form, as core's own store does
    /// (`object_utils::check_object_form`), and store the object; nothing unverified may ever
    /// become fetchable (invariant 1). Storing an already-present hash is a no-op.
    fn put_verified(&self, hash: &str, bytes: &[u8]) -> Result<PutOutcome, String>;

    /// A parcel's signature sidecar bytes, or `None` for an unsigned parcel.
    fn get_signature(&self, parcel_hash: &str) -> Result<Option<Vec<u8>>, String>;

    /// [`get_signature`](ObjectStore::get_signature) for several parcels: one result per hash, in
    /// the order given. The default reads serially; the S3 backend overrides it with a
    /// bounded-concurrency batch, as it does [`get_many`](ObjectStore::get_many).
    fn get_signatures(&self, parcel_hashes: &[String]) -> Vec<Result<Option<Vec<u8>>, String>> {
        parcel_hashes.iter().map(|hash| self.get_signature(hash)).collect()
    }

    /// Store a signature sidecar. The bytes are assumed already structurally validated by
    /// the caller (the head, via `sign_utils::validate_raw_parcel_signature`). Immutable:
    /// identical re-store is a no-op, a conflicting one is refused.
    fn put_signature(&self, parcel_hash: &str, bytes: &[u8]) -> Result<SignatureOutcome, String>;

    /// How to answer a byte read for `hash`. The default serves the bytes directly (the
    /// self-host / in-memory behaviour); an S3-backed store overrides this to answer with
    /// a presigned-GET [`ObjectAccess::Redirect`].
    fn access(&self, hash: &str) -> Result<Option<ObjectAccess>, String> {
        Ok(self.get(hash)?.map(ObjectAccess::Direct))
    }

    /// Where an upload of `hash` belonging to lift `session` should go. The default
    /// accepts the bytes directly and ignores the session (the head verifies them inline,
    /// so it needs no staging area); an S3-backed store overrides this to hand out a
    /// presigned PUT to a [`PutTarget::Staged`] key under the session.
    fn put_target(&self, _session: Option<&str>, _hash: &str) -> Result<PutTarget, String> {
        Ok(PutTarget::Direct)
    }

    /// Verify a staged upload and, only if `Blake3(bytes) == hash` and the object's form is one
    /// core's own store takes in, promote it to its canonical hash key — the single moment an
    /// uploaded object becomes fetchable (invariant 1). Corrupt or malformed staged bytes are
    /// discarded, never promoted.
    ///
    /// Both callers of the AWS deployment funnel through here: the control plane runs it
    /// synchronously for the small objects at `POST /lift/{session}/commit`, and the
    /// staging verifier (an S3-event Lambda) runs it asynchronously for large blobs. It is
    /// idempotent, so the two racing on one hash is safe.
    ///
    /// The default is the direct store's: nothing is ever staged, and whatever is present
    /// was already hash-verified by [`put_verified`](ObjectStore::put_verified).
    fn verify_and_promote(&self, _session: &str, hash: &str) -> Result<PromoteOutcome, String> {
        if self.exists(hash)? {
            Ok(PromoteOutcome::AlreadyPresent)
        } else {
            Ok(PromoteOutcome::Missing)
        }
    }

    /// Drop everything still staged under `session` — the sweep after a committed lift
    /// (whose objects have been promoted) or an abandoned one. Never touches canonical
    /// objects. The default store stages nothing, so this is a no-op.
    fn discard_session(&self, _session: &str) -> Result<(), String> {
        Ok(())
    }

    /// Park a large *response* body (a `batch` bundle) in storage and return a presigned
    /// `GET` for it, so the bytes never travel through the control plane — which on Lambda
    /// cannot return more than a few megabytes anyway. [`OffloadedResponse::Inline`] hands the
    /// bytes back to be served inline (the self-host / fake behaviour).
    ///
    /// The body is taken by value so a store that uploads it moves it into the upload rather
    /// than copying it: a bundle is the largest thing the control plane holds, and a second copy
    /// of it is what overruns the function's memory first.
    ///
    /// The bytes land under an ephemeral, content-addressed prefix that is *not* the
    /// canonical object namespace, so nothing here is reachable as an object at a hash key
    /// and invariant 1 is not in play. Clients verify bundle records on import regardless.
    fn offload_response(&self, bytes: Vec<u8>) -> Result<OffloadedResponse, String> {
        Ok(OffloadedResponse::Inline(bytes))
    }

    /// Delete every version of `hash`'s canonical object: what an applied redaction of a file's
    /// content owes the store. An absent object is no error.
    ///
    /// The default keeps nothing it could delete and fails, loudly.
    fn delete_canonical(&self, _hash: &str) -> Result<(), String> {
        Err("This object store cannot delete an object.".to_string())
    }

    /// Delete every version of every staged copy of `hash`, in every lift session. An absent
    /// copy is no error.
    fn delete_staged(&self, _hash: &str) -> Result<(), String> {
        Err("This object store cannot delete an object.".to_string())
    }

    /// Delete every version of the copy of `hash` staged under `session`, and no other: one
    /// key, where [`delete_staged`](Self::delete_staged) lists the warehouse's whole staging
    /// prefix. An absent copy is no error.
    fn delete_staged_copy(&self, _session: &str, _hash: &str) -> Result<(), String> {
        Err("This object store cannot delete an object.".to_string())
    }

    /// Delete every version of every response bundle [`offload_response`](Self::offload_response)
    /// wrote for this warehouse before `cutoff`, and of none written since: what the late sweep of
    /// an applied redaction owes the bundles that may hold its content. An absent bundle is no
    /// error.
    ///
    /// The default fails, loudly, as every delete here does: a store that offloads bundles and
    /// inherits it would otherwise report them deleted.
    fn delete_responses_before(&self, _cutoff: std::time::SystemTime) -> Result<(), String> {
        Err("This object store cannot delete a response.".to_string())
    }

    /// The bytes of the redaction work object `name`, or `None` when there is none. Work
    /// objects hold a redaction scan's progress between invocations, under the warehouse's own
    /// `redaction-work/` prefix; they are never objects and never served.
    ///
    /// The default keeps no work objects and fails, loudly.
    fn work_get(&self, _name: &str) -> Result<Option<Vec<u8>>, String> {
        Err("This object store keeps no redaction work objects.".to_string())
    }

    /// Write the redaction work object `name`, replacing what it held.
    fn work_put(&self, _name: &str, _bytes: &[u8]) -> Result<(), String> {
        Err("This object store keeps no redaction work objects.".to_string())
    }

    /// Write the redaction work object `name` only if there is none yet: `Ok(true)` when this
    /// call wrote it, `Ok(false)` when one was already there, which is kept as it was. What freezes
    /// a census, so every request that finishes one deletes from the same answer.
    fn work_create(&self, _name: &str, _bytes: &[u8]) -> Result<bool, String> {
        Err("This object store keeps no redaction work objects.".to_string())
    }

    /// Delete the redaction work object `name`; an absent one is no error.
    fn work_delete(&self, _name: &str) -> Result<(), String> {
        Err("This object store keeps no redaction work objects.".to_string())
    }

    /// Delete every redaction work object whose name starts with `prefix`, every version of it.
    fn work_delete_under(&self, _prefix: &str) -> Result<(), String> {
        Err("This object store keeps no redaction work objects.".to_string())
    }

    /// A presigned `PUT` for a client's copy of the withheld recipe `hash`, which the digest
    /// intake reads once to record the recipe's chunk-list digest. The key sits under the
    /// warehouse's own `intake/` prefix, outside `staging/`: the staging verifier deletes every
    /// staged copy of withheld content, and nothing under `intake/` is ever promoted or served.
    ///
    /// The default takes no intake and fails, loudly.
    fn intake_target(&self, _hash: &str) -> Result<String, String> {
        Err("This object store takes no withheld recipe.".to_string())
    }

    /// Read the intake copy of `hash`, at most `cap` bytes of it, and delete every version of it
    /// whatever the read found: the copy is read once and never kept.
    fn take_intake(&self, _hash: &str, _cap: u64) -> Result<IntakeCopy, String> {
        Err("This object store takes no withheld recipe.".to_string())
    }
}

/// What [`ObjectStore::take_intake`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum IntakeCopy {
    /// No copy was uploaded.
    Absent,

    /// The copy's bytes.
    Bytes(Vec<u8>),

    /// The copy was larger than the cap, so it was not read.
    Oversized,
}

/// The consistency point: pallet heads and the trust anchor.
pub trait RefStore {
    /// What a pallet's ref holds: its live head, its tombstone, or nothing.
    fn get_head(&self, namespace: PalletNamespace, name: &str) -> Result<RefHead, String>;

    /// The state the warehouse's format item holds, read strongly consistent, or `None` when it
    /// has none.
    fn read_format(&self) -> Result<Option<String>, String>;

    /// Whether the warehouse's partition holds any item at all, read strongly consistent: what
    /// tells a new warehouse from one written before formats were recorded.
    fn partition_has_items(&self) -> Result<bool, String>;

    /// Atomically move a pallet head from `expected` to `new`, conditioned on all three of
    /// the invariant's movable inputs still holding what a ref-update audit consumed (a
    /// DynamoDB `TransactWriteItems`; FORK-95 design memo, claim C13):
    ///
    /// * `expected` — what the pallet's own ref must hold; see [`ExpectedHead`]. Committing
    ///   leaves the pallet live at `new` and clears any tombstone it was.
    /// * `office_head` — see [`OfficePrecondition`]. `NotConsumed` when the caller's own audit
    ///   never read an office head at all (an untrusted warehouse's audit touches nothing
    ///   office-related), never merely because the office pallet happens to be unborn — an
    ///   untrusted office pallet may carry a real, unaudited head, and conditioning on
    ///   "unborn" for a state the audit never depended on would refuse *every* such push, race
    ///   or not. Also `NotConsumed` (regardless of what the caller's audit read) when
    ///   `namespace`/`name` name the office pallet itself — the `expected` condition above
    ///   already pins that exact item.
    /// * `anchor` — the trust anchor's *stored serialization*, exactly as
    ///   [`get_trust`](RefStore::get_trust) returned it, or `None` if untrusted. Never a
    ///   re-serialization of the decoded value: a `serde` field reorder must not fail every
    ///   push's anchor check for no anchor that actually moved. Unlike `office_head`, the
    ///   anchor has no "not consumed" state — every ref update, trusted or not, conditions on
    ///   it (an untrusted push's own precondition is exactly "the anchor is still absent").
    ///
    /// * `format` — the [`FormatFence`] the request's gate built. A format item that moved
    ///   commits nothing and is reported as [`CasOutcome::FormatMoved`].
    ///
    /// * `redactions` — see [`RedactionsPrecondition`]: the `@redactions` head the new head was
    ///   checked against. Ignored when `namespace`/`name` name `@redactions` itself, as
    ///   `office_head` is for the office. A moved one is [`CasOutcome::RedactionsMoved`].
    ///
    /// * `chunk_fence` — the chunk fence's stored state as the ref update read it before its
    ///   audit, `None` when there was no fence item: a round of chunk deletion that moved since
    ///   commits nothing, as [`CasOutcome::ChunkFenceMoved`]. Every ref update reads it, so it has
    ///   no "not consumed" state.
    ///
    /// * `trust_seal` — the trust seal's stored state as the ref update read it before its audit,
    ///   `None` when there was no seal item: a seal that moved since commits nothing, as
    ///   [`CasOutcome::TrustSealMoved`], checked after the anchor. Like the chunk fence, it has no
    ///   "not consumed" state.
    ///
    /// A mismatch on any of them commits nothing and reports *which* input moved via
    /// [`CasOutcome`] — the caller cannot tell a moved pallet head from a moved office head
    /// or a moved anchor without that distinction, and the client-facing refusal differs
    /// per case.
    ///
    /// `request_token` identifies the client request this commit belongs to, and is the same
    /// on every re-issue of it: a store whose write is not atomic in one call (DynamoDB) makes
    /// it the transaction's idempotency token, so a re-issue of an attempt that did land is
    /// recognised rather than applied twice and misreported as the pallet having moved.
    #[allow(clippy::too_many_arguments)]
    fn compare_and_set_head(
        &self,
        namespace: PalletNamespace,
        name: &str,
        expected: ExpectedHead<'_>,
        new: &str,
        office_head: OfficePrecondition<'_>,
        redactions: RedactionsPrecondition<'_>,
        anchor: Option<&str>,
        chunk_fence: Option<&str>,
        trust_seal: Option<&str>,
        format: &FormatFence,
        request_token: &str,
    ) -> Result<CasOutcome, String>;

    /// Atomically turn a pallet live at `old` into a tombstone of `old`, under the same three
    /// preconditions as [`compare_and_set_head`](RefStore::compare_and_set_head) and with the same
    /// outcomes: the pallet's own head must still be `old`, the office must still hold what the
    /// delete's authority check read (`OfficePrecondition::Unborn` when it read none), and the
    /// anchor's stored bytes must be unchanged.
    #[allow(clippy::too_many_arguments)]
    fn delete_head(
        &self,
        namespace: PalletNamespace,
        name: &str,
        old: &str,
        office_head: OfficePrecondition<'_>,
        anchor: Option<&str>,
        format: &FormatFence,
        request_token: &str,
    ) -> Result<CasOutcome, String>;

    /// Every pallet with an entry, across both namespaces, live and deleted, read strongly
    /// consistently: a redaction's scan and its judge decide from this listing, so it must show
    /// every write committed before it. Explicit because object storage has no directory walk
    /// (unlike `pallet_utils::all_pallet_refs`).
    fn list_refs(&self) -> Result<RefListing, String>;

    /// The stored state of the redaction item for `hash`, read strongly consistently, or `None`
    /// when the head has not begun deciding that redaction. The bytes are returned as stored, so
    /// [`put_redaction`](RefStore::put_redaction) can condition on exactly them.
    ///
    /// The default keeps no redaction items and fails every read, loudly: a store that cannot
    /// say whether a redaction applied must never be read as one where it is pending.
    fn get_redaction(&self, hash: &str) -> Result<Option<String>, String> {
        self.get_item(ItemKey::Redaction(hash))
    }

    /// Write `state` as the redaction item for `hash`, on condition that the item still holds
    /// `expected`, the bytes [`get_redaction`](RefStore::get_redaction) returned (`None`: no item
    /// yet), and that the format item still holds what `format` names.
    fn put_redaction(
        &self,
        hash: &str,
        state: &str,
        expected: Option<&str>,
        format: &FormatFence,
    ) -> Result<RedactionWrite, String> {
        self.put_items(&[ItemWrite { key: ItemKey::Redaction(hash), state, expected }], format)
    }

    /// The stored state of the item at `key`, read strongly consistently, or `None` when there is
    /// none. The bytes are returned as stored, so [`put_items`](RefStore::put_items) can condition
    /// on exactly them.
    ///
    /// The default keeps no such items and fails every read, loudly: a store that cannot say
    /// whether a redaction applied, or whether a round of chunk deletion runs, must never be read
    /// as one where nothing is owed.
    fn get_item(&self, _key: ItemKey<'_>) -> Result<Option<String>, String> {
        Err("This ref store keeps no redaction items.".to_string())
    }

    /// The states of the two items at `keys` as they stood together at one moment: a transaction
    /// that writes both is seen whole or not at all, which two [`get_item`](RefStore::get_item)
    /// calls cannot promise. An item there that carries no readable state is an error, as it is
    /// for `get_item`.
    ///
    /// It has no default, so a store wrapping another cannot compile without forwarding it.
    fn get_items_together(&self, keys: [ItemKey<'_>; 2]) -> Result<ItemsRead, String>;

    /// Every row of the warehouse whose sort key begins with `withheld`, the withheld items and
    /// their witnesses together, read strongly consistently and in full, so a withhold made before
    /// the read began is listed. A row is returned as it is, whatever its key's kind or state.
    ///
    /// One withhold in flight may show one of its two rows alone: the read is not a transaction.
    /// In no particular order. It has no default, so a store wrapping another cannot compile
    /// without forwarding it.
    fn list_withheld(&self) -> Result<Vec<WithheldRow>, String>;

    /// Make every write of `writes` at once, or none: each on condition that its item still holds
    /// what it expects, and all on condition that the format item still holds what `format`
    /// names. Two writes never name one item.
    fn put_items(
        &self,
        _writes: &[ItemWrite<'_>],
        _format: &FormatFence,
    ) -> Result<RedactionWrite, String> {
        Err("This ref store keeps no redaction items.".to_string())
    }

    /// The pallet a clone checks out when the user does not choose (git's `HEAD`).
    fn default_pallet(&self) -> Result<String, String>;

    /// The warehouse's trust anchor, decoded — alongside the exact bytes it is stored as, or
    /// `None` before trust is established. The decoded value is what an audit consumes; the
    /// bytes are what [`compare_and_set_head`](RefStore::compare_and_set_head)'s anchor
    /// precondition later compares by string equality, so a caller that needs to condition a
    /// commit on "the anchor I just read" must carry the bytes forward rather than re-encode
    /// the decoded value (FORK-95 design memo, claim C13).
    fn get_trust(&self) -> Result<Option<(TrustAnchor, String)>, String>;

    /// Plant the trust anchor iff none exists yet (the one-way door). Idempotent for an
    /// identical anchor; a conflicting one is refused. Atomic with the format fence and with
    /// `seal`'s lift (see [`SealLift`]), and re-issued under `request_token` like the head CAS.
    fn put_trust_if_absent(
        &self,
        anchor: &TrustAnchor,
        seal: SealLift<'_>,
        format: &FormatFence,
        request_token: &str,
    ) -> Result<TrustOutcome, String>;

    /// Replace the trust anchor — the one sanctioned overwrite, a re-genesis (§8.7).
    ///
    /// The head validates the chain of custody before calling this, but validating is not the
    /// same as holding: between the head's reads and this write, another re-genesis can plant a
    /// different anchor over the same incumbent, and the office head the new anchor promises to
    /// `adopt` can move. Both are refused here rather than trusted, by the same invariant the
    /// ref-update commit enforces — *a write commits only if every movable input its validation
    /// consumed still holds the value it consumed* (FORK-95 design memo, "The anchor's own
    /// writer" / claim C22).
    ///
    /// * `expected_anchor` — the incumbent's **stored bytes**, exactly as
    ///   [`get_trust`](RefStore::get_trust) returned them, never a re-encoding of the decoded
    ///   value (claim C13, for the reason that method's own docs give). There is no `None`
    ///   case: this method is reached only once an incumbent has been read, and planting the
    ///   first anchor is [`put_trust_if_absent`](RefStore::put_trust_if_absent)'s job.
    /// * `office_head` — the office head the `adopts` check consumed. Unlike
    ///   [`OfficePrecondition`], a plain `Option` is right here and `None` genuinely means
    ///   "consumed as unborn": `put_trust` reads the office head *unconditionally* on this
    ///   path, so there is no "never consumed" state to confuse it with. The head itself never
    ///   passes `None`: a re-genesis that adopts nothing is refused before this is called.
    /// * `seal` — the installer's seal, lifted by the same write (see [`SealLift`]).
    /// * `format` and `request_token` — as for
    ///   [`compare_and_set_head`](RefStore::compare_and_set_head).
    fn replace_trust(
        &self,
        anchor: &TrustAnchor,
        expected_anchor: &str,
        office_head: Option<&str>,
        seal: SealLift<'_>,
        format: &FormatFence,
        request_token: &str,
    ) -> Result<TrustWriteOutcome, String>;
}

/// What only the upgrade operator does to a warehouse's format item. Kept apart from [`RefStore`]
/// so the request path cannot reach it: a request never rewrites the item (see [`FormatFence`]).
pub trait FormatStore {
    /// Replace the format item's state `expected` with `new`, as one conditional write: `Ok(false)`
    /// when the item no longer holds `expected`, and nothing was written.
    fn swap_format(&self, expected: &str, new: &str) -> Result<bool, SwapError>;
}

/// Why a [`FormatStore::swap_format`] answered no verdict. It carries the store's facts only:
/// what the caller tells its operator to do next depends on what the caller had written before,
/// which the store cannot see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwapError {
    /// The store refused the write as busy through every attempt; no attempt wrote.
    Busy,
    /// No attempt's outcome is known, so the write may land, or may already have landed.
    Unconfirmed(String),
    /// The store failed with this error.
    Failed(String),
}

impl std::fmt::Display for SwapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SwapError::Busy => {
                write!(f, "the store refused the format item's write through every attempt as busy")
            }
            SwapError::Unconfirmed(cause) => {
                write!(
                    f,
                    "{}, so the format item's write may have landed",
                    cause.trim_end_matches('.')
                )
            }
            SwapError::Failed(error) => write!(f, "{}", error.trim_end_matches('.')),
        }
    }
}
