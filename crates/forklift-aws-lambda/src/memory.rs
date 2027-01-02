//! In-memory fakes of the two stores, so the whole protocol suite runs in CI against the
//! real [`Head`](crate::Head) logic without AWS. They implement the same semantics the S3
//! and DynamoDB backends must — hash-verified object writes, immutable signatures, an
//! atomic head CAS, a one-way trust door — in a `HashMap` behind a `Mutex`.
//!
//! [`MemoryObjectStore`] can also be put in *staging mode* to exercise the presigned-URL
//! branch of the head without a real S3, and offers [`MemoryObjectStore::stage`] to seed a
//! staged upload as if a client had `PUT` it straight to the staging prefix, bypassing the
//! control plane — the case `verify_and_promote` guards.
//!
//! There is deliberately **no way to put unverified bytes at a canonical hash key**: the
//! paths into `objects` are `put_verified` and `verify_and_promote`, both of which check
//! `Blake3(bytes) == hash` first and then the object's form, as the S3 backend does, and
//! [`MemoryObjectStore::plant_unreadable`], which checks the hash alone. The fake cannot
//! express the state invariant 1 forbids, so a test cannot accidentally assert it is reachable.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use forklift_core::model::remote::TrustAnchorDto;
use forklift_core::util::object_utils;
use forklift_core::util::office_utils::{OFFICE_PALLET_NAME, TrustAnchor};
use forklift_core::util::pallet_utils::{DEFAULT_PALLET_NAME, PalletNamespace, PalletRef};
use forklift_core::util::redaction_utils::REDACTIONS_PALLET_NAME;

use crate::aws::dynamo::{
    ATTR_ANCHOR, ATTR_DELETED_HEAD, ATTR_HEAD, ATTR_STATE, ENTITY_CHUNK_FENCE, ENTITY_CHUNK_LEDGER,
    ENTITY_FORMAT, ENTITY_PALLET_PREFIX, ENTITY_REDACTION_PREFIX, ENTITY_TRUST, ENTITY_TRUST_SEAL,
    ENTITY_WITHHELD_PREFIX, ENTITY_WITHHELD_ROWS, ENTITY_WITNESS_PREFIX, item_entity,
};
use crate::store::{
    CasOutcome, ExpectedHead, FormatFence, FormatStore, IntakeCopy, ItemKey, ItemWrite, ItemsRead,
    ObjectAccess, ObjectStore, OfficePrecondition, OffloadedResponse, PromoteOutcome, PutOutcome,
    PutTarget, RedactionWrite, RedactionsPrecondition, RefHead, RefListing, RefStore, SealLift,
    SignatureOutcome, SwapError, TransientCause, TrustOutcome, TrustWriteOutcome, WithheldRow,
};

/// An in-memory [`ObjectStore`]. Object bytes are the uncompressed wire form, keyed by hash.
#[derive(Default)]
pub struct MemoryObjectStore {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    signatures: Mutex<HashMap<String, Vec<u8>>>,
    /// Uploads that bypassed the head, keyed by `(session, hash)` — the in-memory stand-in
    /// for an S3 staging prefix. Invisible to `exists`/`get` until promoted.
    staged: Mutex<HashMap<(String, String), Vec<u8>>>,
    /// Offloaded response bodies (`batch` bundles), keyed by their content hash, with when each
    /// was last written — the stand-in for an ephemeral S3 prefix served by presigned `GET`.
    /// Never an object.
    responses: Mutex<HashMap<String, (Vec<u8>, std::time::SystemTime)>>,
    /// How many object bodies have been read out of the store — each one an S3 `GET` in the
    /// real backend, so tests can assert what the audit mirror does *not* fetch.
    reads: AtomicUsize,
    /// When set, `access`/`put_target` answer with a presigned-style URL under this base
    /// instead of serving bytes directly — the AWS deployment's behaviour.
    redirect_base: Option<String>,
    /// How many signature sidecars have been looked for — each one an S3 `GET` in the real
    /// backend.
    signature_reads: AtomicUsize,
    /// Runs on every object read, and once for a batch of objects or signatures.
    on_read: Option<Box<dyn Fn() + Send + Sync>>,
    /// The object whose every read fails.
    unreadable: Option<String>,
    /// Redaction work objects, keyed by name — the stand-in for the `redaction-work/{wh}/`
    /// prefix. Never objects.
    work: Mutex<HashMap<String, Vec<u8>>>,
    /// Clients' copies of withheld recipes, keyed by hash — the stand-in for the `intake/{wh}/`
    /// prefix. Never objects, never staged.
    intake: Mutex<HashMap<String, Vec<u8>>>,
}

impl MemoryObjectStore {
    /// A direct-serving store (the self-host equivalent).
    pub fn new() -> MemoryObjectStore {
        MemoryObjectStore::default()
    }

    /// A store that hands out presigned-style staging URLs under `base`, so tests can
    /// exercise the head's `307` + verify-and-promote branch without S3.
    pub fn with_redirect(base: impl Into<String>) -> MemoryObjectStore {
        MemoryObjectStore { redirect_base: Some(base.into()), ..Default::default() }
    }

    /// The same store, running `hook` on every object read: one that moves a test's clock makes the
    /// store a slow one, for the tests of what a head does as its invocation deadline nears.
    pub fn on_read(self, hook: impl Fn() + Send + Sync + 'static) -> MemoryObjectStore {
        MemoryObjectStore { on_read: Some(Box::new(hook)), ..self }
    }

    /// The same store, failing every read of `hash`.
    pub fn failing_reads_of(self, hash: &str) -> MemoryObjectStore {
        MemoryObjectStore { unreadable: Some(hash.to_string()), ..self }
    }

    /// Seed a *staged* upload, as if the client had `PUT` these bytes to the presigned
    /// staging URL for `(session, hash)` without the head ever seeing them. The bytes are
    /// not verified and not fetchable; only `verify_and_promote` can make them so.
    pub fn stage(&self, session: &str, hash: &str, bytes: Vec<u8>) {
        self.staged.lock().unwrap().insert((session.to_string(), hash.to_string()), bytes);
    }

    /// Store `bytes` at the canonical key of `hash` after checking the hash alone, skipping the
    /// form check: an object written by a newer build, in a form this one cannot read, which
    /// no upload path of this build admits. Panics if the bytes do not hash to `hash`.
    pub fn plant_unreadable(&self, hash: &str, bytes: &[u8]) {
        assert_eq!(
            object_utils::hash_object_bytes(bytes),
            hash,
            "planted bytes must hash to their key"
        );
        self.objects.lock().unwrap().insert(hash.to_string(), bytes.to_vec());
    }

    /// Replace what the canonical key of `hash` holds, checking nothing: an object damaged in place.
    pub fn damage(&self, hash: &str, bytes: &[u8]) {
        self.objects.lock().unwrap().insert(hash.to_string(), bytes.to_vec());
    }

    /// Land `bytes` at the intake key of `hash`, as a client's `PUT` to the URL
    /// [`intake_target`](ObjectStore::intake_target) handed out would.
    pub fn land_intake(&self, hash: &str, bytes: Vec<u8>) {
        self.intake.lock().unwrap().insert(hash.to_string(), bytes);
    }

    /// How many intake copies the store holds (for test assertions).
    pub fn intake_count(&self) -> usize {
        self.intake.lock().unwrap().len()
    }

    /// How many objects are stored at their canonical key (for test assertions).
    pub fn object_count(&self) -> usize {
        self.objects.lock().unwrap().len()
    }

    /// How many uploads are still sitting in staging (for test assertions).
    pub fn staged_count(&self) -> usize {
        self.staged.lock().unwrap().len()
    }

    /// The names of the redaction work objects the store holds, sorted (for test assertions).
    pub fn work_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.work.lock().unwrap().keys().cloned().collect();
        names.sort();
        names
    }

    /// How many object bodies have been read from the store — an S3 `GET` apiece.
    pub fn reads(&self) -> usize {
        self.reads.load(Ordering::Relaxed)
    }

    /// How many signature sidecars have been looked for — an S3 `GET` apiece.
    pub fn signature_reads(&self) -> usize {
        self.signature_reads.load(Ordering::Relaxed)
    }

    /// Forget the read count, to measure one operation in isolation.
    pub fn reset_reads(&self) {
        self.reads.store(0, Ordering::Relaxed);
    }

    /// The bytes behind an offloaded response URL, as a presigned `GET` would serve them.
    pub fn offloaded_response(&self, url: &str) -> Option<Vec<u8>> {
        let key = url.rsplit('/').next()?;

        self.responses.lock().unwrap().get(key).map(|(bytes, _)| bytes.clone())
    }

    /// Make every offloaded response read as written `by` earlier than it was, standing in for
    /// the time a redaction's late sweep waits.
    pub fn age_responses(&self, by: std::time::Duration) {
        for (_, written) in self.responses.lock().unwrap().values_mut() {
            *written -= by;
        }
    }

    /// How many offloaded responses the store holds.
    pub fn response_count(&self) -> usize {
        self.responses.lock().unwrap().len()
    }
}

impl ObjectStore for MemoryObjectStore {
    fn exists(&self, hash: &str) -> Result<bool, String> {
        Ok(self.objects.lock().unwrap().contains_key(hash))
    }

    fn objects_staged(&self, session: &str, hashes: &[String]) -> Result<Vec<String>, String> {
        let staged = self.staged.lock().unwrap();

        Ok(hashes
            .iter()
            .filter(|hash| staged.contains_key(&(session.to_string(), hash.to_string())))
            .cloned()
            .collect())
    }

    /// An object's kind, read from its header without counting a read: the S3 store answers it from
    /// the metadata its writers recorded, on the `HEAD` a presence check already sends.
    fn kind(
        &self,
        hash: &str,
    ) -> Result<Option<forklift_core::enums::object_type::ObjectType>, String> {
        match self.objects.lock().unwrap().get(hash) {
            Some(bytes) => object_utils::peek_object_type(bytes).map(Some),
            None => Ok(None),
        }
    }

    fn get(&self, hash: &str) -> Result<Option<Vec<u8>>, String> {
        self.reads.fetch_add(1, Ordering::Relaxed);

        if let Some(hook) = &self.on_read {
            hook();
        }
        if self.unreadable.as_deref() == Some(hash) {
            return Err(format!("the read of {} failed", hash));
        }

        Ok(self.objects.lock().unwrap().get(hash).cloned())
    }

    /// Reads concurrently, as the S3 backend does: however many objects it answers for, it
    /// runs the read hook once. Only those count as reads.
    fn get_within(
        &self,
        hashes: &[String],
        byte_limit: u64,
    ) -> Vec<Result<Option<Vec<u8>>, String>> {
        if let Some(hook) = &self.on_read {
            hook();
        }

        let objects = self.objects.lock().unwrap();
        let mut held = 0;
        let mut answers = Vec::new();

        for hash in hashes {
            if self.unreadable.as_ref() == Some(hash) {
                answers.push(Err(format!("the read of {} failed", hash)));
                continue;
            }

            let object = objects.get(hash);
            held += object.map_or(0, |bytes| bytes.len() as u64);
            if held > byte_limit && !answers.is_empty() {
                break;
            }
            answers.push(Ok(object.cloned()));
        }
        self.reads.fetch_add(answers.len(), Ordering::Relaxed);

        answers
    }

    fn put_verified(&self, hash: &str, bytes: &[u8]) -> Result<PutOutcome, String> {
        let actual = object_utils::hash_object_bytes(bytes);

        if actual != hash {
            return Err(format!(
                "Object content does not match its claimed hash {} (actual: {}); refusing to store it.",
                hash, actual
            ));
        }
        object_utils::check_object_form(hash, bytes)?;

        let mut objects = self.objects.lock().unwrap();

        if objects.contains_key(hash) {
            return Ok(PutOutcome::AlreadyPresent);
        }

        objects.insert(hash.to_string(), bytes.to_vec());

        Ok(PutOutcome::Created)
    }

    fn get_signature(&self, parcel_hash: &str) -> Result<Option<Vec<u8>>, String> {
        self.signature_reads.fetch_add(1, Ordering::Relaxed);

        Ok(self.signatures.lock().unwrap().get(parcel_hash).cloned())
    }

    /// Runs the read hook once for the whole batch, as [`get_within`](ObjectStore::get_within)
    /// does.
    fn get_signatures(&self, parcel_hashes: &[String]) -> Vec<Result<Option<Vec<u8>>, String>> {
        if let Some(hook) = &self.on_read {
            hook();
        }

        parcel_hashes.iter().map(|hash| self.get_signature(hash)).collect()
    }

    fn put_signature(&self, parcel_hash: &str, bytes: &[u8]) -> Result<SignatureOutcome, String> {
        let mut signatures = self.signatures.lock().unwrap();

        match signatures.get(parcel_hash) {
            Some(existing) if existing == bytes => Ok(SignatureOutcome::AlreadyPresent),
            Some(_) => Ok(SignatureOutcome::Conflict),
            None => {
                signatures.insert(parcel_hash.to_string(), bytes.to_vec());
                Ok(SignatureOutcome::Created)
            }
        }
    }

    fn access(&self, hash: &str) -> Result<Option<ObjectAccess>, String> {
        match &self.redirect_base {
            Some(base) => {
                if self.objects.lock().unwrap().contains_key(hash) {
                    Ok(Some(ObjectAccess::Redirect(format!("{}/objects/{}", base, hash))))
                } else {
                    Ok(None)
                }
            }
            None => Ok(self.get(hash)?.map(ObjectAccess::Direct)),
        }
    }

    fn put_target(&self, session: Option<&str>, hash: &str) -> Result<PutTarget, String> {
        match (&self.redirect_base, session) {
            // A staging key under the session — never the canonical key `get`/`exists` read.
            // The fake keys nothing per warehouse: a test that hands one fake to several
            // warehouses shares their objects, as the S3 store no longer does.
            (Some(base), Some(session)) => {
                Ok(PutTarget::Staged(format!("{}/staging/{}/{}", base, session, hash)))
            }
            (Some(_), None) => Ok(PutTarget::SessionRequired),
            (None, _) => Ok(PutTarget::Direct),
        }
    }

    /// Take the staged bytes (so a corrupt or malformed upload is *discarded* by the same act
    /// that rejects it), and promote them only if they hash to `hash` and are an object core's
    /// store takes in.
    ///
    /// The whole check-and-promote runs under the `objects` lock, so the control plane and
    /// the staging verifier racing on one hash serialize: the loser observes the winner's
    /// canonical object and reports `AlreadyPresent`, never a spurious `Missing` because it
    /// found the staged copy already taken. An S3 + DynamoDB backend owes the same
    /// atomicity (a conditional write on the canonical key).
    fn verify_and_promote(&self, session: &str, hash: &str) -> Result<PromoteOutcome, String> {
        let key = (session.to_string(), hash.to_string());

        // Lock order is always `objects` before `staged`; nothing takes them the other way.
        let mut objects = self.objects.lock().unwrap();

        // Already canonical: the object was verified once, and objects are immutable. Sweep
        // the now-redundant staged copy.
        if objects.contains_key(hash) {
            self.staged.lock().unwrap().remove(&key);

            return Ok(PromoteOutcome::AlreadyPresent);
        }

        let Some(bytes) = self.staged.lock().unwrap().remove(&key) else {
            return Ok(PromoteOutcome::Missing);
        };

        let actual = object_utils::hash_object_bytes(&bytes);

        if actual != hash {
            return Ok(PromoteOutcome::Corrupt { actual });
        }
        if let Err(reason) = object_utils::check_object_form(hash, &bytes) {
            return Ok(PromoteOutcome::Malformed { reason });
        }

        objects.insert(hash.to_string(), bytes);

        Ok(PromoteOutcome::Promoted)
    }

    fn discard_session(&self, session: &str) -> Result<(), String> {
        self.staged.lock().unwrap().retain(|(staged_session, _), _| staged_session != session);

        Ok(())
    }

    fn delete_canonical(&self, hash: &str) -> Result<(), String> {
        self.objects.lock().unwrap().remove(hash);

        Ok(())
    }

    fn delete_staged(&self, hash: &str) -> Result<(), String> {
        self.staged.lock().unwrap().retain(|(_, staged), _| staged != hash);

        Ok(())
    }

    fn delete_staged_copy(&self, session: &str, hash: &str) -> Result<(), String> {
        self.staged.lock().unwrap().remove(&(session.to_string(), hash.to_string()));

        Ok(())
    }

    fn work_get(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(self.work.lock().unwrap().get(name).cloned())
    }

    fn work_put(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        self.work.lock().unwrap().insert(name.to_string(), bytes.to_vec());

        Ok(())
    }

    fn work_create(&self, name: &str, bytes: &[u8]) -> Result<bool, String> {
        let mut work = self.work.lock().unwrap();

        if work.contains_key(name) {
            return Ok(false);
        }
        work.insert(name.to_string(), bytes.to_vec());

        Ok(true)
    }

    fn work_delete(&self, name: &str) -> Result<(), String> {
        self.work.lock().unwrap().remove(name);

        Ok(())
    }

    fn work_delete_under(&self, prefix: &str) -> Result<(), String> {
        self.work.lock().unwrap().retain(|name, _| !name.starts_with(prefix));

        Ok(())
    }

    /// A URL under the redirect base when there is one, else under a base of its own: the fake
    /// takes the bytes only through [`MemoryObjectStore::land_intake`] either way.
    fn intake_target(&self, hash: &str) -> Result<String, String> {
        Ok(format!("{}/intake/{}", self.redirect_base.as_deref().unwrap_or("memory://store"), hash))
    }

    fn take_intake(&self, hash: &str, cap: u64) -> Result<IntakeCopy, String> {
        Ok(match self.intake.lock().unwrap().remove(hash) {
            None => IntakeCopy::Absent,
            Some(bytes) if bytes.len() as u64 > cap => IntakeCopy::Oversized,
            Some(bytes) => IntakeCopy::Bytes(bytes),
        })
    }

    fn delete_responses_before(&self, cutoff: std::time::SystemTime) -> Result<(), String> {
        self.responses.lock().unwrap().retain(|_, (_, written)| *written >= cutoff);

        Ok(())
    }

    fn offload_response(&self, bytes: Vec<u8>) -> Result<OffloadedResponse, String> {
        let Some(base) = &self.redirect_base else {
            return Ok(OffloadedResponse::Inline(bytes));
        };

        // A content-addressed *response* key, deliberately outside the `objects/` namespace.
        let key = object_utils::hash_object_bytes(&bytes);

        self.responses.lock().unwrap().insert(key.clone(), (bytes, std::time::SystemTime::now()));

        Ok(OffloadedResponse::Url(format!("{}/responses/{}", base, key)))
    }
}

/// The state a [`MemoryRefStore`] guards behind **one** mutex — not two, as an earlier shape
/// of this fake held. A check-and-commit that spans a head and the trust anchor (FORK-95
/// design memo, claim C13) cannot be atomic across two independent locks: a caller taking them
/// in sequence would open a window between the two acquisitions for `replace_trust` to land
/// in — the very race this design exists to close, reproduced inside the reference store the
/// falsifying tests run against, where it would let an anchor precondition pass for the wrong
/// reason. Folding both into one guard is what makes `compare_and_set_head` genuinely atomic
/// here, the same property `DynamoRefStore` gets from a real `TransactWriteItems`.
struct RefState {
    /// Every pallet's entry, live or tombstoned. An entry, not a head: a delete keeps it and
    /// marks it deleted, the mirror of the DynamoDB item a delete keeps, so a creation expecting
    /// no entry at all can be refused over a tombstone exactly as the real store refuses it.
    pallets: HashMap<String, RefHead>,
    /// The trust anchor's *stored serialization* — the same representation `DynamoRefStore`
    /// keeps (the JSON text of the DTO), not the decoded value. The commit's anchor
    /// precondition is string equality on stored bytes; a fake that kept only a decoded value
    /// could never represent the comparison the real store enforces.
    trust: Option<String>,
    /// The format item's state, or `None` while the warehouse has none — the item
    /// `DynamoRefStore` keeps beside the pallets and the anchor.
    format: Option<String>,
    /// Every state a [`FormatStore::swap_format`] wrote, in order.
    format_swaps: Vec<String>,
    /// Failures to inject into later [`FormatStore::swap_format`] calls: how many calls to let
    /// through first, and the faults the calls after them answer with, in turn.
    swap_faults: (usize, std::collections::VecDeque<SwapFault>),
    /// A swap a [`SwapFault::Late`] answered, as how many more [`FormatStore::swap_format`] calls
    /// it waits for and its expected and new state: it lands at the end of the last of those
    /// calls, if the item still holds its expected state then.
    late_swap: Option<(usize, String, String)>,
    /// The stored state of each item [`RefStore::put_items`] writes (the redaction items and the
    /// chunk fence and ledger), keyed by the sort key `DynamoRefStore` gives it.
    items: HashMap<String, String>,
    /// The sort key of each item that carries no state, which only an edit of the table leaves
    /// ([`MemoryRefStore::edit_row`]). None of them is in `items`.
    stateless: std::collections::BTreeSet<String>,
    /// How many of the next [`RefStore::put_items`] calls that would write land and then answer
    /// as a write of unknown fate, as one whose response DynamoDB lost.
    writes_landing_unknown: usize,
    /// What the next [`RefStore::put_items`] calls answer instead of writing, each a transient
    /// refusal that wrote nothing.
    writes_refused: std::collections::VecDeque<TransientCause>,
    /// The items another writer puts, by sort key and state, just before the next
    /// [`RefStore::put_items`] call checks its conditions.
    racing_write: Option<Vec<(String, String)>>,
    /// Items lost once this many more [`RefStore::put_items`] calls have answered, whatever they
    /// answer.
    losing_after_writes: Option<(usize, Vec<String>)>,

    /// The rows deleted just before the next write checks its conditions.
    losing_at_write: Vec<String>,
    /// The items another writer's transaction puts during the next read of an item
    /// ([`MemoryRefStore::land_during_next_read`]).
    landing_during_read: Option<Vec<(String, String)>>,
    /// How many of the next [`RefStore::get_items_together`] calls answer as cancelled.
    reads_contended: usize,
}

/// The most actions DynamoDB takes in one transaction.
const TRANSACTION_ACTIONS: usize = 100;

/// `rows` as the state keeps them.
fn owned(rows: &[(&str, &str)]) -> Vec<(String, String)> {
    rows.iter().map(|(entity, state)| (entity.to_string(), state.to_string())).collect()
}

/// Where an injected [`FormatStore::swap_format`] failure falls ([`MemoryRefStore::fail_swap`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapFault {
    /// The swap answers [`SwapError::Failed`] and writes nothing.
    Before,
    /// The swap writes, when its condition holds, then answers [`SwapError::Unconfirmed`].
    After,
    /// The swap answers [`SwapError::Busy`] and writes nothing.
    Busy,
    /// The swap answers [`SwapError::Unconfirmed`] and writes nothing yet: it lands just after the
    /// given number of later swap calls (at least one) have looked at the item and made their own
    /// writes, if the item still holds the late swap's expected state then. The stand-in for an
    /// attempt DynamoDB applies after later requests on the item, such as one still in progress
    /// while the next writes meet it as a conflict. One waits at a time: a `Late` that arrives
    /// while another is still waiting panics.
    Late(usize),
}

/// An in-memory [`RefStore`]. Pallet heads are keyed by their qualified wire reference
/// (`main`, `@office`), which is unique across the two namespaces.
pub struct MemoryRefStore {
    state: Mutex<RefState>,
    default_pallet: String,
}

impl Default for MemoryRefStore {
    fn default() -> MemoryRefStore {
        MemoryRefStore {
            state: Mutex::new(RefState {
                pallets: HashMap::new(),
                trust: None,
                format: None,
                format_swaps: Vec::new(),
                swap_faults: (0, std::collections::VecDeque::new()),
                late_swap: None,
                items: HashMap::new(),
                stateless: std::collections::BTreeSet::new(),
                writes_landing_unknown: 0,
                writes_refused: std::collections::VecDeque::new(),
                racing_write: None,
                losing_after_writes: None,
                losing_at_write: Vec::new(),
                landing_during_read: None,
                reads_contended: 0,
            }),
            default_pallet: DEFAULT_PALLET_NAME.to_string(),
        }
    }
}

impl MemoryRefStore {
    /// A fresh ref store with the default pallet (`main`).
    pub fn new() -> MemoryRefStore {
        MemoryRefStore::default()
    }

    /// Set the format item's state, or remove the item with `None`, bypassing every fence — the
    /// stand-in for an upgrade's mark, a build of another format, or a warehouse written before
    /// formats were recorded.
    pub fn set_format(&self, state: Option<&str>) {
        self.state.lock().unwrap().format = state.map(str::to_string);
    }

    /// Make the [`FormatStore::swap_format`] calls after the next `skip` answer an error, each
    /// with its fault of `faults` in turn, which says what the swap writes and when (see
    /// [`SwapFault`]): the stand-in for a store error, which on DynamoDB may come before, after or
    /// without the write committing, or before an attempt that commits later.
    pub fn fail_swaps(&self, skip: usize, faults: &[SwapFault]) {
        self.state.lock().unwrap().swap_faults = (skip, faults.iter().copied().collect());
    }

    /// Every state [`FormatStore::swap_format`] wrote, oldest first: what an upgrade marked and
    /// stamped, whichever later write replaced it.
    pub fn format_swaps(&self) -> Vec<String> {
        self.state.lock().unwrap().format_swaps.clone()
    }

    /// Make the next `count` [`RefStore::put_items`] calls that write land, then answer as writes
    /// of unknown fate: the stand-in for a transaction that committed and whose response was lost.
    pub fn land_next_writes_unknown(&self, count: usize) {
        self.state.lock().unwrap().writes_landing_unknown = count;
    }

    /// Make the next [`RefStore::put_items`] calls answer `causes`, in turn, as transient
    /// refusals that wrote nothing.
    ///
    /// Within one call the hooks act in this order: a write [`race_next_write`] armed lands first,
    /// then a refusal armed here answers before any check, and a write that passes its checks
    /// lands before [`land_next_writes_unknown`] answers its fate unknown.
    ///
    /// [`race_next_write`]: MemoryRefStore::race_next_write
    /// [`land_next_writes_unknown`]: MemoryRefStore::land_next_writes_unknown
    pub fn refuse_next_writes(&self, causes: &[TransientCause]) {
        self.state.lock().unwrap().writes_refused.extend(causes.iter().copied());
    }

    /// Lose the items at these sort keys once `writes` more [`RefStore::put_items`] calls have
    /// answered, before anything reads again.
    pub fn lose_after_writes(&self, writes: usize, entities: &[&str]) {
        let entities = entities.iter().map(|entity| entity.to_string()).collect();
        self.state.lock().unwrap().losing_after_writes = Some((writes, entities));
    }

    /// Have another writer put `rows`, each a sort key and its state, just before the next
    /// [`RefStore::put_items`] call checks its conditions, as a transaction racing it would.
    pub fn race_next_write(&self, rows: &[(&str, &str)]) {
        self.state.lock().unwrap().racing_write = Some(owned(rows));
    }

    /// Have the items of these sort keys deleted, as an edit of the table by hand would, just before
    /// the next [`RefStore::put_items`] call checks its conditions.
    pub fn lose_at_next_write(&self, entities: &[&str]) {
        self.state.lock().unwrap().losing_at_write =
            entities.iter().map(|entity| entity.to_string()).collect();
    }

    /// Have another writer's transaction put `rows`, each a sort key and its state, during the next
    /// read of an item: just before a [`RefStore::get_items_together`] call, which sees all of them,
    /// or just after a [`RefStore::get_item`] call, which sees none. So a reader that takes the two
    /// items one at a time sees them on either side of the transaction, as it may on DynamoDB.
    pub fn land_during_next_read(&self, rows: &[(&str, &str)]) {
        self.state.lock().unwrap().landing_during_read = Some(owned(rows));
    }

    /// Make the next `count` [`RefStore::get_items_together`] calls answer
    /// [`ItemsRead::Contended`]: the stand-in for a transactional read cancelled by a conflict.
    pub fn contend_next_reads(&self, count: usize) {
        self.state.lock().unwrap().reads_contended = count;
    }

    /// Put the item of sort key `entity`, or, with no `state`, one that carries none, bypassing
    /// every fence and condition: the stand-in for an edit of the table by hand.
    pub fn edit_row(&self, entity: &str, state: Option<&str>) {
        let mut guard = self.state.lock().unwrap();
        guard.items.remove(entity);
        guard.stateless.remove(entity);

        match state {
            Some(state) => {
                guard.items.insert(entity.to_string(), state.to_string());
            }
            None => {
                guard.stateless.insert(entity.to_string());
            }
        }
    }

    /// Delete the item of sort key `entity`, as an edit of the table by hand would.
    pub fn delete_row(&self, entity: &str) {
        let mut guard = self.state.lock().unwrap();
        guard.items.remove(entity);
        guard.stateless.remove(entity);
    }

    /// This store's state as the DynamoDB items `DynamoRefStore` keeps for it: each item's sort
    /// key, its one payload attribute and that attribute's value, sorted by sort key. What the AWS
    /// format fixture freezes. An item with no state is not among them.
    pub fn items(&self) -> Vec<(String, String, String)> {
        let state = self.state.lock().unwrap();
        let mut items = Vec::new();

        if let Some(format) = &state.format {
            items.push((ENTITY_FORMAT.to_string(), ATTR_STATE.to_string(), format.clone()));
        }
        if let Some(trust) = &state.trust {
            items.push((ENTITY_TRUST.to_string(), ATTR_ANCHOR.to_string(), trust.clone()));
        }
        for (entity, item) in &state.items {
            items.push((entity.clone(), ATTR_STATE.to_string(), item.clone()));
        }
        for (wire, head) in &state.pallets {
            let entity = format!("{}{}", ENTITY_PALLET_PREFIX, wire);
            match head {
                RefHead::Live(head) => items.push((entity, ATTR_HEAD.to_string(), head.clone())),
                RefHead::Deleted(head) => {
                    items.push((entity, ATTR_DELETED_HEAD.to_string(), head.clone()))
                }
                RefHead::Absent => {}
            }
        }

        items.sort();
        items
    }

    /// A store holding exactly `items`, as [`Self::items`] lists them.
    ///
    /// # Returns
    /// * `Ok(MemoryRefStore)` - The store.
    /// * `Err(String)`        - An item this build does not keep: an unknown sort key, a pallet with
    ///   no name, an attribute its kind of item does not carry, or a sort key
    ///   listed twice.
    pub fn from_items(items: &[(String, String, String)]) -> Result<MemoryRefStore, String> {
        let store = MemoryRefStore::new();
        let mut state = store.state.lock().unwrap();

        let mut seen = std::collections::HashSet::new();

        for (entity, attribute, value) in items {
            if !seen.insert(entity) {
                return Err(format!("The item \"{}\" is listed twice.", entity));
            }
            let pallet = entity.strip_prefix(ENTITY_PALLET_PREFIX).filter(|wire| !wire.is_empty());
            let redaction =
                entity.strip_prefix(ENTITY_REDACTION_PREFIX).filter(|hash| !hash.is_empty());
            let withheld = [ENTITY_WITHHELD_PREFIX, ENTITY_WITNESS_PREFIX]
                .iter()
                .find_map(|prefix| entity.strip_prefix(prefix))
                .filter(|hash| !hash.is_empty());

            match (entity.as_str(), pallet, attribute.as_str()) {
                (ENTITY_FORMAT, _, ATTR_STATE) => state.format = Some(value.clone()),
                (ENTITY_CHUNK_FENCE | ENTITY_CHUNK_LEDGER | ENTITY_TRUST_SEAL, _, ATTR_STATE) => {
                    state.items.insert(entity.clone(), value.clone());
                }
                (_, None, ATTR_STATE) if redaction.is_some() || withheld.is_some() => {
                    state.items.insert(entity.clone(), value.clone());
                }
                (ENTITY_TRUST, _, ATTR_ANCHOR) => state.trust = Some(value.clone()),
                (_, Some(wire), ATTR_HEAD) => {
                    state.pallets.insert(wire.to_string(), RefHead::Live(value.clone()));
                }
                (_, Some(wire), ATTR_DELETED_HEAD) => {
                    state.pallets.insert(wire.to_string(), RefHead::Deleted(value.clone()));
                }
                _ => {
                    return Err(format!(
                        "The item \"{}\" carries \"{}\", which this build does not keep.",
                        entity, attribute
                    ));
                }
            }
        }

        drop(state);
        Ok(store)
    }

    fn key(namespace: PalletNamespace, name: &str) -> String {
        PalletRef { namespace, name: name.to_string() }.to_wire()
    }

    /// Decode a stored anchor serialization, the same way `DynamoRefStore::get_trust` does.
    fn decode(json: &str) -> Result<TrustAnchorDto, String> {
        serde_json::from_str(json)
            .map_err(|err| format!("decoding the stored trust anchor failed: {}", err))
    }

    /// Encode an anchor to the form this store keeps, the same way `DynamoRefStore` does.
    fn encode(anchor: &TrustAnchor) -> Result<String, String> {
        serde_json::to_string(&TrustAnchorDto::from(anchor))
            .map_err(|err| format!("encoding the trust anchor failed: {}", err))
    }

    /// The office precondition to check, if any, for a write to the entry at `key`: `None` when
    /// there is nothing to check, else the office head it must still hold (`None` inside: unborn).
    ///
    /// Nothing is checked in two cases. Structural: a write to `@office` itself needs no separate
    /// office check — the pallet-head check already pins that exact entry, the fake's mirror of
    /// the reason `DynamoRefStore` drops the redundant `ConditionCheck` there (two actions on one
    /// item is refused by DynamoDB; here it would just be checking the same key twice). Semantic:
    /// `OfficePrecondition::NotConsumed` means the caller never consumed an office head at all —
    /// not "expect the office pallet to be unborn" — so it must not be compared against whatever
    /// the office key currently holds; see `RefStore::compare_and_set_head`'s docs for why
    /// treating it as "unborn" here would refuse an untrusted push whose office pallet genuinely
    /// (if unaudited) has a real head, every time, not just under a race. `Unborn` is the
    /// opposite claim and is checked: the office must still have no head.
    fn office_condition<'a>(
        key: &str,
        office_head: OfficePrecondition<'a>,
    ) -> Option<Option<&'a str>> {
        if key == Self::key(PalletNamespace::Meta, OFFICE_PALLET_NAME) {
            return None;
        }

        match office_head {
            OfficePrecondition::NotConsumed => None,
            OfficePrecondition::Unborn => Some(None),
            OfficePrecondition::At(head) => Some(Some(head)),
        }
    }

    /// The `@redactions` head a commit to `key` conditions on, by the same rule as
    /// [`office_condition`](Self::office_condition): none for a write of `@redactions` itself.
    fn redactions_condition<'a>(
        key: &str,
        redactions: RedactionsPrecondition<'a>,
    ) -> Option<Option<&'a str>> {
        if key == Self::key(PalletNamespace::Meta, REDACTIONS_PALLET_NAME) {
            return None;
        }

        match redactions {
            RedactionsPrecondition::NotConsumed => None,
            RedactionsPrecondition::Unborn => Some(None),
            RedactionsPrecondition::At(head) => Some(Some(head)),
        }
    }

    /// Check the office, `@redactions`, anchor, trust seal and chunk fence preconditions under the
    /// held guard, in the order `DynamoRefStore` pushes their checks: `Some` names the first that
    /// failed, `None` means all hold.
    fn moved_inputs(
        state: &RefState,
        office: Option<Option<&str>>,
        redactions: Option<Option<&str>>,
        anchor: Option<&str>,
        trust_seal: Option<Option<&str>>,
        chunk_fence: Option<Option<&str>>,
    ) -> Option<CasOutcome> {
        if let Some(office_head) = office {
            let current_office =
                state.live_head(&Self::key(PalletNamespace::Meta, OFFICE_PALLET_NAME));

            if current_office.as_deref() != office_head {
                return Some(CasOutcome::OfficeMoved { current: current_office });
            }
        }

        if let Some(redactions_head) = redactions {
            let current =
                state.live_head(&Self::key(PalletNamespace::Meta, REDACTIONS_PALLET_NAME));

            if current.as_deref() != redactions_head {
                return Some(CasOutcome::RedactionsMoved);
            }
        }

        if state.trust.as_deref() != anchor {
            return Some(CasOutcome::AnchorMoved);
        }

        if let Some(seal) = trust_seal {
            if state.items.get(ENTITY_TRUST_SEAL).map(String::as_str) != seal {
                return Some(CasOutcome::TrustSealMoved);
            }
        }

        if let Some(fence) = chunk_fence {
            if state.items.get(ENTITY_CHUNK_FENCE).map(String::as_str) != fence {
                return Some(CasOutcome::ChunkFenceMoved);
            }
        }

        None
    }
}

impl RefState {
    /// Whether the format item still holds what `fence` expects: the state it names, or no item
    /// at all for a stamp. Checked before every other precondition, as `DynamoRefStore` places
    /// the format action first in each transaction.
    fn format_holds(&self, fence: &FormatFence) -> bool {
        match fence {
            FormatFence::At(state) => self.format.as_deref() == Some(state),
            FormatFence::Stamp(_) => self.format.is_none(),
        }
    }

    /// Commit the fence's own write, under the guard that checked it: a stamp records its state.
    fn apply_format(&mut self, fence: &FormatFence) {
        if let FormatFence::Stamp(state) = fence {
            self.format = Some(state.clone());
        }
    }

    /// Write every one of `writes`, or none: what [`RefStore::put_items`] does once this store's
    /// injected races and losses are in place.
    fn put_items(&mut self, writes: &[ItemWrite<'_>], format: &FormatFence) -> RedactionWrite {
        if let Some(cause) = self.writes_refused.pop_front() {
            return RedactionWrite::Transient(cause);
        }

        if !self.format_holds(format) {
            return RedactionWrite::FormatMoved;
        }

        let moved = |write: &ItemWrite<'_>| {
            let entity = item_entity(write.key);
            self.stateless.contains(&entity)
                || self.items.get(&entity).map(String::as_str) != write.expected
        };

        if writes.iter().any(moved) {
            return RedactionWrite::Moved;
        }

        self.apply_format(format);
        for write in writes {
            self.items.insert(item_entity(write.key), write.state.to_string());
        }

        if self.writes_landing_unknown > 0 {
            self.writes_landing_unknown -= 1;
            return RedactionWrite::Transient(TransientCause::FateUnknown);
        }

        RedactionWrite::Written
    }

    fn entry(&self, key: &str) -> RefHead {
        self.pallets.get(key).cloned().unwrap_or(RefHead::Absent)
    }

    fn live_head(&self, key: &str) -> Option<String> {
        self.entry(key).live().map(str::to_string)
    }

    /// The stored state of the item at `key`; an error for one that carries none, as
    /// `DynamoRefStore` reads it.
    fn item(&self, key: ItemKey<'_>) -> Result<Option<String>, String> {
        let entity = item_entity(key);

        match self.stateless.contains(&entity) {
            true => Err(crate::withheld::Damage::Stateless { entity: &entity }.refusal()),
            false => Ok(self.items.get(&entity).cloned()),
        }
    }

    /// Commit the transaction [`MemoryRefStore::land_during_next_read`] armed, if one is.
    fn land_during_read(&mut self) {
        if let Some(rows) = self.landing_during_read.take() {
            self.items.extend(rows);
        }
    }

    /// Whether the trust seal item still holds the installer's sealed bytes.
    fn seal_holds(&self, seal: SealLift<'_>) -> bool {
        self.items.get(ENTITY_TRUST_SEAL).map(String::as_str) == Some(seal.sealed)
    }

    /// The anchor write's seal action: the lifted bytes replace the sealed ones.
    fn lift_seal(&mut self, seal: SealLift<'_>) {
        self.items.insert(ENTITY_TRUST_SEAL.to_string(), seal.lifted.to_string());
    }
}

impl RefStore for MemoryRefStore {
    fn get_head(&self, namespace: PalletNamespace, name: &str) -> Result<RefHead, String> {
        Ok(self.state.lock().unwrap().entry(&Self::key(namespace, name)))
    }

    fn read_format(&self) -> Result<Option<String>, String> {
        Ok(self.state.lock().unwrap().format.clone())
    }

    fn partition_has_items(&self) -> Result<bool, String> {
        let state = self.state.lock().unwrap();

        Ok(!state.pallets.is_empty() || state.trust.is_some() || state.format.is_some())
    }

    // One mutex makes every commit atomic in one step, so there is never an attempt whose
    // fate is unknown and nothing for a request token to deduplicate.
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
        _request_token: &str,
    ) -> Result<CasOutcome, String> {
        let key = Self::key(namespace, name);
        let office = Self::office_condition(&key, office_head);
        let redactions = Self::redactions_condition(&key, redactions);

        let mut state = self.state.lock().unwrap();

        if !state.format_holds(format) {
            return Ok(CasOutcome::FormatMoved);
        }

        // Every precondition is evaluated, and the commit made, under this one guard —
        // the property this whole struct exists to provide (see `RefState`'s docs).
        let current = state.entry(&key);

        let holds = match (expected, &current) {
            (ExpectedHead::Unborn, RefHead::Absent) => true,
            (ExpectedHead::Deleted(want), RefHead::Deleted(have)) => want == have,
            (ExpectedHead::At(want), RefHead::Live(have)) => want == have,
            _ => false,
        };

        if !holds {
            return Ok(CasOutcome::Conflict { current });
        }

        if let Some(moved) = Self::moved_inputs(
            &state,
            office,
            redactions,
            anchor,
            Some(trust_seal),
            Some(chunk_fence),
        ) {
            return Ok(moved);
        }

        state.apply_format(format);
        state.pallets.insert(key, RefHead::Live(new.to_string()));

        Ok(CasOutcome::Committed)
    }

    fn delete_head(
        &self,
        namespace: PalletNamespace,
        name: &str,
        old: &str,
        office_head: OfficePrecondition<'_>,
        anchor: Option<&str>,
        format: &FormatFence,
        _request_token: &str,
    ) -> Result<CasOutcome, String> {
        let key = Self::key(namespace, name);
        let office = Self::office_condition(&key, office_head);

        let mut state = self.state.lock().unwrap();

        if !state.format_holds(format) {
            return Ok(CasOutcome::FormatMoved);
        }

        let current = state.entry(&key);

        if current.live() != Some(old) {
            return Ok(CasOutcome::Conflict { current });
        }

        if let Some(moved) = Self::moved_inputs(&state, office, None, anchor, None, None) {
            return Ok(moved);
        }

        state.apply_format(format);
        state.pallets.insert(key, RefHead::Deleted(old.to_string()));

        Ok(CasOutcome::Committed)
    }

    fn list_refs(&self) -> Result<RefListing, String> {
        let state = self.state.lock().unwrap();
        let mut listing = RefListing::default();

        for (wire, entry) in &state.pallets {
            let pallet_ref = PalletRef::parse(wire)?;

            match entry {
                RefHead::Live(head) => listing.live.push((pallet_ref, head.clone())),
                RefHead::Deleted(head) => listing.tombstones.push((pallet_ref, head.clone())),
                RefHead::Absent => {}
            }
        }

        Ok(listing)
    }

    fn default_pallet(&self) -> Result<String, String> {
        Ok(self.default_pallet.clone())
    }

    fn get_item(&self, key: ItemKey<'_>) -> Result<Option<String>, String> {
        let mut guard = self.state.lock().unwrap();
        let read = guard.item(key);
        guard.land_during_read();
        read
    }

    fn get_items_together(&self, keys: [ItemKey<'_>; 2]) -> Result<ItemsRead, String> {
        let mut guard = self.state.lock().unwrap();
        guard.land_during_read();

        if guard.reads_contended > 0 {
            guard.reads_contended -= 1;
            return Ok(ItemsRead::Contended);
        }

        Ok(ItemsRead::Read([guard.item(keys[0])?, guard.item(keys[1])?]))
    }

    fn list_withheld(&self) -> Result<Vec<WithheldRow>, String> {
        let state = self.state.lock().unwrap();
        let rows = state.items.iter().map(|(entity, item)| (entity, Some(item.clone())));

        // In no order: `withheld::list` sorts.
        Ok(rows
            .chain(state.stateless.iter().map(|entity| (entity, None)))
            .filter(|(entity, _)| entity.starts_with(ENTITY_WITHHELD_ROWS))
            .map(|(entity, state)| WithheldRow { entity: entity.clone(), state })
            .collect())
    }

    fn put_items(
        &self,
        writes: &[ItemWrite<'_>],
        format: &FormatFence,
    ) -> Result<RedactionWrite, String> {
        // DynamoDB refuses the whole call, before any condition is looked at.
        if writes.len() + 1 > TRANSACTION_ACTIONS {
            return Err(format!(
                "A transaction takes at most {} actions; this one has {} and the format's.",
                TRANSACTION_ACTIONS,
                writes.len()
            ));
        }

        let mut guard = self.state.lock().unwrap();

        if let Some(rows) = guard.racing_write.take() {
            guard.items.extend(rows);
        }
        for entity in std::mem::take(&mut guard.losing_at_write) {
            guard.items.remove(&entity);
            guard.stateless.remove(&entity);
        }

        let outcome = guard.put_items(writes, format);

        if let Some((left, entities)) = guard.losing_after_writes.take() {
            match left {
                0 | 1 => {
                    for entity in entities {
                        guard.items.remove(&entity);
                        guard.stateless.remove(&entity);
                    }
                }
                _ => guard.losing_after_writes = Some((left - 1, entities)),
            }
        }

        Ok(outcome)
    }

    fn get_trust(&self) -> Result<Option<(TrustAnchor, String)>, String> {
        let state = self.state.lock().unwrap();

        let Some(json) = state.trust.as_ref() else {
            return Ok(None);
        };

        let dto = Self::decode(json)?;

        Ok(Some((dto.to_anchor(), json.clone())))
    }

    fn put_trust_if_absent(
        &self,
        anchor: &TrustAnchor,
        seal: SealLift<'_>,
        format: &FormatFence,
        _request_token: &str,
    ) -> Result<TrustOutcome, String> {
        let incoming = TrustAnchorDto::from(anchor);
        let json = Self::encode(anchor)?;
        let mut state = self.state.lock().unwrap();

        if !state.format_holds(format) {
            return Ok(TrustOutcome::FormatMoved);
        }

        match &state.trust {
            Some(existing_json) => {
                let existing = Self::decode(existing_json)?;

                if existing == incoming {
                    Ok(TrustOutcome::AlreadyIdentical)
                } else {
                    Ok(TrustOutcome::Conflict)
                }
            }
            // Checked after the anchor, as the transaction's last action is.
            None if !state.seal_holds(seal) => Ok(TrustOutcome::SealMoved),
            None => {
                state.apply_format(format);
                state.trust = Some(json);
                state.lift_seal(seal);
                Ok(TrustOutcome::Established)
            }
        }
    }

    fn replace_trust(
        &self,
        anchor: &TrustAnchor,
        expected_anchor: &str,
        office_head: Option<&str>,
        seal: SealLift<'_>,
        format: &FormatFence,
        _request_token: &str,
    ) -> Result<TrustWriteOutcome, String> {
        let incoming = TrustAnchorDto::from(anchor);
        let json = Self::encode(anchor)?;
        let office_key = Self::key(PalletNamespace::Meta, OFFICE_PALLET_NAME);

        let mut state = self.state.lock().unwrap();

        if !state.format_holds(format) {
            return Ok(TrustWriteOutcome::FormatMoved);
        }

        // Both preconditions are evaluated, and the write made, under this one guard — the
        // mirror of the transaction being atomic over both actions. It is also what lets a
        // falsifying test interleave this write into the window between an audit's anchor read
        // and the commit that conditions on it.
        //
        // The incumbent is compared as *stored bytes*, never as a decoded anchor: that is the
        // comparison `DynamoRefStore` makes, and a fake comparing decoded values could not
        // represent it (see `RefState::trust`).
        if state.trust.as_deref() != Some(expected_anchor) {
            // Mirrors `DynamoRefStore`: an incumbent that moved to exactly what this call was
            // going to write is the caller's desired state, not a conflict. Compared as decoded
            // values for the reason given there, and reached from the same branch — the anchor
            // precondition is position 0 in that transaction, so it is what fails first.
            let identical = state
                .trust
                .as_deref()
                .and_then(|bytes| Self::decode(bytes).ok())
                .is_some_and(|incumbent| incumbent == incoming);

            if identical {
                return Ok(TrustWriteOutcome::AlreadyIdentical);
            }

            return Ok(TrustWriteOutcome::AnchorMoved { current: state.trust.clone() });
        }

        // Unlike `compare_and_set_head`'s, this office precondition has no "not consumed"
        // state: `None` conditions the write on the office being unborn. `put_trust` never passes
        // it, since a re-genesis that adopts nothing is refused before this is called.
        let current_office = state.live_head(&office_key);

        if current_office.as_deref() != office_head {
            return Ok(TrustWriteOutcome::OfficeMoved { current: current_office });
        }

        if !state.seal_holds(seal) {
            return Ok(TrustWriteOutcome::SealMoved);
        }

        state.apply_format(format);
        state.trust = Some(json);
        state.lift_seal(seal);

        Ok(TrustWriteOutcome::Replaced)
    }
}

impl FormatStore for MemoryRefStore {
    fn swap_format(&self, expected: &str, new: &str) -> Result<bool, SwapError> {
        let mut state = self.state.lock().unwrap();

        let fault = match &mut state.swap_faults {
            (0, faults) => faults.pop_front(),
            (skip, faults) => {
                if !faults.is_empty() {
                    *skip -= 1;
                }
                None
            }
        };

        let answer = match fault {
            Some(SwapFault::Before) => {
                Err(SwapError::Failed("the format swap failed before it was written".to_string()))
            }
            Some(SwapFault::Busy) => Err(SwapError::Busy),
            Some(SwapFault::Late(_)) => Err(SwapError::Unconfirmed(
                "the format swap was answered with an error before it was written".to_string(),
            )),
            Some(SwapFault::After) | None => {
                let taken = state.format.as_deref() == Some(expected);

                if taken {
                    state.format = Some(new.to_string());
                    state.format_swaps.push(new.to_string());
                }

                match fault {
                    Some(_) => Err(SwapError::Unconfirmed(
                        "the format swap was answered with an error after it was made".to_string(),
                    )),
                    None => Ok(taken),
                }
            }
        };

        // A swap answered late from an earlier call lands after this call's own write, once it
        // has waited for the calls it was given.
        match state.late_swap.take() {
            Some((1, late_expected, late_new)) => {
                if state.format.as_deref() == Some(late_expected.as_str()) {
                    state.format = Some(late_new.clone());
                    state.format_swaps.push(late_new);
                }
            }
            Some((calls, late_expected, late_new)) => {
                state.late_swap = Some((calls - 1, late_expected, late_new))
            }
            None => {}
        }

        if let Some(SwapFault::Late(calls)) = fault {
            // One late swap at a time: a second would replace the first, which then never lands.
            assert!(
                state.late_swap.is_none(),
                "a late swap is already waiting to land; inject one at a time"
            );
            state.late_swap = Some((calls.max(1), expected.to_string(), new.to_string()));
        }

        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(entity: &str, attribute: &str, value: &str) -> (String, String, String) {
        (entity.to_string(), attribute.to_string(), value.to_string())
    }

    /// A store loads exactly the items it dumps, and refuses an item it would never write.
    ///
    /// Revert: drop the duplicate check → the twice-listed pallet loads; drop the empty-name check →
    /// the bare prefix loads.
    #[test]
    fn from_items_loads_only_items_this_store_writes() {
        let items = vec![
            item("format", "state", "1"),
            item("pallet#main", "head", "h"),
            item("trust", "anchor", "{}"),
        ];
        assert_eq!(MemoryRefStore::from_items(&items).unwrap().items(), items);

        for refused in [
            vec![item("pallet#main", "head", "h"), item("pallet#main", "deleted_head", "h")],
            vec![item("pallet#", "head", "h")],
            vec![item("trust", "head", "h")],
            vec![item("lease", "state", "1")],
        ] {
            assert!(MemoryRefStore::from_items(&refused).is_err(), "{:?}", refused);
        }
    }

    /// The bulk presence probe (`objects_missing`, the default serial impl the fake inherits and the
    /// commit-gate chunk descent leans on) must return exactly the absent subset of a hash list — the
    /// same semantics the S3 backend's bounded-concurrency `HEAD` batch must match. Exercised with
    /// hundreds of hashes and a scattered handful withheld, the scale a changed large file's chunk
    /// list actually reaches (which no content-driven test can afford to materialize).
    #[test]
    fn objects_missing_returns_exactly_the_absent_subset_of_a_large_batch() {
        let store = MemoryObjectStore::new();

        // Hundreds of content-addressed objects; store all but a scattered few.
        let mut all: Vec<String> = Vec::new();
        let mut withheld: Vec<String> = Vec::new();

        for i in 0..400u32 {
            let blob =
                forklift_core::model::blob::Blob { content: format!("chunk-{i}").into_bytes() };
            let bytes = forklift_core::builder::object::loose_object_builder::LooseObjectBuilder::build_blob(&blob).content;
            let hash = object_utils::hash_object_bytes(&bytes);
            all.push(hash.clone());

            if i % 97 == 0 {
                withheld.push(hash); // 0, 97, 194, 291, 388 — five absent
            } else {
                store.put_verified(&hash, &bytes).expect("store the object");
            }
        }

        let mut missing = store.objects_missing(&all).expect("bulk probe");
        missing.sort();
        let mut expected = withheld.clone();
        expected.sort();
        assert_eq!(missing, expected, "objects_missing names exactly the withheld objects");

        // A fully-present slice yields nothing missing.
        let present: Vec<String> = all.iter().filter(|h| !withheld.contains(h)).cloned().collect();
        assert!(
            store.objects_missing(&present).expect("bulk probe").is_empty(),
            "a fully-present list has no missing objects"
        );

        // An empty batch is trivially complete.
        assert!(store.objects_missing(&[]).expect("bulk probe").is_empty());
    }

    /// A late swap lands after exactly the calls it waits for, and a second one injected while
    /// the first still waits is refused rather than silently replacing it.
    #[test]
    fn a_late_swap_lands_after_its_calls_and_waits_alone() {
        let store = MemoryRefStore::new();
        store.set_format(Some("1"));
        store.fail_swaps(0, &[SwapFault::Late(2)]);

        assert!(matches!(store.swap_format("1", "2"), Err(SwapError::Unconfirmed(_))));
        assert_eq!(store.swap_format("x", "y"), Ok(false));
        assert_eq!(store.read_format().unwrap().as_deref(), Some("1"));
        assert_eq!(store.swap_format("x", "y"), Ok(false));
        assert_eq!(store.read_format().unwrap().as_deref(), Some("2"));

        store.set_format(Some("1"));
        store.fail_swaps(0, &[SwapFault::Late(2), SwapFault::Late(1)]);
        let _ = store.swap_format("1", "2");
        let second =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| store.swap_format("1", "3")));
        assert!(second.is_err(), "a second late swap while one waits must panic");
    }
}
