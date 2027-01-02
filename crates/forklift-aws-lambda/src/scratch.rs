//! The verification bridge: reuse `forklift_core`'s filesystem-based audit against an
//! [`ObjectStore`](crate::store::ObjectStore) by mirroring the objects the audit must
//! *read* into a throwaway on-disk `.forklift`.
//!
//! Verification never reads a working-directory blob — it only checks that one exists
//! (the single `does_object_exist` call in `verify_parcel_closure`). Everything it *reads*
//! (parcels, trees, office-record blobs, signature sidecars) is small. So the AWS head
//! mirrors exactly those small objects into a scratch warehouse, enters its storage-root
//! scope, and runs the exact same `audit_utils` code the CLI and server head run; the
//! working blobs stay in object storage and their presence is checked with an S3 `HEAD`
//! via `verify_parcel_closure_with` (DESIGN.html §4.6).
//!
//! The scratch is a real filesystem directory precisely so the reuse is total: the same
//! bytes, the same parser, the same signature and privilege checks — no second
//! implementation of the security-critical path to drift out of sync.
//!
//! # What the mirror must contain, and what it may skip
//!
//! A ref update audits `new_head` knowing that `old_head` was audited when it was
//! committed, so the mirror is bounded at `old_head` — but only in the one dimension the
//! audit actually stops walking. Concretely, below the bound the audit still needs:
//!
//! * **parcel bodies** — `verify_parcel_closure_with` now bounds its walk with
//!   `audit_utils::new_parcels`, a generation-number frontier, not a materialized prune set.
//!   That frontier is cheap once a warehouse's commit-graph is warm, but computing a
//!   parcel's generation self-heals by walking its own ancestry when the record is missing
//!   (`graph_utils::node`), and a freshly created scratch has no commit-graph at all — so the
//!   first audit against a cold scratch still loads every parcel body in `old_head`'s
//!   ancestry. A warm shared scratch (see below) pays that cost once per warehouse.
//!
//! What it may skip below the bound is the bulk: **trees, their blobs, and signature
//! sidecars**. Trees are read only for parcels the audit still walks with its `full` flag
//! set; sidecars only for parcels `verify_pallet_history` discovers, and that walk never
//! traverses *through* `old_head` — it skips the bound before enqueueing its parents. Both
//! sets are exactly the parcels this mirror still reaches with its `full` flag set, so a
//! merge lift whose new segment forks below `old_head` re-expands that older branch (as it
//! must) while a linear lift touches only its new parcels.
//!
//! That is where the mirror's cost lives — a tree per directory per parcel, a sidecar per
//! parcel — so bounding it is the win.
//!
//! The **office** chain is never bounded: `verify_office_chain` walks it from the head to
//! the genesis on every trusted ref update, reading each record blob.
//!
//! # Warm containers
//!
//! [`Scratch::shared`] keys a process-global scratch by warehouse, so a warm Lambda
//! container mirrors a parcel once and every later invocation finds it on disk. The safety
//! rests on that key: an object present in the scratch was read from *this* warehouse's
//! object store, so `does_object_exist` inside the scope answers a question about this
//! warehouse. Sharing one scratch across warehouses would let a closure check pass on an
//! object the tenant's own store never had.
//!
//! The store may since have deleted an object a scratch still holds. A removed object is refused by
//! its recorded hash, but nothing refuses a removed file's chunks for good once they are deleted,
//! since another file may name them again. So a `batch` neither mirrors a chunk nor carries one
//! from a scratch.
//!
//! A history one request has no time to read is read over several: [`Mirror::until`] stops a pass
//! while there is still time to answer, and a later request served by the same container goes on
//! from what the scratch holds by then. The scratch cannot record that a parcel has no signature, so
//! where the audit reads signatures, a history with more unsigned parcels than one request has time
//! to ask about never gets to its audit.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use forklift_core::error::{RefusalCode, frames_code};
use forklift_core::globals::StorageRootScope;
use forklift_core::model::parcel::Parcel;
use forklift_core::model::tree_item::TreeItem;
use forklift_core::util::redaction_utils::WalkObjects;
use forklift_core::util::{file_utils, object_utils, sign_utils, warehouse_utils};

use crate::deadline::Deadline;
use crate::error::{HeadError, HeadResult};
use crate::store::ObjectStore;

/// Monotonic suffix so concurrent scratches on one host never collide.
static COUNTER: AtomicU64 = AtomicU64::new(0);

/// The process-global scratches, one per warehouse (see [`Scratch::shared`]).
static POOL: OnceLock<Mutex<HashMap<String, Arc<Scratch>>>> = OnceLock::new();

/// A throwaway on-disk `.forklift` warehouse used to run `forklift_core`'s audit against
/// objects that live in an [`ObjectStore`]. An ephemeral one is removed on drop; a
/// [`shared`](Scratch::shared) one lives as long as the process.
pub struct Scratch {
    dir: PathBuf,
    ephemeral: bool,
}

impl Scratch {
    /// Create and prepare a fresh scratch warehouse, removed on drop.
    ///
    /// The folder is created new, so a folder a killed earlier process with this one's id left
    /// at the same name is stepped past, never adopted: its objects were mirrored for another
    /// invocation, and presence here is taken as presence in the object store.
    pub fn new() -> Result<Scratch, String> {
        Scratch::new_numbered(&COUNTER)
    }

    /// [`Scratch::new`] drawing its name from `counter`.
    fn new_numbered(counter: &AtomicU64) -> Result<Scratch, String> {
        let candidates = file_utils::pid_numbered(counter, |pid, n| {
            std::env::temp_dir().join(format!("forklift-head-{}-{}", pid, n))
        });
        let dir = file_utils::create_first_new_folder(candidates)
            .map_err(|e| format!("Error while creating the scratch warehouse: {}", e))?;

        Scratch::at(dir, true)
    }

    /// The process-global scratch for `warehouse_id`, created on first use and reused by
    /// every later invocation in the same warm container — the mirror is paid once.
    ///
    /// Keyed by warehouse *on purpose*: presence in the scratch is taken as presence in the
    /// object store during a closure check, and that inference is only sound for the
    /// warehouse the objects were read from.
    pub fn shared(warehouse_id: &str) -> Result<Arc<Scratch>, String> {
        let pool = POOL.get_or_init(|| Mutex::new(HashMap::new()));
        let mut pool = pool.lock().map_err(|e| format!("The scratch pool is poisoned: {}", e))?;

        if let Some(scratch) = pool.get(warehouse_id) {
            return Ok(Arc::clone(scratch));
        }

        // Hash the id: a warehouse name is not a safe path component, and the digest keeps
        // the directory stable across invocations.
        let dir = std::env::temp_dir().join(format!(
            "forklift-head-shared-{}",
            object_utils::hash_object_bytes(warehouse_id.as_bytes())
        ));

        let scratch = Arc::new(Scratch::at(dir, false)?);
        pool.insert(warehouse_id.to_string(), Arc::clone(&scratch));

        Ok(scratch)
    }

    /// Lay down `.forklift/…` at `dir` so the storage layer finds a real warehouse.
    /// `prepare_warehouse` is idempotent, so reopening a warm shared scratch is a no-op.
    fn at(dir: PathBuf, ephemeral: bool) -> Result<Scratch, String> {
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("Error while creating the scratch warehouse: {}", e))?;

        let scratch = Scratch { dir, ephemeral };
        scratch.scoped(|| {
            warehouse_utils::prepare_warehouse(warehouse_utils::PrepareMode::Full).map(|_| ())
        })?;

        Ok(scratch)
    }

    /// Run `work` under this scratch's storage-root scope, so every `forklift_core`
    /// storage path resolves inside it. Strictly synchronous (the scope is thread-local
    /// and must never cross an `.await`). Generic over the error type so a caller can run
    /// the audit — which distinguishes a conflict from a verification failure — inside the
    /// same scope as the mirror.
    pub fn scoped<T, E>(&self, work: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
        let _scope = StorageRootScope::enter(&self.dir);

        work()
    }

    /// The scratch warehouse root.
    pub fn root(&self) -> &Path {
        &self.dir
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if self.ephemeral {
            let _ = file_utils::remove_dir_all(&self.dir);
        }
    }
}

/// What one mirroring pass has already written into the scratch. Shared across the several
/// [`materialize`] calls of a single ref update (the office chain and the target pallet
/// overlap), and deliberately order-independent: a parcel first seen below the bound can be
/// upgraded to a full mirror later, so it does not matter which pallet is walked first.
#[derive(Default)]
pub struct Mirror {
    /// When the invocation must have answered by. `None` reads for as long as it takes.
    deadline: Option<Deadline>,

    /// Leave the signature sidecars out.
    skips_signatures: bool,

    /// Trees and file blobs this pass has mirrored and read whole.
    objects: HashSet<String>,

    /// Parcels whose tree closure has been mirrored.
    expanded: HashSet<String>,

    /// Parcels mirrored body-only, below the `known_complete` bound.
    shallow: HashSet<String>,
}

impl Mirror {
    /// A pass that starts no round of reads within [`MIRROR_ANSWER_RESERVE`] of `deadline`.
    pub fn until(deadline: Option<Deadline>) -> Mirror {
        Mirror { deadline, ..Mirror::default() }
    }

    /// Mirror signature sidecars only if `read`: whether the audit this pass is for reads them.
    pub fn with_signatures(self, read: bool) -> Mirror {
        Mirror { skips_signatures: !read, ..self }
    }

    /// Refuse another round of reads once too little of the invocation is left for one. The
    /// objects read so far stay in the scratch, so in a pooled one the next request goes on from
    /// them.
    fn require_time(&self) -> HeadResult<()> {
        match &self.deadline {
            Some(deadline) if deadline.left() <= MIRROR_ANSWER_RESERVE => {
                Err(HeadError::retry_after(
                    "This warehouse's history could not be read within the time one request has. \
                    Nothing was changed. Run the command again: what was read is usually kept, so \
                    the next try usually has less to read.",
                    MIRROR_RETRY_AFTER_SECONDS,
                ))
            }
            _ => Ok(()),
        }
    }

    /// Every parcel this pass met, and every tree and file blob it read, sorted. Any of them may be
    /// in a shared scratch alone: the store may never have held it, or lost it since.
    pub fn met(&self) -> Vec<String> {
        let met: BTreeSet<&String> =
            self.expanded.iter().chain(&self.shallow).chain(&self.objects).collect();

        met.into_iter().cloned().collect()
    }
}

/// Mirror into the current scratch (the caller must already be inside [`Scratch::scoped`])
/// every object the audit reads while walking the closure of `head`.
///
/// `include_file_blobs` is `true` for a meta pallet, whose "blobs" are the tracked-metadata
/// records the audit reads; a working pallet's are file content it only existence-checks, which
/// stays in the object store.
///
/// `known_complete` is the pallet's current head, audited when it was committed. Below it only
/// parcel *bodies* are mirrored, which the closure check still reads (see the module docs). `None`
/// mirrors everything, for a pallet creation and for the office chain.
///
/// Objects the store lacks are skipped rather than erroring: the subsequent
/// `verify_parcel_closure` produces the authoritative "history incomplete" diagnostic.
///
/// A straight history costs one round trip per parcel, since only a parcel names its parents, and
/// one per [`MIRROR_ROUND`] of whatever else it is made of.
///
/// Answers `503` with `Retry-After` when `mirror`'s deadline comes too near first.
pub fn materialize(
    store: &dyn ObjectStore,
    head: &str,
    include_file_blobs: bool,
    known_complete: Option<&str>,
    mirror: &mut Mirror,
) -> HeadResult<()> {
    let mut generation = vec![(head.to_string(), true)];
    let mut expanded = Vec::new();
    let mut trees = Vec::new();

    while !generation.is_empty() {
        let mut parcels = Vec::new();

        for (hash, inherited) in generation {
            // The bound itself is already-audited history: its body is still read (the closure
            // check walks its ancestry to build the prune set), its tree is not.
            let full = inherited && Some(hash.as_str()) != known_complete;
            let met = if full {
                // A parcel already expanded needs nothing more; its parents were walked with it.
                !mirror.expanded.insert(hash.clone())
            } else {
                mirror.expanded.contains(&hash) || !mirror.shallow.insert(hash.clone())
            };

            if !met {
                parcels.push((hash, full));
            }
        }

        let lacking = mirror_objects(store, parcels.iter().map(|(hash, _)| hash), mirror)?;
        generation = Vec::new();

        for (hash, full) in parcels {
            if lacking.contains(&hash) {
                continue;
            }

            // Absent: leave the gap for `verify_parcel_closure` to report precisely. The head and
            // every parent are parcels; a parse failure (never expected) simply stops this branch
            // too and lets verification report the corruption.
            let Some(Ok(parcel)) = read_mirrored(store, &hash, object_utils::load_parcel)
                .map_err(HeadError::internal)?
            else {
                continue;
            };

            if full {
                expanded.push(hash);
                trees.push(parcel.tree_hash);
            }

            generation.extend(parcel.parents.into_iter().map(|parent| (parent, full)));
        }
    }

    materialize_trees(store, trees, include_file_blobs, mirror)?;

    // Exactly the parcels `verify_pallet_history` will check. It never traverses *through* the
    // bound (it skips it before enqueueing its parents), so the set it discovers is the set reached
    // here with `full` still set — which is why a sidecar below the bound is never read, and never
    // fetched.
    //
    // After the trees: a scratch cannot record that a parcel has no sidecar, so a repeated request
    // asks for the missing ones again, and must not spend its time on that before the rest of this
    // history is read.
    mirror_signatures(store, &expanded, mirror)
}

/// Mirror one parcel's whole tree, blobs included: the state a meta pallet's content
/// check reads at the pallet's current head, whose tree [`materialize`]'s bound leaves out. It
/// costs the size of the current state, never of the history. An absent parcel is skipped, as
/// in [`materialize`].
pub fn materialize_state(
    store: &dyn ObjectStore,
    parcel_hash: &str,
    mirror: &mut Mirror,
) -> HeadResult<()> {
    if !mirror_objects(store, [parcel_hash], mirror)?.is_empty() {
        return Ok(());
    }

    let Some(Ok(parcel)) = read_mirrored(store, parcel_hash, object_utils::load_parcel)
        .map_err(HeadError::internal)?
    else {
        return Ok(());
    };

    materialize_trees(store, vec![parcel.tree_hash], true, mirror)
}

/// How many objects or signatures one round asks the store for.
const MIRROR_ROUND: usize = 64;

/// How many object bytes one round holds at most, unless its first object alone is larger.
const MIRROR_ROUND_BYTES: u64 = 16 * 1024 * 1024;

/// How long before the invocation deadline a [`Mirror`] stops reading from the store, leaving the
/// time to finish the round already in flight and answer.
pub const MIRROR_ANSWER_RESERVE: Duration = Duration::from_secs(3);

/// The `Retry-After` of a mirror that ran out of time: nothing has to pass before the next try.
const MIRROR_RETRY_AFTER_SECONDS: u32 = 1;

/// Fetch those of `hashes` the current scratch lacks from the store, in rounds, each written to the
/// scratch before the next is asked for.
///
/// # Returns
/// The hashes the store lacks too.
fn mirror_objects<'a>(
    store: &dyn ObjectStore,
    hashes: impl IntoIterator<Item = impl AsRef<str> + 'a>,
    mirror: &Mirror,
) -> HeadResult<HashSet<String>> {
    let absent = absent_objects(hashes).map_err(HeadError::internal)?;
    let mut unread = &absent[..];
    let mut lacking = HashSet::new();

    while !unread.is_empty() {
        mirror.require_time()?;

        let round = &unread[..unread.len().min(MIRROR_ROUND)];
        let fetched = store.get_within(round, MIRROR_ROUND_BYTES);
        unread = &unread[fetched.len()..];

        for (hash, bytes) in round.iter().zip(fetched) {
            match bytes.map_err(HeadError::internal)? {
                Some(bytes) => {
                    object_utils::store_object_bytes(hash, &bytes).map_err(HeadError::internal)?;
                }
                None => {
                    lacking.insert(hash.clone());
                }
            }
        }
    }

    Ok(lacking)
}

/// Those of `hashes` the current scratch lacks, each once.
fn absent_objects<'a>(
    hashes: impl IntoIterator<Item = impl AsRef<str> + 'a>,
) -> Result<Vec<String>, String> {
    let mut absent = BTreeSet::new();
    for hash in hashes {
        if !file_utils::does_object_exist(hash.as_ref())? {
            absent.insert(hash.as_ref().to_string());
        }
    }

    Ok(absent.into_iter().collect())
}

/// The objects a redaction walk reads (`redaction_utils::WalkObjects`), read from the current
/// scratch (the caller must be inside [`Scratch::scoped`]) and, for what it does not hold, from
/// the object store, mirroring each into the scratch as it is fetched. [`materialize`] mirrors a
/// new head's whole tree, so what is fetched is mostly chunked files' recipes, which the audit
/// reads from the store and never mirrors; a [`prefetch`](WalkObjects::prefetch) fetches a whole
/// level's in one bulk read.
pub struct MirroredObjects<'a> {
    store: &'a dyn ObjectStore,
}

impl<'a> MirroredObjects<'a> {
    /// The objects of `store`, through the current scratch.
    pub fn new(store: &'a dyn ObjectStore) -> MirroredObjects<'a> {
        MirroredObjects { store }
    }

    /// [`read_mirrored`]; a missing object is an error.
    fn read<T>(&self, hash: &str, read: impl Fn(&str) -> Result<T, String>) -> Result<T, String> {
        read_mirrored(self.store, hash, read)?
            .ok_or_else(|| format!("Object {} is missing.", hash))?
    }
}

impl WalkObjects for MirroredObjects<'_> {
    fn load_tree(&self, hash: &str) -> Result<Arc<TreeItem>, String> {
        self.read(hash, object_utils::load_tree_shared)
    }

    fn load_parcel(&self, hash: &str) -> Result<Parcel, String> {
        self.read(hash, object_utils::load_parcel)
    }

    fn recipe_chunks(&self, hash: &str) -> Result<Vec<String>, String> {
        self.read(hash, object_utils::recipe_chunk_hashes)
    }

    fn prefetch(&self, hashes: &[String]) {
        // Best effort: an object this fails to mirror is fetched again, or reported, by its read.
        // Round by round, so a failed read costs its own round at most.
        for round in absent_objects(hashes).unwrap_or_default().chunks(MIRROR_ROUND) {
            let _ = mirror_objects(self.store, round, &Mirror::default());
        }
    }
}

/// Read `hash` with `read` from the current scratch, mirroring it from the store first when the
/// scratch lacks it.
///
/// A warm shared scratch answers most of these from disk: the object was mirrored by an earlier
/// invocation, *from this warehouse's store*, which is why the pool is keyed by warehouse. A copy
/// there that no longer reads is dropped and taken from the store again, once: nothing else mends
/// a scratch, so trusting its presence alone would fail every later request that needs the object
/// for as long as the container lives.
///
/// # Returns
/// * `Ok(Some(Ok(T)))`  - What `read` made of it.
/// * `Ok(Some(Err(_)))` - The object is there, and `read` failed on it.
/// * `Ok(None)`         - The store lacks it.
/// * `Err(String)`      - The store or the scratch failed.
pub fn read_mirrored<T>(
    store: &dyn ObjectStore,
    hash: &str,
    read: impl Fn(&str) -> Result<T, String>,
) -> Result<Option<Result<T, String>>, String> {
    if file_utils::does_object_exist(hash)? {
        match read(hash) {
            Err(error) if is_unreadable(&error) => forget_unreadable(hash, &error)?,
            answer => return Ok(Some(answer)),
        }
    }

    let Some(bytes) = store.get(hash)? else {
        return Ok(None);
    };

    object_utils::store_object_bytes(hash, &bytes)?;

    Ok(Some(read(hash)))
}

/// Whether `error` says the store it was read from, here the scratch, cannot give an object's bytes.
pub fn is_unreadable(error: &str) -> bool {
    frames_code(error, RefusalCode::ObjectUnreadable)
}

/// [`forget_object`] for a copy that failed to read with `error`, which is logged: the request goes
/// on, so nothing else would tell the operator.
pub fn forget_unreadable(hash: &str, error: &str) -> Result<(), String> {
    eprintln!(
        "forklift-aws-lambda: a scratch copy is dropped and read from the store again: {}",
        error
    );

    forget_object(hash)
}

/// Remove `hash` from the current scratch, if it is there. The scratch keeps every object as a
/// loose file, so that file is all there is to remove.
pub fn forget_object(hash: &str) -> Result<(), String> {
    match file_utils::remove_file(file_utils::get_path_for_object_file(hash)?) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(format!("Error while removing object {} from the scratch: {}", hash, error))
        }
    }
}

/// Mirror the signature sidecar of each of `parcels` the store has one for and the scratch does not.
/// Checked separately from the bodies: a parcel can be uploaded before it is signed, so a
/// warm scratch holding the body says nothing about the sidecar.
fn mirror_signatures(
    store: &dyn ObjectStore,
    parcels: &[String],
    mirror: &Mirror,
) -> HeadResult<()> {
    if mirror.skips_signatures {
        return Ok(());
    }

    let mut absent = Vec::new();
    for hash in parcels {
        if sign_utils::load_raw_parcel_signature(hash).map_err(HeadError::internal)?.is_none() {
            absent.push(hash.clone());
        }
    }

    for round in absent.chunks(MIRROR_ROUND) {
        mirror.require_time()?;

        for (hash, sidecar) in round.iter().zip(store.get_signatures(round)) {
            if let Some(sidecar) = sidecar.map_err(HeadError::internal)? {
                sign_utils::store_raw_parcel_signature(hash, &sidecar)
                    .map_err(HeadError::internal)?;
            }
        }
    }

    Ok(())
}

/// Mirror `trees` and everything below them that the audit reads, one level of them all at a time:
/// the tree objects always, the file blobs only when `include_file_blobs` (see [`materialize`]).
fn materialize_trees(
    store: &dyn ObjectStore,
    trees: Vec<String>,
    include_file_blobs: bool,
    mirror: &mut Mirror,
) -> HeadResult<()> {
    let mut level = trees;

    while !level.is_empty() {
        level.retain(|hash| mirror.objects.insert(hash.clone()));
        let lacking = mirror_objects(store, &level, mirror)?;
        let mut blobs = BTreeSet::new();
        let mut subtrees = BTreeSet::new();

        for hash in &level {
            let tree = match lacking.contains(hash) {
                true => None,
                false => read_mirrored(store, hash, object_utils::load_tree)
                    .map_err(HeadError::internal)?,
            };
            let Some(tree) = tree else {
                mirror.objects.remove(hash);
                continue;
            };
            let tree = tree.map_err(HeadError::internal)?;

            if include_file_blobs {
                blobs.extend(tree.get_files().map(|(_, file)| file.hash.clone()));
            }
            for (_, subtree) in tree.get_subtrees() {
                if !mirror.objects.contains(&subtree.hash) {
                    subtrees.insert(subtree.hash.clone());
                }
            }
        }

        mirror_blobs(store, blobs, mirror)?;
        level = subtrees.into_iter().collect();
    }

    Ok(())
}

/// Mirror the file blobs `blobs` and read each.
fn mirror_blobs(
    store: &dyn ObjectStore,
    mut blobs: BTreeSet<String>,
    mirror: &mut Mirror,
) -> HeadResult<()> {
    blobs.retain(|hash| !mirror.objects.contains(hash));
    let lacking = mirror_objects(store, &blobs, mirror)?;

    for hash in blobs {
        if lacking.contains(&hash) {
            continue;
        }

        // Read through the read cache, where the audit's own read of the record finds it.
        if let Some(read) = read_mirrored(store, &hash, file_utils::retrieve_object_by_hash_shared)
            .map_err(HeadError::internal)?
        {
            read.map_err(HeadError::internal)?;
            mirror.objects.insert(hash);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A killed earlier runtime with this one's process id (a restarted Lambda runtime keeps its
    /// temp folder and often its id) can leave its scratch at the very name the next one draws.
    /// The new scratch steps past it and starts empty, rather than adopting objects mirrored for
    /// another invocation, and the litter is left alone.
    #[test]
    fn a_dead_runtime_s_scratch_at_the_next_name_is_not_adopted() {
        // A counter of the test's own, far from the shared one: other tests drawing from that would
        // move the next name past the litter, or hold a live scratch where the litter goes.
        let next = 1 << 40;
        let counter = AtomicU64::new(next);
        let litter: Vec<_> = (next..next + 8)
            .map(|n| {
                std::env::temp_dir().join(format!("forklift-head-{}-{}", std::process::id(), n))
            })
            .collect();
        for folder in &litter {
            std::fs::create_dir(folder).unwrap();
            std::fs::write(folder.join("left.txt"), b"litter").unwrap();
        }

        let scratch = Scratch::new_numbered(&counter);
        let error = scratch.as_ref().err().cloned();
        let adopted =
            scratch.as_ref().is_ok_and(|scratch| scratch.root().join("left.txt").exists());
        let intact = litter
            .iter()
            .all(|folder| std::fs::read(folder.join("left.txt")).is_ok_and(|c| c == b"litter"));
        let fresh_name = scratch
            .as_ref()
            .is_ok_and(|scratch| !litter.iter().any(|folder| folder == scratch.root()));
        drop(scratch);
        for folder in &litter {
            let _ = file_utils::remove_dir_all(folder);
        }

        assert_eq!(error, None, "litter must not fail the scratch");
        assert!(!adopted, "a dead runtime's scratch was adopted");
        assert!(fresh_name, "the scratch must be made at a name no litter holds");
        assert!(intact, "litter is left as it was");
    }
}
