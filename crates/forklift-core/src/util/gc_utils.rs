//! Garbage collection of unreferenced objects (DESIGN.html §4.5).
//!
//! A failed or abandoned lift leaves verified objects with no ref pointing at them.
//! The collector marks everything reachable from the GC roots — every pallet head, trust pin
//! and head a haul not yet merged proposes, plus every bay's base, parked parcels, in-progress consolidation or cherry-pick
//! and staged inventory, when those local states exist — and sweeps the rest, with an mtime grace
//! period protecting the objects of in-flight lifts. An applied redaction's object is the one
//! exception: it is swept unless a deletion census root names it, whatever else reaches it
//! ([`redaction_deleter`]).
//!
//! The mark walk is presence-tolerant: a store can legitimately hold only some of a
//! parcel's paths — an out-of-scope subtree is sealed by a hash the signed parcel commits
//! but may never have been fetched — so the walk marks an absent subtree's hash live and
//! skips the descent it cannot make, rather than erroring. This is a tolerance, not a new
//! collection policy: an object still reachable from a head is live and kept, always,
//! including one a bay merely narrowed its checkout scope away from (that object is
//! still reachable history). Freeing objects that a store narrowed away but that remain
//! reachable is a separate, deliberate, destructive operation — never something this
//! reachability sweep does.

use crate::util::{
    audit_utils, bay_utils, file_utils, lock_utils, object_utils, pack_utils, redaction_deleter,
};
use std::collections::{HashSet, VecDeque};
use std::time::SystemTime;
// Test-only: `collect_live_set`'s own pallet-head root gathering moved into the shared
// `recovery_utils::gc_root_sources`, so this module's non-test code no
// longer calls `pallet_utils` directly — only its own test fixtures still build pallet refs by
// hand.
#[cfg(test)]
use crate::util::pallet_utils;

/// What a collection did.
pub struct GcStats {
    /// Objects examined.
    pub scanned: usize,

    /// Unreferenced objects deleted (their signature sidecars ride along).
    pub deleted: usize,

    /// Unreferenced objects kept because they are younger than the grace period
    /// (an in-flight lift may still be uploading their reachers).
    pub kept_recent: usize,

    /// Unreferenced objects kept because a pack's delta stands on them: deleting one would leave
    /// that delta unreadable, even if nothing reaches it. The collection after a full repack deletes
    /// them.
    pub kept_for_deltas: usize,
}

/// Collect the garbage of the active warehouse: delete every object no GC root
/// reaches, unless it was modified within the last `grace_seconds`.
///
/// # Arguments
/// * `grace_seconds` - The grace period; unreferenced objects younger than this stay.
///
/// # Returns
/// * `Ok(GcStats)` - What happened.
/// * `Err(String)` - If another forklift process is using the store, the live set could
///                   not be computed (nothing is deleted then), a deletion failed, or a pack
///                   could not be read to say which deltas stand on what the sweep would delete.
pub fn collect_garbage(grace_seconds: u64) -> Result<GcStats, String> {
    // Exclusive store access from before the live set is computed until the sweep ends
    // (FORK-150): the grace period protects only objects *written* recently, and a writer that
    // deduplicates against an old unreachable loose object writes nothing, so without this a
    // concurrent writer could publish a reference to an object the sweep then deletes. Never
    // waits; refused while any writer or server holds the store.
    let _store_access = lock_utils::StoreAccessLock::try_exclusive()?;

    let live = collect_live_set()?;

    let objects_root = file_utils::get_path_objects_root();
    let now = SystemTime::now();

    let mut stats = GcStats { scanned: 0, deleted: 0, kept_recent: 0, kept_for_deltas: 0 };

    // Read at the first object the sweep would delete: most collections delete nothing.
    let mut delta_bases: Option<pack_utils::PackedDeltaBases> = None;

    let folders = std::fs::read_dir(&objects_root).map_err(|e| {
        format!("Error while reading the objects folder {}: {}", objects_root.display(), e)
    })?;

    for folder in folders {
        let folder = folder.map_err(|e| {
            format!("Error while listing the objects folder {}: {}", objects_root.display(), e)
        })?;

        if !folder.path().is_dir() {
            continue;
        }

        let prefix = folder.file_name().to_string_lossy().to_string();

        // The pack folder holds packed objects, not loose ones; it is not a hash fan-out
        // folder, so skip it — its `.pack`/`.idx` files are not garbage. (Collecting inside
        // packs is a repack concern, not this loose sweep.)
        if !file_utils::is_fan_out_folder_name(&prefix) {
            continue;
        }

        let files = std::fs::read_dir(folder.path()).map_err(|e| {
            format!("Error while reading the objects folder {}: {}", folder.path().display(), e)
        })?;

        for file in files {
            let file = file.map_err(|e| {
                format!("Error while listing the objects folder {}: {}", folder.path().display(), e)
            })?;
            let listed = file.file_name().to_string_lossy().to_string();

            // Sidecars are swept with their object, never on their own.
            if listed.ends_with(".sig") {
                continue;
            }

            // The live set holds lowercase hashes, so an entry spelled otherwise is judged under
            // the spelling that reaches it, or not at all: on a case-insensitive file system
            // `AB/…` is a live object that reads open, and its listed name would mark it garbage.
            let Some((prefix, name)) = file_utils::canonical_loose_entry(&folder.path(), &listed)
            else {
                continue;
            };

            stats.scanned += 1;

            let hash = format!("{}{}", prefix, name);

            if live.contains(&hash) {
                continue;
            }

            let age_is_protected = file
                .metadata()
                .ok()
                .and_then(|meta| meta.modified().ok())
                .and_then(|modified| now.duration_since(modified).ok())
                .map(|age| age.as_secs() < grace_seconds)
                // An unreadable mtime protects the object: never delete on doubt.
                .unwrap_or(true);

            if age_is_protected {
                stats.kept_recent += 1;
                continue;
            }

            let bases = match &mut delta_bases {
                Some(bases) => bases,
                unread => unread.insert(
                    pack_utils::packed_delta_bases()
                        .map_err(|error| error.refusal("gc", "nothing more was deleted"))?,
                ),
            };

            if bases.contains(&hash) {
                stats.kept_for_deltas += 1;
                continue;
            }

            file_utils::remove_file(file.path())
                .map_err(|e| format!("Error while deleting object {}: {}", hash, e))?;

            let sidecar = file.path().with_file_name(format!("{}.sig", name));

            if sidecar.exists() {
                file_utils::remove_file(&sidecar)
                    .map_err(|e| format!("Error while deleting the sidecar of {}: {}", hash, e))?;
            }

            stats.deleted += 1;
        }
    }

    // Under the same hold and against the same live set, drop what the unavailable record lists
    // that is present again, or that nothing names any more when the walk was whole
    // (`unavailable::prune_against`): a served root has no client to do it. Its error is ignored: the
    // record then only stays larger than it needs to be, and must not fail the sweep that landed.
    let _ = crate::util::unavailable::prune_against(&_store_access, &live);

    Ok(stats)
}

/// Compute the live set: every parcel, tree and blob reachable from the GC roots.
/// Shared with `pack_utils::compact` (a repack keeps exactly the live set).
///
/// The walk is presence-tolerant: a subtree (or blob) can be absent — sealed by a hash a signed
/// parcel commits, but never fetched into this warehouse (a store can hold only the paths a
/// workspace materializes) — and the walk marks its hash live, skips the descent it cannot make,
/// and finishes (see the mark loop below). This keeps `gc`/repack working on a store that holds
/// only some of its paths. It changes nothing about *what* is collected: an object still
/// reachable from a head is live and kept, always. In particular, an object a bay narrowed its
/// scope away from is still ordinary reachable history — reachable from a pallet head, therefore
/// live, therefore never freed here. Reclaiming disk for narrowed-away content is a separate,
/// deliberate, destructive operation; it is never something this reachability sweep does.
///
/// **The office chain is the one root set that must be *loadable*, not merely tolerated-if-
/// absent.** The tolerance above is about descending into an already-collected root's tree/blob
/// closure — an ordinary pallet head that is absent is simply skipped by the reachability walk
/// below it ([`collect_reachable_for_sweep`] treats an absent head as a gap, contributing nothing;
/// only a head an unreadable pack index might hold is an error, FORK-193). Computing the *root set
/// itself* is different: every revoked key's `distrust_boundary` pin can only be found by reading
/// the office pallet's own head parcel, tracked-keys tree and key-record blobs
/// (`office_utils::collect_trust_pin_roots`), and this call passes it
/// `TrustPinReadPolicy::FailClosed` — an unreadable office record aborts `collect_live_set`
/// outright rather than silently returning a pin list gc cannot prove complete, because
/// under-counting here means sweeping a hash a signed revocation still names. `forklift heal`'s own
/// root collection (`recovery_utils::collect_walk_roots`) needs the opposite call for the same read
/// — see that function's own doc comment for why a sweep and a non-deleting recovery walk are
/// allowed to differ here the way they already differ on an unreadable bay
/// (`bay_utils::BayReadPolicy`).
///
/// An applied redaction's object no deletion census root names is not live
/// ([`redaction_deleter::unheld_applied`]), and a recipe of one is not descended for its chunks: the
/// collection and a repack then delete it like garbage, and every chunk only it named.
pub(crate) fn collect_live_set() -> Result<LiveSet, String> {
    let walk = walk_live_set(&redaction_deleter::unheld_applied()?)?;
    // A parcel gap the sealed record holds can come back by a refill, which pushes its tree's
    // absences down into that record, so it bounds what the walk saw as an absent tree does. A
    // record that cannot be read is judged to hold every gap: the walk is then not whole, and
    // nothing here fails over it.
    let whole = !walk.met_absent_tree
        && (walk.parcel_gaps.is_empty()
            || crate::util::sealed_utils::read_sealed()
                .map(|sealed| walk.parcel_gaps.iter().all(|gap| !sealed.contains(gap)))
                .unwrap_or(false));

    Ok(LiveSet { hashes: walk.live, whole })
}

/// What [`collect_live_set`] marked live, and whether its walk saw the whole closure its roots
/// name.
#[derive(Debug)]
pub(crate) struct LiveSet {
    /// Every hash marked live.
    pub(crate) hashes: HashSet<String>,
    /// False once the walk met an absent tree, below which it cannot tell what is named, or an
    /// absent parcel the sealed record holds, which a refill can bring back with its tree: a hash
    /// missing from `hashes` is unreachable only when this is true. Any other absent parcel, as a
    /// trust boundary may name, leaves it true: nothing refills it, and what its tree names comes
    /// back only by fetching that parcel.
    pub(crate) whole: bool,
}

impl LiveSet {
    /// Whether `hash` was marked live.
    pub(crate) fn contains(&self, hash: &str) -> bool {
        self.hashes.contains(hash)
    }
}

/// [`collect_live_set`], with `excluded` (the unheld applied redactions) given. An excluded hash a
/// tree entry or a staged shard names is not marked, nor descended; one a live recipe names as a
/// chunk stays live,
/// since a redaction's ban never extends to the chunks of another file.
pub(crate) fn collect_live_set_excluding(
    excluded: &HashSet<String>,
) -> Result<HashSet<String>, String> {
    Ok(walk_live_set(excluded)?.live)
}

/// What [`walk_live_set`] found.
struct LiveWalk {
    /// Every hash marked live.
    live: HashSet<String>,
    /// Whether it met an absent tree.
    met_absent_tree: bool,
    /// The absent parcels a root or an ancestor named.
    parcel_gaps: Vec<String>,
}

/// The walk behind [`collect_live_set`] and [`collect_live_set_excluding`].
fn walk_live_set(excluded: &HashSet<String>) -> Result<LiveWalk, String> {
    // Pallet heads (both namespaces), haul heads, tombstone heads, the git mirror's roots, bay-scoped
    // parcel roots, trust-pin roots and staged shard leaves: the sources this function shares, hash
    // for hash, with `recovery_utils::collect_walk_roots` through `recovery_utils::gc_root_sources`
    // (see that function's doc comment, and `collect_walk_roots`' for the superset invariant this
    // list must stay a subset of). Read `FailClosed`, they also hold the held heads the copies of
    // user refs whose file is gone name, which heal's walk, reading `Tolerate`, does not: that
    // invariant's one exception. GC does
    // not need the pin/ordinary distinction `collect_walk_roots` cares about (an absent root, pin
    // or ordinary, is just a gap to `collect_reachable_for_sweep` below — see this
    // function's own doc comment), so both lists are flattened into one plain `roots` bag.
    //
    // `FailClosed` for both policies, unconditionally — this feeds a sweep that deletes objects,
    // so an incompletely known live set must abort rather than under-count. See
    // `bay_utils::BayReadPolicy`'s and `office_utils::TrustPinReadPolicy`'s own doc comments for
    // the full reasoning, and why `forklift heal`'s own call site is allowed to differ.
    let bay_dirs = bay_utils::all_bay_state_dirs()?;
    let sources = crate::util::recovery_utils::gc_root_sources(
        &bay_dirs,
        bay_utils::BayReadPolicy::FailClosed,
        crate::util::office_utils::TrustPinReadPolicy::FailClosed,
        crate::util::recovery_utils::NotedIn::Other,
    )?;

    // The parcel walk `collect_reachable_for_sweep` runs, keeping its gaps.
    let (parcels, parcel_gaps) = audit_utils::collect_reachable_noting_gaps(
        &sources.heads(),
        file_utils::is_present_for_sweep,
    )?;
    let mut met_absent_tree = false;

    let mut live: HashSet<String> = HashSet::new();
    let mut tree_queue: VecDeque<String> = VecDeque::new();

    // Staged inventory leaves (FORK-156): loaded-but-unstacked content is referenced by its
    // bay's inventory shard and by nothing else, so without this a repack drops it at once (no
    // grace on packed objects) and a loose sweep drops it once the grace period passes, while
    // `stocktake` still shows the file staged and the next `stack` refuses over the lost object.
    // Same leaf treatment as a tree's file entry below: the hash is marked live unread, and a
    // chunked entry's recipe is descended for its chunks.
    // Only a newly inserted recipe is descended, so one recipe staged in many bays is read once.
    // An excluded hash is not marked, nor descended, as for a tree entry.
    for (hash, item_type) in &sources.shard_leaves {
        if excluded.contains(hash) {
            continue;
        }
        if live.insert(hash.clone()) && item_type.is_chunked() {
            mark_recipe_chunks_live(hash, &mut live)?;
        }
    }

    for parcel_hash in &parcels {
        live.insert(parcel_hash.clone());
        tree_queue.push_back(object_utils::load_parcel(parcel_hash)?.tree_hash);
    }

    while let Some(tree_hash) = tree_queue.pop_front() {
        if !live.insert(tree_hash.clone()) {
            continue;
        }

        // Presence-tolerant descent. A subtree object can be legitimately absent — sealed by a
        // hash committed in a signed parcel's spine tree, but never fetched into this warehouse.
        // Its hash was inserted into `live` on the line above, *before* this check, so the seal
        // is never collected; we simply cannot descend into bytes we do not hold. The tolerance
        // is presence-based only: gc cannot tell a deliberately-unfetched object apart from one
        // whose file was lost — both are absent — and does not try to. `audit` is what re-proves
        // integrity (it re-hashes the trees it holds and flags an object that should be present
        // but is not); gc's job is to free provably-unreachable garbage without ever touching a
        // live hash, and it stays correct whichever kind of absence this is.
        //
        // The store invariant that makes skipping the descent safe: an object present beneath an
        // absent subtree is reached by another, present path from a root, or by none. A fetch
        // never stores a child without its parent tree; `evict` frees trees while keeping objects
        // beneath them, but only the objects a present path from a root reaches (a checkout's
        // base, a meta pallet, staged work), which this walk marks along that path. So this marks
        // the boundary hash live and stops, and what it does not reach below the boundary is
        // nothing a root needs. Durable-before-destructive holds: the sealed boundary hash stays
        // live. A present-but-corrupt object is the other case: it *is* present, so the load
        // below runs and fails, and `collect_garbage` deletes nothing on that error (safe, loud).
        // An object only an unreadable pack index might hold is that case too, not absence: its
        // bytes may still be on disk with its children elsewhere, so the invariant does not cover
        // it, and `is_present_for_sweep` fails the walk on it instead of answering absent
        // (FORK-193). This is the same presence rule `collect_reachable_for_sweep` applies to
        // parcels above, extended one level down to the tree closure.
        //
        // This invariant is steady-state, not instantaneous: an in-flight or interrupted fetch
        // can transiently violate it, since objects can arrive out of order and a child (a blob)
        // can land before its parent tree. That leaves a *present* orphan this walk never marks
        // live — but `collect_garbage`'s mtime grace period is what makes that safe: a young
        // orphan is kept while the fetch might still resume and complete it, and only one
        // abandoned past the grace period ages into legitimate, re-fetchable garbage.
        if !file_utils::is_present_for_sweep(&tree_hash)? {
            met_absent_tree = true;
            continue;
        }

        let tree = object_utils::load_tree(&tree_hash)?;

        for (_, file) in tree.get_files() {
            if excluded.contains(&file.hash) {
                continue;
            }

            // A blob reference gets the same treatment for free: its hash is recorded live here
            // and its bytes are never loaded by this walk, so an absent (sealed-but-unfetched)
            // blob is tolerated with no check at all — marked, and skipped by never being read.
            live.insert(file.hash.clone());

            // A chunked file's hash names a recipe; its chunks are reachable **only** through the
            // recipe (they are never referenced by a tree directly), so a walk that stopped at the
            // recipe hash would leave every chunk unmarked — and a later loose-object sweep would
            // collect them all, silently making the file unmaterializable (the B1 data-loss bug).
            // The `*Chunked` tree entry type is what lets this walk decide to descend here with no
            // speculative load on a plain entry: dispatch on the type, then mark the chunks live.
            if file.item_type.is_chunked() {
                mark_recipe_chunks_live(&file.hash, &mut live)?;
            }
        }

        for (_, subtree) in tree.get_subtrees() {
            tree_queue.push_back(subtree.hash.clone());
        }
    }

    Ok(LiveWalk { live, met_absent_tree, parcel_gaps })
}

/// Mark every chunk of a chunked file's recipe live, presence-tolerantly.
///
/// The recipe hash itself is already marked live by the caller; this descends it to reach the
/// chunk hashes. Tolerance mirrors the subtree descent exactly, one level deeper: an **absent**
/// recipe (out of scope in a sparse warehouse, never fetched, or evicted from a cache — and by the
/// store invariant a chunk still present is reached through another, present recipe) is skipped,
/// since we cannot descend bytes we do not hold, and its
/// already-live hash is never collected. A **present** recipe is loaded (which re-hashes it on the
/// content-addressed read, so a corrupt one fails here and `collect_garbage` then deletes nothing
/// — safe and loud) and each chunk hash is marked live, tolerating an absent chunk with no read.
/// A recipe only an unreadable pack index might hold is an error, never absent
/// ([`file_utils::is_present_for_sweep`]).
///
/// # Arguments
/// * `recipe_hash` - The hash of the recipe (a chunked file's tree-entry hash).
/// * `live`        - The live set to mark chunk hashes into.
///
/// # Returns
/// * `Ok(())`      - The chunks were marked (or the recipe was absent and tolerated).
/// * `Err(String)` - If a present recipe could not be loaded (corrupt/unreadable), or the
///                   recipe may be present but cannot be read.
fn mark_recipe_chunks_live(recipe_hash: &str, live: &mut HashSet<String>) -> Result<(), String> {
    if !file_utils::is_present_for_sweep(recipe_hash)? {
        return Ok(());
    }

    let recipe = object_utils::load_recipe(recipe_hash)?;

    for chunk in &recipe.chunks {
        live.insert(chunk.hash.clone());
    }

    Ok(())
}

/// Every parcel reachable from `heads` (the heads included) that this store holds, for a sweep
/// that deletes what the walk does not reach (`gc`, `compact --all`, scope prune).
///
/// A head or ancestor that is absent contributes nothing: a trust boundary may name heads this
/// warehouse never had (enrollment includes the remote's heads). A parcel only an unreadable
/// pack index might hold is not absent: its tree may be present, so the walk fails rather than
/// leave that tree unmarked ([`file_utils::is_present_for_sweep`], FORK-193).
///
/// # Returns
/// * `Ok(HashSet<String>)` - The reachable parcels this store holds.
/// * `Err(String)`         - A present parcel could not be read, or a parcel may be present but
///                           cannot be read.
pub(crate) fn collect_reachable_for_sweep(heads: &[String]) -> Result<HashSet<String>, String> {
    let (reachable, _gaps) =
        audit_utils::collect_reachable_noting_gaps(heads, file_utils::is_present_for_sweep)?;

    Ok(reachable)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::builder::object::loose_object_builder::LooseObjectBuilder;
    use crate::enums::dir_entry_type::DirEntryType;
    use crate::globals::StorageRootScope;
    use crate::model::blob::Blob;
    use crate::model::parcel::Parcel;
    use crate::model::tree_item::TreeItem;
    use crate::util::pack_utils::tests::{
        Unreadable, for_each_unreadable, pack_alone, pack_as_unreadable, refusal_problem,
    };
    use std::path::{Path, PathBuf};

    /// A fresh warehouse root for one test, entered as the active storage-root scope for its
    /// lifetime. Each test gets its own directory (and its own thread, `cargo test`'s default),
    /// so parallel tests never see each other's objects.
    struct Scratch {
        _scope: StorageRootScope,
        root: PathBuf,
    }

    impl Scratch {
        fn new(name: &str) -> Scratch {
            Scratch::new_in(&std::env::temp_dir(), name)
        }

        /// [`Scratch::new`] under `base`.
        fn new_in(base: &Path, name: &str) -> Scratch {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

            let root =
                base.join(format!("forklift-gc-test-{}-{}-{}", name, std::process::id(), id));
            let _ = file_utils::remove_dir_all(&root);
            std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
            let scope = StorageRootScope::enter(&root);
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Full,
            );
            crate::util::pallet_utils::create_position_if_not_exists().unwrap();

            Scratch { _scope: scope, root }
        }
    }

    fn read_fresh(hash: &str) -> Result<Vec<u8>, String> {
        pack_utils::forget_warehouse();
        file_utils::retrieve_object_by_hash_uncached(hash)
    }

    /// An unreachable loose object a live packed delta stands on stays, so the delta still reads,
    /// while other garbage goes. A full repack re-encodes the delta, and the next collection
    /// deletes the object.
    ///
    /// Revert: delete it like any other garbage → the live delta no longer reads; keep every
    /// object once a pack holds a delta → the other garbage stays.
    #[test]
    fn gc_keeps_an_unreachable_base_of_a_packed_delta_until_a_repack_re_encodes_it() {
        let _scratch = Scratch::new("delta-base");
        let lines: String = (0..200)
            .map(|line| format!("{}\n", blake3::hash(format!("line {}", line).as_bytes()).to_hex()))
            .collect();
        let blob = |tail: &str| {
            LooseObjectBuilder::build_blob(&Blob {
                content: format!("{}{}\n", lines, tail).into_bytes(),
            })
        };
        let (mut base, mut other, live) = (blob("base"), blob("other"), blob("live"));
        base.store().unwrap();
        other.store().unwrap();

        let mut ingest = pack_utils::StoreIngest::new().unwrap();
        let stored = ingest
            .store_with_base(
                &live,
                Some(pack_utils::IngestBase { hash: &base.hash, bytes: &base.content, depth: 0 }),
            )
            .unwrap();
        assert!(matches!(stored, pack_utils::IngestStored::Delta { .. }), "the fixture's shape");
        ingest.finish().unwrap();

        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        tree.add_child(TreeItem::new("f".to_string(), live.hash.clone(), DirEntryType::Normal));
        let mut tree = LooseObjectBuilder::build_tree(&tree);
        tree.store().unwrap();
        let mut parcel = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("p".to_string()),
        });
        parcel.store().unwrap();
        crate::util::pallet_utils::update_pallet_head(
            "main",
            None,
            &parcel.hash,
            &crate::util::pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let stats = collect_garbage(0).unwrap();
        assert_eq!((stats.deleted, stats.kept_for_deltas), (1, 1));
        assert!(
            read_fresh(&live.hash).unwrap() == live.content,
            "the live delta reads back as written"
        );
        assert!(read_fresh(&base.hash).is_ok(), "its base stays");
        assert!(read_fresh(&other.hash).is_err(), "other garbage goes");

        pack_utils::compact(true, false, false, &crate::util::progress_utils::Progress::NONE)
            .unwrap();
        let stats = collect_garbage(0).unwrap();
        assert_eq!((stats.deleted, stats.kept_for_deltas), (1, 0));
        assert!(read_fresh(&base.hash).is_err(), "the base goes once nothing stands on it");
        assert!(
            read_fresh(&live.hash).unwrap() == live.content,
            "the re-encoded delta needs no base"
        );
    }

    /// A pack that cannot be read refuses a sweep that would delete something, and deletes nothing.
    ///
    /// Revert: pass over a pack whose index fails → CorruptBucket deletes the garbage; pass over a
    /// pack the registry could not load → the other kinds do.
    #[test]
    fn gc_refuses_to_delete_past_an_unreadable_pack() {
        for_each_unreadable(|how| {
            let _scratch = Scratch::new("delta-unreadable");
            let mut stray =
                LooseObjectBuilder::build_blob(&Blob { content: b"packed and damaged\n".to_vec() });
            stray.store().unwrap();
            pack_as_unreadable(&stray.hash, how);
            let mut garbage = LooseObjectBuilder::build_blob(&Blob {
                content: b"loose and unreachable\n".to_vec(),
            });
            garbage.store().unwrap();

            let Err(error) = collect_garbage(0) else {
                return Some(format!("{:?}: a pack that cannot be read refuses", how));
            };
            if let Some(problem) = refusal_problem(how, &error) {
                return Some(problem);
            }
            (!loose_path(&garbage.hash).exists())
                .then(|| format!("{:?}: the garbage must stay", how))
        });
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = file_utils::remove_dir_all(&self.root);
        }
    }

    /// The path of user pallet `name`'s ref's copy.
    fn user_copy(name: &str) -> PathBuf {
        pallet_utils::copy_durable_path(pallet_utils::PalletNamespace::User, name)
            .as_path()
            .to_path_buf()
    }

    /// `main` at a parcel stacked on another, each over its own tree and blob, plus a loose blob
    /// nothing names. Returns (the lower parcel, the upper parcel's closure, the garbage).
    fn two_stacked_parcels() -> (String, Vec<String>, String) {
        let lower = store_root_parcel(&store_tree(&[(
            "a.txt",
            &store_blob("lower\n"),
            DirEntryType::Normal,
        )]));
        let blob = store_blob("only the upper parcel names me\n");
        let tree = store_tree(&[("b.txt", &blob, DirEntryType::Normal)]);
        let mut upper = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree.clone(),
            parents: vec![lower.clone()],
            actions: Vec::new(),
            description: Some("upper".to_string()),
        });
        upper.store().unwrap();
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            Some(&lower),
            &upper.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(user_copy("main")).unwrap(),
            format!("{}\n", upper.hash),
            "the write kept the copy"
        );
        (lower, vec![upper.hash, tree, blob], store_blob("garbage\n"))
    }

    /// gc keeps what a user ref's copy names exactly where heal would rebuild the pallet from the
    /// copy: where nothing stands at the ref's path (the copy an orphan). A folder there (which
    /// reads as an unborn pallet, and heal never rebuilds beside) roots nothing, nor does a ref
    /// at the parcel below (the copy a Forward write left ahead when it crashed before the ref
    /// landed, which heal sets back to the ref). Each row's garbage goes, so gc ran.
    ///
    /// Revert: drop the copy heads from the roots → the lost row frees the upper parcel; root a
    /// copy whatever its ref reads → the ahead row keeps it; root a copy wherever its ref reads no
    /// head → the folder row keeps it.
    #[test]
    fn gc_keeps_what_a_user_refs_copy_names_only_where_its_ref_file_is_gone() {
        type Stand = fn(&Path, &str);
        let rows: [(&str, Stand, bool); 3] = [
            ("ref lost", |ref_path, _| file_utils::remove_file(ref_path).unwrap(), true),
            (
                "folder at the ref",
                |ref_path, _| {
                    file_utils::remove_file(ref_path).unwrap();
                    std::fs::create_dir(ref_path).unwrap();
                },
                false,
            ),
            (
                "copy ahead of its ref",
                |ref_path, lower| std::fs::write(ref_path, format!("{}\n", lower)).unwrap(),
                false,
            ),
        ];

        let mut failures = Vec::new();
        for (row, stand, kept) in rows {
            let _scratch = Scratch::new("gc-copy-heads");
            let (lower, upper, garbage) = two_stacked_parcels();
            stand(
                &pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, "main"),
                &lower,
            );

            match collect_garbage(0) {
                Err(error) => failures.push(format!("{}: gc refused: {}", row, error)),
                Ok(_) => {
                    let present: Vec<_> =
                        upper.iter().filter(|hash| loose_path(hash).exists()).collect();
                    let as_expected = match kept {
                        true => present.len() == upper.len(),
                        false => present.is_empty(),
                    };
                    if !as_expected || loose_path(&garbage).exists() {
                        failures.push(format!(
                            "{}: of the copy's closure {:?} is present (kept expected: {}), garbage kept: {}",
                            row, present, kept, loose_path(&garbage).exists()
                        ));
                    }
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    /// What may hide a copy refuses gc, which then deletes nothing: an unreadable copy folder, a
    /// link at it or in it, a folder in it whose entries cannot be judged, a copy that cannot be
    /// read, and a copy whose own ref path cannot be read because another pallet's ref file stands
    /// on the way to it. Unix only (links, modes, and the error a file on the way gives), and
    /// skipped as root, which reads through modes.
    ///
    /// Revert: pass over the walk's findings → the folder, link and unsearchable rows collect the
    /// garbage; skip an entry that cannot be judged → the unsearchable row does; read an
    /// unreadable copy as absent → the copy row does; skip a copy whose ref path does not read →
    /// the beneath row does.
    #[cfg(unix)]
    #[test]
    fn gc_refuses_and_deletes_nothing_where_a_copy_may_be_hidden() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let opening = "The copies of the pallets' refs could not all be read, so what they name cannot be kept: ";
        let folder_step = "Put a folder where the link stands, moving the link aside (with what it points to copied into \
            the folder, if it belongs to this warehouse), then run the command again.";
        let readable_step = "Make it readable, then run the command again.";
        let mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
        };

        let mut failures = Vec::new();
        let rows = [
            "unreadable folder",
            "link at the folder",
            "link in the folder",
            "unsearchable folder in it",
            "unreadable copy",
            "copy beneath a ref file",
        ];
        for row in rows {
            let base = std::env::temp_dir().canonicalize().unwrap();
            let scratch = Scratch::new_in(&base, "gc-copy-faults");
            let (_, _, garbage) = two_stacked_parcels();
            let folder =
                crate::globals::forklift_root().join(pallet_utils::FOLDER_NAME_PALLETS_COPY_ROOT);
            let outside = scratch.root.join("outside");
            std::fs::create_dir_all(&outside).unwrap();

            let expected = match row {
                "unreadable folder" => {
                    mode(&folder, 0o000);
                    format!(
                        "{}\"{}\" could not be read: Permission denied (os error 13). {}",
                        opening,
                        folder.to_string_lossy(),
                        readable_step
                    )
                }
                "link at the folder" => {
                    file_utils::rename(&folder, outside.join("copies")).unwrap();
                    std::os::unix::fs::symlink(outside.join("copies"), &folder).unwrap();
                    format!(
                        "{}a link stands at \"{}\", the folder that holds them, and no copy is read through a link. {}",
                        opening,
                        folder.to_string_lossy(),
                        folder_step
                    )
                }
                "link in the folder" => {
                    let team = folder.join("team");
                    std::os::unix::fs::symlink(&outside, &team).unwrap();
                    format!(
                        "{}a link stands at \"{}\", in the folder that holds them, and no copy is read through a link. {}",
                        opening,
                        team.to_string_lossy(),
                        folder_step
                    )
                }
                "unsearchable folder in it" => {
                    // Listed, but no entry in it can be judged: its copy may be any pallet's.
                    std::fs::create_dir_all(folder.join("team")).unwrap();
                    std::fs::write(folder.join("team/x"), format!("{}\n", "ab".repeat(32)))
                        .unwrap();
                    mode(&folder.join("team"), 0o444);
                    format!(
                        "{}\"{}\" could not be read: Permission denied (os error 13). {}",
                        opening,
                        folder.join("team/x").to_string_lossy(),
                        readable_step
                    )
                }
                "copy beneath a ref file" => {
                    // A copy "a/b" beside pallet "a"'s ref file: whether its own ref is gone
                    // cannot be read, since a file stands on the way to it.
                    let head = std::fs::read_to_string(user_copy("main")).unwrap();
                    let ref_a =
                        pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, "a");
                    std::fs::write(&ref_a, &head).unwrap();
                    std::fs::create_dir_all(folder.join("a")).unwrap();
                    std::fs::write(user_copy("a/b"), &head).unwrap();
                    format!(
                        "The ref of pallet \"a/b\" could not be read, so what its copy at \"{}\" names cannot be kept: Error while \
                        reading \"{}\": Not a directory (os error 20). If pallet \"a/b\" is not wanted, move its copy out of the \
                        warehouse folder, then run the command again.",
                        user_copy("a/b").to_string_lossy(),
                        ref_a.join("b").to_string_lossy()
                    )
                }
                _ => {
                    // Only the copy of a ref whose file is gone is read.
                    file_utils::remove_file(pallet_utils::get_pallet_ref_path(
                        pallet_utils::PalletNamespace::User,
                        "main",
                    ))
                    .unwrap();
                    mode(&user_copy("main"), 0o000);
                    format!(
                        "{}Error while reading \"{}\": Permission denied (os error 13). Make the copy and the folders on the way \
                        to it readable, moving aside anything that stands where one of those folders goes, then run the command again.",
                        opening,
                        user_copy("main").to_string_lossy()
                    )
                }
            };

            let result = collect_garbage(0);
            mode(&folder, 0o755);
            if row == "unsearchable folder in it" {
                mode(&folder.join("team"), 0o755);
            }
            if row == "unreadable copy" {
                mode(&user_copy("main"), 0o644);
            }
            match result {
                Ok(_) => failures.push(format!("{}: gc ran", row)),
                Err(error) if error != expected => {
                    failures.push(format!("{}: refused with {:?}, not {:?}", row, error, expected))
                }
                Err(_) if !loose_path(&garbage).exists() => {
                    failures.push(format!("{}: the garbage was deleted", row))
                }
                Err(_) => {}
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    /// The readers that root no copy of a user ref read none, and the roots of meta history read
    /// no user ref at all. Each row's state refuses gc: a link at the copy folder, and a user ref
    /// that does not hold a parcel hash. Each leaves the roots of meta history (which reseal reads)
    /// reading as they read before it stood, and heal's tolerant read of every root source
    /// reading.
    ///
    /// Reverts: read the user copies in either → the link row refuses as gc does; read the user
    /// refs in the meta roots → the damaged ref row does.
    #[cfg(unix)]
    #[test]
    fn the_readers_that_root_no_copy_read_none() {
        use crate::util::recovery_utils;
        let mut failures = Vec::new();
        for row in ["link at the copy folder", "damaged user ref"] {
            let base = std::env::temp_dir().canonicalize().unwrap();
            let scratch = Scratch::new_in(&base, "meta-roots-no-copy");
            two_stacked_parcels();
            let before = recovery_utils::meta_root_heads().expect("the meta roots read");

            match row {
                "link at the copy folder" => {
                    let folder = crate::globals::forklift_root()
                        .join(pallet_utils::FOLDER_NAME_PALLETS_COPY_ROOT);
                    let outside = scratch.root.join("outside");
                    std::fs::create_dir_all(&outside).unwrap();
                    file_utils::rename(&folder, outside.join("copies")).unwrap();
                    std::os::unix::fs::symlink(outside.join("copies"), &folder).unwrap();
                }
                _ => std::fs::write(
                    pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, "main"),
                    "not a hash\n",
                )
                .unwrap(),
            }

            if collect_garbage(0).is_ok() {
                failures.push(format!("{}: gc ran", row));
            }
            match recovery_utils::meta_root_heads() {
                Ok(after) if after == before => {}
                Ok(after) => failures
                    .push(format!("{}: the meta roots moved: {:?}, not {:?}", row, after, before)),
                Err(error) => failures.push(format!("{}: the meta roots refused: {}", row, error)),
            }
            let tolerated = recovery_utils::gc_root_sources(
                &bay_utils::all_bay_state_dirs().unwrap(),
                bay_utils::BayReadPolicy::Tolerate,
                crate::util::office_utils::TrustPinReadPolicy::Tolerate,
                recovery_utils::NotedIn::Heal,
            );
            if let Err(error) = tolerated {
                failures.push(format!("{}: heal's read refused: {}", row, error));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    /// A copy naming a parcel the store may hold behind a pack index that does not parse refuses
    /// gc, which cannot tell that parcel absent, before anything else is judged; with no such
    /// copy, the same store collects. (gc's own guard against an unreadable pack would refuse the
    /// sweep too, once it has garbage to delete: this pins that the copy's refusal comes first.)
    ///
    /// Revert: read an unanswered presence as absent → the refusal is the unreadable pack's.
    #[test]
    fn gc_refuses_a_copy_naming_a_parcel_an_unreadable_index_may_hold() {
        let _scratch = Scratch::new("gc-copy-presence");
        let held = store_root_parcel(&store_tree(&[(
            "a.txt",
            &store_blob("held\n"),
            DirEntryType::Normal,
        )]));
        let packed = store_blob("packed behind an index that does not parse\n");
        pack_as_unreadable(&packed, Unreadable::Unparseable);
        collect_garbage(0).expect("with no copy naming an unknown parcel, gc collects");
        assert!(loose_path(&held).exists());

        let absent = "ab".repeat(32);
        let copy = user_copy("lost");
        std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
        std::fs::write(&copy, format!("{}\n", absent)).unwrap();
        let garbage = store_blob("garbage\n");

        let Err(error) = collect_garbage(0) else {
            panic!("gc returned Ok beside a copy whose head it cannot tell absent")
        };
        assert!(
            error.starts_with(&format!(
                "Object {} may be in the store but cannot be read (",
                absent
            )),
            "{}",
            error
        );
        assert!(loose_path(&garbage).exists(), "gc deleted nothing");
    }

    /// Store a blob and return its hash.
    pub(crate) fn store_blob(content: &str) -> String {
        let mut object =
            LooseObjectBuilder::build_blob(&Blob { content: content.as_bytes().to_vec() });
        object.store().unwrap();
        object.hash
    }

    /// Store a chunk object and return its hash.
    pub(crate) fn store_chunk(content: &[u8]) -> String {
        use crate::model::chunk::Chunk;
        let mut object = LooseObjectBuilder::build_chunk(&Chunk { content: content.to_vec() });
        object.store().unwrap();
        object.hash
    }

    /// Store a recipe over the given chunks (its `total_size` is the sum of the sizes, so it
    /// passes the structural check at load) and return its hash.
    pub(crate) fn store_recipe(chunks: &[(String, u64)]) -> String {
        use crate::model::recipe::{Recipe, RecipeChunk};
        let total_size = chunks.iter().map(|(_, size)| *size).sum();
        let recipe = Recipe {
            // gc never verifies `content_hash`; any valid 64-hex value is fine here.
            content_hash: "0".repeat(64),
            total_size,
            chunks: chunks
                .iter()
                .map(|(hash, size)| RecipeChunk { hash: hash.clone(), size: *size })
                .collect(),
        };
        let mut object = LooseObjectBuilder::build_recipe(&recipe);
        object.store().unwrap();
        object.hash
    }

    /// Build a one-level tree from `(name, hash, type)` entries, store it, return its hash.
    pub(crate) fn store_tree(entries: &[(&str, &str, DirEntryType)]) -> String {
        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        for (name, hash, item_type) in entries {
            tree.add_child(TreeItem::new(name.to_string(), hash.to_string(), *item_type));
        }
        let mut object = LooseObjectBuilder::build_tree(&tree);
        object.store().unwrap();
        object.hash
    }

    /// Store a parentless parcel over `tree_hash` and point `main` at it. Returns its hash.
    pub(crate) fn store_root_parcel(tree_hash: &str) -> String {
        let parcel = Parcel {
            tree_hash: tree_hash.to_string(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("base".to_string()),
        };
        let mut object = LooseObjectBuilder::build_parcel(&parcel);
        object.store().unwrap();
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
        object.hash
    }

    /// The loose-object path of `hash` (the on-disk fan-out the store uses).
    fn loose_path(hash: &str) -> PathBuf {
        let (folder, file_name) = file_utils::get_path_for_object(hash).unwrap();
        Path::new(&folder).join(file_name)
    }

    /// Delete a loose object from the store, simulating an out-of-scope object that a sparse fetch
    /// would never have downloaded. Panics if it was not there (keeps the fixture honest).
    fn delete_object(hash: &str) {
        file_utils::remove_file(loose_path(hash)).expect("the object to simulate-absent existed");
    }

    /// A warehouse whose `main` head commits an in-scope subtree (`src/api`), a sibling subtree
    /// (`src/web`) and a root file (`README.md`). Returns the object hashes, so a test can delete
    /// the out-of-scope ones and assert on the boundary. `src` is the spine that both an in-scope
    /// and the out-of-scope subtree hang off.
    struct Fixture {
        parcel: String,
        root_tree: String,
        src_tree: String,
        api_tree: String,
        api_blob: String,
        web_tree: String,
        web_blob: String,
        readme_blob: String,
    }

    fn build_fixture() -> Fixture {
        let api_blob = store_blob("api a v1\n");
        let api_tree = store_tree(&[("a.txt", &api_blob, DirEntryType::Normal)]);

        let web_blob = store_blob("web v1\n");
        let web_tree = store_tree(&[("w.txt", &web_blob, DirEntryType::Normal)]);

        let src_tree = store_tree(&[
            ("api", &api_tree, DirEntryType::Tree),
            ("web", &web_tree, DirEntryType::Tree),
        ]);

        let readme_blob = store_blob("readme v1\n");
        let root_tree = store_tree(&[
            ("src", &src_tree, DirEntryType::Tree),
            ("README.md", &readme_blob, DirEntryType::Normal),
        ]);

        let parcel = store_root_parcel(&root_tree);

        Fixture { parcel, root_tree, src_tree, api_tree, api_blob, web_tree, web_blob, readme_blob }
    }

    #[test]
    fn live_set_seals_an_absent_subtree_and_never_errors() {
        let _scratch = Scratch::new("live-set-seal");
        let f = build_fixture();

        // Make the out-of-scope content unreadable, the way a sparsely-fetched store would hold it:
        // the sibling subtree object, the blob beneath it, and the out-of-scope root file's blob.
        delete_object(&f.web_tree);
        delete_object(&f.web_blob);
        delete_object(&f.readme_blob);

        // The mark walk completes rather than erroring on the absent subtree (today's code errors).
        let live = collect_live_set().expect("the live-set walk must tolerate the absent subtree");

        // Everything present and reachable is live.
        for hash in [&f.parcel, &f.root_tree, &f.src_tree, &f.api_tree, &f.api_blob] {
            assert!(live.contains(hash), "a present, reachable object must be live: {}", hash);
        }

        // The store-invariant edge: the parent spine tree (`src`) claims `src/web` by hash, but
        // the object is absent — gc *marks* that boundary hash live (the seal, so it can never be
        // collected) and *skips* the descent it cannot make.
        assert!(live.contains(&f.web_tree), "the sealed boundary subtree hash must stay live");

        // An absent blob referenced by a *present* tree (the root's out-of-scope `README.md`) is
        // marked live without ever being loaded.
        assert!(
            live.contains(&f.readme_blob),
            "an absent blob under a present tree is still marked live"
        );

        // The blob *beneath* the sealed boundary is never reached (the boundary was not descended)
        // — correct, and by the store invariant it is absent locally anyway.
        assert!(
            !live.contains(&f.web_blob),
            "nothing beneath a sealed boundary is individually marked"
        );

        // So the walk says it was not whole: a hash it left unmarked may sit below the boundary.
        // Revert: never clear `whole` at an absent tree → true here.
        assert!(!live.whole, "a walk that stopped at an absent tree is not whole");
    }

    /// A walk that met no absent tree says it was whole, though a root names an absent parcel, as
    /// a trust boundary may, unless the sealed record holds that parcel. Revert: start `whole`
    /// false, or clear it at every parcel gap → red.
    #[test]
    fn a_walk_meeting_no_absent_tree_is_whole() {
        let _scratch = Scratch::new("live-set-whole");
        let f = build_fixture();
        delete_object(&f.readme_blob);
        pallet_utils::tests::update_pallet_head_unverified(
            "gone",
            None,
            &"9".repeat(64),
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let live = collect_live_set().unwrap();
        assert!(
            live.contains(&f.web_blob) && live.whole,
            "an absent blob under a present tree leaves the walk whole"
        );

        // A gap the sealed record holds can be refilled with its tree, so it bounds the walk.
        // Revert: ignore the sealed record → still whole.
        crate::util::origin_utils::write_for_tests("http://origin.test");
        crate::util::sealed_utils::append(&[(
            crate::util::sealed_utils::SealOp::Record,
            &"9".repeat(64),
        )])
        .unwrap();
        assert!(!collect_live_set().unwrap().whole, "a refillable parcel gap is a boundary");
    }

    /// A pallet deleted in a served root keeps its history through its tombstone: gc marks the
    /// tombstone's head live though no ref reaches it, and refuses on a list it cannot read.
    ///
    /// Revert: drop the tombstone heads from `collect_live_set`'s roots → the deleted pallet's
    /// parcel is not live → red.
    #[test]
    fn a_tombstone_keeps_the_deleted_pallets_history_live() {
        let _scratch = Scratch::new("gc-tombstone");
        let blob = store_blob("deleted work\n");
        let tree = store_tree(&[("d.txt", &blob, DirEntryType::Normal)]);
        let mut parcel = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("deleted".to_string()),
        });
        parcel.store().unwrap();
        let none = pallet_utils::RefPreconditions::NONE;
        assert!(crate::util::tombstone_utils::mark_served(false).unwrap());
        pallet_utils::update_pallet_head("gone", None, &parcel.hash, &none).unwrap();
        pallet_utils::remove_pallet_head_in(
            pallet_utils::PalletNamespace::User,
            "gone",
            &parcel.hash,
            &none,
            None,
        )
        .unwrap();

        let live = collect_live_set().unwrap();
        for hash in [&parcel.hash, &tree, &blob] {
            assert!(live.contains(hash), "the tombstone's history must be live: {}", hash);
        }

        std::fs::write(crate::globals::forklift_root().join("tombstones"), b"not a record\n")
            .unwrap();
        let error = collect_live_set().unwrap_err();
        assert!(error.contains("tombstones"), "an unreadable list refuses the walk: {}", error);
    }

    /// FORK-150: gc is refused while any writer holds the store, and the unreachable loose object
    /// past its grace period survives; with no holder the same sweep deletes it. A writer in
    /// another bay is stood in for by a shared hold on a second open file.
    ///
    /// Revert: drop the store-access acquire from `collect_garbage` → the guarded sweep deletes
    /// the object → red.
    #[test]
    fn gc_refuses_while_a_writer_holds_the_store_and_keeps_the_object_it_would_delete() {
        let _scratch = Scratch::new("gc-store-access");
        let garbage = store_blob("unreachable, and found present by another bay's dedup\n");

        let writer =
            lock_utils::StoreAccessLock::shared(|| panic!("nothing holds the store exclusively"))
                .expect("hold the store shared, as a writer in another bay does");
        let error = match collect_garbage(0) {
            Ok(_) => panic!("gc must refuse beside a writer"),
            Err(error) => error,
        };
        assert!(
            error.contains("using the object store"),
            "the refusal should say the store is in use: {}",
            error
        );
        assert!(
            loose_path(&garbage).exists(),
            "the refused sweep must leave the unreachable object"
        );
        drop(writer);

        let stats = collect_garbage(0).expect("gc runs once no writer holds the store");
        assert_eq!(stats.deleted, 1, "with no writer, the sweep deletes the unreachable object");
        assert!(!loose_path(&garbage).exists(), "the unreachable object is gone");
    }

    /// gc takes its candidate hashes from the names it lists, and the live set holds only
    /// lowercase hashes, so a live blob listed as `AB/…` or `ab/CDEF…` would be judged garbage by
    /// its listed name. On a case-insensitive file system reads do reach it, so it is live and
    /// readable there, and the sweep would delete it. It is judged under the lowercase spelling.
    ///
    /// Revert: the sweep hashes the listed names (skip `file_utils::canonical_loose_entry`) → the
    /// live blob is deleted → red.
    #[test]
    fn gc_never_sweeps_a_live_blob_in_a_fan_out_folder_spelled_in_uppercase() {
        gc_keeps_a_respelled_live_blob("gc-uppercase-folder", |path| {
            let folder = path.parent().unwrap();
            let upper = folder.with_file_name(folder.file_name().unwrap().to_ascii_uppercase());
            file_utils::rename(folder, &upper).unwrap();
            upper.join(path.file_name().unwrap())
        });
    }

    /// The file-name level of the same rule (see the folder test above).
    #[test]
    fn gc_never_sweeps_a_live_blob_whose_file_name_is_spelled_in_uppercase() {
        gc_keeps_a_respelled_live_blob("gc-uppercase-file", |path| {
            let upper = path.with_file_name(path.file_name().unwrap().to_ascii_uppercase());
            file_utils::rename(path, &upper).unwrap();
            upper
        });
    }

    /// Store a live blob whose fan-out folder and file name both carry letters, respell its entry
    /// with `respell`, run gc, and require the entry to survive. Where the volume folds case the
    /// blob must also still read back, which shows the entry was live, not a stranger.
    fn gc_keeps_a_respelled_live_blob(label: &str, respell: impl Fn(&Path) -> PathBuf) {
        let _scratch = Scratch::new(label);

        // A live blob whose fan-out folder has an uppercase spelling distinct from its own (two
        // letters), sharing that folder with neither its tree nor its parcel.
        let letters = |hash: &str| {
            hash[..2].bytes().all(|b| b.is_ascii_alphabetic())
                && hash[2..].bytes().any(|b| b.is_ascii_alphabetic())
        };
        let (blob, tree, parcel) = (0..)
            .find_map(|i| {
                let blob = LooseObjectBuilder::build_blob(&Blob {
                    content: format!("blob {}\n", i).into_bytes(),
                });
                if !letters(&blob.hash) {
                    return None;
                }
                let mut item = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
                item.add_child(TreeItem::new(
                    "a.txt".to_string(),
                    blob.hash.clone(),
                    DirEntryType::Normal,
                ));
                let tree = LooseObjectBuilder::build_tree(&item);
                let parcel = LooseObjectBuilder::build_parcel(&Parcel {
                    tree_hash: tree.hash.clone(),
                    parents: Vec::new(),
                    actions: Vec::new(),
                    description: Some("base".to_string()),
                });
                let apart = |other: &str| other[..2] != blob.hash[..2];
                (apart(&tree.hash) && apart(&parcel.hash)).then_some((blob, tree, parcel))
            })
            .unwrap();
        let (mut blob, mut tree, mut parcel) = (blob, tree, parcel);
        blob.store().unwrap();
        tree.store().unwrap();
        parcel.store().unwrap();
        let main = pallet_utils::get_pallet_head("main").unwrap();
        pallet_utils::update_pallet_head(
            "main",
            main.as_deref(),
            &parcel.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let moved = respell(&loose_path(&blob.hash));
        assert!(moved.exists(), "the blob sits under the respelled entry");
        let folds = loose_path(&blob.hash).exists();

        collect_garbage(0).expect("gc runs");

        assert!(
            moved.exists(),
            "gc must not sweep a live blob by its listed spelling (folds: {})",
            folds
        );
        if folds {
            assert!(
                file_utils::does_object_exist(&blob.hash).unwrap(),
                "the live blob still reads back"
            );
        }
    }

    #[test]
    fn gc_collects_garbage_and_never_touches_the_sealed_spine() {
        let _scratch = Scratch::new("gc-tolerates-absence");
        let f = build_fixture();

        // A real piece of garbage: a loose blob no ref reaches.
        let garbage = store_blob("unreferenced garbage\n");
        assert!(loose_path(&garbage).exists());

        // Simulate the sparse store: the out-of-scope objects are absent.
        delete_object(&f.web_tree);
        delete_object(&f.web_blob);
        delete_object(&f.readme_blob);

        // gc completes (no error on the absent, still-reachable subtree) and collects the garbage.
        let stats =
            collect_garbage(0).expect("gc must tolerate the absent subtree and still sweep");
        assert_eq!(stats.deleted, 1, "exactly the one unreferenced object is collected");
        assert!(!loose_path(&garbage).exists(), "the garbage object must be gone");

        // The sealed spine and every present in-scope object survive untouched.
        for hash in [&f.parcel, &f.root_tree, &f.src_tree, &f.api_tree, &f.api_blob] {
            assert!(loose_path(hash).exists(), "a live object must survive gc: {}", hash);
        }

        // gc did not resurrect the deliberately-absent objects, and the store still reads back: a
        // subsequent live-set walk (what stack/lift build on) still succeeds and the spine loads.
        assert!(!loose_path(&f.web_tree).exists(), "gc must not recreate an absent object");
        let live = collect_live_set().expect("the store is still walkable after gc");
        assert!(live.contains(&f.root_tree));
        object_utils::load_tree(&f.root_tree).expect("the root spine tree still loads after gc");
        object_utils::load_tree(&f.api_tree).expect("the in-scope subtree still loads after gc");
    }

    #[test]
    fn gc_keeps_live_chunks_and_collects_orphan_chunks() {
        // The B1 fix: a chunk-aware gc descends a live recipe and marks every chunk live, so a
        // live chunked file's chunks survive; a chunk reachable through no recipe is ordinary
        // garbage and is collected.
        let _scratch = Scratch::new("gc-chunks");

        let chunk_a = store_chunk(b"chunk a content");
        let chunk_b = store_chunk(b"chunk b content");
        let recipe = store_recipe(&[(chunk_a.clone(), 15), (chunk_b.clone(), 15)]);

        // A tree entry of the chunked type points at the recipe; a parcel commits it on `main`.
        let root_tree = store_tree(&[("big.bin", &recipe, DirEntryType::NormalChunked)]);
        let parcel = store_root_parcel(&root_tree);

        // An orphan chunk: a valid chunk object no recipe references.
        let orphan = store_chunk(b"orphan chunk no recipe reaches me");

        let stats = collect_garbage(0).expect("gc runs");

        // The orphan chunk (and nothing live) is collected.
        assert_eq!(stats.deleted, 1, "exactly the orphan chunk is collected");
        assert!(!loose_path(&orphan).exists(), "the orphan chunk must be gone");

        // Every object reachable through the recipe survives.
        for hash in [&parcel, &root_tree, &recipe, &chunk_a, &chunk_b] {
            assert!(loose_path(hash).exists(), "a live object must survive gc: {}", hash);
        }
    }

    #[test]
    fn gc_tolerates_an_absent_recipe_the_way_it_tolerates_an_absent_subtree() {
        // Presence tolerance one level deeper: an out-of-scope (sparse) recipe is absent, and by
        // the store invariant its chunks are absent too. The walk marks the recipe hash live and
        // stops, never erroring — exactly like the sealed-subtree tolerance.
        let _scratch = Scratch::new("gc-absent-recipe");

        let chunk_a = store_chunk(b"a");
        let chunk_b = store_chunk(b"bb");
        let recipe = store_recipe(&[(chunk_a.clone(), 1), (chunk_b.clone(), 2)]);
        let root_tree = store_tree(&[("big.bin", &recipe, DirEntryType::NormalChunked)]);
        let _parcel = store_root_parcel(&root_tree);

        // Simulate the sparse store: the recipe and its chunks were never fetched.
        delete_object(&recipe);
        delete_object(&chunk_a);
        delete_object(&chunk_b);

        // The walk completes (no error) and the sealed recipe hash stays live.
        let live = collect_live_set().expect("an absent recipe must be tolerated, not error");
        assert!(live.contains(&recipe), "the sealed recipe hash must stay live");
        assert!(
            !live.contains(&chunk_a),
            "nothing beneath an absent recipe is individually marked"
        );
    }

    #[test]
    fn gc_errors_and_deletes_nothing_when_a_present_object_is_corrupt() {
        // The other side of presence-based tolerance: a *present* but corrupt tree is not an
        // absence — the load fails, and gc deletes nothing (durable-before-destructive).
        let _scratch = Scratch::new("gc-corrupt-present");
        let f = build_fixture();
        let garbage = store_blob("garbage\n");

        // Corrupt a present, reachable tree object in place (wrong bytes for its hash), leaving it
        // present so `does_object_exist` still reports it — distinguishing corruption from absence.
        std::fs::write(loose_path(&f.api_tree), zstd::encode_all(&b"not a tree"[..], 0).unwrap())
            .unwrap();

        let result = collect_garbage(0);
        assert!(
            result.is_err(),
            "a present-but-corrupt object must surface as an error, not be tolerated"
        );
        assert!(
            loose_path(&garbage).exists(),
            "gc must delete nothing when the live set cannot be computed"
        );
    }

    /// (v) gc keeps what parked work holds. The blob below is reachable from **no** pallet head —
    /// only the parked-work record, which every bay shares — so a `collect_garbage(0)` whose live
    /// set left the record out deletes it: present-tense data loss, with no crash first.
    #[test]
    fn gc_keeps_an_object_referenced_only_by_a_parked_parcel() {
        let _scratch = Scratch::new("gc-bay-scoped-parked");

        // A real parcel over a real tree/blob, stored but reachable from no pallet head at all —
        // its only reference is the parked-work record.
        let blob = store_blob("only a parked parcel reaches me\n");
        let tree = store_tree(&[("f.txt", &blob, DirEntryType::Normal)]);
        let parcel = {
            let parcel = Parcel {
                tree_hash: tree.clone(),
                parents: Vec::new(),
                actions: Vec::new(),
                description: None,
            };
            let mut object = LooseObjectBuilder::build_parcel(&parcel);
            object.store().unwrap();
            object.hash
        };

        crate::util::park_utils::park_for_test(&[&parcel]);

        let stats = collect_garbage(0).expect("gc reads the parked-work record");

        assert_eq!(
            stats.deleted, 0,
            "nothing reachable only through a parked parcel may be deleted"
        );
        assert!(
            loose_path(&blob).exists(),
            "a blob referenced only by a parked parcel must survive gc"
        );
        assert!(
            loose_path(&tree).exists(),
            "a tree referenced only by a parked parcel must survive gc"
        );
        assert!(loose_path(&parcel).exists(), "a parked parcel must survive gc");
    }

    /// A damaged parked-work record, or a bay's own leftover parked file, must make
    /// `collect_garbage`/`collect_live_set` fail outright and delete nothing — never read as no
    /// parked work and reclaim garbage anyway: a parked parcel's only reference is that record.
    ///
    /// Revert: tolerate the record's error in `gc_root_sources` under `FailClosed` → gc deletes.
    #[test]
    fn gc_fails_closed_and_deletes_nothing_on_an_unreadable_parked_record() {
        let _scratch = Scratch::new("gc-bay-unreadable-parked");

        // A real piece of garbage that a skip-and-continue bug would wrongly let gc collect.
        let garbage = store_blob("would be wrongly collected if the bad bay were skipped\n");
        assert!(loose_path(&garbage).exists());

        let bay_b_dir = bay_utils::bay_state_dir("b");
        std::fs::create_dir_all(&bay_b_dir).unwrap();
        crate::util::pallet_utils::write_position_for(
            &crate::util::taint_utils::Checkout::Bay("b".to_string()),
            &crate::util::pallet_utils::BayPosition::new("main", None),
        )
        .unwrap();

        let mut damaged = std::fs::read(crate::util::park_utils::parked_path()).unwrap();
        damaged[0] ^= 1;
        let leftover = bay_b_dir.join(crate::util::park_utils::FILE_NAME_PARKED);
        for (record, bay_file) in [
            (&damaged[..], None),
            (&crate::util::park_utils::parked_bytes(&[])[..], Some(&leftover)),
        ] {
            std::fs::write(crate::util::park_utils::parked_path(), record).unwrap();
            if let Some(bay_file) = bay_file {
                std::fs::write(bay_file, b"/forklift-parked 1\n").unwrap();
            }

            assert!(
                collect_live_set().is_err(),
                "an unreadable parked record must fail the live set, not be skipped"
            );
            assert!(collect_garbage(0).is_err(), "gc must refuse rather than reclaim");
            assert!(
                loose_path(&garbage).exists(),
                "gc must delete nothing, even unrelated garbage"
            );
        }
    }

    /// Plant a staged inventory shard holding `items` (`(name, hash, type)`) in bay `bay`'s state
    /// dir, by path, the way `load` lays it out on disk. Shared with `prune_utils`' tests.
    pub(crate) fn plant_staged_shard(bay: &str, items: &[(&str, &str, DirEntryType)]) -> PathBuf {
        use crate::builder::inventory::InventoryBuilder;
        use crate::enums::inventory_item_state::InventoryItemState;
        use crate::model::inventory::{Inventory, InventoryItem};

        let mut inventory = Inventory::new();
        for (name, hash, item_type) in items {
            inventory.add_item(InventoryItem {
                metadata_change_timestamp: 0,
                content_change_timestamp: 0,
                device: 0,
                inode: 0,
                item_type: *item_type,
                user_id: 0,
                group_id: 0,
                file_size: 0,
                hash: hash.to_string(),
                file_name_length: name.len() as u64,
                state: InventoryItemState::Normal,
                name: name.to_string(),
            });
        }

        let shard_path = bay_utils::bay_state_dir(bay)
            .join(crate::globals::FOLDER_NAME_INVENTORY_ROOT)
            .join(file_utils::shard_folder_relative(""))
            .join(file_utils::FILE_NAME_INVENTORY_DATA);
        std::fs::create_dir_all(shard_path.parent().unwrap()).unwrap();
        crate::util::pallet_utils::write_position_for(
            &crate::util::taint_utils::Checkout::Bay(bay.to_string()),
            &crate::util::pallet_utils::BayPosition::new("main", None),
        )
        .unwrap();
        std::fs::write(&shard_path, InventoryBuilder::build(&inventory)).unwrap();

        shard_path
    }

    /// FORK-156: loaded-but-unstacked content is referenced by its bay's staged inventory shard
    /// and by nothing else, so a live set without the shard leaves deleted it — a blob outright,
    /// and for a chunked file both the recipe and every chunk behind it. Planted in a non-active
    /// bay so the walk has to cover every bay, not just the one gc runs from. Red if the
    /// `shard_leaves` loop in `collect_live_set` is removed (all four staged objects deleted), or
    /// if its `mark_recipe_chunks_live` call is (the two chunks deleted).
    #[test]
    fn gc_keeps_every_bays_staged_blob_recipe_and_chunks() {
        let _scratch = Scratch::new("gc-staged-shard");

        let staged_blob = store_blob("work in progress\n");
        let chunk_a = store_chunk(b"staged chunk a");
        let chunk_b = store_chunk(b"staged chunk b");
        let recipe = store_recipe(&[(chunk_a.clone(), 14), (chunk_b.clone(), 14)]);
        let garbage = store_blob("nothing stages or stacks me\n");

        plant_staged_shard(
            "b",
            &[
                ("wip.txt", &staged_blob, DirEntryType::Normal),
                ("big.bin", &recipe, DirEntryType::NormalChunked),
            ],
        );

        let stats = collect_garbage(0).expect("gc runs");

        assert_eq!(stats.deleted, 1, "exactly the unreferenced blob is collected");
        assert!(!loose_path(&garbage).exists(), "the garbage blob must be gone");
        for hash in [&staged_blob, &recipe, &chunk_a, &chunk_b] {
            assert!(loose_path(hash).exists(), "a staged object must survive gc: {}", hash);
        }
    }

    /// The staged-shard source is read fail-closed, like every other gc root source: a shard gc
    /// cannot parse may name the only copy of someone's staged work, so the sweep must refuse and
    /// delete nothing rather than skip it.
    #[test]
    fn gc_fails_closed_and_deletes_nothing_on_an_unparseable_staged_shard() {
        let _scratch = Scratch::new("gc-staged-shard-unparseable");

        let garbage = store_blob("would be wrongly collected if the bad shard were skipped\n");
        let shard = plant_staged_shard("b", &[]);
        std::fs::write(&shard, b"not an inventory shard").unwrap();

        assert!(collect_live_set().is_err(), "an unparseable staged shard must fail the live set");
        assert!(collect_garbage(0).is_err(), "gc must refuse when a staged shard cannot be read");
        assert!(loose_path(&garbage).exists(), "gc must delete nothing when the live set failed");
    }

    /// Finding 6 (round 1, PR #120): `collect_live_set` must ERROR, not silently narrow the
    /// trust-pin roots, when the office record backing every revoked key's `distrust_boundary`
    /// pin cannot be read — see this module's own doc comment (above `collect_live_set`) on why
    /// the office chain is the one root set this sweep requires to be loadable, unlike an
    /// ordinary pallet head. Fixture: a trust anchor exists (so `collect_trust_pin_roots`
    /// proceeds past the "no anchor, no roots" early return) but the office pallet ref names a
    /// parcel hash never actually stored — the same ref-advanced-before-parcel-durable crash
    /// window `forklift heal` exists to recover from (Finding 1's own fixture, on the tolerant
    /// side of this exact split).
    #[test]
    fn collect_live_set_errors_when_the_office_head_object_is_absent() {
        let _scratch = Scratch::new("gc-office-head-absent");

        crate::util::office_utils::write_trust_anchor(&crate::util::office_utils::TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: Vec::new(),
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();

        let never_stored_office_head = "f".repeat(64);
        pallet_utils::update_meta_pallet_head(
            crate::util::office_utils::OFFICE_PALLET_NAME,
            pallet_utils::get_meta_pallet_head(crate::util::office_utils::OFFICE_PALLET_NAME)
                .unwrap()
                .as_deref(),
            &never_stored_office_head,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let result = collect_live_set();
        assert!(
            result.is_err(),
            "an unreadable office record must fail collect_live_set closed, not silently narrow \
             the trust-pin roots"
        );
    }

    /// Finding 5 (round 2, PR #120): `office_utils::collect_trust_pin_roots` only ever consumes a
    /// key's own `distrust_boundary` — never a user record — so it must read the office record's
    /// **keys** subtree alone, not the full `read_office_state` (users and keys both). Before the
    /// fix, a malformed user record (bad role/identifier/enrolled_at/class — any of the strict
    /// field errors `parse_user_record` can raise) aborted `read_office_state` outright, which
    /// under `TrustPinReadPolicy::FailClosed` aborted `collect_live_set` too, even though that
    /// same record pins nothing this sweep needs at all.
    ///
    /// Fixture: one office parcel with a user record missing its required `role` field (malformed)
    /// alongside a well-formed key record naming a real `distrust_boundary` — `collect_live_set`
    /// must still succeed (and still find the distrust-boundary pin), never trip on the sibling
    /// user record it never needed to read.
    #[test]
    fn collect_live_set_succeeds_past_a_malformed_user_record_when_only_keys_are_readable() {
        let _scratch = Scratch::new("gc-malformed-user-readable-keys");

        // A parcel this sweep's own trust-pin walk must find live: reachable ONLY through the
        // valid key's `distrust_boundary`, unreferenced by any pallet ref.
        let pinned_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        let mut pinned_tree_object = LooseObjectBuilder::build_tree(&pinned_tree);
        pinned_tree_object.store().unwrap();
        let mut pinned_object = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: pinned_tree_object.hash,
            parents: Vec::new(),
            actions: Vec::new(),
            description: None,
        });
        pinned_object.store().unwrap();
        let pinned_hash = pinned_object.hash;

        let malformed_user_toml =
            "identifier = \"op@broken\"\nenrolled_at = 1\nidentity_root = \"r\"\n"; // no "role"
        let valid_key_toml = format!(
            "operator = \"op@x\"\n\
             public_key = \"deadbeef\"\n\
             issued_at = 1\n\
             distrust_boundary = [\"{}\"]\n\
             authorized_by = \"test-key-1\"\n\
             endorsement = \"ee\"\n\
             proof_of_possession = \"pp\"\n",
            pinned_hash
        );

        let user_blob = store_blob(&malformed_user_toml);
        let key_blob = store_blob(&valid_key_toml);

        let mut users_tree = TreeItem::new("users".to_string(), String::new(), DirEntryType::Tree);
        users_tree.add_child(TreeItem::new(
            "broken.toml".to_string(),
            user_blob,
            DirEntryType::Normal,
        ));
        let mut users_object = LooseObjectBuilder::build_tree(&users_tree);
        users_object.store().unwrap();
        users_tree.hash = users_object.hash;

        let mut keys_tree = TreeItem::new("keys".to_string(), String::new(), DirEntryType::Tree);
        keys_tree.add_child(TreeItem::new("key1.toml".to_string(), key_blob, DirEntryType::Normal));
        let mut keys_object = LooseObjectBuilder::build_tree(&keys_tree);
        keys_object.store().unwrap();
        keys_tree.hash = keys_object.hash;

        let mut tracked_tree =
            TreeItem::new("tracked".to_string(), String::new(), DirEntryType::Tree);
        tracked_tree.add_child(users_tree);
        tracked_tree.add_child(keys_tree);
        let mut tracked_object = LooseObjectBuilder::build_tree(&tracked_tree);
        tracked_object.store().unwrap();
        tracked_tree.hash = tracked_object.hash;

        let mut forklift_tree =
            TreeItem::new(".forklift".to_string(), String::new(), DirEntryType::Tree);
        forklift_tree.add_child(tracked_tree);
        let mut forklift_object = LooseObjectBuilder::build_tree(&forklift_tree);
        forklift_object.store().unwrap();
        forklift_tree.hash = forklift_object.hash;

        let mut root_tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        root_tree.add_child(forklift_tree);
        let mut root_object = LooseObjectBuilder::build_tree(&root_tree);
        root_object.store().unwrap();

        let office_parcel = Parcel {
            tree_hash: root_object.hash,
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("office with a malformed user record".to_string()),
        };
        let mut office_parcel_object = LooseObjectBuilder::build_parcel(&office_parcel);
        office_parcel_object.store().unwrap();

        crate::util::office_utils::write_trust_anchor(&crate::util::office_utils::TrustAnchor {
            genesis: "0".repeat(64),
            enabled_at: 0,
            boundary: Vec::new(),
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();
        pallet_utils::update_meta_pallet_head(
            crate::util::office_utils::OFFICE_PALLET_NAME,
            pallet_utils::get_meta_pallet_head(crate::util::office_utils::OFFICE_PALLET_NAME)
                .unwrap()
                .as_deref(),
            &office_parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        // Sanity: the malformed user record really would abort the FULL office-state reader.
        assert!(
            crate::util::office_utils::read_office_state().is_err(),
            "sanity: the fixture's user record must actually be malformed"
        );

        let live = collect_live_set().expect(
            "a malformed user record must never abort collect_live_set — the trust-pin walk only \
             needs the office record's keys, never its users",
        );
        assert!(
            live.contains(&pinned_hash),
            "the valid key's own distrust_boundary pin must still be found live: {:?}",
            live
        );
    }

    /// DESIGN.html §5.0 D item 10, finding #3: a `WriteBatch`-staged write that never reaches
    /// `finish()` (the exact shape a SIGKILL mid-`load` leaves behind, now that a whole walk's
    /// blobs share one batch instead of each paying its own immediate barrier) leaves a stray
    /// `<hash>.tmp~<pid>-<n>` temp in an object fan-out folder. `compact` never touches it
    /// (`pack_utils::enumerate_loose_objects` explicitly skips any name containing `.tmp`) — this
    /// pins that `gc`'s ordinary reachability sweep does the reclaiming instead, once the temp
    /// ages past the grace period: `collect_garbage` does not pattern-match on `.tmp` at all, it
    /// just treats any non-`.sig`, unreferenced file sitting in an object folder as garbage, so a
    /// stranded batch temp is swept exactly like any other abandoned loose write, no special
    /// casing required.
    #[test]
    fn gc_sweeps_a_stranded_write_batch_temp_past_the_grace_period() {
        let _scratch = Scratch::new("gc-stranded-temp");

        let hash = "a".repeat(64);
        let (folder, file_name) = file_utils::get_path_for_object(&hash).unwrap();
        std::fs::create_dir_all(&folder).unwrap();

        // Mirrors `file_utils::temp_path_for`'s naming exactly (`<final-name>.tmp~<pid>-<n>`)
        // without going through `WriteBatch` itself — a `WriteBatch` still owned by a live
        // process cleans up after itself on `Drop`; this simulates what a hard kill leaves
        // behind instead, when nothing ever runs `Drop` at all.
        let stray_temp =
            Path::new(&folder).join(format!("{}.tmp~{}-0", file_name, std::process::id()));
        std::fs::write(&stray_temp, b"partial content, never finished").unwrap();
        assert!(stray_temp.exists(), "the stray temp must exist before gc runs");

        let stats = collect_garbage(0).expect("gc must tolerate an unrecognized loose file");
        assert!(
            !stray_temp.exists(),
            "gc's ordinary reachability sweep must remove a stranded WriteBatch temp past the grace period"
        );
        assert_eq!(stats.deleted, 1);
    }

    /// The other half of the finding #3 claim above: a temp stranded by a *very recent* kill is
    /// exactly as protected as any other young, unreferenced object — `gc` cannot (and does not
    /// try to) tell "an in-flight write's temp, still needed" apart from "a stranded batch temp,
    /// safe to reclaim" any better than it can for an ordinary loose object, and applies the same
    /// mtime grace period to both.
    #[test]
    fn gc_protects_a_stranded_write_batch_temp_within_the_grace_period() {
        let _scratch = Scratch::new("gc-stranded-temp-protected");

        let hash = "b".repeat(64);
        let (folder, file_name) = file_utils::get_path_for_object(&hash).unwrap();
        std::fs::create_dir_all(&folder).unwrap();

        let stray_temp =
            Path::new(&folder).join(format!("{}.tmp~{}-0", file_name, std::process::id()));
        std::fs::write(&stray_temp, b"partial content, never finished").unwrap();

        let stats = collect_garbage(3600).expect("gc must tolerate an unrecognized loose file");
        assert!(
            stray_temp.exists(),
            "a recently stranded temp must survive gc within the grace period"
        );
        assert_eq!(stats.kept_recent, 1);
    }

    /// FORK-193: an object only an unreadable pack index holds is not absent. Its bytes may still
    /// be on disk and its children elsewhere, so a sweep that skipped its descent would delete
    /// them. Each test runs for both kinds of unreadable index: a quarantined one (data file gone)
    /// and a corrupt bucket of a loaded one. Returns what went wrong, if anything; the child's
    /// survival is checked first, since its loss is the harm the refusal exists to prevent.
    fn gc_outcome(how: Unreadable, unreadable: &str, child: &str) -> Option<String> {
        let result = collect_garbage(0);

        if !loose_path(child).exists() {
            return Some(format!(
                "{:?}: gc deleted {}, which the unreadable object references",
                how, child
            ));
        }

        match result {
            Ok(_) => Some(format!("{:?}: gc must refuse past an unreadable object", how)),
            Err(error) if !(error.contains(unreadable) && error.contains("cannot be read")) => {
                Some(format!("{:?}: the error must name the unreadable object: {}", how, error))
            }
            Err(_) => None,
        }
    }

    /// Mutation: in `collect_live_set`'s tree descent, ask `does_object_exist` instead of
    /// `is_present_for_sweep` → the walk skips the tree, and gc deletes its blob (red).
    #[test]
    fn gc_refuses_and_keeps_the_children_of_a_tree_only_an_unreadable_index_holds() {
        for_each_unreadable(|how| {
            let _scratch = Scratch::new("gc-unreadable-tree");
            let f = build_fixture();
            pack_as_unreadable(&f.web_tree, how);

            gc_outcome(how, &f.web_tree, &f.web_blob)
        });
    }

    /// Mutation: in `mark_recipe_chunks_live`, ask `does_object_exist` → gc deletes the recipe's
    /// chunk (red).
    #[test]
    fn gc_refuses_and_keeps_the_chunks_of_a_recipe_only_an_unreadable_index_holds() {
        for_each_unreadable(|how| {
            let _scratch = Scratch::new("gc-unreadable-recipe");
            let chunk = store_chunk(b"chunk under an unreadable recipe");
            let recipe = store_recipe(&[(chunk.clone(), 32)]);
            let root_tree = store_tree(&[("big.bin", &recipe, DirEntryType::NormalChunked)]);
            store_root_parcel(&root_tree);
            pack_as_unreadable(&recipe, how);

            gc_outcome(how, &recipe, &chunk)
        });
    }

    /// Mutation: in `collect_reachable_for_sweep`, ask `does_object_exist` → the head parcel reads
    /// absent, and gc deletes its tree (red).
    #[test]
    fn gc_refuses_and_keeps_the_tree_of_a_parcel_only_an_unreadable_index_holds() {
        for_each_unreadable(|how| {
            let _scratch = Scratch::new("gc-unreadable-parcel");
            let f = build_fixture();
            pack_as_unreadable(&f.parcel, how);

            gc_outcome(how, &f.parcel, &f.root_tree)
        });
    }

    /// The same hazard through `compact --all`, whose repack drops every packed object the live
    /// set does not reach and then deletes the packs it superseded. The child sits in a valid pack
    /// of its own here, so a skipped descent would lose it with that pack.
    ///
    /// Mutation: as for the tree test above → compact deletes the child's pack without copying
    /// the child anywhere (red).
    #[test]
    fn compact_all_refuses_and_keeps_the_pack_holding_the_child_of_an_unreadable_tree() {
        use crate::util::pack_utils;

        for_each_unreadable(|how| {
            let _scratch = Scratch::new("compact-unreadable-tree");
            let f = build_fixture();
            let child_pack = pack_alone(&f.web_blob);
            pack_as_unreadable(&f.web_tree, how);

            // Without salvage, as auto-maintenance repacks: salvage would recover a corrupt-bucket
            // tree whose data is intact, and this hazard is the walk's. A refusal salvage could not
            // prevent is covered beside the salvage tests in `pack_utils`.
            let result = pack_utils::compact(
                true,
                false,
                false,
                &crate::util::progress_utils::Progress::NONE,
            );

            if !file_utils::does_object_exist(&f.web_blob).unwrap() {
                return Some(format!(
                    "{:?}: compact --all lost {}, a child of the unreadable tree",
                    how, f.web_blob
                ));
            }
            if !child_pack.data_path.exists() {
                return Some(format!("{:?}: the child's pack must survive", how));
            }

            match result {
                Ok(_) => {
                    Some(format!("{:?}: compact --all must refuse past an unreadable tree", how))
                }
                Err(error) if !error.contains(&f.web_tree) => {
                    Some(format!("{:?}: the error must name the unreadable tree: {}", how, error))
                }
                Err(_) => None,
            }
        });
    }
}
