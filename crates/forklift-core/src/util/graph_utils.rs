//! graph_utils — the commit-graph: a sharded, content-addressed, self-healing cache of the
//! parcel DAG (design note §B).
//!
//! # Why it exists
//!
//! Ancestry queries — `merge_utils::is_ancestor` (every `consolidate`, every `haul`
//! divergence check) and `merge_utils::find_merge_base` — walk the parcel graph back toward
//! the roots, decoding a parcel object at every step. On a large warehouse that is an
//! O(history) walk each time. This module denormalizes, per parcel, the two things a walk
//! needs — its **parents** and a **generation number** — so ancestry can short-circuit:
//! generation(child) > generation(parent) always, so a walk can stop descending a branch the
//! moment it drops below the generation of the parcel it is looking for.
//!
//! # Why it is safe to be a cache
//!
//! A record is keyed by the parcel's (immutable) hash, so it can never be *stale* — only
//! *missing*. Reads populate it: ask for a parcel's node, and if the record is absent the
//! parcel object is decoded, its generation computed, and the record written into its shard.
//! There are no write hooks scattered across `stack`/`consolidate`/`import`; the graph is
//! derived and repairs itself. A corrupt or unreadable shard is treated as empty and rebuilt
//! — the graph is an accelerator, never a source of truth, so it can always fall back to the
//! parcel objects. Generation numbers are derived purely from the DAG shape, so a rebuilt
//! record is byte-identical to the one it replaces.
//!
//! # Why it is written without a durability barrier
//!
//! Shards are published with `file_utils::replace_file_unsynced` — an atomic rename with no
//! fsync — because losing one costs only a rebuild, and a cold graph used to pay about two full
//! barriers per parcel for nothing else. After a power loss a shard may therefore be old, torn,
//! empty or missing. Missing and old are already covered (a missing record is recomputed). Torn
//! is what the trailing checksum is for: every shard ends with the blake3 hash of the bytes
//! before it, and a shard whose checksum does not match reads as empty. Without it, a torn
//! shard could misalign the record parser into a real parcel hash followed by garbage
//! generation or parent bytes — a wrong ancestry answer, and so a wrong merge base, that nothing
//! would report. Any shard that passes the check holds only correct records, whichever version
//! of the file a crash left behind, because a record is a pure function of its parcel's hash.
//!
//! # Why it is sharded (not one file)
//!
//! Forklift's invariant is bounded RAM: the per-directory inventory shards so a `stocktake`
//! loads one subtree's worth of entries, never the whole tree's. A single graph file slurped
//! into a `Vec` would break that promise the same way a single inventory index would. So the
//! graph is sharded by parcel-hash prefix, exactly like the object store's fan-out
//! (`file_utils::OBJECT_HASH_FOLDER_PATH_CHARACTERS`): each shard file holds the records for
//! parcels whose hash starts with that prefix, and a walk holds only a bounded, LRU-capped set
//! of shards resident. (Even git's single-file commit-graph stays bounded only because it is
//! mmap'd; sharding gets the same bounded-RAM property while matching Forklift's storage model.)
//!
//! # Changed-path filters
//!
//! Each record carries an optional changed-path filter (§B, Graph 2) — a Bloom filter of the
//! paths that changed at that parcel — used by `blame`/`log -- <path>` to skip parcels that
//! did not touch the queried path. The substrate stores the field (absent by default); the
//! filter machinery lives in [`changed_paths`]. A false "maybe" only costs a redundant real
//! check, never a wrong answer.
//!
//! # Why a walk computes its filters in batches
//!
//! A record's filter is computed on its first query and persisted, and a persist rewrites the
//! whole shard. A cold `blame` queries every parcel of its first-parent chain, so filling the
//! filters one query at a time rewrote each shard once per parcel in it: on git.git's history
//! that was about 105,000 shard writes and 1.4 GB written for one command. A walk that knows
//! its parcels up front calls [`ensure_path_filters`] first, which computes the missing filters
//! in parallel and persists them a batch at a time, so each shard is rewritten once per batch.
//! The batch bounds what an interrupted walk loses (a `| head` that closes the pipe, a Ctrl-C):
//! every finished batch is already on disk.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::util::{fanout_utils, file_utils, object_utils, sign_utils};

/// Magic bytes at the head of every shard file.
const GRAPH_MAGIC: &[u8; 8] = b"FORKGRPH";

/// The shard format version. Bumped only on an incompatible on-disk change; an unrecognised
/// version makes the shard read as empty (and is rebuilt), never an error. Version 2 added the
/// trailing checksum.
const GRAPH_FORMAT_VERSION: u32 = 2;

/// Length of the magic plus the version word that open every shard.
const HEADER_LEN: usize = 12;

/// Length of the blake3 checksum that closes every shard.
const CHECKSUM_LEN: usize = 32;

/// Number of leading hex characters of a parcel hash that name its shard — the same 2-char
/// fan-out the object store uses, so the graph shards exactly as the objects do.
const SHARD_PREFIX_LEN: usize = file_utils::OBJECT_HASH_FOLDER_PATH_CHARACTERS;

/// Raw (decoded) length of a parcel hash in bytes.
const HASH_LEN: usize = 32;

/// `filter_len` sentinel meaning "no changed-path filter has been computed for this parcel"
/// — a query must fall back to the real tree check. Distinct from a filter of length zero,
/// which is a *computed* filter for a parcel that changed nothing.
const FILTER_ABSENT: u32 = u32::MAX;

/// `filter_len` sentinel meaning "the filter was computed but the parcel changed too many
/// paths to be worth one" — like [`FILTER_ABSENT`], a query treats it as "maybe changed".
const FILTER_TOO_LARGE: u32 = u32::MAX - 1;

/// Above this many changed paths, no changed-path filter is stored for a parcel (a root commit
/// or a sweeping refactor); the parcel reads as "maybe changed" for every path. Matches git's
/// commit-graph default, and keeps both the filter and the diff that builds it bounded.
const CHANGED_PATH_MAX: usize = 512;

/// Bits allocated per changed path in a changed-path filter, and the number of hash probes —
/// git's commit-graph defaults, tuned for a ~1-2% false-positive rate.
const CHANGED_PATH_BITS_PER_ELEMENT: usize = 10;
const CHANGED_PATH_PROBES: u64 = 7;

/// Upper bound on how many shards are held resident at once. With a 2-hex fan-out there are at
/// most 256 shards, so holding the whole fan-out means a full-history walk (a `blame`, which
/// visits every parcel and so touches every shard) loads each shard once instead of thrashing a
/// smaller cache — the regression that a 128-shard cap caused (each of ~81k parcels re-parsing a
/// shard). Per-shard size grows with history, so at very large scale the lever is a deeper
/// fan-out (more, smaller shards), not a smaller resident count.
const MAX_RESIDENT_SHARDS: usize = 256;

/// One parcel's denormalized graph node: everything an ancestry walk needs without decoding
/// the parcel object.
#[derive(Clone)]
pub struct Node {
    /// The parcel's generation number: 1 for a root (no parents), else `1 + max(parent
    /// generations)`. Monotonic along every parent edge, so it bounds ancestry walks.
    pub generation: u32,

    /// The parcel's parent hashes (hex), in the parcel's own order (first parent first).
    pub parents: Vec<String>,
}

/// A parcel's changed-path filter (Graph 2): a Bloom filter of the paths that changed at the
/// parcel relative to its first parent, used to skip parcels that did not touch a queried path.
#[derive(Clone, PartialEq, Debug)]
enum PathFilter {
    /// Not computed yet — a query must fall back to the real tree check.
    Unknown,
    /// Computed, but the parcel changed too many paths to store a filter — same fallback.
    TooLarge,
    /// A Bloom filter over the changed paths (its bit count is `bytes.len() * 8`).
    Bloom(Vec<u8>),
}

/// The record stored per parcel: its node plus its changed-path filter.
#[derive(Clone)]
struct Record {
    generation: u32,
    parents: Vec<String>,
    filter: PathFilter,
}

/// A resident shard: the records for one hash prefix, and whether it has unpersisted changes.
struct Shard {
    /// The graph root this shard belongs to, so it is flushed back to the right warehouse even
    /// when a single process (a server) serves several.
    root: PathBuf,
    /// The hex prefix this shard holds: [`SHARD_PREFIX_LEN`] characters, fewer under the debug
    /// override [`shard_prefix_len`] reads.
    prefix: String,
    /// hash (hex) -> record.
    records: HashMap<String, Record>,
    /// Whether `records` has changes not yet written to disk.
    dirty: bool,
    /// The clock value at this shard's most recent access — the recency key eviction uses. An
    /// O(1) stamp, so a hot walk that hits a shard tens of thousands of times pays nothing per
    /// hit (a `blame` or a `history` frontier lookup would otherwise scan a recency list).
    last_access: u64,
    /// Set from [`next_shard_version`] on every mutation to `records`, and 0 when the shard is
    /// loaded. A flush serializes a snapshot under the lock, then writes it with the lock
    /// released; on re-lock it clears `dirty` only if `version` is unchanged, so a record another
    /// thread inserted meanwhile is never falsely marked flushed — it stays dirty until its own
    /// writer persists it. The values come from one process-wide counter rather than a per-shard
    /// one, so a shard evicted and reloaded in the gap can never climb back to the snapshot's
    /// value and be marked clean by a write that did not carry its records.
    version: u64,
    /// False only for a stand-in served after the shard file failed to read for a reason other
    /// than its absence (see [`with_shard`]): it is never cached and never written back, so a
    /// valid file on disk is never replaced by a copy missing its records.
    writable: bool,
}

/// The process-global resident shard cache, keyed by `root\0prefix` so warehouses never mix.
struct Cache {
    shards: HashMap<String, Shard>,
    /// A monotonic access clock; each shard access stamps its `last_access` from it, so eviction
    /// can pick the least-recently-used shard without maintaining an ordered list per access.
    access_clock: u64,
}

impl Cache {
    /// The next access-clock tick.
    fn tick(&mut self) -> u64 {
        self.access_clock = self.access_clock.wrapping_add(1);
        self.access_clock
    }
}

static GRAPH_CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();

fn cache() -> &'static Mutex<Cache> {
    GRAPH_CACHE.get_or_init(|| Mutex::new(Cache { shards: HashMap::new(), access_clock: 0 }))
}

/// The source of [`Shard::version`] values. It starts at 1 so no mutation ever produces the 0 a
/// freshly loaded shard carries.
static NEXT_SHARD_VERSION: AtomicU64 = AtomicU64::new(1);

/// A shard version no shard has carried before in this process.
fn next_shard_version() -> u64 {
    NEXT_SHARD_VERSION.fetch_add(1, Ordering::Relaxed)
}

/// How many shard files this process has written. Undocumented and test-only: the CLI prints it
/// under `FORKLIFT_DEBUG_GRAPH_WRITES`, so a test can prove across the subprocess boundary that
/// a cold walk rewrote each shard a bounded number of times, not once per parcel.
static SHARD_WRITES: AtomicU64 = AtomicU64::new(0);

/// The current value of the process-wide shard-write counter — see [`SHARD_WRITES`].
pub fn shard_write_count() -> u64 {
    SHARD_WRITES.load(Ordering::Relaxed)
}

/// The shard prefix for a parcel hash: its first [`shard_prefix_len`] hex characters.
fn shard_prefix(hash: &str) -> String {
    hash[..shard_prefix_len().min(hash.len())].to_string()
}

/// [`SHARD_PREFIX_LEN`], unless the undocumented, test-only `FORKLIFT_DEBUG_GRAPH_SHARD_PREFIX_LEN`
/// names a length from 1 up to it (any other value is ignored). Fewer shards put several parcels
/// in each from a short history, which is what tells a write per shard from a write per parcel;
/// at the real width that takes hundreds of parcels. Read once per process, and only by a debug
/// build: shard files do not record their width, so a graph written under the override is one a
/// normal run cannot read, and a release binary must never write one.
fn shard_prefix_len() -> usize {
    static LEN: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

    *LEN.get_or_init(|| {
        shard_prefix_len_when(
            cfg!(debug_assertions),
            std::env::var("FORKLIFT_DEBUG_GRAPH_SHARD_PREFIX_LEN").ok().as_deref(),
        )
    })
}

/// [`shard_prefix_len`] for a build that does or does not honour the override, given its value.
fn shard_prefix_len_when(debug_build: bool, setting: Option<&str>) -> usize {
    setting
        .filter(|_| debug_build)
        .and_then(|n| n.parse().ok())
        .filter(|n| (1..=SHARD_PREFIX_LEN).contains(n))
        .unwrap_or(SHARD_PREFIX_LEN)
}

/// The on-disk path of the shard file for a given prefix, under the current graph root.
fn shard_path(root: &Path, prefix: &str) -> PathBuf {
    root.join(prefix)
}

/// The composite cache key isolating a `(root, prefix)` shard from every other warehouse's. The
/// root is spelled by its debug form, which escapes every byte that is not UTF-8, so two roots
/// whose names differ only there never share a key.
fn cache_key(root: &Path, prefix: &str) -> String {
    format!("{:?}\u{0}{}", root, prefix)
}

/// Drop the current warehouse's resident shards (see `pack_utils::forget_warehouse`), one not
/// written yet included: the graph is derived, so what it held is computed again when asked for.
pub(crate) fn forget_shards() {
    let warehouse = cache_key(&file_utils::get_path_graph_root(), "");

    cache()
        .lock()
        .expect("the commit-graph cache lock is poisoned")
        .shards
        .retain(|key, _| !key.starts_with(&warehouse));
}

// ---- shard (de)serialization -------------------------------------------------------------

/// Serialize a shard's records into its on-disk byte form (see the module docs for the layout).
fn serialize_shard(records: &HashMap<String, Record>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(GRAPH_MAGIC);
    out.extend_from_slice(&GRAPH_FORMAT_VERSION.to_le_bytes());

    for (hash, record) in records {
        // A malformed hash cannot be represented on disk; skip it rather than poison the shard
        // (it will simply be recomputed and stored correctly on the next access).
        let hash_bytes = match sign_utils::from_hex(hash) {
            Some(bytes) if bytes.len() == HASH_LEN => bytes,
            _ => continue,
        };
        let parent_bytes: Vec<Vec<u8>> = record
            .parents
            .iter()
            .filter_map(|p| sign_utils::from_hex(p).filter(|b| b.len() == HASH_LEN))
            .collect();
        if parent_bytes.len() != record.parents.len() || parent_bytes.len() > u8::MAX as usize {
            continue;
        }

        out.extend_from_slice(&hash_bytes);
        out.extend_from_slice(&record.generation.to_le_bytes());
        out.push(parent_bytes.len() as u8);
        for parent in &parent_bytes {
            out.extend_from_slice(parent);
        }
        match &record.filter {
            PathFilter::Unknown => out.extend_from_slice(&FILTER_ABSENT.to_le_bytes()),
            PathFilter::TooLarge => out.extend_from_slice(&FILTER_TOO_LARGE.to_le_bytes()),
            PathFilter::Bloom(bytes) => {
                // A Bloom filter can never be as long as the sentinels (they are near u32::MAX);
                // guard anyway so a pathological length can never be misread as a sentinel.
                let len = (bytes.len() as u32).min(FILTER_TOO_LARGE - 1);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&bytes[..len as usize]);
            }
        }
    }

    let checksum = blake3::hash(&out);
    out.extend_from_slice(checksum.as_bytes());

    out
}

/// Parse a shard's on-disk bytes back into its records. A truncated, torn, foreign, or
/// wrong-version file yields an empty map — the graph is derived, so an unreadable shard is
/// rebuilt, never fatal. Nothing is taken from a shard unless the whole of it checks out: a
/// shard is published without a durability barrier (see the module docs), so a partly readable
/// one is evidence of a torn write, and its readable-looking records are not trusted.
fn parse_shard(bytes: &[u8]) -> HashMap<String, Record> {
    parse_verified_shard(bytes).unwrap_or_default()
}

/// [`parse_shard`]'s body: `None` for any shard that fails a check.
fn parse_verified_shard(bytes: &[u8]) -> Option<HashMap<String, Record>> {
    if bytes.len() < HEADER_LEN + CHECKSUM_LEN || &bytes[..8] != GRAPH_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if version != GRAPH_FORMAT_VERSION {
        return None;
    }

    let (body, checksum) = bytes.split_at(bytes.len() - CHECKSUM_LEN);
    if blake3::hash(body).as_bytes() != checksum {
        return None;
    }

    let bytes = body;
    let mut records = HashMap::new();
    let mut offset = HEADER_LEN;
    while offset < bytes.len() {
        // hash(32) + generation(4) + parent_count(1)
        if offset + HASH_LEN + 4 + 1 > bytes.len() {
            return None;
        }
        let hash = sign_utils::to_hex(&bytes[offset..offset + HASH_LEN]);
        offset += HASH_LEN;
        let generation = u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]);
        offset += 4;
        let parent_count = bytes[offset] as usize;
        offset += 1;

        if offset + parent_count * HASH_LEN + 4 > bytes.len() {
            return None;
        }
        let mut parents = Vec::with_capacity(parent_count);
        for _ in 0..parent_count {
            parents.push(sign_utils::to_hex(&bytes[offset..offset + HASH_LEN]));
            offset += HASH_LEN;
        }
        let filter_len = u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]);
        offset += 4;
        let filter = if filter_len == FILTER_ABSENT {
            PathFilter::Unknown
        } else if filter_len == FILTER_TOO_LARGE {
            PathFilter::TooLarge
        } else {
            let len = filter_len as usize;
            if offset + len > bytes.len() {
                return None;
            }
            let bytes = bytes[offset..offset + len].to_vec();
            offset += len;
            PathFilter::Bloom(bytes)
        };

        records.insert(hash, Record { generation, parents, filter });
    }

    Some(records)
}

// ---- resident shard access (disk I/O happens outside the cache lock) ---------------------

/// Run `f` with the shard for `prefix` resident, holding the cache lock **only** for the
/// in-memory work. `f` must not perform parcel or shard I/O.
///
/// A cold shard is read and parsed from disk with the lock **released** — the disk read (and a
/// dirty eviction victim's write) never block another thread's graph access. The sequence is:
/// take the lock and serve the shard if it is resident (the common case, one lock, no I/O);
/// otherwise release the lock, read+parse the shard file, then re-take the lock to insert it.
/// Two threads racing the same cold shard is benign — the records are derived from immutable
/// parcels, so both parses are equal; the first insert wins and the loser's parse is dropped.
/// The resident copy never loses a record while it stays resident; if it is later evicted and
/// reloaded from a stale on-disk copy, the reload can transiently omit a racing writer's record —
/// the same self-heal (object-walk recompute) that covers any other missing record covers this.
fn with_shard<R>(root: &Path, prefix: &str, f: impl FnOnce(&mut Shard) -> R) -> Result<R, String> {
    let key = cache_key(root, prefix);

    // Fast path: the shard is already resident. One lock acquisition, no I/O.
    {
        let mut cache = cache().lock().map_err(poisoned)?;
        if cache.shards.contains_key(&key) {
            let stamp = cache.tick();
            let shard = cache.shards.get_mut(&key).expect("just checked present");
            shard.last_access = stamp;
            return Ok(f(shard));
        }
    }

    // Miss: read and parse the shard file with the lock released. A missing or damaged shard
    // is empty and is rebuilt over. Any other read error (a transient EMFILE or EIO, or a path
    // something else squats) must not fail a query of a cache, but the file may still hold
    // valid records: serve an uncached, never-written stand-in, so this access answers from the
    // object store and the next one retries the read.
    let records = match std::fs::read(shard_path(root, prefix)) {
        Ok(bytes) => parse_shard(&bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
        Err(_) => {
            let mut stand_in = Shard {
                root: root.to_path_buf(),
                prefix: prefix.to_string(),
                records: HashMap::new(),
                dirty: false,
                last_access: 0,
                version: 0,
                writable: false,
            };
            return Ok(f(&mut stand_in));
        }
    };

    // Re-take the lock to install the shard and run `f`. Any dirty eviction victims are removed
    // here but flushed to disk *after* the lock is released, below.
    let (result, victim_writes) = {
        let mut cache = cache().lock().map_err(poisoned)?;

        // Another thread may have loaded the same shard while we read it; if so, keep the
        // resident copy (it may already carry newer records) and drop our parse.
        let victim_writes = if cache.shards.contains_key(&key) {
            Vec::new()
        } else {
            let victim_writes = evict_collect(&mut cache, &key);
            cache.shards.insert(
                key.clone(),
                Shard {
                    root: root.to_path_buf(),
                    prefix: prefix.to_string(),
                    records,
                    dirty: false,
                    last_access: 0,
                    version: 0,
                    writable: true,
                },
            );
            victim_writes
        };

        let stamp = cache.tick();
        let shard = cache.shards.get_mut(&key).expect("resident or just inserted");
        shard.last_access = stamp;
        (f(shard), victim_writes)
    };

    // Flush the evicted dirty victims with the lock released. They are already out of the cache,
    // so their bytes are final. A failed write only costs a later rebuild, so it never fails the
    // query that happened to evict them.
    for (root, prefix, bytes) in victim_writes {
        let _ = write_shard_bytes(&root, &prefix, &bytes);
    }

    Ok(result)
}

/// The poisoned-lock error message (a panic while holding the graph lock is unexpected, but the
/// cache is a derived accelerator, so surfacing it as an error beats propagating a panic).
fn poisoned<T>(_: T) -> String {
    "The commit-graph cache lock was poisoned.".to_string()
}

/// Evict least-recently-used shards until there is room for one more, returning the serialized
/// bytes of any **dirty** victim so the caller can write it to disk *after releasing the lock*
/// (flushing under the lock would block every other graph access on file I/O). A victim's
/// records would only be recomputed if dropped, but a write saved is a walk saved. With a 2-hex
/// fan-out all ≤256 shards of one warehouse fit under the cap, so this only evicts when a single
/// process (a server) holds shards for many warehouses at once.
fn evict_collect(cache: &mut Cache, incoming: &str) -> Vec<(PathBuf, String, Vec<u8>)> {
    let mut pending_writes = Vec::new();
    while cache.shards.len() >= MAX_RESIDENT_SHARDS {
        // The least-recently-accessed shard that is not the one we are about to insert.
        let victim = cache
            .shards
            .iter()
            .filter(|(key, _)| key.as_str() != incoming)
            .min_by_key(|(_, shard)| shard.last_access)
            .map(|(key, _)| key.clone());
        let victim = match victim {
            Some(v) => v,
            None => break,
        };
        if let Some(shard) = cache.shards.remove(&victim) {
            if shard.dirty {
                // Serialize under the lock (in-memory, cheap); the file write is done by the
                // caller once the lock is released.
                pending_writes.push((
                    shard.root.clone(),
                    shard.prefix.clone(),
                    serialize_shard(&shard.records),
                ));
            }
        }
    }
    pending_writes
}

/// Write pre-serialized shard bytes to the shard file — atomically, but with no durability
/// barrier (see the module docs for why that is safe). Callers serialize under the cache lock
/// and call this with the lock released, so the file write never blocks the cache. Both callers
/// treat a failure as best-effort. Because no directory sync runs, this never consults or
/// records a durability taint either: on a store with a standing taint, a graph query still
/// writes its checksummed shards, and a shard the failing device mangles simply reads as absent.
fn write_shard_bytes(root: &Path, prefix: &str, bytes: &[u8]) -> Result<(), String> {
    file_utils::create_folder_if_not_exists(root)?;
    file_utils::replace_file_unsynced(&shard_path(root, prefix), bytes)?;
    SHARD_WRITES.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// Fetch a parcel's record if it is already stored (in a resident shard or on disk). Does not
/// compute anything — a miss returns `None`.
fn stored_record(root: &Path, hash: &str) -> Result<Option<Record>, String> {
    let prefix = shard_prefix(hash);
    with_shard(root, &prefix, |shard| shard.records.get(hash).cloned())
}

/// Persist a batch of freshly computed records, grouped so each affected shard is rewritten
/// exactly once (never once per record). Updates the resident copy of any loaded shard too.
fn persist_records(root: &Path, new: &HashMap<String, Record>) -> Result<(), String> {
    if new.is_empty() {
        return Ok(());
    }
    let mut by_prefix: HashMap<String, Vec<(&String, &Record)>> = HashMap::new();
    for (hash, record) in new {
        by_prefix.entry(shard_prefix(hash)).or_default().push((hash, record));
    }
    for (prefix, records) in by_prefix {
        // Insert the records and snapshot the shard's bytes + version under the lock; the file
        // write then happens with the lock released.
        let snapshot = with_shard(root, &prefix, |shard| stage_records(shard, records))?;
        // An unreadable shard is never written back over (see `Shard::writable`).
        let Some((bytes, version)) = snapshot else {
            continue;
        };

        // Write eagerly so the memoization outlives this process — off the lock, so a concurrent
        // graph access never waits on the file write. A failed write (a full or read-only disk)
        // is not an error: the shard stays dirty, so a later persist or eviction retries it, and
        // the records are already resident for this process.
        if write_shard_bytes(root, &prefix, &bytes).is_err() {
            continue;
        }

        mark_clean(root, &prefix, version)?;
    }
    Ok(())
}

/// Insert `records` into a resident shard, mark it dirty with a fresh version, and return the
/// serialized snapshot plus that version for the caller to write off the lock. A stand-in for an
/// unreadable shard is never written back over (see `Shard::writable`), so it yields `None`.
fn stage_records<'a>(
    shard: &mut Shard,
    records: impl IntoIterator<Item = (&'a String, &'a Record)>,
) -> Option<(Vec<u8>, u64)> {
    if !shard.writable {
        return None;
    }
    for (hash, record) in records {
        shard.records.insert(hash.clone(), record.clone());
    }
    shard.dirty = true;
    shard.version = next_shard_version();
    Some((serialize_shard(&shard.records), shard.version))
}

/// Mark a shard clean after a snapshot taken at `version` reached disk — only if nothing changed
/// the shard since: a record another thread inserted meanwhile carries a newer version and stays
/// dirty until that writer flushes it. A shard that is no longer resident is left alone. Its
/// eviction wrote it, and reloading it here would only read back the file just written.
fn mark_clean(root: &Path, prefix: &str, version: u64) -> Result<(), String> {
    let mut cache = cache().lock().map_err(poisoned)?;
    if let Some(shard) = cache.shards.get_mut(&cache_key(root, prefix)) {
        if shard.version == version {
            shard.dirty = false;
        }
    }
    Ok(())
}

/// Why a read of the parcel graph failed, naming the parcel where one is at fault: it may be an
/// ancestor of the one asked for.
#[derive(Debug)]
pub(crate) enum GraphError {
    /// `parcel` could not be read, for the reason `error`, the reader's own, which tells of it what
    /// `fault` says.
    Unread { parcel: String, error: String, fault: crate::util::file_utils::ReadFault },
    /// The graph has a cycle: the whole refusal.
    Cycle(String),
    /// The graph's own records could not be used: the reason.
    Records(String),
}

impl From<GraphError> for String {
    fn from(error: GraphError) -> String {
        match error {
            GraphError::Unread { error, .. }
            | GraphError::Cycle(error)
            | GraphError::Records(error) => error,
        }
    }
}

/// Read a parcel, naming it if it does not read.
pub(crate) fn load_named(hash: &str) -> Result<crate::model::parcel::Parcel, GraphError> {
    object_utils::load_parcel_faulted(hash).map_err(|(error, fault)| GraphError::Unread {
        parcel: hash.to_string(),
        error,
        fault,
    })
}

// ---- generation computation (iterative — survives 85k-deep chains) ------------------------

#[cfg(test)]
thread_local! {
    /// How many times [`ensure`] ran on this thread — a test can count the ancestry walks a
    /// pass or a query made without racing the other tests in the process.
    pub(crate) static ENSURE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Ensure `hash` and every ancestor lacking a record get one, computing generation numbers by
/// an **iterative** post-order DAG walk (no recursion — the parent chain can be tens of
/// thousands deep). Returns the freshly computed records, already persisted.
fn ensure(root: &Path, hash: &str) -> Result<HashMap<String, Record>, GraphError> {
    #[cfg(test)]
    ENSURE_CALLS.with(|calls| calls.set(calls.get() + 1));
    let mut computed: HashMap<String, Record> = HashMap::new();
    // DFS state per node: `gray` = on the stack (being expanded); a node is "known" once it is
    // in `computed` or already stored. A gray parent encountered while expanding is a cycle.
    let mut gray: HashSet<String> = HashSet::new();
    let mut stack: Vec<String> = vec![hash.to_string()];

    // The generation of a parent, if known (computed this run or already stored). `None` means
    // it still needs to be computed (and pushed).
    let known_generation =
        |computed: &HashMap<String, Record>, h: &str| -> Result<Option<u32>, GraphError> {
            if let Some(record) = computed.get(h) {
                return Ok(Some(record.generation));
            }
            Ok(stored_record(root, h).map_err(GraphError::Records)?.map(|record| record.generation))
        };

    while let Some(current) = stack.last().cloned() {
        if computed.contains_key(&current)
            || stored_record(root, &current).map_err(GraphError::Records)?.is_some()
        {
            stack.pop();
            gray.remove(&current);
            continue;
        }

        let parcel = load_named(&current)?;

        if !gray.contains(&current) {
            // First visit: expand. Push any parent whose generation is not yet known.
            gray.insert(current.clone());
            for parent in &parcel.parents {
                if known_generation(&computed, parent)?.is_none() {
                    if gray.contains(parent) {
                        return Err(GraphError::Cycle(format!(
                            "The parcel graph has a cycle (parcel \"{}\" is its own ancestor); the warehouse is corrupt.",
                            parent
                        )));
                    }
                    stack.push(parent.clone());
                }
            }
            // Leave `current` on the stack; it is revisited after its parents resolve.
        } else {
            // Second visit: every parent now has a known generation.
            let mut max_parent = 0;
            for parent in &parcel.parents {
                let generation = known_generation(&computed, parent)?.ok_or_else(|| GraphError::Records(format!(
                    "Internal error computing the commit-graph: parent \"{}\" of \"{}\" was not resolved.",
                    parent, current
                )))?;
                max_parent = max_parent.max(generation);
            }
            computed.insert(
                current.clone(),
                Record {
                    generation: max_parent + 1,
                    parents: parcel.parents,
                    // The changed-path filter is filled lazily (by a `blame`) or in bulk (by
                    // `build_from_heads`); a generation-only self-heal leaves it to be computed later.
                    filter: PathFilter::Unknown,
                },
            );
            gray.remove(&current);
            stack.pop();
        }
    }

    persist_records(root, &computed).map_err(GraphError::Records)?;
    Ok(computed)
}

// ---- public API ---------------------------------------------------------------------------

/// The graph node for a parcel — its parents and generation number — computing and caching it
/// (and any missing ancestors) on a miss. This is the primitive ancestry walks read instead
/// of decoding parcel objects.
///
/// # Arguments
/// * `hash` - The parcel hash.
///
/// # Returns
/// * `Ok(Node)`    - The parcel's parents and generation number.
/// * `Err(String)` - If the parcel object could not be read, or the graph is corrupt (cycle).
pub fn node(hash: &str) -> Result<Node, String> {
    Ok(node_named(hash)?)
}

/// [`node`], naming the parcel that could not be read.
pub(crate) fn node_named(hash: &str) -> Result<Node, GraphError> {
    let root = file_utils::get_path_graph_root();
    if let Some(record) = stored_record(&root, hash).map_err(GraphError::Records)? {
        return Ok(Node { generation: record.generation, parents: record.parents });
    }
    let computed = ensure(&root, hash)?;
    let record = match computed.get(hash).cloned() {
        Some(record) => record,
        None => stored_record(&root, hash).map_err(GraphError::Records)?.ok_or_else(|| {
            GraphError::Records(format!(
                "Internal error: the commit-graph record for \"{}\" was not produced.",
                hash
            ))
        })?,
    };
    Ok(Node { generation: record.generation, parents: record.parents })
}

/// A parcel's generation number (see [`node`]).
pub fn generation(hash: &str) -> Result<u32, String> {
    Ok(node(hash)?.generation)
}

/// A parcel's parent hashes, read from the graph when its record is present, else from the
/// parcel object. Unlike [`node`], this does **not** compute (or self-heal) a generation
/// number — it needs only the parent edges — so following a first-parent chain for `blame`
/// costs a resident-index lookup per parcel instead of decoding every ancestor. Falls back to
/// decoding a parcel whose record is not yet in the graph, so it is always correct, warm or cold.
///
/// # Arguments
/// * `hash` - The parcel hash.
///
/// # Returns
/// * `Ok(Vec<String>)` - The parcel's parent hashes (first parent first).
/// * `Err(String)`     - If the parcel is in neither the graph nor the object store.
pub fn parents(hash: &str) -> Result<Vec<String>, String> {
    Ok(parents_named(hash)?)
}

/// [`parents`], naming the parcel that could not be read.
pub(crate) fn parents_named(hash: &str) -> Result<Vec<String>, GraphError> {
    let root = file_utils::get_path_graph_root();
    if let Some(record) = stored_record(&root, hash).map_err(GraphError::Records)? {
        return Ok(record.parents);
    }
    Ok(load_named(hash)?.parents)
}

/// Populate the graph for everything reachable from `heads`, computing only the records that
/// are still missing. An already-recorded parcel is walked through by its stored parents rather
/// than treated as proof its ancestors are recorded, so a lost or damaged ancestor shard is
/// found and rebuilt. The cost is one record lookup per reachable parcel, against shards that
/// end up resident, even when nothing is missing: linear in history, but never an object read
/// for a recorded parcel. Meant to run inside `compact`, which already holds the warehouse lock,
/// does work linear in the store, and has warm object caches, so a warehouse is graph-ready
/// right after an import or a repack. Returns the number of new records written.
///
/// # Arguments
/// * `heads` - Parcel hashes to populate the ancestry of (all pallet heads, typically).
pub fn build_from_heads(heads: &[String]) -> Result<usize, String> {
    let root = file_utils::get_path_graph_root();

    // Collect the parcels still missing a record, and their parents, in one BFS. An
    // already-recorded parcel does not prune the walk: shards are written without a durability
    // barrier, so after a power loss a descendant's shard can survive while an ancestor's is
    // lost or reads as empty. Walking a recorded parcel costs only a record lookup (its parents
    // come from the record, not the object store).
    let mut parents_of: HashMap<String, Vec<String>> = HashMap::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<String> = heads.iter().cloned().collect();

    while let Some(hash) = queue.pop_front() {
        if !visited.insert(hash.clone()) {
            continue;
        }
        if let Some(record) = stored_record(&root, &hash)? {
            queue.extend(record.parents);
            continue;
        }
        let parcel = object_utils::load_parcel(&hash)?;
        for parent in &parcel.parents {
            queue.push_back(parent.clone());
        }
        parents_of.insert(hash, parcel.parents);
    }

    if parents_of.is_empty() {
        return Ok(0);
    }

    // Topologically order the missing parcels (parents before children) so a single forward
    // pass can assign generations. A parent's generation is either already stored or computed
    // earlier in this pass.
    let order = topo_order(&parents_of)?;

    let mut computed: HashMap<String, Record> = HashMap::new();
    for hash in &order {
        let parents = &parents_of[hash];
        let mut max_parent = 0;
        for parent in parents {
            let generation = match computed.get(parent) {
                Some(record) => record.generation,
                None => stored_record(&root, parent)?.map(|r| r.generation).unwrap_or(0),
            };
            max_parent = max_parent.max(generation);
        }
        // Compute the changed-path filter now, while the object caches are warm (a tree diff
        // against the first parent). Best-effort: if a tree is not present the filter stays
        // Unknown and is filled on the first query — never a reason to fail the build.
        let filter = compute_filter(hash, parents.first().map(String::as_str))
            .unwrap_or(PathFilter::Unknown);
        computed.insert(
            hash.clone(),
            Record { generation: max_parent + 1, parents: parents.clone(), filter },
        );
    }

    let count = computed.len();
    persist_records(&root, &computed)?;
    Ok(count)
}

/// Kahn's-algorithm topological order (oldest first) over a set of parcels given by their
/// parent lists. Parents outside the set (already recorded) are treated as roots for ordering
/// — their edges do not gate anything in the set. Falls back to the input order on a cycle,
/// which the caller's generation pass then still resolves defensively.
fn topo_order(parents_of: &HashMap<String, Vec<String>>) -> Result<Vec<String>, String> {
    // Children waiting on each in-set parent, and each node's count of in-set parents.
    let mut children: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut indegree: HashMap<&str, usize> = parents_of.keys().map(|h| (h.as_str(), 0)).collect();

    for (hash, parents) in parents_of {
        for parent in parents {
            if parents_of.contains_key(parent) {
                *indegree.get_mut(hash.as_str()).unwrap() += 1;
                children.entry(parent.as_str()).or_default().push(hash.as_str());
            }
        }
    }

    let mut ready: VecDeque<&str> =
        indegree.iter().filter(|(_, degree)| **degree == 0).map(|(hash, _)| *hash).collect();
    let mut order: Vec<String> = Vec::with_capacity(parents_of.len());

    while let Some(hash) = ready.pop_front() {
        order.push(hash.to_string());
        if let Some(kids) = children.get(hash) {
            for kid in kids {
                let degree = indegree.get_mut(kid).unwrap();
                *degree -= 1;
                if *degree == 0 {
                    ready.push_back(kid);
                }
            }
        }
    }

    if order.len() != parents_of.len() {
        // A cycle (corrupt warehouse): fall back to an arbitrary order. The generation pass
        // reads only already-stored parents, so it still terminates and produces usable numbers.
        return Ok(parents_of.keys().cloned().collect());
    }

    Ok(order)
}

// ---- changed-path filters (Graph 2) -------------------------------------------------------

/// Whether the file at `path` may have changed at `parcel_hash` relative to its first parent.
///
/// This is the primitive `blame`/`log -- <path>` use to skip parcels that did not touch the
/// path. A changed-path Bloom filter has no false negatives, so a `false` here is definitive —
/// the path did not change at this parcel, so the caller carries the previous version's
/// attribution forward without reading the tree at all. A `true` is only "maybe": the caller
/// does the real tree check, which a false positive makes redundant, never wrong. If the filter
/// has not been computed yet it is computed now and stored, so the first query pays and every
/// later one (for any file) is free.
///
/// Computing the filter diffs the parcel's tree against its parent's, which in a sparse store can
/// descend toward a sealed out-of-scope subtree the store never fetched. An object that is absent
/// (or otherwise unreadable) during that computation is absorbed into the honest "maybe changed"
/// answer here — the function is safe by construction for every caller, not only for `blame`,
/// which is why callers do not need to wrap it defensively.
///
/// # Arguments
/// * `parcel_hash` - The parcel to test.
/// * `path`        - The warehouse path of the file.
///
/// # Returns
/// * `Ok(bool)`    - `true` if the path may have changed (or the filter is uncomputable), else `false`.
/// * `Err(String)` - If the parcel record could not be resolved or the computed filter not stored.
pub fn path_maybe_changed(parcel_hash: &str, path: &str) -> Result<bool, String> {
    let root = file_utils::get_path_graph_root();
    let prefix = shard_prefix(parcel_hash);

    // Hot path: if the filter is already computed, decide inside the shard lock without cloning
    // the record. This is the per-parcel cost of a `blame` over a long history, so it must be
    // just a map lookup plus a Bloom probe. `Some(answer)` = decided; `None` = the filter is not
    // computed (or there is no record yet), handled off the hot path below.
    let decided = with_shard(&root, &prefix, |shard| {
        shard.records.get(parcel_hash).and_then(|record| match &record.filter {
            PathFilter::Bloom(bytes) => Some(bloom_contains(bytes, path)),
            PathFilter::TooLarge => Some(true),
            PathFilter::Unknown => None,
        })
    })?;
    if let Some(answer) = decided {
        return Ok(answer);
    }

    // Cold path: no record, or its filter has not been computed. Ensure the record exists
    // (parents + generation), compute the filter now, store it so later queries are free.
    let record = match stored_record(&root, parcel_hash)? {
        Some(record) => record,
        None => {
            node(parcel_hash)?; // self-heal the generation record
            stored_record(&root, parcel_hash)?.ok_or_else(|| {
                format!(
                    "Internal error: the commit-graph record for \"{}\" was not produced.",
                    parcel_hash
                )
            })?
        }
    };

    // Absorb an absent/unreadable object during the diff into `Unknown` — exactly as
    // `build_from_heads` does for the bulk path (`.unwrap_or(PathFilter::Unknown)`) — so a sparse
    // store's sealed out-of-scope subtree degrades this cold path to the honest "maybe" answer
    // rather than propagating the read error out of a query the caller expects to be total.
    let filter = compute_filter(parcel_hash, record.parents.first().map(String::as_str))
        .unwrap_or(PathFilter::Unknown);
    // An uncomputable filter stays unknown, and storing unknown over unknown would only rewrite
    // the shard on every query of this parcel.
    if !matches!(filter, PathFilter::Unknown) {
        let updated = Record {
            generation: record.generation,
            parents: record.parents,
            filter: filter.clone(),
        };
        persist_records(&root, &HashMap::from([(parcel_hash.to_string(), updated)]))?;
    }

    Ok(match filter {
        PathFilter::Bloom(bytes) => bloom_contains(&bytes, path),
        _ => true, // TooLarge (a root or a sweeping change) or Unknown (uncomputable) → maybe
    })
}

/// The most filters [`ensure_path_filters`] computes before persisting them. Each persist rewrites
/// every shard the batch touches, so a larger batch writes less in total; a smaller one loses
/// less when the walk is interrupted.
const FILTER_BATCH: usize = 4096;

/// Below this many missing filters, [`ensure_path_filters`] computes them on the calling thread:
/// one filter is a tree diff against the parent, cheap enough that a short chain does not pay
/// for spawning a worker per core.
const PARALLEL_FILTER_THRESHOLD: usize = 64;

/// Compute and store the changed-path filter of every parcel in `parcels` that lacks one, so a
/// walk that then calls [`path_maybe_changed`] on each of them finds every answer on the hot
/// path. Records missing altogether are computed first, from the newest parcel back, so one
/// ancestry walk covers them all. The filters are then computed in parallel and persisted
/// [`FILTER_BATCH`] at a time — each shard is rewritten once per batch, never once per parcel
/// (see the module docs for what that saves).
///
/// Purely an accelerator: a caller may ignore its error, because [`path_maybe_changed`] still
/// computes anything this left missing. A filter whose computation fails (an object absent from
/// a sparse store) stays unknown and is not stored, exactly as on the per-query path; a parcel
/// whose record cannot be computed is skipped.
///
/// # Arguments
/// * `parcels` - The parcels whose filters the caller is about to query: a first-parent chain,
///   oldest first, as `blame` walks it. Any other list is still handled correctly, but less of it
///   may be batched when an ancestry cannot be resolved.
///
/// # Returns
/// * `Ok(usize)`   - How many of `parcels`, from the front, have a record; every filter among them
///   that could be computed is stored. On a first-parent chain, no parcel past that count can
///   get a record while the store stays as it is: its ancestry holds the one that could not be
///   resolved, so [`path_maybe_changed`] on it walks that ancestry again only to fail where this
///   pass did. The count describes this call only: once the missing parcel arrives (a fetch, a
///   heal), the same parcels resolve, so it must not be kept across calls.
/// * `Err(String)` - If the cache lock was poisoned.
pub fn ensure_path_filters(parcels: &[String]) -> Result<usize, String> {
    let root = file_utils::get_path_graph_root();

    // Records first. Along a first-parent chain each parcel's ancestry contains every older
    // parcel's, so one `ensure` from the newest parcel records them all and persists once. When
    // that ancestry cannot be resolved (an unreadable parent in a partial store), the failed
    // `ensure` persists nothing; but resolvability only grows toward the root, so a binary search
    // finds the newest parcel that does resolve in a logarithmic number of walks, and its
    // `ensure` records everything below it. Retrying from every parcel instead would walk to the
    // same unreadable parent once per parcel above it — quadratic in the chain. Parcels left
    // without a record are left to the per-query path. (`ensure` on a recorded parcel is a
    // single lookup.)
    let mut recorded = parcels.len();
    if let Some(newest) = parcels.len().checked_sub(1) {
        if ensure(&root, &parcels[newest]).is_err() {
            // Invariant: every parcel below `resolved` is recorded; `parcels[unresolved]` fails.
            let (mut resolved, mut unresolved) = (0, newest);
            while resolved < unresolved {
                let mid = resolved + (unresolved - resolved) / 2;
                if ensure(&root, &parcels[mid]).is_ok() {
                    resolved = mid + 1;
                } else {
                    unresolved = mid;
                }
            }
            recorded = resolved;
        }
    }

    // One lookup per parcel that clones nothing, so a warm graph pays almost nothing here.
    let mut missing: Vec<(String, Record)> = Vec::new();
    for hash in parcels {
        let filter_unknown = with_shard(&root, &shard_prefix(hash), |shard| {
            shard.records.get(hash).map(|record| matches!(record.filter, PathFilter::Unknown))
        })?;
        if filter_unknown == Some(true) {
            if let Some(record) = stored_record(&root, hash)? {
                missing.push((hash.clone(), record));
            }
        }
    }

    let compute = |(hash, record): &(String, Record)| {
        compute_filter(hash, record.parents.first().map(String::as_str))
            .unwrap_or(PathFilter::Unknown)
    };
    for batch in missing.chunks(FILTER_BATCH) {
        let filters = if batch.len() < PARALLEL_FILTER_THRESHOLD {
            batch.iter().map(compute).collect()
        } else {
            fanout_utils::fanout_map(batch, compute)
        };
        let updated: HashMap<String, Record> = batch
            .iter()
            .zip(filters)
            .filter(|(_, filter)| !matches!(filter, PathFilter::Unknown))
            .map(|((hash, record), filter)| {
                (
                    hash.clone(),
                    Record {
                        generation: record.generation,
                        parents: record.parents.clone(),
                        filter,
                    },
                )
            })
            .collect();
        persist_records(&root, &updated)?;
    }
    Ok(recorded)
}

/// Compute a parcel's changed-path filter: the file paths that differ between the parcel's tree
/// and its first parent's (every path, when it is a root). Past [`CHANGED_PATH_MAX`] changed
/// paths a filter is not worth keeping — the parcel then reads as "maybe" for every path.
fn compute_filter(parcel_hash: &str, first_parent: Option<&str>) -> Result<PathFilter, String> {
    let new_tree = object_utils::load_parcel(parcel_hash)?.tree_hash;
    let old_tree = match first_parent {
        Some(parent) => Some(object_utils::load_parcel(parent)?.tree_hash),
        None => None,
    };

    let mut changed: HashSet<String> = HashSet::new();
    match diff_trees(old_tree.as_deref(), Some(&new_tree), "", &mut changed) {
        Ok(()) => Ok(PathFilter::Bloom(build_bloom(&changed))),
        Err(DiffLimit::TooManyPaths) => Ok(PathFilter::TooLarge),
        Err(DiffLimit::Read(e)) => Err(e),
    }
}

/// Reasons a tree diff stops early.
enum DiffLimit {
    /// More than [`CHANGED_PATH_MAX`] paths changed — the filter is abandoned as not worth it.
    TooManyPaths,
    /// An object could not be read.
    Read(String),
}

impl From<String> for DiffLimit {
    fn from(error: String) -> Self {
        DiffLimit::Read(error)
    }
}

/// Collect into `changed` the file paths that differ between two trees, descending only into
/// subtrees whose hashes differ — an identical subtree hash means nothing under it changed, the
/// heart of a cheap tree diff. Bails out with [`DiffLimit::TooManyPaths`] once past the cap.
fn diff_trees(
    old: Option<&str>,
    new: Option<&str>,
    prefix: &str,
    changed: &mut HashSet<String>,
) -> Result<(), DiffLimit> {
    if old == new {
        return Ok(()); // identical subtree (or absent on both sides) — nothing changed here
    }
    if changed.len() > CHANGED_PATH_MAX {
        return Err(DiffLimit::TooManyPaths);
    }

    let old_tree = match old {
        Some(hash) => Some(object_utils::load_tree(hash)?),
        None => None,
    };
    let new_tree = match new {
        Some(hash) => Some(object_utils::load_tree(hash)?),
        None => None,
    };

    // Files: added, removed, or modified all count as a change at that path.
    let old_files: HashMap<&str, &str> = old_tree
        .iter()
        .flat_map(|tree| tree.get_files())
        .map(|(name, item)| (name.as_str(), item.hash.as_str()))
        .collect();
    let new_files: HashMap<&str, &str> = new_tree
        .iter()
        .flat_map(|tree| tree.get_files())
        .map(|(name, item)| (name.as_str(), item.hash.as_str()))
        .collect();

    for (name, hash) in &new_files {
        if old_files.get(name) != Some(hash) {
            insert_changed(changed, join_path(prefix, name))?;
        }
    }
    for name in old_files.keys() {
        if !new_files.contains_key(name) {
            insert_changed(changed, join_path(prefix, name))?;
        }
    }

    // Subtrees: recurse only where the hash differs. A subtree on one side only means every file
    // under it was added or removed — the recursion collects them all (bounded by the cap).
    let old_subtrees: HashMap<&str, &str> = old_tree
        .iter()
        .flat_map(|tree| tree.get_subtrees())
        .map(|(name, item)| (name.as_str(), item.hash.as_str()))
        .collect();
    let new_subtrees: HashMap<&str, &str> = new_tree
        .iter()
        .flat_map(|tree| tree.get_subtrees())
        .map(|(name, item)| (name.as_str(), item.hash.as_str()))
        .collect();

    let mut names: HashSet<&str> = HashSet::new();
    names.extend(old_subtrees.keys().copied());
    names.extend(new_subtrees.keys().copied());
    for name in names {
        diff_trees(
            old_subtrees.get(name).copied(),
            new_subtrees.get(name).copied(),
            &join_path(prefix, name),
            changed,
        )?;
    }

    Ok(())
}

/// Add a changed path, enforcing the cap so a huge diff cannot balloon the set unbounded.
fn insert_changed(changed: &mut HashSet<String>, path: String) -> Result<(), DiffLimit> {
    changed.insert(path);
    if changed.len() > CHANGED_PATH_MAX {
        return Err(DiffLimit::TooManyPaths);
    }
    Ok(())
}

/// Join a path prefix and an entry name (`""` prefix yields the bare name).
fn join_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() { name.to_string() } else { format!("{}/{}", prefix, name) }
}

/// Build a changed-path Bloom filter over a set of paths, its bit count sized to the count.
fn build_bloom(paths: &HashSet<String>) -> Vec<u8> {
    let bits = (paths.len().max(1) * CHANGED_PATH_BITS_PER_ELEMENT).max(8);
    let byte_len = bits.div_ceil(8);
    let nbits = (byte_len * 8) as u64;
    let mut filter = vec![0u8; byte_len];
    for path in paths {
        for probe in bloom_probes(path, nbits) {
            filter[(probe / 8) as usize] |= 1 << (probe % 8);
        }
    }
    filter
}

/// Whether a Bloom filter possibly contains `path` (every probe bit set). No false negatives:
/// a path that was inserted always reads back as present.
fn bloom_contains(filter: &[u8], path: &str) -> bool {
    let nbits = (filter.len() * 8) as u64;
    if nbits == 0 {
        return true; // an empty filter carries no information → "maybe"
    }
    bloom_probes(path, nbits).all(|probe| filter[(probe / 8) as usize] & (1 << (probe % 8)) != 0)
}

/// The bit positions a path probes, by double hashing (two FNV-1a variants). Deterministic and
/// self-contained, so a filter read back off disk probes exactly as it was built.
fn bloom_probes(path: &str, nbits: u64) -> impl Iterator<Item = u64> {
    let h1 = fnv1a(path.as_bytes(), 0xcbf2_9ce4_8422_2325);
    let h2 = fnv1a(path.as_bytes(), 0x8422_2325_cbf2_9ce4) | 1; // odd, so the stride covers all bits
    (0..CHANGED_PATH_PROBES).map(move |i| h1.wrapping_add(i.wrapping_mul(h2)) % nbits)
}

/// FNV-1a 64-bit hash with a seedable offset basis.
fn fnv1a(bytes: &[u8], seed: u64) -> u64 {
    let mut hash = seed;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_debug_build_narrows_the_shards() {
        assert_eq!(shard_prefix_len_when(true, Some("1")), 1);
        assert_eq!(shard_prefix_len_when(false, Some("1")), SHARD_PREFIX_LEN);
        assert_eq!(shard_prefix_len_when(true, None), SHARD_PREFIX_LEN);
        assert_eq!(shard_prefix_len_when(true, Some("0")), SHARD_PREFIX_LEN);
        assert_eq!(shard_prefix_len_when(true, Some("3")), SHARD_PREFIX_LEN);
    }

    #[test]
    fn a_shard_round_trips_through_serialization() {
        let hash_a = "aa".repeat(32);
        let hash_b = "bb".repeat(32);
        let hash_c = "cc".repeat(32);
        let mut records = HashMap::new();
        records.insert(
            hash_a.clone(),
            Record { generation: 1, parents: vec![], filter: PathFilter::Unknown },
        );
        records.insert(
            hash_b.clone(),
            Record {
                generation: 2,
                parents: vec![hash_a.clone()],
                filter: PathFilter::Bloom(vec![1, 2, 3, 4]),
            },
        );
        records.insert(
            hash_c.clone(),
            Record { generation: 3, parents: vec![hash_b.clone()], filter: PathFilter::TooLarge },
        );

        let parsed = parse_shard(&serialize_shard(&records));

        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[&hash_a].generation, 1);
        assert!(parsed[&hash_a].parents.is_empty());
        assert_eq!(parsed[&hash_a].filter, PathFilter::Unknown);
        assert_eq!(parsed[&hash_b].generation, 2);
        assert_eq!(parsed[&hash_b].parents, vec![hash_a]);
        assert_eq!(parsed[&hash_b].filter, PathFilter::Bloom(vec![1, 2, 3, 4]));
        assert_eq!(parsed[&hash_c].filter, PathFilter::TooLarge);
    }

    #[test]
    fn a_foreign_or_short_shard_reads_as_empty_not_an_error() {
        assert!(parse_shard(b"").is_empty());
        assert!(parse_shard(b"NOTAGRPH____").is_empty());
        // Right magic, unknown version.
        let mut bytes = GRAPH_MAGIC.to_vec();
        bytes.extend_from_slice(&999u32.to_le_bytes());
        assert!(parse_shard(&bytes).is_empty());
    }

    /// A small shard of two records, one with a parent, for the damage tests below.
    fn sample_shard() -> Vec<u8> {
        let mut records = HashMap::new();
        records.insert(
            "aa".repeat(32),
            Record { generation: 1, parents: vec![], filter: PathFilter::Unknown },
        );
        records.insert(
            "ab".repeat(32),
            Record {
                generation: 2,
                parents: vec!["aa".repeat(32)],
                filter: PathFilter::Bloom(vec![9; 16]),
            },
        );
        let bytes = serialize_shard(&records);
        assert_eq!(parse_shard(&bytes).len(), 2, "sanity: the undamaged shard parses back whole");
        bytes
    }

    /// Re-seal `body` (header plus records, no checksum) with a valid checksum, so a test can
    /// reach the checks that run *after* the checksum has passed.
    fn sealed(body: &[u8]) -> Vec<u8> {
        let mut bytes = body.to_vec();
        bytes.extend_from_slice(blake3::hash(body).as_bytes());
        bytes
    }

    // Shards are published without a durability barrier, so after a power loss one may be torn
    // in any of these ways. Each must read as empty — never as its readable-looking records,
    // which the checksum exists to stop being trusted.

    #[test]
    fn a_shard_with_a_flipped_body_byte_reads_as_empty() {
        let mut bytes = sample_shard();
        // The first record's generation word: without the checksum this parses as a valid
        // record carrying the wrong generation.
        bytes[HEADER_LEN + HASH_LEN] ^= 0x01;
        assert!(parse_shard(&bytes).is_empty());
    }

    #[test]
    fn a_shard_with_a_zeroed_middle_region_reads_as_empty() {
        let mut bytes = sample_shard();
        let middle = bytes.len() / 2;
        bytes[middle - 8..middle + 8].fill(0);
        assert!(parse_shard(&bytes).is_empty());
    }

    #[test]
    fn a_shard_with_a_truncated_tail_reads_as_empty() {
        let bytes = sample_shard();
        assert!(parse_shard(&bytes[..bytes.len() - 1]).is_empty());
        assert!(parse_shard(&bytes[..bytes.len() - CHECKSUM_LEN]).is_empty());
    }

    #[test]
    fn a_checksummed_shard_with_a_record_running_past_its_body_reads_as_empty() {
        // A correctly sealed shard whose last record is cut short, at each of its three bounds
        // checks: the earlier, complete record must not be kept either — a partly readable shard
        // is not a source of records. Records are serialized in map order, so the complete one
        // is appended by hand to keep which record is cut deterministic.
        let mut whole = HashMap::new();
        whole.insert(
            "aa".repeat(32),
            Record { generation: 1, parents: vec![], filter: PathFilter::Unknown },
        );
        let mut cut = HashMap::new();
        cut.insert(
            "ab".repeat(32),
            Record {
                generation: 2,
                parents: vec!["aa".repeat(32)],
                filter: PathFilter::Bloom(vec![9; 16]),
            },
        );
        let whole_bytes = serialize_shard(&whole);
        let cut_bytes = serialize_shard(&cut);
        let mut body = whole_bytes[..whole_bytes.len() - CHECKSUM_LEN].to_vec();
        let cut_record = &cut_bytes[HEADER_LEN..cut_bytes.len() - CHECKSUM_LEN];

        // Inside the Bloom filter, inside the parent list, and inside the fixed hash/generation head.
        for keep in [cut_record.len() - 3, HASH_LEN + 4 + 1 + 10, HASH_LEN - 1] {
            let mut damaged = body.clone();
            damaged.extend_from_slice(&cut_record[..keep]);
            assert!(parse_shard(&sealed(&damaged)).is_empty(), "a record cut to {} bytes", keep);
        }
        body.extend_from_slice(cut_record);
        assert_eq!(parse_shard(&sealed(&body)).len(), 2, "sanity: the uncut pair parses whole");
    }

    #[test]
    fn a_version_1_shard_reads_as_empty() {
        let bytes = sample_shard();
        let mut body = bytes[..bytes.len() - CHECKSUM_LEN].to_vec();
        body[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert!(parse_shard(&sealed(&body)).is_empty());
    }

    #[test]
    fn an_empty_but_sealed_shard_parses_to_no_records() {
        let bytes = serialize_shard(&HashMap::new());
        assert_eq!(bytes.len(), HEADER_LEN + CHECKSUM_LEN);
        assert!(parse_verified_shard(&bytes).is_some_and(|records| records.is_empty()));
    }

    #[test]
    fn shard_prefix_matches_the_object_fan_out_width() {
        let hash = "9c423b8".to_string() + &"0".repeat(57);
        assert_eq!(shard_prefix(&hash), "9c");
        assert_eq!(shard_prefix(&hash).len(), SHARD_PREFIX_LEN);
    }

    #[test]
    fn topo_order_places_every_parent_before_its_children() {
        // a <- b <- c, plus a <- d (a diamond-ish shape).
        let parents_of: HashMap<String, Vec<String>> =
            [("a", vec![]), ("b", vec!["a"]), ("c", vec!["b"]), ("d", vec!["a"])]
                .into_iter()
                .map(|(h, ps)| (h.to_string(), ps.into_iter().map(String::from).collect()))
                .collect();

        let order = topo_order(&parents_of).unwrap();
        let at = |h: &str| order.iter().position(|x| x == h).unwrap();

        assert_eq!(order.len(), 4);
        assert!(at("a") < at("b"), "a before b");
        assert!(at("b") < at("c"), "b before c");
        assert!(at("a") < at("d"), "a before d");
    }

    #[test]
    fn changed_path_bloom_has_no_false_negatives_and_a_low_false_positive_rate() {
        // A realistic spread of changed paths for one commit.
        let paths: HashSet<String> =
            (0..200).map(|i| format!("src/module{}/file{}.rs", i % 11, i)).collect();
        let filter = build_bloom(&paths);

        // Every inserted path MUST read back as present — this is the property blame relies on.
        for path in &paths {
            assert!(bloom_contains(&filter, path), "false negative for {}", path);
        }

        // Paths never inserted should almost always be absent (10 bits/elem, 7 probes ≈ 1%).
        let trials = 3000;
        let false_positives = (0..trials)
            .filter(|i| bloom_contains(&filter, &format!("never/inserted/path-{}.txt", i)))
            .count();
        assert!(
            false_positives < trials / 20,
            "false-positive rate too high: {}/{}",
            false_positives,
            trials
        );
    }

    #[test]
    fn changed_path_bloom_distinguishes_a_present_from_an_absent_path() {
        let paths: HashSet<String> =
            ["a/b.txt".to_string(), "c/d/e.rs".to_string()].into_iter().collect();
        let filter = build_bloom(&paths);
        assert!(bloom_contains(&filter, "a/b.txt"));
        assert!(bloom_contains(&filter, "c/d/e.rs"));
        assert!(!bloom_contains(&filter, "a/b.rs"), "a near-miss path is (almost surely) absent");
    }

    #[test]
    fn topo_order_falls_back_without_looping_on_a_cycle() {
        // A corrupt warehouse: x and y are each other's parent. The order must still return
        // (the generation pass then reads only stored parents, so it stays terminating).
        let parents_of: HashMap<String, Vec<String>> = [("x", vec!["y"]), ("y", vec!["x"])]
            .into_iter()
            .map(|(h, ps)| (h.to_string(), ps.into_iter().map(String::from).collect()))
            .collect();

        let order = topo_order(&parents_of).unwrap();
        assert_eq!(order.len(), 2);
    }

    /// Two graph roots whose names differ only in a byte that is not UTF-8 keep apart in the shard
    /// cache: a lossy key would spell both alike and serve one warehouse the other's records.
    #[cfg(unix)]
    #[test]
    fn graph_roots_differing_only_in_a_byte_that_is_not_utf8_have_their_own_cache_keys() {
        use std::os::unix::ffi::OsStrExt;

        let one = Path::new(std::ffi::OsStr::from_bytes(b"graph-\xff"));
        let other = Path::new(std::ffi::OsStr::from_bytes(b"graph-\xfe"));
        assert_ne!(cache_key(one, "ab"), cache_key(other, "ab"));
        assert_eq!(cache_key(one, "ab"), cache_key(one, "ab"));
    }

    /// A fresh scratch directory for one test, unique per process and per test name.
    fn scratch_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("forklift-graph-{}-{}", name, std::process::id()));
        let _ = file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn a_shard_that_cannot_be_written_is_not_an_error() {
        // The graph is a cache: a full or read-only disk must not fail the query that computed
        // the records. A read-only graph root makes the shard write fail while its read is an
        // ordinary NotFound; the persist still succeeds and the record stays resident.
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch_dir("unwritable");
        let root_path = dir.join("graph");
        std::fs::create_dir_all(&root_path).unwrap();
        std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(0o555)).unwrap();
        if std::fs::File::create(root_path.join("probe")).is_ok() {
            // Running as root: permissions cannot make the write fail, so there is nothing to test.
            std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(0o755)).unwrap();
            let _ = file_utils::remove_dir_all(&dir);
            return;
        }
        let root = root_path.clone();

        let hash = "cd".repeat(32);
        let mut new = HashMap::new();
        new.insert(
            hash.clone(),
            Record { generation: 1, parents: vec![], filter: PathFilter::Unknown },
        );
        let persisted = persist_records(&root, &new);
        let resident = stored_record(&root, &hash).unwrap().map(|r| r.generation);
        let written = root_path.join("cd").exists();
        std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = file_utils::remove_dir_all(&dir);

        assert!(
            persisted.is_ok(),
            "a failed shard write must not fail the persist: {:?}",
            persisted
        );
        assert_eq!(resident, Some(1), "the record must stay resident after its write failed");
        assert!(!written, "sanity: the read-only root blocked the write");
    }

    #[cfg(unix)]
    #[test]
    fn a_shard_that_cannot_be_read_is_never_written_over() {
        // A shard file that exists but fails to read (here: no read permission; in the field a
        // transient EMFILE or EIO) may still hold valid records. The persist must not fail, and
        // it must not replace the file with a copy holding only the new records.
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch_dir("unreadable");
        let root_path = dir.join("graph");
        std::fs::create_dir_all(&root_path).unwrap();
        let root = root_path.clone();

        let mut kept = HashMap::new();
        kept.insert(
            "ef".repeat(32),
            Record { generation: 3, parents: vec![], filter: PathFilter::Unknown },
        );
        let original = serialize_shard(&kept);
        let shard_file = root_path.join("ef");
        std::fs::write(&shard_file, &original).unwrap();
        std::fs::set_permissions(&shard_file, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&shard_file).is_ok() {
            // Running as root: permissions cannot make the read fail, so there is nothing to test.
            let _ = file_utils::remove_dir_all(&dir);
            return;
        }

        let mut new = HashMap::new();
        new.insert(
            format!("ef{}", "01".repeat(31)),
            Record { generation: 1, parents: vec![], filter: PathFilter::Unknown },
        );
        let persisted = persist_records(&root, &new);
        std::fs::set_permissions(&shard_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let after = std::fs::read(&shard_file).unwrap();
        let _ = file_utils::remove_dir_all(&dir);

        assert!(
            persisted.is_ok(),
            "an unreadable shard must not fail the persist: {:?}",
            persisted
        );
        assert_eq!(after, original, "an unreadable shard must never be written over");
    }

    #[test]
    fn the_filter_pass_records_below_an_unresolvable_ancestry_in_logarithmic_walks() {
        // A merge whose second parent is not in the store: every parcel from it up has an
        // ancestry `ensure` cannot finish, and a failed `ensure` persists nothing. The pass must
        // not walk back to the same missing parent once per parcel above it (quadratic in the
        // chain), and it must still record every parcel below the merge, whose ancestry is whole.
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::globals::StorageRootScope;
        use crate::model::parcel::Parcel;

        let dir = scratch_dir("unresolvable");
        let _scope = StorageRootScope::enter(&dir);
        let store = |parents: Vec<String>, tag: &str| -> String {
            let parcel = Parcel {
                tree_hash: "0".repeat(64),
                parents,
                actions: vec![],
                description: Some(tag.to_string()),
            };
            let mut object = LooseObjectBuilder::build_parcel(&parcel);
            let hash = object.hash.clone();
            object.store().unwrap();
            hash
        };

        const BELOW: usize = 30;
        const ABOVE: usize = 50;
        let mut chain = vec![store(vec![], "root")];
        for i in 0..BELOW {
            let next = store(vec![chain.last().unwrap().clone()], &format!("below {i}"));
            chain.push(next);
        }
        let merge = store(vec![chain.last().unwrap().clone(), "f".repeat(64)], "merge");
        chain.push(merge);
        for i in 0..ABOVE {
            let next = store(vec![chain.last().unwrap().clone()], &format!("above {i}"));
            chain.push(next);
        }

        ENSURE_CALLS.with(|calls| calls.set(0));
        let result = ensure_path_filters(&chain[1..]);
        let walks = ENSURE_CALLS.with(|calls| calls.get());
        let graph_root = file_utils::get_path_graph_root();
        let recorded: Vec<bool> =
            chain.iter().map(|hash| stored_record(&graph_root, hash).unwrap().is_some()).collect();
        drop(_scope);
        let _ = file_utils::remove_dir_all(&dir);

        assert_eq!(
            result,
            Ok(BELOW),
            "the pass must report the parcels below the unreadable merge as the recorded ones"
        );
        // One failed walk from the newest parcel, then a binary search over the rest: about
        // log2(81) more, against one per parcel above the merge if every parcel retried.
        assert!(
            walks <= 1 + 8,
            "the pass must find the resolvable boundary in a logarithmic number of walks; it made {walks}"
        );
        assert!(
            recorded[..=BELOW].iter().all(|r| *r),
            "every parcel below the unreadable merge must be recorded by the pass: {:?}",
            recorded
        );
        assert!(
            recorded[BELOW + 1..].iter().all(|r| !*r),
            "sanity: no parcel from the merge up can be recorded: {:?}",
            recorded
        );
    }

    #[test]
    fn a_snapshot_from_before_an_eviction_never_marks_the_reloaded_shard_clean() {
        // A persist snapshots a shard, writes it off the lock, then marks it clean if its version
        // is unchanged. If the shard is evicted and reloaded in that gap, and the reloaded copy
        // takes a record of its own, the stale snapshot must not mark it clean: that record is
        // in no file yet, and a clean shard is never written again.
        let dir = scratch_dir("aba");
        let root = dir.join("graph");
        let record = Record { generation: 1, parents: vec![], filter: PathFilter::Unknown };
        let first = "ab".repeat(32);
        let second = format!("ab{}", "cd".repeat(31));

        let (_, stale) = with_shard(&root, "ab", |shard| stage_records(shard, [(&first, &record)]))
            .unwrap()
            .expect("a fresh shard is writable");
        cache().lock().unwrap().shards.remove(&cache_key(&root, "ab"));
        with_shard(&root, "ab", |shard| stage_records(shard, [(&second, &record)]))
            .unwrap()
            .expect("a fresh shard is writable");
        mark_clean(&root, "ab", stale).unwrap();

        let dirty = with_shard(&root, "ab", |shard| shard.dirty).unwrap();
        cache().lock().unwrap().shards.remove(&cache_key(&root, "ab"));
        let _ = file_utils::remove_dir_all(&dir);
        assert!(
            dirty,
            "a snapshot taken before the eviction must not mark the reloaded shard clean"
        );
    }

    /// Forgetting a warehouse drops its shards, a dirty one unwritten, and no other warehouse's.
    ///
    /// Revert: `pack_utils::forget_warehouse` stops calling [`forget_shards`] → the record of the
    /// warehouse forgotten is still answered → red.
    #[test]
    fn forgetting_a_warehouse_drops_its_shards_alone() {
        let dir = scratch_dir("forget");
        let hash = "ab".repeat(32);
        let record = Record { generation: 1, parents: vec![], filter: PathFilter::Unknown };
        let root_of = |name: &str| {
            let _scope = crate::globals::StorageRootScope::enter(&dir.join(name));
            file_utils::get_path_graph_root()
        };
        let (forgotten, kept) = (root_of("w"), root_of("w2"));
        for root in [&forgotten, &kept] {
            with_shard(root, "ab", |shard| stage_records(shard, [(&hash, &record)])).unwrap();
        }

        {
            let _scope = crate::globals::StorageRootScope::enter(&dir.join("w"));
            crate::util::pack_utils::forget_warehouse();
        }

        assert!(stored_record(&forgotten, &hash).unwrap().is_none());
        assert!(stored_record(&kept, &hash).unwrap().is_some());
        let _ = file_utils::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_persists_to_one_shard_never_lose_a_record() {
        // P2 stress: many threads persist distinct records that all hash into the *same* shard,
        // so they contend on the out-of-lock shard load, the re-lock insert, and the double-load
        // race. The invariant the restructure must keep is that the resident shard (what every
        // read consults) never drops a record *while resident*: the first insert of a shard wins,
        // and a thread that finds the shard already resident *adds* to it rather than replacing
        // it. (The on-disk copy is deliberately last-write-wins; if the shard is later evicted and
        // reloaded from a stale on-disk copy, the reloaded resident copy can transiently lack a
        // racing writer's record — covered by the same self-heal as any other missing record
        // (object-walk recompute), so this checks the authoritative in-memory copy via
        // `stored_record` within one residency, not across an evict/reload.)
        let root = std::env::temp_dir().join(format!("forklift-graph-conc-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&root);

        const THREADS: u64 = 8;
        const PER_THREAD: u64 = 64;

        std::thread::scope(|scope| {
            for t in 0..THREADS {
                let root = root.clone();
                scope.spawn(move || {
                    // Every hash shares the prefix "ab", so all records target the one shard —
                    // maximal contention on that shard's load/insert/flush path.
                    let batch: HashMap<String, Record> = (0..PER_THREAD)
                        .map(|i| {
                            let n = t * 100_000 + i;
                            (
                                format!("ab{:062x}", n),
                                Record {
                                    generation: (n + 1) as u32,
                                    parents: vec![],
                                    filter: PathFilter::Unknown,
                                },
                            )
                        })
                        .collect();
                    persist_records(&root, &batch).expect("persist under contention");
                });
            }
        });

        // Every record from every thread must read back with exactly its stored generation.
        for t in 0..THREADS {
            for i in 0..PER_THREAD {
                let n = t * 100_000 + i;
                let record = stored_record(&root, &format!("ab{:062x}", n))
                    .expect("read back")
                    .unwrap_or_else(|| panic!("record {n} was lost under concurrent persists"));
                assert_eq!(record.generation, (n + 1) as u32, "record {n} corrupted");
            }
        }

        file_utils::remove_dir_all(&root).ok();
    }
}
