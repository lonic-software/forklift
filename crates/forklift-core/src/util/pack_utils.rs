//! Packing the loose object store into bounded packs (DESIGN.html §4.5, object-store
//! scaling phase 1 — see `docs/OBJECT_STORE_SCALING.md`).
//!
//! Every object is normally its own zstd-compressed file (`file_utils::write_object_to_file`).
//! At git.git scale that is ~400k tiny files: each pays filesystem slack, and a whole-history
//! walk does that many random `open`+`read`s. `compact` sweeps the loose set into a handful of
//! **packs** — an append-only data file plus a sorted index — so a read is a binary search in one
//! fanout bucket of a mapped index and one slice at an offset, and the store is a few large files
//! instead of a sea of small ones. An index is validated bucket by bucket as reads touch it, so a
//! command's cost follows the objects it reads, not the size of the store (`index_format`).
//!
//! Two invariants keep this safe and aligned with Forklift's philosophy:
//!
//! * **Packs are plural and bounded.** A pack rolls over at a size *or* object-count threshold,
//!   so no single pack (or its index) grows without bound — the same promise the per-directory
//!   inventory makes for staging. RAM for lookups is O(packed object count), never O(store bytes).
//! * **Durable before destructive.** A loose object is deleted only after the pack that now holds
//!   it is fully written, fsynced and renamed into place *and the pack directory is fsynced* (so
//!   the rename survives power loss, not just a process crash). A crash at any point leaves every
//!   object readable (loose, packed, or — harmlessly — both).
//!
//! A pack record is one of two kinds (phase 2, §9.1 #1): a **full** object (its zstd blob,
//! byte-identical to the loose file) or a **delta** — the object encoded as its difference
//! from a similar *base* already in the store, via the same zstd-dictionary machinery bundles
//! use for transport (`delta_utils`). Deltas collapse the version-to-version redundancy git's
//! packs exploit — a file edited many times costs one full copy plus small deltas, not a full
//! copy per version. A delta is only ever kept when it is smaller than the full blob. Every read
//! out of a pack — a full record or a reconstructed delta alike — is re-hashed and checked
//! against the object's address before it is returned (`resolve_record` →
//! `object_utils::verify_object_bytes`), so a corrupt record or a delta rebuilt against the wrong
//! base can only fail a read, never return wrong bytes silently.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use crate::enums::object_type::ObjectType;
use crate::model::object::loose_object::LooseObject;

use crate::util::signature_table::{self, FILE_EXTENSION_SIGNATURE_TABLE, SignatureTable};
use crate::util::taint_utils::DurablePath;
use crate::util::{
    applied_redactions, audit_utils, bundle_utils, byte_utils, delta_utils, fanout_utils,
    file_utils, graph_utils, lock_utils, object_utils, pallet_utils, redaction_deleter, sign_utils,
    whole_objects,
};

/// The folder under the object store that holds packs.
pub(crate) const FOLDER_NAME_PACK: &str = "pack";

/// The extension of a pack's data file (concatenated object blobs). `pub(crate)` so the taint
/// shapes (`taint_utils`) and the durability-taint recovery walk (`recovery_utils`) can
/// recognize a recorded taint path as a pack file without duplicating the literal.
pub(crate) const FILE_EXTENSION_PACK_DATA: &str = "pack";

/// The extension of a pack's index file (sorted hash → offset/length records). `pub(crate)` for
/// the same reason as [`FILE_EXTENSION_PACK_DATA`].
pub(crate) const FILE_EXTENSION_PACK_INDEX: &str = "idx";

/// Magic + version prefixing a pack data file (so a truncated or foreign file is rejected).
const PACK_DATA_MAGIC: &[u8; 8] = b"FORKPACK";

/// Magic + version prefixing a pack index file.
const PACK_INDEX_MAGIC: &[u8; 8] = b"FORKPIDX";

/// The pack format version, shared by the data file and the index. Version 3 (FORK-118) added the
/// index's fanout table; versions 1 and 2 are refused by name, never read (see
/// [`index_format`]). Bump on any further incompatible layout change.
const PACK_FORMAT_VERSION: u32 = 3;

/// Record kinds: every data record leads with one of these bytes.
/// A full object: the kind byte is followed by the object's zstd blob (as a loose file holds).
const RECORD_FULL: u8 = 0;
/// A delta: the kind byte is followed by `base hash (32) || target length (VLQ) || zstd delta`.
const RECORD_DELTA: u8 = 1;

/// How many recently-written objects a new object may be deltated against. Objects are packed
/// in size order, so the window holds similar-sized neighbours — the pairs most likely to
/// delta well. Bounding it keeps compaction O(objects × window), not O(objects²), and caps
/// the delta attempts per object.
const DELTA_WINDOW: usize = 10;

/// Evict the delta window down to this many resident bytes, so a run of large objects cannot
/// make the window (which holds each candidate base decompressed) grow without bound.
const DELTA_WINDOW_MEMORY: usize = 64 * 1024 * 1024;

/// Objects larger than this are always stored full and never used as (or offered a) delta
/// base — deltating huge blobs costs more RAM/CPU than it saves, and it bounds window memory.
/// Shared with `bundle_utils` and, crucially, enforced on the *read* side by
/// `delta_utils::decompress_delta`, where it is the decompression-bomb bound.
use crate::util::delta_utils::MAX_DELTA_TARGET_BYTES as MAX_DELTA_OBJECT_SIZE;
use crate::util::progress_utils::Progress;

/// The longest delta chain a compaction encodes. Reconstructing a delta reads its base, so this
/// bounds that recursion, as `bundle_utils::MAX_DELTA_CHAIN` does for bundles. A window base's
/// depth is known when it is chosen; a path base's comes from [`true_depth`]. A delta copied as it
/// is keeps the depth it had.
const MAX_DELTA_CHAIN: u32 = 50;

/// The length of a pack data file header: magic (8) + version (4).
const PACK_DATA_HEADER_LEN: u64 = 12;

/// An object hash is a Blake3 digest: 32 raw bytes (64 hex characters).
pub(crate) const HASH_LEN: usize = 32;

/// One index record: the 32-byte hash, then the u64 offset and u64 length of the blob in
/// the data file. Records are stored sorted by hash so a lookup is a binary search.
const INDEX_RECORD_LEN: usize = HASH_LEN + 8 + 8;

/// Roll a pack over once its data file reaches this size, so no single pack is unbounded.
const PACK_ROLLOVER_BYTES: u64 = 512 * 1024 * 1024;

/// Roll a pack over once it holds this many objects, so no single index is unbounded (an
/// index's size — and the RAM to hold it — scales with object *count*, not their bytes; a
/// pack full of tiny tree objects would otherwise carry a huge index).
pub(crate) const PACK_ROLLOVER_OBJECTS: usize = 100_000;

/// The largest native-pack data section a transport bundle may declare. A writer rolls after
/// crossing `PACK_ROLLOVER_BYTES`, so the record that crosses it may itself be one maximal object.
/// Keeping the import cap derived from those two writer bounds prevents a hostile bundle from
/// turning one declared section length into an unbounded disk-fill stream.
pub(crate) const MAX_TRANSPORT_PACK_BYTES: u64 =
    PACK_ROLLOVER_BYTES + object_utils::MAX_OBJECT_BYTES as u64 + 2 * 1024 * 1024;

/// The largest native-pack index section a transport bundle may declare: the exact length of an
/// index holding `PACK_ROLLOVER_OBJECTS` records, the most one writer carries before it rolls,
/// computed by the same function the writer and the reader use.
pub(crate) const MAX_TRANSPORT_INDEX_BYTES: u64 = index_format::index_len(PACK_ROLLOVER_OBJECTS);

/// Bound the number of native packs in one bundle independently of its byte lengths. Real bundle
/// builders need one pack per ~512 MiB or 100k objects; 4096 leaves enormous headroom while keeping
/// a hostile count from allocating an unbounded section table.
pub(crate) const MAX_TRANSPORT_PACKS: usize = 4096;

/// The fan-out folder sampled to estimate the loose object count for auto-maintenance (git's
/// `gc --auto` trick: count one folder, multiply by the 256 folders). Any fixed folder works —
/// hashes are uniform.
const AUTO_SAMPLE_FOLDER: &str = "17";

/// Loose-object count above which a background incremental compaction is due (git's default).
const AUTO_LOOSE_THRESHOLD: usize = 6700;

/// Pack count above which a background consolidating repack is due.
const AUTO_PACK_THRESHOLD: usize = 20;

/// Count of signature tables below the bound above which a background incremental compaction is
/// due, to merge them (FORK-333). Full tables never count: there is nothing to merge them into.
const AUTO_SIGNATURE_TABLE_THRESHOLD: usize = 20;

/// The maintenance a warehouse is due for — decided cheaply by [`auto_compaction_action`].
pub enum AutoCompaction {
    /// Nothing to do.
    None,
    /// Enough loose objects have accumulated to pack them (`compact`).
    Incremental,
    /// Enough packs have accumulated to consolidate them (`compact --all`).
    Repack,
}

/// Decide, cheaply, whether background object-store maintenance is due — the recurring
/// counterpart of `git import`'s one-shot compaction (git's `gc --auto`). It does **not** scan
/// the whole store: it estimates the loose count from one fan-out folder × 256 and counts
/// packs. The caller runs the returned action in the background. Opt out with
/// `maintenance.auto = false`.
///
/// # Returns
/// * `Ok(AutoCompaction)` - What is due (often `None`).
/// * `Err(String)`        - If the store or configuration could not be read.
pub fn auto_compaction_action() -> Result<AutoCompaction, String> {
    auto_compaction_action_bounded(signature_table::MAX_TABLE_ENTRIES)
}

/// [`auto_compaction_action`], with a signature table counted as full at `table_bound` entries.
fn auto_compaction_action_bounded(table_bound: usize) -> Result<AutoCompaction, String> {
    use crate::util::config_utils;

    if !maintenance_auto_enabled()? {
        return Ok(AutoCompaction::None);
    }

    // Thresholds are configurable (like git's gc.auto / gc.autoPackLimit) but default sensibly.
    let loose_threshold =
        config_threshold(config_utils::KEY_MAINTENANCE_LOOSE, AUTO_LOOSE_THRESHOLD)?;
    let pack_threshold =
        config_threshold(config_utils::KEY_MAINTENANCE_PACKS, AUTO_PACK_THRESHOLD)?;
    let table_threshold = config_threshold(
        config_utils::KEY_MAINTENANCE_SIGNATURE_TABLES,
        AUTO_SIGNATURE_TABLE_THRESHOLD,
    )?;

    // Loose objects or signatures have accumulated → pack them.
    if estimate_loose_count()? > loose_threshold {
        return Ok(AutoCompaction::Incremental);
    }

    // Small signature tables have accumulated → merge them.
    if signature_tables_due(
        count_partial_signature_tables(table_threshold, table_bound)?,
        table_threshold,
    ) {
        return Ok(AutoCompaction::Incremental);
    }

    // Many packs (many past incremental compactions) → consolidate them.
    if count_pack_files()? > pack_threshold {
        return Ok(AutoCompaction::Repack);
    }

    Ok(AutoCompaction::None)
}

/// Whether `partial` signature tables below the bound make a compaction due at `threshold`. A
/// merge always leaves one, so a single partial table is never due, whatever the threshold.
pub fn signature_tables_due(partial: usize, threshold: usize) -> bool {
    partial > threshold.max(1)
}

/// One pack's contribution to the object store, for the `store` census.
pub struct PackSummary {
    /// The pack's id (its file stem — a Blake3 of the sorted hashes it holds).
    pub id: String,
    /// Objects the pack holds (its index record count).
    pub objects: usize,
    /// Of `objects`, how many are stored as deltas against a base.
    pub deltas: usize,
    /// On-disk bytes of the pack: its data file plus its index file.
    pub bytes: u64,
}

/// One quarantined or unenumerable pack index in a [`StoreStatus`] census (FORK-47,
/// DESIGN.html §3.1.1) — an operator-facing pairing of the index file's path and why the loader
/// could not fully trust it. Shared shape for both `StoreStatus::quarantined_packs` (index parsed;
/// its data file did not load, or the index failed full validation — `error` says which) and
/// `StoreStatus::unenumerable_indexes` (the index itself did not parse — `error` is the parse
/// failure); which list an entry is in is what tells the two apart.
pub struct PackIndexProblem {
    /// The index file's on-disk path.
    pub index_path: String,
    /// Why this index could not be fully trusted.
    pub error: String,
}

/// A read-only snapshot of the object store's health, produced by [`store_status`]. Every
/// count is exact — a full scan, unlike the sampled estimate the background auto-maintenance
/// trigger ([`auto_compaction_action`]) uses to decide cheaply.
pub struct StoreStatus {
    /// Loose (unpacked) object files.
    pub loose_objects: usize,
    /// Total on-disk bytes of the loose objects.
    pub loose_bytes: u64,
    /// One entry per pack file.
    pub packs: Vec<PackSummary>,
    /// Objects held across all packs (the sum of the per-pack counts).
    pub packed_objects: usize,
    /// Objects stored as deltas across all packs.
    pub deltas: usize,
    /// Total on-disk bytes of the packs.
    pub pack_bytes: u64,
    /// Whether background maintenance (`maintenance.auto`) is enabled.
    pub auto_enabled: bool,
    /// The effective loose-object threshold above which an incremental compaction is due.
    pub loose_threshold: usize,
    /// The effective pack-count threshold above which a consolidating repack is due.
    pub pack_threshold: usize,
    /// Whether an incremental compaction is due now (loose objects over the threshold).
    pub incremental_due: bool,
    /// Whether a consolidating repack is due now (pack files over the threshold).
    pub repack_due: bool,
    /// Whether this store was bulk-ingested (`git import`'s pack-direct path, or a clone's
    /// native bundle install) and has not since been through a `compact --all --redelta` pass —
    /// see `mark_densify_pending`. A suggestion only; nothing ever acts on it automatically.
    pub densify_pending: bool,
    /// Pack indexes that parsed but whose paired data file could not be loaded (FORK-47,
    /// DESIGN.html §3.1.1). The objects they name are quarantined, not lost: a read of one
    /// classifies an honest `Unverifiable` (never a bare `Absent`), and `forklift heal` can still
    /// refetch from a configured remote any of them under a durability taint. Empty on a healthy
    /// store.
    pub quarantined_packs: Vec<PackIndexProblem>,
    /// Packs that load but whose index fails full validation (a corrupt bucket, or records that
    /// do not tile the data file). Reads keep serving their sound buckets; an object in a corrupt
    /// bucket reads `Unverifiable`. A full repack ([`compact`]) salvages what the data file still
    /// holds and removes the pack when every live object it may hold reads from another copy. Not
    /// counted among `packs`. Empty on a healthy store.
    pub damaged_packs: Vec<PackIndexProblem>,
    /// Pack index files that could not even be parsed (FORK-47, DESIGN.html §3.1.1) — their hash
    /// set is unknown, so they are inert (never gate a read verdict) but worth fixing: move the
    /// file aside and re-run. An index of another format version is listed in
    /// `foreign_version_indexes` instead. Empty on a healthy store.
    pub unenumerable_indexes: Vec<PackIndexProblem>,
    /// Pack indexes written by a build with another pack format version. Unlike an unparseable
    /// file, each gates every read it might answer: such a read fails naming the version rather
    /// than reporting the object absent. Moving one aside would make its objects read as missing;
    /// the remedy is re-creating the warehouse with this build. Empty on a healthy store.
    pub foreign_version_indexes: Vec<PackIndexProblem>,
    /// Signature tables that read in full (FORK-333).
    pub signature_tables: usize,
    /// Of `signature_tables`, how many are below the size bound, so a compaction would merge them.
    pub partial_signature_tables: usize,
    /// The effective `maintenance.signatureTables` threshold.
    pub signature_table_threshold: usize,
    /// Loose signature sidecars a compaction would move into a table. Counted toward the loose
    /// threshold with `loose_objects`.
    pub loose_signatures: usize,
    /// Signature tables that cannot be read. Unlike a broken pack index, each one fails every
    /// signature lookup it might answer, by name; `error` names the remedy its cause calls for.
    /// Empty on a healthy store.
    pub unreadable_signature_tables: Vec<PackIndexProblem>,
    /// Loose signature sidecars a compaction leaves loose: each differs from the signature already
    /// tabled for its parcel (the tabled one is what reads return), or is malformed. Empty on a
    /// healthy store.
    pub signature_conflicts: Vec<SignatureConflict>,
}

/// Take an exact, read-only census of the object store: how many objects are loose vs packed,
/// how many packs (and how delta-dense) they are, the on-disk sizes, and whether an incremental
/// compaction or a consolidating repack is currently due per the `maintenance.*` thresholds. The
/// read counterpart of [`compact`] / [`auto_compaction_action`] — it scans the whole store, so
/// its numbers are exact rather than sampled.
///
/// # Returns
/// * `Ok(StoreStatus)` - The census.
/// * `Err(String)`     - If the store could not be read.
pub fn store_status() -> Result<StoreStatus, String> {
    // Loose objects: exact count and on-disk bytes (file metadata only, no content is read).
    let loose = enumerate_loose_objects()?;
    let loose_objects = loose.len();
    let loose_bytes: u64 = loose.iter().map(|target| target.size).sum();

    // Packs: reuse the reader (maps each data file and index). Per pack we report its object count
    // (the index), its delta count (the record kinds), and its on-disk size (data file + index
    // file, both already sized once loaded). `PackSet`'s registry-independent load means a single
    // orphaned or unparseable pack pair never fails this census (FORK-47, DESIGN.html §3.1.1) —
    // the problem lists are surfaced below instead. The load validates every index in full, so a
    // pack with a corrupt bucket is listed as damaged rather than counted.
    let set = load_packs_from_disk(&pack_folder(), IndexCheck::Full)?;

    // Signatures: what a compaction would do with each loose sidecar, judged against the tables
    // this census loaded and checked in full.
    let mut loose_signatures = 0;
    let mut signature_conflicts = Vec::new();
    for (hash, path) in list_signature_sidecars(Path::new(&file_utils::get_path_objects_root()))? {
        match classify_sidecar(&set, &hash, &path) {
            SidecarState::Pending => loose_signatures += 1,
            SidecarState::Conflict(reason) => signature_conflicts.push(SignatureConflict {
                parcel: hash,
                sidecar_path: path.to_string_lossy().into_owned(),
                reason,
            }),
            SidecarState::Leftover | SidecarState::Undecidable => {}
        }
    }

    let PackSet {
        packs: loaded,
        quarantined,
        unenumerable,
        damaged,
        signature_tables,
        unreadable_signature_tables,
        ..
    } = set;
    let partial_signature_tables = signature_tables
        .iter()
        .filter(|loaded| loaded.table.count() < signature_table::MAX_TABLE_ENTRIES)
        .count();
    let unreadable_signature_tables = unreadable_signature_tables
        .into_iter()
        .map(|t| PackIndexProblem {
            index_path: t.path.to_string_lossy().into_owned(),
            error: t.message,
        })
        .collect();

    let mut packs = Vec::new();
    for pack in loaded {
        // A record leads with its kind byte; a delta is `RECORD_DELTA`. The full load already
        // validated every record against the data file's length.
        let deltas = pack
            .records()?
            .iter()
            .filter(|record| pack.data.get(record.offset as usize) == Some(&RECORD_DELTA))
            .count();

        let id = pack
            .data_path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_default();

        packs.push(PackSummary {
            id,
            objects: pack.index.count(),
            deltas,
            bytes: pack.data.len() as u64 + pack.index.byte_len() as u64,
        });
    }

    let packed_objects: usize = packs.iter().map(|pack| pack.objects).sum();
    let deltas: usize = packs.iter().map(|pack| pack.deltas).sum();
    let pack_bytes: u64 = packs.iter().map(|pack| pack.bytes).sum();

    // Maintenance thresholds and the current verdict, from the exact counts above.
    let auto_enabled = maintenance_auto_enabled()?;
    let loose_threshold =
        config_threshold(crate::util::config_utils::KEY_MAINTENANCE_LOOSE, AUTO_LOOSE_THRESHOLD)?;
    let pack_threshold =
        config_threshold(crate::util::config_utils::KEY_MAINTENANCE_PACKS, AUTO_PACK_THRESHOLD)?;
    let signature_table_threshold = config_threshold(
        crate::util::config_utils::KEY_MAINTENANCE_SIGNATURE_TABLES,
        AUTO_SIGNATURE_TABLE_THRESHOLD,
    )?;
    let incremental_due = loose_objects + loose_signatures > loose_threshold
        || signature_tables_due(partial_signature_tables, signature_table_threshold);
    let repack_due = packs.len() > pack_threshold;

    let quarantined_packs = quarantined
        .into_iter()
        .map(|q| PackIndexProblem {
            index_path: q.index_path.to_string_lossy().into_owned(),
            error: q.error,
        })
        .collect();
    let (foreign, unenumerable): (Vec<_>, Vec<_>) =
        unenumerable.into_iter().partition(|u| u.foreign_version);
    let unenumerable_indexes = unenumerable
        .into_iter()
        .map(|u| PackIndexProblem {
            index_path: u.index_path.to_string_lossy().into_owned(),
            error: u.error,
        })
        .collect();
    let foreign_version_indexes = foreign
        .into_iter()
        .map(|u| PackIndexProblem {
            index_path: u.index_path.to_string_lossy().into_owned(),
            error: u.error,
        })
        .collect();
    let damaged_packs = damaged
        .into_iter()
        .map(|d| PackIndexProblem {
            index_path: d.index_path.to_string_lossy().into_owned(),
            error: d.error,
        })
        .collect();

    Ok(StoreStatus {
        loose_objects,
        loose_bytes,
        packs,
        packed_objects,
        deltas,
        pack_bytes,
        auto_enabled,
        loose_threshold,
        pack_threshold,
        incremental_due,
        repack_due,
        densify_pending: densify_pending()?,
        quarantined_packs,
        damaged_packs,
        unenumerable_indexes,
        foreign_version_indexes,
        signature_tables: signature_tables.len(),
        partial_signature_tables,
        signature_table_threshold,
        loose_signatures,
        unreadable_signature_tables,
        signature_conflicts,
    })
}

/// Whether background object-store maintenance is enabled (`maintenance.auto`, on when unset).
/// The one check both [`auto_compaction_action`] and the status report make.
fn maintenance_auto_enabled() -> Result<bool, String> {
    use crate::util::config_utils;

    match config_utils::get_effective_value(config_utils::KEY_MAINTENANCE_AUTO)? {
        Some((value, _)) => config_utils::parse_switch(config_utils::KEY_MAINTENANCE_AUTO, &value),
        None => Ok(true),
    }
}

/// Read a numeric maintenance threshold from configuration, falling back to `default` only when
/// it is unset — a value that is not a count is an error, never the default.
fn config_threshold(key: &str, default: usize) -> Result<usize, String> {
    use crate::util::config_utils;

    match config_utils::get_effective_value(key)? {
        Some((value, _)) => config_utils::parse_maintenance_threshold(key, &value),
        None => Ok(default),
    }
}

/// Estimate the loose object count without a full scan: count one fan-out folder and multiply by
/// the 256 folders. Temp files do not count. A signature sidecar counts only when a compaction
/// would sweep it into a table ([`SidecarState::Pending`]): one whose parcel is already tabled,
/// which the sweep leaves loose as a conflict, would otherwise trigger a compaction that cannot
/// discharge it, on every command.
fn estimate_loose_count() -> Result<usize, String> {
    let folder = file_utils::get_path_objects_root().join(AUTO_SAMPLE_FOLDER);

    let entries = match std::fs::read_dir(&folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(format!("Error while sampling loose objects: {}", error)),
    };

    let mut count = 0;
    let mut sidecars = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("Error while sampling loose objects: {}", e))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.contains(".tmp") {
            continue;
        }
        match name.strip_suffix(sign_utils::FILE_SUFFIX_SIGNATURE) {
            Some(stem) => sidecars.push((format!("{}{}", AUTO_SAMPLE_FOLDER, stem), entry.path())),
            None => count += 1,
        }
    }

    if !sidecars.is_empty() {
        let set = loaded_packs()?;
        count += sidecars
            .iter()
            .filter(|(hash, path)| classify_sidecar(&set, hash, path) == SidecarState::Pending)
            .count();
    }

    Ok(count * 256)
}

/// What a compaction would do with one loose signature sidecar, judged against the tables in
/// `set`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SidecarState {
    /// No table holds the parcel's signature: the sweep moves it into one.
    Pending,
    /// A table holds the same signature: the sweep deletes the leftover.
    Leftover,
    /// The sweep leaves it loose, for this reason: a table holds a different signature, or the
    /// sidecar is malformed.
    Conflict(String),
    /// A table that might hold the parcel cannot be read, so neither is known.
    Undecidable,
}

fn classify_sidecar(set: &PackSet, hash: &str, path: &Path) -> SidecarState {
    let Some(hash_bytes) = hash_to_bytes(hash) else {
        return SidecarState::Undecidable;
    };
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => return SidecarState::Conflict(format!("it could not be read: {}", e)),
    };
    if let Err(error) = sign_utils::validate_raw_parcel_signature(&bytes, hash) {
        return SidecarState::Conflict(error);
    }

    match signature_in_set(set, &hash_bytes) {
        TabledSignature::Found(entry) if entry == bytes => SidecarState::Leftover,
        TabledSignature::Found(_) => SidecarState::Conflict(
            "it differs from the signature already tabled for this parcel, which stands"
                .to_string(),
        ),
        TabledSignature::Missing => SidecarState::Pending,
        TabledSignature::Unreadable(_) => SidecarState::Undecidable,
    }
}

/// Count the readable signature tables holding fewer than `bound` entries. Only a table's header
/// is read, unless the count exceeds `threshold`: then each is checked in full, and one that fails
/// does not count, since a compaction leaves it alone and would be triggered again on every
/// command.
fn count_partial_signature_tables(threshold: usize, bound: usize) -> Result<usize, String> {
    let entries = match std::fs::read_dir(pack_folder()) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(format!("Error while counting signature tables: {}", error)),
    };

    let mut partial = Vec::new();
    for entry in entries {
        let path =
            entry.map_err(|e| format!("Error while counting signature tables: {}", e))?.path();
        if path.extension().and_then(|e| e.to_str()) != Some(FILE_EXTENSION_SIGNATURE_TABLE) {
            continue;
        }
        let mut header = [0u8; 16];
        let read = std::fs::File::open(&path).and_then(|mut file| file.read_exact(&mut header));
        if read.is_ok() && signature_table::header_count(&header).is_some_and(|count| count < bound)
        {
            partial.push(path);
        }
    }

    if partial.len() <= threshold {
        return Ok(partial.len());
    }

    Ok(partial
        .iter()
        .filter(|path| {
            std::fs::read(path)
                .ok()
                .and_then(|bytes| SignatureTable::open(bytes).ok())
                .is_some_and(|table| table.all_entries().is_ok())
        })
        .count())
}

/// Count the pack data files in the object store's pack folder.
fn count_pack_files() -> Result<usize, String> {
    let entries = match std::fs::read_dir(pack_folder()) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(format!("Error while counting packs: {}", error)),
    };

    let mut count = 0;
    for entry in entries {
        let entry = entry.map_err(|e| format!("Error while counting packs: {}", e))?;
        if entry.path().extension().and_then(|e| e.to_str()) == Some(FILE_EXTENSION_PACK_DATA) {
            count += 1;
        }
    }

    Ok(count)
}

/// What a `compact` run did.
#[derive(Debug)]
pub struct CompactStats {
    /// Loose objects moved into packs.
    pub objects_packed: usize,

    /// Packs written (a run rolls over into several when the loose set is large).
    pub packs_written: usize,

    /// Loose object files removed after their pack was durably written.
    pub loose_removed: usize,

    /// Of `objects_packed`, how many were stored as deltas against a base.
    pub deltas: usize,

    /// Total bytes written into the packs (delta-compressed where deltas were used).
    pub bytes_packed: u64,

    /// Loose objects whose bytes did not decode, or did not hash to their own filename —
    /// skipped rather than packed, and left on disk exactly as found. Never a write, never a
    /// delete: the file stays in its best-recoverable (loose) state for `forklift heal`
    /// or a future re-fetch to deal with.
    pub corrupt_skipped: usize,

    /// Loose objects whose decoded size would exceed the whole-object ceiling
    /// ([`object_utils::MAX_OBJECT_BYTES`]) — grandfathered giants authored before the ceiling
    /// existed, not corruption. Left loose forever rather than packed: a bounded decode cannot
    /// produce the bytes to pack, and the loose read path stays unbounded so the object stays
    /// fully readable.
    pub over_ceiling_skipped: usize,

    /// Damaged packs (an index that fails full validation: a corrupt bucket, or records that do
    /// not tile the data file) a full repack salvaged and deleted: every live object they might
    /// hold reads verified from another copy. Each entry is the index file's path. Always empty
    /// for an incremental compaction, which never reads existing packs.
    pub damaged_packs_dropped: Vec<String>,

    /// Damaged packs a full repack salvaged what it could from but kept, because some live object
    /// they might hold has no other copy that reads verified. Always empty for an incremental
    /// compaction.
    pub damaged_packs_kept: Vec<KeptDamagedPack>,

    /// Damaged packs a full repack run without salvage (auto-maintenance) left exactly as found:
    /// not salvaged, copied from or deleted. Each entry is the validation error, which names the
    /// index file. Always empty for a run with salvage, and for an incremental compaction.
    pub damaged_packs_skipped: Vec<String>,

    /// Bytes the old pack files and the loose files a full repack deleted held beyond the packs it
    /// wrote. Always 0 for an incremental compaction.
    pub pack_bytes_freed: u64,

    /// Signature tables written (FORK-333).
    pub signature_tables_written: usize,

    /// Loose signature sidecars moved into a table this compaction wrote.
    pub signatures_moved: usize,

    /// Loose signature sidecars removed because a table already held the same signature: leftover
    /// copies, never a signature this compaction moved.
    pub signature_leftovers_removed: usize,

    /// Signatures a full repack dropped, from tables and sidecars alike, because their parcel is
    /// no longer anywhere in the store. Always 0 for an incremental compaction.
    pub signatures_dropped: usize,

    /// Loose sidecars the sweep left loose and why: one that differs from the signature already
    /// tabled for its parcel (the tabled one keeps answering reads), or one that is malformed.
    pub signature_conflicts: Vec<SignatureConflict>,

    /// Signature tables that could not be read, left exactly as found; each entry names the table
    /// and its remedy. Always empty for a full repack, which refuses while one stands.
    pub signature_tables_unreadable: Vec<String>,
}

/// A loose signature sidecar a compaction left loose (see [`CompactStats::signature_conflicts`]).
#[derive(Debug, Clone)]
pub struct SignatureConflict {
    /// The parcel the sidecar signs.
    pub parcel: String,

    /// The sidecar's path.
    pub sidecar_path: String,

    /// Why it was left loose.
    pub reason: String,
}

/// A damaged pack a full repack kept (see [`CompactStats::damaged_packs_kept`]).
#[derive(Debug)]
pub struct KeptDamagedPack {
    /// The pack's index file.
    pub index_path: String,

    /// Why the index fails full validation.
    pub error: String,

    /// The live objects the pack might hold that no other copy serves verified, sorted. The pack
    /// is the only place their bytes could still be.
    pub unaccounted: Vec<String>,
}

/// The pack index format (version 3, FORK-118, DESIGN.html §4.5), and the only code that knows
/// where a record sits in an index file. Nothing outside this module computes a byte position in
/// an index: every reader goes through a [`CheckedIndex`](index_format::CheckedIndex), which
/// validates a bucket of records before it hands any of them out.
///
/// The layout, all integers little-endian:
///
/// * A 24-byte header: the magic `FORKPIDX`, `u32` version, `u32` record count, `u8` fanout bits
///   (at most 20), three zero bytes, and a `u32` crc32 over header bytes 0..20 followed by the
///   whole fanout table.
/// * The fanout table: one 8-byte entry per bucket, `2^fanout_bits` of them. Bucket `b` holds the
///   records whose hash's top `fanout_bits` bits equal `b`. Its entry is the `u32` cumulative end
///   of the bucket (the number of records in buckets `0..=b`) and a `u32` crc32 over the bucket's
///   record bytes.
/// * The records, sorted by hash: 32-byte hash, `u64` data offset, `u64` length.
///
/// Opening an index checks the header and the fanout table only, under 1% of the file. A bucket's
/// records are checked the first time something reads them: the crc matches, the hashes are
/// strictly ascending and all carry the bucket's prefix, and, for an index paired with a data
/// file, every record is a non-empty range inside that file's body. A bucket that passes proves,
/// for its prefix, that a hit is in bounds and that a miss is real. Whole-index consumers
/// validate every bucket first ([`CheckedIndex::all_records`]).
mod index_format {
    use std::collections::HashSet;
    use std::ops::Range;
    use std::path::Path;
    use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

    use super::{
        HASH_LEN, INDEX_RECORD_LEN, PACK_DATA_HEADER_LEN, PACK_FORMAT_VERSION, PACK_INDEX_MAGIC,
        read_u32_le, read_u64_le,
    };

    /// The fixed header: magic (8), version (4), count (4), fanout bits (1), zero (3), crc (4).
    const HEADER_LEN: usize = 24;

    /// Where the header's own crc sits; the crc covers the bytes before it.
    const HEADER_CRC_OFFSET: usize = 20;

    /// One fanout entry: the bucket's cumulative end (4) and its records' crc32 (4).
    const FANOUT_ENTRY_LEN: usize = 8;

    /// The most fanout bits an index may declare: a 2^20-entry table is 8 MiB, enough for an
    /// average of 32 records per bucket up to 32M records.
    const MAX_FANOUT_BITS: u32 = 20;

    /// The writer sizes the table so a bucket averages at most this many records, which keeps a
    /// lookup's validation to about 1.5 KiB of crc. Import refuses any other width, so this and
    /// [`MAX_FANOUT_BITS`] are part of the index format: changing either is a format version.
    const TARGET_BUCKET_RECORDS: usize = 32;

    /// The bytes that identify an index: its magic and its version.
    pub(super) const IDENTITY_LEN: usize = 12;

    /// Versions from 1 up to this are ones a build could plausibly have written; anything else in
    /// a version field is rot, not another build.
    const PLAUSIBLE_VERSION_LIMIT: u32 = 256;

    /// The version of an index that carries this format's magic but another plausible version —
    /// one written by another build, which this build refuses by name. `None` for this version,
    /// for a version field that can only be corruption (zero, or too large), and for anything
    /// without the magic.
    pub(super) fn foreign_version(bytes: &[u8]) -> Option<u32> {
        if bytes.len() < IDENTITY_LEN || &bytes[0..8] != PACK_INDEX_MAGIC {
            return None;
        }
        Some(read_u32_le(bytes, 8)).filter(|version| {
            *version != PACK_FORMAT_VERSION && (1..PLAUSIBLE_VERSION_LIMIT).contains(version)
        })
    }

    /// The error for a bucket of the index at `path` that failed validation.
    pub(super) fn corrupt_bucket_message(path: &Path, bucket: usize) -> String {
        format!("Pack index \"{}\" is corrupt (bucket {}).", path.to_string_lossy(), bucket)
    }

    /// The fanout bits the writer picks for `count` records: the smallest that brings the average
    /// bucket to [`TARGET_BUCKET_RECORDS`] or below, capped at [`MAX_FANOUT_BITS`].
    pub(super) const fn fanout_bits_for(count: usize) -> u32 {
        let mut bits = 0;
        while bits < MAX_FANOUT_BITS && count.div_ceil(1 << bits) > TARGET_BUCKET_RECORDS {
            bits += 1;
        }
        bits
    }

    /// The exact file length of an index of `count` records with `bits` fanout bits.
    const fn len_with(count: u64, bits: u32) -> u64 {
        HEADER_LEN as u64
            + FANOUT_ENTRY_LEN as u64 * (1u64 << bits)
            + INDEX_RECORD_LEN as u64 * count
    }

    /// The exact file length of the index the writer produces for `count` records.
    pub(super) const fn index_len(count: usize) -> u64 {
        len_with(count as u64, fanout_bits_for(count))
    }

    /// How many index buckets this process has validated (each at most once per loaded index),
    /// for `FORKLIFT_DEBUG_PACK_COUNTS`.
    pub(super) static BUCKETS_VALIDATED: AtomicU64 = AtomicU64::new(0);

    /// The bucket a hash belongs to: its top `bits` bits.
    fn bucket_of(hash: &[u8], bits: u32) -> usize {
        if bits == 0 {
            return 0;
        }
        let top = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]);
        (top >> (32 - bits)) as usize
    }

    /// The bucket `hash` falls in, in the index the writer produces for `count` records, so a test
    /// can place a hash inside or outside one before the pack exists.
    #[cfg(test)]
    pub(super) fn bucket_in_index_of(count: usize, hash: &[u8]) -> usize {
        bucket_of(hash, fanout_bits_for(count))
    }

    /// Build an index over `records`, which must already be sorted by hash.
    pub(super) fn build(records: &[([u8; HASH_LEN], u64, u64)]) -> Vec<u8> {
        build_with_bits(records, fanout_bits_for(records.len()))
    }

    /// Build an index over `records` (sorted by hash) with `bits` fanout bits, whatever the writer
    /// would pick for their count.
    pub(super) fn build_with_bits(records: &[([u8; HASH_LEN], u64, u64)], bits: u32) -> Vec<u8> {
        let buckets = 1usize << bits;
        let mut bytes = Vec::with_capacity(len_with(records.len() as u64, bits) as usize);

        bytes.extend_from_slice(PACK_INDEX_MAGIC);
        bytes.extend_from_slice(&PACK_FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&(records.len() as u32).to_le_bytes());
        bytes.push(bits as u8);
        bytes.extend_from_slice(&[0u8; 3]);
        bytes.extend_from_slice(&[0u8; 4]);

        let fanout_start = bytes.len();
        bytes.resize(fanout_start + FANOUT_ENTRY_LEN * buckets, 0);

        let mut position = 0;
        for bucket in 0..buckets {
            let mut crc = crc32fast::Hasher::new();
            while position < records.len() && bucket_of(&records[position].0, bits) == bucket {
                let (hash, offset, length) = &records[position];
                let mut record = [0u8; INDEX_RECORD_LEN];
                record[..HASH_LEN].copy_from_slice(hash);
                record[HASH_LEN..HASH_LEN + 8].copy_from_slice(&offset.to_le_bytes());
                record[HASH_LEN + 8..].copy_from_slice(&length.to_le_bytes());
                crc.update(&record);
                bytes.extend_from_slice(&record);
                position += 1;
            }

            let entry = fanout_start + bucket * FANOUT_ENTRY_LEN;
            bytes[entry..entry + 4].copy_from_slice(&(position as u32).to_le_bytes());
            bytes[entry + 4..entry + 8].copy_from_slice(&crc.finalize().to_le_bytes());
        }

        let header_crc = header_crc(&bytes, buckets);
        bytes[HEADER_CRC_OFFSET..HEADER_LEN].copy_from_slice(&header_crc.to_le_bytes());
        bytes
    }

    /// crc32 over header bytes 0..20 and the fanout table.
    fn header_crc(bytes: &[u8], buckets: usize) -> u32 {
        let mut crc = crc32fast::Hasher::new();
        crc.update(&bytes[..HEADER_CRC_OFFSET]);
        crc.update(&bytes[HEADER_LEN..HEADER_LEN + FANOUT_ENTRY_LEN * buckets]);
        crc.finalize()
    }

    /// What an index's header and fanout table declare, once both have been checked.
    #[derive(Clone, Copy, Debug)]
    pub(super) struct Layout {
        count: usize,
        bits: u32,
    }

    impl Layout {
        /// Check an index's header and fanout table: the magic, version 3, the fanout bits and
        /// the zero bytes, the exact file length, the header crc, and that the bucket ends never
        /// decrease and finish at the record count. Reads no record.
        pub(super) fn parse(bytes: &[u8], path: &Path) -> Result<Layout, String> {
            let corrupt = || {
                format!(
                    "Pack index \"{}\" is corrupt or has an unknown format.",
                    path.to_string_lossy()
                )
            };

            if let Some(version) = foreign_version(bytes) {
                return Err(format!(
                    "Pack index \"{}\" has format version {}, but this build reads only version {}.",
                    path.to_string_lossy(),
                    version,
                    PACK_FORMAT_VERSION
                ));
            }
            if bytes.len() < HEADER_LEN
                || &bytes[0..8] != PACK_INDEX_MAGIC
                || read_u32_le(bytes, 8) != PACK_FORMAT_VERSION
            {
                return Err(corrupt());
            }

            let count = read_u32_le(bytes, 12) as usize;
            let bits = bytes[16] as u32;
            if bits > MAX_FANOUT_BITS || bytes[17..20] != [0, 0, 0] {
                return Err(corrupt());
            }

            if bytes.len() as u64 != len_with(count as u64, bits) {
                return Err(corrupt());
            }

            let buckets = 1usize << bits;
            if read_u32_le(bytes, HEADER_CRC_OFFSET) != header_crc(bytes, buckets) {
                return Err(corrupt());
            }

            let mut previous = 0;
            for bucket in 0..buckets {
                let end = read_u32_le(bytes, HEADER_LEN + bucket * FANOUT_ENTRY_LEN) as usize;
                if end < previous {
                    return Err(corrupt());
                }
                previous = end;
            }
            if previous != count {
                return Err(corrupt());
            }

            Ok(Layout { count, bits })
        }
    }

    /// The answer to "where is this hash in this index?".
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Located {
        /// The record's `(offset, length)` in the data file; its bucket passed validation.
        Found(u64, u64),
        /// The hash's bucket passed validation and does not hold it.
        Missing,
        /// The hash's bucket failed validation, so this index cannot say either way.
        CorruptBucket(usize),
    }

    impl Located {
        /// The record's `(offset, length)`, if the hash was found.
        pub(super) fn found(self) -> Option<(u64, u64)> {
            match self {
                Located::Found(offset, length) => Some((offset, length)),
                Located::Missing | Located::CorruptBucket(_) => None,
            }
        }
    }

    /// One index record.
    #[derive(Clone, Copy)]
    pub(super) struct Record<'a> {
        pub(super) hash: &'a [u8],
        pub(super) offset: u64,
        pub(super) length: u64,
    }

    /// A bucket's verdict, cached per loaded index.
    const UNCHECKED: u8 = 0;
    const VALID: u8 = 1;
    const CORRUPT: u8 = 2;

    /// An index whose header and fanout table have been checked, over bytes it owns (a mapping or
    /// a buffer), with a verdict cache that validates each bucket at most once.
    pub(super) struct CheckedIndex<B> {
        bytes: B,
        layout: Layout,
        /// The paired data file's length, which every record must fall inside, or `None` for an
        /// index read without its data file; then only crc, order and prefix are checked.
        data_len: Option<u64>,
        verdicts: Box<[AtomicU8]>,
    }

    impl<B: AsRef<[u8]>> CheckedIndex<B> {
        /// Wrap `bytes`, which `layout` was parsed from.
        pub(super) fn new(bytes: B, layout: Layout, data_len: Option<u64>) -> CheckedIndex<B> {
            assert_eq!(
                bytes.as_ref().len() as u64,
                len_with(layout.count as u64, layout.bits),
                "an index's layout must come from its own bytes"
            );
            let verdicts = (0..1usize << layout.bits).map(|_| AtomicU8::new(UNCHECKED)).collect();
            CheckedIndex { bytes, layout, data_len, verdicts }
        }

        /// The number of records.
        pub(super) fn count(&self) -> usize {
            self.layout.count
        }

        /// Whether the fanout width is the one the writer picks for this many records.
        pub(super) fn has_writer_fanout(&self) -> bool {
            self.layout.bits == fanout_bits_for(self.layout.count)
        }

        /// The index file's length in bytes.
        pub(super) fn byte_len(&self) -> usize {
            self.bytes.as_ref().len()
        }

        fn buckets(&self) -> usize {
            1 << self.layout.bits
        }

        fn records_start(&self) -> usize {
            HEADER_LEN + FANOUT_ENTRY_LEN * self.buckets()
        }

        /// The record positions bucket `bucket` spans, from the checked fanout table.
        fn bucket_span(&self, bucket: usize) -> Range<usize> {
            let bytes = self.bytes.as_ref();
            let end_of = |b: usize| read_u32_le(bytes, HEADER_LEN + b * FANOUT_ENTRY_LEN) as usize;
            let start = if bucket == 0 { 0 } else { end_of(bucket - 1) };
            start..end_of(bucket)
        }

        fn record_at(&self, position: usize) -> Record<'_> {
            let bytes = self.bytes.as_ref();
            let start = self.records_start() + position * INDEX_RECORD_LEN;
            Record {
                hash: &bytes[start..start + HASH_LEN],
                offset: read_u64_le(bytes, start + HASH_LEN),
                length: read_u64_le(bytes, start + HASH_LEN + 8),
            }
        }

        /// Whether bucket `bucket` passes validation, computing and caching the verdict on first
        /// use. Two threads may both compute it; they reach the same answer.
        fn bucket_is_valid(&self, bucket: usize) -> bool {
            match self.verdicts[bucket].load(Ordering::Relaxed) {
                VALID => return true,
                CORRUPT => return false,
                _ => {}
            }

            BUCKETS_VALIDATED.fetch_add(1, Ordering::Relaxed);
            let valid = self.check_bucket(bucket);
            self.verdicts[bucket].store(if valid { VALID } else { CORRUPT }, Ordering::Relaxed);
            valid
        }

        fn check_bucket(&self, bucket: usize) -> bool {
            let span = self.bucket_span(bucket);
            let bytes = self.bytes.as_ref();
            let start = self.records_start() + span.start * INDEX_RECORD_LEN;
            let end = self.records_start() + span.end * INDEX_RECORD_LEN;

            let stored_crc = read_u32_le(bytes, HEADER_LEN + bucket * FANOUT_ENTRY_LEN + 4);
            if crc32fast::hash(&bytes[start..end]) != stored_crc {
                return false;
            }

            let mut previous: Option<&[u8]> = None;
            for position in span {
                let record = self.record_at(position);

                if previous.is_some_and(|previous| previous >= record.hash) {
                    return false;
                }
                previous = Some(record.hash);

                if bucket_of(record.hash, self.layout.bits) != bucket {
                    return false;
                }

                if let Some(data_len) = self.data_len {
                    let in_bounds =
                        record.offset.checked_add(record.length).is_some_and(|end| end <= data_len);
                    if record.length == 0 || record.offset < PACK_DATA_HEADER_LEN || !in_bounds {
                        return false;
                    }
                }
            }

            true
        }

        /// Find `hash`, validating only its bucket.
        pub(super) fn locate(&self, hash: &[u8; HASH_LEN]) -> Located {
            let bucket = bucket_of(hash, self.layout.bits);
            if !self.bucket_is_valid(bucket) {
                return Located::CorruptBucket(bucket);
            }

            let span = self.bucket_span(bucket);
            let (mut low, mut high) = (span.start, span.end);
            while low < high {
                let mid = low + (high - low) / 2;
                let record = self.record_at(mid);
                match record.hash.cmp(hash.as_slice()) {
                    std::cmp::Ordering::Less => low = mid + 1,
                    std::cmp::Ordering::Greater => high = mid,
                    std::cmp::Ordering::Equal => {
                        return Located::Found(record.offset, record.length);
                    }
                }
            }

            Located::Missing
        }

        /// The buckets that can hold a hash whose hex form starts with `prefix`, or an empty range
        /// when no hash can (a character that is not lowercase hex, or a prefix longer than a
        /// hash).
        fn buckets_for_hex_prefix(&self, prefix: &str) -> Range<usize> {
            let bits = self.layout.bits;
            if prefix.len() > HASH_LEN * 2
                || !prefix.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
            {
                return 0..0;
            }

            // The prefix's leading `known` bits, as a number.
            let mut value = 0usize;
            let mut known = 0;
            for c in prefix.bytes() {
                if known >= bits {
                    break;
                }
                let nibble = (c as char).to_digit(16).expect("checked to be hex above") as usize;
                value = (value << 4) | nibble;
                known += 4;
            }
            if known > bits {
                value >>= known - bits;
                known = bits;
            }

            let first = value << (bits - known);
            first..first + (1 << (bits - known))
        }

        /// The records of every bucket a hash starting with `prefix` could be in, validating each
        /// of those buckets first. `Err(bucket)` names the first that failed.
        pub(super) fn records_for_hex_prefix(
            &self,
            prefix: &str,
        ) -> Result<Vec<Record<'_>>, usize> {
            let mut records = Vec::new();
            for bucket in self.buckets_for_hex_prefix(prefix) {
                if !self.bucket_is_valid(bucket) {
                    return Err(bucket);
                }
                records.extend(self.bucket_span(bucket).map(|position| self.record_at(position)));
            }
            Ok(records)
        }

        /// Validate every bucket, then give access to every record. `Err(bucket)` names the first
        /// bucket that failed.
        pub(super) fn all_records(&self) -> Result<AllRecords<'_, B>, usize> {
            for bucket in 0..self.buckets() {
                if !self.bucket_is_valid(bucket) {
                    return Err(bucket);
                }
            }
            Ok(AllRecords { index: self })
        }

        /// The records of every bucket that passes validation, in index order: what a damaged
        /// index still vouches for.
        pub(super) fn valid_bucket_records(&self) -> Vec<Record<'_>> {
            (0..self.buckets())
                .filter(|&bucket| self.bucket_is_valid(bucket))
                .flat_map(|bucket| {
                    self.bucket_span(bucket).map(|position| self.record_at(position))
                })
                .collect()
        }

        /// Every hash the record table names, read as raw entries without consulting the fanout
        /// table or any bucket's verdict: every hash a damaged index could be naming, whatever
        /// its corruption.
        pub(super) fn raw_record_hashes(&self) -> HashSet<[u8; HASH_LEN]> {
            (0..self.count())
                .map(|position| {
                    let mut hash = [0u8; HASH_LEN];
                    hash.copy_from_slice(self.record_at(position).hash);
                    hash
                })
                .collect()
        }

        /// Where record `position` starts in the file, so a test can corrupt it.
        #[cfg(test)]
        pub(super) fn record_byte_position(&self, position: usize) -> usize {
            self.records_start() + position * INDEX_RECORD_LEN
        }

        /// The bucket `hash` belongs to, so a test can pick hashes inside or outside one.
        #[cfg(test)]
        pub(super) fn bucket_of_hash(&self, hash: &[u8]) -> usize {
            bucket_of(hash, self.layout.bits)
        }
    }

    /// Every record of an index all of whose buckets passed validation.
    pub(super) struct AllRecords<'a, B> {
        index: &'a CheckedIndex<B>,
    }

    impl<'a, B: AsRef<[u8]>> AllRecords<'a, B> {
        pub(super) fn len(&self) -> usize {
            self.index.count()
        }

        /// Record `position`, which must be below [`Self::len`].
        pub(super) fn get(&self, position: usize) -> Record<'a> {
            assert!(
                position < self.len(),
                "record position {} is past the index's {} records",
                position,
                self.len()
            );
            self.index.record_at(position)
        }

        pub(super) fn iter(&self) -> impl Iterator<Item = Record<'a>> + '_ {
            (0..self.len()).map(|position| self.get(position))
        }

        /// Whether the records' ranges cover the data body from its header to `data_len` exactly
        /// once, with no gap or overlap: the check that makes every byte of a published pack
        /// accountable to one hash. It needs every record, so only whole-pack consumers run it.
        pub(super) fn tile(&self, data_len: u64) -> bool {
            let mut ranges: Vec<(u64, u64)> = self
                .iter()
                .map(|record| (record.offset, record.offset.saturating_add(record.length)))
                .collect();
            super::sort_ranges_by_start(&mut ranges);

            let mut expected = PACK_DATA_HEADER_LEN;
            for (start, end) in ranges {
                if start != expected {
                    return false;
                }
                expected = end;
            }
            expected == data_len
        }
    }
}

use index_format::{CheckedIndex, Located};

/// A pack loaded for reading: its data file and its index both memory-mapped. Loading checked the
/// index's header and fanout table only; a lookup validates just the bucket it reads
/// ([`CheckedIndex`]), and a whole-pack consumer runs [`LoadedPack::validate_full`] first.
struct LoadedPack {
    data_path: PathBuf,
    /// The data file mapped into memory for the life of the loaded pack, so a read is a slice
    /// into mapped pages — no `open`/`seek`/`read` syscall and no buffer copy per object, which
    /// on a history or blame walk is tens of thousands of syscalls and copies saved. A pack is
    /// immutable once written (write-once, then deleted whole; never truncated) and a `compact`
    /// invalidates the whole registry, so the mapping never goes stale.
    data: memmap2::Mmap,
    /// The index, mapped for the same reason and under the same immutability, with every record
    /// bounded by `data`'s length.
    index: CheckedIndex<memmap2::Mmap>,
    /// [`Self::validate_full`]'s verdict, computed at most once per loaded pack.
    full: OnceLock<Result<(), String>>,
}

/// How many packs this process has fully validated ([`LoadedPack::validate_full`]). Printed with
/// the index bucket count under `FORKLIFT_DEBUG_PACK_COUNTS`, so a test can prove a command
/// validated only the buckets it read.
static PACK_FULL_VALIDATIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The process-wide count of index buckets validated — see [`PACK_FULL_VALIDATIONS`].
pub fn pack_buckets_validated() -> u64 {
    index_format::BUCKETS_VALIDATED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The process-wide count of packs fully validated — see [`PACK_FULL_VALIDATIONS`].
pub fn pack_full_validations() -> u64 {
    PACK_FULL_VALIDATIONS.load(std::sync::atomic::Ordering::Relaxed)
}

impl LoadedPack {
    /// Where `hash_bytes` is in this pack's data file, validating only the index bucket it would
    /// be in.
    fn locate(&self, hash_bytes: &[u8; HASH_LEN]) -> Located {
        self.index.locate(hash_bytes)
    }

    fn index_path(&self) -> PathBuf {
        self.data_path.with_extension(FILE_EXTENSION_PACK_INDEX)
    }

    /// The error a reader reports for an index bucket that failed validation. While a full repack
    /// reads objects (target collection and packing), a pack its salvage could not completely
    /// recover also says so, because no in-store remedy remains for what only its damaged part
    /// held (see [`SALVAGE_REGISTRY`]).
    fn corrupt_bucket_error(&self, bucket: usize) -> String {
        let index_path = self.index_path();
        let message = index_format::corrupt_bucket_message(&index_path, bucket);
        if !is_incompletely_salvaged(&index_path) {
            return message;
        }
        format!(
            "{} This full repack could not completely salvage that pack, so an object read through \
            its damaged part may be held nowhere else and cannot be recovered from this store. \
            Nothing was deleted.",
            message
        )
    }

    /// Validate the whole index: every bucket, and that the records tile the data body exactly
    /// once. Run before anything that reads every record of a pack (a transport import, a
    /// compaction's copy, a census), so whole-pack work never trusts a record a lookup would have
    /// refused. Memoized: the second call is free.
    fn validate_full(&self) -> Result<(), String> {
        self.full.get_or_init(|| {
            PACK_FULL_VALIDATIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // The plain message, never the salvage context: this verdict is memoized for the life
            // of the loaded pack, and the context holds only while a repack is collecting.
            let records = self.index.all_records()
                .map_err(|bucket| index_format::corrupt_bucket_message(&self.index_path(), bucket))?;
            if !records.tile(self.data.len() as u64) {
                return Err(format!(
                    "Pack index \"{}\" is corrupt: its records do not cover the data file exactly once.",
                    self.index_path().to_string_lossy()
                ));
            }
            Ok(())
        }).clone()
    }

    /// Every record, after [`Self::validate_full`] passes.
    fn records(&self) -> Result<index_format::AllRecords<'_, memmap2::Mmap>, String> {
        self.validate_full()?;
        self.index
            .all_records()
            .map_err(|bucket| index_format::corrupt_bucket_message(&self.index_path(), bucket))
    }

    /// A borrowed slice of `length` bytes at `offset` in this pack's mapped data file — no copy,
    /// no syscall. Bounds-checked so a corrupt index offset is a clean error, not a fault.
    fn slice(&self, offset: u64, length: u64) -> Result<&[u8], String> {
        let start = offset as usize;
        let end = start
            .checked_add(length as usize)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| {
                format!(
                    "Pack \"{}\" record at offset {} length {} is out of bounds.",
                    self.data_path.to_string_lossy(),
                    offset,
                    length
                )
            })?;
        Ok(&self.data[start..end])
    }
}

/// A pack index that parsed cleanly but whose data file could not be loaded (missing, unmappable,
/// or shape-mismatched against the index — see `load_pack_pair`) — an orphaned `.idx`. Its index
/// bytes are kept resident behind the same per-bucket checks [`LoadedPack`] uses, so membership
/// ([`QuarantinedPack::contains`]) is a bucket lookup, no per-hash parse. `error` is `load_pack_pair`'s own failure message, reused verbatim in the
/// `Unverifiable` wording a quarantine-named read produces (`file_utils::read_object_classified`).
struct QuarantinedPack {
    index_path: PathBuf,
    /// Read into memory, never mapped: a quarantined index is not trusted to stay unchanged.
    index: CheckedIndex<Vec<u8>>,
    error: String,
    /// Revalidation state (see [`reloaded_if_stale`]): the pair's files as they stood just before
    /// this load, what kind of failure it was, and when it was attempted.
    stamp: PairStamp,
    failure: FailureKind,
    attempted_at: Instant,
}

/// A pack index that could not even be read or parsed, so its hash set is unknown. `error` is the
/// read or parse failure; `stamp`, `failure` and `attempted_at` mean what they do on
/// [`QuarantinedPack`].
struct UnenumerablePack {
    index_path: PathBuf,
    error: String,
    /// The index carries this format's magic but another version: a store written by another
    /// build, whose objects this build cannot read. Unlike an unparseable file, it is known to be
    /// a pack index, so it gates every verdict (see [`quarantine_reason`]): a read it might
    /// answer fails naming its version instead of reporting the object absent.
    foreign_version: bool,
    stamp: PairStamp,
    failure: FailureKind,
    attempted_at: Instant,
}

/// A pack pair that loads but whose index fails full validation (a corrupt bucket, or records that
/// do not tile the data file). Only a census ([`IndexCheck::Full`]) tells it apart: the registry
/// loads it and keeps serving its sound buckets, so its objects are neither quarantined nor lost
/// except those in a corrupt bucket, which read `Unverifiable`. `error` is the validation failure.
struct DamagedPack {
    index_path: PathBuf,
    error: String,
}

/// What kind of failure left a pair broken, which decides when [`reloaded_if_stale`] retries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailureKind {
    /// An `open` failed with something other than not-found (permissions, descriptor exhaustion).
    /// The file is there and may open next time; retrying is two `open`s, so it is retried on every
    /// miss.
    Open,
    /// A read or map failed after a successful `open` (EIO, ENOMEM, too many mappings). It may
    /// clear without the file changing, but retrying means re-reading the index, so it is retried
    /// at most once per [`IO_FAILURE_RETRY_INTERVAL`].
    Io,
    /// A file was not found, or its content was rejected. It stays as it is until a file changes,
    /// which the pair's [`PairStamp`] notices.
    Fixed,
}

/// How often a pair broken by a post-`open` I/O failure ([`FailureKind::Io`]) is retried while
/// its files stay unchanged: often enough that a passing fault clears within seconds, rarely
/// enough that a persistent one does not re-read an index on every miss.
const IO_FAILURE_RETRY_INTERVAL: Duration = Duration::from_secs(10);

/// One file as `stat` saw it — enough to tell that it was created, removed, rewritten, or renamed
/// over since. The inode is what catches a same-length, same-second rename-over on unix; elsewhere
/// it reads 0 and the other fields carry the comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FileStamp {
    Absent,
    /// `stat` itself failed with something other than not-found. Equal to itself, so a file that
    /// stays unstatable is not re-read on every miss.
    Unstatable,
    Present {
        len: u64,
        modified: Option<SystemTime>,
        inode: u64,
    },
}

fn file_stamp(path: &Path) -> FileStamp {
    match std::fs::metadata(path) {
        Ok(metadata) => FileStamp::Present {
            len: metadata.len(),
            modified: metadata.modified().ok(),
            inode: inode_of(&metadata),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => FileStamp::Absent,
        Err(_) => FileStamp::Unstatable,
    }
}

#[cfg(unix)]
fn inode_of(metadata: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    metadata.ino()
}

#[cfg(not(unix))]
fn inode_of(_metadata: &std::fs::Metadata) -> u64 {
    0
}

/// A pack pair's two files, stamped together.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PairStamp {
    index: FileStamp,
    data: FileStamp,
    /// When a file was modified within [`MTIME_GRANULARITY`] of this stamp being taken, it may
    /// change again in the same mtime tick without its stamp moving (an in-place, same-length
    /// rewrite on a coarse-mtime filesystem). This is the moment that window closes: once it has
    /// passed, [`broken_pair_changed`] re-classifies the pair once, and the stamp the reload takes
    /// then no longer falls inside the window. `None` when no file was that fresh.
    settles_at: Option<SystemTime>,
}

impl PairStamp {
    /// Whether both files still stat as they did when `self` was taken.
    fn files_match(&self, other: &PairStamp) -> bool {
        self.index == other.index && self.data == other.data
    }
}

fn pair_stamp(index_path: &Path) -> PairStamp {
    let read_at = SystemTime::now();
    let index = file_stamp(index_path);
    let data = file_stamp(&index_path.with_extension(FILE_EXTENSION_PACK_DATA));

    let settles_at = [&index, &data]
        .into_iter()
        .filter_map(|stamp| match stamp {
            FileStamp::Present { modified: Some(modified), .. } => {
                Some(*modified + MTIME_GRANULARITY)
            }
            _ => None,
        })
        .filter(|settles| *settles >= read_at)
        .max();

    PairStamp { index, data, settles_at }
}

/// What the pack folder looked like when a [`PackSet`] was loaded from it, taken *before* the
/// listing so a pack published during the load moves the folder past the stamp rather than
/// slipping in under it.
struct FolderStamp {
    /// The sorted names of every pack index, pack data file and signature table in the folder
    /// ([`is_pack_file_name`]); [`listing_went_stale`] reads them as what the listing named. Temp
    /// files end in `.tmp`, so they are not among them.
    names: Vec<OsString>,
    /// The folder's mtime and when it was read. Both were taken before `names` was listed, and a
    /// racy check that lists the folder again and finds the same names replaces both with the
    /// values it read before *its* listing — so a stamp stops being racy once the granularity
    /// margin has passed, and is never newer than the names it vouches for.
    times: Mutex<StampTimes>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StampTimes {
    /// `None` when the folder did not exist. `Some(None)` when it existed but the platform reported
    /// no modification time — such a stamp is always racy, so every miss compares names.
    modified: Option<Option<SystemTime>>,
    read_at: SystemTime,
}

impl StampTimes {
    /// Whether the folder may have changed again within the same mtime tick it was stamped at, so
    /// an equal mtime does not prove the listing is current.
    fn is_racy(&self) -> bool {
        match self.modified {
            None => false,
            Some(None) => true,
            Some(Some(modified)) => modified + MTIME_GRANULARITY >= self.read_at,
        }
    }
}

/// How coarse a filesystem's modification times may be. A folder modified within this margin of
/// when it was stamped may have changed again in the same tick, so its mtime alone cannot prove
/// that nothing was published since.
const MTIME_GRANULARITY: Duration = Duration::from_secs(2);

impl QuarantinedPack {
    /// Whether this quarantined index names `hash_bytes`. There is no data file to bound records
    /// against, so its buckets are checked for crc, order and prefix only. A bucket that fails
    /// counts as naming every hash it could hold: the index cannot rule them out, so a read of one
    /// is `Unverifiable`, never a bare `Absent`.
    fn contains(&self, hash_bytes: &[u8; HASH_LEN]) -> bool {
        match self.index.locate(hash_bytes) {
            Located::Found(..) | Located::CorruptBucket(_) => true,
            Located::Missing => false,
        }
    }
}

/// The pack registry's load-time outcome: every pack pair that loaded cleanly, plus the two
/// broken shapes a loader must survive without failing the whole load (DESIGN.html §3.1.1,
/// FORK-47) — an orphaned index (quarantined: enumerable, but unservable) and an index that could
/// not even be parsed (unenumerable: its hash set is unknown). Presence and reads treat both as
/// "as if the file were absent" *except* that a `quarantined`-named hash gets an honest
/// `Unverifiable` instead of a bare `Absent` at the single gate that produces it (see
/// `file_utils::read_object_classified`). `unenumerable` is consulted there only for an index of
/// another format version, which gates every hash; any other unparseable file is inert.
struct PackSet {
    /// Loaded pairs, sorted by file name (see `load_packs_from_disk`).
    packs: Vec<LoadedPack>,
    /// Index parses; data missing/unmappable/bad. Sorted by index file name for the same
    /// deterministic-error-message reason `packs` is.
    quarantined: Vec<QuarantinedPack>,
    /// Index itself unreadable or corrupt. Its hash set is unknown, so it gates no verdict
    /// unless it is of another format version.
    unenumerable: Vec<UnenumerablePack>,
    /// Pairs that load but fail full validation. Filled only by a census load
    /// ([`IndexCheck::Full`]); the registry loads these pairs into `packs`.
    damaged: Vec<DamagedPack>,
    /// The signature tables that opened (FORK-333), sorted by file name.
    signature_tables: Vec<LoadedSignatureTable>,
    /// The signature tables that did not. Unlike a broken pack index, each one gates every
    /// signature lookup that finds nothing elsewhere (see [`tabled_signature`]).
    unreadable_signature_tables: Vec<UnreadableSignatureTable>,
    /// The folder as it stood when this set was loaded (see [`reloaded_if_stale`]).
    stamp: FolderStamp,
}

/// A signature table the registry opened: its header and fanout checked, its buckets checked as
/// lookups reach them ([`signature_table`]).
struct LoadedSignatureTable {
    path: PathBuf,
    table: SignatureTable<memmap2::Mmap>,
}

/// A signature table that could not be opened. `message` names it and the remedy its cause calls
/// for; `stamp`, `failure` and `attempted_at` mean what they do on [`QuarantinedPack`], with the
/// table in the index's place.
struct UnreadableSignatureTable {
    path: PathBuf,
    message: String,
    stamp: PairStamp,
    failure: FailureKind,
    attempted_at: Instant,
}

impl PackSet {
    fn empty() -> PackSet {
        PackSet {
            packs: Vec::new(),
            quarantined: Vec::new(),
            unenumerable: Vec::new(),
            damaged: Vec::new(),
            signature_tables: Vec::new(),
            unreadable_signature_tables: Vec::new(),
            stamp: FolderStamp {
                names: Vec::new(),
                times: Mutex::new(StampTimes { modified: None, read_at: SystemTime::UNIX_EPOCH }),
            },
        }
    }
}

/// The read cache: each warehouse's object store maps to the packs loaded for it. Keyed by
/// the objects-root path so one process serving several warehouse roots (the server, via a
/// storage-root scope) never mixes their packs. Loaded on first use, and revalidated against the
/// pack folder on every lookup that misses (see [`reloaded_if_stale`]), so a pack another process
/// publishes — an external `compact` beside a live server — is seen by the next miss. `compact`
/// still invalidates its own root's entry so a same-process read sees its packs at once.
static PACK_REGISTRY: OnceLock<Mutex<HashMap<PathBuf, Arc<PackSet>>>> = OnceLock::new();

fn registry() -> &'static Mutex<HashMap<PathBuf, Arc<PackSet>>> {
    PACK_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The pack folder for the active warehouse's object store. `pub(crate)` so the durability-taint
/// recovery walk (`recovery_utils`) can recognize a recorded taint path as living under it,
/// without duplicating the folder layout.
///
/// It is the folder the pack folder's [`DurablePath`] constructors put their files in: both join
/// the same names onto [`forklift_root`](crate::globals::forklift_root) as paths, so a store
/// write's temp files, renames, the files listed or deleted beside them and its taint records are
/// all in one folder whatever the root's name.
pub(crate) fn pack_folder() -> PathBuf {
    file_utils::get_path_objects_root().join(FOLDER_NAME_PACK)
}

/// [`file_utils::sync_dir_or_taint`] for `folder`, recording the files `written`, each renamed
/// to its [`DurablePath`] in `folder`.
fn sync_pack_folder_or_taint(folder: &Path, written: &[DurablePath]) -> Result<(), String> {
    file_utils::sync_dir_or_taint(folder, &written.iter().collect::<Vec<_>>())
}

/// [`file_utils::sync_dir_again_or_taint`] for `folder`, recording the files `written` as
/// [`sync_pack_folder_or_taint`] does, with no standing-taint re-check: for heal's own writes.
fn sync_pack_folder_again_or_taint(folder: &Path, written: &[DurablePath]) -> Result<(), String> {
    file_utils::sync_dir_again_or_taint(folder, &written.iter().collect::<Vec<_>>())
}

/// Read the packs for the active warehouse, loading and caching them on first use. The
/// returned `Arc` lets a lookup search without holding the registry lock.
fn loaded_packs() -> Result<Arc<PackSet>, String> {
    let key = file_utils::get_path_objects_root();

    if let Some(packs) = registry().lock().expect("the pack registry lock is poisoned").get(&key) {
        return Ok(Arc::clone(packs));
    }

    reload_packs()
}

/// How many times this process read a pack folder into a pack set, and how many of those sets a
/// preload cached. Test-only observability across the subprocess boundary, printed under
/// `FORKLIFT_DEBUG_PACK_COUNTS`: a preload that raced the render into a second read, or one that
/// fired for a walk with nothing to render, is invisible in the output alone.
static PACK_SET_READ_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static PACK_PRELOAD_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The process-wide pack-folder read count — see [`PACK_SET_READ_COUNT`].
pub fn pack_set_read_count() -> u64 {
    PACK_SET_READ_COUNT.load(std::sync::atomic::Ordering::Relaxed)
}

/// The process-wide count of pack sets a preload cached — see [`PACK_SET_READ_COUNT`].
pub fn pack_preload_count() -> u64 {
    PACK_PRELOAD_COUNT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Where the active warehouse's pack set lives: its registry key and its pack folder, resolved
/// when this is made. A storage-root scope is thread-local, so a caller that hands the read to
/// other threads resolves this first, on its own thread.
#[derive(Clone, Debug)]
pub struct PackSetLocation {
    key: PathBuf,
    folder: PathBuf,
}

impl PackSetLocation {
    /// The active warehouse's pack set, as the calling thread resolves it.
    pub fn current() -> Self {
        Self { key: file_utils::get_path_objects_root(), folder: pack_folder() }
    }

    /// Start reading this pack set on a background thread. Opening a pack set reads and validates
    /// every index, ~4.4 ms for git.git's ~500k records (FORK-183), so a command that walks first
    /// and looks objects up after overlaps the two instead of paying them in turn.
    ///
    /// The set is cached only if nothing was cached for the key meanwhile, and a read error is
    /// dropped: the first real lookup then reads the folder itself and reports the error where it
    /// always has. Dropping the result without waiting on it detaches the thread, and process
    /// exit does not wait for it.
    pub fn preload(&self) -> PackPreload {
        let PackSetLocation { key, folder } = self.clone();

        let handle = std::thread::Builder::new()
            .name("forklift-pack-preload".to_string())
            .spawn(move || {
                if registry().lock().expect("the pack registry lock is poisoned").contains_key(&key)
                {
                    return;
                }

                if let Ok(packs) = load_packs_from_disk(&folder, IndexCheck::Lazy) {
                    registry()
                        .lock()
                        .expect("the pack registry lock is poisoned")
                        .entry(key)
                        .or_insert_with(|| {
                            PACK_PRELOAD_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            Arc::new(packs)
                        });
                }
            })
            .ok();

        PackPreload { handle }
    }
}

/// A pack set being read on a background thread ahead of its first lookup (see
/// [`PackSetLocation::preload`]).
pub struct PackPreload {
    handle: Option<std::thread::JoinHandle<()>>,
}

impl PackPreload {
    /// Wait for the preload to land, so the next lookup finds the set cached rather than racing
    /// the background read into a second one. The join runs on tokio's blocking pool, so the
    /// awaiting task's worker stays free meanwhile.
    pub async fn landed(self) {
        if let Some(handle) = self.handle {
            let _ = tokio::task::spawn_blocking(move || handle.join()).await;
        }
    }
}

/// Load the active warehouse's packs from disk and cache them, replacing whatever was cached.
/// Two threads reloading at once may overwrite each other; an older set that wins carries an
/// older stamp, so the next miss sees the folder past it and reloads again.
fn reload_packs() -> Result<Arc<PackSet>, String> {
    let key = file_utils::get_path_objects_root();
    let packs = Arc::new(load_packs_from_disk(&pack_folder(), IndexCheck::Lazy)?);

    registry().lock().expect("the pack registry lock is poisoned").insert(key, Arc::clone(&packs));

    Ok(packs)
}

/// Compare the cached pack set with the pack folder and reload it if the folder has changed.
///
/// A presence check trusts a hit in the cached set without a look at the disk, so a pack removed
/// behind this process (a backup restored in place, a warehouse deleted and created again) still
/// reads as held. A server calls this once per request, before it vouches for content: a client
/// that is told an object is held does not upload it, and may free its own copy.
pub fn refresh_cached_packs() -> Result<(), String> {
    reloaded_if_stale(&*loaded_packs()?).map(drop)
}

/// Revalidate `cached` against the pack folder after a lookup in it missed, reloading when the
/// folder has moved on: `Ok(Some(fresh))` when it reloaded (retry the lookup there), `Ok(None)`
/// when `cached` is still current.
///
/// This is what lets a long-lived process (a live server) see packs another process published
/// after it cached its set — an external `compact`, a bundle install, a bulk ingest — without
/// paying a full reload on every miss. A hit never comes here, so it stays syscall-free.
///
/// Two checks, in order:
///
/// 1. **Broken entries.** A quarantined or unenumerable pair is not a function of the folder's
///    names, so each one is checked on its own: a full reload if either of its files changed
///    since it was stamped, or when its [`FailureKind`] says to retry: an `open` failure once both
///    files open, a post-`open` I/O failure once [`IO_FAILURE_RETRY_INTERVAL`] has passed. A
///    fixed-state failure whose files are unchanged costs two `stat`s and is never re-read.
/// 2. **The folder.** A reload if its mtime differs from the stamp. An equal mtime is proof only
///    when the stamp is not racy ([`StampTimes::is_racy`]); a racy one lists the folder and
///    reloads if the pack names differ, otherwise refreshes the stamp's times from values read
///    before that listing.
///
/// Precondition: a local filesystem whose directory mtime moves when an entry is created,
/// renamed or removed, and whose clock does not step backwards past [`MTIME_GRANULARITY`].
fn reloaded_if_stale(cached: &PackSet) -> Result<Option<Arc<PackSet>>, String> {
    let folder = pack_folder();
    if pack_set_is_current(cached, &folder)? {
        return Ok(None);
    }

    // One reload at a time: after an external compact, every concurrent miss on a live server
    // finds the same set stale, and each would otherwise read every index into its own copy. A
    // thread that waited here takes the set the thread before it loaded, if that one is current.
    let key = file_utils::get_path_objects_root();
    let reload_lock = Arc::clone(
        RELOAD_LOCKS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .expect("the pack reload locks are poisoned")
            .entry(key.clone())
            .or_default(),
    );
    let _reloading = reload_lock.lock().expect("the pack reload lock is poisoned");

    let newer = registry()
        .lock()
        .expect("the pack registry lock is poisoned")
        .get(&key)
        .filter(|entry| !std::ptr::eq(Arc::as_ptr(entry), cached))
        .map(Arc::clone);

    if let Some(newer) = newer {
        if pack_set_is_current(&newer, &folder)? {
            return Ok(Some(newer));
        }
    }

    reload_packs().map(Some)
}

/// Serializes [`reloaded_if_stale`]'s reloads per warehouse object store (keyed like
/// [`PACK_REGISTRY`]), so one warehouse's reload never holds up another's.
static RELOAD_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();

/// The check behind [`reloaded_if_stale`]. A `stat` or listing failure on the folder reads as
/// "not current", so the reload that follows reports it as the environment failure it is.
fn pack_set_is_current(set: &PackSet, folder: &Path) -> Result<bool, String> {
    let broken =
        set.quarantined
            .iter()
            .map(|q| {
                (
                    &q.index_path,
                    &q.stamp,
                    q.failure,
                    q.attempted_at,
                    q.index_path.with_extension(FILE_EXTENSION_PACK_DATA),
                )
            })
            .chain(set.unenumerable.iter().map(|u| {
                (&u.index_path, &u.stamp, u.failure, u.attempted_at, u.index_path.clone())
            }))
            // A table has no data file, so its stamp's data half stays `Absent` on both sides.
            .chain(
                set.unreadable_signature_tables
                    .iter()
                    .map(|t| (&t.path, &t.stamp, t.failure, t.attempted_at, t.path.clone())),
            );

    for (index_path, stamp, failure, attempted_at, open_probe) in broken {
        if broken_pair_changed(index_path, stamp, failure, attempted_at, &open_probe) {
            return Ok(false);
        }
    }

    let stored = *set.stamp.times.lock().expect("the pack stamp lock is poisoned");

    // Read before the stat, and the stat before the listing (see `FolderStamp`).
    let read_at = SystemTime::now();
    let modified = match std::fs::metadata(folder) {
        Ok(metadata) => Some(metadata.modified().ok()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Ok(false),
    };

    if modified != stored.modified {
        return Ok(false);
    }

    if !stored.is_racy() {
        return Ok(true);
    }

    let Ok(entries) = std::fs::read_dir(folder) else {
        return Ok(false);
    };

    let mut names = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            return Ok(false);
        };
        if is_pack_file_name(&entry.path()) {
            names.push(entry.file_name());
        }
    }
    names.sort();

    if names != set.stamp.names {
        return Ok(false);
    }

    *set.stamp.times.lock().expect("the pack stamp lock is poisoned") =
        StampTimes { modified, read_at };
    Ok(true)
}

/// Whether a broken pair may now classify differently, so the set must be reloaded (which
/// re-classifies it with the loader's own classifier): either file changed since it was stamped,
/// its stamp was taken inside a file's mtime tick and that tick has since passed
/// ([`PairStamp::settles_at`]), or its failure kind ([`FailureKind`]) says to retry now — an
/// `open` failure once `open_probe` opens (one `open` per miss, no read), a post-`open` I/O
/// failure once [`IO_FAILURE_RETRY_INTERVAL`] has passed since it was attempted.
///
/// `open_probe` is the file whose `open` decides the pair's classification: the index for an
/// unenumerable pair (its index is what could not be read), the data file for a quarantined one
/// (its index was read; a data file that opens is what would load it).
fn broken_pair_changed(
    index_path: &Path,
    stamp: &PairStamp,
    failure: FailureKind,
    attempted_at: Instant,
    open_probe: &Path,
) -> bool {
    if !pair_stamp(index_path).files_match(stamp) {
        return true;
    }

    if stamp.settles_at.is_some_and(|settles_at| SystemTime::now() > settles_at) {
        return true;
    }

    match failure {
        FailureKind::Fixed => false,
        FailureKind::Io => attempted_at.elapsed() >= IO_FAILURE_RETRY_INTERVAL,
        FailureKind::Open => !matches!(
            std::fs::File::open(open_probe), Err(error) if error.kind() != std::io::ErrorKind::NotFound
        ),
    }
}

/// Whether `hash` is named only by a quarantined (data-missing) pack index — the honest-wording
/// half of FORK-47's `Absent` gate (DESIGN.html §3.1.1): a hash a quarantined index names is not
/// "no surviving index names this hash," so its ordinary read must say so rather than reading a
/// bare, indistinguishable-from-never-existed `Absent`. Membership is a binary search over each
/// quarantined index's resident sorted bytes ([`QuarantinedPack::contains`]) — no per-hash parse.
///
/// Consults [`loaded_packs`] (current in every caller today: this is only ever reached right
/// after a `retrieve_from_packs` miss, which revalidated the set against the pack folder). An
/// unparseable index's hash set is unknown, so it never gates a verdict (I4) — except an index of
/// another format version ([`UnenumerablePack::foreign_version`]), which is known to be a pack
/// index this build cannot read: it gates every hash, so a store written by another build fails
/// its reads by name rather than reading its objects as absent.
///
/// # Returns
/// * `Ok(Some((message, cause)))` - `hash` is named by a quarantined index
///   ([`file_utils::Unreadable::PackDamage`]), or a foreign-version index may hold it
///   ([`file_utils::Unreadable::Other`]: no heal of this build reads it); `message` is ready to
///   use as the [`file_utils::StoreReadOutcome::Unverifiable`] payload, naming the index file and
///   its error.
/// * `Ok(None)`          - No quarantined index names `hash`, and no foreign-version index exists.
/// * `Err(String)`       - The pack registry itself could not be loaded.
pub(crate) fn quarantine_reason(
    hash: &str,
) -> Result<Option<(String, file_utils::Unreadable)>, String> {
    let Some(hash_bytes) = hash_to_bytes(hash) else {
        return Ok(None);
    };

    let pack_set = loaded_packs()?;

    for quarantined in pack_set.quarantined.iter() {
        if quarantined.contains(&hash_bytes) {
            return Ok(Some((
                format!(
                    "named by pack index \"{}\" whose data file could not be loaded: {}",
                    quarantined.index_path.to_string_lossy(),
                    quarantined.error
                ),
                file_utils::Unreadable::PackDamage,
            )));
        }
    }

    // A pack index of another format version may hold any hash, so it can rule none out.
    if let Some(foreign) = pack_set.unenumerable.iter().find(|pack| pack.foreign_version) {
        return Ok(Some((
            format!(
                "possibly held by pack index \"{}\", which this build cannot read: {}",
                foreign.index_path.to_string_lossy(),
                foreign.error
            ),
            file_utils::Unreadable::Other,
        )));
    }

    Ok(None)
}

/// Why the liveness walk of a sweep that deletes cannot read a presence miss on `hash` as absent
/// (FORK-193). Asked only after `file_utils::does_object_exist` missed, which revalidated the
/// cached pack set against the pack folder, so this answers from that set with no I/O of its own.
///
/// Stricter than [`quarantine_reason`], which gates the verdict of an ordinary read: on top of a
/// quarantined or foreign-version index, a corrupt bucket of a loaded pack may hold the hash, and
/// so may an index that could not be parsed at all. A read may treat such an index as inert (I4),
/// since the worst a missed copy costs it is an honest `Absent`. A sweep may not: what the hash
/// references would be deleted.
///
/// # Returns
/// * `Ok(Some(reason))` - Some pack index may hold `hash` but cannot serve it; `reason` names it.
/// * `Ok(None)`         - No pack index could hold `hash` unseen.
/// * `Err(String)`      - The pack registry itself could not be loaded.
pub(crate) fn sweep_unreadable_reason(hash: &str) -> Result<Option<String>, String> {
    if let Some((reason, _)) = quarantine_reason(hash)? {
        return Ok(Some(reason));
    }

    let Some(hash_bytes) = hash_to_bytes(hash) else {
        return Ok(None);
    };

    let pack_set = loaded_packs()?;

    for pack in pack_set.packs.iter() {
        if let Located::CorruptBucket(bucket) = pack.locate(&hash_bytes) {
            if is_exonerated_by_salvage(&pack.index_path(), &hash_bytes) {
                continue;
            }
            return Ok(Some(pack.corrupt_bucket_error(bucket)));
        }
    }

    // `quarantine_reason` answered for a foreign-version index, so this one is unparseable.
    if let Some(unparsed) = pack_set.unenumerable.first() {
        return Ok(Some(format!(
            "possibly held by pack index \"{}\", which could not be parsed: {}; restore it, or move \
            it out of the pack folder if it holds nothing this warehouse needs",
            unparsed.index_path.to_string_lossy(),
            unparsed.error
        )));
    }

    Ok(None)
}

/// The pack files that might hold a hash the read path found absent, though no verdict leans on
/// them (I4): every index that could not be parsed, other than one of another format version
/// (which [`quarantine_reason`] answers for), and every data file with no index beside it. An
/// absent read names them, so its reader knows the object may not be lost, and `forklift heal`
/// rebuilds such an index from its data file where it can. Answers from the cached set, current
/// right after a read's miss revalidated it.
///
/// # Returns
/// * `Ok(Vec<PathBuf>)` - The files, indexes first, each in name order.
/// * `Err(String)`      - The pack registry itself could not be loaded.
pub(crate) fn unindexed_holders() -> Result<Vec<PathBuf>, String> {
    #[cfg(test)]
    if let Some(error) = UNINDEXED_HOLDERS_FAIL.with(|slot| slot.borrow().clone()) {
        return Err(error);
    }

    let pack_set = loaded_packs()?;
    let mut holders: Vec<PathBuf> = pack_set
        .unenumerable
        .iter()
        .filter(|pack| !pack.foreign_version)
        .map(|pack| pack.index_path.clone())
        .collect();
    holders.sort();
    holders.extend(orphan_data_files(&pack_folder(), &pack_set.stamp.names));
    Ok(holders)
}

#[cfg(test)]
thread_local! {
    static UNINDEXED_HOLDERS_FAIL: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Make [`unindexed_holders`] on this thread fail with `error` until the guard drops: a registry
/// that cannot be loaded after a read's miss loaded it, which only another thread's eviction and a
/// failing reload reach otherwise.
#[cfg(test)]
pub(crate) fn fail_unindexed_holders(error: &str) -> impl Drop {
    struct Failing;
    impl Drop for Failing {
        fn drop(&mut self) {
            UNINDEXED_HOLDERS_FAIL.with(|slot| slot.borrow_mut().take());
        }
    }
    UNINDEXED_HOLDERS_FAIL.with(|slot| *slot.borrow_mut() = Some(error.to_string()));
    Failing
}

/// What the packs cannot list, read once ([`unlisted_packs`]) for any number of prefixes
/// ([`UnlistedPacks::reason_for`]): the pack set as it stands, and why every prefix is unlisted
/// alike when one is (the prefix-independent part, told once).
pub(crate) struct UnlistedPacks {
    packs: Arc<PackSet>,
    every_prefix: Option<String>,
}

/// Read what the packs cannot list (see [`UnlistedPacks`]): the pack registry, reloaded once if
/// it is stale, and the parts of the answer no prefix changes, an index of another format version
/// or any pack file with no index this build can read (every one of these may hold any hash).
///
/// # Returns
/// * `Err(String)` - The pack registry itself could not be loaded.
pub(crate) fn unlisted_packs() -> Result<UnlistedPacks, String> {
    let cached = loaded_packs()?;
    let packs = reloaded_if_stale(&cached)?.unwrap_or(cached);

    let every_prefix = match packs.unenumerable.first() {
        Some(unread) => Some(format!(
            "pack index \"{}\" may hold an object it may be, and could not be read: {}",
            unread.index_path.to_string_lossy(),
            unread.error
        )),
        None => orphan_data_files(&pack_folder(), &packs.stamp.names).first().map(|orphan| {
            format!(
                "pack data file \"{}\" may hold an object it may be, and has no index beside it",
                orphan.to_string_lossy()
            )
        }),
    };

    Ok(UnlistedPacks { packs, every_prefix })
}

impl UnlistedPacks {
    /// Why the packs cannot list every object whose hash starts with `prefix`, so that what
    /// [`find_hashes_with_prefix`] answers, found or not, is not the store's whole answer: a
    /// quarantined index that names such a hash (its data file did not load) or whose bucket for
    /// the prefix is corrupt, else the reason every prefix shares ([`unlisted_packs`]). Answers
    /// from the same set [`find_hashes_with_prefix`] reads.
    ///
    /// # Returns
    /// * `Some(reason)` - A pack may hold a match unseen; `reason` names the file and why.
    /// * `None`         - Every pack that could hold a match is listed.
    pub(crate) fn reason_for(&self, prefix: &str) -> Option<String> {
        for quarantined in self.packs.quarantined.iter() {
            let path = quarantined.index_path.to_string_lossy();
            match quarantined.index.records_for_hex_prefix(prefix) {
                Err(bucket) => {
                    return Some(index_format::corrupt_bucket_message(
                        &quarantined.index_path,
                        bucket,
                    ));
                }
                Ok(records)
                    if records
                        .iter()
                        .any(|record| sign_utils::to_hex(record.hash).starts_with(prefix)) =>
                {
                    return Some(format!(
                        "pack index \"{}\" names an object it may be, and its data file could not be loaded: {}",
                        path, quarantined.error
                    ));
                }
                Ok(_) => {}
            }
        }

        self.every_prefix.clone()
    }
}

/// Every data file among `names` (a pack folder's listing) with no index of the same stem.
fn orphan_data_files(folder: &Path, names: &[OsString]) -> Vec<PathBuf> {
    let mut orphans: Vec<PathBuf> = names
        .iter()
        .map(|name| folder.join(name))
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some(FILE_EXTENSION_PACK_DATA))
        .filter(|data| {
            let index = data.with_extension(FILE_EXTENSION_PACK_INDEX);
            !names.iter().any(|name| index.file_name() == Some(name.as_os_str()))
        })
        .collect();
    orphans.sort();
    orphans
}

/// What the running full repack's salvage ([`salvage_damaged_packs`]) concluded about each damaged
/// pack, keyed by index path. Registered and cleared by [`SalvageRegistration`], which lives only
/// as long as the repack reads objects (target collection and packing), under its locks and
/// before anything is deleted.
static SALVAGE_REGISTRY: Mutex<Vec<(PathBuf, Salvaged)>> = Mutex::new(Vec::new());

/// One damaged pack's salvage verdict (see [`SALVAGE_REGISTRY`]).
#[derive(Clone)]
enum Salvaged {
    /// Every record the pack's data file holds now reads verified from another copy, so a hash
    /// its raw record table (held here) does not name was never in it, whatever bucket it falls
    /// in: [`sweep_unreadable_reason`] does not answer for it.
    Complete(Arc<HashSet<[u8; HASH_LEN]>>),
    /// Some record could not be recovered: an object read through the pack's damaged part may
    /// have no other copy, and [`LoadedPack::corrupt_bucket_error`] says so.
    Incomplete,
}

/// Whether a completely salvaged pack's index at `index_path` is exonerated from holding
/// `hash_bytes` (see [`SALVAGE_REGISTRY`]).
fn is_exonerated_by_salvage(index_path: &Path, hash_bytes: &[u8; HASH_LEN]) -> bool {
    let registry = SALVAGE_REGISTRY.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    registry.iter().any(|(path, salvaged)| {
        path == index_path
            && matches!(salvaged, Salvaged::Complete(raw_table) if !raw_table.contains(hash_bytes))
    })
}

/// Whether the running full repack could not completely salvage the pack at `index_path` (see
/// [`SALVAGE_REGISTRY`]).
fn is_incompletely_salvaged(index_path: &Path) -> bool {
    let registry = SALVAGE_REGISTRY.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    registry
        .iter()
        .any(|(path, salvaged)| path == index_path && matches!(salvaged, Salvaged::Incomplete))
}

/// The registration of a full repack's salvage verdicts in [`SALVAGE_REGISTRY`], removed again on
/// drop, so neither the exoneration nor the salvage context outlives the repack's reading phase
/// (and the locks) it was established under.
struct SalvageRegistration {
    index_paths: Vec<PathBuf>,
}

impl SalvageRegistration {
    fn register(packs: Vec<(PathBuf, Salvaged)>) -> SalvageRegistration {
        let index_paths = packs.iter().map(|(path, _)| path.clone()).collect();
        let mut registry = SALVAGE_REGISTRY.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        registry.extend(packs);
        SalvageRegistration { index_paths }
    }
}

impl Drop for SalvageRegistration {
    fn drop(&mut self) {
        let mut registry = SALVAGE_REGISTRY.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        for index_path in &self.index_paths {
            if let Some(at) = registry.iter().position(|(path, _)| path == index_path) {
                registry.remove(at);
            }
        }
    }
}

/// [`pack_health_snapshot`]'s result: every quarantined index's `(path, load error)` and every
/// unenumerable index's `(path, parse error)`, as of one uncached load.
pub(crate) struct PackHealthSnapshot {
    pub quarantined: Vec<(PathBuf, String)>,
    pub unenumerable: Vec<(PathBuf, String)>,
    pub damaged: Vec<(PathBuf, String)>,
    pub foreign: Vec<(PathBuf, String)>,
    /// Data files with no index beside them, whose objects no read can reach.
    pub orphans: Vec<PathBuf>,
}

/// A point-in-time snapshot of the pack folder's problem lists (FORK-47, DESIGN.html §3.1.1):
/// quarantined, unenumerable and foreign-version indexes as the registry classifies them, plus
/// damaged packs, which only this census load ([`IndexCheck::Full`]) tells apart. Loaded
/// **uncached** — `load_packs_from_disk` directly, exactly the pattern
/// [`store_status`] uses, reading nothing from and writing nothing to the shared registry
/// [`loaded_packs`] caches. A report path (this one, and `store_status`) must never
/// `invalidate_cache()` or otherwise perturb a live registry a concurrent read depends on; the
/// residual staleness window — an index rotting between this call and whatever later reads it —
/// is irreducible (the same window every other snapshot-then-act sequence in this crate has) and
/// advisory-only: it can change a warning line, never a read verdict, since a verdict is decided
/// fresh, per hash, by the read path itself at the moment it runs.
///
/// `forklift heal`'s recovery pass ([`crate::util::recovery_utils::run`]) calls this once at
/// entry so every problem index is warned about on every run, independent of
/// what (if anything) is actually tainted.
///
/// # Returns
/// * `Ok(PackHealthSnapshot)` - The quarantined and unenumerable lists as of this call.
/// * `Err(String)`            - The pack folder itself could not be enumerated (an environment
///   failure — see [`load_packs_from_disk`]).
pub(crate) fn pack_health_snapshot() -> Result<PackHealthSnapshot, String> {
    let folder = pack_folder();
    let PackSet { quarantined, unenumerable, damaged, stamp, .. } =
        load_packs_from_disk(&folder, IndexCheck::Full)?;
    let (foreign, unenumerable): (Vec<_>, Vec<_>) =
        unenumerable.into_iter().partition(|u| u.foreign_version);

    Ok(PackHealthSnapshot {
        quarantined: quarantined.into_iter().map(|q| (q.index_path, q.error)).collect(),
        unenumerable: unenumerable.into_iter().map(|u| (u.index_path, u.error)).collect(),
        foreign: foreign.into_iter().map(|u| (u.index_path, u.error)).collect(),
        damaged: damaged.into_iter().map(|d| (d.index_path, d.error)).collect(),
        orphans: orphan_data_files(&folder, &stamp.names),
    })
}

/// Forget the cached packs for the active warehouse, so the next read reloads them from disk.
///
/// Called after `compact`/a bundle install write new packs in this process, so a later read in
/// the same process sees them — and, the same idiom in reverse, called defensively *before*
/// deleting or renaming pack files this process may have already mmap'd. The cached [`PackSet`]
/// holds a `memmap2::Mmap` per pack; the original worry was that an open mmap blocks its own
/// pack file's deletion on Windows. **That specific claim was tested directly on
/// `windows-latest` and did not hold**: `load_pack_pair` opens the pack file with a
/// plain `std::fs::File::open`, and Rust's `std::fs::File` defaults its Windows share mode to
/// include `FILE_SHARE_DELETE`, so a file mapped from that handle stays deletable the whole time
/// it's open — see `an_mmapd_pack_does_not_block_its_own_directory_removal` in this file's own
/// tests for the confirming probe. Calling this before a delete/rename is kept anyway, here and
/// at the pre-existing `compact`/import call sites: it is cheap, and correctness-neutral either
/// way (a caller that drops the cache and then reloads it pays one extra disk read, never a
/// wrong answer), so there's no reason to remove the insurance now that the specific rationale
/// for it has been shown false. Do not re-cite the Windows-deletion-blocking claim as settled;
/// it isn't, on this platform/toolchain — if you're relying on it for a *new* decision, verify
/// it the same way this one was.
///
/// `pub` (not `pub(crate)`) so a caller in the `forklift` binary crate — `clone`, dropping the
/// mappings its run loaded — can call it too; every other caller here is within this crate.
pub fn invalidate_cache() {
    registry()
        .lock()
        .expect("the pack registry lock is poisoned")
        .remove(&file_utils::get_path_objects_root());
    // Bytes reconstructed against the old mapping may be wrong (a record since rewritten); they
    // are only ever a delta's dictionary, so keeping them is never wrong, but it would make every
    // read built on them fail its fast attempt until they age out. Only this warehouse's entries
    // go (the key's objects-root prefix), so a reload here costs another warehouse nothing.
    unverified_base_cache().remove_prefixed(&file_utils::read_cache_prefix());
}

/// Drop the unverified delta bases whose key starts with `prefix`.
pub(crate) fn forget_unverified_bases(prefix: &str) {
    unverified_base_cache().remove_prefixed(prefix);
}

/// Forget everything this process holds about the current warehouse's objects: its pack set
/// and reload lock, its entries in the verified read cache, the parsed-tree cache and the
/// unverified-base cache, and its commit-graph shards. For a server letting a warehouse go: once it
/// is not live another process may delete objects from it (gc, a full repack), and every one of
/// those caches answers a hit without looking at the disk, so a kept entry would report a deleted
/// object as present — to a client deciding what to upload, and to the closure check of a ref
/// update. Only this warehouse's entries go, so the next one served pays nothing for it.
pub fn forget_warehouse() {
    invalidate_cache();
    RELOAD_LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .expect("the pack reload lock map is poisoned")
        .remove(&file_utils::get_path_objects_root());
    file_utils::forget_cached_objects();
    object_utils::forget_cached_trees();
    graph_utils::forget_shards();
}

/// The densify-pending marker's filename, in the pack folder. Presence-only — its content is
/// just a human-readable note, never parsed — set after a bulk ingest (`StoreIngest::finish`,
/// `import_transport_packs`) publishes at least one pack, and cleared after a successful
/// `compact --all --redelta`. Those bulk paths append per-object or per-pack, so their delta
/// chains can only ever see the similarity a per-path/per-pack window offers; a full `--redelta`
/// pass is the one thing that lets them see cross-path similarity too, so the marker is a hint
/// that the win is still on the table, not something anything auto-runs (redelta is a one-shot,
/// CPU-bound minutes-long pass — out of budget for auto-maintenance's cheap-and-rare contract).
const FILE_NAME_DENSIFY_MARKER: &str = "densify-pending";

/// Record that this store would benefit from a `compact --all --redelta` pass. Best-effort: a
/// failure here must never fail the ingest that just succeeded, so errors are swallowed — a
/// missed marker only costs a missed suggestion, never correctness.
fn mark_densify_pending(pack_folder: &Path) {
    let _ = std::fs::write(
        pack_folder.join(FILE_NAME_DENSIFY_MARKER),
        "This store was bulk-ingested (git import or a clone bundle install) and has not \
        been through a full delta-compress pass yet. Run \"forklift store compact --all --redelta\" \
        to shrink it further. Safe to delete; it is only a hint.\n",
    );
}

/// Clear the densify-pending marker after a successful `compact --all --redelta` run, so the
/// suggestion does not fire again until another bulk ingest re-sets it — redelta should not be
/// repeated back-to-back on the same store (see the KNOWN GAP note on `retrieve_from_packs`).
/// Best-effort, same reasoning as `mark_densify_pending`.
fn clear_densify_pending(pack_folder: &Path) {
    let _ = crate::util::file_utils::remove_file(pack_folder.join(FILE_NAME_DENSIFY_MARKER));
}

/// Whether the object store carries the densify-pending marker — surfaced by `store` as a
/// suggestion. Never consulted to decide behavior; the marker is presence-only and read here as
/// a plain existence check, not parsed.
pub fn densify_pending() -> Result<bool, String> {
    Ok(pack_folder().join(FILE_NAME_DENSIFY_MARKER).exists())
}

/// Load every pack in `pack_folder` (its data file and index mapped). A missing pack folder is
/// simply no packs. `check` decides how much of each index is validated up front: the registry
/// loads [`IndexCheck::Lazy`], a census [`IndexCheck::Full`].
///
/// A single broken pair no longer fails the whole load (FORK-47, DESIGN.html §3.1.1): a
/// `load_pack_pair` failure re-attempts the registry-independent index parse alone (the same
/// read-and-parse shape [`hashes_in_index_file`] uses, without ever touching the data file that
/// just failed). If the index itself parses, the pair is orphaned rather than corrupt — its index
/// bytes and the load's error are kept in `quarantined`, so a
/// read for a hash it names can still say something honest (`quarantine_reason`) instead of a bare
/// `Absent`. If the index does not parse either, it goes to `unenumerable` — its hash set is
/// unknown, so (I4) it gates no verdict — unless it is of another format version, which gates
/// every hash (see [`quarantine_reason`]).
/// Only a `read_dir` failure on the pack folder itself (not `NotFound`) is still a whole-load
/// `Err` — an environment failure, not a per-pack one.
///
/// The returned set carries a [`FolderStamp`] taken before the listing, and each broken entry a
/// [`PairStamp`] taken before its load, which is what [`reloaded_if_stale`] compares against.
///
/// A file the listing named can be gone by the time it is opened: a compaction in another
/// process publishes what replaces it, then deletes it. Read as damage, that would refuse a healthy
/// store: a parcel's signature would read unreadable. So when a broken entry's
/// listed file is gone (see [`listing_went_stale`]), the listing is stale, and the load starts over
/// from a new one, which names the replacements, since they were published first. A folder that
/// keeps changing under [`LISTING_ATTEMPTS`] loads in a row is an error, never a stale verdict.
fn load_packs_from_disk(pack_folder: &Path, check: IndexCheck) -> Result<PackSet, String> {
    for _ in 0..LISTING_ATTEMPTS {
        let set = load_listed_packs(pack_folder, check)?;
        if !listing_went_stale(&set) {
            return Ok(set);
        }
    }

    Err(format!(
        "The pack folder \"{}\" kept changing while it was read: {} times in a row, a file it listed \
        was gone before it could be opened. Try again once the other process writing to it (a compact, \
        most likely) has finished.",
        pack_folder.to_string_lossy(),
        LISTING_ATTEMPTS
    ))
}

/// How many listings [`load_packs_from_disk`] takes before it gives up on a pack folder that
/// changes under every one. A compaction publishes the replacements before it deletes, so the
/// listing after an overlap names them at once, with no pause: a reload runs under the reload
/// lock, which every other miss on the warehouse waits on. The rest is margin for compactions
/// back to back.
const LISTING_ATTEMPTS: usize = 8;

/// Whether a file the listing named for one of `set`'s broken entries is now gone: proof that the
/// folder changed between the listing and the open, so the entry's failure says nothing about the
/// store. Asked with `symlink_metadata`, so a dangling link stays what it is, a broken entry, and
/// never makes a load start over forever. A data file the listing did not name is no evidence:
/// an index that stands without its data is how a damaged pair looks.
fn listing_went_stale(set: &PackSet) -> bool {
    let listed = |path: &Path| {
        path.file_name().is_some_and(|name| {
            set.stamp.names.binary_search_by(|listed| listed.as_os_str().cmp(name)).is_ok()
        })
    };
    let gone = |path: &Path| {
        matches!(
            std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    };
    let vanished = |path: &Path| listed(path) && gone(path);
    let pair_vanished = |index_path: &Path| {
        vanished(index_path) || vanished(&index_path.with_extension(FILE_EXTENSION_PACK_DATA))
    };

    set.unreadable_signature_tables.iter().any(|table| vanished(&table.path))
        || set.quarantined.iter().any(|pack| pair_vanished(&pack.index_path))
        || set.unenumerable.iter().any(|pack| pair_vanished(&pack.index_path))
}

/// A step for a test to run between a listing and its opens, and the one check it is for, if any.
#[cfg(test)]
type ArmedListingStep = (Option<IndexCheck>, Box<dyn FnOnce()>);

#[cfg(test)]
thread_local! {
    /// A step [`load_listed_packs`] runs once on this thread, between its listing and its opens:
    /// where a test puts another process's compaction, which can land between the two.
    static BETWEEN_LISTING_AND_OPENS: std::cell::RefCell<Option<ArmedListingStep>> = const { std::cell::RefCell::new(None) };
}

/// Run `step` once on this thread, in the next pack-set load, after it lists the pack folder and
/// before it opens anything. Dropping the guard disarms a step that has not run.
#[cfg(test)]
#[must_use = "the step is disarmed when the guard drops"]
pub(crate) fn between_next_listing_and_opens(step: impl FnOnce() + 'static) -> ListingStep {
    arm_listing_step(None, Box::new(step))
}

/// [`between_next_listing_and_opens`], for the next load under `only` alone when it is given.
#[cfg(test)]
fn arm_listing_step(only: Option<IndexCheck>, step: Box<dyn FnOnce()>) -> ListingStep {
    BETWEEN_LISTING_AND_OPENS.with(|slot| *slot.borrow_mut() = Some((only, step)));
    ListingStep(())
}

/// The guard [`between_next_listing_and_opens`] returns.
#[cfg(test)]
pub(crate) struct ListingStep(());

#[cfg(test)]
impl Drop for ListingStep {
    fn drop(&mut self) {
        BETWEEN_LISTING_AND_OPENS.with(|slot| slot.borrow_mut().take());
    }
}

/// Stand a compaction in another process between each of this thread's next `times` pack-folder
/// listings and their opens (only those of loads under `only`, when it is given): each deletes the
/// signature table the listing just named and publishes the next. Returns how many have run.
/// Writes the first table into the active pack folder.
#[cfg(test)]
pub(crate) fn churn_next_listings(
    times: u8,
    only: Option<IndexCheck>,
) -> std::rc::Rc<std::cell::Cell<u8>> {
    fn table(seed: u8) -> (PathBuf, Vec<u8>) {
        let mut parcel = [seed; HASH_LEN];
        parcel[0] = 0xc5;
        let entries = vec![(parcel, vec![seed; 64])];
        let name =
            format!("{}.{}", signature_table::table_id(&entries), FILE_EXTENSION_SIGNATURE_TABLE);
        (pack_folder().join(name), signature_table::build(&entries))
    }
    fn arm(steps: std::rc::Rc<std::cell::Cell<u8>>, times: u8, only: Option<IndexCheck>) {
        std::mem::forget(arm_listing_step(
            only,
            Box::new(move || {
                let seed = steps.get() + 1;
                crate::util::file_utils::remove_file(&table(seed).0).unwrap();
                let (next, bytes) = table(seed + 1);
                std::fs::write(next, bytes).unwrap();
                steps.set(seed);
                if seed < times {
                    arm(steps, times, only);
                }
            }),
        ));
    }

    let (first, bytes) = table(1);
    std::fs::write(first, bytes).unwrap();
    let steps = std::rc::Rc::new(std::cell::Cell::new(0));
    arm(std::rc::Rc::clone(&steps), times, only);
    steps
}

/// One listing of the pack folder, and the opens of what it named: [`load_packs_from_disk`]
/// without the check that the listing stayed current.
fn load_listed_packs(pack_folder: &Path, check: IndexCheck) -> Result<PackSet, String> {
    PACK_SET_READ_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    let mut packs = Vec::new();
    let mut quarantined = Vec::new();
    let mut unenumerable = Vec::new();
    let mut damaged = Vec::new();
    let mut signature_tables = Vec::new();
    let mut unreadable_signature_tables = Vec::new();
    let mut names = Vec::new();

    // Stamp first, list second (see `FolderStamp`).
    let read_at = SystemTime::now();
    let modified = folder_modified(pack_folder)?;

    let entries = match std::fs::read_dir(pack_folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let stamp =
                FolderStamp { names, times: Mutex::new(StampTimes { modified: None, read_at }) };
            return Ok(PackSet {
                packs,
                quarantined,
                unenumerable,
                damaged,
                signature_tables: Vec::new(),
                unreadable_signature_tables: Vec::new(),
                stamp,
            });
        }
        Err(error) => {
            return Err(format!(
                "Error while reading the pack folder \"{}\": {}",
                pack_folder.to_string_lossy(),
                error
            ));
        }
    };

    // The whole listing first, then the opens, so what "the listing named" means is one moment.
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("Error while listing the pack folder: {}", e))?;
        if is_pack_file_name(&entry.path()) {
            names.push(entry.file_name());
        }
        paths.push(entry.path());
    }

    #[cfg(test)]
    if let Some(step) = BETWEEN_LISTING_AND_OPENS.with(|slot| {
        let mut slot = slot.borrow_mut();
        match slot.as_ref() {
            Some((Some(only), _)) if *only != check => None,
            _ => slot.take().map(|(_, step)| step),
        }
    }) {
        step();
    }

    for path in paths {
        if path.extension().and_then(|e| e.to_str()) == Some(FILE_EXTENSION_SIGNATURE_TABLE) {
            match open_signature_table(&path, check) {
                Ok(table) => signature_tables.push(table),
                Err(table) => unreadable_signature_tables.push(*table),
            }
            continue;
        }

        if path.extension().and_then(|e| e.to_str()) != Some(FILE_EXTENSION_PACK_INDEX) {
            continue;
        }

        match classify_pack_pair(&path, check) {
            PairOutcome::Loaded(pack) => packs.push(pack),
            PairOutcome::Quarantined(pack) => quarantined.push(pack),
            PairOutcome::Unenumerable(pack) => unenumerable.push(pack),
            PairOutcome::Damaged(pack) => damaged.push(pack),
        }
    }

    // `read_dir` order is platform-arbitrary (especially on Windows); a fixed, deterministic
    // enumeration order makes which error a multi-pack failure reports reproducible, and is what
    // lets a test pin the "broken copy enumerated first" case deterministically on every platform.
    packs.sort_by(|a, b| a.data_path.file_name().cmp(&b.data_path.file_name()));
    quarantined.sort_by(|a, b| a.index_path.file_name().cmp(&b.index_path.file_name()));
    damaged.sort_by(|a, b| a.index_path.file_name().cmp(&b.index_path.file_name()));
    signature_tables.sort_by(|a, b| a.path.file_name().cmp(&b.path.file_name()));
    unreadable_signature_tables.sort_by(|a, b| a.path.file_name().cmp(&b.path.file_name()));
    names.sort();

    let stamp =
        FolderStamp { names, times: Mutex::new(StampTimes { modified: Some(modified), read_at }) };
    Ok(PackSet {
        packs,
        quarantined,
        unenumerable,
        damaged,
        signature_tables,
        unreadable_signature_tables,
        stamp,
    })
}

/// Whether `path` names a pack index, pack data file or signature table — the names a
/// [`FolderStamp`] records.
fn is_pack_file_name(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some(FILE_EXTENSION_PACK_INDEX)
            | Some(FILE_EXTENSION_PACK_DATA)
            | Some(FILE_EXTENSION_SIGNATURE_TABLE)
    )
}

/// Open the signature table at `path` for the registry, mapped. Stamped before it is opened, as a
/// pack pair is. Under [`IndexCheck::Full`] every bucket and entry is checked too, so a census
/// reports a table a lookup would fail on.
fn open_signature_table(
    path: &Path,
    check: IndexCheck,
) -> Result<LoadedSignatureTable, Box<UnreadableSignatureTable>> {
    let stamp = pair_stamp(path);
    let attempted_at = Instant::now();
    let unreadable = |message: String, failure: FailureKind| {
        Box::new(UnreadableSignatureTable {
            path: path.to_path_buf(),
            message,
            stamp: stamp.clone(),
            failure,
            attempted_at,
        })
    };
    let io_message = |error: &dyn std::fmt::Display| signature_table::io_message(path, error);

    let file = open_pack_file(path)
        .map_err(|failure| unreadable(io_message(&failure.error), failure.kind))?;
    let len = file.metadata().map_err(|e| unreadable(io_message(&e), FailureKind::Io))?.len();
    // Mapping an empty file fails on some platforms with an error that would read as an I/O fault.
    if len == 0 {
        let error = signature_table::TableError::Corrupt("empty".to_string());
        return Err(unreadable(
            signature_table::unreadable_message(path, &error),
            FailureKind::Fixed,
        ));
    }
    // SAFETY: a published table is write-once: it is created under a temp name, renamed into
    // place, and never modified again, only deleted (as a pack index is).
    let bytes = unsafe { memmap2::Mmap::map(&file) }
        .map_err(|e| unreadable(io_message(&e), FailureKind::Io))?;

    let table = SignatureTable::open(bytes).map_err(|error| {
        unreadable(signature_table::unreadable_message(path, &error), FailureKind::Fixed)
    })?;

    if check == IndexCheck::Full {
        if let Err(detail) = table.all_entries() {
            let error = signature_table::TableError::Corrupt(detail);
            return Err(unreadable(
                signature_table::unreadable_message(path, &error),
                FailureKind::Fixed,
            ));
        }
    }

    Ok(LoadedSignatureTable { path: path.to_path_buf(), table })
}

/// What the signature tables say about one parcel (FORK-333) — see [`tabled_signature`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TabledSignature {
    /// A table holds the parcel's signature: these bytes, checked against their crc.
    Found(Vec<u8>),
    /// No table holds it, and every table could rule it out.
    Missing,
    /// No readable table holds it, and an unreadable table, bucket or entry might: the message
    /// names the table and its remedy.
    Unreadable(String),
}

/// Look `hash`'s signature up in the active warehouse's signature tables. With `revalidate`, the
/// cached set is checked against the pack folder first and reloaded if it moved on — what a
/// lookup does after both layers missed, since a compaction publishes a table before it deletes
/// the sidecars the table replaces.
pub(crate) fn tabled_signature(hash: &str, revalidate: bool) -> Result<TabledSignature, String> {
    let Some(hash_bytes) = hash_to_bytes(hash) else {
        return Ok(TabledSignature::Missing);
    };

    let mut set = loaded_packs()?;
    if revalidate {
        if let Some(fresh) = reloaded_if_stale(&set)? {
            set = fresh;
        }
    }

    Ok(signature_in_set(&set, &hash_bytes))
}

fn signature_in_set(set: &PackSet, hash_bytes: &[u8; HASH_LEN]) -> TabledSignature {
    let mut unreadable = None;

    for loaded in &set.signature_tables {
        match loaded.table.lookup(hash_bytes) {
            signature_table::Lookup::Found(entry) => return TabledSignature::Found(entry.to_vec()),
            signature_table::Lookup::Missing => {}
            signature_table::Lookup::Corrupt(detail) => {
                unreadable.get_or_insert_with(|| {
                    signature_table::unreadable_message(
                        &loaded.path,
                        &signature_table::TableError::Corrupt(detail),
                    )
                });
            }
        }
    }

    match unreadable.or_else(|| set.unreadable_signature_tables.first().map(|t| t.message.clone()))
    {
        Some(message) => TabledSignature::Unreadable(message),
        None => TabledSignature::Missing,
    }
}

/// The pack folder's modification time: `Ok(None)` when it exists but the platform reports none,
/// `Ok(Some(..))` otherwise. A missing folder reads as `Ok(None)` too — its `read_dir` will say
/// `NotFound` next, and the caller records the absence from that. Any other `stat` failure is the
/// same environment failure a `read_dir` on the folder would be.
fn folder_modified(pack_folder: &Path) -> Result<Option<SystemTime>, String> {
    match std::fs::metadata(pack_folder) {
        Ok(metadata) => Ok(metadata.modified().ok()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!(
            "Error while reading the pack folder \"{}\": {}",
            pack_folder.to_string_lossy(),
            error
        )),
    }
}

/// How much of each index a pack load validates up front.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IndexCheck {
    /// The header and fanout table only; each bucket is validated when a lookup first reads it.
    /// What the pack registry loads, so a command pays only for the buckets it touches.
    Lazy,
    /// Every bucket and the tiling check ([`LoadedPack::validate_full`]): a pack that fails is
    /// damaged ([`DamagedPack`]). What a census loads, so it reports every corrupt index.
    Full,
}

/// What the loader makes of one index entry.
enum PairOutcome {
    Loaded(LoadedPack),
    Quarantined(QuarantinedPack),
    Unenumerable(UnenumerablePack),
    /// Loads, but fails [`LoadedPack::validate_full`]; produced only under [`IndexCheck::Full`].
    Damaged(DamagedPack),
}

/// Classify one index entry exactly as the loader does — the single classifier both
/// [`load_packs_from_disk`] and [`reloaded_if_stale`]'s retries rest on, so the two cannot
/// disagree about what a pair is. A `load_pack_pair` failure re-attempts the registry-independent
/// index parse alone (the same read-and-parse shape [`hashes_in_index_file`] uses, without
/// touching the data file that just failed): an index that parses is quarantined, one that does
/// not is unenumerable. The two checks differ in one outcome only: under [`IndexCheck::Full`] a
/// pair that loads but fails [`LoadedPack::validate_full`] is damaged, where the registry's
/// [`IndexCheck::Lazy`] loads it.
///
/// The pair is stamped before it is opened, so a change that lands during the load moves its
/// files past the stamp.
fn classify_pack_pair(index_path: &Path, check: IndexCheck) -> PairOutcome {
    let stamp = pair_stamp(index_path);
    let attempted_at = Instant::now();
    let data_path = index_path.with_extension(FILE_EXTENSION_PACK_DATA);

    let pair_failure = match load_pack_pair_classified(&data_path, index_path) {
        Ok(pack) => match check {
            IndexCheck::Lazy => return PairOutcome::Loaded(pack),
            IndexCheck::Full => {
                return match pack.validate_full() {
                    Ok(()) => PairOutcome::Loaded(pack),
                    Err(error) => PairOutcome::Damaged(DamagedPack {
                        index_path: index_path.to_path_buf(),
                        error,
                    }),
                };
            }
        },
        Err(failure) => failure,
    };

    match read_pack_file(index_path) {
        Ok(index) => match index_format::Layout::parse(&index, index_path) {
            Ok(layout) => PairOutcome::Quarantined(QuarantinedPack {
                index_path: index_path.to_path_buf(),
                index: CheckedIndex::new(index, layout, None),
                error: pair_failure.message,
                stamp,
                failure: pair_failure.kind,
                attempted_at,
            }),
            Err(parse_error) => PairOutcome::Unenumerable(UnenumerablePack {
                index_path: index_path.to_path_buf(),
                error: parse_error,
                foreign_version: index_format::foreign_version(&index).is_some(),
                stamp,
                failure: FailureKind::Fixed,
                attempted_at,
            }),
        },
        Err(read_failure) => PairOutcome::Unenumerable(UnenumerablePack {
            index_path: index_path.to_path_buf(),
            error: format!(
                "Error while reading pack index \"{}\": {}",
                index_path.to_string_lossy(),
                read_failure.error
            ),
            foreign_version: false,
            stamp,
            failure: read_failure.kind,
            attempted_at,
        }),
    }
}

/// Why a pack file could not be read, and its [`FailureKind`].
struct PackReadFailure {
    error: std::io::Error,
    kind: FailureKind,
}

/// Open a pack file, classifying a failure: not-found is [`FailureKind::Fixed`], anything else
/// [`FailureKind::Open`].
fn open_pack_file(path: &Path) -> Result<std::fs::File, PackReadFailure> {
    std::fs::File::open(path).map_err(|error| {
        let kind = if error.kind() == std::io::ErrorKind::NotFound {
            FailureKind::Fixed
        } else {
            FailureKind::Open
        };
        PackReadFailure { error, kind }
    })
}

/// Read a whole pack file, as `std::fs::read` does, but with its failure classified: a read error
/// after the `open` succeeded is [`FailureKind::Io`].
fn read_pack_file(path: &Path) -> Result<Vec<u8>, PackReadFailure> {
    let mut file = open_pack_file(path)?;
    let mut bytes = Vec::with_capacity(file.metadata().map(|m| m.len() as usize).unwrap_or(0));
    file.read_to_end(&mut bytes)
        .map_err(|error| PackReadFailure { error, kind: FailureKind::Io })?;
    Ok(bytes)
}

/// Load one native pack/index pair and validate the structural contract shared by ordinary local
/// packs and transport-installed packs. Content hashes are checked separately: ordinary reads do
/// it on demand, while a transport import checks the whole quarantined set before publication.
fn load_pack_pair(data_path: &Path, index_path: &Path) -> Result<LoadedPack, String> {
    load_pack_pair_classified(data_path, index_path).map_err(|failure| failure.message)
}

/// A [`load_pack_pair`] failure: its message and [`FailureKind`].
struct PairFailure {
    message: String,
    kind: FailureKind,
}

impl PairFailure {
    fn fixed(message: String) -> PairFailure {
        PairFailure { message, kind: FailureKind::Fixed }
    }
}

/// [`load_pack_pair`], keeping its failure's [`FailureKind`]. Checks the index's header and fanout
/// table and the data file's header; no record is read (see [`IndexCheck`]).
fn load_pack_pair_classified(
    data_path: &Path,
    index_path: &Path,
) -> Result<LoadedPack, PairFailure> {
    let index_file = open_pack_file(index_path).map_err(|failure| PairFailure {
        message: format!(
            "Error while reading pack index \"{}\": {}",
            index_path.to_string_lossy(),
            failure.error
        ),
        kind: failure.kind,
    })?;
    let index_len = index_file
        .metadata()
        .map_err(|e| PairFailure {
            message: format!(
                "Error while reading pack index \"{}\": {}",
                index_path.to_string_lossy(),
                e
            ),
            kind: FailureKind::Io,
        })?
        .len();
    // Too short to name its version: refuse it here, since mapping an empty file fails on some
    // platforms with an error that would read as an I/O fault rather than a corrupt index.
    if index_len < index_format::IDENTITY_LEN as u64 {
        return Err(PairFailure::fixed(format!(
            "Pack index \"{}\" is corrupt or has an unknown format.",
            index_path.to_string_lossy()
        )));
    }
    // SAFETY: as for the data file below: a published index is write-once, and a transport
    // staging index is closed and never modified again before this mapping is dropped.
    let index = unsafe { memmap2::Mmap::map(&index_file) }.map_err(|e| PairFailure {
        message: format!(
            "Error while mapping pack index \"{}\": {}",
            index_path.to_string_lossy(),
            e
        ),
        kind: FailureKind::Io,
    })?;
    let layout = index_format::Layout::parse(&index, index_path).map_err(PairFailure::fixed)?;

    let file = open_pack_file(data_path).map_err(|failure| PairFailure {
        message: format!(
            "Error while opening pack data \"{}\": {}",
            data_path.to_string_lossy(),
            failure.error
        ),
        kind: failure.kind,
    })?;
    // SAFETY: callers only pass immutable pack data: a published pack is write-once, and a
    // transport staging file is closed and never modified again before this mapping is dropped.
    let data = unsafe { memmap2::Mmap::map(&file) }.map_err(|e| PairFailure {
        message: format!(
            "Error while mapping pack data \"{}\": {}",
            data_path.to_string_lossy(),
            e
        ),
        kind: FailureKind::Io,
    })?;

    if data.len() < PACK_DATA_HEADER_LEN as usize || &data[0..8] != PACK_DATA_MAGIC {
        return Err(PairFailure::fixed(format!(
            "Pack data \"{}\" is corrupt or has an unknown format.",
            data_path.to_string_lossy()
        )));
    }

    let data_version = read_u32_le(&data, 8);
    if data_version != PACK_FORMAT_VERSION {
        return Err(PairFailure::fixed(format!(
            "Pack data \"{}\" has format version {}, but this build reads only version {}.",
            data_path.to_string_lossy(),
            data_version,
            PACK_FORMAT_VERSION
        )));
    }

    let index = CheckedIndex::new(index, layout, Some(data.len() as u64));
    Ok(LoadedPack { data_path: data_path.to_path_buf(), data, index, full: OnceLock::new() })
}

/// The bits of a start offset one radix pass of [`sort_ranges_by_start`] consumes.
const RANGE_RADIX_BITS: u32 = 11;

/// Sort `(start, end)` ranges by `start`, as `sort_unstable_by_key` would, with an LSD radix sort.
///
/// Every process pays this once per pack it opens, over every record of a hash-ordered index —
/// ~400k on git.git, where the comparison sort was 5.1 of the 5.8 ms the whole validation took
/// (FORK-183). The keys are byte offsets bounded by the pack's size, so a few 11-bit passes cover
/// them: three for any pack under 8 GiB.
fn sort_ranges_by_start(ranges: &mut Vec<(u64, u64)>) {
    // Below this the counting arrays cost more than the comparison sort they replace.
    if ranges.len() < 1024 {
        ranges.sort_unstable_by_key(|(start, _)| *start);
        return;
    }

    let max_start = ranges.iter().map(|(start, _)| *start).max().unwrap_or(0);
    let key_bits = u64::BITS - max_start.leading_zeros();
    let mask = (1u64 << RANGE_RADIX_BITS) - 1;
    let mut scratch = vec![(0u64, 0u64); ranges.len()];
    let mut shift = 0;

    while shift < key_bits {
        let mut counts = [0usize; 1 << RANGE_RADIX_BITS];
        for (start, _) in ranges.iter() {
            counts[((start >> shift) & mask) as usize] += 1;
        }

        let mut position = 0;
        for count in counts.iter_mut() {
            let bucket = *count;
            *count = position;
            position += bucket;
        }

        // Each pass is stable, so the order the earlier (lower-digit) passes established survives
        // every tie on this digit.
        for range in ranges.iter() {
            let digit = ((range.0 >> shift) & mask) as usize;
            scratch[counts[digit]] = *range;
            counts[digit] += 1;
        }

        std::mem::swap(ranges, &mut scratch);
        shift += RANGE_RADIX_BITS;
    }
}

/// What installing the native-pack payload of a transport bundle added to this object store.
pub(crate) struct TransportImportStats {
    pub stored_objects: usize,
    pub skipped_objects: usize,

    /// The parcels the packs carry (hex), whether stored or already present: the only hashes the
    /// bundle's signature section may sign.
    pub parcels: HashSet<String>,
}

/// A quarantined native pack/index pair extracted from a transport bundle. Both paths live in the
/// real pack directory but retain a `.tmp` suffix, so normal readers cannot discover them before
/// verification and the index-last publication sequence below.
struct StagedTransportPack {
    data_path: PathBuf,
    index_path: PathBuf,
}

/// Import consecutive native pack/index sections from `reader`. Every section is copied to an
/// ignored temp file, the complete incoming set is structurally and content-hash verified, then
/// `admit_rest` reads and admits whatever of the stream follows the packs, and only once it has
/// accepted are the pack pairs made visible. A failure before publication — `admit_rest`'s
/// included — removes every temp and publishes nothing; a crash during publication leaves at
/// worst a valid subset, which the ordinary clone history walk heals from loose/batch fetches.
///
/// The exists/rename publication sequence assumes no *concurrent* importer of the same store:
/// `clone` targets a directory it just created, and every other pack writer runs under the
/// store lock (`compact`) or warehouse lock.
///
/// # Returns
/// * `Ok((TransportImportStats, T))` - `admit_rest`'s value, and every renamed pack pair's
///   directory entries are durable and,
///   once [`taint_utils::activate`](crate::util::taint_utils::activate)
///   has been called in this process, no durability taint was found
///   standing for this root on the re-check that runs right before
///   this returns (see `file_utils::sync_dir_or_taint`). An
///   unactivated process skips that re-check entirely.
/// * `Err(String)`                     - A section, a pack, `admit_rest`, a sync, or the trailing
///   directory sync failed, or a taint stood (or could not be
///   read) before the first pack was published, which leaves
///   the store as it was. On the trailing directory-sync failure specifically,
///   every pack pair actually renamed *this run* (never a pair kept
///   because an identical layout was already published) is visible
///   but its directory entries are not proven durable — once
///   activated, that is recorded as a taint over exactly those paths.
///   A later `heal_utils::heal_if_tainted` call restages exactly
///   those paths and clears the taint once they are durable again.
pub(crate) fn import_transport_packs<R: Read, T>(
    reader: &mut R,
    sections: &[(u64, u64)],
    admit_rest: impl FnOnce(&mut R, &TransportImportStats) -> Result<T, String>,
) -> Result<(TransportImportStats, T), String> {
    if sections.len() > MAX_TRANSPORT_PACKS {
        return Err(format!(
            "The bundle declares {} native packs, above the {}-pack limit.",
            sections.len(),
            MAX_TRANSPORT_PACKS
        ));
    }

    let folder = pack_folder();
    file_utils::create_folder_if_not_exists(&folder)?;
    remove_stale_temp_files(&folder);
    let mut staged: Vec<StagedTransportPack> = Vec::with_capacity(sections.len());

    let result = (|| -> Result<(TransportImportStats, T), String> {
        for (data_len, index_len) in sections {
            if *data_len > MAX_TRANSPORT_PACK_BYTES {
                return Err(format!(
                    "A bundle pack section declares {} bytes, above the {}-byte limit.",
                    data_len, MAX_TRANSPORT_PACK_BYTES
                ));
            }
            if *index_len > MAX_TRANSPORT_INDEX_BYTES {
                return Err(format!(
                    "A bundle pack index declares {} bytes, above the {}-byte limit.",
                    index_len, MAX_TRANSPORT_INDEX_BYTES
                ));
            }

            let data_path = temp_path(&folder, FILE_EXTENSION_PACK_DATA);
            let index_path = temp_path(&folder, FILE_EXTENSION_PACK_INDEX);
            staged.push(StagedTransportPack { data_path, index_path });
            let pair = staged.last().expect("the transport staging pair was just pushed");
            copy_exact_to_file(reader, *data_len, &pair.data_path, "pack data")?;
            copy_exact_to_file(reader, *index_len, &pair.index_path, "pack index")?;
        }

        let incoming: Vec<LoadedPack> = staged
            .iter()
            .map(|pair| load_pack_pair(&pair.data_path, &pair.index_path))
            .collect::<Result<_, _>>()?;
        // Every byte of an incoming pack is accounted for before any of it is trusted: each index
        // is validated in full, not bucket by bucket as a local read would. Its fanout width, the
        // one thing an index's records do not fix, is held to the writer's choice: one record
        // set, one index.
        for pack in &incoming {
            pack.validate_full()?;
            if !pack.index.has_writer_fanout() {
                return Err("A pack index declares a fanout width its writer would not pick; refusing the bundle.".to_string());
            }
        }

        let (hashes, parcels) = verify_incoming_packs(&incoming)?;
        let skipped_objects = objects_already_held(&hashes)?;
        let stored_objects = hashes.len() - skipped_objects;

        // Each pack's published name, from the index just validated.
        let pack_ids: Vec<String> = incoming.iter().map(pack_id_of).collect::<Result<_, _>>()?;

        // Drop every mmap before renaming the staged files (Windows refuses to rename a mapped
        // file; POSIX permits it, but the portable contract is cheap to preserve).
        drop(incoming);

        // The rest of the stream is admitted before anything is published, so a refusal there
        // leaves the store exactly as it was.
        let stats = TransportImportStats { stored_objects, skipped_objects, parcels };
        let rest = admit_rest(reader, &stats)?;

        if stored_objects == 0 {
            return Ok((stats, rest));
        }

        // All pack bytes and indexes are valid. Harden the small number of aggregate files, then
        // publish each data file before its index (the index is the reader-visible commit point).
        for pair in &staged {
            sync_file(&pair.data_path, "bundle pack data")?;
            sync_file(&pair.index_path, "bundle pack index")?;
        }

        // A taint already standing refuses the install before anything below is removed or
        // renamed; the staged pairs are removed after this closure, as on every other refusal.
        let finals: Vec<DurablePath> = pack_ids
            .iter()
            .flat_map(|pack_id| [DurablePath::pack(pack_id), DurablePath::pack_index(pack_id)])
            .collect();
        file_utils::refuse_if_taint_standing(&finals.iter().collect::<Vec<_>>())?;

        // Every final path actually renamed this run — never the `(true, true)` case's paths,
        // which are kept exactly as they already stood and never renamed — so the trailing sync
        // below taints exactly what it just made visible-but-unproven, not the whole install.
        let mut published_this_run: Vec<DurablePath> = Vec::new();

        for (pair, pack_id) in staged.iter().zip(&pack_ids) {
            let (data, index) = (DurablePath::pack(pack_id), DurablePath::pack_index(pack_id));
            let (data_final, index_final) = (data.as_path(), index.as_path());

            match (data_final.exists(), index_final.exists()) {
                (true, true) => {
                    // An identical layout is already published. Its content-addressed reads were
                    // previously validated; keep it and discard this redundant staging pair.
                }
                // Anything else is published by renaming the verified pair over whatever stands,
                // data first, index last, removing nothing first: a removal here would race
                // another publisher of the same id (compaction's adoption included), and could
                // leave its index standing with no data beside it. A same-id data file that
                // stands has the layout its name fixes, and an index standing without its data
                // is replaced by this one. On a failure, what this run already put in place, and a
                // data file that landed, is synced or tainted before the error returns.
                _ => {
                    if let Err((file, e)) = publish_pack_pair(
                        &pair.data_path,
                        data_final,
                        &pair.index_path,
                        index_final,
                        |from, to| file_utils::rename(from, to),
                    ) {
                        let error = match file {
                            PackFile::Data => {
                                format!("Error while publishing bundle pack data: {}", e)
                            }
                            PackFile::Index => {
                                published_this_run.push(data.clone());
                                format!("Error while publishing bundle pack index: {}", e)
                            }
                        };
                        return Err(sync_after_failed_publish(&folder, &published_this_run, error));
                    }
                    published_this_run.push(data.clone());
                    published_this_run.push(index.clone());
                }
            }
        }

        // A sync failure taints exactly `published_this_run`; a sync success is re-checked
        // against any taint already standing for this root before this function may report `Ok`
        // — see `file_utils::sync_dir_or_taint`.
        sync_pack_folder_or_taint(&folder, &published_this_run)?;
        invalidate_cache();
        // A native bundle installs whole packs verbatim from the far end's own bulk ingest —
        // the same undensified shape `--redelta` exists to fix.
        mark_densify_pending(&folder);

        Ok((stats, rest))
    })();

    // Published paths were renamed away and return NotFound here; failed/unneeded staging files
    // are removed. Cleanup errors never mask the import's real result.
    for pair in staged {
        let _ = crate::util::file_utils::remove_file(pair.data_path);
        let _ = crate::util::file_utils::remove_file(pair.index_path);
    }

    result
}

/// Copy exactly `length` bytes into a fresh staging file without trusting the section length for
/// allocation. The bundle itself is already on disk, but this remains streaming and memory-bounded.
fn copy_exact_to_file(
    reader: &mut impl Read,
    length: u64,
    path: &Path,
    what: &str,
) -> Result<(), String> {
    let mut file = std::fs::File::create(path)
        .map_err(|e| format!("Error while creating bundle {} staging file: {}", what, e))?;
    let copied = std::io::copy(&mut reader.take(length), &mut file)
        .map_err(|e| format!("Error while reading bundle {}: {}", what, e))?;

    if copied != length {
        return Err(format!(
            "The bundle is truncated: its {} declared {} bytes but only {} remained.",
            what, length, copied
        ));
    }

    file.flush().map_err(|e| format!("Error while flushing bundle {}: {}", what, e))
}

fn sync_file(path: &Path, what: &str) -> Result<(), String> {
    if !file_utils::fsync_enabled() {
        return Ok(());
    }
    // A *write* handle, not a read-only one: Windows refuses FlushFileBuffers on a handle
    // without write access (POSIX fsyncs any descriptor).
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|file| file.sync_all())
        .map_err(|e| format!("Error while syncing {}: {}", what, e))
}

/// Derive the native pack filename from the index's sorted `(hash, offset, length)` records — the
/// same layout identity `PackWriter::finalize` used when the server built it.
fn pack_id_of(pack: &LoadedPack) -> Result<String, String> {
    let records: Vec<([u8; HASH_LEN], u64, u64)> = pack
        .records()?
        .iter()
        .map(|record| {
            let mut hash = [0u8; HASH_LEN];
            hash.copy_from_slice(record.hash);
            (hash, record.offset, record.length)
        })
        .collect();

    Ok(compute_pack_id(&records))
}

/// Verify every object reachable through the incoming indexes before any pack is published.
/// Returns the distinct object hashes for import statistics, and the parcels among them, read off
/// each object's header as it is verified, at no extra decode. Bookkeeping keeps hashes in their
/// raw 32-byte index form — hex `String`s would multiply the per-object cost several times over,
/// and a large clone carries millions of objects; only the parcels, a small share of them, are
/// kept in hex, the form the signature section names them in. The cache is deliberately bounded: it
/// accelerates delta chains, but a hostile pack cannot make verification retain the whole
/// decompressed store in RAM.
fn verify_incoming_packs(
    packs: &[LoadedPack],
) -> Result<(Vec<[u8; HASH_LEN]>, HashSet<String>), String> {
    let locator = IncomingLocator::build(packs)?;

    let mut hashes = Vec::with_capacity(locator.entries.len());
    let mut parcels = HashSet::new();
    let mut cache = IncomingVerificationCache::default();
    let mut visiting = HashSet::new();

    for entry in &locator.entries {
        let mut hash = [0u8; HASH_LEN];
        hash.copy_from_slice(locator.hash_of(*entry));
        let bytes = resolve_incoming_object(&hash, &locator, &mut cache, &mut visiting, 0)?;
        // `resolve_incoming_object` has already refused a header that does not peek. It is
        // refused here too rather than skipped, since a parcel left out of this set escapes the
        // signature checks.
        match object_utils::peek_object_header(&bytes) {
            Ok((ObjectType::Parcel, _)) => {
                parcels.insert(sign_utils::to_hex(&hash));
            }
            Ok(_) => {}
            Err(error) => {
                return Err(format!("Incoming object {}: {}", sign_utils::to_hex(&hash), error));
            }
        }
        hashes.push(hash);
    }

    Ok((hashes, parcels))
}

/// A sorted locator over every record in the quarantined incoming set, so each of the
/// per-object (and per-delta-base) lookups during verification is one binary search across the
/// whole set instead of one per pack — O(objects × log objects) total rather than
/// O(objects × packs × log). Entries are indirect `(pack, record)` positions (8 bytes per
/// object) comparing against the packs' mapped index bytes; a hash-keyed map would cost an
/// order of magnitude more transient memory on a large clone.
struct IncomingLocator<'a> {
    packs: &'a [LoadedPack],
    /// Each pack's records, validated in full.
    records: Vec<index_format::AllRecords<'a, memmap2::Mmap>>,
    /// `(pack position, record position)`, sorted by the record's hash bytes.
    entries: Vec<(u32, u32)>,
}

impl<'a> IncomingLocator<'a> {
    /// Build the locator. Sorting also surfaces cross-pack duplicates (adjacent equal hashes),
    /// which are refused: the bundle builder emits every object exactly once.
    fn build(packs: &'a [LoadedPack]) -> Result<IncomingLocator<'a>, String> {
        let records: Vec<_> = packs.iter().map(LoadedPack::records).collect::<Result<_, _>>()?;
        let total = records.iter().map(|records| records.len()).sum();
        let mut entries: Vec<(u32, u32)> = Vec::with_capacity(total);

        for (pack_position, records) in records.iter().enumerate() {
            for record_position in 0..records.len() {
                entries.push((pack_position as u32, record_position as u32));
            }
        }

        let hash_of =
            |entry: &(u32, u32)| -> &[u8] { records[entry.0 as usize].get(entry.1 as usize).hash };
        entries.sort_unstable_by(|a, b| hash_of(a).cmp(hash_of(b)));

        for pair in entries.windows(2) {
            if hash_of(&pair[0]) == hash_of(&pair[1]) {
                return Err(format!(
                    "The bundle's native packs contain duplicate object {}.",
                    sign_utils::to_hex(hash_of(&pair[0]))
                ));
            }
        }

        Ok(IncomingLocator { packs, records, entries })
    }

    fn hash_of(&self, entry: (u32, u32)) -> &'a [u8] {
        self.records[entry.0 as usize].get(entry.1 as usize).hash
    }

    /// Locate a hash in the incoming set: its pack and the record's `(offset, length)` there.
    fn locate(&self, hash: &[u8; HASH_LEN]) -> Option<(&'a LoadedPack, u64, u64)> {
        let position =
            self.entries.binary_search_by(|entry| self.hash_of(*entry).cmp(hash)).ok()?;
        let (pack_position, record_position) = self.entries[position];
        let record = self.records[pack_position as usize].get(record_position as usize);

        Some((&self.packs[pack_position as usize], record.offset, record.length))
    }

    fn contains(&self, hash: &[u8; HASH_LEN]) -> bool {
        self.locate(hash).is_some()
    }
}

const INCOMING_VERIFY_CACHE_BYTES: usize = 128 * 1024 * 1024;

#[derive(Default)]
struct IncomingVerificationCache {
    objects: HashMap<[u8; HASH_LEN], Arc<Vec<u8>>>,
    bytes: usize,
}

impl IncomingVerificationCache {
    fn get(&self, hash: &[u8; HASH_LEN]) -> Option<Arc<Vec<u8>>> {
        self.objects.get(hash).cloned()
    }

    fn insert(&mut self, hash: [u8; HASH_LEN], bytes: Arc<Vec<u8>>) {
        if bytes.len() > INCOMING_VERIFY_CACHE_BYTES {
            return;
        }
        if self.bytes.saturating_add(bytes.len()) > INCOMING_VERIFY_CACHE_BYTES {
            self.objects.clear();
            self.bytes = 0;
        }
        self.bytes += bytes.len();
        self.objects.insert(hash, bytes);
    }
}

/// Resolve one incoming native-pack object against the quarantined pack set (falling back to an
/// already-present local base for incremental compatibility), then enforce content addressing and
/// import ceilings. Delta recursion is cycle-checked and hard-bounded independently of the writer.
fn resolve_incoming_object(
    hash: &[u8; HASH_LEN],
    locator: &IncomingLocator<'_>,
    cache: &mut IncomingVerificationCache,
    visiting: &mut HashSet<[u8; HASH_LEN]>,
    depth: u32,
) -> Result<Arc<Vec<u8>>, String> {
    if let Some(bytes) = cache.get(hash) {
        return Ok(bytes);
    }

    // One transient hex form for the store API and error messages; bookkeeping stays binary.
    let hex = sign_utils::to_hex(hash);

    if depth > MAX_DELTA_CHAIN {
        return Err(format!(
            "Packed delta {} exceeds the reconstruction depth limit (corrupt bundle?).",
            hex
        ));
    }
    if !visiting.insert(*hash) {
        return Err(format!("The bundle's native packs contain a delta cycle at {}.", hex));
    }

    let resolved = (|| -> Result<Vec<u8>, String> {
        let Some((pack, offset, length)) = locator.locate(hash) else {
            return file_utils::retrieve_object_by_hash(&hex);
        };
        let record = pack.slice(offset, length)?;

        let (&kind, body) = record
            .split_first()
            .ok_or_else(|| format!("Packed object {} has an empty record.", hex))?;

        match kind {
            RECORD_FULL => decode_full_transport_record(body, &hex),
            RECORD_DELTA => {
                if body.len() < HASH_LEN {
                    return Err(format!("Packed delta {} is truncated (no base hash).", hex));
                }

                let mut base_hash = [0u8; HASH_LEN];
                base_hash.copy_from_slice(&body[..HASH_LEN]);
                let (target_len, read) = byte_utils::number_from_vlq_bytes(HASH_LEN, body)?;
                let target_len = usize::try_from(target_len).map_err(|_| {
                    format!("Packed delta {} declares an unrepresentable length.", hex)
                })?;
                let payload_start = HASH_LEN
                    .checked_add(read)
                    .filter(|start| *start <= body.len())
                    .ok_or_else(|| format!("Packed delta {} is truncated.", hex))?;

                // One frame, and nothing after it: one delta has one spelling, and no byte of the
                // record goes unread into the published pack. Checked before the base is resolved,
                // so a refused payload costs no reconstruction. Only import holds a record to this;
                // a local read and salvage take whatever still rebuilds to its hash.
                let payload = &body[payload_start..];
                if !object_utils::is_one_zstd_frame(payload) {
                    return Err(format!(
                        "Packed delta {} is not exactly one zstd frame; refusing the bundle.",
                        hex
                    ));
                }

                let base = if locator.contains(&base_hash) {
                    resolve_incoming_object(&base_hash, locator, cache, visiting, depth + 1)?
                } else {
                    file_utils::retrieve_object_by_hash_shared(&sign_utils::to_hex(&base_hash))?
                };

                delta_utils::decompress_delta(&base, payload, target_len)
            }
            other => Err(format!("Packed object {} has an unknown record kind {}.", hex, other)),
        }
    })();

    visiting.remove(hash);
    let bytes = resolved?;
    object_utils::validate_imported_object(&hex, &bytes)?;
    let bytes = Arc::new(bytes);
    cache.insert(*hash, Arc::clone(&bytes));
    Ok(bytes)
}

/// Bounded full-record decompression for untrusted transport packs. Local packs predate this
/// transport role and use the ordinary read path; a new bundle writer never emits a full object
/// above the import ceiling, so producing one byte beyond it is an immediate refusal.
fn decode_full_transport_record(record: &[u8], hash: &str) -> Result<Vec<u8>, String> {
    // One frame, and nothing after it: one object has one spelling as a full record, and no byte
    // of the record goes unread into the published pack.
    if !object_utils::is_one_zstd_frame(record) {
        return Err(format!(
            "Packed object {} is not exactly one zstd frame; refusing the bundle.",
            hash
        ));
    }

    object_utils::decode_object_bounded(record).map_err(|e| match e {
        object_utils::BoundedDecodeError::Malformed(msg) => {
            format!("Error while decompressing packed object {}: {}", hash, msg)
        }
        object_utils::BoundedDecodeError::OverCeiling => format!(
            "Packed object {} expands above the {}-byte object ceiling; refusing the bundle.",
            hash,
            object_utils::MAX_OBJECT_BYTES
        ),
    })
}

/// The outcome of a pack lookup for one hash — kept distinct from a bare `Option`/`Err` because a
/// pack *naming* a hash but failing to serve it must never silently collapse into "not here": the
/// classified read (`file_utils::read_object_classified`) needs "no pack has heard of this hash"
/// (`NotLocated`, which still permits the loose fallback / an eventual `Absent`) told apart from
/// "some pack has it but the record could not be resolved" (`Failed`, which can only ever
/// escalate to `Unverifiable` — it must never quietly decay to `Absent`, and it must never win
/// over a verifiable copy elsewhere).
///
/// `Err(String)` is reserved separately for "the registry itself could not be loaded" — an
/// environment failure that says nothing about this particular hash, never returned for a
/// per-record resolve failure.
#[derive(Debug)]
pub(crate) enum PackRetrieval {
    /// A located record resolved and content-verified.
    Verified(Vec<u8>),
    /// At least one loaded pack located the hash, but every located record failed to resolve.
    /// Carries the *first* such error — later, redundant failures for the same hash add no
    /// information once one is on record — except that a corrupt bucket, which `forklift heal`
    /// can rebuild, is preferred over a record that does not rebuild to its hash.
    Failed(String, file_utils::Unreadable),
    /// No loaded pack's index names the hash.
    NotLocated,
}

/// Retrieve the decompressed, verified bytes of an object from the packs.
/// `file_utils::read_object_uncached`/`read_object_classified` consult this *first* — packs are
/// the common case at scale, not a fallback for when the loose file is absent.
///
/// Tries *every* loaded pack that locates the hash, not just the first: a located record that
/// fails to resolve (a corrupt full record, a bad delta, a delta rebuilt against the wrong base —
/// `resolve_record` hash-verifies, so "resolved" is exactly "verified") no longer suppresses a
/// good copy of the same hash sitting in a different pack. Only once every locating pack has
/// failed does this report `Failed`.
///
/// # Arguments
/// * `hash` - The hex hash of the object.
///
/// # Returns
/// * `Ok(PackRetrieval)` - See [`PackRetrieval`].
/// * `Err(String)`       - The pack registry itself could not be loaded.
pub(crate) fn retrieve_from_packs(hash: &str) -> Result<PackRetrieval, String> {
    let Some(hash_bytes) = hash_to_bytes(hash) else {
        return Ok(PackRetrieval::NotLocated);
    };

    let packs = loaded_packs()?;

    match retrieve_from(&packs, &hash_bytes, hash)? {
        PackRetrieval::NotLocated => match reloaded_if_stale(&packs)? {
            Some(fresh) => retrieve_from(&fresh, &hash_bytes, hash),
            None => Ok(PackRetrieval::NotLocated),
        },
        located => Ok(located),
    }
}

/// The first [`object_utils::MAX_HEADER_BYTES`] decompressed bytes of the first full record any
/// loaded pack holds for `hash`, the header a kind is peeked from, or `None` when no pack holds a
/// full record of it, or anything about the read fails. A delta record is passed over for a full
/// one in a later pack. Nothing is verified, and `None` is never an answer about presence: the
/// caller reads the object whole.
pub(crate) fn packed_header(hash: &str) -> Option<Vec<u8>> {
    use std::io::Read;

    let hash_bytes = hash_to_bytes(hash)?;
    let packs = loaded_packs().ok()?;

    for pack in packs.packs.iter() {
        let Located::Found(offset, length) = pack.locate(&hash_bytes) else { continue };
        let (&kind, body) = pack.slice(offset, length).ok()?.split_first()?;
        if kind != RECORD_FULL {
            continue;
        }

        let mut prefix = Vec::with_capacity(object_utils::MAX_HEADER_BYTES);
        object_utils::bounded_zstd_decoder(body)
            .ok()?
            .take(object_utils::MAX_HEADER_BYTES as u64)
            .read_to_end(&mut prefix)
            .ok()?;
        return Some(prefix);
    }
    None
}

/// [`retrieve_from_packs`] against one already-loaded set, with no revalidation.
fn retrieve_from(
    packs: &PackSet,
    hash_bytes: &[u8; HASH_LEN],
    hash: &str,
) -> Result<PackRetrieval, String> {
    let mut first_error: Option<(String, file_utils::Unreadable)> = None;
    let mut first_damage: Option<String> = None;

    for pack in packs.packs.iter() {
        let (offset, length) = match pack.locate(hash_bytes) {
            Located::Found(offset, length) => (offset, length),
            Located::Missing => continue,
            // This pack cannot say whether it holds the object. Another pack may still serve it
            // (a good copy wins); if none does, the read fails rather than reporting it absent.
            Located::CorruptBucket(bucket) => {
                if first_damage.is_none() {
                    first_damage = Some(pack.corrupt_bucket_error(bucket));
                }
                continue;
            }
        };

        // `offset`/`length` came from a bucket of this pack's index that passed validation
        // (`index_format`), which bounds every record in it inside `[PACK_DATA_HEADER_LEN,
        // data.len()]` — the same bound `slice` rechecks. So `slice` cannot fail on a `Found`
        // record: this `?` is a defensive anomaly channel (environment `Err`), never the
        // located-but-broken path the `first_error` accumulation exists for.
        let record = pack.slice(offset, length)?;

        match resolve_record(record, hash) {
            Ok(bytes) => return Ok(PackRetrieval::Verified(bytes)),
            // A copy whose failure says nothing about its record outranks a damaged one: it may
            // still rebuild, so the object is not judged damaged while it stands.
            Err(e) => {
                let damaged_first = first_error
                    .as_ref()
                    .is_some_and(|(_, cause)| *cause == file_utils::Unreadable::RecordDamage);
                if first_error.is_none()
                    || (damaged_first && e.1 != file_utils::Unreadable::RecordDamage)
                {
                    first_error = Some(e);
                }
            }
        }
    }

    // A damaged index is preferred: heal can rebuild it, while a record that does not rebuild to
    // its hash is beyond what heal mends (heal names it lost).
    Ok(match (first_damage, first_error) {
        (Some(e), _) => PackRetrieval::Failed(e, file_utils::Unreadable::PackDamage),
        (None, Some((e, cause))) => PackRetrieval::Failed(e, cause),
        (None, None) => PackRetrieval::NotLocated,
    })
}

/// Retrieve an object from packs after forcibly reloading this warehouse's pack registry from
/// disk.
///
/// A miss no longer needs this: [`retrieve_from_packs`] revalidates the cached set against the
/// pack folder on every miss ([`reloaded_if_stale`]). What the folder's names cannot vouch for is
/// a pack's *data* bytes — a same-name rewrite can replace a record — so the one caller left is
/// the read path's `Failed` branch: a located record that failed to resolve, which the loose
/// store also could not serve, gets one forced reload so a good copy written since is not
/// shadowed by the stale mapping. A persistently broken record therefore reloads at most once per
/// read.
pub(crate) fn retrieve_from_packs_reloading(hash: &str) -> Result<PackRetrieval, String> {
    if FORCED_RELOADS_SUPPRESSED.with(|suppressed| suppressed.get()) {
        return retrieve_from_packs(hash);
    }
    #[cfg(test)]
    FORCED_RELOADS.with(|reloads| reloads.set(reloads.get() + 1));

    invalidate_cache();
    retrieve_from_packs(hash)
}

thread_local! {
    /// Set while a [`NoForcedReloads`] guard lives on this thread.
    static FORCED_RELOADS_SUPPRESSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While alive, a failed pack read on this thread does not force a registry reload: for a pass
/// that judges many failing hashes against a registry it has just loaded, where one reload per
/// hash would reread every pack each time. Dropping it restores the reload.
pub(crate) struct NoForcedReloads(());

impl NoForcedReloads {
    pub(crate) fn enter() -> NoForcedReloads {
        FORCED_RELOADS_SUPPRESSED.with(|suppressed| suppressed.set(true));
        NoForcedReloads(())
    }
}

impl Drop for NoForcedReloads {
    fn drop(&mut self) {
        FORCED_RELOADS_SUPPRESSED.with(|suppressed| suppressed.set(false));
    }
}

#[cfg(test)]
thread_local! {
    /// How many forced registry reloads ([`retrieve_from_packs_reloading`]) ran on this thread.
    static FORCED_RELOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A hard ceiling on how deep a delta chain may be followed when reconstructing an object.
///
/// A backstop: compaction keeps the chains it encodes within `MAX_DELTA_CHAIN`, and deletes no
/// original before [`refuse_endless_chains`] has checked the new packs against this limit.
///
/// It bounds one reconstruction's recursion, not a chain's length: a base already in the read
/// cache ends the recursion there, so whether an object deeper than this reads back depends on
/// what was read before it.
const MAX_RECONSTRUCT_DEPTH: u32 = 1000;

thread_local! {
    /// The packed deltas this thread is rebuilding, each the base of the one before it.
    static REBUILDING: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };

    /// The bases this thread could not read since `REBUILDING` was last empty.
    static FAILED_BASES: std::cell::RefCell<FailedBases> = std::cell::RefCell::default();
}

#[cfg(test)]
thread_local! {
    /// How many times a read on this thread came back to an object it was rebuilding.
    static CIRCLES_MET: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };

    /// How many delta bases this thread set out to read, verified.
    static BASES_TRIED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };

    /// The depth limit of reads on this thread, which a test can lower.
    static DEPTH_LIMIT: std::cell::Cell<usize> =
        const { std::cell::Cell::new(MAX_RECONSTRUCT_DEPTH as usize) };
}

/// How many deltas a read on this thread may have under way.
fn depth_limit() -> usize {
    #[cfg(test)]
    return DEPTH_LIMIT.get();
    #[cfg(not(test))]
    return MAX_RECONSTRUCT_DEPTH as usize;
}

/// One delta's place among those being rebuilt, given up when this drops: on the normal return and
/// on every early error alike.
struct Rebuilding;

impl Rebuilding {
    /// Start rebuilding the packed delta `hash`. An error when this thread is already rebuilding it,
    /// so its chain runs in a circle, or when the chain is longer than a read follows.
    fn start(hash: &str) -> Result<Rebuilding, String> {
        REBUILDING.with_borrow_mut(|rebuilding| {
            if rebuilding.iter().any(|outer| outer == hash) {
                #[cfg(test)]
                CIRCLES_MET.with(|met| met.set(met.get() + 1));
                return Err(format!("Packed delta {} stands on itself (corrupt pack?).", hash));
            }
            if rebuilding.len() >= depth_limit() {
                FAILED_BASES.with_borrow_mut(|bases| bases.is_limit_met = true);
                return Err(format!(
                    "Packed delta {} exceeds the reconstruction depth limit (corrupt pack?).",
                    hash
                ));
            }
            rebuilding.push(hash.to_string());
            Ok(Rebuilding)
        })
    }
}

impl Drop for Rebuilding {
    fn drop(&mut self) {
        let is_last = REBUILDING.with_borrow_mut(|rebuilding| {
            rebuilding.pop();
            rebuilding.is_empty()
        });
        if is_last {
            FAILED_BASES.take();
        }
    }
}

/// The delta bases found unreadable while one packed delta is rebuilt, so that a base several
/// copies stand on is not read again for each. Without this, a chain that two packs both hold
/// doubles the work of a failing read at every level. It holds a few dozen bytes for each base that
/// failed, and is dropped with the outermost delta.
#[derive(Default)]
struct FailedBases {
    /// By `file_utils::read_cache_key`.
    failed: HashMap<String, FailedBase>,

    /// How many base reads have started; each is numbered by it.
    started: usize,

    /// A chain reached the depth limit, so any failure, an earlier one included, may rest on one
    /// that a shorter way avoids.
    is_limit_met: bool,
}

struct FailedBase {
    cause: file_utils::Unreadable,

    /// The number of the read that failed.
    read: usize,

    /// How many deltas were under way. Once the limit is met, the failure holds only for a read
    /// with at least as many.
    depth: usize,
}

/// Read a delta's base, verified, or fail at once where this thread has already failed to read it
/// for the same outermost delta.
///
/// A base can fail only because its chain came back to an object being rebuilt. That failure holds
/// while the object is being rebuilt, and afterwards too if the object fails. If the object can be
/// read after all, from another copy, whatever failed beneath it may read as well and is forgotten.
///
/// Once a chain has met the depth limit, a failure holds only as deep as it was found, and a base
/// read from the store may shorten the way of any other, so then every failure is forgotten.
fn read_delta_base(base_hash: &str) -> Result<Arc<Vec<u8>>, (String, file_utils::Unreadable)> {
    // A cached base changes nothing for the others, so nothing is forgotten over it.
    if let Some(bytes) = file_utils::read_cache_get(base_hash) {
        return Ok(bytes);
    }

    let key = file_utils::read_cache_key(base_hash);
    let depth = REBUILDING.with_borrow(|rebuilding| rebuilding.len());

    let known = FAILED_BASES.with_borrow(|bases| {
        let holds = |base: &&FailedBase| !bases.is_limit_met || depth >= base.depth;
        bases.failed.get(&key).filter(holds).map(|base| base.cause)
    });
    if let Some(cause) = known {
        // The copy that failed first keeps the reason, so this one need not repeat it.
        return Err((format!("its delta base {} cannot be read", base_hash), cause));
    }

    #[cfg(test)]
    BASES_TRIED.with(|tried| tried.set(tried.get() + 1));
    let read = FAILED_BASES.with_borrow_mut(|bases| {
        bases.started += 1;
        bases.started
    });
    let result = file_utils::retrieve_object_by_hash_shared_classified(base_hash)
        .map_err(|(error, cause)| delta_base_failure(base_hash, error, cause));

    FAILED_BASES.with_borrow_mut(|bases| match &result {
        Ok(_) if bases.is_limit_met => bases.failed.clear(),
        Ok(_) => bases.failed.retain(|_, base| base.read < read),
        Err((_, cause)) => {
            bases.failed.insert(key, FailedBase { cause: *cause, read, depth });
        }
    });
    result
}

/// Whether this thread is inside a delta reconstruction — reading a delta's *base*, not an object
/// a caller asked for. The read path's forced registry reload on a located-but-broken record
/// (`file_utils::read_object_classified`) is skipped there: the outermost read reloads once and
/// re-walks the whole chain, whereas a reload at every level of the chain doubles the work per
/// level (2^depth reloads behind one corrupt chain root).
pub(crate) fn in_reconstruction() -> bool {
    REBUILDING.with_borrow(|rebuilding| !rebuilding.is_empty())
}

/// How [`reconstruct_record`] fetches a delta's base.
#[derive(Clone, Copy)]
enum Bases {
    /// Through the ordinary verified object read — every base is content-verified on its own.
    Verified,
    /// Through [`unverified_delta_base`] — intermediate bases are not hashed; only the target is.
    Unverified,
}

/// Reconstruct an object's bytes from its data-file record and verify them against `hash`.
///
/// The reconstruction is delegated to [`reconstruct_record`]; this wrapper then enforces the
/// module's content-addressing guarantee — the reconstructed bytes must hash to `hash`, so a
/// corrupt full record, a bad delta, or a delta rebuilt against the wrong base fails the read
/// rather than silently returning wrong bytes (`object_utils::verify_object_bytes`).
///
/// A delta read a caller asked for (not a base inside another reconstruction) first reconstructs
/// its chain with *unverified* bases ([`Bases::Unverified`]) and hashes only the result: a base
/// is used only as the delta's dictionary, and no wrong base can yield bytes that hash to `hash`.
/// That skips one hash pass over every intermediate base, ~25% of a packed `diff --staged`.
/// If that attempt fails in any way, the read is redone with every base verified — exactly the
/// read this was before — and *its* outcome is returned, so the error for a corrupt chain still
/// names the object that is actually corrupt, and a base that only verifies through the full read
/// path (a good loose copy behind a broken pack record) still serves.
///
/// What this changes: a target whose delta was encoded against the bytes a corrupt base's record
/// reconstructs to — only a crafted pack can hold one, since every writer encodes against verified
/// bases — can now read, because its own bytes verify. Whether it does depends on which copy of
/// the base this process meets first (a verified copy in the read cache wins, then pack order),
/// so such an object is servable but not reliably so. `compact --all` never copies its delta
/// verbatim once the base is repacked from another copy (`collect_targets`): it reads the object
/// first, and either re-encodes it or fails loudly — the delta is never kept pointing at bytes
/// the repack has thrown away.
///
/// # Returns
/// * `Ok(Vec<u8>)`                         - The object's bytes; they hash to `hash`.
/// * `Err((String, file_utils::Unreadable))` - Why the record does not rebuild to `hash`, and what
///   heal makes of it: [`file_utils::Unreadable::RecordDamage`] when the record itself is damaged
///   or its delta base read fails decisively, [`file_utils::Unreadable::Other`] when the base read
///   fails for a reason that says nothing about the record (see [`reconstruct_record`]).
fn resolve_record(record: &[u8], hash: &str) -> Result<Vec<u8>, (String, file_utils::Unreadable)> {
    if record.first() == Some(&RECORD_DELTA) && !in_reconstruction() {
        if let Ok(bytes) = reconstruct_record(record, hash, Bases::Unverified) {
            if object_utils::verify_object_bytes(hash, &bytes).is_ok() {
                return Ok(bytes);
            }
        }
    }

    let bytes = reconstruct_record(record, hash, Bases::Verified)?;
    object_utils::verify_object_bytes(hash, &bytes).map_err(record_damage)?;
    Ok(bytes)
}

/// `message` as a failure of the record itself: [`file_utils::Unreadable::RecordDamage`].
fn record_damage(message: String) -> (String, file_utils::Unreadable) {
    (message, file_utils::Unreadable::RecordDamage)
}

/// Reconstruct an object's bytes from its data-file record, *without* verifying the result —
/// its sole caller [`resolve_record`] does that.
///
/// A record starts with a kind byte: a full record's remainder is the zstd blob; a delta record's remainder is
/// `base hash (32) || target length (VLQ) || zstd delta`, reconstructed against its base —
/// which `bases` says how to fetch: either through [`read_delta_base`], an ordinary object read (so
/// the base may be loose, in another pack, or itself a delta), or through
/// [`unverified_delta_base`]. A chain that comes back to an object being rebuilt fails there, and
/// that copy of the object with it: another copy further up the chain can still serve the read.
/// `MAX_RECONSTRUCT_DEPTH` stops one that is only too long.
///
/// A failure of the record's own bytes is [`file_utils::Unreadable::RecordDamage`]. So is a
/// verified base read refused with a code (the base is lost, damaged or behind a damaged index,
/// so this object cannot be rebuilt either); a base read that fails uncoded (an index of another
/// format version, or the store not consulted) is [`file_utils::Unreadable::Other`], since it
/// says nothing about this record.
fn reconstruct_record(
    record: &[u8],
    hash: &str,
    bases: Bases,
) -> Result<Vec<u8>, (String, file_utils::Unreadable)> {
    // Trusted bytes: a local pack record is self-written or transport-verified (see
    // `decode_full_transport_record`), and a grandfathered giant must stay readable — bounding
    // this read would make a pre-existing over-ceiling packed object unreadable.
    #[allow(clippy::disallowed_methods)]
    let decode_full = |blob: &[u8]| {
        zstd::stream::decode_all(blob)
            .map_err(|e| format!("Error while decompressing packed object {}: {}", hash, e))
    };

    let (&kind, body) = record
        .split_first()
        .ok_or_else(|| record_damage(format!("Packed object {} has an empty record.", hash)))?;

    match kind {
        RECORD_FULL => decode_full(body).map_err(record_damage),
        RECORD_DELTA => {
            if body.len() < HASH_LEN {
                return Err(record_damage(format!(
                    "Packed delta {} is truncated (no base hash).",
                    hash
                )));
            }

            let _rebuilding = Rebuilding::start(hash).map_err(record_damage)?;

            let base_bytes: [u8; HASH_LEN] = body[0..HASH_LEN].try_into().expect("checked above");
            let base_hash = sign_utils::to_hex(&base_bytes);
            let (target_len, read) =
                byte_utils::number_from_vlq_bytes(HASH_LEN, body).map_err(record_damage)?;
            let payload = &body[HASH_LEN + read..];

            // Borrow-only: the delta base is only read to reconstruct against, so share the
            // cached `Arc` instead of copying the base out (hot on packed-delta reads and compact).
            let base = match bases {
                Bases::Verified => read_delta_base(&base_hash)?,
                Bases::Unverified => {
                    unverified_delta_base(&base_hash, &base_bytes).map_err(record_damage)?
                }
            };

            delta_utils::decompress_delta(&base, payload, target_len as usize)
                .map_err(record_damage)
        }
        other => Err(record_damage(format!(
            "Packed object {} has an unknown record kind {}.",
            hash, other
        ))),
    }
}

/// Why a delta cannot be rebuilt when its verified base read failed with `error`, judged by the
/// base read's own `cause` (`None` for an absence nothing else accounts for), never by reading the base again, which down a
/// failing chain would repeat at every level. A base that is absent, or whose every copy is
/// damaged, leaves the delta damaged with it, and a base behind a damaged index heal can rebuild
/// leaves it with that cause: each is reworded to name the base. Any other failure says nothing
/// about this record and keeps the base's own wording.
fn delta_base_failure(
    base_hash: &str,
    error: String,
    cause: Option<file_utils::Unreadable>,
) -> (String, file_utils::Unreadable) {
    let unreadable = crate::error::deframe(&error)
        .filter(|(code, _, _)| *code == crate::error::RefusalCode::ObjectUnreadable.as_str())
        .map(|(_, message, _)| message.to_string());
    match (cause, unreadable) {
        (
            Some(file_utils::Unreadable::RecordDamage | file_utils::Unreadable::LooseCorrupt),
            Some(message),
        ) => record_damage(format!("its delta base {} cannot be read: {}", base_hash, message)),
        (None, Some(message)) => {
            record_damage(format!("its delta base {} is not in this store: {}", base_hash, message))
        }
        (Some(file_utils::Unreadable::PackDamage), Some(message)) => (
            format!("its delta base {} cannot be read: {}", base_hash, message),
            file_utils::Unreadable::PackDamage,
        ),
        _ => (error, file_utils::Unreadable::Other),
    }
}

/// A delta base for [`Bases::Unverified`]: the verified read cache's copy if it holds one, else
/// a copy reconstructed earlier by this path, else the first loaded pack record that locates it,
/// reconstructed (its own bases fetched the same way) and kept in [`unverified_base_cache`]. A
/// base no loaded pack locates (loose, absent, behind a corrupt bucket) takes the ordinary verified
/// read, with all of its fallbacks.
///
/// A located record that fails to reconstruct fails this attempt outright, with no second copy
/// tried and no verified read: either would retry the whole chain beneath it at every level (a
/// second copy per level is exponential in the depth), and the verified redo that
/// [`resolve_record`] runs on any failure already tries every copy, once.
///
/// These bytes are never handed to a caller: the only consumer is [`reconstruct_record`], as a
/// delta's dictionary, and the object built from them is hashed before anything returns it.
fn unverified_delta_base(hash: &str, hash_bytes: &[u8; HASH_LEN]) -> Result<Arc<Vec<u8>>, String> {
    if let Some(bytes) = file_utils::read_cache_get(hash) {
        return Ok(bytes);
    }

    let key = file_utils::read_cache_key(hash);
    if let Some(bytes) = unverified_base_cache().get(&key) {
        return Ok(bytes);
    }

    let packs = loaded_packs()?;
    for pack in packs.packs.iter() {
        let Some((offset, length)) = pack.locate(hash_bytes).found() else { continue };
        let bytes = Arc::new(
            reconstruct_record(pack.slice(offset, length)?, hash, Bases::Unverified)
                .map_err(|(error, _)| error)?,
        );
        let weight = bytes.len();
        unverified_base_cache().put(&key, Arc::clone(&bytes), weight);
        return Ok(bytes);
    }

    file_utils::retrieve_object_by_hash_shared(hash)
}

/// The cache behind [`unverified_delta_base`], kept apart from the verified read cache so that
/// cache only ever holds bytes that hashed to their key. Keyed by `file_utils::read_cache_key`
/// (qualified by the warehouse) and bounded like the read cache, which held these bases before:
/// a smaller per-entry ceiling would leave a large base uncached and rebuilt, chain and all, for
/// every object on top of it.
fn unverified_base_cache() -> &'static super::two_gen_cache::TwoGenCache<Vec<u8>> {
    static CACHE: OnceLock<super::two_gen_cache::TwoGenCache<Vec<u8>>> = OnceLock::new();
    CACHE.get_or_init(|| {
        super::two_gen_cache::TwoGenCache::new(
            file_utils::READ_CACHE_BUDGET,
            file_utils::READ_CACHE_MAX_ENTRY,
        )
    })
}

/// Every packed object hash (hex) that begins with `prefix`. The pack-aware half of
/// resolving a revision given as a hash or hash prefix — without it, a hash reference stops
/// resolving once its object is packed. Reads only the index buckets a hash with that prefix can
/// be in, validating each first.
///
/// The cached set is revalidated ([`reloaded_if_stale`]) before every scan, not only when the
/// scan comes back empty: a prefix that matches one packed hash can still match another in a pack
/// published since, and answering "unique" from a stale set would resolve it wrongly.
///
/// # Arguments
/// * `prefix` - A lowercase hex hash or hash prefix; anything else matches nothing.
///
/// # Returns
/// * `Ok(Vec<String>)` - The full hex hashes of packed objects matching the prefix.
/// * `Err(String)`     - If the packs could not be loaded, or an index bucket the prefix falls in
///   is corrupt, so its matches cannot be listed.
pub fn find_hashes_with_prefix(prefix: &str) -> Result<Vec<String>, String> {
    let cached = loaded_packs()?;
    let packs = reloaded_if_stale(&cached)?.unwrap_or(cached);
    let mut matches = Vec::new();

    for pack in packs.packs.iter() {
        let records = pack
            .index
            .records_for_hex_prefix(prefix)
            .map_err(|bucket| pack.corrupt_bucket_error(bucket))?;
        for record in records {
            let hash = sign_utils::to_hex(record.hash);
            if hash.starts_with(prefix) {
                matches.push(hash);
            }
        }
    }

    Ok(matches)
}

/// Enumerate every object hash a pack index file names, reading it directly off disk and
/// independent of the warehouse-wide pack registry ([`loaded_packs`]).
///
/// Used by the durability-taint recovery walk (`recovery_utils`) when a taint recorded a pack
/// **data** file as a final path and its restage found the data file vanished: the index sibling
/// (if it survives) is the only record of what that pack held, so its hashes become the closure
/// walk's search targets — a hash from here that turns out to still be present elsewhere (another
/// pack, or loose) is not actually lost; one that is not present *and* is referenced from a
/// durable ref is the dangling case the walk reports.
///
/// Deliberately does not call [`load_pack_pair`] (which also maps and validates the *data* file —
/// exactly the file this is reached because is missing) or go through [`loaded_packs`]'s
/// registry/cache (which would fail to load the whole pack set over one missing pair). Every
/// bucket is validated for crc, order and prefix; the data-length bounds are skipped since there
/// is no data file to check against — this function's only job is the hash list.
///
/// # Returns
/// * `Ok(Vec<String>)` - Every hex hash the index names, in its stored (sorted) order.
/// * `Err(String)`      - The index file could not be read, or is corrupt / an unrecognized format.
pub(crate) fn hashes_in_index_file(index_path: &Path) -> Result<Vec<String>, String> {
    let index = std::fs::read(index_path).map_err(|e| {
        format!("Error while reading pack index \"{}\": {}", index_path.to_string_lossy(), e)
    })?;
    let layout = index_format::Layout::parse(&index, index_path)?;
    let index = CheckedIndex::new(index, layout, None);
    let records = index
        .all_records()
        .map_err(|bucket| index_format::corrupt_bucket_message(index_path, bucket))?;

    Ok(records.iter().map(|record| sign_utils::to_hex(record.hash)).collect())
}

/// Whether any pack holds the object with the given hash. The existence fallback for
/// `file_utils::does_object_exist` when the loose file is absent.
///
/// Answers from **loaded packs only** — a hash named only by a quarantined or unenumerable index
/// (FORK-47, DESIGN.html §3.1.1), or one whose index bucket is corrupt, reads `false` here, never
/// `true`. This is the safe polarity: every
/// existing caller of this presence check (push/fetch dedup, prune, the closure walk) must treat
/// an unservable hash as absent-and-worth-chasing, which is what lets heal *refetch and clear* it
/// rather than silently skip it — flipping the polarity would make a quarantine-named hash
/// permanently unhealable.
///
/// A hit answers from the cached set with no syscall. A miss revalidates the set against the pack
/// folder first ([`reloaded_if_stale`]) — so a pack another process published since this one
/// cached its set is seen, and `false` means no pack on disk held the hash when this call looked,
/// not merely none this process happened to load (FORK-106: a live server used to 404 everything
/// an external `compact` had packed). A caller that also checks the loose store must ask the packs
/// again after a loose miss, since a compact can pack and sweep in between (see
/// [`is_in_cached_packs`]).
///
/// # Arguments
/// * `hash` - The hex hash of the object.
///
/// # Returns
/// * `Ok(true)`    - If a loaded pack holds the object.
/// * `Ok(false)`   - If no loaded pack holds it.
/// * `Err(String)` - If the packs could not be loaded.
pub fn is_in_packs(hash: &str) -> Result<bool, String> {
    let Some(hash_bytes) = hash_to_bytes(hash) else {
        return Ok(false);
    };

    let packs = loaded_packs()?;
    if located_in(&packs, &hash_bytes) {
        return Ok(true);
    }

    Ok(match reloaded_if_stale(&packs)? {
        Some(fresh) => located_in(&fresh, &hash_bytes),
        None => false,
    })
}

/// Why [`any_packed_delta_against`] could not answer.
#[derive(Debug)]
pub enum PackScanError {
    /// A pack's index or one of its record headers could not be read.
    Damaged(String),
    /// Another build wrote a pack's index in a version this build cannot read.
    ForeignVersion(String),
    /// The pack registry could not be loaded.
    Registry(String),
}

impl PackScanError {
    /// The refusal for a `command` about to delete objects: says what was left alone and what to
    /// do. A pack holding what the warehouse needs must not be moved aside, as a sweep then reads
    /// everything beneath it as garbage, and neither may it return after a sweep, as its deltas
    /// may stand on what the sweep deleted.
    ///
    /// # Arguments
    /// * `command` - The command, as the message names it.
    /// * `outcome` - What the refused run changed.
    pub(crate) fn refusal(self, command: &str, outcome: &str) -> String {
        let why = "since it cannot tell which packed content stands on what it would delete";

        match self {
            PackScanError::Damaged(e) => format!(
                "{} cannot run while a pack in this warehouse cannot be read, {}; {}. Run \"forklift store compact --all\" to salvage a damaged pack; \
                otherwise restore the pack, or move it out of the pack folder only if it holds nothing this warehouse needs, and do not bring it back \
                once a sweep has run. {}",
                command, why, outcome, e
            ),
            PackScanError::ForeignVersion(e) => format!(
                "{} cannot run while a pack in this warehouse was written by another forklift version, {}; {}. \
                Run it with a build that reads that version. {}",
                command, why, outcome, e
            ),
            PackScanError::Registry(e) => e,
        }
    }
}

/// Whether a pack holds a delta whose base is one of `bases`: a record that stops decoding once
/// its base is deleted, unless a repack re-encodes it first. Every pack's index is validated even
/// when `bases` is empty, so a caller about to delete objects learns of a damaged pack first, and
/// a pack the registry could not load refuses too.
///
/// # Arguments
/// * `bases` - Object hashes about to be deleted.
///
/// # Returns
/// * `Ok(bool)`              - Whether any pack has such a delta.
/// * `Err(PackScanError)`    - [`PackScanError::Damaged`] if a pack's index or a record header could
///   not be read: nothing can then say which deltas stand on `bases`, and a repack without salvage
///   would leave that pack, and any such delta in it, as found. [`PackScanError::Registry`] if the
///   pack registry could not be loaded.
pub fn any_packed_delta_against(bases: &HashSet<String>) -> Result<bool, PackScanError> {
    let wanted: HashSet<[u8; HASH_LEN]> =
        bases.iter().filter_map(|hash| hash_to_bytes(hash)).collect();

    let packs = loaded_packs().map_err(PackScanError::Registry)?;
    refuse_unscannable_packs(&packs)?;

    let mut found = false;
    for pack in packs.packs.iter() {
        let records = pack.records().map_err(PackScanError::Damaged)?;
        if found || wanted.is_empty() {
            continue;
        }
        for record in records.iter() {
            let header = read_record_header(pack, record.offset, record.length)
                .map_err(PackScanError::Damaged)?;
            if header.base.is_some_and(|base| wanted.contains(&base)) {
                found = true;
                break;
            }
        }
    }

    Ok(found)
}

/// The objects packed deltas stand on, from [`packed_delta_bases`].
pub(crate) struct PackedDeltaBases(HashSet<[u8; HASH_LEN]>);

impl PackedDeltaBases {
    pub(crate) fn contains(&self, hash: &str) -> bool {
        hash_to_bytes(hash).is_some_and(|bytes| self.0.contains(&bytes))
    }
}

/// Every object a pack's delta stands on: what stops those deltas decoding if it is deleted while
/// they remain. A delta nothing reaches counts too, as nothing here says what is live.
///
/// # Returns
/// * `Ok(PackedDeltaBases)` - The bases.
/// * `Err(PackScanError)`   - As [`any_packed_delta_against`].
pub(crate) fn packed_delta_bases() -> Result<PackedDeltaBases, PackScanError> {
    let packs = loaded_packs().map_err(PackScanError::Registry)?;
    refuse_unscannable_packs(&packs)?;

    let mut bases = HashSet::new();
    for pack in packs.packs.iter() {
        let records = pack.records().map_err(PackScanError::Damaged)?;
        for record in records.iter() {
            let header = read_record_header(pack, record.offset, record.length)
                .map_err(PackScanError::Damaged)?;
            bases.extend(header.base);
        }
    }

    Ok(PackedDeltaBases(bases))
}

/// A loaded pack's record that does not rebuild to its object, from [`undecodable_records`].
#[derive(Debug)]
pub(crate) struct UndecodableRecord {
    /// The object the record is filed under.
    pub(crate) hash: String,
    /// Why it does not rebuild.
    pub(crate) why: String,
}

/// How many records a scan resolves on the calling thread before it fans out.
const PARALLEL_RECORD_SCAN_THRESHOLD: usize = 256;

/// Every record of every loaded pack that does not rebuild to the object it is filed under:
/// heal's check of the packed store's bytes, which a reachability walk, reading a leaf's presence
/// only, never looks at. Each record is resolved on its own, so a hash two packs hold is listed
/// once for each record that fails, and a good copy elsewhere is the caller's to look for. A
/// record whose base stands on its object again can be listed even where the base could be rebuilt,
/// if the object's good copy is itself a delta. Only
/// the buckets of an index that pass validation are read: a damaged bucket is already reported
/// unreadable to the walk, and a pack the registry could not load is not here at all. This
/// decodes every packed object, in parallel above a threshold.
///
/// # Returns
/// * `Ok(Vec<UndecodableRecord>)` - The records that fail, in pack then index order.
/// * `Err(String)`                - The pack registry could not be loaded.
pub(crate) fn undecodable_records() -> Result<Vec<UndecodableRecord>, String> {
    // Read from disk afresh: a repair earlier in this process, or another process, may have
    // changed the packs since the registry was cached.
    invalidate_cache();
    let packs = loaded_packs()?;
    let records: Vec<(&LoadedPack, [u8; HASH_LEN], u64, u64)> = packs
        .packs
        .iter()
        .flat_map(|pack| {
            pack.index.valid_bucket_records().into_iter().filter_map(move |record| {
                let hash: [u8; HASH_LEN] = record.hash.try_into().ok()?;
                Some((pack, hash, record.offset, record.length))
            })
        })
        .collect();

    let judge = |(pack, hash_bytes, offset, length): &(&LoadedPack, [u8; HASH_LEN], u64, u64)| {
        let hash = sign_utils::to_hex(hash_bytes);
        let why = match pack.slice(*offset, *length) {
            Ok(record) => resolve_record(record, &hash).err()?.0,
            Err(error) => error,
        };
        Some(UndecodableRecord { hash, why })
    };
    let judged: Vec<Option<UndecodableRecord>> =
        match records.len() >= PARALLEL_RECORD_SCAN_THRESHOLD {
            true => fanout_utils::fanout_map(&records, judge),
            false => records.iter().map(judge).collect(),
        };
    Ok(judged.into_iter().flatten().collect())
}

/// Refuse a pack the registry could not load: it may hold deltas nothing can list, and its data may
/// come back.
fn refuse_unscannable_packs(packs: &PackSet) -> Result<(), PackScanError> {
    if let Some(pack) = packs.unenumerable.iter().find(|pack| pack.foreign_version) {
        return Err(PackScanError::ForeignVersion(format!(
            "Pack index {}: {}",
            pack.index_path.display(),
            pack.error
        )));
    }
    if let Some(pack) = packs.quarantined.first() {
        return Err(PackScanError::Damaged(format!(
            "Pack index {}: {}",
            pack.index_path.display(),
            pack.error
        )));
    }
    if let Some(pack) = packs.unenumerable.first() {
        return Err(PackScanError::Damaged(format!(
            "Pack index {}: {}",
            pack.index_path.display(),
            pack.error
        )));
    }

    Ok(())
}

/// [`is_in_packs`] against the cached set only, with no revalidation: the first step of a
/// presence check that tries packs, then loose, then revalidated packs (`does_object_exist`).
/// Asking the cached set first keeps a loose object's check free of the revalidation; asking the
/// revalidated set last catches a compact that packed the object and swept its loose file between
/// the two looks.
pub(crate) fn is_in_cached_packs(hash: &str) -> Result<bool, String> {
    let Some(hash_bytes) = hash_to_bytes(hash) else {
        return Ok(false);
    };

    Ok(located_in(&*loaded_packs()?, &hash_bytes))
}

fn located_in(packs: &PackSet, hash_bytes: &[u8; HASH_LEN]) -> bool {
    packs.packs.iter().any(|pack| matches!(pack.locate(hash_bytes), Located::Found(..)))
}

/// The bases of the packed records of `hash`, when every one of them is a delta: what one of them
/// needs to be rebuilt. `None` when a record stands alone, or no loaded pack holds the object. A
/// record too damaged to name its base adds none.
///
/// # Returns
/// * `Err(String)` - The pack registry could not be loaded.
pub(crate) fn bases_of_packed(hash: &str) -> Result<Option<Vec<String>>, String> {
    let Some(hash_bytes) = hash_to_bytes(hash) else {
        return Ok(None);
    };
    let packs = loaded_packs()?;
    let mut bases = Vec::new();
    let mut is_packed = false;

    for pack in packs.packs.iter() {
        let Some((offset, length)) = pack.locate(&hash_bytes).found() else { continue };
        is_packed = true;
        match read_record_header(pack, offset, length) {
            Ok(header) => match header.base {
                Some(base) => bases.push(sign_utils::to_hex(&base)),
                None => return Ok(None),
            },
            Err(_) => continue,
        }
    }

    Ok(is_packed.then_some(bases))
}

/// Where an object to pack comes from, and how to pack it.
enum Source {
    /// A loose file: read it, delta it (path-aware / window), and delete it once packed.
    Loose(PathBuf),
    /// A record already in a pack whose delta base survives the repack *from the same copy* —
    /// **copied verbatim**,
    /// never reconstructed or re-deltated, so the original (good) delta is preserved and the
    /// repack stays a byte-copy. `pack_index` indexes the source packs kept mapped for the run
    /// (`collect_targets` returns them), so the record is a zero-copy slice out of that pack's
    /// mmap — no per-record `open`/`seek`/`read`. This is the sole-copy case; when the hash is
    /// duplicated, `collect_targets` keeps this verbatim path only if every copy's bytes are
    /// byte-identical, and demotes to `Source::Reconstruct` otherwise, so a duplicate is never
    /// carried forward unverified.
    CopyRecord { pack_index: usize, offset: u64, len: u64, is_delta: bool },
    /// A packed object whose delta base is being dropped (as garbage, or evicted), a duplicated
    /// hash whose surviving copy `collect_targets` could not trust verbatim (FORK-55), or a delta
    /// whose base is itself one of these (so its record may have been encoded against a copy the
    /// repack does not keep — see the pass at the end of `collect_targets`): reconstruct it
    /// (through the exhaustive verified read, `retrieve_object_by_hash`) and re-pack it
    /// path-aware, so nothing is left pointing at a dropped base and no unverified duplicate is
    /// ever carried forward. `loose_source` is `Some(path)` when this target was demoted from a
    /// `Source::Loose(path)` duplicate — its loose file is still on disk and must ride the
    /// ordinary durable-before-destructive source sweep once this target is packed (see
    /// `compact`'s `loose_path` match, `pack_utils.rs:1937-1940`); `None` for the pre-existing
    /// dropped-base case and for a duplicate demoted from a `Source::CopyRecord` (nothing loose
    /// to delete).
    Reconstruct { loose_source: Option<PathBuf> },
}

/// An object to pack, with the size that orders the packing and where it comes from.
struct PackTarget {
    hash: [u8; HASH_LEN],
    size: u64,
    source: Source,
}

/// A recently-packed object kept as a candidate delta base: its hash, decompressed bytes
/// (the zstd dictionary a delta is made against) and the length of the chain it already sits
/// on (so a chain cannot grow past `MAX_DELTA_CHAIN`).
struct WindowEntry {
    hash: [u8; HASH_LEN],
    raw: Vec<u8>,
    depth: u32,
}

/// Pack the active warehouse's objects, then delete the originals.
///
/// The caller must hold the warehouse lock (this deletes objects). Two modes:
///
/// * **Incremental** (`all = false`): pack the *loose* objects into new packs and leave
///   existing packs untouched — the cheap, common case (used after `git import`).
/// * **Repack** (`all = true`): rewrite everything — loose *and* every existing pack — into
///   fresh packs, keeping only the **live** set (objects reachable from the GC roots) and so
///   dropping unreachable garbage that was stuck in packs, and consolidating many packs into
///   few. Unreachable *loose* objects are left alone for the grace-period-aware loose
///   collector (`gc_utils`); this only drops garbage that had already been packed. Because a
///   repack re-deltas the live set from scratch and every path base is itself live, no delta
///   is ever left pointing at a dropped object.
///
/// A repack's live *packed* objects normally take the fast path — copied verbatim, preserving
/// whatever delta each already has (see `Source::CopyRecord`) — so the common repack is a
/// byte-copy, not a re-compress. A duplicated hash keeps this fast path only when every copy is
/// byte-identical; a duplicate whose copies differ is demoted to the verified reconstruct path
/// instead (see `Source::Reconstruct`), so the byte-copy guarantee never covers unverified
/// bytes. `redelta` (only meaningful with `all`; the caller is
/// responsible for refusing the combination otherwise, see the CLI's `compact` handler) turns
/// every live packed object into a recompression candidate instead — the same treatment a
/// loose object gets (read, decompress, offer to the path base then the size window, keep the
/// delta only if it wins) — so cross-path similarity a per-object copy structurally cannot see
/// (renames, moved files) gets a chance to delta. `compute_path_bases` credits *directories* as
/// well as files with a path base (a directory's previous version at the same path), which
/// matters enormously more here than in a plain repack: a plain repack's `CopyRecord` fast path
/// preserves whatever delta a directory already had (from `import_git`'s own per-path chaining,
/// say), but `redelta` discards that and starts every directory over from a decompress — without
/// crediting directories too, every one of them (typically a third or more of a repo's objects)
/// would fall back to the size window on every redelta, and a redelta pass could easily land
/// *larger* than the store it started from. One-shot and CPU-bound: every live object is
/// re-read and re-compressed, not just the ones a plain repack would have touched anyway.
///
/// Signature sidecars (`.sig`) are not objects and are never packed here — the signature sweep
/// that runs after the packs moves them into signature tables — and temp files are left alone.
/// Objects with no path base are packed largest-first and offered a **delta** against a small
/// size window, kept only when smaller than the full blob — the size ordering is what gives
/// that window any chance of similarity. Objects `compute_path_bases` gave a path base instead
/// are packed in that walk's own order (a base always before its dependent, whatever their
/// relative sizes), each offered a delta against the previous version of the same path — kept
/// only when it wins the same size race *and* the base's [`true_depth`] leaves room for one more
/// hop within `MAX_DELTA_CHAIN` (packed full otherwise). Packs are written durably, and their chains
/// checked ([`refuse_endless_chains`]), before any original is removed, so a failure never loses an
/// object.
///
/// # Arguments
/// * `all` - Repack existing packs too (drop packed garbage, consolidate), not just the loose set.
/// * `redelta` - Re-delta every live packed object instead of copying it verbatim (see above).
/// * `salvage` - With `all`, recover what damaged packs still hold and remove the ones whose live
///   objects are all accounted for (FORK-194, [`salvage_damaged_packs`]); without it they are left
///   exactly as found. Only an explicitly requested repack sets it, never auto-maintenance, which
///   runs unasked, reports nothing and would repeat the salvage after every command.
/// * `progress` - Where to report the run's phases and how far packing has got.
///
/// # Returns
/// * `Ok(CompactStats)` - What was packed and removed. Every new pack's directory entries are
///   durable and, once [`taint_utils::activate`](crate::util::taint_utils::activate)
///   has been called in this process, no durability taint was found standing
///   for this root on the re-check that runs right before the destructive
///   sweep below is allowed to proceed (see `file_utils::sync_dir_or_taint`).
///   An unactivated process skips that re-check entirely.
/// * `Err(String)`      - If enumeration, writing, or deletion failed. A new-pack directory-sync
///   failure specifically leaves every pack finalized this run
///   (`new_pack_files`) visible but not proven durable, and — once activated
///   — records that as a taint; either that or a standing taint found on the
///   re-check both abort before the loose-source/old-pack removal sweep below
///   ever runs. A later `heal_utils::heal_if_tainted` call restages exactly
///   the affected paths and clears the taint once they are durable again —
///   `compact`'s own destructive sweep stays refused until then either way.
pub fn compact(
    all: bool,
    redelta: bool,
    salvage: bool,
    progress: &Progress,
) -> Result<CompactStats, String> {
    compact_bounded(all, redelta, salvage, progress, signature_table::MAX_TABLE_ENTRIES)
}

/// [`compact`], with the most entries a signature table it writes may hold as a parameter, so a
/// test can reach the bound with a handful of signatures.
fn compact_bounded(
    all: bool,
    redelta: bool,
    salvage: bool,
    progress: &Progress,
    table_bound: usize,
) -> Result<CompactStats, String> {
    let pack_folder = pack_folder();
    file_utils::create_folder_if_not_exists(&pack_folder)?;

    // Serialize destructive store maintenance across bays *and* processes: the object store is
    // shared (`forklift_root`), but a command's bay lock is not, so without this two bays could
    // enumerate the same loose set and race each other's deletions. Held for the whole run;
    // errors immediately if another compaction holds it — an explicit `compact` surfaces that,
    // auto-maintenance (which ignores compaction errors) simply skips the now-redundant work.
    // Taken after the folder exists so its parent (`forklift_root`) is present for its sidecar.
    let _store_lock = lock_utils::StoreLock::acquire()?;

    // A repack is serve-exclusive, like gc (FORK-149). It keeps only the live set, with no grace
    // period, so beside a live server it can drop a lift's objects after an incremental compact
    // packed them and before the lift's ref update lands — and a server whose presence check is
    // current (FORK-106) answers "present" for exactly those objects, so the client never
    // re-sends a loose copy that would survive. Incremental compaction drops nothing and stays
    // allowed. Auto-maintenance ignores a compaction error, so it simply skips the repack while
    // the root is served.
    let _serve_lock = if all { Some(lock_utils::ServeLock::acquire()?) } else { None };

    // A repack drops every packed object outside the live set it is about to compute, so no
    // writer may be between a dedup decision and the root that publishes it while that set is
    // computed and the old packs are dropped (FORK-150): a load in another bay that found a
    // packed-but-unreachable object present would otherwise publish a reference to it and lose it
    // here. Never waits; refused while any writer holds the store, which auto-maintenance treats
    // as any other compaction error and retries on a later command. Incremental compaction makes
    // no liveness decision, but it moves loose objects into a pack and deletes the loose copies,
    // which must not interleave with a scope prune or gc deleting loose objects on a keep-set; so
    // it shares the store with writers, refused (never waiting) while a deleter holds it.
    let (_store_exclusive, _store_shared) = if all {
        (Some(lock_utils::StoreAccessLock::try_exclusive()?), None)
    } else {
        (None, Some(lock_utils::StoreAccessLock::try_shared()?))
    };

    let stats = compact_held(
        all,
        redelta,
        salvage,
        progress,
        table_bound,
        &HashSet::new(),
        &HashSet::new(),
    )?;

    // A full repack holds exclusive store access, so it also drops what the unavailable record
    // lists that is present again, or that nothing names any more when the live walk was whole. Its
    // error is ignored: the record then only stays larger than it needs to be, and must not fail
    // the repack that already landed.
    if let Some(hold) = &_store_exclusive {
        let _ = crate::util::unavailable::prune(hold);
    }

    Ok(stats)
}

/// A full repack for an eviction (DESIGN.html §7.6.1): [`compact`] with `all`, keeping the live set
/// minus `evicted`, and `kept` although no local root may reach it, so the objects of `evicted` a
/// pack holds are gone once the old packs are deleted; a loose copy of one is neither packed nor
/// deleted, which is the caller's to do, after this returns. The caller already holds every lock a full repack takes, in the order [`compact`]
/// takes them, from before it chose `evicted` until this returns: an eviction plans under the same
/// hold that deletes.
///
/// No kept object is left depending on an evicted one: a delta whose base is evicted is
/// reconstructed and re-encoded, and an evicted object is never offered as a new delta base (see
/// [`compute_path_bases`]). Damaged packs are left exactly as found, without salvage, so an evicted
/// object one holds stays present.
///
/// # Arguments
/// * `evicted`       - Every object the eviction deletes, packed or loose.
/// * `kept`          - Objects kept as if live, none of them in `evicted`.
/// * `_store_lock`   - The object-store lock, held.
/// * `_serve_lock`   - The serve lock, held: a repack keeps no grace period.
/// * `_store_access` - Exclusive store access, held.
/// * `progress`      - Where to report the run's phases.
///
/// # Returns
/// * `Ok(CompactStats)` - What was repacked and how many pack bytes it freed.
/// * `Err(String)`      - As [`compact`]: no object outside `evicted` is lost on failure.
pub(crate) fn repack_evicting(
    evicted: &HashSet<String>,
    kept: &HashSet<String>,
    _store_lock: &lock_utils::StoreLock,
    _serve_lock: &lock_utils::ServeLock,
    _store_access: &lock_utils::StoreAccessExclusive,
    progress: &Progress,
) -> Result<CompactStats, String> {
    file_utils::create_folder_if_not_exists(&pack_folder())?;
    compact_held(true, false, false, progress, signature_table::MAX_TABLE_ENTRIES, evicted, kept)
}

/// A full repack for a redaction's deletion: [`repack_evicting`] with `redacted` as what goes, and
/// `kept` added to the live set although nothing live may reach it. The deleter drops a redacted
/// recipe before its chunks, so a present recipe never lacks one: the chunks only that recipe named
/// are kept through the repack that drops it, and dropped by the next. A compaction leaves a loose
/// chunk loose, so this matters only for a chunk a pack holds: one a received pack carried, or a
/// duplicate a repack had to pack.
///
/// # Arguments
/// * `redacted`      - The objects the deletion drops, packed or loose.
/// * `kept`          - Objects kept as if live, none of them in `redacted`.
/// * `_store_lock`   - The object-store lock, held.
/// * `_serve_lock`   - The serve lock, held.
/// * `_store_access` - Exclusive store access, held.
/// * `progress`      - Where to report the run's phases.
///
/// # Returns
/// * `Ok(CompactStats)` - What was repacked and how many pack bytes it freed.
/// * `Err(String)`      - As [`compact`]: no object outside `redacted` is lost on failure.
pub(crate) fn repack_redacting(
    redacted: &HashSet<String>,
    kept: &HashSet<String>,
    _store_lock: &lock_utils::StoreLock,
    _serve_lock: &lock_utils::ServeLock,
    _store_access: &lock_utils::StoreAccessExclusive,
    progress: &Progress,
) -> Result<CompactStats, String> {
    file_utils::create_folder_if_not_exists(&pack_folder())?;
    compact_held(true, false, false, progress, signature_table::MAX_TABLE_ENTRIES, redacted, kept)
}

/// The body of [`compact_bounded`], [`repack_evicting`] and [`repack_redacting`], once the caller
/// holds the locks the run needs. `evicted` is subtracted from a full repack's live set and `kept`
/// added to it; both must be empty unless `all`.
fn compact_held(
    all: bool,
    redelta: bool,
    salvage: bool,
    progress: &Progress,
    table_bound: usize,
    evicted: &HashSet<String>,
    kept: &HashSet<String>,
) -> Result<CompactStats, String> {
    let pack_folder = pack_folder();
    remove_stale_temp_files(&pack_folder);
    adopt_index_less_packs(&pack_folder);

    // A repack rewrites every signature table, so one it cannot read would be lost with the rest
    // of the rewrite: refuse before anything is written, naming it. The checked tables are kept
    // for the signature phase at the end.
    let checked_signature_tables =
        if all { Some(refuse_unreadable_signature_tables(&pack_folder)?) } else { None };

    progress.status("Collecting objects");

    // No applied redaction's object, named or not, is offered as a new delta base: a new delta on
    // one would keep it in the store after the redaction deletes it. A repack drops one no deletion
    // census root names like garbage (see `collect_targets`).
    let applied: HashSet<String> = applied_redactions::read_applied()?.hashes().cloned().collect();
    let mut never_bases = evicted.clone();
    never_bases.extend(applied.iter().cloned());
    let mut never_base_bytes: HashSet<[u8; HASH_LEN]> =
        never_bases.iter().filter_map(|hash| hash_to_bytes(hash)).collect();

    // The objects to pack, and the old pack files a repack supersedes.
    //
    // One shared reachability pass (D/P3). Both the garbage decision (`collect_live_set`, inside
    // `collect_targets`) and the path-base selection (`compute_path_bases`) walk the reachable
    // parcel DAG, reading each parcel several times over — so hold a `ParcelReadMemo` across the
    // whole reachability phase, which collapses those (~5 per parcel) re-reads to one decode each
    // and is dropped before the parallel batch loop below. `source_packs` are the existing packs,
    // kept mapped for the run so a `CopyRecord` copies its bytes straight from the mmap.
    let (
        targets,
        first_chain_target,
        old_packs,
        source_packs,
        depth_packs,
        path_bases,
        damaged_packs_dropped,
        damaged_packs_kept,
        damaged_packs_skipped,
        salvage_registration,
    ) = {
        let _parcel_memo = object_utils::ParcelReadMemo::activate();

        let CollectedTargets {
            targets,
            old_packs,
            source_packs,
            damaged_packs_dropped,
            damaged_packs_kept,
            damaged_packs_skipped,
            salvage_registration,
        } = collect_targets(all, redelta, salvage, evicted, kept, &applied)?;

        // Beside an old pack that stays, a read may pick that pack's record of an object and not the
        // new one, so what stands on the object could close a circle through the old record.
        let packs = loaded_packs()?;
        let staying: Vec<&LoadedPack> =
            packs.packs.iter().filter(|pack| !old_packs.contains(&pack.data_path)).collect();
        for target in &targets {
            if locate_in_packs(&target.hash, &staying).is_some() {
                never_bases.insert(sign_utils::to_hex(&target.hash));
                never_base_bytes.insert(target.hash);
            }
        }
        drop(packs);

        // Path-aware base selection (phase 2b) is only needed to *build* new deltas — for loose
        // objects and for the rare object whose base is dropped. A repack that only copies existing
        // records (the common case) skips the whole DAG walk.
        let needs_delta = targets.iter().any(|t| !matches!(t.source, Source::CopyRecord { .. }));
        let path_bases = if needs_delta {
            compute_path_bases(&never_bases)?
        } else {
            PathBases { base_of: HashMap::new(), sequence: HashMap::new() }
        };

        // The depth ledger's cross-pack fallback (`true_depth`) needs the current pack registry
        // regardless of `all`: an incremental compact's `source_packs` is deliberately empty (it
        // never touches existing packs — see `collect_targets`), but a loose target's path base
        // can still be one of them. Already cached when `all` is set (`collect_targets` itself
        // called `loaded_packs`), so this is a free `Arc` clone in that case.
        let depth_packs = loaded_packs()?;

        // Roots (no path base, or copied as they are) go first, largest first as the size window
        // needs. Chain targets follow in walk order, every base before its dependents.
        let (mut chain_targets, mut root_targets): (Vec<PackTarget>, Vec<PackTarget>) =
            targets.into_iter().partition(|t| {
                !matches!(t.source, Source::CopyRecord { .. })
                    && path_bases.base_of.contains_key(&t.hash)
            });

        // Largest first, with the object hash as a total tie-breaker so the packing order — and
        // therefore every record's offset — is deterministic. Without it, equal-size objects kept
        // their filesystem-enumeration order, so two repacks of the *same already-packed* live set
        // produced different layouts every run; harmless under the old id (which hashed only the
        // object set) but, now that the pack id folds in offsets/lengths, this determinism is what
        // stops a steady-state repack from churning the pack onto a fresh name (rewrite + delete)
        // each run and lets it land on the same name.
        root_targets.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.hash.cmp(&b.hash)));
        chain_targets.sort_by_key(|t| {
            *path_bases.sequence.get(&t.hash).expect(
                "a chain target's hash was recorded by the same walk that gave it a base_of entry",
            )
        });

        let first_chain_target = root_targets.len();
        root_targets.extend(chain_targets);
        let targets = root_targets;

        (
            targets,
            first_chain_target,
            old_packs,
            source_packs,
            depth_packs,
            path_bases,
            damaged_packs_dropped,
            damaged_packs_kept,
            damaged_packs_skipped,
            salvage_registration,
        )
    };

    let mut stats = CompactStats {
        objects_packed: 0,
        packs_written: 0,
        loose_removed: 0,
        deltas: 0,
        bytes_packed: 0,
        corrupt_skipped: 0,
        over_ceiling_skipped: 0,
        damaged_packs_dropped,
        damaged_packs_kept,
        damaged_packs_skipped,
        pack_bytes_freed: 0,
        signature_tables_written: 0,
        signatures_moved: 0,
        signature_leftovers_removed: 0,
        signatures_dropped: 0,
        signature_conflicts: Vec::new(),
        signature_tables_unreadable: Vec::new(),
    };
    let mut writer: Option<PackWriter> = None;

    // The fallback delta window: the last few packed objects, decompressed, bounded by count
    // and by resident bytes (a run of large objects must not blow the window up).
    let mut window: VecDeque<WindowEntry> = VecDeque::new();
    let mut window_bytes: usize = 0;

    // The loose files packed, deleted only after every pack is durably written. Deferring
    // deletion (and old-pack deletion) keeps every delta base readable throughout the run, so
    // fetching a path base never depends on a just-finalized pack the read cache has not seen.
    let mut packed_sources: Vec<PathBuf> = Vec::new();
    // The new packs' own paths, so a repack never deletes one as an "old" pack (the id is
    // layout-derived, so an unchanged repack writes the very same filename).
    let mut new_pack_files: HashSet<PathBuf> = HashSet::new();
    // `new_pack_files` as the durable paths a failed folder sync records.
    let mut new_pack_durable: Vec<DurablePath> = Vec::new();

    // The depth this run has given, or at most gives, each object it encodes, and the depth of each
    // copied record looked up so far. Spans the whole run.
    let mut known_depth: HashMap<[u8; HASH_LEN], u32> = HashMap::new();
    let encoded_targets: HashSet<[u8; HASH_LEN]> = targets
        .iter()
        .filter(|target| !matches!(target.source, Source::CopyRecord { .. }))
        .map(|target| target.hash)
        .collect();
    let existing_packs: Vec<&LoadedPack> = depth_packs.packs.iter().collect();

    // Process the targets in byte-bounded batches. Each batch's *path* deltas — the CPU-heavy
    // part — are compressed in parallel by `prepare_batch`; the writer then walks the batch in
    // order doing only the sequential work (the size-window fallback and the append), so the
    // pack it produces is byte-for-byte what a single-threaded compaction would. Bounding the
    // batch bounds the decompressed bytes held in memory at once.
    const BATCH_BYTES: u64 = 16 * 1024 * 1024;
    const BATCH_COUNT: usize = 1024;

    progress.status("Packing objects");

    let mut start = 0;
    while start < targets.len() {
        // Grow the batch until it hits the byte or count budget (always at least one object). Roots
        // and chain targets never share one: a root's depth is known only once it is written.
        let mut end = start;
        let mut batch_bytes = 0u64;
        while end < targets.len()
            && (end == start
                || (end != first_chain_target
                    && batch_bytes < BATCH_BYTES
                    && end - start < BATCH_COUNT))
        {
            batch_bytes = batch_bytes.saturating_add(targets[end].size);
            end += 1;
        }

        let batch = &targets[start..end];

        // Choose this batch's path bases, from record headers only. A base is taken only when its
        // whole chain is settled and leaves room for one more hop; otherwise the object is packed
        // full. The planned depth is an upper bound, since a losing delta is packed full as well.
        let mut safe_base_of: HashMap<[u8; HASH_LEN], [u8; HASH_LEN]> = HashMap::new();
        for target in batch {
            if matches!(target.source, Source::CopyRecord { .. }) {
                continue;
            }
            let Some(&base) = path_bases.base_of.get(&target.hash) else {
                continue;
            };

            match true_depth(
                base,
                &mut known_depth,
                &existing_packs,
                &encoded_targets,
                &never_base_bytes,
            )? {
                Some(base_depth) if base_depth < MAX_DELTA_CHAIN => {
                    safe_base_of.insert(target.hash, base);
                    known_depth.insert(target.hash, base_depth + 1);
                }
                _ => {
                    known_depth.insert(target.hash, 0);
                }
            }
        }

        let mut prepared = prepare_batch(batch, &safe_base_of)?;
        start = end;

        for (i, target) in batch.iter().enumerate() {
            // A corrupt loose object (see `read_target`/`PrepSlot::CorruptLoose`): skip it before
            // the chunk check and before a writer is ever fetched, exactly like the chunk-skip
            // below — for a *sole-copy* corrupt loose object, never packed, never deleted, never
            // the reason an all-corrupt batch creates an empty pack. This variant is `Source::
            // Loose`-only: a *duplicated* hash whose loose copy is corrupt is demoted by
            // `collect_targets` to `Reconstruct` before this arm is ever reached, so it is
            // instead packed from whichever copy verifies and its loose file is swept, changing
            // `stats.corrupt_skipped` for that case. A non-`Loose` target is never skipped here or
            // below (I4) — its only guaranteed surviving copy may be in a pack this run's sweep
            // deletes, so skipping it would be a data-loss path, not a preservation one.
            if matches!(prepared[i], PrepSlot::CorruptLoose) {
                stats.corrupt_skipped += 1;
                continue;
            }

            // A loose object above the whole-object ceiling (see `read_target`/
            // `PrepSlot::OverCeiling`): a grandfathered giant authored before the ceiling
            // existed, not corruption. Skipped the same way and at the same point as
            // `CorruptLoose` above — for a *sole-copy* giant, never packed, never deleted, left
            // loose and readable. This variant is likewise `Source::Loose`-only: a *duplicated*
            // over-ceiling giant is demoted to `Reconstruct` and packed via its unbounded local
            // decode instead of reaching this arm. Same I4 rule as above: a non-`Loose` target is
            // never skipped, because its only guaranteed copy may be in a pack this run deletes.
            if matches!(prepared[i], PrepSlot::OverCeiling) {
                stats.over_ceiling_skipped += 1;
                known_depth.insert(target.hash, 0);
                continue;
            }

            // Chunks are never packed or delta'd: leave the loose chunk file exactly where it is
            // (do not write it into a pack, do not mark it for deletion, do not seed the delta
            // window with it). Detected from the decompressed bytes already prepared for this
            // target, so no extra read; only a loose target can be a chunk (a chunk is never in an
            // existing pack, so a `CopyRecord` never is one). This is checked before the writer is
            // fetched so an all-chunk batch never creates an empty pack. Guarded on
            // `Source::Loose(_)` deliberately, per I4: a non-`Loose` target is never skipped,
            // because its only guaranteed copy may be in a pack this run deletes — a demoted
            // `Reconstruct` target that happens to be a chunk falls through and is packed instead.
            if matches!(target.source, Source::Loose(_))
                && prepared[i].as_ready().is_some_and(|prep| is_chunk(&prep.raw))
            {
                continue;
            }

            let pack = match writer.as_mut() {
                Some(pack) => pack,
                None => {
                    debug_assert_eq!(
                        PackPlace::Store.folder(),
                        pack_folder,
                        "a compaction's packs are written in the folder it lists and syncs"
                    );
                    writer.insert(PackWriter::new(PackPlace::Store)?)
                }
            };

            // Copy an existing record verbatim — a repack's fast path: the original (good) delta
            // is preserved, nothing is reconstructed or re-deltated. The bytes are a zero-copy
            // slice out of the source pack's mmap rather than a fresh file read.
            if let Source::CopyRecord { pack_index, offset, len, is_delta } = &target.source {
                let record = source_packs.packs[*pack_index].slice(*offset, *len)?;
                let written = pack.append_raw_record(target.hash, record)?;
                stats.bytes_packed += written;
                if *is_delta {
                    stats.deltas += 1;
                }
                stats.objects_packed += 1;

                if pack.should_roll_over() {
                    let finalized = writer.take().unwrap().finalize(&new_pack_durable)?;
                    packed_sources.extend(finalized.sources);
                    note_new_pack_files(
                        &mut new_pack_files,
                        &mut new_pack_durable,
                        finalized.durable,
                    );
                    stats.packs_written += 1;
                }
                continue;
            }

            // A chain target (`compute_path_bases` offered it a candidate base) never falls back
            // to the size window, whether its candidate was rejected when it was chosen or by
            // `prepare_target`'s own size check: the window's own depth bookkeeping only holds
            // (window bases are always already-written when chosen, so their depth is always
            // known — see `WindowEntry`) because it never has to account for a base whose true
            // depth might still be unknown. Letting a chain target compete for it would reopen
            // exactly that gap. It still gets the same fallback a root does when it has no safe
            // or winning delta at all: full.
            let is_chain_target = path_bases.base_of.contains_key(&target.hash);

            let PrepSlot::Ready(prep) = std::mem::take(&mut prepared[i]) else {
                panic!("a non-copy, non-corrupt target must have a Ready prep slot")
            };

            let loose_path = match &target.source {
                Source::Loose(path) => Some(path.clone()),
                // A duplicate demoted from `Source::Loose` (FORK-55, `collect_targets`) still has
                // a loose file on disk that must ride the same durable-before-destructive sweep
                // once this target is packed -- without this arm it would return `None` for every
                // demoted duplicate and the corrupt/redundant loose file would never be removed.
                Source::Reconstruct { loose_source: Some(path) } => Some(path.clone()),
                _ => None,
            };

            // 1. A winning path delta — the previous version of this exact file — was already
            //    computed (in parallel) off the write path.
            let mut path_delta = false;
            if let Some((base, payload)) = &prep.path_delta {
                let written = pack.append_delta(
                    target.hash,
                    *base,
                    prep.raw.len() as u64,
                    payload,
                    loose_path.clone(),
                )?;
                stats.deltas += 1;
                stats.bytes_packed += written;
                path_delta = true;
            }

            // 2. Otherwise fall back to the size window (trees and the like) — sequential, as it
            //    deltas against the objects just packed — keeping the smallest delta only when
            //    it beats the full blob. Never for a chain target (see above): it goes straight
            //    to full instead, and its `known_depth` entry already stands from the choice above.
            let mut window_depth = 0;
            if !path_delta {
                let best = if !is_chain_target && prep.deltable {
                    best_delta(&prep.raw, &window)?
                } else {
                    None
                };

                match best {
                    Some((base_hash, payload, base_depth))
                        if payload.len() < prep.compressed.len() =>
                    {
                        let written = pack.append_delta(
                            target.hash,
                            base_hash,
                            prep.raw.len() as u64,
                            &payload,
                            loose_path.clone(),
                        )?;
                        stats.deltas += 1;
                        stats.bytes_packed += written;
                        window_depth = base_depth + 1;
                        if !is_chain_target {
                            known_depth.insert(target.hash, window_depth);
                        }
                    }
                    _ => {
                        let written =
                            pack.append_full(target.hash, &prep.compressed, loose_path.clone())?;
                        stats.bytes_packed += written;
                        if !is_chain_target {
                            known_depth.insert(target.hash, 0);
                        }
                    }
                }
            }
            stats.objects_packed += 1;

            if pack.should_roll_over() {
                let finalized = writer.take().unwrap().finalize(&new_pack_durable)?;
                packed_sources.extend(finalized.sources);
                note_new_pack_files(&mut new_pack_files, &mut new_pack_durable, finalized.durable);
                stats.packs_written += 1;
            }

            // Only fallback-packed objects seed the window: a path delta fetches its base from
            // the store, so it need never be a window base — keeping path and window chains
            // separate (so reconstruction recursion stays bounded per mechanism). Parcels never
            // seed it either (nothing should delta against a parcel). Nor does a chain target
            // that fell through to full (never tried the window, `window_depth` stayed 0) — a
            // future window base's depth must be *known*, and the window's own bookkeeping can
            // only guarantee that by construction if only fallback-full/window objects ever
            // enter it (see `is_chain_target`'s doc comment above). Nor does an object of
            // `never_bases`: no new delta may stand on it.
            if !path_delta
                && prep.deltable
                && !is_chain_target
                && !never_base_bytes.contains(&target.hash)
            {
                window_bytes += prep.raw.len();
                window.push_back(WindowEntry {
                    hash: target.hash,
                    raw: prep.raw,
                    depth: window_depth,
                });
                while window.len() > DELTA_WINDOW
                    || (window_bytes > DELTA_WINDOW_MEMORY && window.len() > 1)
                {
                    if let Some(evicted) = window.pop_front() {
                        window_bytes -= evicted.raw.len();
                    }
                }
            }
        }

        progress.fraction(start, targets.len(), || format!("{}/{} objects", start, targets.len()));
    }

    if let Some(pack) = writer.take() {
        let finalized = pack.finalize(&new_pack_durable)?;
        packed_sources.extend(finalized.sources);
        note_new_pack_files(&mut new_pack_files, &mut new_pack_durable, finalized.durable);
        stats.packs_written += 1;
    }

    // Release the source packs' mmaps now — their last use was a `CopyRecord` in the loop just
    // above. This must happen before the old-pack removal below: on Windows, a file opened (or
    // mapped) without `FILE_SHARE_DELETE` — the platform default — cannot be deleted while a
    // handle to it is still open, and `memmap2::Mmap` holds exactly such a handle. Before this
    // change, the equivalent per-record `File::open` in `read_pack_slice` was closed the instant
    // each copy finished, so no old pack was ever held open this late; keeping the whole-run
    // `Arc<PackSet>` for the mmap'd fast path must not silently change that. (POSIX needs
    // no such care — unlinking an open-and-mapped file is always safe there — but this drop must
    // hold on every supported platform, not just the one this was measured on.)
    drop(source_packs);

    // A corrupt-bucket error from here on could no longer say that nothing was deleted, and
    // nothing past this point reads an object: end the salvage registration.
    drop(salvage_registration);

    // Each pack's data and index bytes were fsynced in `finalize`, but the *directory entries*
    // that the renames created are themselves only durable once the pack folder is fsynced. Do it
    // once here (a single sync covers every rename this run made) before anything is deleted, so a
    // power loss between the sweep below and that metadata reaching disk cannot lose a pack whose
    // loose sources are already gone — the "durable" half of durable-before-destructive. A sync
    // failure taints `new_pack_files` (never the loose sources or old packs, which this sync says
    // nothing about); a sync success is re-checked against any taint already standing for this
    // root, and — since that check runs inside `sync_dir_or_taint`, still behind this `?` — a
    // taint found standing aborts here too, before the destructive sweep below ever runs. Durable-
    // before-destructive therefore means "durable *and no taint standing*," not durable alone.
    if !new_pack_files.is_empty() {
        sync_pack_folder_or_taint(&pack_folder, &new_pack_durable)?;
        refuse_endless_chains(&new_pack_files, &old_packs, &depth_packs)?;
    }
    // Unmapped before the sweep, as the source packs are above.
    drop(depth_packs);

    // Every new pack is durable — only now remove the originals: the loose files that were
    // packed, then (for a repack) the old packs they superseded. Losing an object is
    // impossible at any interruption: it exists in a new pack before its original is deleted.
    // A file already gone is not an error: the `StoreLock` serializes compactions, but the
    // grace-period loose collector or a concurrent read-side cleanup can still have removed a
    // source first — the post-condition ("it is not loose") already holds, so tolerate NotFound.
    progress.status("Removing packed originals");

    // A repack's new packs hold the loose objects packed here too, so their bytes count on the old
    // side. An incremental compaction frees no pack and reports nothing.
    let loose_bytes_packed: u64 = packed_sources
        .iter()
        .filter(|_| all)
        .filter_map(|source| std::fs::metadata(source).ok())
        .map(|metadata| metadata.len())
        .sum();

    for source in &packed_sources {
        match crate::util::file_utils::remove_file(source) {
            Ok(()) => stats.loose_removed += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "Error while removing loose object \"{}\": {}",
                    source.to_string_lossy(),
                    e
                ));
            }
        }
    }

    invalidate_cache();

    // Sized before the sweep, which a new pack of the same name (an unchanged layout) survives: it
    // is then counted on both sides.
    let file_bytes = |files: &mut dyn Iterator<Item = &PathBuf>| -> u64 {
        files.filter_map(|path| std::fs::metadata(path).ok()).map(|metadata| metadata.len()).sum()
    };
    stats.pack_bytes_freed = (file_bytes(&mut old_packs.iter()) + loose_bytes_packed)
        .saturating_sub(file_bytes(&mut new_pack_files.iter()));

    for old_pack in &old_packs {
        // A layout-derived pack id means an unchanged repack writes the same filename it is
        // about to "delete" — never remove a file a new pack was just written to.
        if new_pack_files.contains(old_pack) {
            continue;
        }
        // As with the loose sweep, an old pack another process already removed is not an error.
        match crate::util::file_utils::remove_file(old_pack) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "Error while removing old pack \"{}\": {}",
                    old_pack.to_string_lossy(),
                    e
                ));
            }
        }
    }

    // A later read in this same process must see the packs we just wrote (and not the old ones).
    invalidate_cache();

    // The packs are final, so a repack's presence test below sees the store as it now stands.
    progress.status("Packing signatures");
    let signature_tables = match checked_signature_tables {
        Some(tables) => tables,
        None => open_signature_tables(&pack_folder)?,
    };
    sweep_signatures(table_bound, all, signature_tables, &mut stats)?;

    // Populate the commit-graph for the whole reachable history while the lock is held and the
    // object caches are warm, so the first ancestry query (merge base, divergence check) after
    // an import or repack is already fast. The graph is derived and self-healing, so a failure
    // here only defers that work to the first reader — never a reason to fail the compact.
    if let Ok(refs) = pallet_utils::all_pallet_refs() {
        let heads: Vec<String> = refs.into_iter().map(|(_, head)| head).collect();
        let _ = graph_utils::build_from_heads(&heads);
    }

    // A redelta pass just gave the whole live set its cross-path shot; the densify suggestion
    // (set when a bulk ingest could not) no longer applies until another bulk ingest re-earns it.
    if redelta {
        clear_densify_pending(&pack_folder);
    }

    Ok(stats)
}

/// The loose signature sidecars in the object store's fan-out folders: each parcel hash and the
/// sidecar's path. Temp files are not among them, and a name that does not spell a hash is
/// skipped.
fn list_signature_sidecars(objects_root: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let read_error = |path: &Path, e: std::io::Error| {
        format!("Error while listing signature sidecars in \"{}\": {}", path.to_string_lossy(), e)
    };

    let folders = match std::fs::read_dir(objects_root) {
        Ok(folders) => folders,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(read_error(objects_root, e)),
    };

    let mut sidecars = Vec::new();
    for folder in folders {
        let folder = folder.map_err(|e| read_error(objects_root, e))?;
        let Some(prefix) = folder.file_name().to_str().map(str::to_string) else { continue };
        if prefix.len() != 2 || !folder.file_type().is_ok_and(|file_type| file_type.is_dir()) {
            continue;
        }

        let files = std::fs::read_dir(folder.path()).map_err(|e| read_error(&folder.path(), e))?;
        for file in files {
            let file = file.map_err(|e| read_error(&folder.path(), e))?;
            let name = file.file_name();
            let Some(stem) =
                name.to_str().and_then(|name| name.strip_suffix(sign_utils::FILE_SUFFIX_SIGNATURE))
            else {
                continue;
            };
            let hash = format!("{}{}", prefix, stem);
            if object_utils::is_object_hash(&hash) {
                sidecars.push((hash, file.path()));
            }
        }
    }

    sidecars.sort();
    Ok(sidecars)
}

/// One signature table in the pack folder as a compaction opens it: mapped, as the registry maps
/// one, or the message naming why it could not be opened.
struct TableFile {
    path: PathBuf,
    table: Result<SignatureTable<memmap2::Mmap>, String>,
}

/// Open every signature table in `pack_folder`, sorted by name. Each is mapped, not read: an
/// incremental compaction only consults a full table, and a lookup touches one bucket of it.
fn open_signature_tables(pack_folder: &Path) -> Result<Vec<TableFile>, String> {
    let entries = match std::fs::read_dir(pack_folder) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(format!(
                "Error while reading the pack folder \"{}\": {}",
                pack_folder.to_string_lossy(),
                e
            ));
        }
    };

    let mut tables = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| format!("Error while listing the pack folder: {}", e))?.path();
        if path.extension().and_then(|e| e.to_str()) != Some(FILE_EXTENSION_SIGNATURE_TABLE) {
            continue;
        }

        let table = open_signature_table(&path, IndexCheck::Lazy)
            .map(|loaded| loaded.table)
            .map_err(|unreadable| unreadable.message);
        tables.push(TableFile { path, table });
    }

    tables.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(tables)
}

/// The corrupt-table message for `path` whose full check failed with `detail`.
fn corrupt_table_message(path: &Path, detail: String) -> String {
    signature_table::unreadable_message(path, &signature_table::TableError::Corrupt(detail))
}

/// Refuse a full repack while any signature table cannot be read in full, naming it. Returns the
/// tables, checked, for the repack's signature phase to rewrite without opening them again.
fn refuse_unreadable_signature_tables(pack_folder: &Path) -> Result<Vec<TableFile>, String> {
    let tables = open_signature_tables(pack_folder)?;
    for file in &tables {
        let problem = match &file.table {
            Err(message) => Some(message.clone()),
            Ok(table) => {
                table.all_entries().err().map(|detail| corrupt_table_message(&file.path, detail))
            }
        };

        if let Some(message) = problem {
            return Err(format!(
                "A full repack rewrites every signature table, so it cannot run while one is unreadable. {}",
                message
            ));
        }
    }

    Ok(tables)
}

/// Where a parcel is after a full repack, for keeping its signature (see [`sweep_signatures`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Presence {
    /// A loose file: the repack packs every live loose object, so this one is unreachable or
    /// could not be packed, and its sidecar stays beside it for gc.
    Loose,
    /// In a pack, or possibly in one: a corrupt bucket, a quarantined index or an index that
    /// could not be parsed cannot rule it out, so its signature is kept.
    Packed,
    Absent,
}

fn parcel_presence(set: &PackSet, hash: &str, hash_bytes: &[u8; HASH_LEN]) -> Presence {
    let loose = file_utils::get_path_for_object_file(hash);
    match loose.map(std::fs::symlink_metadata) {
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Presence::Loose,
    }

    let packed = set.packs.iter().any(|pack| !matches!(pack.locate(hash_bytes), Located::Missing))
        || set.quarantined.iter().any(|quarantined| quarantined.contains(hash_bytes))
        || !set.unenumerable.is_empty();

    if packed { Presence::Packed } else { Presence::Absent }
}

/// Below this many objects, an import counts the ones the store already holds on the calling
/// thread: each check is a stat or two, too little to pay for spawning workers.
const HELD_PARALLEL_THRESHOLD: usize = 1024;

/// How many of `hashes` the store already holds, checked in parallel
/// ([`fanout_utils::fanout_map`]) for a large batch. An import checks every object it carries,
/// and into a store that holds few of them each check stats a loose path that is not there; for
/// a full pack of [`PACK_ROLLOVER_OBJECTS`] that was the slowest step of the import.
fn objects_already_held(hashes: &[[u8; HASH_LEN]]) -> Result<usize, String> {
    let held = |hash: &[u8; HASH_LEN]| whole_objects::is_held_whole(&sign_utils::to_hex(hash));
    let answers: Vec<Result<bool, String>> = if hashes.len() < HELD_PARALLEL_THRESHOLD {
        hashes.iter().map(held).collect()
    } else {
        fanout_utils::fanout_map(hashes, held)
    };

    answers.into_iter().try_fold(0, |count, answer| Ok(count + usize::from(answer?)))
}

/// Below this many parcels, a repack probes their presence on the calling thread: each probe is a
/// stat and a few index lookups, too little to pay for spawning workers.
const PRESENCE_PARALLEL_THRESHOLD: usize = 1024;

/// The presence of every parcel in `hashes` once a full repack's packs are final, probed in
/// parallel ([`fanout_utils::fanout_map`]): a repack of a large history probes one per signature.
fn parcel_presences(
    hashes: Vec<[u8; HASH_LEN]>,
) -> Result<HashMap<[u8; HASH_LEN], Presence>, String> {
    parcel_presences_from(hashes, PRESENCE_PARALLEL_THRESHOLD)
}

/// [`parcel_presences`], probing in parallel once there are at least `parallel_from` parcels.
fn parcel_presences_from(
    hashes: Vec<[u8; HASH_LEN]>,
    parallel_from: usize,
) -> Result<HashMap<[u8; HASH_LEN], Presence>, String> {
    let set = loaded_packs()?;
    let probe = |hash_bytes: &[u8; HASH_LEN]| {
        parcel_presence(&set, &sign_utils::to_hex(hash_bytes), hash_bytes)
    };

    let presences = if hashes.len() < parallel_from {
        hashes.iter().map(probe).collect()
    } else {
        fanout_utils::fanout_map(&hashes, probe)
    };

    Ok(hashes.into_iter().zip(presences).collect())
}

/// The signature phase of a compaction (FORK-333): move loose sidecars into signature tables of
/// at most `bound` entries, durably, and only then delete what the new tables replace. `tables`
/// is every table in `pack_folder` ([`open_signature_tables`]).
///
/// An incremental run merges every loose sidecar and every readable table below the bound into
/// new tables, leaving at most one below it. It never refuses as a whole: a sidecar that differs
/// from the signature already tabled for its parcel, or that is malformed, stays loose and is
/// named, and a table it cannot read is left alone and named. It does nothing when there is no
/// sidecar and at most one table below the bound.
///
/// A full repack (`repack`) rewrites every table instead, keeping an entry while its parcel is
/// still present anywhere in the store ([`parcel_presence`]): presence, not membership in the
/// live set, so the signature of a parcel in a damaged pack the repack skipped survives. A
/// sidecar of an absent parcel is deleted; one beside a loose parcel stays loose for gc.
///
/// Names derive from content, so a rewrite that changes nothing lands on the name of a table it
/// read: a just-published name is never deleted.
fn sweep_signatures(
    bound: usize,
    repack: bool,
    tables: Vec<TableFile>,
    stats: &mut CompactStats,
) -> Result<(), String> {
    let objects_root = file_utils::get_path_objects_root();
    let sidecars = list_signature_sidecars(&objects_root)?;

    // The tables this run consumes, the entries they and the sidecars contribute, and the tables
    // it only consults: full ones an incremental run leaves in place.
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut merged: std::collections::BTreeMap<[u8; HASH_LEN], Vec<u8>> =
        std::collections::BTreeMap::new();
    let mut consulted: Vec<(&Path, &SignatureTable<memmap2::Mmap>)> = Vec::new();

    for file in &tables {
        let table = match &file.table {
            Ok(table) => table,
            Err(message) => {
                stats.signature_tables_unreadable.push(message.clone());
                continue;
            }
        };

        if !repack && table.count() >= bound {
            consulted.push((&file.path, table));
            continue;
        }

        match table.all_entries() {
            Ok(entries) => {
                for (hash_bytes, entry) in entries {
                    // Tables are immutable and a parcel has one signature, so two tables never
                    // disagree; should one have been edited, the first in name order stands.
                    merged.entry(hash_bytes).or_insert_with(|| entry.to_vec());
                }
                inputs.push(file.path.clone());
            }
            Err(detail) => {
                stats.signature_tables_unreadable.push(corrupt_table_message(&file.path, detail))
            }
        }
    }

    if !repack && sidecars.is_empty() && inputs.len() <= 1 {
        return Ok(());
    }

    let sidecar_hashes: Vec<[u8; HASH_LEN]> = sidecars
        .iter()
        .map(|(hash, _)| hash_to_bytes(hash).expect("a listed sidecar names a hash"))
        .collect();

    // A repack keeps a signature only while its parcel is present.
    let presence = if repack {
        let mut hashes: Vec<[u8; HASH_LEN]> = merged.keys().copied().collect();
        hashes.extend(&sidecar_hashes);
        Some(parcel_presences(hashes)?)
    } else {
        None
    };
    let present = |hash_bytes: &[u8; HASH_LEN]| {
        presence.as_ref().map_or(Presence::Packed, |presence| presence[hash_bytes])
    };

    merged.retain(|hash_bytes, _| {
        let keep = present(hash_bytes) != Presence::Absent;
        if !keep {
            stats.signatures_dropped += 1;
        }
        keep
    });

    // Sidecars a new table now holds, and leftover copies of signatures already tabled.
    let mut moved: Vec<&Path> = Vec::new();
    let mut leftovers: Vec<&Path> = Vec::new();
    let mut dropped: Vec<&Path> = Vec::new();

    for ((hash, path), hash_bytes) in sidecars.iter().zip(sidecar_hashes) {
        let conflict = |reason: String| SignatureConflict {
            parcel: hash.clone(),
            sidecar_path: path.to_string_lossy().to_string(),
            reason,
        };

        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                stats.signature_conflicts.push(conflict(format!("it could not be read: {}", e)));
                continue;
            }
        };

        if let Err(error) = sign_utils::validate_raw_parcel_signature(&bytes, hash) {
            stats.signature_conflicts.push(conflict(error));
            continue;
        }

        match present(&hash_bytes) {
            Presence::Loose => continue,
            Presence::Absent => {
                dropped.push(path);
                continue;
            }
            Presence::Packed => {}
        }

        let mut tabled = merged.get(&hash_bytes).map(|entry| Ok((entry.as_slice(), None)));
        for (table_path, table) in &consulted {
            if tabled.is_some() {
                break;
            }
            tabled = match table.lookup(&hash_bytes) {
                signature_table::Lookup::Found(entry) => Some(Ok((entry, Some(*table_path)))),
                signature_table::Lookup::Missing => None,
                signature_table::Lookup::Corrupt(detail) => {
                    Some(Err(corrupt_table_message(table_path, detail)))
                }
            };
        }

        match tabled {
            Some(Ok((entry, _))) if entry == bytes.as_slice() => leftovers.push(path),
            Some(Ok((_, table_path))) => {
                stats.signature_conflicts.push(conflict(match table_path {
                    Some(table_path) => format!(
                        "it differs from the signature in table \"{}\", which stands",
                        table_path.to_string_lossy()
                    ),
                    None => {
                        "it differs from the signature already tabled for this parcel, which stands"
                            .to_string()
                    }
                }))
            }
            Some(Err(message)) => stats.signature_conflicts.push(conflict(format!(
                "it cannot be compared with the tabled signature: {}",
                message
            ))),
            None => {
                merged.insert(hash_bytes, bytes);
                moved.push(path);
            }
        }
    }

    // This run's mappings of the tables, and those of the process registry, are released before
    // anything is renamed or deleted: Windows refuses to rename over a mapped file.
    drop(consulted);
    drop(tables);
    invalidate_cache();

    let entries: Vec<([u8; HASH_LEN], Vec<u8>)> = merged.into_iter().collect();
    let published = write_signature_tables(&entries, bound, |path| {
        inputs.iter().any(|input| input == path) || table_stands(path)
    })?;
    stats.signature_tables_written += published.written;

    let remove = |path: &Path, what: &str| match crate::util::file_utils::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => {
            Err(format!("Error while removing {} \"{}\": {}", what, path.to_string_lossy(), e))
        }
    };

    // A moved signature counts once its table is durable, even if its file was already gone.
    for path in moved {
        remove(path, "signature sidecar")?;
        stats.signatures_moved += 1;
    }

    for path in leftovers {
        if remove(path, "signature sidecar")? {
            stats.signature_leftovers_removed += 1;
        }
    }

    for path in dropped {
        if remove(path, "signature sidecar")? {
            stats.signatures_dropped += 1;
        }
    }

    for path in &inputs {
        // A content-derived name means an unchanged rewrite lands on the table it read.
        if published.names.contains(path) {
            continue;
        }
        remove(path, "signature table")?;
    }

    invalidate_cache();
    Ok(())
}

/// Whether a table that reads in full stands at `path`.
fn table_stands(path: &Path) -> bool {
    open_signature_table(path, IndexCheck::Full).is_ok()
}

/// What [`write_signature_tables`] left in the pack folder.
struct PublishedTables {
    /// Every table name the entries landed on, written now or already standing.
    names: HashSet<PathBuf>,
    /// How many of them it wrote.
    written: usize,
}

/// Publish `entries` (one per parcel, sorted by hash) as signature tables of at most `bound`
/// entries each: each written and fsynced under a temp name and renamed into place, then the
/// folder fsynced once, so every table is durable before the caller deletes anything it replaces.
///
/// A name is its content, so a table that `stands` under a chunk's name already holds its bytes:
/// it is never rewritten over itself (a rename over a file another reader has mapped fails on
/// Windows).
fn write_signature_tables(
    entries: &[([u8; HASH_LEN], Vec<u8>)],
    bound: usize,
    stands: impl Fn(&Path) -> bool,
) -> Result<PublishedTables, String> {
    let pack_folder = &pack_folder();
    let mut names: HashSet<PathBuf> = HashSet::new();
    let mut written: Vec<DurablePath> = Vec::new();

    for chunk in entries.chunks(bound.max(1)) {
        let durable = DurablePath::signature_table(&signature_table::table_id(chunk));
        let final_path = durable.as_path();
        if stands(final_path) {
            names.insert(final_path.to_path_buf());
            continue;
        }
        let temp = file_utils::UnpublishedTemp::new(temp_path(
            pack_folder,
            FILE_EXTENSION_SIGNATURE_TABLE,
        ));
        file_utils::write_and_sync_file(temp.path(), &signature_table::build(chunk))?;

        // A taint already standing refuses the publish before its first rename, and the temp
        // goes. The re-check after the folder sync below covers a taint recorded since.
        if written.is_empty() {
            file_utils::refuse_if_taint_standing(&[&durable])?;
        }

        file_utils::rename(temp.path(), final_path).map_err(|e| {
            format!(
                "Error while finalizing signature table \"{}\": {}",
                final_path.to_string_lossy(),
                e
            )
        })?;
        temp.hand_off();
        names.insert(final_path.to_path_buf());
        written.push(durable);
    }

    if !written.is_empty() {
        sync_pack_folder_or_taint(pack_folder, &written)?;
    }

    invalidate_cache();
    Ok(PublishedTables { names, written: written.len() })
}

/// Publish signatures received from elsewhere, a bundle or a fetch, as signature tables of at most
/// `bound` entries, durably, instead of one loose sidecar each (FORK-333). `entries` holds one
/// entry per parcel, sorted by hash, and the caller has already settled immutability
/// ([`sign_utils::SignatureBatch`]).
///
/// # Returns
/// * `Ok(usize)`   - How many tables were written.
/// * `Err(String)` - If a table could not be written durably.
pub(crate) fn publish_signature_tables(
    entries: &[([u8; HASH_LEN], Vec<u8>)],
    bound: usize,
) -> Result<usize, String> {
    if entries.is_empty() {
        return Ok(0);
    }

    let folder = pack_folder();
    file_utils::create_folder_if_not_exists(&folder)?;

    Ok(write_signature_tables(entries, bound, table_stands)?.written)
}

/// The outcome of reading and decompressing one target's bytes for [`prepare_target`]. A loose
/// object's bytes may be corrupt (see [`PrepSlot::CorruptLoose`]); a `Reconstruct` target's
/// bytes, once this returns `Bytes`, are already store-verified (`retrieve_object_by_hash`).
enum ReadOutcome {
    Bytes(Vec<u8>, Vec<u8>),
    /// Loose only — see [`PrepSlot::CorruptLoose`].
    CorruptLoose,
    /// Loose only — see [`PrepSlot::OverCeiling`].
    OverCeiling,
}

/// Read an object being *re-deltated* (a loose object, or one whose base is dropped): its
/// decompressed bytes and its zstd blob (the full-record payload and the size guard). A loose
/// object is read from its file; a to-reconstruct object comes through the object store.
///
/// For a *sole-copy* loose object this is the one ingress its bytes take into a pack
/// (`enumerate_loose_objects` addresses it by *filename*, never by content — see the module
/// doc), so it is also the one place that content is checked against that address: a decode
/// failure or a hash mismatch is `CorruptLoose`, not an `Err` — corruption found here is
/// pre-existing damage this run did not cause, and packing it under a hash it does not hash to
/// would make it durable and outlive its last-recoverable loose form (deleted the moment its
/// corrupt packed twin lands). A *duplicated* loose object's bytes can instead enter through the
/// `Reconstruct` arm below, which serves whichever copy the exhaustive verified read finds
/// servable (possibly this same loose file, read and verified again there) — this arm's own
/// ingress checks are then bypassed in favor of that read (see `collect_targets`'s demotion).
/// A decode that would exceed the whole-object ceiling is `OverCeiling`, distinct from
/// `CorruptLoose`: this object is not corrupt, it is a legitimate object authored before the
/// ceiling existed (see [`object_utils::MAX_OBJECT_BYTES`]). For a sole-copy giant `compact`
/// leaves it loose rather than claim a decode this ingress point deliberately refuses to finish;
/// a *duplicated* over-ceiling giant is demoted the same way as a duplicated loose object and is
/// packed via the `Reconstruct` arm, whose local decode is deliberately unbounded so a
/// grandfathered giant stays readable (see `reconstruct_record`'s doc comment; only *transport*
/// decode is bounded). `Reconstruct` and `CopyRecord` are unchanged: any failure there
/// still aborts the whole compact (see `PrepSlot`'s doc comment for why that asymmetry is
/// load-bearing).
fn read_target(target: &PackTarget) -> Result<ReadOutcome, String> {
    match &target.source {
        Source::Loose(path) => {
            let compressed = std::fs::read(path)
                .map_err(|e| format!("Error while reading loose object: {}", e))?;

            let raw = match object_utils::decode_object_bounded(compressed.as_slice()) {
                Ok(raw) => raw,
                Err(object_utils::BoundedDecodeError::Malformed(_)) => {
                    return Ok(ReadOutcome::CorruptLoose);
                }
                Err(object_utils::BoundedDecodeError::OverCeiling) => {
                    return Ok(ReadOutcome::OverCeiling);
                }
            };

            if object_utils::verify_object_bytes(&sign_utils::to_hex(&target.hash), &raw).is_err() {
                return Ok(ReadOutcome::CorruptLoose);
            }

            Ok(ReadOutcome::Bytes(raw, compressed))
        }
        Source::Reconstruct { .. } => {
            let hash_hex = sign_utils::to_hex(&target.hash);
            // Wrapped with repack context (FORK-55): the exhaustive verified read this arm goes
            // through (`retrieve_object_by_hash`) can fail for a live duplicated hash with no
            // servable copy, aborting the whole compact before the destructive sweep -- name the
            // failing hash and point at the remedy rather than surfacing the read's bare error.
            let raw = file_utils::retrieve_object_by_hash(&hash_hex).map_err(|e| {
                format!(
                    "Error while repacking object {}: {} -- no verifiable copy could be found; \
                run \"forklift heal\" to check for a recoverable copy.",
                    hash_hex, e
                )
            })?;
            let compressed = zstd::encode_all(raw.as_slice(), 0)
                .map_err(|e| format!("Error while compressing a repacked object: {}", e))?;
            Ok(ReadOutcome::Bytes(raw, compressed))
        }
        Source::CopyRecord { .. } => Err("a copied record is not re-deltated".to_string()),
    }
}

/// Everything about one to-be-packed object that can be computed off the sequential write
/// path: its decompressed and zstd-compressed bytes, whether it may be delta'd, and — the
/// expensive part — its *path* delta if one wins. Path deltas are independent (each is the
/// object against the previous version of the same file, fetched from the store) and never
/// seed the sliding window, so they can be computed in parallel ahead of the writer, which
/// then only has to do the sequential window fallback and the append. Produced per batch so
/// the raw bytes held in memory are bounded (see [`prepare_batch`]).
struct Prepared {
    raw: Vec<u8>,
    compressed: Vec<u8>,
    deltable: bool,

    /// A winning path delta as `(base hash, payload)` — `None` when the object has no path
    /// base or the delta did not beat the full blob.
    path_delta: Option<([u8; HASH_LEN], Vec<u8>)>,
}

/// What [`prepare_target`] found for one target. Four states, distinct *by type* — unlike a
/// `corrupt: bool` flag on [`Prepared`], the corrupt state is unappendable: nothing downstream
/// can accidentally `append_*` empty or absent bytes under a corrupt object's hash, because
/// there is no `Prepared` to reach for in that variant at all.
#[derive(Default)]
enum PrepSlot {
    /// A `CopyRecord` — byte-copied verbatim on the sequential write path, so it needs no
    /// preparation. Also what a `Ready` slot decays to once the main loop [`std::mem::take`]s
    /// it (the post-take residue every prior slot in this run has already moved past).
    #[default]
    Copy,
    /// A target ready to pack, with its bytes and any winning path delta.
    Ready(Prepared),
    /// A loose object whose bytes did not decode as zstd, or decoded but do not hash to the
    /// address their filename claims — see `read_target`. Only produced for a *sole-copy*
    /// `Source::Loose` target; a duplicated hash whose loose copy is corrupt is demoted to
    /// `Reconstruct` instead and never reaches this variant. The main loop skips a sole-copy
    /// occurrence before ever fetching a writer or touching the delta window: never packed,
    /// never deleted, left exactly as found for `forklift heal` or a future re-fetch.
    CorruptLoose,
    /// A loose object whose decoded size would exceed [`object_utils::MAX_OBJECT_BYTES`] — a
    /// grandfathered giant authored before that ceiling existed, not corruption (see
    /// `read_target`). Only produced for a *sole-copy* `Source::Loose` target; a duplicated
    /// over-ceiling giant is demoted to `Reconstruct` and packed instead of reaching this
    /// variant. Skipped the same way `CorruptLoose` is: never packed, never deleted, left
    /// loose and fully readable via the ordinary (unbounded) read path forever.
    OverCeiling,
}

impl PrepSlot {
    /// Borrow the prepared bytes, or `None` for `Copy`/`CorruptLoose`/`OverCeiling`.
    fn as_ready(&self) -> Option<&Prepared> {
        match self {
            PrepSlot::Ready(prep) => Some(prep),
            PrepSlot::Copy | PrepSlot::CorruptLoose | PrepSlot::OverCeiling => None,
        }
    }
}

/// Prepare a batch of targets, fanning the (read + path-delta compress) across the cores. A
/// `CopyRecord` target needs no preparation (it is byte-copied on the write path), so its slot
/// is [`PrepSlot::Copy`]. Results are positionally aligned with `batch`.
fn prepare_batch(
    batch: &[PackTarget],
    path_bases: &HashMap<[u8; HASH_LEN], [u8; HASH_LEN]>,
) -> Result<Vec<PrepSlot>, String> {
    // Below this many objects the threads cost more than the reads/compressions they share.
    const PARALLEL_THRESHOLD: usize = 8;

    let to_prepare =
        batch.iter().filter(|target| !matches!(target.source, Source::CopyRecord { .. })).count();

    if to_prepare < PARALLEL_THRESHOLD {
        return batch.iter().map(|target| prepare_target(target, path_bases)).collect();
    }

    // See `fanout_utils::fanout_map` for the fan-out idiom (chunking, worker count, and the
    // storage-scope re-entry every worker needs). It never short-circuits, so the
    // first-index error a serial `.collect()` would report is recovered by collecting the
    // (order-preserved) results the same way here. A corrupt loose object is now an `Ok`
    // variant (`PrepSlot::CorruptLoose`), so only a genuine environment error still aborts the
    // fan-out early.
    fanout_utils::fanout_map(batch, |target| prepare_target(target, path_bases))
        .into_iter()
        .collect()
}

/// Read one target and compute its path delta if one wins — the body of the parallel prep.
/// A `CopyRecord` is [`PrepSlot::Copy`] (it is copied verbatim on the sequential write path); a
/// corrupt loose object is [`PrepSlot::CorruptLoose`], and an over-ceiling one is
/// [`PrepSlot::OverCeiling`] (see `read_target`). The window fallback is *not* done here: it
/// depends on the objects written just before, so it stays on the sequential path.
fn prepare_target(
    target: &PackTarget,
    path_bases: &HashMap<[u8; HASH_LEN], [u8; HASH_LEN]>,
) -> Result<PrepSlot, String> {
    if matches!(target.source, Source::CopyRecord { .. }) {
        return Ok(PrepSlot::Copy);
    }

    let (raw, compressed) = match read_target(target)? {
        ReadOutcome::Bytes(raw, compressed) => (raw, compressed),
        ReadOutcome::CorruptLoose => return Ok(PrepSlot::CorruptLoose),
        ReadOutcome::OverCeiling => return Ok(PrepSlot::OverCeiling),
    };

    // Parcels are stored full, never delta'd (the history walk reads every parcel); an
    // over-large object is not delta'd either.
    let deltable = !is_parcel(&raw) && raw.len() <= MAX_DELTA_OBJECT_SIZE;

    // Prefer the path base — the previous version of this exact file — kept only when the
    // delta beats the full blob.
    let mut path_delta = None;
    if deltable {
        if let Some(base) = path_bases.get(&target.hash) {
            // Borrow-only (the delta is computed against it): share the cached `Arc` rather than
            // copy the base blob out under the read-cache lock. The store read still takes hex
            // (the on-disk/wire address format); the map itself stays binary.
            let base_hex = sign_utils::to_hex(base);
            // A base that cannot be read verified (corrupt loose bytes, or a transient store
            // failure) must not abort the whole compact: path-delta selection is opportunistic
            // compression, never a durability promise. Leave `path_delta` unset and fall through
            // — a chain target with no winning delta packs full from its own already-verified
            // `raw`. A genuinely failing store still aborts, just via the target's own read
            // (`read_target`, above), not this base lookup.
            if let Ok(base_raw) = file_utils::retrieve_object_by_hash_shared(&base_hex) {
                let payload = delta_utils::compress_delta(&base_raw, &raw)?;

                if payload.len() < compressed.len() {
                    path_delta = Some((*base, payload));
                }
            }
        }
    }

    Ok(PrepSlot::Ready(Prepared { raw, compressed, deltable, path_delta }))
}

/// Recover what a full repack can from every loaded pack whose index fails full validation
/// (FORK-194), before the liveness walk reads anything: each such pack's data file is walked
/// record by record ([`walk_pack_records`]) and every record that decodes is stored loose through
/// the ordinary store path ([`object_utils::force_store_object_bytes`], ceilings included), named
/// by the hash of its bytes, so an object only a corrupt bucket held reads verified again. A record
/// that already reads verified is not written again.
/// Salvage writes every record that decodes, garbage included; what the walk leaves unmarked
/// waits for the loose collector.
///
/// A pack is *completely* salvaged when the walk covered its whole data body with no gap, every
/// record decoded and was stored (none refused by the object ceilings, which salvage never
/// bypasses), as many records decoded as the index header counts, and every decoded object now
/// reads verified through the uncached classified read. Every record its data file holds then has
/// a copy outside it, or is one of its sound-bucket records the drop gate probes before the pack
/// goes, so a hash outside its raw record table was never in it: the returned
/// guard registers that exoneration for [`sweep_unreadable_reason`] for as long as it lives. It
/// registers every other damaged pack as incompletely salvaged, so a corrupt-bucket error naming
/// one says that salvage could not recover it.
///
/// # Returns
/// * `Ok((complete, guard))` - The index paths of the completely salvaged packs, and the guard
///   holding every damaged pack's verdict.
/// * `Err(String)`           - A salvaged object could not be written, or the store could not be
///   consulted; nothing has been deleted.
fn salvage_damaged_packs(
    packs: &PackSet,
) -> Result<(HashSet<PathBuf>, SalvageRegistration), String> {
    let mut salvages: Vec<PackSalvage> = packs
        .packs
        .iter()
        .filter(|pack| pack.validate_full().is_err())
        .map(PackSalvage::walk)
        .collect();

    // A delta can only decode once its base is readable, and its base may be a later record of
    // its own pack or a record of another damaged pack (incremental compaction deltas a loose
    // object against a packed base): retry what is still waiting, across every damaged pack,
    // until a whole pass makes no progress.
    loop {
        let mut progress = false;
        for salvage in salvages.iter_mut() {
            progress |= salvage.decode_pending()?;
        }
        if !progress {
            break;
        }
    }

    let mut verdicts = Vec::new();
    let mut complete = HashSet::new();
    for salvage in &salvages {
        let index_path = salvage.pack.index_path();
        if salvage.is_complete()? {
            complete.insert(index_path.clone());
            verdicts.push((
                index_path,
                Salvaged::Complete(Arc::new(salvage.pack.index.raw_record_hashes())),
            ));
        } else {
            verdicts.push((index_path, Salvaged::Incomplete));
        }
    }

    Ok((complete, SalvageRegistration::register(verdicts)))
}

/// One damaged pack's salvage in progress (see [`salvage_damaged_packs`]).
struct PackSalvage<'a> {
    pack: &'a LoadedPack,
    /// Records walked whose delta base does not read yet.
    pending: Vec<&'a [u8]>,
    /// Hashes of the records decoded and stored so far.
    decoded: Vec<String>,
    /// False once anything rules complete salvage out: a gap in the walk, a record count short of
    /// the index header's, or a record that does not decode or that the ceilings refuse.
    complete: bool,
}

impl<'a> PackSalvage<'a> {
    fn walk(pack: &'a LoadedPack) -> Self {
        let data: &[u8] = &pack.data;

        // A walk that loses sync resumes only where a sound bucket says a record starts.
        let mut resync: Vec<u64> =
            pack.index.valid_bucket_records().iter().map(|record| record.offset).collect();
        resync.sort_unstable();
        resync.dedup();

        let (records, gap) = walk_pack_records(data, &resync);
        PackSalvage {
            pack,
            complete: !gap && records.len() == pack.index.count(),
            pending: records.into_iter().map(|range| &data[range]).collect(),
            decoded: Vec::new(),
        }
    }

    /// Try every pending record once; `Ok(true)` when at least one decoded.
    fn decode_pending(&mut self) -> Result<bool, String> {
        let mut progress = false;
        let mut waiting = Vec::new();

        for record in std::mem::take(&mut self.pending) {
            match decode_salvaged_record(record)? {
                SalvagedRecord::Decoded(bytes) => {
                    progress = true;
                    let hash = object_utils::hash_object_bytes(&bytes);
                    // Checked before the store so a ceiling refusal (an object this store may not
                    // take in) leaves the salvage incomplete instead of failing the run; a failed
                    // write still fails it.
                    if object_utils::validate_imported_object(&hash, &bytes).is_err() {
                        self.complete = false;
                        continue;
                    }
                    // Written unless a copy already reads verified. A presence check would skip
                    // the write whenever some unreadable copy is listed (a corrupt loose file, a
                    // bad record in another pack), leaving the object unrecovered with its bytes
                    // in hand; the forced write supersedes a corrupt loose file in one rename.
                    if !matches!(
                        file_utils::read_object_classified(&hash)?,
                        file_utils::StoreReadOutcome::Verified(_)
                    ) {
                        object_utils::force_store_object_bytes(&hash, &bytes)?;
                    }
                    self.decoded.push(hash);
                }
                SalvagedRecord::BaseUnreadable => waiting.push(record),
                SalvagedRecord::Undecodable => self.complete = false,
            }
        }

        self.pending = waiting;
        Ok(progress)
    }

    /// Whether this pack was completely salvaged, once no damaged pack makes progress.
    fn is_complete(&self) -> Result<bool, String> {
        if !self.complete || !self.pending.is_empty() {
            return Ok(false);
        }
        for hash in &self.decoded {
            if !matches!(
                file_utils::read_object_classified(hash)?,
                file_utils::StoreReadOutcome::Verified(_)
            ) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Walk a pack's data body record by record from its header, without consulting the index: a
/// record's extent is its kind byte, for a delta the base hash and the target length, and then
/// one zstd frame. Where a record does not parse (an unknown kind byte, a frame that does not
/// parse, a length past the end), the walk resumes at the next offset in `resync` (sorted) past
/// it, or stops when there is none.
///
/// # Returns
/// The byte range of every record walked, and whether any byte of the body was left uncovered.
fn walk_pack_records(data: &[u8], resync: &[u64]) -> (Vec<std::ops::Range<usize>>, bool) {
    let mut records = Vec::new();
    let mut gap = false;
    let mut at = PACK_DATA_HEADER_LEN as usize;

    while at < data.len() {
        if let Some(end) = record_end_at(data, at) {
            records.push(at..end);
            at = end;
            continue;
        }

        gap = true;
        match resync.get(resync.partition_point(|&offset| offset as usize <= at)) {
            Some(&offset) => at = offset as usize,
            None => break,
        }
    }

    (records, gap)
}

/// Where the record starting at `at` ends, if its framing parses (see [`walk_pack_records`]).
fn record_end_at(data: &[u8], at: usize) -> Option<usize> {
    let frame_start = match *data.get(at)? {
        RECORD_FULL => at + 1,
        RECORD_DELTA => {
            let body = data.get(at + 1..)?;
            if body.len() < HASH_LEN {
                return None;
            }
            let (_, read) = byte_utils::number_from_vlq_bytes(HASH_LEN, body).ok()?;
            at + 1 + HASH_LEN + read
        }
        _ => return None,
    };

    let length = zstd::zstd_safe::find_frame_compressed_size(data.get(frame_start..)?).ok()?;
    let end = frame_start.checked_add(length)?;
    (end <= data.len()).then_some(end)
}

/// What decoding one walked record gave (see [`decode_salvaged_record`]).
enum SalvagedRecord {
    /// The object's bytes, not yet hashed.
    Decoded(Vec<u8>),
    /// A delta whose base does not read yet; a later pass may find it salvaged.
    BaseUnreadable,
    /// The record does not decode: corrupt, or above the object ceilings.
    Undecodable,
}

/// Decode a record [`walk_pack_records`] found. The bytes are as untrusted as a damaged pack's
/// are, so a full record decodes under the bounded decoder and a delta under its own target
/// ceiling; a delta's base is read through the uncached classified read.
///
/// # Returns
/// * `Ok(record)`  - What decoding gave; a base with no copy that reads verified (yet) is
///   `BaseUnreadable`.
/// * `Err(String)` - The store could not be consulted for the base: never taken as the base being
///   unreadable, which would rule the pack's salvage incomplete on an unknown.
fn decode_salvaged_record(record: &[u8]) -> Result<SalvagedRecord, String> {
    let Some((&kind, body)) = record.split_first() else {
        return Ok(SalvagedRecord::Undecodable);
    };

    Ok(match kind {
        RECORD_FULL => match object_utils::decode_object_bounded(body) {
            Ok(bytes) => SalvagedRecord::Decoded(bytes),
            Err(_) => SalvagedRecord::Undecodable,
        },
        RECORD_DELTA if body.len() >= HASH_LEN => {
            let Ok((target_len, read)) = byte_utils::number_from_vlq_bytes(HASH_LEN, body) else {
                return Ok(SalvagedRecord::Undecodable);
            };
            let base =
                match file_utils::read_object_classified(&sign_utils::to_hex(&body[..HASH_LEN]))? {
                    file_utils::StoreReadOutcome::Verified(base) => base,
                    _ => return Ok(SalvagedRecord::BaseUnreadable),
                };
            match delta_utils::decompress_delta(
                &base,
                &body[HASH_LEN + read..],
                target_len as usize,
            ) {
                Ok(bytes) => SalvagedRecord::Decoded(bytes),
                Err(_) => SalvagedRecord::Undecodable,
            }
        }
        _ => SalvagedRecord::Undecodable,
    })
}

/// What [`rebuild_pack_indexes`] did.
#[derive(Debug, Default)]
pub(crate) struct IndexRebuild {
    /// Each index rebuilt, with where the index it replaced was moved aside (none when the data
    /// file had no index).
    pub rebuilt: Vec<(PathBuf, Option<PathBuf>)>,
    /// Each index of `rebuilt` whose folder could not be synced after it was put in place, with
    /// the sync's error, which says whether a taint records it.
    pub unsynced: Vec<(PathBuf, String)>,
    /// Each data file whose index could not be rebuilt, with the reason.
    pub failed: Vec<(PathBuf, String)>,
    /// Why the rebuild did not run at all: another process holds the object-store lock.
    pub skipped: Option<String>,
}

/// Rebuild, from its data file, every pack index that is missing, does not parse (and is not of
/// another format version) or fails full validation (`forklift heal`, FORK-449). A data file is
/// rebuilt only when its records walk end to end and every one decodes, and only when the
/// rebuilt layout re-derives the file's own name ([`compute_pack_id`]): the name is a hash of
/// the layout, so a match proves the index is the one the writer published. Candidates are taken
/// in rounds, so a delta whose base sits in another candidate decodes once that one is rebuilt.
///
/// A published index is written to a temp file and synced first. A damaged or unparseable index
/// it replaces is moved aside to `<name>.idx.damaged-<nanos>`, never deleted; a data file listed
/// with no index gets one only where none stands by the time it is renamed in. A failed sync of the pack folder after
/// the rename records a taint for the index, and the index is listed as unsynced. Runs under
/// [`lock_utils::StoreLock`],
/// so it never races a compaction; when another process holds the lock the rebuild is skipped and
/// says why. A lock file that cannot be opened or locked is no holder: no wait mends it, so it
/// fails the rebuild instead.
///
/// # Returns
/// * `Ok(IndexRebuild)` - What was rebuilt, what could not be and why, or why nothing ran.
/// * `Err(String)`      - The pack folder could not be listed, or the object-store lock file could
///   not be opened or locked.
pub(crate) fn rebuild_pack_indexes() -> Result<IndexRebuild, String> {
    let folder = pack_folder();
    // A listing that fails before the lock is taken is not yet a failure: a compaction rewriting
    // the folder makes it fail too, and that holder is a reason to skip. The listing under the
    // lock below decides.
    if rebuild_candidates(&folder).is_ok_and(|candidates| candidates.is_empty()) {
        return Ok(IndexRebuild::default());
    }

    let _store = match lock_utils::StoreLock::acquire() {
        Ok(lock) => lock,
        // Readable text, not a frame: heal prints it as a note.
        Err(held @ crate::error::CoreError::Refusal { .. }) => {
            return Ok(IndexRebuild { skipped: Some(held.to_string()), ..IndexRebuild::default() });
        }
        Err(crate::error::CoreError::Other(fault)) => return Err(fault),
    };

    let mut report = IndexRebuild::default();
    let mut remaining = rebuild_candidates(&folder)?;
    loop {
        let mut failed = Vec::new();
        let mut retry = Vec::new();
        let mut published = false;
        for candidate in std::mem::take(&mut remaining) {
            let data_path = candidate.data_path.clone();
            match rebuild_index(&folder, &candidate) {
                // An index put in place serves reads, so a later round may decode over it, and
                // it is never taken again, even unsynced: a second rebuild would move this sound
                // index aside as damaged.
                Ok(Published { set_aside, unsynced }) => {
                    published = true;
                    let index = data_path.with_extension(FILE_EXTENSION_PACK_INDEX);
                    if let Some(error) = unsynced {
                        report.unsynced.push((index.clone(), error));
                    }
                    report.rebuilt.push((index, set_aside));
                }
                Err(reason) => {
                    failed.push((data_path, reason));
                    retry.push(candidate);
                }
            }
        }
        if !published || failed.is_empty() {
            report.failed = failed;
            break;
        }
        remaining = retry;
    }

    Ok(report)
}

/// A data file [`rebuild_pack_indexes`] would rebuild the index of.
struct RebuildCandidate {
    data_path: PathBuf,
    /// Whether no index stood beside it when it was listed. Its rebuilt index is then published
    /// only where none stands by then ([`place_index_if_absent`]); otherwise the standing index is
    /// moved aside as damaged ([`publish_rebuilt_index`]).
    index_less: bool,
}

/// The data files whose index [`rebuild_pack_indexes`] would rebuild, in name order: those with
/// no index, an index that does not parse and is not of another version, or an index that fails
/// full validation. Only `<64 hex>.pack` names qualify, the names a writer gives.
fn rebuild_candidates(folder: &Path) -> Result<Vec<RebuildCandidate>, String> {
    let PackSet { unenumerable, damaged, stamp, .. } =
        load_packs_from_disk(folder, IndexCheck::Full)?;

    let indexed = unenumerable
        .iter()
        .filter(|pack| !pack.foreign_version)
        .map(|pack| &pack.index_path)
        .chain(damaged.iter().map(|pack| &pack.index_path))
        .map(|index| index.with_extension(FILE_EXTENSION_PACK_DATA))
        .filter(|data| data.is_file())
        .map(|data_path| RebuildCandidate { data_path, index_less: false });
    let index_less = orphan_data_files(folder, &stamp.names)
        .into_iter()
        .map(|data_path| RebuildCandidate { data_path, index_less: true });

    let mut candidates: Vec<RebuildCandidate> = indexed
        .chain(index_less)
        .filter(|candidate| is_written_pack_name(&candidate.data_path))
        .collect();
    candidates.sort_by(|a, b| a.data_path.cmp(&b.data_path));
    candidates.dedup_by(|a, b| a.data_path == b.data_path);
    Ok(candidates)
}

/// Whether a data file has the name a writer gives one: a 64-hex stem.
fn is_written_pack_name(data_path: &Path) -> bool {
    data_path.file_stem().and_then(|stem| stem.to_str()).and_then(hash_to_bytes).is_some()
}

/// A rebuilt index that [`publish_rebuilt_index`] put in place.
struct Published {
    /// Where the index it replaced was moved, if there was one.
    set_aside: Option<PathBuf>,
    /// The error of its folder sync after the rename, when that failed; it says whether a taint
    /// records the index.
    unsynced: Option<String>,
}

/// Rebuild one data file's index and publish it (see [`rebuild_pack_indexes`]): where no index
/// stood when it was listed, only if none stands by then; otherwise in place of the standing one.
///
/// # Returns
/// * `Ok(Published)` - The rebuilt index is in place.
/// * `Err(String)`   - Why this file's index was not rebuilt.
fn rebuild_index(folder: &Path, candidate: &RebuildCandidate) -> Result<Published, String> {
    let (stem, index_bytes) = decode_index_from_data(&candidate.data_path)?;
    let index = DurablePath::pack_index(&stem);

    if !candidate.index_less {
        return publish_rebuilt_index(folder, &index, &index_bytes);
    }
    match place_index_if_absent(folder, &index, &index_bytes, file_utils::rename_no_replace)? {
        IndexPlacement::Placed => {
            let synced = sync_pack_folder_again_or_taint(folder, std::slice::from_ref(&index));
            Ok(Published { set_aside: None, unsynced: synced.err() })
        }
        IndexPlacement::AlreadyPresent => {
            Err("an index for it appeared while it was rebuilt".to_string())
        }
    }
}

/// Derive a data file's index from its records, as heal's rebuild and compaction's adoption do:
/// only when its records walk end to end, every one decodes, and the rebuilt layout re-derives the
/// file's own name ([`compute_pack_id`]).
///
/// # Returns
/// * `Ok((String, Vec<u8>))` - The file's pack id and the bytes of its index.
/// * `Err(String)`           - Why no index is derived for it.
fn decode_index_from_data(data_path: &Path) -> Result<(String, Vec<u8>), String> {
    let data =
        std::fs::read(data_path).map_err(|e| format!("its data file could not be read: {}", e))?;
    if data.len() < PACK_DATA_HEADER_LEN as usize || &data[0..8] != PACK_DATA_MAGIC {
        return Err("its data file is not a pack data file".to_string());
    }
    let version = read_u32_le(&data, 8);
    if version != PACK_FORMAT_VERSION {
        return Err(format!(
            "its data file has format version {}, but this build reads only version {}",
            version, PACK_FORMAT_VERSION
        ));
    }

    let (ranges, gap) = walk_pack_records(&data, &[]);
    if gap {
        return Err("its data file is damaged: its records do not parse end to end".to_string());
    }

    let records = rebuilt_records(&data, &ranges)?;
    let stem = data_path.file_stem().and_then(|stem| stem.to_str()).unwrap_or_default();
    if compute_pack_id(&records) != stem {
        return Err(
            "its data file is damaged: the records it holds do not re-derive its name".to_string()
        );
    }

    Ok((stem.to_string(), build_index_bytes(&records)))
}

/// What [`place_index_if_absent`] found at the index's name.
#[derive(Debug, PartialEq, Eq)]
enum IndexPlacement {
    /// Nothing stood there, and the index is now in place, its folder not yet synced.
    Placed,
    /// An index already stood there, and it is kept as it is.
    AlreadyPresent,
}

/// Put a derived index at `index`, in `folder`, only where nothing stands: written and synced
/// under a temp name, then renamed in through `rename_no_replace` (production passes
/// [`file_utils::rename_no_replace`]). The caller syncs the folder. Heal's rebuild and
/// compaction's adoption both publish an index-less data file's index through here, so neither
/// replaces an index another publisher put in place meanwhile, except where `rename_no_replace`
/// falls back to a check before a plain rename; that index then lists the same records, since a
/// pack's id is derived from them. A rename that returns another error is read back as
/// [`publish_pack_pair`] reads one: when it landed, the index is `Placed`, so the caller syncs it.
fn place_index_if_absent(
    folder: &Path,
    index: &DurablePath,
    index_bytes: &[u8],
    rename_no_replace: impl Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<IndexPlacement, String> {
    let temp = file_utils::UnpublishedTemp::new(temp_path(folder, FILE_EXTENSION_PACK_INDEX));
    file_utils::write_and_sync_file(temp.path(), index_bytes)?;

    match rename_no_replace(temp.path(), index.as_path()) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok(IndexPlacement::AlreadyPresent)
        }
        Err(e) if !rename_landed(temp.path(), index.as_path()) => {
            Err(format!("its rebuilt index could not be put in place: {}", e))
        }
        _ => {
            temp.hand_off();
            invalidate_cache();
            Ok(IndexPlacement::Placed)
        }
    }
}

/// Give each index-less data file in the store's pack folder the index its records derive, the
/// way heal's rebuild does, so a publish that failed or crashed between its data and index renames
/// is completed forward. Runs under [`lock_utils::StoreLock`], from [`compact_held`]. A file that
/// does not decode or re-derive its name, or whose index cannot be put in place, is left as found
/// for `forklift heal`. No adoption error is returned to the compaction; a taint an adoption's
/// failed folder sync records refuses the compaction's later writes as any standing taint does.
fn adopt_index_less_packs(folder: &Path) {
    let Ok(entries) = std::fs::read_dir(folder) else { return };
    let mut names: Vec<OsString> = entries.flatten().map(|entry| entry.file_name()).collect();
    names.sort();

    for data_path in
        orphan_data_files(folder, &names).into_iter().filter(|data| is_written_pack_name(data))
    {
        let _ = adopt_index_less_pack(folder, &data_path);
    }
}

/// [`adopt_index_less_packs`] for one data file. A standing taint refuses it before any effect, as
/// it refuses every store write.
fn adopt_index_less_pack(folder: &Path, data_path: &Path) -> Result<(), String> {
    let (stem, index_bytes) = decode_index_from_data(data_path)?;
    let index = DurablePath::pack_index(&stem);
    file_utils::refuse_if_taint_standing(&[&index])?;

    match place_index_if_absent(folder, &index, &index_bytes, file_utils::rename_no_replace)? {
        IndexPlacement::Placed => sync_pack_folder_or_taint(folder, std::slice::from_ref(&index)),
        IndexPlacement::AlreadyPresent => Ok(()),
    }
}

/// Decode every record of a walked data file and give the sorted index records for it. A delta's
/// base is looked for in the same file first, then in the store; a base found in neither leaves
/// the file unrebuilt for this round.
fn rebuilt_records(
    data: &[u8],
    ranges: &[std::ops::Range<usize>],
) -> Result<Vec<([u8; HASH_LEN], u64, u64)>, String> {
    let mut hashes: Vec<Option<[u8; HASH_LEN]>> = vec![None; ranges.len()];
    let mut in_file: HashMap<[u8; HASH_LEN], usize> = HashMap::new();

    loop {
        let mut progress = false;
        for (at, slot) in hashes.iter_mut().enumerate() {
            if slot.is_some() {
                continue;
            }
            match decode_in_file(data, ranges, &in_file, at, 0)? {
                Some(bytes) => {
                    let hash = hash_to_bytes(&object_utils::hash_object_bytes(&bytes))
                        .ok_or_else(|| "an object hash could not be read back".to_string())?;
                    *slot = Some(hash);
                    in_file.entry(hash).or_insert(at);
                    progress = true;
                }
                None => continue,
            }
        }
        if !progress {
            break;
        }
    }

    let unresolved = hashes.iter().filter(|hash| hash.is_none()).count();
    if unresolved > 0 {
        return Err(format!(
            "{} of its delta records name a base that no readable copy holds",
            unresolved
        ));
    }

    let mut records: Vec<([u8; HASH_LEN], u64, u64)> = hashes
        .into_iter()
        .zip(ranges)
        .map(|(hash, range)| {
            (hash.expect("every record resolved"), range.start as u64, range.len() as u64)
        })
        .collect();
    records.sort_by_key(|record| record.0);
    Ok(records)
}

/// Decode the walked record at `ranges[at]`: `Ok(None)` while its delta base reads from neither
/// the decoded part of this file (`in_file`) nor the store. A record that does not decode refuses
/// the whole file.
fn decode_in_file(
    data: &[u8],
    ranges: &[std::ops::Range<usize>],
    in_file: &HashMap<[u8; HASH_LEN], usize>,
    at: usize,
    depth: u32,
) -> Result<Option<Vec<u8>>, String> {
    if depth > MAX_DELTA_CHAIN {
        return Err(
            "its data file is damaged: a delta chain in it is longer than any writer makes"
                .to_string(),
        );
    }
    let undecodable = || "its data file is damaged: a record in it does not decode".to_string();
    let Some((&kind, body)) = data[ranges[at].clone()].split_first() else {
        return Err(undecodable());
    };

    match kind {
        RECORD_FULL => {
            object_utils::decode_object_bounded(body).map(Some).map_err(|_| undecodable())
        }
        RECORD_DELTA if body.len() >= HASH_LEN => {
            let (target_len, read) =
                byte_utils::number_from_vlq_bytes(HASH_LEN, body).map_err(|_| undecodable())?;
            let base_hash: [u8; HASH_LEN] =
                body[..HASH_LEN].try_into().expect("the length was checked");
            let base = match in_file.get(&base_hash) {
                Some(&base_at) => decode_in_file(data, ranges, in_file, base_at, depth + 1)?,
                None => {
                    match file_utils::read_object_classified(&sign_utils::to_hex(&base_hash))? {
                        file_utils::StoreReadOutcome::Verified(base) => Some(base),
                        _ => None,
                    }
                }
            };
            let Some(base) = base else {
                return Ok(None);
            };
            delta_utils::decompress_delta(&base, &body[HASH_LEN + read..], target_len as usize)
                .map(Some)
                .map_err(|_| undecodable())
        }
        _ => Err(undecodable()),
    }
}

/// Publish a rebuilt index at `index`, in `folder`: written and synced under a temp name, the
/// index it replaces moved aside, then renamed in, unless an index appeared meanwhile, and the
/// folder synced through the taint funnel, so a failed sync records `index`. Its sync skips the
/// standing-taint re-check: heal rebuilds while the taint it is resolving stands, and an index
/// put in place unsynced earlier in the same rebuild records one, so the re-check would refuse
/// every publish after it.
fn publish_rebuilt_index(
    folder: &Path,
    index: &DurablePath,
    index_bytes: &[u8],
) -> Result<Published, String> {
    let index_path = index.as_path();
    let temp = temp_path(folder, FILE_EXTENSION_PACK_INDEX);
    file_utils::write_and_sync_file(&temp, index_bytes).inspect_err(|_| {
        let _ = file_utils::remove_file(&temp);
    })?;

    // Any mapping of the old index goes before it is moved.
    invalidate_cache();
    let set_aside = match std::fs::symlink_metadata(index_path) {
        Ok(_) => Some(set_index_aside(index_path).inspect_err(|_| {
            let _ = file_utils::remove_file(&temp);
        })?),
        Err(_) => None,
    };
    // Where the replaced index now lies, for an error that leaves it there.
    let kept_at = |aside: &Option<PathBuf>| match aside {
        Some(aside) => {
            format!("; the index it replaces is kept at \"{}\"", aside.to_string_lossy())
        }
        None => String::new(),
    };
    if std::fs::symlink_metadata(index_path).is_ok() {
        // The index that appeared is newer than the one set aside, so it stays.
        let _ = file_utils::remove_file(&temp);
        return Err(format!(
            "an index for it appeared while it was rebuilt{}",
            kept_at(&set_aside)
        ));
    }

    if let Err(e) = file_utils::rename(&temp, index_path) {
        let _ = file_utils::remove_file(&temp);
        // Put the replaced index back, so the folder is no worse than before; a failure to do so
        // is reported by where it still lies.
        let restored = match &set_aside {
            // An index that appeared meanwhile is newer than the one set aside, so it stays.
            Some(aside) => {
                std::fs::symlink_metadata(index_path).is_err()
                    && file_utils::rename(aside, index_path).is_ok()
            }
            None => true,
        };
        let kept = if restored { String::new() } else { kept_at(&set_aside) };
        return Err(format!("its rebuilt index could not be put in place: {}{}", e, kept));
    }
    let synced = sync_pack_folder_again_or_taint(folder, std::slice::from_ref(index));
    invalidate_cache();
    Ok(Published { set_aside, unsynced: synced.err() })
}

/// Move a replaced index aside to `<name>.damaged-<nanos>`, keeping it for inspection.
fn set_index_aside(index_path: &Path) -> Result<PathBuf, String> {
    let stamp = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let name = format!(
        "{}.damaged-{}",
        index_path.file_name().unwrap_or_default().to_string_lossy(),
        stamp
    );
    let target = index_path.with_file_name(name);
    file_utils::rename(index_path, &target).map_err(|e| {
        format!(
            "the index it replaces could not be moved aside to \"{}\": {}",
            target.to_string_lossy(),
            e
        )
    })?;
    Ok(target)
}

/// The result of [`collect_targets`]: what to pack, what a repack supersedes, and the packs a
/// `Source::CopyRecord` among `targets` borrows its bytes from.
struct CollectedTargets {
    /// The objects to pack (loose files and/or existing packed records).
    targets: Vec<PackTarget>,
    /// Old pack files a repack supersedes (empty for an incremental `compact`).
    old_packs: Vec<PathBuf>,
    /// The existing packs, kept mapped for the run so every `Source::CopyRecord { pack_index,
    /// .. }` in `targets` can borrow its record straight from `source_packs.packs[pack_index]`'s
    /// mmap (empty for an incremental `compact`, which has no `CopyRecord` targets).
    source_packs: Arc<PackSet>,
    /// The damaged packs scheduled for deletion (see [`CompactStats::damaged_packs_dropped`]).
    damaged_packs_dropped: Vec<String>,
    /// The damaged packs kept (see [`CompactStats::damaged_packs_kept`]).
    damaged_packs_kept: Vec<KeptDamagedPack>,
    /// The damaged packs left alone unsalvaged (see [`CompactStats::damaged_packs_skipped`]).
    damaged_packs_skipped: Vec<String>,
    /// Every damaged pack's salvage verdict, registered for the rest of the reading phase:
    /// `compact` holds it while it reads targets and drops it before anything is deleted.
    salvage_registration: Option<SalvageRegistration>,
}

/// The objects to pack and the old pack files a repack supersedes.
///
/// Incremental: every loose object, no old packs touched. Repack: the live set only — live
/// loose objects, plus live objects in existing packs, and every existing pack file to be
/// deleted once the live set is safely re-packed. A live packed record is **copied verbatim**
/// when its delta base also survives (the fast path); the rare object whose base is being
/// dropped, or stands on one rebuilt here (see [`encode_dependents_of_encoded`]), is
/// reconstructed and re-deltated instead. A duplicated live hash rides the same
/// verbatim path only when every copy is byte-identical — a duplicate whose copies differ is
/// demoted to the reconstruct path instead, so survival is decided by which bytes actually
/// verify, not by which copy was enumerated first. Unreachable objects are simply not
/// carried over, so packed garbage is dropped; unreachable *loose* objects are left for the
/// grace-period collector.
///
/// `redelta` (densification, only meaningful when `all` is set) makes every live packed
/// object a `Source::Reconstruct` unconditionally — the same path already used for the rare
/// dropped-base case — instead of `Source::CopyRecord`, so nothing is copied verbatim: the
/// whole live set is re-read and re-offered to path-base/window delta selection (which now
/// credits directories with a path base too, not just files — see `compute_path_bases`).
///
/// A `Reconstruct` target's `size` (the largest-first sort key `compact` uses for whichever
/// targets end up with no path base — see there for the rest of the ordering) comes from the
/// record header when the record is a delta — its raw target length, read straight from the
/// delta's own cleartext VLQ field, the same real-content-size proxy a loose object's file size
/// already stands in for — rather than the delta's own (small, previously packed) on-disk
/// length: an import-produced store is mostly deltas, so using their on-disk length here would
/// sort (and so window-batch) objects by how well they happened to already compress, not by how
/// big they are, which is close to meaningless for grouping similar-sized objects together.
///
/// A repack's live set excludes `evicted` (what an eviction deletes, empty otherwise): an evicted
/// object is dropped like garbage, and a delta against one is reconstructed like any delta whose
/// base is dropped. Of `applied` (every applied redaction), a repack's live set does not mark those no
/// deletion census root names ([`redaction_deleter::unheld`]), and an incremental compaction
/// leaves their loose copies unpacked, for a collection to delete. `kept` is added to a repack's
/// live set (see [`repack_evicting`] and [`repack_redacting`]).
fn collect_targets(
    all: bool,
    redelta: bool,
    salvage: bool,
    evicted: &HashSet<String>,
    kept: &HashSet<String>,
    applied: &HashSet<String>,
) -> Result<CollectedTargets, String> {
    if !all {
        // An applied redaction's loose object stays loose, where a collection can delete it.
        let applied: HashSet<[u8; HASH_LEN]> =
            applied.iter().filter_map(|hash| hash_to_bytes(hash)).collect();

        return Ok(CollectedTargets {
            targets: enumerate_loose_objects()?
                .into_iter()
                .filter(|target| !applied.contains(&target.hash))
                .collect(),
            old_packs: Vec::new(),
            source_packs: Arc::new(PackSet::empty()),
            damaged_packs_dropped: Vec::new(),
            damaged_packs_kept: Vec::new(),
            damaged_packs_skipped: Vec::new(),
            salvage_registration: None,
        });
    }

    // Salvage runs before the liveness walk, so a tree only a corrupt bucket held is read from
    // its salvaged copy, and a completely salvaged pack stops counting as a pack that might hold
    // a hash its record table does not name. The registration outlives this function: `compact`
    // holds it while it reads the targets, and ends it before anything is deleted.
    let packs = loaded_packs()?;
    let (completely_salvaged, salvage_registration) = if salvage {
        let (complete, registration) = salvage_damaged_packs(&packs)?;
        (complete, Some(registration))
    } else {
        (HashSet::new(), None)
    };

    // After salvage, so a tree only a damaged pack held is read from its salvaged copy here too.
    let excluded = redaction_deleter::unheld(applied)?;
    let mut live = crate::util::gc_utils::collect_live_set_excluding(&excluded)?;
    live.retain(|hash| !evicted.contains(hash));
    live.extend(kept.iter().cloned());
    let mut targets = Vec::new();
    // Hash -> index of its already-pushed target in `targets` (FORK-55): a later duplicate of a
    // live hash resolves against the target already selected instead of being skipped outright,
    // so survival is decided by whether the bytes are servable, not by enumeration order.
    let mut seen: HashMap<[u8; HASH_LEN], usize> = HashMap::new();
    // (target index, base hash) of every delta selected for a verbatim copy — see the pass after
    // the loop below.
    let mut copied_deltas: Vec<(usize, [u8; HASH_LEN])> = Vec::new();

    // Live loose objects (read from and deleted with their files). Loose-loose duplicates are
    // impossible -- one fan-out path per hash -- so no collision handling is needed here.
    for target in enumerate_loose_objects()? {
        if live.contains(&sign_utils::to_hex(&target.hash)) {
            seen.insert(target.hash, targets.len());
            targets.push(target);
        }
    }

    // Live objects in existing packs. Copy each record verbatim when its base survives; the old
    // packs are removed at the end, which is what drops the garbage that is not carried over. The
    // mapped packs are returned to the caller and held for the whole run, so a `CopyRecord` reads
    // its bytes as a zero-copy slice out of the mmap (addressed by `pack_index`), never a fresh
    // per-record file read.
    //
    // Each pack's index is validated in full before any record is copied out of it. A damaged
    // one is never copied from: its live records are read through the verified read instead,
    // and it is deleted only when every live object it might hold is accounted for (see
    // `collect_damaged_pack`).
    let mut old_packs = Vec::new();
    let mut damaged_packs_dropped = Vec::new();
    let mut damaged_packs_kept = Vec::new();
    let mut damaged_packs_skipped = Vec::new();

    for (pack_index, pack) in packs.packs.iter().enumerate() {
        let records = match pack.records() {
            Ok(records) => records,
            Err(error) if !salvage => {
                damaged_packs_skipped.push(error);
                continue;
            }
            Err(error) => {
                let complete = completely_salvaged.contains(&pack.index_path());
                let unaccounted =
                    collect_damaged_pack(pack, complete, &live, &mut targets, &mut seen)?;
                let index_path = pack.index_path().to_string_lossy().into_owned();
                if unaccounted.is_empty() {
                    old_packs.push(pack.data_path.clone());
                    old_packs.push(pack.index_path());
                    damaged_packs_dropped.push(index_path);
                } else {
                    damaged_packs_kept.push(KeptDamagedPack { index_path, error, unaccounted });
                }
                continue;
            }
        };

        old_packs.push(pack.data_path.clone());
        old_packs.push(pack.index_path());

        for record in records.iter() {
            let mut hash = [0u8; HASH_LEN];
            hash.copy_from_slice(record.hash);

            if !live.contains(&sign_utils::to_hex(&hash)) {
                continue;
            }

            let (offset, length) = (record.offset, record.length);

            // A duplicate of a hash a previous pack (or the loose enumeration above) already
            // selected (FORK-55). The first-enumerated copy no longer wins unconditionally --
            // resolve against the target already selected instead of skipping this one outright,
            // so which copy survives is decided by whether the bytes are servable, never by
            // enumeration order.
            if let Some(&existing_index) = seen.get(&hash) {
                match &targets[existing_index].source {
                    // Already demoted (by an earlier duplicate, a dropped base, or `redelta`):
                    // it already reads through the exhaustive verified read, so a further
                    // duplicate needs no further action.
                    Source::Reconstruct { .. } => {}
                    // A live loose copy was selected first. Demote it in place to `Reconstruct`
                    // so its bytes are proven by the verified read rather than assumed, carrying
                    // its loose file forward as `loose_source` so it still rides the ordinary
                    // durable-before-destructive sweep once packed (`compact`'s `loose_path`
                    // match).
                    Source::Loose(path) => {
                        let loose_source = Some(path.clone());
                        targets[existing_index].source = Source::Reconstruct { loose_source };
                    }
                    // A verbatim copy from an earlier pack was selected first. Byte-identical
                    // records are interchangeable (W6): keep the existing `CopyRecord` fast path
                    // only when this record matches it exactly; any difference means neither
                    // copy is trusted over the other, so demote to the verified read.
                    Source::CopyRecord {
                        pack_index: existing_pack_index,
                        offset: existing_offset,
                        len: existing_len,
                        ..
                    } => {
                        let existing_record = packs.packs[*existing_pack_index]
                            .slice(*existing_offset, *existing_len)?;
                        let candidate_record = pack.slice(offset, length)?;
                        if existing_record != candidate_record {
                            targets[existing_index].source =
                                Source::Reconstruct { loose_source: None };
                        }
                    }
                }
                continue;
            }

            // The record header (kind + base hash + a delta's raw target length) is read
            // straight from the pack's mmap, not a fresh file read — needed unconditionally now
            // (not skipped under `redelta` the way it used to be): a delta's *on-disk* length is
            // its payload size, which for a well-delta'd store is small and essentially
            // unrelated to the object's real size, so using it as the largest-first sort key
            // (below) would pair objects by how well they happened to already compress, not by
            // how big they are — scrambling the very order the size-window fallback depends on.
            let header = read_record_header(pack, offset, length)?;

            // A delta whose base is not itself live cannot be copied (the base is being
            // dropped); reconstruct and re-delta it. Everything else is copied as-is — unless
            // `redelta` asked for every live object to be a recompression candidate, in which
            // case always reconstruct.
            let base_dropped = header.is_delta
                && header.base.is_some_and(|b| !live.contains(&sign_utils::to_hex(&b)));
            let source = if redelta || base_dropped {
                Source::Reconstruct { loose_source: None }
            } else {
                Source::CopyRecord { pack_index, offset, len: length, is_delta: header.is_delta }
            };

            // A delta's raw target length is free (it is stored in cleartext right after the
            // base hash — see `read_record_header`); a full record has no such field without
            // decompressing it, so its on-disk (compressed) length is the best cheap proxy —
            // the same one a loose object's file size already stands in for.
            let size = header.raw_len.unwrap_or(length);

            if let (Source::CopyRecord { is_delta: true, .. }, Some(base)) = (&source, header.base)
            {
                copied_deltas.push((targets.len(), base));
            }

            seen.insert(hash, targets.len());
            targets.push(PackTarget { hash, size, source });
        }
    }

    encode_dependents_of_encoded(&mut targets, copied_deltas);

    Ok(CollectedTargets {
        targets,
        old_packs,
        source_packs: packs,
        damaged_packs_dropped,
        damaged_packs_kept,
        damaged_packs_skipped,
        salvage_registration,
    })
}

/// Encode anew every copied delta that stands on an object this repack rebuilds, directly or through
/// other copied deltas. Copied, it could decode against other bytes than it was made from (its base
/// may have had a corrupt copy), or close a circle with the base's new delta.
///
/// One on a loose object is still copied, so a corrupt loose file is skipped and not fatal. No
/// circle follows: [`true_depth`] gives no depth for a chain that reaches an undecided object.
///
/// `copied_deltas` holds each copied delta's index in `targets` and its base.
fn encode_dependents_of_encoded(
    targets: &mut [PackTarget],
    copied_deltas: Vec<(usize, [u8; HASH_LEN])>,
) {
    let mut encoded: Vec<[u8; HASH_LEN]> = targets
        .iter()
        .filter(|target| matches!(target.source, Source::Reconstruct { .. }))
        .map(|target| target.hash)
        .collect();
    if encoded.is_empty() {
        return;
    }

    let mut dependents: HashMap<[u8; HASH_LEN], Vec<usize>> = HashMap::new();
    for (index, base) in copied_deltas {
        dependents.entry(base).or_default().push(index);
    }

    while let Some(base) = encoded.pop() {
        for index in dependents.remove(&base).unwrap_or_default() {
            let target = &mut targets[index];
            if matches!(target.source, Source::CopyRecord { .. }) {
                target.source = Source::Reconstruct { loose_source: None };
                encoded.push(target.hash);
            }
        }
    }
}

/// Fail when a delta chain in the packs just written does not end within what a read follows, as
/// one that runs in a circle does not. Called while every original is still in place; the new packs
/// are removed again, so a failed compaction leaves the store as it was.
///
/// Stricter than a read, which tries every copy: only the first pack holding an object is followed.
/// Reads the header of every record in the new packs, so a full repack pays for the whole store.
///
/// `existing` is the packs the run started with, and `old_packs` the files it is about to delete.
fn refuse_endless_chains(
    new_pack_files: &HashSet<PathBuf>,
    old_packs: &[PathBuf],
    existing: &PackSet,
) -> Result<(), String> {
    invalidate_cache();
    let result = (|| {
        let after = loaded_packs()?;
        let loaded: HashSet<PathBuf> = after
            .packs
            .iter()
            .flat_map(|pack| [pack.data_path.clone(), pack.index_path()])
            .collect();
        if let Some(missing) = new_pack_files.iter().find(|file| !loaded.contains(*file)) {
            return Err(format!("The new pack file {} cannot be read back.", missing.display()));
        }

        let old: HashSet<&PathBuf> =
            old_packs.iter().filter(|path| !new_pack_files.contains(*path)).collect();
        let surviving: Vec<&LoadedPack> =
            after.packs.iter().filter(|pack| !old.contains(&pack.data_path)).collect();

        let none = HashSet::new();
        let mut known = HashMap::new();
        for pack in surviving.iter().filter(|pack| new_pack_files.contains(&pack.data_path)) {
            for record in pack.records()?.iter() {
                let mut hash = [0u8; HASH_LEN];
                hash.copy_from_slice(record.hash);
                let depth = true_depth(hash, &mut known, &surviving, &none, &none)?;
                if depth.is_none_or(|depth| depth > MAX_RECONSTRUCT_DEPTH) {
                    return Err(format!(
                        "Object {} would stand on more deltas than a read follows.",
                        sign_utils::to_hex(&hash)
                    ));
                }
            }
        }
        Ok(())
    })();
    invalidate_cache();

    result.map_err(|error| {
        // Data files first: data left alone is indexed by the next run, while an index left alone
        // serves no read but stops the commands that scan every pack.
        let (data, indexes): (Vec<&PathBuf>, Vec<&PathBuf>) =
            new_pack_files.iter().partition(|file| file.extension().is_some_and(|e| e == "pack"));
        for file in data.into_iter().chain(indexes) {
            let existed =
                existing.packs.iter().any(|p| p.data_path == *file || p.index_path() == *file);
            if !existed {
                let _ = file_utils::remove_file(file);
            }
        }
        format!("{} The compaction was stopped and removed nothing.", error)
    })
}

/// A full repack's handling of one damaged pack (FORK-194), after salvage: make each live object
/// its sound buckets serve a target, and decide whether the pack may be deleted. Returns the live
/// hashes the pack might hold that no other copy serves verified, sorted; the pack may be deleted
/// only when there are none.
///
/// Each live record of a sound bucket is first read through the verified read. One that reads
/// becomes a `Source::Reconstruct` target, never a verbatim copy, since the pack is not trusted
/// whole. One that does not is no target at all and keeps the pack: a target that cannot be read
/// would fail the whole run, and a healthy pack's verbatim delta against it would be demoted and
/// fail with it, where leaving it alone keeps every copy as it is. The probe runs before the
/// duplicate check, so a copy selected earlier is never demoted on behalf of a failed read.
///
/// Then the drop gate: every live hash the pack locates in a corrupt bucket must either read
/// verified through the uncached classified read, or the pack must have been completely salvaged
/// (`complete`) and its raw record table not name the hash. The liveness walk passing is not
/// enough, since it never reads a blob or a chunk.
fn collect_damaged_pack(
    pack: &LoadedPack,
    complete: bool,
    live: &HashSet<String>,
    targets: &mut Vec<PackTarget>,
    seen: &mut HashMap<[u8; HASH_LEN], usize>,
) -> Result<Vec<String>, String> {
    use crate::util::file_utils::StoreReadOutcome;

    let mut unaccounted = Vec::new();

    for record in pack.index.valid_bucket_records() {
        let mut hash = [0u8; HASH_LEN];
        hash.copy_from_slice(record.hash);
        let hex = sign_utils::to_hex(&hash);

        if !live.contains(&hex) {
            continue;
        }

        if !matches!(file_utils::read_object_classified(&hex)?, StoreReadOutcome::Verified(_)) {
            unaccounted.push(hex);
            continue;
        }

        // The selected copy is unproven and the verified read above may have been served by this
        // pack, which is about to go: reconstruct from a verified read rather than trust it.
        if let Some(&existing_index) = seen.get(&hash) {
            let loose_source = match &targets[existing_index].source {
                Source::Reconstruct { .. } => continue,
                Source::Loose(path) => Some(path.clone()),
                Source::CopyRecord { .. } => None,
            };
            targets[existing_index].source = Source::Reconstruct { loose_source };
            continue;
        }

        // The size is only a sort key; a header that does not parse falls back to the on-disk
        // length rather than failing a record that has just read verified.
        let size = read_record_header(pack, record.offset, record.length)
            .ok()
            .and_then(|header| header.raw_len)
            .unwrap_or(record.length);

        seen.insert(hash, targets.len());
        targets.push(PackTarget { hash, size, source: Source::Reconstruct { loose_source: None } });
    }

    let raw_table = complete.then(|| pack.index.raw_record_hashes());
    for hex in live {
        let Some(hash) = hash_to_bytes(hex) else {
            continue;
        };
        if !matches!(pack.locate(&hash), Located::CorruptBucket(_)) {
            continue;
        }
        if raw_table.as_ref().is_some_and(|raw_table| !raw_table.contains(&hash)) {
            continue;
        }
        if !matches!(file_utils::read_object_classified(hex)?, StoreReadOutcome::Verified(_)) {
            unaccounted.push(hex.clone());
        }
    }

    unaccounted.sort();
    Ok(unaccounted)
}

/// A record's kind and, for a delta, its base hash and the raw (decompressed) length of the
/// object it encodes — see [`read_record_header`].
#[derive(Debug)]
struct RecordHeader {
    is_delta: bool,
    base: Option<[u8; HASH_LEN]>,
    /// A delta's raw target length, read straight from its own cleartext VLQ field — no
    /// decompression needed. `None` for a full record: its raw length is not cheaply knowable
    /// without decompressing the zstd blob, so a caller wanting a sort-key proxy for one falls
    /// back to its on-disk (compressed) length instead (see `collect_targets`).
    raw_len: Option<u64>,
}

/// Read a record's kind and (for a delta) its base hash and raw target length, without
/// reconstructing it — just the leading kind byte, the 32-byte base that follows a delta, and
/// the VLQ length after that (`base hash (32) || target length (VLQ) || zstd delta`, the layout
/// `PackWriter::append_delta` writes).
fn read_record_header(pack: &LoadedPack, offset: u64, len: u64) -> Result<RecordHeader, String> {
    let kind = pack.slice(offset, 1)?[0];
    if kind != RECORD_DELTA {
        return Ok(RecordHeader { is_delta: false, base: None, raw_len: None });
    }

    // The whole record, bounded by its own on-disk length (from the index) — safe to hand to
    // the VLQ decoder as-is: it stops at the first byte whose high bit is clear, never reading
    // past what is passed in.
    let record = pack.slice(offset, len)?;

    // `record`'s length is the index's declared record length, not a promise it actually holds a
    // base hash: a native writer never emits a delta shorter than this, but a locally loaded pack
    // is only checked for index-level consistency (`index_format` — offsets/lengths in bounds, and
    // under full validation exactly covering the data file, no per-record shape check), not for
    // whether *this* record's declared length is enough for what the kind byte says it is. A transport-imported pack
    // is separately re-verified against every hash it claims to hold, but a pack read straight off
    // local disk is not. Bounds-check before indexing, so on-disk corruption fails this compact
    // cleanly instead of panicking on a slice out of range (the fuzz suite's posture: reject, never
    // panic, on any malformed input).
    if record.len() < 1 + HASH_LEN {
        return Err(format!(
            "Pack \"{}\" delta record at offset {} is truncated (no base hash).",
            pack.data_path.to_string_lossy(),
            offset
        ));
    }

    let mut base = [0u8; HASH_LEN];
    base.copy_from_slice(&record[1..1 + HASH_LEN]);

    // `number_from_vlq_bytes` is itself bounds-safe on truncated input (it stops at `content.len()`
    // and errors rather than indexing past it — see its own doc comment), so a delta record long
    // enough for its base hash but truncated mid-VLQ fails cleanly here too, without a further
    // explicit length check.
    let (raw_len, _) = byte_utils::number_from_vlq_bytes(1 + HASH_LEN, record)?;

    Ok(RecordHeader { is_delta: true, base: Some(base), raw_len: Some(raw_len) })
}

/// The first pack (if any) among `packs` that holds `hash`, with its record's `(offset, length)`
/// — the same "which pack, if any" search `retrieve_from_packs`/`is_in_packs` do, factored out
/// for the depth ledger below, which needs the pack itself (to read the record's header) rather
/// than its resolved bytes. A pack whose bucket for `hash` is corrupt is skipped, as a miss.
fn locate_in_packs<'a>(
    hash: &[u8; HASH_LEN],
    packs: &[&'a LoadedPack],
) -> Option<(&'a LoadedPack, u64, u64)> {
    packs
        .iter()
        .find_map(|pack| pack.locate(hash).found().map(|(offset, length)| (*pack, offset, length)))
}

/// How many deltas a read of `hash` follows: 0 for a full record or a loose file, one more than its
/// base's for a delta. Read from record headers and memoized in `known`, which wins over the packs.
/// Iterative, since a chain can be as long as `MAX_RECONSTRUCT_DEPTH`; a longer one is an error.
///
/// `None` when the chain reaches an object of `undecided` that `known` does not hold: this run
/// stores that one anew, so its old record says nothing about the depth it will have, and a delta
/// standing on it could close a circle. `None` too when it reaches one of `unsettled`, known or not:
/// more than one record of it may stay, and a read may follow another than this run wrote.
fn true_depth(
    hash: [u8; HASH_LEN],
    known: &mut HashMap<[u8; HASH_LEN], u32>,
    packs: &[&LoadedPack],
    undecided: &HashSet<[u8; HASH_LEN]>,
    unsettled: &HashSet<[u8; HASH_LEN]>,
) -> Result<Option<u32>, String> {
    // Every hop from `hash` down to (but not including) whichever node ends the walk below.
    let mut chain: Vec<[u8; HASH_LEN]> = Vec::new();
    let mut current = hash;

    let terminal_depth = loop {
        if unsettled.contains(&current) {
            return Ok(None);
        }
        if let Some(&depth) = known.get(&current) {
            break depth;
        }
        if undecided.contains(&current) {
            return Ok(None);
        }

        let Some((pack, offset, length)) = locate_in_packs(&current, packs) else {
            break 0; // Not packed at all: a loose file, always stored full.
        };

        let header = read_record_header(pack, offset, length)?;

        if !header.is_delta {
            break 0;
        }

        if chain.len() as u32 >= MAX_RECONSTRUCT_DEPTH {
            return Err(format!(
                "Object {} exceeds the reconstruction depth limit while computing its true depth (corrupt pack?).",
                sign_utils::to_hex(&current)
            ));
        }

        chain.push(current);
        current = header.base.expect("a delta record's header always carries a base");
    };

    // Unwind: `current` (whatever ended the walk) has `terminal_depth`; each hop in `chain`,
    // walked oldest-to-newest in reverse (i.e. newest-recorded-first), is one level deeper than
    // the one after it. Memoizing every hop, not just `hash`, makes a later query for any of
    // them (a common case: the same base shared by several dependents) O(1).
    let mut depth = terminal_depth;
    known.insert(current, depth);
    for h in chain.into_iter().rev() {
        depth += 1;
        known.insert(h, depth);
    }

    Ok(Some(*known.get(&hash).expect("hash was just inserted, if it was not already known")))
}

/// How many bits a Bloom filter probes per key (tuned with ~10 bits/element for ~1% false
/// positives — see [`Bloom`]).
const BLOOM_PROBES: usize = 7;

/// A Bloom filter for the path-base walk's "seen" sets, so their memory is bounded by a chosen
/// bit budget instead of growing to one entry per reachable object (which at kernel scale runs
/// to hundreds of MB). A false positive only makes the walk *skip* an object — it then gets no
/// path base and falls back to the size window: a smaller delta, never a wrong object, because
/// the content-address check is the real safety net. There are no false negatives.
struct Bloom {
    bits: Vec<u64>,
    /// The bit count minus one (the count is a power of two), for masking a probe into range.
    mask: usize,
}

impl Bloom {
    /// A filter sized for roughly `expected` elements at about a 1% false-positive rate (~10
    /// bits per element), with a floor so a tiny repo still gets a usable filter.
    fn new(expected: usize) -> Bloom {
        let want_bits = expected.max(4096).saturating_mul(10).next_power_of_two();
        let words = (want_bits / 64).max(1);
        Bloom { bits: vec![0u64; words], mask: words * 64 - 1 }
    }

    /// Two independent 64-bit hashes of a key (FNV-1a variants), for double hashing.
    fn hashes(key: &[u8]) -> (u64, u64) {
        let mut h1: u64 = 0xcbf29ce484222325;
        let mut h2: u64 = 0x100000001b3;
        for &byte in key {
            h1 = (h1 ^ byte as u64).wrapping_mul(0x100000001b3);
            h2 = (h2 ^ byte as u64).wrapping_mul(0xcbf29ce484222325);
        }
        (h1, h2 | 1)
    }

    fn contains(&self, key: &[u8]) -> bool {
        let (h1, h2) = Self::hashes(key);
        (0..BLOOM_PROBES).all(|i| {
            let position = h1.wrapping_add((i as u64).wrapping_mul(h2)) as usize & self.mask;
            self.bits[position >> 6] & (1u64 << (position & 63)) != 0
        })
    }

    fn insert(&mut self, key: &[u8]) {
        let (h1, h2) = Self::hashes(key);
        for i in 0..BLOOM_PROBES {
            let position = h1.wrapping_add((i as u64).wrapping_mul(h2)) as usize & self.mask;
            self.bits[position >> 6] |= 1u64 << (position & 63);
        }
    }
}

/// Path-aware base selection (phase 2b): for every reachable blob *and tree*, the previous
/// version at the *same path* as its delta base — the ideal base git's name-sorted packer
/// picks, which the size heuristic can only approximate. A directory changes one entry per
/// commit and so deltas against its own previous version just as well as a file does — the
/// same locality `import_git`'s pack-direct pipeline already exploits on the way in (its
/// `latest_tree_at_path`) — so a `compact --redelta` recomputing bases from scratch must credit
/// trees too, or every one of them (typically a third or more of a repo's objects) falls back
/// to the size window on every redelta, not just the rare object whose base was dropped as
/// garbage. Returns `hash → base hash` for both kinds in one map, both as raw 32-byte Blake3
/// digests (not hex) — this map is purely an in-memory intermediate consulted once per object
/// during packing, never serialized, so a fixed `[u8; HASH_LEN]` key avoids a 64-byte hex
/// `String` (allocation + `Eq`/`Hash` over 64 bytes) per entry in favour of a stack-sized array
/// — a real win at the object counts this map is sized for (one entry per reachable blob or
/// tree). An object with no entry (a parcel, a first version at its path, or an unreachable
/// object) has no path base and falls back to the size window.
///
/// This walks the reachable DAG — all parcels and their trees, but never blob *content* —
/// mirroring the bundle traversal (`bundle_utils`), and bounds each chain to `MAX_DELTA_CHAIN`
/// so reconstruction recursion stays bounded. Every "seen" set is a Bloom filter, so the walk's
/// memory is bounded (a bit budget) rather than one entry per object — what keeps it viable at
/// kernel scale (see [`Bloom`]).
///
/// No object of `never_bases` is ever offered as a base. One that is evicted or redacted will be
/// deleted, so a kept object encoded against it would no longer decode; one that a staying pack
/// holds too may be read from that pack's record. Such an object is not recorded at its path at
/// all, so the next version there takes the previous kept version as its base instead; a tree among
/// them is still descended, since a kept object can sit beneath it.
fn compute_path_bases(never_bases: &HashSet<String>) -> Result<PathBases, String> {
    let heads: Vec<String> =
        pallet_utils::all_pallet_refs()?.into_iter().map(|(_, head)| head).collect();

    let reachable = audit_utils::collect_reachable(&heads)?;
    // Oldest first, so a file's (or a directory's) earlier version is visited before the later
    // version that will delta against it.
    let order = bundle_utils::topo_order_oldest_first(&reachable)?;

    // A repo averages several objects (trees + blobs) per parcel; size the Bloom filters from
    // that estimate so they are bounded and roughly right for both small and huge histories.
    let estimate = reachable.len().saturating_mul(5);
    let mut walk = PathBaseWalk {
        seen_subtrees: Bloom::new(estimate),
        seen_blobs: Bloom::new(estimate),
        seen_trees: Bloom::new(estimate),
        latest_blob_at_path: HashMap::new(),
        latest_tree_at_path: HashMap::new(),
        base_of: HashMap::new(),
        sequence: HashMap::new(),
        next_sequence: 0,
        never_bases,
    };

    for parcel_hash in &order {
        let tree_hash = object_utils::load_parcel(parcel_hash)?.tree_hash;
        walk_tree_for_bases(&tree_hash, "", &mut walk)?;
    }

    Ok(PathBases { base_of: walk.base_of, sequence: walk.sequence })
}

/// The output of [`compute_path_bases`]: candidate path bases, plus the walk order that makes
/// them safe to act on out of packing's largest-first order.
struct PathBases {
    /// hash → its candidate delta base. The walk counts path hops since a reset and cannot see a
    /// base's real depth, so `compact_held` checks each candidate with [`true_depth`].
    base_of: HashMap<[u8; HASH_LEN], [u8; HASH_LEN]>,
    /// hash → the order this walk (oldest parcel first) first met it in. A base is met before the
    /// object it is the base of, so packing by this number puts every base before its dependents.
    sequence: HashMap<[u8; HASH_LEN], u64>,
}

/// Mutable state threaded through [`walk_tree_for_bases`] (see [`compute_path_bases`]).
struct PathBaseWalk<'a> {
    /// Skips re-descending into an already-fully-walked (unchanged) subtree's *children* — a
    /// pure recursion dedup (an identical subtree carries no new blob or tree versions beneath
    /// it), orthogonal to `seen_blobs`/`seen_trees` below, which decide which objects a path
    /// base is fixed for.
    seen_subtrees: Bloom,
    /// Fixes each blob's base on first encounter (see [`record_path_base`]).
    seen_blobs: Bloom,
    /// Fixes each tree's base on first encounter — a separate Bloom from `seen_blobs` so a
    /// false positive in one can never suppress the other's base.
    seen_trees: Bloom,
    /// The newest blob at each path so far, and its chain depth. Bounded by the number of
    /// distinct file paths (not by history depth).
    latest_blob_at_path: HashMap<String, ([u8; HASH_LEN], u32)>,
    /// The newest tree (directory) at each path so far, and its chain depth. Kept as a map
    /// separate from `latest_blob_at_path`: a path that holds a file in one commit and a
    /// directory in another (a rename over a deleted entry of the other kind) must never delta
    /// one kind against the other, and reusing one map keyed only on path string could pair
    /// them by coincidence.
    latest_tree_at_path: HashMap<String, ([u8; HASH_LEN], u32)>,
    /// hash → its delta base — the walk's output (see [`compute_path_bases`]). Blob and tree
    /// hashes share this one map safely: both are content addresses of disjoint byte encodings,
    /// so a tree's base is always another tree and a blob's base always another blob.
    base_of: HashMap<[u8; HASH_LEN], [u8; HASH_LEN]>,
    /// hash → the sequence number it was first recorded under (see [`PathBases::sequence`]).
    sequence: HashMap<[u8; HASH_LEN], u64>,
    /// The next sequence number to hand out — one global counter across blobs and trees alike,
    /// so a tree and the blobs beneath it still sort correctly relative to each other (not that
    /// it matters for their own chains, which never cross kinds, but a single counter is simpler
    /// than two and costs nothing).
    next_sequence: u64,
    /// Objects never recorded as a path's version, so never a base (see [`compute_path_bases`]).
    never_bases: &'a HashSet<String>,
}

/// Walk one tree's closure, recording the tree's *own* path base and then each blob's (see
/// [`compute_path_bases`]). Recursion into a subtree's children is deduplicated by tree hash: an
/// identical (unchanged) subtree carries no new versions beneath it, so descending again is
/// skipped — the same optimisation the bundle walk makes. (A Bloom false positive skips a
/// subtree that was not in fact seen; its contents then fall back to the size window.) That
/// dedup is *only* about children — the tree's own path base is fixed on every occurrence, same
/// as a blob's, since even a repeated (reverted) directory is a legitimate base for whatever
/// comes next at that path.
fn walk_tree_for_bases(
    tree_hash: &str,
    path_prefix: &str,
    walk: &mut PathBaseWalk<'_>,
) -> Result<(), String> {
    let already_expanded = walk.seen_subtrees.contains(tree_hash.as_bytes());
    if !already_expanded {
        walk.seen_subtrees.insert(tree_hash.as_bytes());
    }

    // Presence-tolerant descent, matching the live-set walk (`gc_utils::collect_live_set`). A
    // subtree object can be legitimately absent — sealed by hash in a signed parcel but never
    // fetched into this warehouse, or evicted from a cache. There is no path base to compute for
    // content we do not hold. An object present beneath an absent subtree is one an eviction kept
    // because a present path from a root reaches it, and this walk reaches it along that path, or
    // it is reached by nothing; stopping only loses the absent version as a candidate base, so
    // every object that will be packed still gets one where a path offers it (every pack target is
    // a present object). This guard does not fire on a full store in the only flow that reaches it:
    // `compact` holds the store lock for its entire run, so no external repack can move an object
    // mid-walk, and `compact` runs only inside a short-lived, single-shot CLI process, so the pack
    // registry this walk reads was populated fresh by this same run, never carried over stale from
    // an earlier one. For a store missing some paths the output is deterministic given the same
    // present set: the same objects are present, so the same bases are computed. Checked on every
    // occurrence, not just the first: presence is a pure property of the hash (invariant for the
    // whole run, the store lock is held throughout), so this never contradicts an earlier result —
    // and packed objects resolve it with a syscall-free resident-index lookup (`is_in_packs`), so
    // paying it again on a repeat is cheap in the common (non-sparse) case this scales for.
    if !file_utils::does_object_exist(tree_hash)? {
        return Ok(());
    }

    // A tree entry's hash is always a valid content address (it was written as one); the rare
    // unparseable case (a corrupt tree) simply gets no path base here rather than aborting the
    // walk — the same fallback a Bloom false positive already causes, and the object read/verify
    // path is what actually guards against corruption.
    if let Some(tree_hash_bytes) =
        hash_to_bytes(tree_hash).filter(|_| !walk.never_bases.contains(tree_hash))
    {
        record_path_base(
            tree_hash_bytes,
            tree_hash,
            path_prefix,
            &mut walk.seen_trees,
            &mut walk.latest_tree_at_path,
            &mut walk.base_of,
            &mut walk.sequence,
            &mut walk.next_sequence,
        );
    }

    if already_expanded {
        return Ok(());
    }

    let tree = object_utils::load_tree(tree_hash)?;

    for (name, file) in tree.get_files() {
        if walk.never_bases.contains(&file.hash) {
            continue;
        }

        let path = join_path(path_prefix, name);
        if let Some(blob_hash) = hash_to_bytes(&file.hash) {
            // The Bloom filter is keyed on the *hex string* bytes, not the raw digest — pinned
            // deliberately, not an oversight: a Bloom filter is probabilistic, so which bytes it
            // hashes decides its false-positive *pattern*, and a false positive here changes
            // which blob gets a path-base delta vs. falls back to the size window — i.e. it can
            // change the packed bytes. Switching this encoding would silently change that pattern
            // (and so, at a scale where a false positive actually fires, the pack's bytes) even
            // though `base_of`/`latest_blob_at_path` themselves are exact `HashMap`s and safe to
            // key on `[u8; HASH_LEN]` (see `compute_path_bases`'s doc comment) — an exact lookup
            // gives an identical answer under any equivalent key encoding, but a hash-bucketed
            // probabilistic structure does not. So this call keeps hashing exactly what the
            // pre-D/P3 code hashed.
            record_path_base(
                blob_hash,
                &file.hash,
                &path,
                &mut walk.seen_blobs,
                &mut walk.latest_blob_at_path,
                &mut walk.base_of,
                &mut walk.sequence,
                &mut walk.next_sequence,
            );
        }
    }

    for (name, subtree) in tree.get_subtrees() {
        let child = join_path(path_prefix, name);
        walk_tree_for_bases(&subtree.hash, &child, walk)?;
    }

    Ok(())
}

/// Record one object's (a blob's or a tree's) path base: the most recent object of the same kind
/// seen at this path (if its chain is not yet at the limit), and update the latest-at-path so
/// the next version chains from this one. Also numbers `hash` on its first appearance only: its
/// base is fixed then, and a later number would pack it after the versions that stand on it.
///
/// Takes both `hash` (raw, for the exact `base_of`/`latest_at_path` maps) and `hash_hex` (for
/// the probabilistic `seen` Bloom filter) — see the call site's doc comment for why the Bloom
/// filter deliberately keeps hashing the hex-string bytes rather than switching to the raw ones
/// the maps now use.
// The seven state parameters are each a distinct, independently-borrowed field of `PathBaseWalk`
// (blob and tree callers pass different ones for most of them); bundling them into one struct
// parameter would just move the same borrows behind a name without shrinking anything real.
#[allow(clippy::too_many_arguments)]
fn record_path_base(
    hash: [u8; HASH_LEN],
    hash_hex: &str,
    path: &str,
    seen: &mut Bloom,
    latest_at_path: &mut HashMap<String, ([u8; HASH_LEN], u32)>,
    base_of: &mut HashMap<[u8; HASH_LEN], [u8; HASH_LEN]>,
    sequence: &mut HashMap<[u8; HASH_LEN], u64>,
    next_sequence: &mut u64,
) {
    let seq = *next_sequence;
    *next_sequence += 1;
    sequence.entry(hash).or_insert(seq);

    // The first appearance fixes the base; a later one (or a Bloom false positive) only advances
    // the path. Depth restarts at 0 then, so it only thins out candidates here: `compact_held`
    // enforces the real bound.
    if seen.contains(hash_hex.as_bytes()) {
        latest_at_path.insert(path.to_string(), (hash, 0));
        return;
    }
    seen.insert(hash_hex.as_bytes());

    let mut depth = 0;

    if let Some((base, base_depth)) = latest_at_path.get(path) {
        if *base_depth < MAX_DELTA_CHAIN && *base != hash {
            base_of.insert(hash, *base);
            depth = base_depth + 1;
        }
    }

    latest_at_path.insert(path.to_string(), (hash, depth));
}

/// Join a warehouse path prefix and an entry name (`""` prefix yields the bare name).
fn join_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() { name.to_string() } else { format!("{}/{}", prefix, name) }
}

/// A chosen delta: the base's hash, the delta payload, and the chain depth of the base.
type DeltaChoice = ([u8; HASH_LEN], Vec<u8>, u32);

/// The smallest delta of `target` against any window base whose chain is not yet at the
/// limit, as `(base hash, delta payload, base depth)` — or `None` if the window is empty.
/// Newest (most similar) bases are tried first.
fn best_delta(
    target: &[u8],
    window: &VecDeque<WindowEntry>,
) -> Result<Option<DeltaChoice>, String> {
    let mut best: Option<DeltaChoice> = None;

    for base in window.iter().rev() {
        if base.depth >= MAX_DELTA_CHAIN {
            continue;
        }

        let delta = delta_utils::compress_delta(&base.raw, target)?;

        if best.as_ref().is_none_or(|(_, payload, _)| delta.len() < payload.len()) {
            best = Some((base.hash, delta, base.depth));
        }
    }

    Ok(best)
}

/// Every object hash the active warehouse's store holds, loose or named by a pack index, sorted
/// and once each, and how many pack indexes could not be read. For a scan of the whole store by
/// object type (`park_utils::rebuild`), which reads each object it is handed.
///
/// # Returns
/// * `Ok((hashes, unreadable))` - The hashes, and the count of unreadable indexes skipped.
/// * `Err(String)`              - The objects or pack folder could not be listed.
pub(crate) fn stored_object_hashes() -> Result<(Vec<String>, usize), String> {
    let mut hashes: std::collections::BTreeSet<String> = enumerate_loose_objects()?
        .iter()
        .map(|target| target.hash.iter().map(|byte| format!("{:02x}", byte)).collect())
        .collect();
    let mut unreadable = 0;

    let folder = pack_folder();
    let entries = match std::fs::read_dir(&folder) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((hashes.into_iter().collect(), 0));
        }
        Err(e) => {
            return Err(format!(
                "Error while reading the pack folder \"{}\": {}",
                folder.to_string_lossy(),
                e
            ));
        }
    };

    for entry in entries {
        let path = entry.map_err(|e| format!("Error while listing the pack folder: {}", e))?.path();

        if path.extension().and_then(|e| e.to_str()) == Some(FILE_EXTENSION_PACK_INDEX) {
            match hashes_in_index_file(&path) {
                Ok(named) => hashes.extend(named),
                Err(_) => unreadable += 1,
            }
        }
    }

    Ok((hashes.into_iter().collect(), unreadable))
}

/// Enumerate the loose objects of the active warehouse: the files under the two-hex fan-out
/// folders, excluding signature sidecars, in-progress temp files, and anything that is not a
/// valid object hash. Each carries its compressed on-disk size (for the packing order).
fn enumerate_loose_objects() -> Result<Vec<PackTarget>, String> {
    let objects_root = file_utils::get_path_objects_root();
    let mut loose = Vec::new();

    let folders = std::fs::read_dir(&objects_root).map_err(|e| {
        format!("Error while reading the objects folder {}: {}", objects_root.display(), e)
    })?;

    for folder in folders {
        let folder = folder.map_err(|e| {
            format!("Error while listing the objects folder {}: {}", objects_root.display(), e)
        })?;
        let prefix = folder.file_name().to_string_lossy().to_string();

        // The object store fans out on the first two hex characters of the hash; the pack
        // folder (and any other non-fan-out entry) is not one of those, so it is skipped.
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
            let name = file.file_name().to_string_lossy().to_string();

            // Sidecars are not objects (the signature sweep tables them); temp files are half-written.
            if name.ends_with(sign_utils::FILE_SUFFIX_SIGNATURE) || name.contains(".tmp") {
                continue;
            }

            // Packed under the path builder's spelling, and only where that spelling reaches
            // the entry: elsewhere no read ever opens it.
            let Some((prefix, name)) = file_utils::canonical_loose_entry(&folder.path(), &name)
            else {
                continue;
            };

            let hash = format!("{}{}", prefix, name);
            let Some(hash_bytes) = hash_to_bytes(&hash) else {
                // Not a valid object hash — leave it untouched rather than pack junk.
                continue;
            };

            let size = file
                .metadata()
                .map_err(|e| format!("Error while reading loose object metadata: {}", e))?
                .len();

            loose.push(PackTarget { hash: hash_bytes, size, source: Source::Loose(file.path()) });
        }
    }

    Ok(loose)
}

/// Where a [`PackWriter`] publishes its pack.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PackPlace {
    /// The active store's pack folder, [`pack_folder`]: each file is renamed to its
    /// [`DurablePath`], which the folder sync then records.
    Store,
    /// The writer's own folder, such as a transport bundle's staging folder, which no taint
    /// record names.
    Staging(PathBuf),
}

impl PackPlace {
    /// The folder the writer's temp files and pack files go in.
    fn folder(&self) -> PathBuf {
        match self {
            PackPlace::Store => pack_folder(),
            PackPlace::Staging(folder) => folder.clone(),
        }
    }
}

/// Accumulates objects into one pack: an append-only data file plus the records for its
/// index, and the loose paths to delete once the pack is durable.
struct PackWriter {
    pack_folder: PathBuf,
    place: PackPlace,
    data_writer: BufWriter<std::fs::File>,
    /// The temp data file `data_writer` writes, removed if the writer is dropped before
    /// [`finalize`](Self::finalize) publishes it. Declared after `data_writer` so the file is
    /// closed before it is removed: on Windows, a delete made while a handle is open can stay
    /// pending until that handle closes.
    data_temp: file_utils::UnpublishedTemp,
    /// (hash, offset, length) of each blob, for the index.
    records: Vec<([u8; HASH_LEN], u64, u64)>,
    /// The loose files this pack now holds, deleted only after it is durably written.
    sources: Vec<PathBuf>,
    /// The next write offset in the data file (past the header initially).
    offset: u64,
}

impl PackWriter {
    /// Start a new pack, writing to a temp data file in `place`'s folder, to be published there.
    fn new(place: PackPlace) -> Result<PackWriter, String> {
        let pack_folder = place.folder();
        let data_temp =
            file_utils::UnpublishedTemp::new(temp_path(&pack_folder, FILE_EXTENSION_PACK_DATA));
        let file = std::fs::File::create(data_temp.path()).map_err(|e| {
            format!(
                "Error while creating pack file \"{}\": {}",
                data_temp.path().to_string_lossy(),
                e
            )
        })?;
        let mut data_writer = BufWriter::new(file);

        if let Err(e) = data_writer
            .write_all(PACK_DATA_MAGIC)
            .and_then(|_| data_writer.write_all(&PACK_FORMAT_VERSION.to_le_bytes()))
        {
            // `data_writer` was declared after `data_temp`, so it drops first: the file is closed
            // before the guard removes it.
            return Err(format!("Error while writing pack header: {}", e));
        }

        Ok(PackWriter {
            pack_folder,
            place,
            data_writer,
            data_temp,
            records: Vec::new(),
            sources: Vec::new(),
            offset: PACK_DATA_HEADER_LEN,
        })
    }

    /// Append a full record (`RECORD_FULL` then the object's zstd blob, as a loose file
    /// holds it). Returns the number of bytes the record occupies in the pack.
    fn append_full(
        &mut self,
        hash: [u8; HASH_LEN],
        compressed: &[u8],
        source: Option<PathBuf>,
    ) -> Result<u64, String> {
        let mut record = Vec::with_capacity(1 + compressed.len());
        record.push(RECORD_FULL);
        record.extend_from_slice(compressed);
        self.write_record(hash, &record, source)
    }

    /// Append a delta record (`RECORD_DELTA` then `base hash (32) || target length (VLQ) ||
    /// zstd delta payload`). Returns the number of bytes the record occupies in the pack.
    fn append_delta(
        &mut self,
        hash: [u8; HASH_LEN],
        base: [u8; HASH_LEN],
        target_len: u64,
        payload: &[u8],
        source: Option<PathBuf>,
    ) -> Result<u64, String> {
        let length = byte_utils::number_to_vlq_bytes(target_len);

        let mut record = Vec::with_capacity(1 + HASH_LEN + length.len() + payload.len());
        record.push(RECORD_DELTA);
        record.extend_from_slice(&base);
        record.extend_from_slice(&length);
        record.extend_from_slice(payload);
        self.write_record(hash, &record, source)
    }

    /// Append an already-framed record verbatim (a repack copying a live object's existing
    /// record). Its old pack is removed at the end, so there is no loose source to track.
    fn append_raw_record(&mut self, hash: [u8; HASH_LEN], record: &[u8]) -> Result<u64, String> {
        self.write_record(hash, record, None)
    }

    /// Write a framed record to the data file, indexing it and remembering the loose file it
    /// replaces (if any — an object repacked from an existing pack has no loose file, its old
    /// pack being removed at the end instead). Returns the record's length.
    fn write_record(
        &mut self,
        hash: [u8; HASH_LEN],
        record: &[u8],
        source: Option<PathBuf>,
    ) -> Result<u64, String> {
        self.data_writer
            .write_all(record)
            .map_err(|e| format!("Error while writing to pack: {}", e))?;

        let length = record.len() as u64;
        self.records.push((hash, self.offset, length));
        if let Some(source) = source {
            self.sources.push(source);
        }
        self.offset += length;

        Ok(length)
    }

    /// Whether this pack has reached a rollover threshold and should be finalized.
    fn should_roll_over(&self) -> bool {
        self.offset >= PACK_ROLLOVER_BYTES || self.records.len() >= PACK_ROLLOVER_OBJECTS
    }

    /// Finish the pack: flush and fsync the data file, write the sorted index, then rename
    /// both into place. The order is **data first, index last**: readers enumerate `.idx`
    /// files and open the matching `.pack`, so the index is the commit point — it must appear
    /// only *after* its data is fully present (renaming index-before-data would let a reader
    /// see an index with no data). A same-named pack rewrite (a differently-laid-out pack of the
    /// same object set) could otherwise pair a freshly renamed data file with the not-yet-replaced
    /// index of the old one — the fix for that is a layout-derived id alone, not an
    /// index-before-data reorder: a layout-derived id (see
    /// `compute_pack_id`) means a differently-laid-out pack of the same object set gets a
    /// *different* name and is written fresh rather than overwriting this pair. A same-name
    /// rewrite therefore always has the same *layout* — the same records at the same offsets and
    /// lengths — but not necessarily the same bytes: a repack that demotes a duplicated hash
    /// re-encodes that record's content fresh (see `collect_targets`), and a fresh encode can land
    /// on the replaced record's exact length. The rewrite is safe on layout identity plus
    /// read-time verification, never byte identity: the not-yet-replaced old index tiles the new
    /// data file exactly, each record it locates is either the replaced record's own bytes (a
    /// verbatim copy of a sole or byte-identical duplicate) or bytes whose content this repack
    /// verified (`read_target`), and every pack read verifies what it resolves
    /// (`resolve_record`) — so a reader interleaving with the two renames serves verified bytes or
    /// fails cleanly, and a same-name rewrite can only ever replace a record's bytes with bytes
    /// that verify, never a verified copy with bytes that do not. Index-before-data, by contrast,
    /// would break the load-bearing new-pack invariant above.
    /// Returns the loose files this pack now holds (the caller deletes them once **every** pack
    /// is durable) and this pack's two final paths (so a repack never deletes, as an "old"
    /// pack, a file a new pack was just written to — an idempotent repack lands on that name).
    ///
    /// `published_before` is the durable paths of the packs this run already finalized, which
    /// its one folder sync at the end has not yet made durable. Only a run's first store pack is
    /// re-checked for a standing taint before its renames: a refusal at a later one would skip
    /// that sync and leave the earlier packs visible, not durable, and named by no taint. A
    /// taint that appears after the first pack is one recorded while the run was in flight, and
    /// the re-check after the folder sync refuses the run once every pack is durable.
    fn finalize(mut self, published_before: &[DurablePath]) -> Result<Finalized, String> {
        self.data_writer.flush().map_err(|e| format!("Error while flushing pack: {}", e))?;
        if file_utils::fsync_enabled() {
            self.data_writer
                .get_ref()
                .sync_all()
                .map_err(|e| format!("Error while syncing pack: {}", e))?;
        }

        // The index is sorted by hash for binary-search lookups.
        self.records.sort_by_key(|a| a.0);

        let pack_id = compute_pack_id(&self.records);
        let index_bytes = build_index_bytes(&self.records);

        // Every return before the renames removes both temps: the index's through its guard, the
        // data file's through `data_temp` when `self` drops.
        let index_temp = file_utils::UnpublishedTemp::new(temp_path(
            &self.pack_folder,
            FILE_EXTENSION_PACK_INDEX,
        ));
        file_utils::write_and_sync_file(index_temp.path(), &index_bytes)?;

        // A store pack is renamed to its durable paths themselves, so the paths a failed folder
        // sync records are the files these renames put in place.
        let durable = match self.place {
            PackPlace::Store => {
                vec![DurablePath::pack(&pack_id), DurablePath::pack_index(&pack_id)]
            }
            PackPlace::Staging(_) => Vec::new(),
        };
        let (data_final, index_final) = match durable.as_slice() {
            [data, index] => (data.as_path().to_path_buf(), index.as_path().to_path_buf()),
            _ => (
                self.pack_folder.join(format!("{}.{}", pack_id, FILE_EXTENSION_PACK_DATA)),
                self.pack_folder.join(format!("{}.{}", pack_id, FILE_EXTENSION_PACK_INDEX)),
            ),
        };

        // A run's first store pack is refused before its renames while a taint stands, and both
        // temps go (see `published_before` above). A staging pack has no durable path, so
        // nothing is re-checked for it.
        if published_before.is_empty() {
            file_utils::refuse_if_taint_standing(&durable.iter().collect::<Vec<_>>())?;
        }

        // A failed publish removes no final name: a data file left without its index is
        // completed forward by the next compaction (`adopt_index_less_packs`). The temps' guards
        // remove only a temp still standing. The run's earlier packs, and a data file that
        // landed, are synced or tainted before the error returns.
        if let Err((file, e)) = publish_pack_pair(
            self.data_temp.path(),
            &data_final,
            index_temp.path(),
            &index_final,
            |from, to| file_utils::rename(from, to),
        ) {
            let mut landed = published_before.to_vec();
            if file == PackFile::Index {
                landed.extend(durable.first().cloned());
            }
            let error = match file {
                PackFile::Data => format!(
                    "Error while finalizing pack data \"{}\": {}",
                    data_final.to_string_lossy(),
                    e
                ),
                PackFile::Index => format!(
                    "Error while finalizing pack index \"{}\": {}",
                    index_final.to_string_lossy(),
                    e
                ),
            };
            return Err(sync_after_failed_publish(&self.pack_folder, &landed, error));
        }
        self.data_temp.hand_off();
        index_temp.hand_off();

        Ok(Finalized { sources: self.sources, files: vec![data_final, index_final], durable })
    }
}

/// Which of a pack's two files a failed [`publish_pack_pair`] rename was publishing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackFile {
    Data,
    Index,
}

/// Publish a pack's data temp and then its index temp at their final names, through `rename`
/// (production passes [`file_utils::rename`]), renaming over whatever stands there and removing
/// nothing. Data goes first because the index is the commit point (see
/// [`PackWriter::finalize`]).
///
/// A rename that returns an error is read back: it counts as landed only when its source temp is
/// gone and something stands at its final name. Each source is a [`temp_path`] name unique to
/// this live process, and only the 24-hour stale sweep removes one otherwise. A landed data rename
/// goes on to the index rename, and a landed index rename completes the publish. Any other state,
/// including an existence that cannot be read, returns the error as it came, naming the file.
fn publish_pack_pair(
    data_temp: &Path,
    data_final: &Path,
    index_temp: &Path,
    index_final: &Path,
    rename: impl Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), (PackFile, std::io::Error)> {
    let publish = |from: &Path, to: &Path, file: PackFile| match rename(from, to) {
        Err(_) if rename_landed(from, to) => Ok(()),
        result => result.map_err(|e| (file, e)),
    };

    publish(data_temp, data_final, PackFile::Data)?;
    publish(index_temp, index_final, PackFile::Index)
}

/// Whether a rename of the temp `from` to `to` that returned an error took effect: `from` is gone
/// and something stands at `to`. Sound only for a `from` named by [`temp_path`], which nothing
/// but the 24-hour stale sweep removes otherwise. An existence that cannot be read is not landed.
fn rename_landed(from: &Path, to: &Path) -> bool {
    matches!(std::fs::symlink_metadata(from), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        && std::fs::symlink_metadata(to).is_ok()
}

/// After a pack publish failed partway, sync the pack folder through the taint funnel over the
/// files this run already put in place, `published`, so none of them stands unsynced with no
/// taint recording it. The publish `error` leads; what the sync step returned, a failed sync or a
/// taint found standing after it, is appended to it.
fn sync_after_failed_publish(folder: &Path, published: &[DurablePath], error: String) -> String {
    if published.is_empty() {
        return error;
    }
    match sync_pack_folder_or_taint(folder, published) {
        Ok(()) => error,
        Err(sync_error) => format!(
            "{} (additionally, after the files already put in place: {})",
            error, sync_error
        ),
    }
}

/// The outcome of finalizing a pack: the loose files it superseded (to delete) and its own
/// final paths (which a repack must not delete as "old").
struct Finalized {
    sources: Vec<PathBuf>,
    files: Vec<PathBuf>,
    /// For a [`PackPlace::Store`] pack, `files` as the durable paths they were renamed to; empty
    /// for a staging pack.
    durable: Vec<DurablePath>,
}

/// Note a finalized store pack's files in a repack's set of new pack files, and each one not
/// already there in the list its folder sync records.
fn note_new_pack_files(
    files: &mut HashSet<PathBuf>,
    durable: &mut Vec<DurablePath>,
    finalized: Vec<DurablePath>,
) {
    for path in finalized {
        if files.insert(path.as_path().to_path_buf()) {
            durable.push(path);
        }
    }
}

/// One native pack/index pair built for embedding in a transport bundle.
pub(crate) struct TransportPackArtifact {
    pub data_path: PathBuf,
    pub index_path: PathBuf,
}

/// A narrow facade over the native pack writer for bundle construction. It preserves the same
/// rollover, record framing, delta representation and layout-derived identity as local compaction,
/// but has no loose sources to delete: the server is producing a read-only transport artifact.
pub(crate) struct TransportPackBuilder {
    folder: PathBuf,
    writer: Option<PackWriter>,
    artifacts: Vec<TransportPackArtifact>,
}

impl TransportPackBuilder {
    pub fn new(folder: &Path) -> Result<TransportPackBuilder, String> {
        file_utils::create_folder_if_not_exists(folder)?;
        Ok(TransportPackBuilder {
            folder: folder.to_path_buf(),
            writer: None,
            artifacts: Vec::new(),
        })
    }

    /// Append raw verified object bytes as a native full record.
    #[cfg(test)]
    pub fn append_full(&mut self, hash: &str, raw: &[u8]) -> Result<(), String> {
        let compressed = Self::compress_full(hash, raw)?;
        self.append_compressed_full(hash, &compressed)
    }

    /// The payload [`Self::append_compressed_full`] takes for `raw`: the bytes verified against
    /// `hash`, then zstd-compressed. It touches no builder state, so a caller can run it on
    /// worker threads and append the results in order.
    pub fn compress_full(hash: &str, raw: &[u8]) -> Result<Vec<u8>, String> {
        object_utils::verify_object_bytes(hash, raw)?;
        zstd::encode_all(raw, 0)
            .map_err(|e| format!("Error while compressing bundled object {}: {}", hash, e))
    }

    /// Append a full record whose payload [`Self::compress_full`] produced for `hash`.
    pub fn append_compressed_full(&mut self, hash: &str, compressed: &[u8]) -> Result<(), String> {
        let hash_bytes = hash_to_bytes(hash)
            .ok_or_else(|| format!("Cannot pack \"{}\": not a 64-character object hash.", hash))?;
        self.writer_mut()?.append_full(hash_bytes, compressed, None)?;
        self.roll_if_needed()
    }

    /// Append a bundle delta in the native pack's framing. Both formats use the same zstd
    /// dictionary payload; only the base-hash and target-length encodings differ.
    pub fn append_delta(
        &mut self,
        target_hash: &str,
        base_hash: &str,
        target_len: u64,
        payload: &[u8],
    ) -> Result<(), String> {
        let target = hash_to_bytes(target_hash).ok_or_else(|| {
            format!("Cannot pack \"{}\": not a 64-character object hash.", target_hash)
        })?;
        let base = hash_to_bytes(base_hash).ok_or_else(|| {
            format!("Cannot delta against \"{}\": not a 64-character object hash.", base_hash)
        })?;
        self.writer_mut()?.append_delta(target, base, target_len, payload, None)?;
        self.roll_if_needed()
    }

    pub fn finish(mut self) -> Result<Vec<TransportPackArtifact>, String> {
        self.finish_current()?;
        Ok(self.artifacts)
    }

    fn writer_mut(&mut self) -> Result<&mut PackWriter, String> {
        if self.writer.is_none() {
            self.writer = Some(PackWriter::new(PackPlace::Staging(self.folder.clone()))?);
        }
        Ok(self.writer.as_mut().expect("the transport pack writer was just created"))
    }

    fn roll_if_needed(&mut self) -> Result<(), String> {
        if self.writer.as_ref().is_some_and(PackWriter::should_roll_over) {
            self.finish_current()?;
        }
        Ok(())
    }

    fn finish_current(&mut self) -> Result<(), String> {
        let Some(writer) = self.writer.take() else {
            return Ok(());
        };
        // A staging pack: nothing is re-checked, so nothing published before it is read.
        let finalized = writer.finalize(&[])?;
        let mut data_path = None;
        let mut index_path = None;

        for path in finalized.files {
            match path.extension().and_then(|extension| extension.to_str()) {
                Some(FILE_EXTENSION_PACK_DATA) => data_path = Some(path),
                Some(FILE_EXTENSION_PACK_INDEX) => index_path = Some(path),
                _ => {}
            }
        }

        self.artifacts.push(TransportPackArtifact {
            data_path: data_path
                .ok_or_else(|| "A built transport pack has no data file.".to_string())?,
            index_path: index_path
                .ok_or_else(|| "A built transport pack has no index file.".to_string())?,
        });
        Ok(())
    }
}

/// How a [`StoreIngest`] recorded one object.
#[derive(Debug, PartialEq, Eq)]
pub enum IngestStored {
    /// The store already held the object whole (or it was already appended this ingest) —
    /// nothing written.
    AlreadyPresent,
    /// Stored as a full record.
    Full,
    /// Stored as a delta whose chain depth is `depth` (its base's depth + 1). The caller feeds
    /// this back as [`IngestBase::depth`] for the next version, keeping chains bounded.
    Delta { depth: u32 },
}

/// A delta base candidate for [`StoreIngest::store_with_base`]: the previous version at the same
/// path, with its decompressed object bytes and current chain depth.
pub struct IngestBase<'a> {
    pub hash: &'a str,
    pub bytes: &'a [u8],
    pub depth: u32,
}

/// What a finished ingest wrote.
pub struct IngestStats {
    /// Objects appended (full and delta records).
    pub objects: usize,
    /// Of those, delta records.
    pub deltas: usize,
    /// Packs published.
    pub packs: usize,
}

/// Direct-to-pack ingestion for bulk imports (`git import`): objects append straight into
/// native packs in the store's pack folder, publishing on rollover — never touching the loose
/// store. Landing hundreds of thousands of individually-written loose files (and then compacting
/// them straight back out) is the measured wall of a large import; this writes the dense form
/// once. `finish` must run before anything reads the ingested objects: it publishes the last
/// pack and refreshes the pack registry.
pub struct StoreIngest {
    folder: PathBuf,
    writer: Option<PackWriter>,
    /// Hashes appended across the whole ingest (published or not): the pack-direct equivalent
    /// of the loose store's exists-check, so convergent inputs (e.g. two git trees differing
    /// only by a skipped submodule) never append the same object twice.
    appended: HashSet<[u8; HASH_LEN]>,
    /// The appended objects an older pack still holds a delta of that cannot be rebuilt. None is a
    /// delta base: a read may follow the older record, and a delta on it could close a circle.
    restored: HashSet<[u8; HASH_LEN]>,
    objects: usize,
    deltas: usize,
    packs: usize,
    /// Every pack's two final paths (data + index), across every rollover this ingest has
    /// published so far. `finish`'s own trailing directory sync covers all of them in one call
    /// (no intermediate rollover syncs its own directory separately — see `finish`), so this is
    /// exactly the set a failure there must taint.
    finalized_files: Vec<DurablePath>,
}

impl StoreIngest {
    pub fn new() -> Result<StoreIngest, String> {
        let folder = pack_folder();
        file_utils::create_folder_if_not_exists(&folder)?;
        remove_stale_temp_files(&folder);

        Ok(StoreIngest {
            folder,
            writer: None,
            appended: HashSet::new(),
            restored: HashSet::new(),
            objects: 0,
            deltas: 0,
            packs: 0,
            finalized_files: Vec::new(),
        })
    }

    /// Store one built object as a full record, skipping it when the store (or this ingest)
    /// already holds it — the same idempotence as the loose `store()`.
    pub fn store(&mut self, object: &LooseObject) -> Result<IngestStored, String> {
        let Some(hash_bytes) = self.admit(object)? else {
            return Ok(IngestStored::AlreadyPresent);
        };
        self.append_full(hash_bytes, &object.content)?;
        Ok(IngestStored::Full)
    }

    /// Store one built object with per-path versions (a blob, or a tree of one directory) — as
    /// a delta against the previous version at its path when that pays, otherwise in full. The
    /// policy is the bundle builder's: never delta an over-large target (the read-side bomb
    /// ceiling), never extend a maximal chain, and never keep a delta that is not actually
    /// smaller than the object it encodes.
    pub fn store_with_base(
        &mut self,
        object: &LooseObject,
        base: Option<IngestBase<'_>>,
    ) -> Result<IngestStored, String> {
        let Some(hash_bytes) = self.admit(object)? else {
            return Ok(IngestStored::AlreadyPresent);
        };

        if let Some(base) = base {
            let deltable = object.content.len() <= delta_utils::MAX_DELTA_TARGET_BYTES
                && base.depth < MAX_DELTA_CHAIN
                && base.hash != object.hash;

            if deltable {
                let base_hash = hash_to_bytes(base.hash).ok_or_else(|| {
                    format!(
                        "Cannot delta against \"{}\": not a 64-character object hash.",
                        base.hash
                    )
                })?;
                let delta = delta_utils::compress_delta(base.bytes, &object.content)?;

                if delta.len() < object.content.len() && !self.restored.contains(&base_hash) {
                    self.writer_mut()?.append_delta(
                        hash_bytes,
                        base_hash,
                        object.content.len() as u64,
                        &delta,
                        None,
                    )?;
                    self.appended.insert(hash_bytes);
                    self.objects += 1;
                    self.deltas += 1;
                    self.roll_if_needed()?;
                    return Ok(IngestStored::Delta { depth: base.depth + 1 });
                }
            }
        }

        self.append_full(hash_bytes, &object.content)?;
        Ok(IngestStored::Full)
    }

    /// Publish the final pack and make everything ingested visible to readers. Refs pointing at
    /// ingested objects must only be written after this returns `Ok`.
    ///
    /// # Returns
    /// * `Ok(IngestStats)` - Every finalized pack's directory entries are durable and, once
    ///   [`taint_utils::activate`](crate::util::taint_utils::activate) has
    ///   been called in this process, no durability taint was found standing
    ///   for this root on the re-check that runs right before this returns
    ///   (see `sync_dir_or_taint`). An unactivated process skips that
    ///   re-check entirely.
    /// * `Err(String)`     - A pack write, `finalize`, or the trailing directory sync failed. A
    ///   taint standing when the ingest's first pack would be published
    ///   refuses it there, with nothing published; one found by the re-check
    ///   after the sync refuses an ingest whose packs are durable. On
    ///   the directory-sync failure specifically, every pack finalized during
    ///   this ingest (`finalized_files`, data + index paths, across every
    ///   rollover) is visible but its directory entries are not proven
    ///   durable — once activated, that is recorded as a taint over exactly
    ///   those paths (see `taint_after_sync_failure`).
    pub fn finish(mut self) -> Result<IngestStats, String> {
        self.finish_current()?;

        if self.packs > 0 {
            sync_pack_folder_or_taint(&self.folder, &self.finalized_files)?;
            invalidate_cache();
            // This is exactly the shape `--redelta` densifies: objects appended straight into
            // packs, one path/window at a time, never seeing similarity across the whole store.
            mark_densify_pending(&self.folder);
        }

        Ok(IngestStats { objects: self.objects, deltas: self.deltas, packs: self.packs })
    }

    /// Gate one object into the ingest: enforce the authorship ceiling and answer `None` when
    /// the store or this ingest already holds it (nothing to write).
    fn admit(&mut self, object: &LooseObject) -> Result<Option<[u8; HASH_LEN]>, String> {
        object_utils::check_object_ceiling(&object.object_type, object.content.len())?;

        let hash_bytes = hash_to_bytes(&object.hash).ok_or_else(|| {
            format!("Cannot pack \"{}\": not a 64-character object hash.", object.hash)
        })?;

        if self.appended.contains(&hash_bytes) || whole_objects::is_held_whole(&object.hash)? {
            return Ok(None);
        }
        if is_in_cached_packs(&object.hash)? {
            self.restored.insert(hash_bytes);
        }

        Ok(Some(hash_bytes))
    }

    fn append_full(&mut self, hash_bytes: [u8; HASH_LEN], raw: &[u8]) -> Result<(), String> {
        let compressed = zstd::encode_all(raw, 0)
            .map_err(|e| format!("Error while compressing an ingested object: {}", e))?;
        self.writer_mut()?.append_full(hash_bytes, &compressed, None)?;
        self.appended.insert(hash_bytes);
        self.objects += 1;
        self.roll_if_needed()
    }

    fn writer_mut(&mut self) -> Result<&mut PackWriter, String> {
        if self.writer.is_none() {
            debug_assert_eq!(
                PackPlace::Store.folder(),
                self.folder,
                "an ingest's packs are written in the folder it created and syncs"
            );
            self.writer = Some(PackWriter::new(PackPlace::Store)?);
        }
        Ok(self.writer.as_mut().expect("the ingest pack writer was just created"))
    }

    fn roll_if_needed(&mut self) -> Result<(), String> {
        if self.writer.as_ref().is_some_and(PackWriter::should_roll_over) {
            self.finish_current()?;
        }
        Ok(())
    }

    fn finish_current(&mut self) -> Result<(), String> {
        let Some(writer) = self.writer.take() else {
            return Ok(());
        };
        let finalized = writer.finalize(&self.finalized_files)?;
        self.finalized_files.extend(finalized.durable);
        self.packs += 1;
        Ok(())
    }
}

/// Build the on-disk index bytes for the (already sorted) records — see [`index_format`].
fn build_index_bytes(records: &[([u8; HASH_LEN], u64, u64)]) -> Vec<u8> {
    index_format::build(records)
}

/// A pack's id: the Blake3 over its sorted records — each object hash **and its offset and
/// length** — so the name is derived from the on-disk *layout*, not just the object set.
///
/// The property the finalize/repack paths lean on: same records at the same offsets ⇒ same
/// name; any difference in layout ⇒ a different name. So re-packing an already-packed live set
/// reproduces the same name and is idempotent — no duplicate pile-up, and the old-pack sweep
/// recognizes it as already-written (this needs the packing order to be deterministic, which
/// the hash tie-break on the `sort_by` in `compact` provides). A pack that lays the *same*
/// objects out differently (a genuinely changed set, or the one-time loose→packed transition
/// whose size metric differs) gets a *different* id and is written to a fresh name instead of
/// overwriting an existing pair in place. Hashing only the object hashes (the old behavior)
/// gave a differently-laid-out pack the *same* name, and the non-atomic two-rename that
/// followed could momentarily pair a freshly renamed data file with the not-yet-replaced index
/// of that pack — a torn read. Deriving the id from the layout is what closes that window.
fn compute_pack_id(records: &[([u8; HASH_LEN], u64, u64)]) -> String {
    let mut hasher = blake3::Hasher::new();
    for (hash, offset, length) in records {
        hasher.update(hash);
        hasher.update(&offset.to_le_bytes());
        hasher.update(&length.to_le_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// A fresh staging path in this store's pack folder, for a transport importer that must hold part
/// of its stream on disk until the packs are published. Its name is one a later run reclaims if a
/// hard kill leaves it behind.
pub(crate) fn transport_staging_path(extension: &str) -> Result<PathBuf, String> {
    let folder = pack_folder();
    file_utils::create_folder_if_not_exists(&folder)?;
    Ok(temp_path(&folder, extension))
}

/// A unique temp path in the pack folder for an in-progress write.
fn temp_path(pack_folder: &Path, extension: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    pack_folder.join(format!(".compact-{}-{}.{}.tmp", std::process::id(), sequence, extension))
}

/// How old an orphaned `.tmp` staging file must be before a later run reclaims it. Normal runs
/// remove their staging on every exit path; only a hard kill (SIGKILL, power loss) leaves one
/// behind. The generous age keeps any plausibly-live writer's files out of reach.
const STALE_TEMP_SECONDS: u64 = 24 * 60 * 60;

/// Best-effort removal of staging debris (`temp_path` names) that a killed writer left in the
/// pack folder — otherwise it accumulates forever, and a recycled PID could even collide with it.
/// Errors are ignored: reclaiming debris must never fail the operation that triggered it.
fn remove_stale_temp_files(pack_folder: &Path) {
    let Ok(entries) = std::fs::read_dir(pack_folder) else { return };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let is_temp = name
            .to_str()
            .is_some_and(|name| name.starts_with(".compact-") && name.ends_with(".tmp"));
        let is_stale = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age.as_secs() >= STALE_TEMP_SECONDS);

        if is_temp && is_stale {
            let _ = crate::util::file_utils::remove_file(entry.path());
        }
    }
}

/// Whether an object's raw bytes are a parcel, read from the type in its header (`VLQ version,
/// VLQ type, …`) without a full parse. Parcels are stored full, never delta'd — the history
/// walk reads every one, so a delta chain per parcel would make it reconstruct-bound.
fn is_parcel(raw: &[u8]) -> bool {
    let Ok((_version, after_version)) = byte_utils::number_from_vlq_bytes(0, raw) else {
        return false;
    };
    matches!(
        byte_utils::number_from_vlq_bytes(after_version, raw),
        Ok((code, _)) if code == crate::enums::object_type::ObjectType::Parcel.get_code()
    )
}

/// Whether an object's raw bytes are a chunk, read from the type in its header without a full
/// parse. Chunks are **never** packed or delta'd: each must stay an individually addressable
/// loose object (a hosted head serves each chunk as its own presigned GET, and loose chunks give
/// O(1) ranged reads); a chunk also has no "path" for the path-base delta grouping, and CDC
/// already captured the dedup a delta would chase. So a chunk is left loose by compaction.
fn is_chunk(raw: &[u8]) -> bool {
    let Ok((_version, after_version)) = byte_utils::number_from_vlq_bytes(0, raw) else {
        return false;
    };
    matches!(
        byte_utils::number_from_vlq_bytes(after_version, raw),
        Ok((code, _)) if code == crate::enums::object_type::ObjectType::Chunk.get_code()
    )
}

/// Decode a 64-character hex object hash into its 32 raw bytes, or `None` if it is not a
/// valid Blake3 hex hash. Non-hashes never match a pack, so they map to `None` (not an error).
///
/// Lowercase only, like the loose path ([`file_utils::is_object_hash_or_prefix`]): decoding an
/// uppercase spelling would find a packed object that the same spelling misses while it is loose
/// on a case-sensitive file system, so presence would depend on the platform and on whether a
/// `compact` had run.
pub(crate) fn hash_to_bytes(hash: &str) -> Option<[u8; HASH_LEN]> {
    if !object_utils::is_object_hash(hash) {
        return None;
    }

    // `is_object_hash` admits only lowercase hex digits, so each pair decodes.
    let digit = |b: u8| if b.is_ascii_digit() { b - b'0' } else { b - b'a' + 10 };
    let hex = hash.as_bytes();
    let mut bytes = [0u8; HASH_LEN];

    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = (digit(hex[2 * index]) << 4) | digit(hex[2 * index + 1]);
    }

    Some(bytes)
}

/// Read a little-endian u64 at `offset` in `bytes` (offset is always in bounds by construction).
fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    let mut value = [0u8; 8];
    value.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(value)
}

/// Read a little-endian u32 at `offset` in `bytes`.
fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    let mut value = [0u8; 4];
    value.copy_from_slice(&bytes[offset..offset + 4]);
    u32::from_le_bytes(value)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::builder::object::loose_object_builder::LooseObjectBuilder;
    use crate::enums::dir_entry_type::DirEntryType;
    use crate::globals::StorageRootScope;
    use crate::model::blob::Blob;
    use crate::model::object::loose_object::LooseObject;
    use crate::model::parcel::Parcel;
    use crate::model::tree_item::TreeItem;

    /// How [`pack_as_unreadable`] makes an object's only pack unreadable.
    #[derive(Debug, Clone, Copy)]
    pub(crate) enum Unreadable {
        /// The index survives, its data file is gone.
        Quarantined,
        /// The index's bucket holding the object fails validation.
        CorruptBucket,
        /// The index carries another format version.
        ForeignVersion,
        /// The index does not parse at all, so its hash set is unknown.
        Unparseable,
    }

    /// Move the loose object `hash` into a pack of its own (deleting the loose file), so a
    /// test can place one object in a pack and the objects around it elsewhere.
    pub(crate) fn pack_alone(hash: &str) -> TransportPackArtifact {
        let raw = file_utils::retrieve_object_by_hash(hash).unwrap();
        let mut builder = TransportPackBuilder::new(&pack_folder()).unwrap();
        builder.append_full(hash, &raw).unwrap();
        let mut artifacts = builder.finish().unwrap();
        assert_eq!(artifacts.len(), 1, "one object must make exactly one pack pair");

        let (folder, file_name) = file_utils::get_path_for_object(hash).unwrap();
        crate::util::file_utils::remove_file(Path::new(&folder).join(file_name)).unwrap();
        invalidate_cache();

        artifacts.remove(0)
    }

    /// What is wrong with a sweep's refusal over a pack unreadable as `how`, if anything.
    pub(crate) fn refusal_problem(how: Unreadable, error: &str) -> Option<String> {
        let right = if matches!(how, Unreadable::ForeignVersion) {
            error.contains("another forklift version") && !error.contains("move it out")
        } else {
            error.contains("cannot be read")
                && error.contains("holds nothing this warehouse needs")
                && error.contains("do not bring it back")
        };

        (!right).then(|| format!("{:?}: {}", how, error))
    }

    /// Whether `forklift heal` rebuilds a pack index unreadable as `how` from its data file before
    /// anything reads through it.
    pub(crate) fn heal_rebuilds(how: Unreadable) -> bool {
        matches!(how, Unreadable::CorruptBucket | Unreadable::Unparseable)
    }

    /// Run `case` once per [`Unreadable`] kind and fail with every arm's failure together, so a red
    /// run reports each arm rather than stopping at the first.
    pub(crate) fn for_each_unreadable(case: impl Fn(Unreadable) -> Option<String>) {
        let all = [
            Unreadable::Quarantined,
            Unreadable::CorruptBucket,
            Unreadable::ForeignVersion,
            Unreadable::Unparseable,
        ];
        let failures: Vec<String> = all.into_iter().filter_map(case).collect();
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    /// Leave the loose object `hash` held only by a pack index this store cannot serve it from,
    /// and assert that it reads not present, yet not absent to a sweep.
    pub(crate) fn pack_as_unreadable(hash: &str, how: Unreadable) {
        let artifact = pack_alone(hash);
        let rewrite_header = |offset: usize, bytes: &[u8]| {
            let mut index = std::fs::read(&artifact.index_path).unwrap();
            index[offset..offset + bytes.len()].copy_from_slice(bytes);
            std::fs::write(&artifact.index_path, index).unwrap();
        };

        match how {
            Unreadable::Quarantined => {
                crate::util::file_utils::remove_file(&artifact.data_path).unwrap()
            }
            Unreadable::CorruptBucket => {
                corrupt_record_of(&artifact.index_path, &hash_to_bytes(hash).unwrap())
            }
            Unreadable::ForeignVersion => {
                rewrite_header(8, &(PACK_FORMAT_VERSION + 1).to_le_bytes())
            }
            Unreadable::Unparseable => rewrite_header(0, b"NOTAPACK"),
        }
        invalidate_cache();

        // Each kind refuses for its own reason, so an arm cannot pass on another kind's gate.
        let reason = match how {
            Unreadable::Quarantined => "whose data file could not be loaded",
            Unreadable::CorruptBucket => "is corrupt (bucket",
            Unreadable::ForeignVersion => "which this build cannot read",
            Unreadable::Unparseable => "which could not be parsed",
        };
        assert!(
            !file_utils::does_object_exist(hash).unwrap(),
            "{:?}: the object must not read present",
            how
        );
        match file_utils::is_present_for_sweep(hash) {
            Err(error) => assert!(
                error.contains(reason),
                "{:?}: the refusal must give its own reason: {}",
                how,
                error
            ),
            Ok(present) => {
                panic!("{:?}: a sweep must not read the object absent (read {})", how, present)
            }
        }
    }

    /// Test-only convenience: assert `retrieve_from_packs(hash)` reports `Verified` and return
    /// its bytes, so a byte-comparison assertion at the call site stays a single line as it was
    /// before `PackRetrieval` replaced the bare `Option`.
    fn packs_verified(hash: &str) -> Vec<u8> {
        match retrieve_from_packs(hash).unwrap() {
            PackRetrieval::Verified(bytes) => bytes,
            other => panic!("expected a verified pack record for {}, got {:?}", hash, other),
        }
    }

    /// A deterministic pseudo-random stream (an LCG), so the shuffles below are reproducible.
    fn lcg(seed: &mut u64) -> u64 {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *seed >> 11
    }

    /// The records of an index over `count` objects that tile a data body in a shuffled order,
    /// in strictly increasing hash order and spread across the fanout buckets, as the native
    /// writer lays them out. Lengths vary so that offsets need several radix digits. Returns the
    /// records and the data length they tile.
    fn tiled_records(count: usize) -> (Vec<([u8; HASH_LEN], u64, u64)>, usize) {
        let mut seed = 7;
        let mut order: Vec<usize> = (0..count).collect();
        for i in (1..count).rev() {
            order.swap(i, (lcg(&mut seed) % (i as u64 + 1)) as usize);
        }

        let lengths: Vec<u64> = (0..count).map(|_| 1 + lcg(&mut seed) % 5000).collect();
        let mut placed = vec![(0u64, 0u64); count];
        let mut offset = PACK_DATA_HEADER_LEN;
        for &record in &order {
            placed[record] = (offset, lengths[record]);
            offset += lengths[record];
        }

        let records = placed
            .iter()
            .enumerate()
            .map(|(position, (offset, length))| {
                let mut hash = [0u8; HASH_LEN];
                hash[..8].copy_from_slice(&((position as u64) << 48).to_be_bytes());
                (hash, *offset, *length)
            })
            .collect();

        (records, offset as usize)
    }

    /// An index over `records`, checked against a data file of `data_len` bytes.
    fn checked_index(
        records: &[([u8; HASH_LEN], u64, u64)],
        data_len: usize,
    ) -> CheckedIndex<Vec<u8>> {
        let bytes = build_index_bytes(records);
        let layout = index_format::Layout::parse(&bytes, Path::new("test.idx"))
            .expect("a built index must parse");
        CheckedIndex::new(bytes, layout, Some(data_len as u64))
    }

    /// Whether every bucket of the index over `records` validates and its records tile `data_len`.
    fn tiles(records: &[([u8; HASH_LEN], u64, u64)], data_len: usize) -> bool {
        checked_index(records, data_len).all_records().is_ok_and(|all| all.tile(data_len as u64))
    }

    #[test]
    fn the_radix_range_sort_orders_like_a_comparison_sort() {
        // Starts spread over 41 bits take four radix passes, and repeated starts check that ties
        // keep a valid order; small inputs take the comparison-sort branch.
        for count in [0, 1, 5, 1023, 1024, 5000] {
            let mut seed = count as u64 + 1;
            let mut ranges: Vec<(u64, u64)> = (0..count)
                .map(|_| {
                    let start = lcg(&mut seed) % (1 << 41);
                    let start = if start.is_multiple_of(7) { 4096 } else { start };
                    (start, lcg(&mut seed))
                })
                .collect();

            let mut expected = ranges.clone();
            expected.sort_by_key(|(start, _)| *start);
            sort_ranges_by_start(&mut ranges);

            let first_misplaced =
                ranges.iter().zip(&expected).position(|(got, want)| got.0 != want.0);
            assert_eq!(first_misplaced, None, "starts out of order for {} ranges", count);

            let mut got_sorted = ranges.clone();
            got_sorted.sort();
            expected.sort();
            assert!(
                got_sorted == expected,
                "the sort lost or duplicated a range for {} ranges",
                count
            );
        }
    }

    #[test]
    fn index_validation_accepts_a_shuffled_tiling_and_refuses_a_gap_or_an_overlap() {
        // 5000 records: the radix branch. The records are in hash order and their offsets are a
        // shuffle of the body, so only a correct sort by offset sees the exact tiling.
        let (records, data_len) = tiled_records(5000);
        assert!(tiles(&records, data_len));

        // A record that starts one byte late leaves a gap before it and overlaps its successor.
        let record = records
            .iter()
            .position(|(_, offset, length)| *length > 1 && offset + length < data_len as u64)
            .unwrap();
        let mut shifted = records.clone();
        shifted[record].1 += 1;
        assert!(!tiles(&shifted, data_len), "a record shifted one byte must not tile the body");

        // A record one byte short leaves a gap after it that no record accounts for.
        let mut short = records.clone();
        short[record].2 -= 1;
        assert!(!tiles(&short, data_len), "a record one byte short must not tile the body");

        // Two records swapping their offsets but keeping their lengths no longer tile the body when
        // the lengths differ, although the lengths still sum to it.
        let (a, b) = (0..records.len())
            .flat_map(|a| (a + 1..records.len()).map(move |b| (a, b)))
            .find(|&(a, b)| records[a].2 != records[b].2)
            .unwrap();
        let mut swapped = records.clone();
        swapped[a].1 = records[b].1;
        swapped[b].1 = records[a].1;
        assert!(!tiles(&swapped, data_len), "swapped offsets must not tile the body");
    }

    #[test]
    fn pack_id_depends_on_the_layout_not_just_the_object_set() {
        // The id must fold in each record's offset and length, so two packs holding the
        // same object *set* but a different byte layout get different names — otherwise the
        // finalize renames overwrite an existing pair in place and a concurrent reader can
        // pair new data with the old index (a torn read).
        let hash = |b: u8| [b; HASH_LEN];
        let layout_a = [(hash(1), 12u64, 100u64), (hash(2), 112, 50)];
        let layout_b = [(hash(1), 12u64, 90u64), (hash(2), 102, 60)];

        assert_ne!(
            compute_pack_id(&layout_a),
            compute_pack_id(&layout_b),
            "same objects laid out differently must not collide on one pack name"
        );

        // Idempotency is preserved: an unchanged repack produces byte-identical records, so it
        // still lands on the very same name rather than piling up a duplicate.
        let layout_a_again = [(hash(1), 12u64, 100u64), (hash(2), 112, 50)];
        assert_eq!(
            compute_pack_id(&layout_a),
            compute_pack_id(&layout_a_again),
            "an identical repack must be idempotent (same name)"
        );
    }

    #[test]
    fn reads_are_cached_and_stay_valid_across_compaction() {
        let temp = std::env::temp_dir().join(format!("forklift-read-cache-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let content = b"read cache content".to_vec();
        let hash = blake3::hash(&content).to_hex().to_string();
        store_loose(&hash, &content);

        // First read populates the cache; the second is served from it — both correct.
        assert_eq!(file_utils::retrieve_object_by_hash(&hash).unwrap(), content);
        assert_eq!(file_utils::retrieve_object_by_hash(&hash).unwrap(), content);

        // Compaction relocates the bytes (loose → pack), but the content for a hash is
        // immutable, so the cached value stays valid — no stale reads.
        compact(false, false, false, &Progress::NONE).unwrap();
        assert_eq!(file_utils::retrieve_object_by_hash(&hash).unwrap(), content);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// Mechanism-level probe for a held pack mapping blocking a directory's removal, isolated
    /// from `clone` entirely:
    /// does an `Mmap`'d pack file actually block `remove_dir_all` on its own containing
    /// directory? Windows-only by construction — POSIX permits unlinking (and therefore
    /// recursively removing a directory over) a file that is still mapped, verified empirically
    /// on macOS, so this question has no meaning on a non-Windows
    /// target and the test is gated accordingly rather than asserting something platform-
    /// specific as if it were universal.
    ///
    /// This was written after the clone-level regression test for the same worry turned out
    /// not to discriminate: it passed identically with and without `invalidate_cache()` in
    /// `clone.rs`'s cleanup path, on Windows CI. Run directly on `windows-latest`, this probe
    /// answered the question the other test couldn't: **the mechanism is not real** in this
    /// configuration. `remove_dir_all` succeeds on a directory containing a still-mapped pack.
    ///
    /// Why: `load_pack_pair` opens the pack file with a plain `std::fs::File::open` before
    /// mapping it, and Rust's `std::fs::File` on Windows defaults its share mode to
    /// `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` — the file (and, transitively,
    /// anything mapped from that same handle) stays deletable the whole time it's open. This
    /// contradicts the comment on `compact`'s own `drop(source_packs)` a few thousand lines up
    /// (`"a file opened (or mapped) without FILE_SHARE_DELETE — the platform default — cannot be
    /// deleted"`), which was never actually verified on Windows either (its own test, right below
    /// this one, explicitly says so: "unobservable as a failure on POSIX... this test instead
    /// pins the outcome"). That's a pre-existing, out-of-scope question this PR does not resolve
    /// — flagging it for a follow-up, not fixing it here.
    ///
    /// So: this test pins the *actual*, now-confirmed platform behavior (removal succeeds
    /// regardless), so a future change cannot silently reintroduce the disproven assumption
    /// without this test calling it out.
    #[cfg(windows)]
    #[test]
    fn an_mmapd_pack_does_not_block_its_own_directory_removal() {
        let temp =
            std::env::temp_dir().join(format!("forklift-mmap-block-probe-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let content = b"mmap block probe content".to_vec();
        let hash = blake3::hash(&content).to_hex().to_string();
        store_loose(&hash, &content);

        // Packs it; loose is removed, so the only path to this hash is now through a pack.
        // `compact`'s own trailing `invalidate_cache()` leaves the registry empty afterward —
        // nothing is mapped yet.
        compact(false, false, false, &Progress::NONE).unwrap();

        // A read through the real (uncached-content) path: this is what actually populates
        // `PACK_REGISTRY` with a live `Mmap` for the pack just written.
        assert_eq!(file_utils::retrieve_object_by_hash_uncached(&hash).unwrap(), content);

        // The mmap is still held in the process-global registry, with no `invalidate_cache()`
        // call anywhere in this test — yet removal succeeds anyway (see the doc comment above
        // for why: `FILE_SHARE_DELETE` is Rust's own Windows default for `std::fs::File`).
        let removal_while_mapped = crate::util::file_utils::remove_dir_all(&temp);
        assert!(
            removal_while_mapped.is_ok(),
            "expected remove_dir_all to succeed even while a pack from this directory is still \
            mmap'd (the confirmed Windows behavior) — got {:?}; if this now fails, the platform \
            or toolchain behavior this test documents has changed and `invalidate_cache`'s \
            pre-deletion role needs re-examining, not this assertion silently flipped back",
            removal_while_mapped
        );
    }

    #[test]
    fn is_parcel_reads_the_type_from_the_object_header() {
        use crate::enums::object_type::ObjectType;

        // A loose object header is `VLQ(version) VLQ(type) VLQ(length) NUL` then the content.
        let object = |type_code: u64| {
            let mut raw = byte_utils::number_to_vlq_bytes(1);
            raw.extend(byte_utils::number_to_vlq_bytes(type_code));
            raw.extend(byte_utils::number_to_vlq_bytes(3));
            raw.push(0);
            raw.extend_from_slice(b"abc");
            raw
        };

        assert!(is_parcel(&object(ObjectType::Parcel.get_code())), "a parcel must be detected");
        assert!(!is_parcel(&object(ObjectType::Blob.get_code())), "a blob is not a parcel");
        assert!(!is_parcel(&object(ObjectType::Tree.get_code())), "a tree is not a parcel");
        assert!(!is_parcel(b""), "empty bytes are not a parcel");
    }

    #[test]
    fn bloom_has_no_false_negatives_and_a_low_false_positive_rate() {
        let count = 5000;
        let mut bloom = Bloom::new(count);

        let key = |i: usize| blake3::hash(format!("in-{i}").as_bytes()).to_hex().to_string();
        for i in 0..count {
            bloom.insert(key(i).as_bytes());
        }

        // No false negatives — every inserted key is reported present.
        for i in 0..count {
            assert!(bloom.contains(key(i).as_bytes()), "inserted key must be present");
        }

        // Low false-positive rate for keys never inserted (~1% by design; allow slack).
        let trials = 5000;
        let positives = (0..trials)
            .filter(|i| {
                bloom.contains(blake3::hash(format!("out-{i}").as_bytes()).to_hex().as_bytes())
            })
            .count();
        assert!(
            positives * 100 < trials * 5,
            "false-positive rate too high: {}/{}",
            positives,
            trials
        );
    }

    /// Store a loose object the way the real store does (zstd, fanned out by hash prefix).
    fn store_loose(hash: &str, content: &[u8]) {
        let compressed = zstd::encode_all(content, 0).unwrap();
        file_utils::write_object_to_file(
            &crate::util::taint_utils::DurablePath::loose_object(hash).unwrap(),
            compressed,
        )
        .unwrap();
    }

    /// Deterministic, non-trivially-compressible filler bytes (an LCG stream, not real
    /// entropy) — repeat-free enough that zstd cannot compress it away for free the way it
    /// would a run of zeros, so a path delta against a shared prefix of it is a meaningfully
    /// smaller payload than compressing the same bytes standalone.
    fn deterministic_fill(len: usize) -> Vec<u8> {
        let mut buf = Vec::with_capacity(len);
        let mut state: u64 = 0x9E3779B97F4A7C15;
        while buf.len() < len {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            buf.extend_from_slice(&state.to_le_bytes());
        }
        buf.truncate(len);
        buf
    }

    /// Whether `hash`'s packed record is specifically a delta (`RECORD_DELTA`) — reads the
    /// record's own kind byte directly, rather than inferring it from a whole-run delta count
    /// (which a fixture with more than one delta-eligible pair can't attribute to any one of
    /// them). `false` if the hash is not packed at all.
    fn is_stored_as_delta(hash: &str) -> bool {
        let Some(hash_bytes) = hash_to_bytes(hash) else {
            return false;
        };
        let packs = loaded_packs().unwrap();
        for pack in packs.packs.iter() {
            if let Some((offset, length)) = pack.locate(&hash_bytes).found() {
                if let Ok(record) = pack.slice(offset, length) {
                    return record.first() == Some(&RECORD_DELTA);
                }
            }
        }
        false
    }

    /// The pack-direct import sink, end to end: full and delta records land in one published
    /// pack, read back byte-correct through the ordinary object path, with no loose files.
    #[test]
    fn store_ingest_writes_full_and_delta_records_readable_after_finish() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::blob::Blob;

        let temp =
            std::env::temp_dir().join(format!("forklift-ingest-test-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        // Two versions of one file: the second differs by a suffix, so a delta clearly pays.
        let base_object = LooseObjectBuilder::build_blob(&Blob {
            content: b"a line of file content\n".repeat(500),
        });
        let target_object = LooseObjectBuilder::build_blob(&Blob {
            content: [b"a line of file content\n".repeat(500), b"one more line\n".to_vec()]
                .concat(),
        });

        let mut ingest = StoreIngest::new().unwrap();
        assert_eq!(ingest.store_with_base(&base_object, None).unwrap(), IngestStored::Full);

        let stored = ingest
            .store_with_base(
                &target_object,
                Some(IngestBase { hash: &base_object.hash, bytes: &base_object.content, depth: 0 }),
            )
            .unwrap();
        assert_eq!(stored, IngestStored::Delta { depth: 1 });

        // Re-ingesting either version is a no-op (the loose store's exists-check equivalent).
        assert_eq!(
            ingest.store_with_base(&base_object, None).unwrap(),
            IngestStored::AlreadyPresent
        );

        let stats = ingest.finish().unwrap();
        assert_eq!(stats.objects, 2);
        assert_eq!(stats.deltas, 1);
        assert_eq!(stats.packs, 1);

        let status = store_status().unwrap();
        assert_eq!(status.loose_objects, 0, "ingest must never create loose files");
        assert_eq!(status.packed_objects, 2);

        assert_eq!(
            file_utils::retrieve_object_by_hash(&base_object.hash).unwrap(),
            base_object.content
        );
        assert_eq!(
            file_utils::retrieve_object_by_hash(&target_object.hash).unwrap(),
            target_object.content
        );
    }

    /// An object already in the store is skipped, and an ingest that wrote nothing publishes
    /// nothing.
    #[test]
    fn store_ingest_skips_objects_the_store_already_holds() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::blob::Blob;

        let temp =
            std::env::temp_dir().join(format!("forklift-ingest-skip-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let mut object =
            LooseObjectBuilder::build_blob(&Blob { content: b"already here".to_vec() });
        object.store().unwrap();

        let mut ingest = StoreIngest::new().unwrap();
        assert_eq!(ingest.store(&object).unwrap(), IngestStored::AlreadyPresent);

        let stats = ingest.finish().unwrap();
        assert_eq!(stats.objects, 0);
        assert_eq!(stats.packs, 0, "an empty ingest must not publish an empty pack");
    }

    /// Fire-site c (the design's durable-taint wiring): `StoreIngest::finish`'s own trailing
    /// directory sync. Reverting the `file_utils::sync_dir_or_taint` wiring in `finish` back to a
    /// bare `file_utils::sync_dir(&self.folder)?` call kills this test — no taint file would
    /// exist to read back.
    #[test]
    #[cfg(unix)]
    fn store_ingest_finish_dir_sync_failure_taints_the_finalized_pack_files() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::blob::Blob;
        use crate::util::file_utils::SyncDirFaultGuard;
        use crate::util::taint_utils;

        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        taint_utils::activate();

        let temp =
            std::env::temp_dir().join(format!("forklift-ingest-taint-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = crate::globals::forklift_root();

        let object =
            LooseObjectBuilder::build_blob(&Blob { content: b"pack taint content".to_vec() });
        let mut ingest = StoreIngest::new().unwrap();
        assert_eq!(ingest.store(&object).unwrap(), IngestStored::Full);

        let _guard = SyncDirFaultGuard::failing("pack");
        let error = match ingest.finish() {
            Err(e) => e,
            Ok(_) => panic!("a blocked pack directory must fail `finish`'s trailing sync"),
        };
        assert!(error.contains("injected directory-sync failure"), "got: {}", error);

        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(!state.recorded.is_empty(), "a pack directory-sync failure must record a taint");
        for path in &state.recorded {
            assert!(path.starts_with("objects/pack"), "expected a pack path, got {:?}", path);
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// Fire-site e (durable-taint wiring): `import_transport_packs`'s own trailing directory
    /// sync — the same fire-site class as `StoreIngest::finish` above (a rename-then-sync
    /// publishing new pack pairs, feeding `does_object_exist`), reached from the far end of a
    /// network transfer rather than a local ingest. Reverting the `file_utils::sync_dir_or_taint`
    /// wiring back to a bare `file_utils::sync_dir(&folder)?` call kills this test.
    #[test]
    #[cfg(unix)]
    fn import_transport_packs_dir_sync_failure_taints_the_published_pack_files() {
        use crate::util::file_utils::SyncDirFaultGuard;
        use crate::util::taint_utils;

        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        taint_utils::activate();

        let temp =
            std::env::temp_dir().join(format!("forklift-transport-taint-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = crate::globals::forklift_root();

        // Build one native pack pair in a throwaway staging folder — `import_transport_packs`
        // takes a byte *stream* (as a network transfer would deliver), not a folder, so this
        // just produces the bytes it will read.
        let staging = temp.join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let mut builder = TransportPackBuilder::new(&staging).unwrap();
        let content = crate::util::object_utils::blob_bytes(b"import-transport-taint content");
        let hash = blake3::hash(&content).to_hex().to_string();
        builder.append_full(&hash, &content).unwrap();
        let artifacts = builder.finish().unwrap();
        assert_eq!(artifacts.len(), 1, "one full record must finalize into exactly one pack pair");

        let data_bytes = std::fs::read(&artifacts[0].data_path).unwrap();
        let index_bytes = std::fs::read(&artifacts[0].index_path).unwrap();
        let sections = vec![(data_bytes.len() as u64, index_bytes.len() as u64)];
        let mut combined = data_bytes;
        combined.extend_from_slice(&index_bytes);
        let mut reader = std::io::Cursor::new(combined);

        let _guard = SyncDirFaultGuard::failing("pack");
        let error = match import_transport_packs(&mut reader, &sections, |_, _| Ok(())) {
            Err(e) => e,
            Ok(_) => panic!("a blocked pack directory must fail the trailing sync"),
        };
        assert!(error.contains("injected directory-sync failure"), "got: {}", error);

        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(
            !state.recorded.is_empty(),
            "a transport-pack install directory-sync failure must record a taint"
        );
        for path in &state.recorded {
            assert!(path.starts_with("objects/pack"), "expected a pack path, got {:?}", path);
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    // A signature table's own folder sync, failing, records exactly the table it just put in
    // place. Mutation: hand the sync no paths → nothing is recorded, red.
    #[test]
    #[cfg(unix)]
    fn a_signature_table_dir_sync_failure_taints_the_written_table() {
        use crate::util::file_utils::SyncDirFaultGuard;
        use crate::util::taint_utils;

        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        taint_utils::activate();

        let temp = std::env::temp_dir()
            .join(format!("forklift-signature-table-taint-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = crate::globals::forklift_root();

        let entries = vec![([7u8; HASH_LEN], vec![1u8, 2, 3])];
        let _guard = SyncDirFaultGuard::failing("pack");
        let error = publish_signature_tables(&entries, 16)
            .expect_err("a blocked pack folder must fail the table's sync");
        assert!(error.contains("injected directory-sync failure"), "got: {}", error);

        let state = taint_utils::read_taints(&forklift).unwrap();
        let expected = PathBuf::from("objects")
            .join("pack")
            .join(format!("{}.sigs", signature_table::table_id(&entries)));
        assert_eq!(state.recorded.iter().collect::<Vec<_>>(), vec![&expected]);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    // A taint already standing refuses a bundle's pack install and a signature table's publish
    // before the first rename: the pack folder is left empty, its staged files gone.
    // Revert: drop the install's check → the pair lands (the re-check after the sync still
    // refuses) → red at the install row. Revert: drop the table's check, or keep its temp → red at
    // the table row.
    #[test]
    fn a_standing_taint_refuses_a_pack_install_and_a_table_publish_before_their_renames() {
        use crate::util::taint_utils;

        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        taint_utils::activate();

        let temp = std::env::temp_dir()
            .join(format!("forklift-pack-standing-taint-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = crate::globals::forklift_root();

        let staging = temp.join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let mut builder = TransportPackBuilder::new(&staging).unwrap();
        let content = crate::util::object_utils::blob_bytes(b"pack-standing-taint content");
        builder.append_full(blake3::hash(&content).to_hex().as_ref(), &content).unwrap();
        let artifacts = builder.finish().unwrap();
        let data_bytes = std::fs::read(&artifacts[0].data_path).unwrap();
        let index_bytes = std::fs::read(&artifacts[0].index_path).unwrap();
        let sections = vec![(data_bytes.len() as u64, index_bytes.len() as u64)];
        let mut combined = data_bytes;
        combined.extend_from_slice(&index_bytes);

        let taint = forklift.join("taint");
        std::fs::create_dir_all(&taint).unwrap();
        std::fs::write(
            taint.join("taint-99999-0"),
            taint_utils::taint_file_bytes(["objects/zz/preexisting"]),
        )
        .unwrap();
        let listing =
            || std::fs::read_dir(pack_folder()).map(|entries| entries.count()).unwrap_or(0);

        let error =
            match import_transport_packs(&mut std::io::Cursor::new(combined), &sections, |_, _| {
                Ok(())
            }) {
                Err(e) => e,
                Ok(_) => panic!("a standing taint must refuse the install"),
            };
        assert!(error.contains(taint_utils::GATE_TAINT_MARKER), "install: got: {}", error);
        assert_eq!(
            listing(),
            0,
            "install: a refused install publishes nothing and leaves no staged file"
        );

        let entries = vec![([7u8; HASH_LEN], vec![1u8, 2, 3])];
        let error = publish_signature_tables(&entries, 16)
            .expect_err("a standing taint must refuse the table");
        assert!(error.contains(taint_utils::GATE_TAINT_MARKER), "table: got: {}", error);
        assert_eq!(listing(), 0, "table: a refused publish renames nothing and leaves no temp");

        // A run's first store pack is refused before its renames; a later one is not, since a
        // refusal there would skip the run's one folder sync and leave the packs before it
        // visible, not durable, and named by no taint.
        // Revert: re-check before every pack's renames → the later pack is refused → red.
        let compressed = zstd::encode_all(&b"blob 1\0x"[..], 0).unwrap();
        let mut writer = PackWriter::new(PackPlace::Store).unwrap();
        writer.append_full([9u8; HASH_LEN], &compressed, None).unwrap();
        let error =
            writer.finalize(&[]).err().expect("a standing taint must refuse a run's first pack");
        assert!(error.contains(taint_utils::GATE_TAINT_MARKER), "first pack: got: {}", error);
        assert_eq!(listing(), 0, "first pack: a refused pack renames nothing and leaves no temp");

        let mut writer = PackWriter::new(PackPlace::Store).unwrap();
        writer.append_full([9u8; HASH_LEN], &compressed, None).unwrap();
        let earlier = [DurablePath::pack("earlier"), DurablePath::pack_index("earlier")];
        let finalized =
            writer.finalize(&earlier).expect("a run's later pack is published under the taint");
        assert!(
            finalized.files.iter().all(|path| path.exists()),
            "later pack: {:?}",
            finalized.files
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    // A store pack is written in the active pack folder and renamed to its durable paths there; a
    // staging pack stays in its own folder and records none.
    #[test]
    fn a_store_pack_lands_at_its_durable_paths_and_a_staging_pack_in_its_own_folder() {
        let temp = std::env::temp_dir()
            .join(format!("forklift-pack-durable-place-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        let _scope = StorageRootScope::enter(&temp);
        let elsewhere = temp.join("elsewhere").join(FOLDER_NAME_PACK);
        std::fs::create_dir_all(&elsewhere).unwrap();
        let active = temp.join(".forklift").join("objects").join("pack");
        std::fs::create_dir_all(&active).unwrap();
        let compressed = zstd::encode_all(&b"blob 1\0x"[..], 0).unwrap();

        let mut writer = PackWriter::new(PackPlace::Store).unwrap();
        writer.append_full([9u8; HASH_LEN], &compressed, None).unwrap();
        let finalized = writer.finalize(&[]).unwrap();
        assert!(
            finalized
                .files
                .iter()
                .all(|path| path.parent() == Some(active.as_path()) && path.exists()),
            "a store pack is in the active pack folder: {:?}",
            finalized.files
        );
        assert_eq!(
            finalized.durable.iter().map(|path| path.as_path().to_path_buf()).collect::<Vec<_>>(),
            finalized.files
        );

        let mut writer = PackWriter::new(PackPlace::Staging(elsewhere.clone())).unwrap();
        writer.append_full([9u8; HASH_LEN], &compressed, None).unwrap();
        let finalized = writer.finalize(&[]).unwrap();
        assert!(
            finalized
                .files
                .iter()
                .all(|path| path.parent() == Some(elsewhere.as_path()) && path.exists()),
            "a staging pack is in its own folder: {:?}",
            finalized.files
        );
        assert!(finalized.durable.is_empty(), "a staging pack records no durable path");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    // A pack or signature table that fails before it is published removes its temps: a writer
    // dropped after an error, a finalize whose index write fails, and a table write that fails.
    // A full disk would otherwise stay full for a day, until the stale-temp sweep.
    // Revert: hand the data temp off when the writer is made, the index temp before its write, or
    // the table temp before its write → that case leaves a `.compact-` file → red.
    #[test]
    fn a_pack_or_table_that_fails_before_publishing_leaves_no_temp() {
        let temp =
            std::env::temp_dir().join(format!("forklift-pack-failed-temp-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        let _scope = StorageRootScope::enter(&temp);
        let active = temp.join(".forklift").join("objects").join("pack");
        std::fs::create_dir_all(&active).unwrap();
        let listing = || {
            std::fs::read_dir(&active)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>()
        };
        let compressed = zstd::encode_all(&b"blob 1\0x"[..], 0).unwrap();

        let mut writer = PackWriter::new(PackPlace::Store).unwrap();
        writer.append_full([9u8; HASH_LEN], &compressed, None).unwrap();
        assert_eq!(
            listing().len(),
            1,
            "dropped writer: the data temp exists while the writer does"
        );
        drop(writer);
        assert_eq!(listing(), Vec::<std::ffi::OsString>::new(), "dropped writer: no temp is left");

        let mut writer = PackWriter::new(PackPlace::Store).unwrap();
        writer.append_full([9u8; HASH_LEN], &compressed, None).unwrap();
        let error = {
            let _fault = crate::util::file_utils::TempWriteFaultGuard::failing();
            writer.finalize(&[]).err().expect("a failed index write fails the pack")
        };
        assert!(
            error.contains("No space left on device (injected)"),
            "failed index: got {}",
            error
        );
        assert_eq!(
            listing(),
            Vec::<std::ffi::OsString>::new(),
            "failed index: neither temp is left"
        );

        let entries = vec![([7u8; HASH_LEN], vec![1u8, 2, 3])];
        let error = {
            let _fault = crate::util::file_utils::TempWriteFaultGuard::failing();
            publish_signature_tables(&entries, 16)
                .expect_err("a failed table write fails the publish")
        };
        assert!(
            error.contains("No space left on device (injected)"),
            "failed table: got {}",
            error
        );
        assert_eq!(listing(), Vec::<std::ffi::OsString>::new(), "failed table: no temp is left");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// Under a root whose name is not UTF-8, the object store's readers name the folders its
    /// writers write in, and the per-warehouse caches keep it apart from a root whose name differs
    /// only in that byte. The roots are paths, never lossy strings. Only paths are built, so the
    /// root need not exist (APFS will not create one).
    #[cfg(unix)]
    #[test]
    fn readers_writers_and_cache_keys_agree_under_a_root_that_is_not_utf8() {
        use std::os::unix::ffi::OsStrExt;

        let hash = "ab".repeat(32);
        let root =
            std::env::temp_dir().join(std::ffi::OsStr::from_bytes(b"forklift-not-utf8-\xff"));
        let other =
            std::env::temp_dir().join(std::ffi::OsStr::from_bytes(b"forklift-not-utf8-\xfe"));
        let (key, read_key, graph) = {
            let _scope = StorageRootScope::enter(&root);
            let objects = root.join(".forklift").join("objects");

            assert_eq!(file_utils::get_path_objects_root(), objects, "the objects root");
            assert_eq!(
                file_utils::get_path_graph_root(),
                root.join(".forklift").join("graph"),
                "the graph root"
            );
            assert_eq!(
                file_utils::get_path_for_object_file(&hash).unwrap(),
                objects.join("ab").join("ab".repeat(31)),
                "a loose object's read path"
            );
            assert_eq!(
                DurablePath::loose_object(&hash).unwrap().as_path(),
                file_utils::get_path_for_object_file(&hash).unwrap(),
                "a loose object is read where it is written"
            );
            for durable in [
                DurablePath::pack("p"),
                DurablePath::pack_index("p"),
                DurablePath::signature_table("p"),
            ] {
                assert_eq!(
                    durable.as_path().parent(),
                    Some(objects.join("pack").as_path()),
                    "{:?}",
                    durable.as_path()
                );
                assert_eq!(
                    durable.as_path().parent(),
                    Some(pack_folder().as_path()),
                    "{:?}",
                    durable.as_path()
                );
            }
            assert_eq!(
                PackPlace::Store.folder(),
                objects.join("pack"),
                "a store pack writer's folder"
            );
            (
                PackSetLocation::current().key,
                file_utils::read_cache_key(&hash),
                file_utils::get_path_graph_root(),
            )
        };

        let _scope = StorageRootScope::enter(&other);
        assert_ne!(PackSetLocation::current().key, key, "the pack registry key");
        assert_ne!(file_utils::read_cache_key(&hash), read_key, "the read cache key");
        assert_ne!(file_utils::get_path_graph_root(), graph, "the graph root");
    }

    /// An incoming pack holding an object in a second spelling (here, padding before its header's
    /// null) is refused whole: each reconstructed object is held to the same policy as a stored one.
    ///
    /// Revert: let `enforce_header_policy` pass a malformed header → the pack is installed.
    #[test]
    fn import_transport_packs_refuses_an_object_whose_header_does_not_peek() {
        let temp = std::env::temp_dir()
            .join(format!("forklift-transport-malformed-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        // A blob whose header carries a padding byte before its null.
        let mut content = crate::util::object_utils::blob_bytes(b"padded header");
        let null_at = content.iter().position(|&byte| byte == 0).unwrap();
        content.insert(null_at, b'X');
        let hash = blake3::hash(&content).to_hex().to_string();

        let staging = temp.join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let mut builder = TransportPackBuilder::new(&staging).unwrap();
        builder.append_full(&hash, &content).unwrap();
        let artifacts = builder.finish().unwrap();

        let data_bytes = std::fs::read(&artifacts[0].data_path).unwrap();
        let index_bytes = std::fs::read(&artifacts[0].index_path).unwrap();
        let sections = vec![(data_bytes.len() as u64, index_bytes.len() as u64)];
        let mut combined = data_bytes;
        combined.extend_from_slice(&index_bytes);

        let error =
            match import_transport_packs(&mut std::io::Cursor::new(combined), &sections, |_, _| {
                Ok(())
            }) {
                Err(error) => error,
                Ok(_) => panic!("a pack holding a malformed object must be refused"),
            };
        assert!(
            error.contains("not a well-formed object") && error.contains("null byte"),
            "got: {}",
            error
        );
        assert!(
            !crate::util::file_utils::does_object_exist(&hash).unwrap(),
            "the object must not be installed"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn compact_packs_loose_objects_and_reads_them_back() {
        let temp = std::env::temp_dir().join(format!("forklift-pack-test-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        // Three objects with real Blake3 hashes so the fan-out and index keys are valid.
        let contents: Vec<Vec<u8>> =
            vec![b"first object".to_vec(), b"second".to_vec(), vec![7u8; 5000]];
        let hashes: Vec<String> =
            contents.iter().map(|c| blake3::hash(c).to_hex().to_string()).collect();

        for (hash, content) in hashes.iter().zip(&contents) {
            store_loose(hash, content);
        }

        let stats = compact(false, false, false, &Progress::NONE).unwrap();
        assert_eq!(stats.objects_packed, 3);
        assert_eq!(stats.packs_written, 1);
        assert_eq!(stats.loose_removed, 3);
        // Regression guard: the corrupt-loose classifier must never fire on healthy objects.
        assert_eq!(stats.corrupt_skipped, 0);

        // The loose files are gone...
        for hash in &hashes {
            let (folder, file_name) = file_utils::get_path_for_object(hash).unwrap();
            assert!(
                !Path::new(&folder).join(&file_name).exists(),
                "loose object should be removed after packing"
            );
        }

        // ...but every object still reads back byte-for-byte from the packs.
        for (hash, content) in hashes.iter().zip(&contents) {
            assert!(is_in_packs(hash).unwrap(), "packed object should be found");
            assert_eq!(packs_verified(hash), *content);
        }

        // A hash in no pack is a clean miss, not an error.
        let absent = blake3::hash(b"absent").to_hex().to_string();
        assert!(!is_in_packs(&absent).unwrap());
        assert!(matches!(retrieve_from_packs(&absent).unwrap(), PackRetrieval::NotLocated));

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// An uppercase spelling of a real hash gets the same answer whether the object is loose or
    /// packed, on every file system: refused, because the store answers for the lowercase
    /// spelling alone. Before, the pack index decoded it case-insensitively (present), and the
    /// loose path used its characters as-is (present on a case-insensitive file system, absent on
    /// a case-sensitive one).
    ///
    /// Revert: `file_utils::is_object_hash_or_prefix` accepts uppercase → the loose probe answers
    /// `Ok` (true on macOS, false on Linux) → red at the loose assertion. Revert: `hash_to_bytes`
    /// decodes uppercase → the packed probe answers `Ok(true)` → red at the packed assertion.
    #[test]
    fn an_uppercase_hash_is_refused_alike_loose_and_packed() {
        let temp = std::env::temp_dir().join(format!("forklift-pack-case-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let content = b"a hash spelled two ways".to_vec();
        let hash = blake3::hash(&content).to_hex().to_string();
        let upper = hash.to_ascii_uppercase();
        assert_ne!(upper, hash, "the hash must carry a letter for the probe to mean anything");

        store_loose(&hash, &content);
        assert!(file_utils::does_object_exist(&hash).unwrap(), "the loose object is present");
        let loose = file_utils::does_object_exist(&upper);
        assert!(loose.is_err(), "loose: an uppercase spelling is refused, got {:?}", loose);

        compact(false, false, false, &Progress::NONE).unwrap();
        let (folder, file_name) = file_utils::get_path_for_object(&hash).unwrap();
        assert!(!Path::new(&folder).join(&file_name).exists(), "the object is now packed only");
        assert!(file_utils::does_object_exist(&hash).unwrap(), "the packed object is present");
        assert!(
            !is_in_packs(&upper).unwrap(),
            "the pack index does not decode an uppercase spelling"
        );
        let packed = file_utils::does_object_exist(&upper);
        assert!(packed.is_err(), "packed: an uppercase spelling is refused, got {:?}", packed);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A loose object listed under a respelled fan-out folder (`AB/…`) is packed under its
    /// lowercase hash wherever reads open it there (a case-insensitive file system), and left
    /// alone wherever they do not.
    ///
    /// Revert: the enumeration drops respelled entries (`file_utils::canonical_loose_entry` →
    /// `None`) → it is never packed → red on macOS and Windows. Revert: the enumeration lowercases
    /// without the identity check → a stranger is packed → red on Linux.
    #[test]
    fn compact_packs_a_respelled_loose_object_exactly_where_reads_reach_it() {
        let temp =
            std::env::temp_dir().join(format!("forklift-pack-respelled-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let (hash, content) = (0..)
            .map(|i| format!("respelled {}", i).into_bytes())
            .map(|content| (blake3::hash(&content).to_hex().to_string(), content))
            .find(|(hash, _)| hash[..2].bytes().any(|b| b.is_ascii_alphabetic()))
            .unwrap();
        store_loose(&hash, &content);

        let (folder, file_name) = file_utils::get_path_for_object(&hash).unwrap();
        let upper = Path::new(&folder).with_file_name(hash[..2].to_ascii_uppercase());
        file_utils::rename(&folder, &upper).unwrap();
        let folds = Path::new(&folder).join(&file_name).exists();

        compact(false, false, false, &Progress::NONE).unwrap();

        assert_eq!(
            is_in_packs(&hash).unwrap(),
            folds,
            "packed exactly where reads reach it (folds: {})",
            folds
        );
        assert_eq!(upper.join(&file_name).exists(), !folds, "the loose entry goes once packed");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn compact_skips_a_loose_object_whose_content_does_not_hash_to_its_filename() {
        // Pins P1 (the ingress invariant): nothing enters a pack under a hash it does not hash
        // to. `enumerate_loose_objects` addresses a loose object by its *filename*; this test
        // writes bytes at a good address that decode cleanly but hash to something else
        // entirely (the class `object_utils::verify_object_bytes` exists to catch).
        let temp = std::env::temp_dir()
            .join(format!("forklift-pack-corrupt-loose-hash-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        // The plaintext must be neither chunk- nor parcel-shaped, or the chunk-skip (unrelated
        // to this fix) would swallow it under a revert of the fix and this test would go falsely
        // green. Self-checking rather than assumed.
        let wrong_plaintext = b"wrong bytes entirely".to_vec();
        assert!(
            !is_chunk(&wrong_plaintext) && !is_parcel(&wrong_plaintext),
            "the corrupt plaintext must not look like a chunk or a parcel, or the chunk-skip masks this test"
        );

        // `good_hash` is a genuine hash (of content this test never actually stores) -- what
        // matters is only that it is a valid, well-formed loose-object address whose file holds
        // the wrong content.
        let good_hash =
            blake3::hash(b"the content this address actually belongs to").to_hex().to_string();
        let (folder, file_name) = file_utils::get_path_for_object(&good_hash).unwrap();
        let corrupt_path = Path::new(&folder).join(&file_name);
        let compressed = zstd::encode_all(wrong_plaintext.as_slice(), 0).unwrap();
        file_utils::write_object_to_file(
            &crate::util::taint_utils::DurablePath::loose_object(&good_hash).unwrap(),
            compressed,
        )
        .unwrap();

        let genuine_content = b"a genuine sibling object".to_vec();
        let genuine_hash = blake3::hash(&genuine_content).to_hex().to_string();
        store_loose(&genuine_hash, &genuine_content);

        let stats = compact(false, false, false, &Progress::NONE).unwrap();

        assert!(
            corrupt_path.exists(),
            "a corrupt loose object must be left in place, never deleted"
        );
        assert!(
            !is_in_packs(&good_hash).unwrap(),
            "corrupt bytes must never enter a pack under an address they do not hash to"
        );
        assert_eq!(stats.corrupt_skipped, 1);

        // The genuine sibling in the same batch is unaffected.
        assert_eq!(stats.objects_packed, 1);
        assert!(is_in_packs(&genuine_hash).unwrap());
        assert_eq!(packs_verified(&genuine_hash), genuine_content);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn compact_skips_a_loose_object_that_does_not_even_decode_as_zstd() {
        // Pins clause (a) (a decode failure is a skip, not an abort) and the auto-maintenance
        // silent-fail for a standalone corrupt object: before this fix, one garbage loose object
        // aborted the *entire* compact via `?` -- and auto-maintenance drops that error
        // (`crates/forklift/src/commands/maintenance.rs`), so one bad file silently wedged
        // background housekeeping for the whole store.
        let temp = std::env::temp_dir()
            .join(format!("forklift-pack-corrupt-loose-decode-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        // A valid 64-hex address (so it is enumerated as a loose object at all) whose file holds
        // bytes that are not a zstd frame in the first place.
        let garbage_hash = "a".repeat(64);
        let (folder, file_name) = file_utils::get_path_for_object(&garbage_hash).unwrap();
        let garbage_path = Path::new(&folder).join(&file_name);
        file_utils::write_object_to_file(
            &crate::util::taint_utils::DurablePath::loose_object(&garbage_hash).unwrap(),
            b"not a zstd frame at all".to_vec(),
        )
        .unwrap();

        let genuine_content = b"a second genuine object".to_vec();
        let genuine_hash = blake3::hash(&genuine_content).to_hex().to_string();
        store_loose(&genuine_hash, &genuine_content);

        let result = compact(false, false, false, &Progress::NONE);
        assert!(
            result.is_ok(),
            "one corrupt loose object must not abort the whole compact, got {:?}",
            result
        );
        let stats = result.unwrap();
        assert_eq!(stats.corrupt_skipped, 1);

        assert!(garbage_path.exists(), "the undecodable file must be left in place, never deleted");
        assert!(!is_in_packs(&garbage_hash).unwrap());

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn compact_skips_a_correctly_addressed_over_ceiling_giant_loose_object() {
        // INV-5 (site B wiring): a blob of MAX_OBJECT_BYTES + 1 zero bytes, stored at the exact
        // fan-out path its own (uncompressed) content's hash encodes — a genuine, correctly-
        // addressed object, not a corrupt one. It is not corruption (`corrupt_skipped` must stay
        // 0), and it must never enter a pack: a bounded decode cannot produce the bytes to pack
        // it in the first place. Mutation: revert *only* `read_target`'s Loose-branch mapping so
        // `OverCeiling` folds back into decoding-and-packing (as it did before this fix) — the
        // giant fully decodes, verifies, gets packed, and its loose file is swept once the pack
        // is durable — every assertion below flips.
        let temp = std::env::temp_dir()
            .join(format!("forklift-pack-over-ceiling-loose-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let giant = vec![0u8; object_utils::MAX_OBJECT_BYTES + 1];
        let giant_hash = blake3::hash(&giant).to_hex().to_string();
        store_loose(&giant_hash, &giant);
        let (folder, file_name) = file_utils::get_path_for_object(&giant_hash).unwrap();
        let giant_path = Path::new(&folder).join(&file_name);

        let stats = compact(false, false, false, &Progress::NONE).unwrap();

        assert_eq!(stats.over_ceiling_skipped, 1);
        assert_eq!(stats.corrupt_skipped, 0, "a grandfathered giant is not corruption");
        assert!(
            giant_path.exists(),
            "an over-ceiling loose object must be left in place, never deleted"
        );
        assert!(
            !is_in_packs(&giant_hash).unwrap(),
            "a bounded decode must never produce the bytes to pack an over-ceiling object"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn compact_redelta_aborts_on_a_corrupt_packed_record_leaving_the_old_pack_in_place() {
        // Pins I3: the corrupt-loose skip is scoped to loose objects only, never to a packed
        // record reached through `Source::Reconstruct`. A corrupt loose object is a safe skip
        // (the file survives, still fetchable); an already-packed live object hit by `--redelta`
        // may have no other recoverable copy at all, so silently dropping it would be real data
        // loss, not a safe skip. That path must still abort the whole compact.
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let temp = std::env::temp_dir()
            .join(format!("forklift-pack-redelta-abort-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        // A minimal *reachable* history -- one blob, its tree, one parentless parcel, `main`'s
        // head pointed at it -- so `compact --all`'s live-set walk (`gc_utils::collect_live_set`)
        // keeps these objects instead of collecting them as garbage.
        let mut blob =
            LooseObjectBuilder::build_blob(&Blob { content: b"a small tracked file\n".to_vec() });
        blob.store().unwrap();

        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        tree.add_child(TreeItem::new(
            "file.txt".to_string(),
            blob.hash.clone(),
            DirEntryType::Normal,
        ));
        let mut tree_object = LooseObjectBuilder::build_tree(&tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("base".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::update_pallet_head(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        // Incremental compact: no live-set filtering, packs everything loose. This also runs
        // `compact`'s own commit-graph build (unconditional, every call) over `main`'s new head,
        // which reads (and process-globally caches) the parcel and tree bytes -- so the object
        // this test corrupts below must be the blob: the one object in this fixture the graph
        // build never reads, so the read cache is never warmed with its pre-corruption bytes and
        // the corruption below is guaranteed to actually reach disk on the next read.
        let stats = compact(false, false, false, &Progress::NONE).unwrap();
        assert_eq!(stats.objects_packed, 3);

        let pack_path = std::fs::read_dir(pack_folder())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some(FILE_EXTENSION_PACK_DATA))
            .expect("compact should have written one pack file");

        // Locate the blob's own record (index lookup only -- never reads/decodes it, so this
        // cannot itself warm the read cache) and flip a byte in its *data* region: past the
        // record's 1-byte kind tag, i.e. inside its zstd payload, never in the pack header or
        // the index.
        let blob_hash_bytes = hash_to_bytes(&blob.hash).unwrap();
        let (blob_offset, blob_len) = loaded_packs()
            .unwrap()
            .packs
            .iter()
            .find_map(|pack| pack.locate(&blob_hash_bytes).found())
            .expect("the blob must be packed");

        let mut data = std::fs::read(&pack_path).unwrap();
        let flip_at = blob_offset as usize + 1;
        assert!(
            (flip_at as u64) < blob_offset + blob_len,
            "the flip must land inside the blob's own record"
        );
        data[flip_at] ^= 0xFF;
        // Drop the mmap'd pack registry *before* rewriting the pack file: on Windows a file with a
        // user-mapped section open cannot be written (os error 1224) — the same handle constraint
        // `compact`'s own drop-before-delete guards against. `compact(true, true)` below reloads.
        invalidate_cache();
        std::fs::write(&pack_path, &data).unwrap();

        // `--all --redelta` forces every live packed object through `Source::Reconstruct` (see
        // `collect_targets`) -- the same path a dropped-base repack already uses -- never
        // `Source::Loose`, so this can never become `CorruptLoose`.
        let result = compact(true, true, true, &Progress::NONE);
        assert!(
            result.is_err(),
            "a corrupt packed record reached via Reconstruct must abort, not skip"
        );
        assert!(
            pack_path.exists(),
            "abort must precede old-pack removal -- the corrupt pack must survive"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-55 pinning test (spike — expected RED on `main`, no fix applied yet). `collect_targets`'s
    /// first-pack-wins dedup (its `!seen.insert(hash)` check) takes whichever pack enumerates first
    /// for a live object present in more than one pack, and that record is copied **verbatim** —
    /// `Source::CopyRecord`, resolved via `compact`'s own `Source::CopyRecord` arm (`slice` then
    /// `append_raw_record`) — never reconstructed, never hash-checked (see `read_target`'s
    /// `Source::CopyRecord => Err(...)` arm: a `CopyRecord` target is never even routed through the
    /// read/verify path `Source::Loose` and `Source::Reconstruct` both go through). If the winning
    /// copy happens to be a corrupt one and a byte-correct copy exists in a different pack, the
    /// corrupt copy is carried into the new pack and *every* old pack — including the one holding
    /// the good copy — is deleted once the repack "succeeds" (the old-pack list `collect_targets`
    /// builds, removed by `compact`'s own old-pack sweep at the end). Silent, permanent data loss.
    ///
    /// The fixture: a live blob X, packed normally by a first `compact --all` into a genuine pack
    /// (pack A, a full record — X is the only object of its kind here, so there is nothing for it
    /// to delta against). A byte-for-byte duplicate of pack A is then made under a stem
    /// (`0000...-dup`) that is lexicographically before pack A's own content-hashed (blake3 hex)
    /// stem, forcing the duplicate to enumerate first (`load_packs_from_disk`'s file-name sort,
    /// whose own comment calls out this exact test shape). One byte is flipped inside the
    /// duplicate's copy of X's record *payload*, strictly past the record's 1-byte kind tag — so
    /// the kind byte (`RECORD_FULL`) survives and this stays a full record, never a delta. A delta
    /// corruption would instead trip the dropped-base rescue in `collect_targets` (the base is not
    /// in the live set, so the target is demoted to `Source::Reconstruct`, which *is*
    /// read-verified) and PR #76's exhaustive-verified-read fall-through — passing for the wrong
    /// reason. The duplicate's index tiles are left untouched, so it still loads and validates as
    /// an ordinary pack (index validation never inspects record shape) — modeling honest
    /// bitrot, not an unloadable pack.
    ///
    /// Contract asserted here — deliberately, not just "no crash": this fixture has a verifiable
    /// byte-correct copy of X sitting in pack A, so the repack is required to succeed *and*
    /// consolidate down to one pack, with X reading back correctly afterward. This test would fail
    /// just as loudly if the remedy were a fail-closed abort that left both packs in place: a good
    /// copy was available, so refusing to repack would mean leaving recoverable data unconsolidated,
    /// not avoiding data loss. Abort-and-preserve is the correct response only when *no* copy
    /// verifies at all — see
    /// `compact_redelta_aborts_on_a_corrupt_packed_record_leaving_the_old_pack_in_place` above,
    /// where there is exactly one copy and it is corrupt. Do not relax this test to accept a
    /// refusal.
    ///
    /// Every readback below is checked against `expected` -- the *framed* bytes
    /// `LooseObjectBuilder::build_blob` actually hashed and stored (its header, then the raw
    /// content), never the raw bytes handed to `Blob { content }` directly. Those are not the same:
    /// `build_blob` writes a header ahead of the content before hashing, so what a correct read
    /// returns, and what the hash actually addresses, is the framed form. This is the same
    /// convention `object_utils`'s large-object streaming round-trip test already follows (it
    /// captures the built object's own `.content`, not its caller-supplied input, as the value
    /// every readback is compared against) -- diverging from it here once already produced a test
    /// that could never go green: on `main` this fixture is red at the terminal `.expect()` (an
    /// `Err`, the FORK-55 symptom), which happens to short-circuit *before* a since-removed
    /// raw-bytes comparison would have also failed, on unrelated grounds, every single time --
    /// including against a correct fix. A pinning test that cannot go green even against a correct
    /// fix is not a falsifier at all.
    ///
    /// Expected outcome on `main`: a second `compact --all` picks the corrupt duplicate's record for
    /// X (it enumerates first), carries it forward unverified, and deletes pack A along with the
    /// duplicate — so X is unreadable afterward even though a byte-correct copy existed moments
    /// before the second `compact --all` ran, and `compact` itself reports success throughout (no
    /// error, no diagnostic).
    #[test]
    fn a_repack_must_not_carry_a_corrupt_duplicate_record_over_a_good_copy() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let temp = std::env::temp_dir()
            .join(format!("forklift-fork55-dup-corrupt-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();

        // Minimal reachable history: one blob (the object under test), its tree, one parentless
        // parcel, `main`'s head pointed at it. The blob is the object this fixture corrupts below
        // -- `compact`'s own unconditional commit-graph build reads (and process-globally caches)
        // the parcel and tree bytes on every call, so those two must stay untouched for the
        // corruption to actually be observed on the final read; see the identical reasoning in
        // `compact_redelta_aborts_on_a_corrupt_packed_record_leaving_the_old_pack_in_place`, just
        // above.
        let original_content =
            b"the true original content of X -- only these exact bytes are correct\n".to_vec();
        let mut blob = LooseObjectBuilder::build_blob(&Blob { content: original_content });
        blob.store().unwrap();
        let x_hash = blob.hash.clone();
        // What a correct read of X actually returns and hashes to -- see the doc comment above for
        // why this, not the raw bytes given to `Blob { content }` above, is every readback's
        // comparand.
        let expected = blob.content.clone();

        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        tree.add_child(TreeItem::new("x.txt".to_string(), x_hash.clone(), DirEntryType::Normal));
        let mut tree_object = LooseObjectBuilder::build_tree(&tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("base".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::update_pallet_head(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        // First `compact --all`: X is live (reachable from `main`'s head), so it is packed into a
        // genuine pack -- pack A. No existing packs yet, so nothing here is a `CopyRecord`; this
        // just gets X (and its tree/parcel) off loose and into a real pack the way any first
        // `compact --all` would.
        let first = compact(true, false, true, &Progress::NONE).unwrap();
        assert_eq!(first.objects_packed, 3, "sanity: blob + tree + parcel all packed");
        assert!(
            !is_stored_as_delta(&x_hash),
            "sanity: X must land as a full record for this fixture -- a delta would exercise a \
            different (already-guarded) path, see the doc comment above"
        );

        let folder = pack_folder();
        let pack_a_data = std::fs::read_dir(&folder)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some(FILE_EXTENSION_PACK_DATA))
            .expect("compact should have written one pack file");
        let pack_a_stem = pack_a_data.file_stem().unwrap().to_str().unwrap().to_string();
        let pack_a_index = pack_a_data.with_extension(FILE_EXTENSION_PACK_INDEX);

        // Byte-copy pack A's data+index to a stem that sorts before pack A's own (content-hashed,
        // lowercase-hex) stem -- both files copied verbatim, so the duplicate is initially a valid,
        // loadable pack, byte-identical to A.
        let dup_stem = "0000000000000000000000000000000000000000000000000000000000000000-dup";
        assert!(
            dup_stem < pack_a_stem.as_str(),
            "sanity: the duplicate's stem must sort before pack A's for the load order this test needs"
        );
        let dup_data = folder.join(format!("{}.{}", dup_stem, FILE_EXTENSION_PACK_DATA));
        let dup_index = folder.join(format!("{}.{}", dup_stem, FILE_EXTENSION_PACK_INDEX));
        std::fs::copy(&pack_a_data, &dup_data).unwrap();
        std::fs::copy(&pack_a_index, &dup_index).unwrap();

        // Corrupt the duplicate: flip one byte inside X's record *payload*, strictly past its
        // 1-byte kind tag (so the kind byte -- RECORD_FULL -- survives; see the doc comment above
        // for why this must stay a full record, never a delta). The index tiles are left untouched,
        // so the duplicate still loads and validates normally.
        let x_hash_bytes = hash_to_bytes(&x_hash).unwrap();
        invalidate_cache();
        let (x_offset, x_len) = loaded_packs()
            .unwrap()
            .packs
            .iter()
            .find_map(|pack| pack.locate(&x_hash_bytes).found())
            .expect("X must be packed");
        let mut dup_bytes = std::fs::read(&dup_data).unwrap();
        let flip_at = x_offset as usize + 1;
        assert!((flip_at as u64) < x_offset + x_len, "the flip must land inside X's own record");
        dup_bytes[flip_at] ^= 0xFF;
        // Drop the mmap'd pack registry *before* rewriting the pack file: on Windows a file with a
        // user-mapped section open cannot be written -- the same handle constraint `compact`'s own
        // drop-before-delete guards against (see the redelta-abort test above).
        invalidate_cache();
        std::fs::write(&dup_data, &dup_bytes).unwrap();

        // Sanity: the duplicate pack loads normally (honest bitrot, not an unloadable pack) and
        // enumerates before pack A, so the fixture actually forces the ordering this test needs.
        invalidate_cache();
        {
            let loaded = loaded_packs().unwrap();
            assert_eq!(loaded.packs.len(), 2, "sanity: both packs must load");
            assert_eq!(
                loaded.packs[0].data_path, dup_data,
                "sanity: the corrupt duplicate must enumerate first"
            );
            assert!(
                loaded.quarantined.is_empty(),
                "sanity: the corrupt duplicate must still load, not quarantine"
            );
            // `loaded` holds an `Arc<PackSet>` whose `LoadedPack`s mmap both `dup_data` and
            // `pack_a_data`. It must not outlive this block: the second `compact` call below
            // renames over pack A's path and removes the old packs, and on Windows a file with a
            // mapped section still open cannot be renamed or deleted -- the same handle constraint
            // `compact`'s own `drop(source_packs)` guards against (see its comment). Scoping the
            // block, rather than a bare `drop(loaded)` at the end of the function, is what keeps
            // that true regardless of what gets added below in the future.
        }

        // Central premise, asserted directly rather than left implicit: X is still readable, with
        // its original bytes, right up to the moment the second `compact --all` runs -- both packs
        // present, corruption already written to the duplicate. Without this, a final-read failure
        // below could not distinguish "the repack destroyed the good copy" (the FORK-55 defect
        // this test pins) from "the corruption already broke reads with both packs present" (a
        // regression in the exhaustive verified read PR #76 added) -- this fixture would then pass
        // for the wrong reason if that read path ever regressed. Uncached for the same reason the
        // final read below is: see its own comment.
        let pre_repack = file_utils::retrieve_object_by_hash_uncached(&x_hash)
            .expect("X must still be readable before the repack, with both packs (good and corrupt) present");
        assert_eq!(
            pre_repack, expected,
            "X must read back its original bytes before the repack runs"
        );

        // Second `compact --all`: re-enumerates both packs. X is live and present in both;
        // `collect_targets`'s first-pack-wins dedup takes the corrupt duplicate's record (it
        // enumerates first) and copies it verbatim -- never reconstructed, never hash-checked on
        // this path. Every old pack (the duplicate *and* pack A, the good copy) is deleted once
        // this repack completes.
        let second = compact(true, false, true, &Progress::NONE).unwrap();
        assert_eq!(
            second.objects_packed, 3,
            "sanity: the repack still carries all three live objects forward"
        );

        // The repack did happen: the duplicate's own (distinctly-named) files are gone, and only
        // one pack file remains. Note this does *not* assert `!pack_a_data.exists()`: the new
        // pack's filename is layout-*derived* (`compute_pack_id`, hashed from each record's
        // `(hash, offset, length)` triple, never its bytes -- see the doc comment there), and this
        // fixture's corrupted byte changes neither hash, offset, nor length, so the repack's
        // deterministic layout lands the new pack on the exact same filename pack A already had --
        // the corrupted content is written straight over pack A's own path (`compact`'s old-pack
        // sweep has its own idempotent-rename skip, which exists for the *legitimate*
        // unchanged-repack case, and is what leaves that filename looking untouched while its
        // bytes underneath are now the corrupt copy's). A different fixture shape could easily
        // land the new pack on a fresh name instead -- either way, the good bytes are gone the
        // moment this repack completes.
        assert!(
            !dup_data.exists(),
            "sanity: the duplicate pack's own files must be gone after the repack"
        );
        let packs_remaining: Vec<PathBuf> = std::fs::read_dir(&folder)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some(FILE_EXTENSION_PACK_DATA))
            .collect();
        assert_eq!(
            packs_remaining.len(),
            1,
            "sanity: the repack must have consolidated down to exactly one pack file, got {:?}",
            packs_remaining
        );

        // The claim under test: X must still read back correctly after the repack consolidated the
        // duplicate and the good pack together. Uncached on purpose -- X's *loose* bytes were read
        // (and so cached) while packing it in the first `compact --all` above; going through the
        // ordinary cached `retrieve_object_by_hash` here could serve that stale-but-correct cache
        // entry instead of actually exercising the post-repack pack read this test is pinning.
        let read_back = file_utils::retrieve_object_by_hash_uncached(&x_hash)
            .expect("X must still be readable after the repack consolidated the duplicate and the good pack together");
        assert_eq!(
            read_back, expected,
            "X must read back its original, correct bytes after the repack"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-55, T1b (§5 I1) — loose-vs-pack: a corrupt *loose* duplicate of a live packed hash
    /// must not shadow the good packed copy. Mechanism (iii)'s falsifier: before the fix, the
    /// loose loop in `collect_targets` seeds `seen` first, so a corrupt loose duplicate wins the
    /// dedup unconditionally, the packed (good) record is skipped, and the old pack holding it is
    /// deleted -- `CorruptLoose` then also skips the loose copy itself (never packed, never
    /// deleted), so the net result is a store whose only surviving copy of X is the corrupt loose
    /// file.
    ///
    /// The fixture: X packed good into pack A by a first `compact --all` (a full record, so this
    /// exercises the same shape as T1a rather than the already-guarded delta/dropped-base path).
    /// A corrupt loose file is then planted at X's own fan-out path with different content --
    /// `store_loose` writes bytes under whatever hash it is given, regardless of whether the
    /// bytes actually hash to it, so this reproduces a loose object whose content does not match
    /// its address without needing real bitrot.
    ///
    /// Under the fix, `collect_targets`'s loose loop still seeds `seen` with X's loose target
    /// first, but the pack loop's collision handling then demotes it in place to
    /// `Source::Reconstruct { loose_source: Some(path) }` -- the loose file's bytes are never
    /// trusted, X is read through the exhaustive verified read instead (which finds pack A's good
    /// record), and the demoted target still carries its loose file into the durable-before-
    /// destructive sweep, so the corrupt loose file is deleted once the (correct) repacked copy
    /// is durable.
    ///
    /// This is the only detector of the wrong-site plumbing defect (§2 item 4 / §8): X stays
    /// servable either way (it is packed from A's good copy), so servability alone cannot catch
    /// `loose_source` wired into the sweep (`pack_utils.rs:2051-2059`) instead of the loose-path
    /// registration site (`pack_utils.rs:1937-1940`) -- only "the corrupt loose file is gone"
    /// can.
    ///
    /// **Mutation that reddens it:** revert only the `Source::Loose(path)` collision arm back to
    /// a `continue` (the old first-pack-wins skip) -- the corrupt loose file then survives
    /// (`CorruptLoose`, never packed, never deleted) while pack A is deleted by the old-pack
    /// sweep, leaving X permanently unreadable. This is mechanism (iii)'s exact shape (§1.2).
    #[test]
    fn a_repack_must_not_let_a_corrupt_loose_duplicate_shadow_a_good_packed_copy() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let temp =
            std::env::temp_dir().join(format!("forklift-fork55-loose-dup-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();

        let original_content =
            b"the true original content of X -- loose-vs-pack duplicate\n".to_vec();
        let mut blob = LooseObjectBuilder::build_blob(&Blob { content: original_content });
        blob.store().unwrap();
        let x_hash = blob.hash.clone();
        // See T1a's doc comment for why this -- the framed bytes `build_blob` actually hashed
        // and stored -- is the correct comparand, never the raw bytes given to `Blob { content }`.
        let expected = blob.content.clone();

        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        tree.add_child(TreeItem::new("x.txt".to_string(), x_hash.clone(), DirEntryType::Normal));
        let mut tree_object = LooseObjectBuilder::build_tree(&tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("base".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::update_pallet_head(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        // First `compact --all`: X is packed good into pack A. No existing packs yet, so nothing
        // here is a `CopyRecord` -- this is a genuine, verified pack.
        let first = compact(true, false, true, &Progress::NONE).unwrap();
        assert_eq!(first.objects_packed, 3, "sanity: blob + tree + parcel all packed");

        let (folder, file_name) = file_utils::get_path_for_object(&x_hash).unwrap();
        let corrupt_loose_path = Path::new(&folder).join(&file_name);
        assert!(
            !corrupt_loose_path.exists(),
            "sanity: X's loose file was removed by the first compact"
        );

        // Plant a corrupt loose duplicate at X's own address: valid zstd, wrong content -- a
        // hash mismatch, not a decode failure, so this models bitrot rather than an unloadable
        // file.
        store_loose(&x_hash, b"wrong content entirely -- this is not X");
        assert!(corrupt_loose_path.exists(), "sanity: the corrupt duplicate was planted");

        // Second `compact --all`: X is live and present both loose (corrupt) and packed (good,
        // in pack A). Must consolidate to the good copy and delete the corrupt loose duplicate.
        let second = compact(true, false, true, &Progress::NONE).unwrap();
        assert_eq!(
            second.objects_packed, 3,
            "sanity: the repack still carries all three live objects forward"
        );

        assert!(
            !corrupt_loose_path.exists(),
            "the corrupt loose duplicate must be gone after the repack -- it must have ridden \
            `loose_source` into the durable-before-destructive sweep once the verified copy was \
            packed"
        );

        // Uncached, per the read-cache polarity rule (§5): a hash proven *servable* must be read
        // uncached, so this exercises the actual post-repack pack read rather than a cache entry
        // some earlier step happened to warm.
        let read_back = file_utils::retrieve_object_by_hash_uncached(&x_hash)
            .expect("X must still be readable after the repack consolidated the loose duplicate and the good pack");
        assert_eq!(
            read_back, expected,
            "X must read back its original, correct bytes after the repack"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-55, T2 (§5 I2) — no *obtainable* verifiable copy of a live duplicated hash must abort
    /// `compact --all` before the destructive sweep, never carry a corrupt copy forward or
    /// silently drop the only recoverable state. Also pins §7's requirement that `read_target`'s
    /// `Reconstruct` abort names the failing hash and points at `heal` -- a "must" with no
    /// falsifier before this test (`is_err` alone would be satisfied by an abort on *any* hash,
    /// including the wrong one).
    ///
    /// The fixture: X packed good into pack A by a first `compact --all` (full record). Pack A is
    /// then byte-copied to a duplicate stem sorting before A's own, and *both* copies are
    /// corrupted -- differently, at different byte offsets inside X's record payload -- so no
    /// copy of X verifies anywhere in the store, and there is no loose X to fall back on.
    ///
    /// Under the fix, `collect_targets`'s pack-loop collision handling compares the two records'
    /// bytes (`slice`): they differ, so the duplicate is demoted to
    /// `Source::Reconstruct`. `read_target`'s `Reconstruct` arm then reads through the exhaustive
    /// verified read (`retrieve_object_by_hash`), which tries every locating pack and finds
    /// neither copy verifies -- the read errs, `prepare_target` propagates it via `?`, and the
    /// whole compact aborts *before* any pack is written this run (three objects is well under
    /// the parallel-prep threshold, so a serial `.collect()` aborts on the first error) --
    /// therefore before the destructive old-pack sweep, so both original pack pairs (the
    /// duplicate's and pack A's own) remain exactly as they were.
    ///
    /// **The registry must be invalidated before each in-place pack rewrite** (`loaded_packs`
    /// holds an `Arc` in a process-global registry; on Windows a mapped file cannot be rewritten)
    /// -- same pattern as T1a.
    ///
    /// **The read-cache polarity guard**, immediately before the compact under test: proving a
    /// hash *unservable* must read it through the *cached* path and prove the cache is cold --
    /// the process read cache can only ever err toward "servable" (a failed read inserts
    /// nothing), so this guard cannot itself produce a false negative, but without it a warm
    /// cache left over from setup could rescue the read and silently turn this into a
    /// non-falsifier.
    ///
    /// **Mutation that reddens it:** revert the pack-loop collision handling for a `CopyRecord`
    /// collision back to `continue` (keep the first-enumerated copy unconditionally) -- `compact`
    /// then *succeeds*, carrying the first corrupt copy forward and deleting both old packs, so
    /// `assert!(result.is_err())` reddens.
    #[test]
    fn a_repack_must_abort_before_the_sweep_when_no_copy_of_a_duplicated_hash_verifies() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let temp = std::env::temp_dir()
            .join(format!("forklift-fork55-both-corrupt-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();

        let original_content =
            b"the true original content of X -- both-corrupt duplicate fixture\n".to_vec();
        let mut blob = LooseObjectBuilder::build_blob(&Blob { content: original_content });
        blob.store().unwrap();
        let x_hash = blob.hash.clone();

        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        tree.add_child(TreeItem::new("x.txt".to_string(), x_hash.clone(), DirEntryType::Normal));
        let mut tree_object = LooseObjectBuilder::build_tree(&tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("base".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::update_pallet_head(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let first = compact(true, false, true, &Progress::NONE).unwrap();
        assert_eq!(first.objects_packed, 3, "sanity: blob + tree + parcel all packed");
        assert!(
            !is_stored_as_delta(&x_hash),
            "sanity: X must land as a full record for this fixture, see T1a's doc comment above"
        );

        let folder = pack_folder();
        let pack_a_data = std::fs::read_dir(&folder)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some(FILE_EXTENSION_PACK_DATA))
            .expect("compact should have written one pack file");
        let pack_a_stem = pack_a_data.file_stem().unwrap().to_str().unwrap().to_string();
        let pack_a_index = pack_a_data.with_extension(FILE_EXTENSION_PACK_INDEX);

        let dup_stem = "0000000000000000000000000000000000000000000000000000000000000000-dup";
        assert!(
            dup_stem < pack_a_stem.as_str(),
            "sanity: the duplicate's stem must sort before pack A's for the load order this test needs"
        );
        let dup_data = folder.join(format!("{}.{}", dup_stem, FILE_EXTENSION_PACK_DATA));
        let dup_index = folder.join(format!("{}.{}", dup_stem, FILE_EXTENSION_PACK_INDEX));
        std::fs::copy(&pack_a_data, &dup_data).unwrap();
        std::fs::copy(&pack_a_index, &dup_index).unwrap();

        let x_hash_bytes = hash_to_bytes(&x_hash).unwrap();
        invalidate_cache();
        let (x_offset, x_len) = loaded_packs()
            .unwrap()
            .packs
            .iter()
            .find_map(|pack| pack.locate(&x_hash_bytes).found())
            .expect("X must be packed");

        // Corrupt the duplicate at one offset...
        let mut dup_bytes = std::fs::read(&dup_data).unwrap();
        let dup_flip_at = x_offset as usize + 1;
        assert!(
            (dup_flip_at as u64) < x_offset + x_len,
            "the flip must land inside X's own record"
        );
        dup_bytes[dup_flip_at] ^= 0xFF;
        invalidate_cache();
        std::fs::write(&dup_data, &dup_bytes).unwrap();

        // ...and pack A itself at a *different* offset, with a *different* value, so the two
        // corrupt copies are not just corrupt but corrupt differently -- ruling out a fix that
        // only detects a byte-identical pair.
        invalidate_cache();
        let mut a_bytes = std::fs::read(&pack_a_data).unwrap();
        let a_flip_at = x_offset as usize + 2;
        assert!((a_flip_at as u64) < x_offset + x_len, "the flip must land inside X's own record");
        a_bytes[a_flip_at] ^= 0x0F;
        invalidate_cache();
        std::fs::write(&pack_a_data, &a_bytes).unwrap();

        invalidate_cache();
        {
            let loaded = loaded_packs().unwrap();
            assert_eq!(loaded.packs.len(), 2, "sanity: both packs must load");
            assert_eq!(
                loaded.packs[0].data_path, dup_data,
                "sanity: the corrupt duplicate must enumerate first"
            );
            assert!(
                loaded.quarantined.is_empty(),
                "sanity: both corrupt packs must still load, not quarantine"
            );
        }

        // The read-cache polarity guard (§5): proving X unservable must go through the *cached*
        // path and prove the cache is cold, or a warm cache left over from setup could rescue the
        // read and silently turn this test into a non-falsifier.
        assert!(
            file_utils::retrieve_object_by_hash(&x_hash).is_err(),
            "fixture defect: X is still servable (warm read cache or corruption did not take) -- \
            the compact under test would be rescued, not exercised"
        );

        let result = compact(true, false, true, &Progress::NONE);
        let error = match result {
            Err(e) => e,
            Ok(_) => {
                panic!("compact must abort when no copy of a duplicated live hash verifies, got Ok")
            }
        };
        assert!(error.contains(&x_hash), "the abort must name the failing hash X, got: {}", error);
        assert!(
            error.to_lowercase().contains("heal"),
            "the abort must point the operator at `forklift heal`, got: {}",
            error
        );

        assert!(
            dup_data.exists() && dup_index.exists(),
            "abort must precede the destructive sweep -- the duplicate pack must survive"
        );
        assert!(
            pack_a_data.exists() && pack_a_index.exists(),
            "abort must precede the destructive sweep -- pack A must survive"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-55, T3′ (§5 I3) — the falsifier for the byte-identical-duplicate fast path: when
    /// every duplicate copy of a live hash is byte-identical (even though all of them are
    /// corrupt), the fix must keep the verbatim `Source::CopyRecord` path rather than demoting to
    /// `Source::Reconstruct` -- there is no *choice* to make (W6: byte-identical framed records
    /// are interchangeable), and demoting anyway would turn an already-unservable hash into an
    /// aborted `compact --all` for no correctness benefit (a repack is not an audit).
    ///
    /// The fixture: X packed good into pack A by a first `compact --all` (full record). A single
    /// byte inside X's record payload is then flipped **in pack A itself**, and only *then* is
    /// the (now-corrupted) pack byte-copied to a duplicate stem sorting before A's own -- so both
    /// copies are corrupt, and byte-identically so (a genuine memcmp match, not merely the same
    /// length).
    ///
    /// Under the fix, `collect_targets`'s pack-loop collision handling compares the two records'
    /// framed bytes and finds them identical, so the `CopyRecord` is kept -- `compact --all`
    /// succeeds (it always did for a byte-identical duplicate; that is the whole point of the
    /// fast path), X remains exactly as unservable as it was before the repack, and I1 holds
    /// vacuously (repack never claimed to fix unservable data, only never to *destroy* servable
    /// data).
    ///
    /// **The read-cache polarity guard is what makes this a falsifier at all.** `read_target`'s
    /// `Reconstruct` arm reads through the *cached* `retrieve_object_by_hash`; under the
    /// demote-all mutation below, a warm cache left over from setup would serve X's correct
    /// cached bytes, `compact` would return `Ok` for the wrong reason, and
    /// `assert!(result.is_ok())` would pass whether or not the mutation was applied -- silently
    /// not a falsifier. The guard immediately below rules that out by proving the cache cold
    /// through the same cached path `Reconstruct` itself uses.
    ///
    /// **Mutation that reddens it:** remove the byte-identical (`CopyRecord`-preserving) branch
    /// from the pack-loop collision handling, demoting every duplicate unconditionally -- X
    /// becomes `Source::Reconstruct`, the exhaustive verified read finds no verifiable copy (both
    /// byte-identical copies are still corrupt), `compact` errs, and
    /// `assert!(result.is_ok())` reddens. Deterministic on every platform, given the guard above.
    #[test]
    fn a_repack_must_keep_the_verbatim_copy_for_byte_identical_corrupt_duplicates() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let temp = std::env::temp_dir()
            .join(format!("forklift-fork55-identical-corrupt-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();

        let original_content =
            b"the true original content of X -- identical-corrupt duplicate fixture\n".to_vec();
        let mut blob = LooseObjectBuilder::build_blob(&Blob { content: original_content });
        blob.store().unwrap();
        let x_hash = blob.hash.clone();

        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        tree.add_child(TreeItem::new("x.txt".to_string(), x_hash.clone(), DirEntryType::Normal));
        let mut tree_object = LooseObjectBuilder::build_tree(&tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("base".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::update_pallet_head(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let first = compact(true, false, true, &Progress::NONE).unwrap();
        assert_eq!(first.objects_packed, 3, "sanity: blob + tree + parcel all packed");
        assert!(
            !is_stored_as_delta(&x_hash),
            "sanity: X must land as a full record for this fixture, see T1a's doc comment above"
        );

        let folder = pack_folder();
        let pack_a_data = std::fs::read_dir(&folder)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some(FILE_EXTENSION_PACK_DATA))
            .expect("compact should have written one pack file");
        let pack_a_stem = pack_a_data.file_stem().unwrap().to_str().unwrap().to_string();
        let pack_a_index = pack_a_data.with_extension(FILE_EXTENSION_PACK_INDEX);

        let x_hash_bytes = hash_to_bytes(&x_hash).unwrap();
        invalidate_cache();
        let (x_offset, x_len) = loaded_packs()
            .unwrap()
            .packs
            .iter()
            .find_map(|pack| pack.locate(&x_hash_bytes).found())
            .expect("X must be packed");

        // Corrupt pack A itself first...
        let mut a_bytes = std::fs::read(&pack_a_data).unwrap();
        let flip_at = x_offset as usize + 1;
        assert!((flip_at as u64) < x_offset + x_len, "the flip must land inside X's own record");
        a_bytes[flip_at] ^= 0xFF;
        invalidate_cache();
        std::fs::write(&pack_a_data, &a_bytes).unwrap();

        // ...*then* byte-copy the now-corrupted pack, so the duplicate is byte-identical to A's
        // corrupt record, not merely a second independent corruption.
        let dup_stem = "0000000000000000000000000000000000000000000000000000000000000000-dup";
        assert!(
            dup_stem < pack_a_stem.as_str(),
            "sanity: the duplicate's stem must sort before pack A's for the load order this test needs"
        );
        let dup_data = folder.join(format!("{}.{}", dup_stem, FILE_EXTENSION_PACK_DATA));
        let dup_index = folder.join(format!("{}.{}", dup_stem, FILE_EXTENSION_PACK_INDEX));
        std::fs::copy(&pack_a_data, &dup_data).unwrap();
        std::fs::copy(&pack_a_index, &dup_index).unwrap();

        invalidate_cache();
        {
            let loaded = loaded_packs().unwrap();
            assert_eq!(loaded.packs.len(), 2, "sanity: both packs must load");
            assert_eq!(
                loaded.packs[0].data_path, dup_data,
                "sanity: the duplicate must enumerate first"
            );
            assert!(
                loaded.quarantined.is_empty(),
                "sanity: both corrupt packs must still load, not quarantine"
            );
        }

        // The read-cache polarity guard (§5) -- see this test's doc comment above for why it is
        // load-bearing here specifically (silent, not loud, without it).
        assert!(
            file_utils::retrieve_object_by_hash(&x_hash).is_err(),
            "fixture defect: X is still servable (warm read cache or corruption did not take) -- \
            the compact under test would be rescued, not exercised"
        );

        let result = compact(true, false, true, &Progress::NONE);
        assert!(
            result.is_ok(),
            "a byte-identical duplicate (even a corrupt one) must keep the verbatim CopyRecord \
            fast path and never abort the repack, got {:?}",
            result
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-55, T3 (§5 I3) — property assertion, not a falsifier (its redness under the
    /// demote-all mutation is likely but not guaranteed, since
    /// the encode pipeline is deterministic and a re-encode may reproduce the original layout and
    /// filename anyway). Retained for the crash-recovery idempotency story this fix must not
    /// regress: the common duplicate shape in practice is the crash-window self-duplicate --
    /// publishing new pack pairs by rename means an interrupted publish followed by a retry can
    /// leave two byte-identical copies of the same pack pair on disk. A clean (uncorrupted)
    /// self-duplicate must still take the fast path and land the repack on pack A's own original
    /// filename.
    #[test]
    fn a_clean_self_duplicate_repacks_onto_the_original_packs_own_filename() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let temp =
            std::env::temp_dir().join(format!("forklift-fork55-clean-dup-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();

        let original_content =
            b"the true original content of X -- clean self-duplicate fixture\n".to_vec();
        let mut blob = LooseObjectBuilder::build_blob(&Blob { content: original_content });
        blob.store().unwrap();
        let x_hash = blob.hash.clone();
        let expected = blob.content.clone();

        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        tree.add_child(TreeItem::new("x.txt".to_string(), x_hash.clone(), DirEntryType::Normal));
        let mut tree_object = LooseObjectBuilder::build_tree(&tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("base".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::update_pallet_head(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let first = compact(true, false, true, &Progress::NONE).unwrap();
        assert_eq!(first.objects_packed, 3, "sanity: blob + tree + parcel all packed");

        let folder = pack_folder();
        let pack_a_data = std::fs::read_dir(&folder)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some(FILE_EXTENSION_PACK_DATA))
            .expect("compact should have written one pack file");
        let pack_a_stem = pack_a_data.file_stem().unwrap().to_str().unwrap().to_string();
        let pack_a_index = pack_a_data.with_extension(FILE_EXTENSION_PACK_INDEX);

        // A clean (uncorrupted) byte-copy under a stem sorting before A's own -- the crash-window
        // self-duplicate shape, without any corruption.
        let dup_stem = "0000000000000000000000000000000000000000000000000000000000000000-dup";
        assert!(
            dup_stem < pack_a_stem.as_str(),
            "sanity: the duplicate's stem must sort before pack A's for the load order this test needs"
        );
        let dup_data = folder.join(format!("{}.{}", dup_stem, FILE_EXTENSION_PACK_DATA));
        let dup_index = folder.join(format!("{}.{}", dup_stem, FILE_EXTENSION_PACK_INDEX));
        std::fs::copy(&pack_a_data, &dup_data).unwrap();
        std::fs::copy(&pack_a_index, &dup_index).unwrap();

        invalidate_cache();
        {
            let loaded = loaded_packs().unwrap();
            assert_eq!(loaded.packs.len(), 2, "sanity: both packs must load");
            assert_eq!(
                loaded.packs[0].data_path, dup_data,
                "sanity: the duplicate must enumerate first"
            );
        }

        let second = compact(true, false, true, &Progress::NONE).unwrap();
        assert_eq!(
            second.objects_packed, 3,
            "sanity: the repack still carries all three live objects forward"
        );

        let packs_remaining: Vec<PathBuf> = std::fs::read_dir(&folder)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some(FILE_EXTENSION_PACK_DATA))
            .collect();
        assert_eq!(
            packs_remaining.len(),
            1,
            "the repack must have consolidated down to exactly one pack file, got {:?}",
            packs_remaining
        );
        assert_eq!(
            packs_remaining[0], pack_a_data,
            "a clean self-duplicate's repack must land on pack A's own original filename \
            (W5: pack ids are layout-derived, and a byte copy reproduces the layout)"
        );

        let read_back = file_utils::retrieve_object_by_hash_uncached(&x_hash)
            .expect("X must still be readable after the repack consolidated the clean duplicate");
        assert_eq!(
            read_back, expected,
            "X must read back its original, correct bytes after the repack"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn a_duplicated_grandfathered_giant_is_packed_and_its_corrupt_loose_copy_is_swept() {
        // T4 (the D3 policy narrowing): unlike a *sole-copy* over-ceiling giant (see
        // `compact_skips_a_correctly_addressed_over_ceiling_giant_loose_object`, above -- left
        // loose and untouched, exactly as on `main`), a *duplicated* giant is demoted to
        // `Reconstruct` by `collect_targets` and packed via its unbounded local decode, and any
        // corrupt loose duplicate rides the ordinary durable-before-destructive sweep once the
        // repack is durable. I1 wins over "never packed, never deleted" for this legacy state.
        //
        // No shipped writer ever packs a giant's *first* copy -- the `OverCeiling` skip is the
        // only writer-side disposition for a sole-copy giant, and the only way this fix packs one
        // is by demoting an already-*duplicated* giant, which needs a packed copy to already
        // exist. So this fixture hand-builds pack A's record directly with the crate's own
        // private `PackWriter` -- the exact primitive `compact` itself drives, called the same
        // way `compact` would have called it had a duplicate existed at write time. This is not a
        // production hook: no test-only escape hatch is added to production code, and the pack
        // produced is byte-for-byte what a real write path emits (magic, version, framing,
        // layout-derived id via `finalize`). The pack loader never validates a pack's stem against
        // `compute_pack_id` of its own index (`load_pack_pair` and index validation check
        // only the data/index framing and record layout, never the filename), so no stem surgery
        // is needed either.
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let temp =
            std::env::temp_dir().join(format!("forklift-fork55-dup-giant-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();

        let giant = deterministic_fill(object_utils::MAX_OBJECT_BYTES + 1);
        let giant_hash_hex = blake3::hash(&giant).to_hex().to_string();
        let giant_hash_bytes = hash_to_bytes(&giant_hash_hex).unwrap();

        // Hand-built pack A: the giant's one and only full record, written with the same
        // `PackWriter` primitive `compact` uses internally.
        file_utils::create_folder_if_not_exists(&pack_folder()).unwrap();
        let compressed = zstd::encode_all(giant.as_slice(), 0).unwrap();
        let mut writer = PackWriter::new(PackPlace::Store).unwrap();
        writer.append_full(giant_hash_bytes, &compressed, None).unwrap();
        writer.finalize(&[]).unwrap();

        // A corrupt loose duplicate at the giant's own fan-out path -- honest bitrot (wrong
        // content entirely), not a re-encode, so it fails verification outright rather than
        // merely differing in bytes.
        let (folder, file_name) = file_utils::get_path_for_object(&giant_hash_hex).unwrap();
        let giant_loose_path = Path::new(&folder).join(&file_name);
        file_utils::write_object_to_file(
            &crate::util::taint_utils::DurablePath::loose_object(&giant_hash_hex).unwrap(),
            b"not the giant at all -- honest bitrot".to_vec(),
        )
        .unwrap();

        // Reachable history: a tree referencing the giant blob's hash, a parentless parcel,
        // `main`'s head -- so `collect_live_set`'s walk marks the giant live (a blob leaf is
        // marked live by hash alone, its bytes never read by that walk -- see
        // `gc_utils::collect_live_set`) instead of collecting it as garbage.
        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        tree.add_child(TreeItem::new(
            "giant.bin".to_string(),
            giant_hash_hex.clone(),
            DirEntryType::Normal,
        ));
        let mut tree_object = LooseObjectBuilder::build_tree(&tree);
        tree_object.store().unwrap();

        let parcel = Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("base".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::update_pallet_head(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        invalidate_cache();
        // Sanity: the giant really is duplicated (a live packed copy plus a corrupt loose file at
        // its own address) and the packed copy is the one that verifies -- both true before the
        // repack under test ever runs.
        assert!(is_in_packs(&giant_hash_hex).unwrap(), "sanity: the giant must be packed already");
        assert!(giant_loose_path.exists(), "sanity: the corrupt loose duplicate must be on disk");
        let pre_repack = file_utils::retrieve_object_by_hash_uncached(&giant_hash_hex)
            .expect("the giant must already be servable, from its packed copy, before the repack");
        assert_eq!(pre_repack, giant, "the pre-repack read must return the giant's real bytes");

        let folder = pack_folder();
        let stats = compact(true, false, true, &Progress::NONE).unwrap();

        assert_eq!(stats.objects_packed, 3, "sanity: giant + tree + parcel all carried forward");
        assert_eq!(
            stats.over_ceiling_skipped, 0,
            "a duplicated giant must be packed, not skipped the way a sole-copy giant is"
        );
        assert!(
            !giant_loose_path.exists(),
            "the corrupt loose duplicate must be swept once the repack is durable (loose_source)"
        );

        let packs_remaining: Vec<PathBuf> = std::fs::read_dir(&folder)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some(FILE_EXTENSION_PACK_DATA))
            .collect();
        assert_eq!(
            packs_remaining.len(),
            1,
            "the repack must have consolidated down to exactly one pack file, got {:?}",
            packs_remaining
        );

        let servable = file_utils::retrieve_object_by_hash_uncached(&giant_hash_hex)
            .expect("the giant must still be servable after the repack packed its duplicated copy");
        assert_eq!(servable, giant, "the giant must read back its real bytes after the repack");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// Fire-site f (durable-taint wiring): `compact`'s own new-pack directory sync — the last of
    /// the three write paths added to the durable-taint wiring. Reverting the
    /// `file_utils::sync_dir_or_taint` wiring back to a bare `file_utils::sync_dir(&pack_folder)?`
    /// call kills the taint half of this test; making the destructive sweep below run
    /// unconditionally (moving it ahead of the `?`, or dropping the `?` on the sync call) kills
    /// the durable-before-destructive half — the loose source would then be gone despite the
    /// new pack's own directory entry never having been proven durable.
    #[test]
    #[cfg(unix)]
    fn compact_new_pack_dir_sync_failure_taints_the_new_packs_and_skips_the_destructive_sweep() {
        use crate::util::file_utils::SyncDirFaultGuard;
        use crate::util::taint_utils;

        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        taint_utils::activate();

        let temp =
            std::env::temp_dir().join(format!("forklift-compact-taint-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let forklift = crate::globals::forklift_root();

        let content = b"compact-taint content".to_vec();
        let hash = blake3::hash(&content).to_hex().to_string();
        store_loose(&hash, &content);

        let (folder, file_name) = file_utils::get_path_for_object(&hash).unwrap();
        let loose_path = Path::new(&folder).join(&file_name);
        assert!(loose_path.exists(), "sanity: the loose source exists before compacting");

        let _guard = SyncDirFaultGuard::failing("pack");
        let error = match compact(false, false, false, &Progress::NONE) {
            Err(e) => e,
            Ok(_) => panic!("a blocked pack directory must fail compact's new-pack sync"),
        };
        assert!(error.contains("injected directory-sync failure"), "got: {}", error);

        // Durable-before-destructive, extended: the destructive sweep (removing packed loose
        // sources) must never run when the new pack's own directory entry was not proven durable
        // — a standing taint (or the sync failure that caused it) blocks it exactly like an
        // unsynced pack always has.
        assert!(
            loose_path.exists(),
            "compact must not remove a loose source before its new pack's directory sync succeeds"
        );

        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(
            !state.recorded.is_empty(),
            "a new-pack directory-sync failure must record a taint"
        );
        for path in &state.recorded {
            assert!(path.starts_with("objects/pack"), "expected a pack path, got {:?}", path);
        }

        drop(_guard);
        // `test_remove_taint_files`, not the production `resolve_taints`, deliberately: this
        // clears the durable taint files while leaving the in-memory gate exactly as `compact`'s
        // own internal failure path set it, because the next assertion (a second, hand-planted
        // taint file below) pins the durable-file re-check path, not the gate.
        taint_utils::test_remove_taint_files(&forklift, &state.files).unwrap();

        // The second, more precise half of the durable-before-destructive claim: even with the
        // directory sync itself succeeding cleanly (no fault armed below), a taint standing from
        // *something else* must still block the sweep — the re-check runs before `Ok`, not the
        // sync alone.
        let content_b = b"compact-taint content, round two".to_vec();
        let hash_b = blake3::hash(&content_b).to_hex().to_string();
        store_loose(&hash_b, &content_b);
        let (folder_b, file_name_b) = file_utils::get_path_for_object(&hash_b).unwrap();
        let loose_path_b = Path::new(&folder_b).join(&file_name_b);
        assert!(loose_path_b.exists(), "sanity: the second loose source exists before compacting");

        let taint_dir = forklift.join("taint");
        std::fs::create_dir_all(&taint_dir).unwrap();
        std::fs::write(
            taint_dir.join("taint-99999-0"),
            crate::util::taint_utils::taint_file_bytes(["objects/zz/preexisting"]),
        )
        .unwrap();

        let listing = || {
            let mut names: Vec<_> = std::fs::read_dir(pack_folder())
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let packs_before = listing();

        let error = match compact(false, false, false, &Progress::NONE) {
            Err(e) => e,
            Ok(_) => panic!("a standing taint must fail compact's re-check even with a clean sync"),
        };
        assert!(error.contains(taint_utils::GATE_TAINT_MARKER), "got: {}", error);
        assert!(
            loose_path_b.exists(),
            "compact must not remove a loose source while a taint is standing, even with a \
            clean directory sync"
        );
        // Revert: drop the check before a store pack's renames → the new pack lands (the
        // re-check after the sync still refuses) → red. Revert: keep its temps → red.
        assert_eq!(
            listing(),
            packs_before,
            "a refused compaction publishes no pack and leaves no temp"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn compact_stores_similar_objects_as_deltas_that_round_trip() {
        let temp = std::env::temp_dir().join(format!("forklift-pack-delta-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        // A large high-entropy body (so its *full* zstd blob stays large and a delta genuinely
        // wins), derived deterministically by chaining Blake3 — no rng needed.
        let mut body: Vec<u8> = Vec::new();
        let mut seed = blake3::hash(b"delta-test-body").as_bytes().to_vec();
        while body.len() < 20_000 {
            seed = blake3::hash(&seed).as_bytes().to_vec();
            body.extend_from_slice(&seed);
        }

        // 30 "versions" of one file: the same body plus a small unique tail — exactly the
        // version-to-version redundancy deltas are meant to collapse.
        let contents: Vec<Vec<u8>> = (0..30)
            .map(|i| {
                let mut v = body.clone();
                v.extend_from_slice(format!("\nunique tail for version {i}\n").as_bytes());
                v
            })
            .collect();
        let hashes: Vec<String> =
            contents.iter().map(|c| blake3::hash(c).to_hex().to_string()).collect();
        for (hash, content) in hashes.iter().zip(&contents) {
            store_loose(hash, content);
        }

        let full_size: u64 = contents.iter().map(|c| c.len() as u64).sum();

        let stats = compact(false, false, false, &Progress::NONE).unwrap();
        assert_eq!(stats.objects_packed, 30);
        assert!(
            stats.deltas > 0,
            "similar objects should be stored as deltas (got {})",
            stats.deltas
        );

        // Every version reconstructs byte-for-byte from the packs — through its delta chain,
        // whose base is fetched recursively from the store.
        for (hash, content) in hashes.iter().zip(&contents) {
            assert_eq!(packs_verified(hash), *content, "a delta must reconstruct exactly");
        }

        // And the deltas actually shrank the store far below storing every version in full
        // (a body of high-entropy bytes barely compresses on its own, so this is all delta).
        assert!(
            stats.bytes_packed < full_size / 3,
            "deltas should shrink the store: packed {} vs full {}",
            stats.bytes_packed,
            full_size
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn a_pack_of_any_other_format_version_is_refused_by_name() {
        // Versions 1 and 2 had no fanout table; a later version may have anything. Neither may be
        // read as version 3, and neither may be silently ignored: the load names the version it
        // found, so the operator knows the warehouse needs re-creating rather than repair.
        let temp =
            std::env::temp_dir().join(format!("forklift-pack-old-version-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let content = vec![9u8; 3000];
        let hash_bytes = *blake3::hash(&content).as_bytes();
        let compressed = zstd::encode_all(content.as_slice(), 0).unwrap();

        let mut data = Vec::new();
        data.extend_from_slice(PACK_DATA_MAGIC);
        data.extend_from_slice(&PACK_FORMAT_VERSION.to_le_bytes());
        let offset = data.len() as u64;
        data.push(RECORD_FULL);
        data.extend_from_slice(&compressed);
        let length = data.len() as u64 - offset;

        let data_path = temp.join("p.pack");
        let index_path = temp.join("p.idx");
        std::fs::write(&data_path, &data).unwrap();

        // The current version loads, so the refusals below are about the version alone.
        std::fs::write(&index_path, build_index_bytes(&[(hash_bytes, offset, length)])).unwrap();
        load_pack_pair(&data_path, &index_path).expect("a version-3 pair must load");

        for version in [1u32, 2, 4] {
            // An old-layout index: magic, version, count, then the record with no fanout table.
            let mut index = Vec::new();
            index.extend_from_slice(PACK_INDEX_MAGIC);
            index.extend_from_slice(&version.to_le_bytes());
            index.extend_from_slice(&1u32.to_le_bytes());
            index.extend_from_slice(&hash_bytes);
            index.extend_from_slice(&offset.to_le_bytes());
            index.extend_from_slice(&length.to_le_bytes());
            std::fs::write(&index_path, &index).unwrap();

            let error = load_pack_pair(&data_path, &index_path)
                .err()
                .expect("another index version must be refused");
            assert!(
                error.contains(&format!("format version {}", version))
                    && error.contains("reads only version 3"),
                "the refusal must name the version found: {}",
                error
            );
        }

        // A version-3 index over a data file of another version is refused by the data's version.
        std::fs::write(&index_path, build_index_bytes(&[(hash_bytes, offset, length)])).unwrap();
        let mut old_data = data.clone();
        old_data[8..12].copy_from_slice(&2u32.to_le_bytes());
        std::fs::write(&data_path, &old_data).unwrap();
        let error = load_pack_pair(&data_path, &index_path)
            .err()
            .expect("another data version must be refused");
        assert!(error.contains("Pack data") && error.contains("format version 2"), "{}", error);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn a_pack_record_that_decompresses_to_the_wrong_bytes_fails_the_read() {
        // The silent-corruption case the read-side hash check guards against: a pack whose record decompresses
        // *cleanly* but to bytes that are not the object its index is addressed by (a damaged
        // record, or a delta rebuilt against the wrong base). Without the read-side hash check
        // this returns wrong bytes silently; with it, the read must error.
        let temp =
            std::env::temp_dir().join(format!("forklift-pack-corrupt-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        let pack_folder = temp.join(".forklift/objects/pack");
        std::fs::create_dir_all(&pack_folder).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        // Address the record by hash(A), but store a valid zstd blob of a *different* content B.
        let content_a = vec![1u8; 4000];
        let content_b = vec![2u8; 4000];
        let hash_a = blake3::hash(&content_a).to_hex().to_string();
        let hash_a_bytes = hash_to_bytes(&hash_a).unwrap();
        let blob_b = zstd::encode_all(content_b.as_slice(), 0).unwrap();

        // Data: header, then one RECORD_FULL whose payload is B's blob.
        let mut data = Vec::new();
        data.extend_from_slice(PACK_DATA_MAGIC);
        data.extend_from_slice(&PACK_FORMAT_VERSION.to_le_bytes());
        let offset = data.len() as u64;
        data.push(RECORD_FULL);
        data.extend_from_slice(&blob_b);
        let length = 1 + blob_b.len() as u64;

        // Index: one (hash A, offset, length) record.
        let index = build_index_bytes(&[(hash_a_bytes, offset, length)]);

        std::fs::write(pack_folder.join("corrupt.pack"), &data).unwrap();
        std::fs::write(pack_folder.join("corrupt.idx"), &index).unwrap();
        invalidate_cache();

        // The record is present and decompresses fine, but to the wrong bytes — the read fails
        // instead of returning content B under hash A.
        assert!(is_in_packs(&hash_a).unwrap(), "the record is indexed under hash A");
        let result = retrieve_from_packs(&hash_a).unwrap();
        match &result {
            PackRetrieval::Failed(e, _) => {
                assert!(e.contains("corrupt"), "the error should name the corruption: {}", e)
            }
            other => panic!(
                "a record decompressing to the wrong bytes must fail the read, got {:?}",
                other
            ),
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// How many forced reloads of the packs ran on this thread.
    pub(crate) fn forced_reloads() -> usize {
        FORCED_RELOADS.with(|reloads| reloads.get())
    }

    /// A full record of `content`.
    pub(crate) fn full_record(content: &[u8]) -> Vec<u8> {
        let mut record = vec![RECORD_FULL];
        record.extend_from_slice(&zstd::encode_all(content, 0).unwrap());
        record
    }

    /// A full record whose payload does not decompress.
    pub(crate) fn garbled_full_record() -> Vec<u8> {
        let mut record = vec![RECORD_FULL];
        record.extend_from_slice(b"not zstd at all");
        record
    }

    /// A delta record that decodes to `target` against `base` (whatever hash it names).
    pub(crate) fn delta_record(base_hash: &str, base: &[u8], target: &[u8]) -> Vec<u8> {
        let mut record = vec![RECORD_DELTA];
        record.extend_from_slice(&hash_to_bytes(base_hash).unwrap());
        record.extend_from_slice(&byte_utils::number_to_vlq_bytes(target.len() as u64));
        record.extend_from_slice(&delta_utils::compress_delta(base, target).unwrap());
        record
    }

    /// Write one pack, `<stem>.pack`/`<stem>.idx`, holding `records` addressed by the given hex
    /// hashes — whatever the records decode to — and drop the cached registry.
    fn write_raw_pack(pack_folder: &Path, stem: &str, records: &[(&str, Vec<u8>)]) {
        let mut data = Vec::new();
        data.extend_from_slice(PACK_DATA_MAGIC);
        data.extend_from_slice(&PACK_FORMAT_VERSION.to_le_bytes());
        let mut index_records = Vec::new();
        for (hash, record) in records {
            index_records.push((
                hash_to_bytes(hash).unwrap(),
                data.len() as u64,
                record.len() as u64,
            ));
            data.extend_from_slice(record);
        }
        index_records.sort_by_key(|a| a.0);
        std::fs::create_dir_all(pack_folder).unwrap();
        std::fs::write(pack_folder.join(format!("{}.pack", stem)), &data).unwrap();
        std::fs::write(
            pack_folder.join(format!("{}.idx", stem)),
            build_index_bytes(&index_records),
        )
        .unwrap();
        invalidate_cache();
    }

    /// Three related contents (c → b → t, each a small edit of the one before), and their hashes.
    fn chain_contents(tag: &str) -> [(Vec<u8>, String); 3] {
        let c = [tag.as_bytes(), &deterministic_fill(6000)].concat();
        let b = [c.as_slice(), b"\nthe second version adds a line\n"].concat();
        let t = [b.as_slice(), b"\nand the third another\n"].concat();
        [c, b, t].map(|content| {
            let hash = blake3::hash(&content).to_hex().to_string();
            (content, hash)
        })
    }

    fn verify_calls() -> usize {
        object_utils::VERIFY_CALLS.with(|calls| calls.get())
    }

    /// A cold read of an object at the end of a delta chain hashes only that object, not every
    /// base on the way; each base still hashes once when it is read directly, and never again.
    ///
    /// Mutation: drop `resolve_record`'s unverified attempt → the target's read hashes three
    /// times (target and both bases) → red.
    #[test]
    fn a_cold_delta_chain_read_hashes_only_the_object_asked_for() {
        let temp = fresh_root("delta-chain-verify-once");
        let _scope = StorageRootScope::enter(&temp);
        let [(c, c_hash), (b, b_hash), (t, t_hash)] = chain_contents("verify-once");
        write_raw_pack(
            &temp.join(".forklift/objects/pack"),
            "chain",
            &[
                (&c_hash, full_record(&c)),
                (&b_hash, delta_record(&c_hash, &c, &b)),
                (&t_hash, delta_record(&b_hash, &b, &t)),
            ],
        );

        let before = verify_calls();
        assert_eq!(file_utils::retrieve_object_by_hash(&t_hash).unwrap(), t);
        assert_eq!(verify_calls() - before, 1, "a cold chain read hashes the target only");

        let before = verify_calls();
        assert_eq!(file_utils::retrieve_object_by_hash(&b_hash).unwrap(), b);
        assert_eq!(file_utils::retrieve_object_by_hash(&b_hash).unwrap(), b);
        assert_eq!(
            verify_calls() - before,
            1,
            "a base read directly hashes once, then serves from the cache"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// On a thread with `WORKER_STACK_SIZE`, a cold read of a chain one delta past
    /// `MAX_RECONSTRUCT_DEPTH` fails with the depth-limit error, and one exactly at the limit reads
    /// back: the recursion to the limit fits that stack, so the backstop is reached as an error and
    /// not as a stack overflow, which aborts the process. Both reads start beneath 4 MiB of used
    /// stack, standing in for the frames above a real read (the async entry point, the command,
    /// clap's), so the test pins headroom and not only a fit at the top of a fresh thread. In a
    /// debug build the failing read was measured at about 7.5 MiB and the at-limit read under
    /// 4 MiB: the at-limit read succeeds on the unverified attempt, while the failing one also
    /// redoes the chain on the verified route, the deeper of the two. The past-limit read goes
    /// first because the limit bounds one reconstruction's recursion: once the at-limit read has
    /// cached the bases, the deeper object is a single delta away. The
    /// past-limit read fails before decoding anything, so the at-limit read after it is still cold.
    ///
    /// Mutation (debug build, which is what `cargo test` and CI run): `WORKER_STACK_SIZE` back to
    /// 8 MiB → the failing read overflows beneath the 4 MiB → red. In a release build the
    /// read takes under 2 MiB and the mutation stays green.
    #[test]
    fn a_chain_at_the_depth_limit_reads_and_one_past_it_fails_cleanly_on_the_worker_stack() {
        let temp = fresh_root("delta-chain-depth-limit");
        let links = MAX_RECONSTRUCT_DEPTH as usize + 1;
        let contents: Vec<Vec<u8>> = (0..=links)
            .map(|i| {
                [
                    b"depth limit chain".as_slice(),
                    &deterministic_fill(64),
                    format!("{}", i).as_bytes(),
                ]
                .concat()
            })
            .collect();
        let hashes: Vec<String> =
            contents.iter().map(|c| blake3::hash(c).to_hex().to_string()).collect();
        let records: Vec<(&str, Vec<u8>)> = (0..=links)
            .map(|i| {
                (
                    hashes[i].as_str(),
                    match i {
                        0 => full_record(&contents[0]),
                        _ => delta_record(&hashes[i - 1], &contents[i - 1], &contents[i]),
                    },
                )
            })
            .collect();
        write_raw_pack(&temp.join(".forklift/objects/pack"), "deep", &records);

        let root = temp.clone();
        let (at_limit, past_limit) =
            crate::util::fanout_utils::run_on_worker_stack("depth-limit-probe", move || {
                let _scope = StorageRootScope::enter(&root);
                let top = 0u8;
                let past_limit =
                    beneath_used_stack(&top as *const u8 as usize, 4 * 1024 * 1024, &|| {
                        file_utils::retrieve_object_by_hash(&hashes[links])
                    });
                let at_limit =
                    beneath_used_stack(&top as *const u8 as usize, 4 * 1024 * 1024, &|| {
                        file_utils::retrieve_object_by_hash(&hashes[links - 1])
                    });
                (at_limit, past_limit)
            });

        let error = past_limit.expect_err("a cold read of a chain past the depth limit must fail");
        assert!(error.contains("depth limit"), "the failure must name the depth limit: {}", error);
        assert_eq!(
            at_limit.as_deref(),
            Ok(contents[links - 1].as_slice()),
            "a chain exactly at the depth limit must read back"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A chain too long to follow hides no copy that can serve the read. In each store below, object
    /// 0 reads; a store lists the copies of its objects in the order they are tried: what the copy
    /// stands on, or nothing for a whole one, and whether it is damaged. The packs are asked
    /// directly: a whole read goes over them twice, and the second time more is cached.
    ///
    /// Revert: `holds` ignores the depth → the first and third stores → red. Record a depth only
    /// once the limit is met → the third → red. Keep what failed when a base reads → the second → red.
    #[test]
    fn a_chain_past_the_depth_limit_hides_no_copy_that_can_serve_the_read() {
        type Copies = &'static [(usize, Option<usize>, bool)];
        const LIMIT: usize = 7;
        // Objects 10 to 18 are a chain on a whole object, two deltas longer than a read follows.
        const CHAIN: Copies = &[
            (10, None, false),
            (11, Some(10), false),
            (12, Some(11), false),
            (13, Some(12), false),
            (14, Some(13), false),
            (15, Some(14), false),
            (16, Some(15), false),
            (17, Some(16), false),
            (18, Some(17), false),
        ];
        let stores: &[(&str, Copies)] = &[
            (
                "a shorter way to the same bases",
                &[(0, Some(1), false), (1, Some(18), false), (1, Some(13), false)],
            ),
            (
                "the same way, over a base read since",
                &[
                    (0, Some(1), false),
                    (1, Some(18), false),
                    (1, Some(14), true),
                    (1, Some(18), false),
                ],
            ),
            (
                "a circle met before the limit",
                &[
                    (0, Some(1), false),
                    (1, Some(2), false),
                    (2, Some(5), false),
                    (5, Some(3), false),
                    (3, Some(4), false),
                    (4, Some(3), false),
                    (1, Some(4), false),
                    (3, Some(13), false),
                ],
            ),
        ];

        DEPTH_LIMIT.set(LIMIT);
        for (store, copies) in stores {
            let temp = fresh_root("past-the-depth-limit");
            let _scope = StorageRootScope::enter(&temp);
            for (order, &(object, base, is_damaged)) in CHAIN.iter().chain(*copies).enumerate() {
                let content = match is_damaged {
                    true => b"damaged".to_vec(),
                    false => numbered_content(object),
                };
                let record = match base {
                    Some(base) => {
                        delta_record(&numbered_hash(base), &numbered_content(base), &content)
                    }
                    None => full_record(&content),
                };
                let stem = format!("{:02}", order);
                write_raw_pack(&pack_folder(), &stem, &[(&numbered_hash(object), record)]);
            }

            let _fresh = file_utils::FreshReads::enter(); // The stores share their objects.
            let read = retrieve_from_packs(&numbered_hash(0)).unwrap();
            let is_read = matches!(&read, PackRetrieval::Verified(b) if *b == numbered_content(0));
            assert!(is_read, "{}: {:?}", store, read);
            file_utils::remove_dir_all(&temp).ok();
        }
        DEPTH_LIMIT.set(MAX_RECONSTRUCT_DEPTH as usize);
    }

    /// Past the depth limit too, a base that is already cached makes no failed one worth another
    /// try. Each level has a copy on the level below, a damaged one on a whole object, and a second
    /// one on the level below; the lowest stands on a chain that is too long.
    ///
    /// Revert: `read_delta_base` does not ask the cache first → the work doubles per level → red.
    #[test]
    fn a_cached_base_does_not_repeat_the_work_of_a_chain_past_the_depth_limit() {
        const LEVELS: usize = 12;
        const LIMIT: usize = 20;
        const WHOLE: usize = 100;
        let temp = fresh_root("cached-base-past-the-limit");
        let _scope = StorageRootScope::enter(&temp);
        let on = |i: usize, base: usize, content: &[u8]| {
            (numbered_hash(i), delta_record(&numbered_hash(base), &numbered_content(base), content))
        };
        let write = |stem: &str, records: &[(String, Vec<u8>)]| {
            let records: Vec<_> = records.iter().map(|(h, r)| (h.as_str(), r.clone())).collect();
            write_raw_pack(&pack_folder(), stem, &records);
        };
        // The chain runs from 30 down to 0, and the levels begin above 30.
        let chain = (1..=30 + LEVELS).map(|i| on(i, i - 1, &numbered_content(i)));
        let levels = 31..=30 + LEVELS;
        write("first", &chain.collect::<Vec<_>>());
        let damaged = levels.clone().map(|i| on(i, WHOLE, b"damaged"));
        let whole = (numbered_hash(WHOLE), full_record(&numbered_content(WHOLE)));
        write("second", &damaged.chain([whole]).collect::<Vec<_>>());
        let again = levels.map(|i| on(i, i - 1, &numbered_content(i)));
        write("third", &again.collect::<Vec<_>>());

        DEPTH_LIMIT.set(LIMIT);
        let tried = BASES_TRIED.get();
        let read = retrieve_from_packs(&numbered_hash(30 + LEVELS)).unwrap();
        let tried = BASES_TRIED.get() - tried;
        DEPTH_LIMIT.set(MAX_RECONSTRUCT_DEPTH as usize);
        assert!(matches!(read, PackRetrieval::Failed(..)), "{:?}", read);
        // Three copies of the object asked for, each at most twice down to the limit.
        assert!((LIMIT - 1..=6 * LIMIT).contains(&tried), "{} bases tried", tried);
        file_utils::remove_dir_all(&temp).ok();
    }

    /// Two deltas that stand on each other, each in two packs, fail the read of either, and of a
    /// delta on them, as damage that names the circle. A whole copy of one, in a pack read after
    /// theirs, serves all three. On this thread's default stack, which a read
    /// following the circle to `MAX_RECONSTRUCT_DEPTH` overflows in a debug build. With two records
    /// of each object such a read would also double its work at every step.
    ///
    /// Revert: drop the check for an object already being rebuilt → the process aborts → red.
    #[test]
    fn deltas_that_stand_on_each_other_fail_the_read_as_damage() {
        let temp = fresh_root("delta-circle");
        let _scope = StorageRootScope::enter(&temp);
        let [(c, c_hash), (b, b_hash), (t, t_hash)] = chain_contents("circle");
        let records = [
            (c_hash.as_str(), delta_record(&b_hash, &b, &c)),
            (b_hash.as_str(), delta_record(&c_hash, &c, &b)),
            (t_hash.as_str(), delta_record(&b_hash, &b, &t)),
        ];
        for stem in ["first", "second"] {
            write_raw_pack(&pack_folder(), stem, &records);
        }

        for (hash, closes_at) in [(&c_hash, &c_hash), (&b_hash, &b_hash), (&t_hash, &b_hash)] {
            let Ok(file_utils::StoreReadOutcome::Unverifiable(error, cause)) =
                file_utils::read_object_classified(hash)
            else {
                panic!("the read of {} must fail as damage", hash)
            };
            assert_eq!(cause, file_utils::Unreadable::RecordDamage, "{}", error);
            assert!(!whole_objects::is_held_whole(hash).unwrap(), "{} is held", hash);
            let circle = format!("Packed delta {} stands on itself", closes_at);
            assert!(error.contains(&circle), "the error must name the circle: {}", error);
        }
        assert!(!in_reconstruction(), "a failed read leaves nothing marked as being rebuilt");

        // Packs are read in the order of their names, so each read meets the circle first.
        write_raw_pack(&pack_folder(), "third", &[(b_hash.as_str(), full_record(&b))]);
        for (hash, content) in [(&c_hash, &c), (&b_hash, &b), (&t_hash, &t)] {
            let _fresh = file_utils::FreshReads::enter(); // Else the first read's cache serves the rest.
            assert!(whole_objects::is_held_whole(hash).unwrap(), "{} is not held", hash);
            let met = CIRCLES_MET.get();
            assert_eq!(file_utils::retrieve_object_by_hash(hash).as_ref(), Ok(content));
            assert!(CIRCLES_MET.get() > met, "the read of {} met no circle", hash);
        }

        file_utils::remove_dir_all(&temp).ok();
    }

    /// A failed read hashes each copy of each object at most a few times, however long the chain:
    /// one whose root is damaged, and one that runs in a circle, each held by two packs. Trying
    /// both copies of every base again under each copy of the delta above it would double the
    /// work at every level.
    ///
    /// What failed is forgotten with the read: a whole copy of the chain's first object, stored
    /// afterwards, serves the next one.
    ///
    /// Revert: `read_delta_base` does not keep what failed → the work doubles per level → red.
    /// Revert: nothing clears it after the read → the next read fails too → red.
    #[test]
    fn a_failed_read_does_not_repeat_its_work_at_every_level_of_a_chain() {
        const LEVELS: usize = 14;
        let contents: Vec<Vec<u8>> = (0..=LEVELS).map(numbered_content).collect();
        let hashes: Vec<String> =
            contents.iter().map(|c| blake3::hash(c).to_hex().to_string()).collect();
        let on = |i: usize, base: usize| {
            (hashes[i].as_str(), delta_record(&hashes[base], &contents[base], &contents[i]))
        };
        let chain = || (1..=LEVELS).map(|i| on(i, i - 1));
        let damaged_root =
            (hashes[0].as_str(), full_record(b"the root's record holds other bytes"));

        for (shape, root) in [("damaged root", damaged_root), ("circle", on(0, LEVELS))] {
            let temp = fresh_root(&format!("failed-chain-{}", shape.replace(' ', "-")));
            let _scope = StorageRootScope::enter(&temp);
            let records: Vec<_> = std::iter::once(root).chain(chain()).collect();
            for stem in ["first", "second"] {
                write_raw_pack(&pack_folder(), stem, &records);
            }

            let (hashed, tried) = (verify_calls(), BASES_TRIED.get());
            assert!(file_utils::retrieve_object_by_hash(&hashes[LEVELS]).is_err(), "{}", shape);
            // Two copies of the object asked for, and the reload of the packs reads both again.
            let most = 4 * 2 * (LEVELS + 1);
            let (hashed, tried) = (verify_calls() - hashed, BASES_TRIED.get() - tried);
            assert!(hashed <= most, "{}: {} hashes", shape, hashed);
            assert!((LEVELS..=most).contains(&tried), "{}: {} bases tried", shape, tried);

            let whole = [(hashes[0].as_str(), full_record(&contents[0]))];
            write_raw_pack(&pack_folder(), "third", &whole);
            let read = file_utils::retrieve_object_by_hash(&hashes[LEVELS]);
            assert_eq!(read.as_ref(), Ok(&contents[LEVELS]), "{}", shape);
            file_utils::remove_dir_all(&temp).ok();
        }
    }

    /// An object that failed beneath a base, because its chain came back to that base, is tried again
    /// once the base was read from another copy. The packs are asked directly: a whole read goes
    /// over them twice, and the second time `base` is cached.
    ///
    /// Revert: `read_delta_base` keeps the failures found beneath a base that then reads → red.
    #[test]
    fn a_failure_beneath_a_base_that_then_reads_is_forgotten() {
        let temp = fresh_root("failure-beneath");
        let _scope = StorageRootScope::enter(&temp);
        let contents: Vec<Vec<u8>> = (0..5).map(numbered_content).collect();
        let hashes: Vec<String> =
            contents.iter().map(|c| blake3::hash(c).to_hex().to_string()).collect();
        let [top, forked, base, beneath, whole] = [0, 1, 2, 3, 4];
        let on = |i: usize, base: usize, content: &[u8]| {
            (hashes[i].as_str(), delta_record(&hashes[base], &contents[base], content))
        };

        // Packs are read in the order of their names. The damaged copy of `forked` has `base` read,
        // whose first copy stands on `beneath`, which stands on `base`. The second copy of `base` is
        // a delta too: a whole one would serve `beneath` at once.
        let first = [
            on(top, forked, &contents[top]),
            on(forked, base, b"damaged"),
            on(base, beneath, &contents[base]),
            on(beneath, base, &contents[beneath]),
        ];
        write_raw_pack(&pack_folder(), "first", &first);
        let second = [
            on(forked, beneath, &contents[forked]),
            on(base, whole, &contents[base]),
            (hashes[whole].as_str(), full_record(&contents[whole])),
        ];
        write_raw_pack(&pack_folder(), "second", &second);

        let met = CIRCLES_MET.get();
        assert_eq!(packs_verified(&hashes[top]), contents[top]);
        assert!(CIRCLES_MET.get() > met, "the read met no circle");
        file_utils::remove_dir_all(&temp).ok();
    }

    /// What a read remembers of failed bases never hides a copy that can serve it. Random stores of
    /// a few objects, each with up to three copies (whole or a delta on any object, itself included,
    /// and either of them sometimes damaged) spread over three packs: a read succeeds exactly when
    /// the object can be rebuilt, worked out here as the fewest deltas each object is away from a
    /// whole copy. Half the stores are read with a low depth limit: an object further away may still
    /// read, over a cached base. The packs are asked directly, as a whole read goes over them twice.
    ///
    /// Revert: `read_delta_base` keeps the failures found beneath a base that then reads, or `holds`
    /// ignores the depth → an object that can be rebuilt fails → red.
    #[test]
    fn a_read_succeeds_exactly_when_some_copy_can_be_rebuilt() {
        const OBJECTS: usize = 6;
        let contents: Vec<Vec<u8>> = (0..OBJECTS).map(numbered_content).collect();
        let hashes: Vec<String> =
            contents.iter().map(|c| blake3::hash(c).to_hex().to_string()).collect();
        let temp = fresh_root("random-copies");
        let _scope = StorageRootScope::enter(&temp);
        let mut state = 1u64;
        let mut random = |below: usize| lcg(&mut state) as usize % below;

        const LOW_LIMIT: usize = 4;
        let (mut served, mut refused) = (0, 0);
        for round in 0..600 {
            let limit = [MAX_RECONSTRUCT_DEPTH as usize, LOW_LIMIT][round % 2];
            DEPTH_LIMIT.set(limit);
            // The bases of each object's good deltas, and how many deltas it is from a whole copy.
            let mut bases: Vec<Vec<usize>> = vec![Vec::new(); OBJECTS];
            let mut away: [Option<usize>; OBJECTS] = [None; OBJECTS];
            for stem in ["first", "second", "third"] {
                let mut records = Vec::new();
                for i in 0..OBJECTS {
                    let record = match random(12) {
                        0..=1 => continue,
                        2 => full_record(b"damaged"),
                        3 => {
                            away[i] = Some(0);
                            full_record(&contents[i])
                        }
                        4..=6 => {
                            let base = random(OBJECTS);
                            delta_record(&hashes[base], &contents[base], b"damaged")
                        }
                        _ => {
                            let base = random(OBJECTS);
                            bases[i].push(base);
                            delta_record(&hashes[base], &contents[base], &contents[i])
                        }
                    };
                    records.push((hashes[i].as_str(), record));
                }
                write_raw_pack(&pack_folder(), stem, &records);
            }
            for _ in 0..OBJECTS {
                for i in 0..OBJECTS {
                    let over = bases[i].iter().filter_map(|&base| Some(away[base]? + 1)).min();
                    away[i] = [away[i], over].into_iter().flatten().min();
                }
            }

            for i in 0..OBJECTS {
                let _fresh = file_utils::FreshReads::enter(); // Each read finds its own way.
                let read = retrieve_from_packs(&hashes[i]).unwrap();
                let is_read = matches!(&read, PackRetrieval::Verified(b) if *b == contents[i]);
                let expected = match away[i] {
                    Some(deltas) if deltas > limit => is_read,
                    away => away.is_some(),
                };
                assert_eq!(is_read, expected, "round {}, object {}: {:?}", round, i, read);
                *if is_read { &mut served } else { &mut refused } += 1;
            }
        }
        DEPTH_LIMIT.set(MAX_RECONSTRUCT_DEPTH as usize);
        assert!(served > 400 && refused > 400, "{} served, {} refused", served, refused);
        file_utils::remove_dir_all(&temp).ok();
    }

    fn numbered_hash(n: usize) -> String {
        blake3::hash(&numbered_content(n)).to_hex().to_string()
    }

    /// One of a family of similar contents, told apart by `n`.
    fn numbered_content(n: usize) -> Vec<u8> {
        [deterministic_fill(400).as_slice(), format!("\nversion {}\n", n).as_bytes()].concat()
    }

    /// Call `f` once the stack in use, measured from `top` (an address in an outer frame), is at
    /// least `bytes`.
    #[inline(never)]
    fn beneath_used_stack<R>(top: usize, bytes: usize, f: &dyn Fn() -> R) -> R {
        let frame = std::hint::black_box([0u8; 1024]);
        let here = std::hint::black_box(&frame as *const _ as usize);
        if here.abs_diff(top) >= bytes {
            return f();
        }
        let result = beneath_used_stack(top, bytes, f);
        std::hint::black_box(&frame);
        result
    }

    /// A chain whose middle record decodes to the wrong bytes fails its target's read with the
    /// error naming the corrupt middle object — the attribution the fully verified read gives —
    /// and the middle object fails its own read.
    ///
    /// Mutation: return the unverified attempt's error instead of redoing the read with every
    /// base verified → the error names the target, not the corrupt base → red.
    #[test]
    fn a_corrupt_intermediate_base_fails_the_read_naming_the_base() {
        let temp = fresh_root("delta-chain-corrupt-base");
        let _scope = StorageRootScope::enter(&temp);
        let [(c, c_hash), (b, b_hash), (t, t_hash)] = chain_contents("corrupt-base");
        let wrong_b = [b.as_slice(), b"not what b holds"].concat();
        write_raw_pack(
            &temp.join(".forklift/objects/pack"),
            "chain",
            &[
                (&c_hash, full_record(&c)),
                (&b_hash, delta_record(&c_hash, &c, &wrong_b)),
                (&t_hash, delta_record(&b_hash, &b, &t)),
            ],
        );

        let error = file_utils::retrieve_object_by_hash(&t_hash).unwrap_err();
        assert!(
            error.contains(&format!("Object {} is corrupt", b_hash)),
            "the error must name the corrupt base, got: {}",
            error
        );
        let error = file_utils::retrieve_object_by_hash(&b_hash).unwrap_err();
        assert!(error.contains(&format!("Object {} is corrupt", b_hash)), "got: {}", error);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A target encoded against the bytes a corrupt base's record actually decodes to reads,
    /// because its own bytes verify — but those base bytes are never served as the base, before
    /// or after the target's read put them in the unverified base cache.
    ///
    /// Mutation: have the direct read take a cached unverified base (look `hash` up in
    /// `unverified_base_cache` in `retrieve_object_by_hash_shared`) → the base's read returns the
    /// wrong bytes → red.
    #[test]
    fn bytes_reconstructed_for_a_corrupt_base_are_never_served_as_that_base() {
        let temp = fresh_root("delta-chain-unverified-base");
        let _scope = StorageRootScope::enter(&temp);
        let [(c, c_hash), (b, b_hash), (t, t_hash)] = chain_contents("unverified-base");
        let wrong_b = [b.as_slice(), b"not what b holds"].concat();
        write_raw_pack(
            &temp.join(".forklift/objects/pack"),
            "chain",
            &[
                (&c_hash, full_record(&c)),
                (&b_hash, delta_record(&c_hash, &c, &wrong_b)),
                (&t_hash, delta_record(&b_hash, &wrong_b, &t)),
            ],
        );

        assert_eq!(file_utils::retrieve_object_by_hash(&t_hash).unwrap(), t);
        let error = file_utils::retrieve_object_by_hash(&b_hash).unwrap_err();
        assert!(error.contains(&format!("Object {} is corrupt", b_hash)), "got: {}", error);
        assert!(matches!(retrieve_from_packs(&b_hash).unwrap(), PackRetrieval::Failed(..)));

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// Reading the end of a long chain whose root is corrupt reloads the pack registry once, for
    /// the read that was asked for — not at every level of the chain, which doubled per level.
    ///
    /// Mutation: drop the two `in_reconstruction()` arms in `read_object_classified` → 1023
    /// (2^10 − 1) forced reloads → red.
    #[test]
    fn a_corrupt_chain_root_costs_one_registry_reload_not_one_per_level() {
        let temp = fresh_root("delta-chain-corrupt-root");
        let _scope = StorageRootScope::enter(&temp);

        let versions: Vec<Vec<u8>> = (0..10)
            .map(|i| {
                [deterministic_fill(4000).as_slice(), format!("\nversion {}\n", i).as_bytes()]
                    .concat()
            })
            .collect();
        let hashes: Vec<String> =
            versions.iter().map(|v| blake3::hash(v).to_hex().to_string()).collect();
        let mut records =
            vec![(hashes[0].as_str(), full_record(b"the root's record holds other bytes"))];
        for i in 1..versions.len() {
            records.push((
                hashes[i].as_str(),
                delta_record(&hashes[i - 1], &versions[i - 1], &versions[i]),
            ));
        }
        write_raw_pack(&temp.join(".forklift/objects/pack"), "chain", &records);

        let before = FORCED_RELOADS.with(|reloads| reloads.get());
        let error = file_utils::retrieve_object_by_hash(hashes.last().unwrap()).unwrap_err();
        assert!(error.contains(&format!("Object {} is corrupt", hashes[0])), "got: {}", error);
        assert_eq!(FORCED_RELOADS.with(|reloads| reloads.get()) - before, 1);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// `compact --all` never copies a delta verbatim once its base is repacked from a different
    /// copy than the one the delta was encoded against. The pack that sorts first holds a corrupt
    /// base record and a target encoded against what that record decodes to; a later pack holds a
    /// good copy of the base. So the target reads before the repack: its read meets the corrupt
    /// copy first. The repack keeps the base's good copy alone, against which a verbatim copy of
    /// the target could never decode, so it must read the target rather than copy it. That read
    /// may meet either copy, depending on what the caches hold, so the run may either fail loudly
    /// naming the target, with the old packs left in place, or succeed with the target still
    /// readable. What it must never do is succeed and lose the target.
    ///
    /// Mutation: drop the copied-delta pass at the end of `collect_targets` → the compact succeeds
    /// and the target no longer reads → red.
    #[test]
    fn a_repack_never_copies_a_delta_whose_base_it_repacks_from_another_copy() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let temp = fresh_root("delta-copy-reread-base");
        let _scope = StorageRootScope::enter(&temp);
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let body = deterministic_fill(6000);
        let base = LooseObjectBuilder::build_blob(&Blob {
            content: [body.as_slice(), b"\nv1\n"].concat(),
        });
        let target = LooseObjectBuilder::build_blob(&Blob {
            content: [body.as_slice(), b"\nv1\nv2\n"].concat(),
        });
        let wrong_base = [base.content.as_slice(), b"not what the base holds"].concat();

        let pack_folder = temp.join(".forklift/objects/pack");
        write_raw_pack(
            &pack_folder,
            "a-crafted",
            &[
                (&base.hash, full_record(&wrong_base)),
                (&target.hash, delta_record(&base.hash, &wrong_base, &target.content)),
            ],
        );
        write_raw_pack(&pack_folder, "z-good-base", &[(&base.hash, full_record(&base.content))]);

        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        tree.add_child(TreeItem::new(
            "base.txt".to_string(),
            base.hash.clone(),
            DirEntryType::Normal,
        ));
        tree.add_child(TreeItem::new(
            "target.txt".to_string(),
            target.hash.clone(),
            DirEntryType::Normal,
        ));
        let mut tree_object = LooseObjectBuilder::build_tree(&tree);
        tree_object.store().unwrap();
        let mut parcel = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree_object.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("crafted".to_string()),
        });
        parcel.store().unwrap();
        pallet_utils::update_pallet_head(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        assert!(
            matches!(retrieve_from_packs(&target.hash).unwrap(), PackRetrieval::Verified(_)),
            "the fixture's target must read before the repack"
        );

        match compact(true, false, true, &Progress::NONE) {
            Ok(_) => {
                invalidate_cache();
                assert!(
                    matches!(
                        retrieve_from_packs(&target.hash).unwrap(),
                        PackRetrieval::Verified(_)
                    ),
                    "a repack that succeeds must leave the target readable"
                );
            }
            Err(error) => {
                assert!(
                    error.contains(&target.hash),
                    "the failed repack must name the target: {}",
                    error
                );
                assert!(
                    pack_folder.join("a-crafted.pack").exists()
                        && pack_folder.join("z-good-base.pack").exists(),
                    "a failed repack must leave the old packs in place"
                );
            }
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A full warehouse at a fresh root whose `main` holds one parcel per entry of `parcels`, oldest
    /// first, each naming its files and their contents.
    pub(crate) fn stack_history(
        name: &str,
        parcels: &[Vec<(&str, &Blob)>],
    ) -> (PathBuf, StorageRootScope) {
        let temp = fresh_root(name);
        let scope = StorageRootScope::enter(&temp);
        pallet_utils::create_position_if_not_exists().unwrap();
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let mut head: Option<String> = None;
        for (number, files) in parcels.iter().enumerate() {
            let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
            for (file, blob) in files {
                let mut object = LooseObjectBuilder::build_blob(blob);
                object.store().unwrap();
                tree.add_child(TreeItem::new(file.to_string(), object.hash, DirEntryType::Normal));
            }
            let mut tree_object = LooseObjectBuilder::build_tree(&tree);
            tree_object.store().unwrap();
            let mut parcel = LooseObjectBuilder::build_parcel(&Parcel {
                tree_hash: tree_object.hash.clone(),
                parents: head.iter().cloned().collect(),
                actions: Vec::new(),
                description: Some(format!("parcel {}", number)),
            });
            parcel.store().unwrap();
            head = Some(parcel.hash);
        }
        pallet_utils::update_pallet_head(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &head.expect("a history holds a parcel"),
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        (temp, scope)
    }

    /// Contents that differ in one line each, so any of them is a small delta of any other.
    fn similar_blobs(count: usize) -> Vec<Blob> {
        let body = deterministic_fill(6000);
        (0..count)
            .map(|i| Blob {
                content: [body.as_slice(), format!("\nversion {}\n", i).as_bytes()].concat(),
            })
            .collect()
    }

    /// The depth of every packed object, found by walking record headers; panics on a circle.
    fn packed_depths() -> Vec<u32> {
        invalidate_cache();
        let packs = loaded_packs().unwrap();
        let packs: Vec<&LoadedPack> = packs.packs.iter().collect();
        let mut known = HashMap::new();
        let mut depths = Vec::new();
        for pack in &packs {
            for record in pack.records().unwrap().iter() {
                let mut hash = [0u8; HASH_LEN];
                hash.copy_from_slice(record.hash);
                let depth = true_depth(hash, &mut known, &packs, &HashSet::new(), &HashSet::new());
                depths.push(depth.expect("every chain ends").unwrap());
            }
        }
        depths
    }

    fn packed_depth(blob: &Blob) -> u32 {
        let packs = loaded_packs().unwrap();
        let packs: Vec<&LoadedPack> = packs.packs.iter().collect();
        let hash = hash_to_bytes(&LooseObjectBuilder::build_blob(blob).hash).unwrap();
        let none = HashSet::new();
        true_depth(hash, &mut HashMap::new(), &packs, &none, &none).unwrap().unwrap()
    }

    fn assert_packed_and_readable(blobs: &[&Blob]) {
        invalidate_cache();
        for blob in blobs {
            let hash = LooseObjectBuilder::build_blob(blob).hash;
            assert!(
                matches!(retrieve_from_packs(&hash), Ok(PackRetrieval::Verified(_))),
                "{} must read from the packs",
                hash
            );
        }
    }

    /// The old pack holds Y -> X -> D -> G, where nothing reaches G, and history stacked the same
    /// contents as Y, D, X. G's loss makes the repack encode D and X anew, with Y as D's base.
    ///
    /// Revert: encode anew only the deltas directly on an encoded object, and take a base without
    /// asking `undecided` -> Y stays a delta of X, D becomes one of Y and X one of D.
    #[test]
    fn a_repack_never_closes_a_circle_of_deltas() {
        let blobs = similar_blobs(4);
        let garbage = LooseObjectBuilder::build_blob(&blobs[3]);
        // Records are visited in hash order, and the circle needs Y before X.
        let mut live: Vec<&Blob> = blobs[..3].iter().collect();
        live.sort_by_key(|blob| LooseObjectBuilder::build_blob(blob).hash);
        let (y, x, d) = (live[0], live[1], live[2]);

        let (temp, _scope) =
            stack_history("circle", &[vec![("f", y)], vec![("f", d)], vec![("f", x)]]);
        let objects = [y, x, d].map(LooseObjectBuilder::build_blob);
        let [y_object, x_object, d_object] = &objects;
        let on = |base: &LooseObject, target: &LooseObject| {
            delta_record(&base.hash, &base.content, &target.content)
        };
        write_raw_pack(
            &pack_folder(),
            "chain",
            &[
                (&garbage.hash, full_record(&garbage.content)),
                (&d_object.hash, on(&garbage, d_object)),
                (&x_object.hash, on(d_object, x_object)),
                (&y_object.hash, on(x_object, y_object)),
            ],
        );
        for object in &objects {
            let (folder, file) = file_utils::get_path_for_object(&object.hash).unwrap();
            file_utils::remove_file(Path::new(&folder).join(file)).unwrap();
        }

        compact(true, false, false, &Progress::NONE).unwrap();

        assert!(!pack_folder().join("chain.pack").exists(), "the repack replaces the old pack");
        assert_packed_and_readable(&[y, x, d]);
        file_utils::remove_dir_all(&temp).ok();
    }

    /// Revert: encode anew only the direct dependents -> the third target stays a copy.
    #[test]
    fn every_delta_above_an_encoded_object_is_encoded() {
        let copy = |is_delta| Source::CopyRecord { pack_index: 0, offset: 0, len: 1, is_delta };
        let target = |id: u8, source| PackTarget { hash: [id; HASH_LEN], size: 1, source };
        // 2 stands on 1 and 1 on 0, which is encoded; 4 stands on 3, which is copied.
        let mut targets = vec![
            target(2, copy(true)),
            target(1, copy(true)),
            target(0, Source::Reconstruct { loose_source: None }),
            target(3, copy(false)),
            target(4, copy(true)),
        ];

        encode_dependents_of_encoded(
            &mut targets,
            vec![(0, [1; HASH_LEN]), (1, [0; HASH_LEN]), (4, [3; HASH_LEN])],
        );

        let copied = targets.iter().map(|t| matches!(t.source, Source::CopyRecord { .. }));
        assert_eq!(copied.collect::<Vec<_>>(), [false, false, false, true, true]);
    }

    /// Each record's base has the hash before its own, so the check meets every base first and never
    /// walks more than one step: only the depth tells that the chain is too long.
    ///
    /// Revert: drop the comparison with `MAX_RECONSTRUCT_DEPTH` -> the longer chain is accepted.
    #[test]
    fn a_new_chain_longer_than_a_read_follows_stops_the_compaction() {
        let temp = fresh_root("refused-long-chain");
        let _scope = StorageRootScope::enter(&temp);
        let hashes: Vec<String> =
            (0..MAX_RECONSTRUCT_DEPTH + 2).map(|i| format!("{:064x}", i)).collect();
        let mut records = vec![(hashes[0].as_str(), full_record(b"root"))];
        for pair in hashes.windows(2) {
            records.push((&pair[1], delta_record(&pair[0], b"", b"")));
        }
        let folder = pack_folder();
        let files = |stem: &str| ["pack", "idx"].map(|e| folder.join(format!("{}.{}", stem, e)));

        write_raw_pack(&folder, "at-limit", &records[..records.len() - 1]);
        let new_files = HashSet::from(files("at-limit"));
        refuse_endless_chains(&new_files, &[], &PackSet::empty()).unwrap();
        for file in &new_files {
            file_utils::remove_file(file).unwrap();
        }

        write_raw_pack(&folder, "past-limit", &records);
        let error =
            refuse_endless_chains(&HashSet::from(files("past-limit")), &[], &PackSet::empty());
        assert!(error.unwrap_err().contains("more deltas than a read follows"));
        file_utils::remove_dir_all(&temp).ok();
    }

    /// A store that already holds a longer chain than a read follows: the repack copies it, and must
    /// keep the old pack.
    ///
    /// Revert: drop the check from `compact_held` -> the repack succeeds and deletes the old pack.
    #[test]
    fn a_repack_that_ends_in_an_endless_chain_deletes_nothing() {
        let first = similar_blobs(1);
        let (temp, _scope) = stack_history("copied-long-chain", &[vec![("f", &first[0])]]);
        let hashes: Vec<String> =
            (0..MAX_RECONSTRUCT_DEPTH + 2).map(|i| format!("{:064x}", i)).collect();
        let mut records = vec![(hashes[0].as_str(), full_record(b"root"))];
        for pair in hashes.windows(2) {
            records.push((&pair[1], delta_record(&pair[0], b"", b"")));
        }
        write_raw_pack(&pack_folder(), "long", &records);

        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        for hash in &hashes {
            tree.add_child(TreeItem::new(hash.clone(), hash.clone(), DirEntryType::Normal));
        }
        let mut tree = LooseObjectBuilder::build_tree(&tree);
        tree.store().unwrap();
        let head = pallet_utils::get_pallet_head("main").unwrap();
        let mut parcel = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree.hash,
            parents: head.iter().cloned().collect(),
            actions: Vec::new(),
            description: None,
        });
        parcel.store().unwrap();
        pallet_utils::update_pallet_head(
            "main",
            head.as_deref(),
            &parcel.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let Err(error) = compact(true, false, false, &Progress::NONE) else {
            panic!("the repack must be refused")
        };

        assert!(error.contains("removed nothing"), "{}", error);
        let left = |extension| {
            let files = std::fs::read_dir(pack_folder()).unwrap();
            files
                .filter(|f| f.as_ref().unwrap().path().extension().is_some_and(|e| e == extension))
                .count()
        };
        assert!(pack_folder().join("long.pack").exists());
        assert_eq!((left("pack"), left("idx")), (1, 1), "only the old pack stays");
        file_utils::remove_dir_all(&temp).ok();
    }

    /// The old pack holds M as a delta of L, M is loose as well, and L is only loose, with M as the
    /// version before it. Reads find the old pack first.
    ///
    /// Revert: leave the packed objects out of `never_bases` -> L becomes a delta of M, and M of L.
    #[test]
    fn a_plain_compaction_takes_no_base_an_old_pack_also_holds() {
        let blobs = similar_blobs(2);
        let (m, l) = (&blobs[0], &blobs[1]);
        let (temp, _scope) = stack_history("old-copy", &[vec![("f", m)], vec![("f", l)]]);
        let [m_object, l_object] = [m, l].map(LooseObjectBuilder::build_blob);
        let on_l = delta_record(&l_object.hash, &l_object.content, &m_object.content);
        write_raw_pack(&pack_folder(), "!old", &[(&m_object.hash, on_l)]);

        compact(false, false, false, &Progress::NONE).unwrap();

        assert_packed_and_readable(&[m, l]);
        file_utils::remove_dir_all(&temp).ok();
    }

    /// The old pack holds B -> M -> L, M is loose as well, and L is only loose, with B as the
    /// version before it. Reads find the old pack first.
    ///
    /// Revert: drop the `unsettled` check from `true_depth` -> L becomes a delta of B, and closes a
    /// circle.
    #[test]
    fn a_plain_compaction_extends_no_chain_through_an_old_copy() {
        let blobs = similar_blobs(3);
        let (b, m, l) = (&blobs[0], &blobs[1], &blobs[2]);
        let (temp, _scope) =
            stack_history("old-copy-below", &[vec![("g", m)], vec![("f", b)], vec![("f", l)]]);
        let [b_object, m_object, l_object] = [b, m, l].map(LooseObjectBuilder::build_blob);
        let on_l = delta_record(&l_object.hash, &l_object.content, &m_object.content);
        let on_m = delta_record(&m_object.hash, &m_object.content, &b_object.content);
        write_raw_pack(&pack_folder(), "!old", &[(&m_object.hash, on_l), (&b_object.hash, on_m)]);
        let (folder, file) = file_utils::get_path_for_object(&b_object.hash).unwrap();
        file_utils::remove_file(Path::new(&folder).join(file)).unwrap();

        compact(false, false, false, &Progress::NONE).unwrap();

        assert_packed_and_readable(&[b, m, l]);
        file_utils::remove_dir_all(&temp).ok();
    }

    /// The old pack holds Y as a delta of X, X is only loose, and Y is the version before X.
    ///
    /// Revert: take a base without asking `undecided` -> X becomes a delta of the copied Y.
    #[test]
    fn a_repack_takes_no_base_that_stands_on_the_object_itself() {
        let blobs = similar_blobs(2);
        let (y, x) = (&blobs[0], &blobs[1]);
        let (temp, _scope) = stack_history("loose-base", &[vec![("f", y)], vec![("f", x)]]);
        let [y_object, x_object] = [y, x].map(LooseObjectBuilder::build_blob);
        let on_x = delta_record(&x_object.hash, &x_object.content, &y_object.content);
        write_raw_pack(&pack_folder(), "old", &[(&y_object.hash, on_x)]);
        let (folder, file) = file_utils::get_path_for_object(&y_object.hash).unwrap();
        file_utils::remove_file(Path::new(&folder).join(file)).unwrap();

        compact(true, false, false, &Progress::NONE).unwrap();

        assert_packed_and_readable(&[y, x]);
        file_utils::remove_dir_all(&temp).ok();
    }

    /// The only copy of a packed delta's base is a corrupt loose file.
    ///
    /// Revert: encode anew what stands on a loose object too -> the repack fails on the delta.
    #[test]
    fn a_corrupt_loose_base_does_not_stop_a_repack() {
        let blobs = similar_blobs(2);
        let (temp, _scope) =
            stack_history("corrupt-base", &[vec![("f", &blobs[0])], vec![("f", &blobs[1])]]);
        let [base, delta] = [0, 1].map(|i| LooseObjectBuilder::build_blob(&blobs[i]));
        let on_base = delta_record(&base.hash, &base.content, &delta.content);
        write_raw_pack(&pack_folder(), "old", &[(&delta.hash, on_base)]);
        let loose = |object: &LooseObject| {
            let (folder, file) = file_utils::get_path_for_object(&object.hash).unwrap();
            Path::new(&folder).join(file)
        };
        file_utils::remove_file(loose(&delta)).unwrap();
        file_utils::remove_file(loose(&base)).unwrap();
        std::fs::write(loose(&base), b"not an object").unwrap();

        let stats = compact(true, false, false, &Progress::NONE).unwrap();

        assert_eq!(stats.corrupt_skipped, 1);
        assert!(loose(&base).exists());
        file_utils::remove_dir_all(&temp).ok();
    }

    /// Every version comes back later, newest first, and a second file changes in every parcel, so
    /// each version is met again at its path.
    ///
    /// Revert: number an object on every appearance -> each version is packed before its base, so
    /// nearly all of them are packed full.
    #[test]
    fn a_returning_version_does_not_lengthen_a_chain() {
        let blobs = similar_blobs(MAX_DELTA_CHAIN as usize + 20);
        let counters: Vec<Blob> =
            (0..blobs.len() * 3).map(|i| Blob { content: format!("{}", i).into_bytes() }).collect();
        let order = blobs.iter().flat_map(|blob| [blob, blob]).chain(blobs.iter().rev());
        let parcels: Vec<_> =
            order.zip(&counters).map(|(blob, counter)| vec![("f", blob), ("g", counter)]).collect();
        let (temp, _scope) = stack_history("returning", &parcels);

        compact(false, false, false, &Progress::NONE).unwrap();

        let deepest = packed_depths().into_iter().max().unwrap();
        assert!(deepest <= MAX_DELTA_CHAIN, "deepest chain: {}", deepest);
        let full = blobs.iter().filter(|blob| packed_depth(blob) == 0).count();
        assert!(full <= 2, "one full version starts each chain: {} are full", full);
        assert_packed_and_readable(&blobs.iter().collect::<Vec<_>>());
        file_utils::remove_dir_all(&temp).ok();
    }

    /// Many similar files first stored together form a chain in the size window, and the versions of
    /// one of them form another on top of it.
    ///
    /// Revert: let first versions and later ones share a batch -> the window's depth is not known
    /// when the second version chooses its base, so it is packed full.
    #[test]
    fn a_chain_of_versions_counts_the_window_chain_below_it() {
        let blobs = similar_blobs(80);
        let (files, versions) = blobs.split_at(45);
        let names: Vec<String> = (0..files.len()).map(|i| format!("f{}", i)).collect();
        let first: Vec<_> = names.iter().map(String::as_str).zip(files).collect();
        let mut parcels = vec![first.clone()];
        for version in versions {
            let mut parcel = first.clone();
            parcel[0].1 = version;
            parcels.push(parcel);
        }
        // The window packs equal sizes in hash order: put the versions on the last of them.
        let last = (0..files.len())
            .max_by_key(|i| LooseObjectBuilder::build_blob(&files[*i]).hash)
            .unwrap();
        for parcel in &mut parcels {
            let (top, deep) = (parcel[0].1, parcel[last].1);
            (parcel[0].1, parcel[last].1) = (deep, top);
        }
        let (temp, _scope) = stack_history("window-below", &parcels);

        compact(false, false, false, &Progress::NONE).unwrap();

        let deepest = packed_depths().into_iter().max().unwrap();
        assert!(deepest <= MAX_DELTA_CHAIN, "deepest chain: {}", deepest);
        let depth = packed_depth(&versions[0]);
        assert!(depth > 1, "the second version stands on the window chain: {}", depth);
        assert_packed_and_readable(&blobs.iter().collect::<Vec<_>>());
        file_utils::remove_dir_all(&temp).ok();
    }

    /// Two deltas of each other, in a pack the run wrote: refused, and the run's own pack removed,
    /// while a pack that was there before stays.
    #[test]
    fn a_circle_in_the_new_packs_stops_the_compaction() {
        let blobs = similar_blobs(3);
        let (temp, _scope) = stack_history("refused-circle", &[vec![("f", &blobs[2])]]);
        let [a, b] = [0, 1].map(|i| LooseObjectBuilder::build_blob(&blobs[i]));
        let folder = pack_folder();
        write_raw_pack(&folder, "before", &[(&a.hash, full_record(&a.content))]);
        let existing = loaded_packs().unwrap();
        write_raw_pack(
            &folder,
            "written",
            &[
                (&a.hash, delta_record(&b.hash, &b.content, &a.content)),
                (&b.hash, delta_record(&a.hash, &a.content, &b.content)),
            ],
        );
        let files = |stem: &str| ["pack", "idx"].map(|e| folder.join(format!("{}.{}", stem, e)));
        let new_files: HashSet<PathBuf> = files("written").into_iter().collect();

        // A new pack that does not load has not been checked.
        let lost = new_files.iter().cloned().chain([folder.join("lost.pack")]).collect();
        let keep = loaded_packs().unwrap();
        assert!(refuse_endless_chains(&lost, &[], &keep).unwrap_err().contains("lost.pack"));
        drop(keep);

        // With the full copy of `a` staying, the chain of `b` ends there.
        refuse_endless_chains(&new_files, &[], &existing).unwrap();

        let error = refuse_endless_chains(&new_files, &files("before"), &existing).unwrap_err();

        assert!(error.contains("removed nothing"), "{}", error);
        assert!(files("written").iter().all(|file| !file.exists()));
        assert!(files("before").iter().all(|file| file.exists()));
        file_utils::remove_dir_all(&temp).ok();
    }

    /// Rename a just-finalized pack pair's stem, so file-name enumeration order is deterministic
    /// in a test. Pack stems are otherwise layout-derived (`compute_pack_id`, layout-hashed) and
    /// so arbitrary from a test's point of view; `load_pack_pair` validates magic/version/record
    /// structure, never the stem (see the load-time sort's own precondition note on
    /// `retrieve_from_packs`'s I5 falsifier), so any stem is safe to give it.
    fn rename_pack_stem(artifacts: &[TransportPackArtifact], pack_folder: &Path, new_stem: &str) {
        assert_eq!(artifacts.len(), 1, "test fixture expects exactly one pack artifact pair");
        for artifact_path in [&artifacts[0].data_path, &artifacts[0].index_path] {
            let extension = artifact_path.extension().unwrap().to_str().unwrap();
            let new_path = pack_folder.join(format!("{}.{}", new_stem, extension));
            file_utils::rename(artifact_path, &new_path).unwrap();
        }
    }

    /// (I5, falsifies `pack_utils.rs:1148`'s old first-locate-wins `return`) A located pack
    /// record that fails to resolve must never suppress a good, verifying record for the same
    /// hash sitting in a *different* pack — `retrieve_from_packs` must try every locating pack,
    /// not just the first. The load-time file-name sort (§2c) forces the broken copy to be
    /// enumerated first on every platform, so this pins the worst order deterministically rather
    /// than depending on `read_dir`'s platform-arbitrary order to happen to hit it.
    ///
    /// Mutation: restore the unconditional `return resolve_record(...).map(Some)` on the first
    /// `locate` hit (the pre-fix body of `retrieve_from_packs`) → the broken pack (enumerated
    /// first) wins and the good copy is never even tried → red.
    #[test]
    fn a_broken_record_falls_through_to_a_good_copy_in_a_later_pack() {
        let temp = std::env::temp_dir()
            .join(format!("forklift-pack-broken-then-good-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let folder = pack_folder();

        let content = b"a genuinely good copy of X, sitting in the second, sorted-later pack";
        let hash = blake3::hash(content).to_hex().to_string();

        // Pack sorted first: a delta against a base that was never stored — located, but
        // unresolvable.
        let never_stored_base = "9".repeat(64);
        let mut broken_builder = TransportPackBuilder::new(&folder).unwrap();
        broken_builder
            .append_delta(&hash, &never_stored_base, 10, b"not a real delta payload")
            .unwrap();
        let broken_artifacts = broken_builder.finish().unwrap();
        rename_pack_stem(&broken_artifacts, &folder, "0000-broken-first");

        // Pack sorted after: a genuine full record for the same hash.
        let mut good_builder = TransportPackBuilder::new(&folder).unwrap();
        good_builder.append_full(&hash, content.as_slice()).unwrap();
        let good_artifacts = good_builder.finish().unwrap();
        rename_pack_stem(&good_artifacts, &folder, "zzzz-good-second");

        invalidate_cache();

        assert_eq!(packs_verified(&hash), content);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (I5, both-broken companion to the test above) When *every* locating pack's record fails to
    /// resolve, the terminal outcome is `Failed`, carrying the first error — never a silent
    /// success and never a panic from trying to keep scanning past the last pack.
    #[test]
    fn when_every_located_copy_is_broken_the_outcome_is_failed_not_verified() {
        let temp = std::env::temp_dir()
            .join(format!("forklift-pack-broken-then-broken-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let folder = pack_folder();

        let hash = "c".repeat(64);

        let never_stored_base_1 = "d".repeat(64);
        let mut first_builder = TransportPackBuilder::new(&folder).unwrap();
        first_builder
            .append_delta(&hash, &never_stored_base_1, 10, b"not a real delta payload")
            .unwrap();
        let first_artifacts = first_builder.finish().unwrap();
        rename_pack_stem(&first_artifacts, &folder, "0000-broken-first");

        let never_stored_base_2 = "e".repeat(64);
        let mut second_builder = TransportPackBuilder::new(&folder).unwrap();
        second_builder
            .append_delta(&hash, &never_stored_base_2, 10, b"also not a real delta payload")
            .unwrap();
        let second_artifacts = second_builder.finish().unwrap();
        rename_pack_stem(&second_artifacts, &folder, "zzzz-broken-second");

        invalidate_cache();

        assert!(
            matches!(retrieve_from_packs(&hash).unwrap(), PackRetrieval::Failed(..)),
            "every locating pack failed to resolve — the outcome must be Failed"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn a_short_delta_record_is_rejected_not_panicked() {
        // Index-level validation (`index_format`) only checks that offsets/lengths are in bounds
        // and exactly cover the data file — it has no notion of what a record's *kind*
        // byte requires, so it happily accepts a record too short to hold a delta's base hash. A
        // native writer never emits one, but a locally loaded pack is not re-verified against
        // that shape (unlike a transport-imported one, checked hash-by-hash on the way in), so a
        // disk-corrupted or hand-crafted index can still produce this. `read_record_header` must
        // reject it cleanly rather than panic indexing past the record's declared length.
        let temp =
            std::env::temp_dir().join(format!("forklift-pack-short-delta-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        let pack_folder = temp.join(".forklift/objects/pack");
        std::fs::create_dir_all(&pack_folder).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        // Data: header, then one RECORD_DELTA record with only 2 bytes after the
        // kind byte — nowhere near the 32-byte base hash the kind promises, let alone a VLQ
        // length after it.
        let mut data = Vec::new();
        data.extend_from_slice(PACK_DATA_MAGIC);
        data.extend_from_slice(&PACK_FORMAT_VERSION.to_le_bytes());
        let offset = data.len() as u64;
        data.push(RECORD_DELTA);
        data.extend_from_slice(&[0xAAu8, 0xBB]);
        let length = 3u64;

        // Index: header, then one record whose (offset, length) exactly covers the short
        // record above — so index-level validation passes and the pack loads.
        let index = build_index_bytes(&[([0u8; HASH_LEN], offset, length)]);

        let data_path = pack_folder.join("short-delta.pack");
        let index_path = pack_folder.join("short-delta.idx");
        std::fs::write(&data_path, &data).unwrap();
        std::fs::write(&index_path, &index).unwrap();

        let pack = load_pack_pair(&data_path, &index_path)
            .expect("index-level validation must accept this pack");
        pack.validate_full()
            .expect("the record tiles the data file, so full validation must accept it");

        let result = read_record_header(&pack, offset, length);
        assert!(
            result.is_err(),
            "a delta record too short for a base hash must be rejected, got {:?}",
            result
        );
        let message = result.unwrap_err();
        assert!(message.contains("truncated"), "the error should name the truncation: {}", message);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn true_depth_walks_a_delta_chain_iteratively_and_memoizes_every_hop() {
        // Longer than `MAX_DELTA_CHAIN`, which the function reports past and its caller enforces.
        let temp = std::env::temp_dir().join(format!("forklift-true-depth-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        let pack_folder = temp.join(".forklift/objects/pack");
        std::fs::create_dir_all(&pack_folder).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        const CHAIN_LEN: usize = 60;
        let hashes: Vec<[u8; HASH_LEN]> =
            (0..CHAIN_LEN).map(|i| *blake3::hash(&(i as u64).to_le_bytes()).as_bytes()).collect();

        // `read_record_header` never touches a record's payload bytes (only the kind byte and,
        // for a delta, the base hash and the VLQ length right after it), so placeholder bytes
        // stand in for them — no real zstd/delta encoding needed to exercise this.
        let mut data = Vec::new();
        data.extend_from_slice(PACK_DATA_MAGIC);
        data.extend_from_slice(&PACK_FORMAT_VERSION.to_le_bytes());

        let mut records: Vec<([u8; HASH_LEN], u64, u64)> = Vec::new();
        for (i, hash) in hashes.iter().enumerate() {
            let offset = data.len() as u64;
            if i == 0 {
                data.push(RECORD_FULL);
                data.extend_from_slice(&[0u8; 4]);
            } else {
                data.push(RECORD_DELTA);
                data.extend_from_slice(&hashes[i - 1]);
                data.extend_from_slice(&byte_utils::number_to_vlq_bytes(4));
                data.extend_from_slice(&[0u8; 2]);
            }
            records.push((*hash, offset, data.len() as u64 - offset));
        }

        // Index: every record sorted by hash (the index format requires it).
        let mut sorted = records.clone();
        sorted.sort_by_key(|a| a.0);
        let index = build_index_bytes(&sorted);

        let data_path = pack_folder.join("chain.pack");
        let index_path = pack_folder.join("chain.idx");
        std::fs::write(&data_path, &data).unwrap();
        std::fs::write(&index_path, &index).unwrap();

        let pack = load_pack_pair(&data_path, &index_path)
            .expect("a well-formed hand-built pack must load");
        let mut known = HashMap::new();
        let no_targets = HashSet::new();
        let tip_depth =
            true_depth(hashes[CHAIN_LEN - 1], &mut known, &[&pack], &no_targets, &no_targets)
                .expect("a well-formed chain must resolve");
        assert_eq!(
            tip_depth,
            Some((CHAIN_LEN - 1) as u32),
            "the tip's depth must equal its distance from the full base"
        );

        // Every hop was memoized along the way at its *own* correct depth, not just the tip's.
        for (i, hash) in hashes.iter().enumerate() {
            assert_eq!(
                *known.get(hash).unwrap(),
                i as u32,
                "hop {} must be memoized at its own true depth, not the tip's",
                i
            );
        }

        // A hash already resolved (in `known`) needs no pack access at all — the memoization
        // that makes a repeated query in the same run O(1). An empty pack slice proves it: if
        // this were not served from `known`, the lookup would find nothing and misreport 0.
        let mid_depth =
            true_depth(hashes[CHAIN_LEN / 2], &mut known, &[], &no_targets, &no_targets)
                .expect("a memoized hash needs no pack lookup");
        assert_eq!(mid_depth, Some((CHAIN_LEN / 2) as u32));

        // A chain that reaches an undecided object has no depth yet, until `known` holds that one.
        let undecided = HashSet::from([hashes[3]]);
        let tip = hashes[CHAIN_LEN - 1];
        let mut known = HashMap::new();
        assert_eq!(true_depth(tip, &mut known, &[&pack], &undecided, &no_targets), Ok(None));
        known.insert(hashes[3], 0);
        let depth = true_depth(tip, &mut known, &[&pack], &undecided, &no_targets);
        assert_eq!(depth, Ok(Some((CHAIN_LEN - 4) as u32)));

        // One that reaches an unsettled object never has one.
        let mut known = HashMap::from([(hashes[3], 0)]);
        assert_eq!(true_depth(tip, &mut known, &[&pack], &no_targets, &undecided), Ok(None));

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn a_read_reloads_the_pack_registry_when_an_external_compact_moved_the_object() {
        // A long-running process (a live server) whose cached pack registry predates an
        // *external* compact would miss an object that compact moved into a new pack and whose
        // loose source it swept — both the cached packs and the loose fallback come up empty.
        let temp =
            std::env::temp_dir().join(format!("forklift-reload-miss-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let content = b"an object another process packs out from under us".to_vec();
        let hash = blake3::hash(&content).to_hex().to_string();
        store_loose(&hash, &content);

        // Pack it (loose -> pack, loose file deleted). In-process this also invalidated the cache.
        compact(false, false, false, &Progress::NONE).unwrap();

        // Simulate the stale peer: poison this process's registry back to "no packs" even though
        // the pack is on disk and the loose file is gone. A naive read now misses on both paths.
        registry()
            .lock()
            .expect("registry lock")
            .insert(file_utils::get_path_objects_root(), Arc::new(PackSet::empty()));

        // The read must reload the registry on the miss and still return the object.
        assert_eq!(
            file_utils::retrieve_object_by_hash(&hash).unwrap(),
            content,
            "a read must reload the pack registry and find an externally-packed object",
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn compact_refuses_to_run_while_the_shared_store_lock_is_held() {
        // compact serializes on the shared store lock, so a second compaction (another bay or
        // process) cannot race its deletions.
        let temp =
            std::env::temp_dir().join(format!("forklift-compact-lock-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let content = b"content to compact".to_vec();
        store_loose(blake3::hash(&content).to_hex().as_ref(), &content);

        let held = lock_utils::StoreLock::acquire().expect("hold the store lock");
        assert!(
            compact(false, false, false, &Progress::NONE).is_err(),
            "compact must refuse while the shared store lock is held"
        );
        drop(held);
        assert!(
            compact(false, false, false, &Progress::NONE).is_ok(),
            "compact runs once the store lock is free"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn a_repack_physically_removes_old_pack_files_it_supersedes() {
        // D/P3: `collect_targets` now keeps the old packs mmap'd for the whole `compact` call
        // (`source_packs`, for the verbatim-copy fast path) rather than the previous per-record
        // `File::open` that closed the instant each record was read. That mmap must still be
        // released *before* the old-pack deletion sweep — `compact` drops `source_packs`
        // explicitly right after the write loop, ahead of `sync_dir`/removal — or deleting a
        // still-mapped file could fail on a platform that does not allow it (Windows, without
        // `FILE_SHARE_DELETE`). This is unobservable as a failure on POSIX (unlinking an open or
        // mapped file always succeeds there), so this test instead pins the *outcome* the drop
        // exists to protect: the old pack files are actually gone from disk afterward, not
        // merely superseded in the index. No pallet/parcel scaffolding is reachable here (no
        // pallet refs exist), so every packed object is legitimately unreachable garbage and a
        // repack must drop it all — exercising the exact "mmap it, then delete it" sequence.
        let temp = std::env::temp_dir()
            .join(format!("forklift-repack-removes-old-packs-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();

        // Two separate incremental packs, so the repack has more than one old pack to supersede.
        let content_a = b"first pack content".to_vec();
        store_loose(blake3::hash(&content_a).to_hex().as_ref(), &content_a);
        compact(false, false, false, &Progress::NONE).unwrap();

        let content_b = b"second pack content".to_vec();
        store_loose(blake3::hash(&content_b).to_hex().as_ref(), &content_b);
        compact(false, false, false, &Progress::NONE).unwrap();

        let pack_paths_before: Vec<PathBuf> = std::fs::read_dir(pack_folder())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some(FILE_EXTENSION_PACK_DATA))
            .collect();
        assert_eq!(
            pack_paths_before.len(),
            2,
            "two incremental packs should exist before the repack"
        );

        // No pallet refs exist in this bare store, so the live set is empty: a repack must drop
        // every packed object as garbage and remove both old packs entirely.
        let stats = compact(true, false, true, &Progress::NONE).unwrap();
        assert_eq!(stats.objects_packed, 0, "nothing is reachable, so nothing should be repacked");

        for old_pack in &pack_paths_before {
            assert!(
                !old_pack.exists(),
                "old pack \"{}\" must be physically removed once superseded",
                old_pack.to_string_lossy()
            );
            let old_index = old_pack.with_extension(FILE_EXTENSION_PACK_INDEX);
            assert!(
                !old_index.exists(),
                "old index \"{}\" must be physically removed once superseded",
                old_index.to_string_lossy()
            );
        }

        // And the content is genuinely gone — not just re-pointed at.
        assert!(!is_in_packs(blake3::hash(&content_a).to_hex().as_ref()).unwrap());
        assert!(!is_in_packs(blake3::hash(&content_b).to_hex().as_ref()).unwrap());

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn compact_falls_back_to_a_full_blob_when_its_delta_base_is_corrupt() {
        // Pins I4 (the corrupt-base fallback): a corrupt loose object that is *another*
        // target's path-delta base must not abort the whole compact. This needs a real
        // two-version history — a made-up "loose object with a made-up base hash" would never
        // reach the fetch this test targets, since only `compute_path_bases`'s real tree/parcel
        // walk populates the base map at all. So build one file changed across two parcels
        // (v1 -> v2, `main` at v2) the way the store actually authors history, then corrupt
        // v1's blob on disk (a valid zstd frame, wrong bytes — a hash mismatch, not a decode
        // failure, so it exercises the same store-verified fetch the fix guards).
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let temp =
            std::env::temp_dir().join(format!("forklift-pack-corrupt-base-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        // v1: "file.txt" holds content A, in a parentless root parcel.
        let mut blob_v1 = LooseObjectBuilder::build_blob(&Blob {
            content: b"version one content of file.txt".to_vec(),
        });
        blob_v1.store().unwrap();
        let blob_v1_hash = blob_v1.hash.clone();

        let mut tree_v1 = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        tree_v1.add_child(TreeItem::new(
            "file.txt".to_string(),
            blob_v1_hash.clone(),
            DirEntryType::Normal,
        ));
        let mut tree_v1_obj = LooseObjectBuilder::build_tree(&tree_v1);
        tree_v1_obj.store().unwrap();

        let mut parcel_v1_obj = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree_v1_obj.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("v1".to_string()),
        });
        parcel_v1_obj.store().unwrap();

        // v2: "file.txt" holds content B, parented on v1 — its blob's path base is v1's blob.
        let mut blob_v2 = LooseObjectBuilder::build_blob(&Blob {
            content: b"version two content of file.txt, now different".to_vec(),
        });
        blob_v2.store().unwrap();
        let blob_v2_hash = blob_v2.hash.clone();
        let blob_v2_content = blob_v2.content.clone();

        let mut tree_v2 = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        tree_v2.add_child(TreeItem::new(
            "file.txt".to_string(),
            blob_v2_hash.clone(),
            DirEntryType::Normal,
        ));
        let mut tree_v2_obj = LooseObjectBuilder::build_tree(&tree_v2);
        tree_v2_obj.store().unwrap();

        let mut parcel_v2_obj = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree_v2_obj.hash.clone(),
            parents: vec![parcel_v1_obj.hash.clone()],
            actions: Vec::new(),
            description: Some("v2".to_string()),
        });
        parcel_v2_obj.store().unwrap();

        pallet_utils::update_pallet_head(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_v2_obj.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        // Corrupt v1's blob loose file in place: a well-formed zstd frame (so it decodes) whose
        // plaintext hashes to a different address (so it fails `verify_object_bytes`) — the
        // hash-mismatch flavor of `PrepSlot::CorruptLoose`, not the decode-failure one.
        let wrong_bytes =
            zstd::encode_all(b"not the bytes that belong at this address".as_slice(), 0).unwrap();
        file_utils::write_object_to_file(
            &crate::util::taint_utils::DurablePath::loose_object(&blob_v1_hash).unwrap(),
            wrong_bytes,
        )
        .unwrap();

        let stats = compact(false, false, false, &Progress::NONE).unwrap();

        // v1's blob is corrupt and is skipped, not packed — same invariant clause (a)/(b) pin,
        // just reached as someone else's delta base this time.
        assert_eq!(
            stats.corrupt_skipped, 1,
            "the corrupt path-base blob must be skipped, not abort the run"
        );
        let (folder, file_name) = file_utils::get_path_for_object(&blob_v1_hash).unwrap();
        assert!(
            Path::new(&folder).join(&file_name).exists(),
            "the corrupt base must be left in place"
        );
        assert!(!is_in_packs(&blob_v1_hash).unwrap());

        // v2 still packs — full, since its path base could not be read verified — and reads
        // back byte-exact.
        assert!(is_in_packs(&blob_v2_hash).unwrap());
        assert_eq!(packs_verified(&blob_v2_hash), blob_v2_content);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn compact_reconstructs_a_delta_whose_path_base_is_a_skipped_over_ceiling_giant() {
        // `compute_path_bases` never checks object size, so a
        // grandfathered over-ceiling giant is just as eligible a path-delta *base* as any other
        // object at the same path — being skipped as a *target* (`PrepSlot::OverCeiling`, never
        // packed) does not make it ineligible as someone else's base. Verified this is already
        // safe: a base's bytes are fetched through `file_utils::retrieve_object_by_hash_shared`,
        // which falls back to the loose read `file_utils.rs`'s `read_object_classified` — the
        // *other* exempted, deliberately unbounded site (`zstd::stream::decode_all`, never
        // `decode_object_bounded`), precisely so a grandfathered giant stays readable. That read
        // is used both when `prepare_target` computes the delta at compact time and when
        // `reconstruct_record`'s own delta branch resolves the same base at read time — so
        // fetching a loose over-ceiling base for a path delta never hits the ceiling either way.
        //
        // This needs a real two-version history — a made-up base hash would never reach
        // `compute_path_bases`'s real tree/parcel walk — built the same way
        // `compact_falls_back_to_a_full_blob_when_its_delta_base_is_corrupt` does, but with a
        // genuine, correctly-addressed over-ceiling giant as v1 instead of a corrupt one, and a
        // v2 that shares a long prefix with it so the path delta actually wins (not a
        // vacuous pass where v2 happens to pack full anyway).
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;

        let temp = std::env::temp_dir()
            .join(format!("forklift-pack-over-ceiling-base-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        // v1: "file.txt" holds a MAX_OBJECT_BYTES + 1 grandfathered giant, planted directly the
        // way a pre-ceiling bundle import would have left it (the ordinary write path refuses to
        // author one; `store_loose` bypasses that, exactly like the INV-4/INV-5 fixtures).
        let giant_content = deterministic_fill(object_utils::MAX_OBJECT_BYTES + 1);
        let giant_hash = blake3::hash(&giant_content).to_hex().to_string();
        store_loose(&giant_hash, &giant_content);

        let mut tree_v1 = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        tree_v1.add_child(TreeItem::new(
            "file.txt".to_string(),
            giant_hash.clone(),
            DirEntryType::Normal,
        ));
        let mut tree_v1_obj = LooseObjectBuilder::build_tree(&tree_v1);
        tree_v1_obj.store().unwrap();

        let mut parcel_v1_obj = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree_v1_obj.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("v1".to_string()),
        });
        parcel_v1_obj.store().unwrap();

        // v2: "file.txt" holds a small object sharing a long prefix with the giant (so a path
        // delta against it is real and wins on size) plus a short unique tail.
        // The shared bytes come from the *end* of the giant, not the start: a dictionary
        // compressor treats the dictionary as if it immediately precedes the input, so content
        // near its end is the cheapest to reference (closest in window distance) — a share from
        // the far start of a 64 MiB dictionary may not be found as an economical match at all.
        let mut small_content = giant_content[giant_content.len() - 200_000..].to_vec();
        small_content.extend_from_slice(b"a short unique tail for version two");
        let mut blob_v2 = LooseObjectBuilder::build_blob(&Blob { content: small_content });
        blob_v2.store().unwrap();
        let blob_v2_hash = blob_v2.hash.clone();
        // The stored/hashed bytes (header + content), not the raw `Blob.content` passed in above
        // — mirrors `compact_falls_back_to_a_full_blob_when_its_delta_base_is_corrupt`'s own
        // `blob_v2_content` capture.
        let blob_v2_content = blob_v2.content.clone();

        let mut tree_v2 = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        tree_v2.add_child(TreeItem::new(
            "file.txt".to_string(),
            blob_v2_hash.clone(),
            DirEntryType::Normal,
        ));
        let mut tree_v2_obj = LooseObjectBuilder::build_tree(&tree_v2);
        tree_v2_obj.store().unwrap();

        let mut parcel_v2_obj = LooseObjectBuilder::build_parcel(&Parcel {
            tree_hash: tree_v2_obj.hash.clone(),
            parents: vec![parcel_v1_obj.hash.clone()],
            actions: Vec::new(),
            description: Some("v2".to_string()),
        });
        parcel_v2_obj.store().unwrap();

        pallet_utils::update_pallet_head(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_v2_obj.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();

        let stats = compact(false, false, false, &Progress::NONE).unwrap();

        // The giant is skipped, not corrupt, and left loose exactly as INV-5 already pins in
        // isolation.
        assert_eq!(stats.over_ceiling_skipped, 1);
        assert_eq!(
            stats.corrupt_skipped, 0,
            "a grandfathered giant used as someone else's base is still not corruption"
        );
        let (folder, file_name) = file_utils::get_path_for_object(&giant_hash).unwrap();
        assert!(
            Path::new(&folder).join(&file_name).exists(),
            "the over-ceiling base must be left in place"
        );
        assert!(!is_in_packs(&giant_hash).unwrap());

        // v2 specifically (not merely "some object in this run") won its path delta against the
        // loose giant — checked by inspecting v2's own packed record kind directly, not by
        // `stats.deltas` alone: the fixture's v1/v2 *trees* also delta against each other (a
        // harmless, unrelated pair), so a whole-run delta count can't tell which pair actually
        // produced it.
        assert!(is_in_packs(&blob_v2_hash).unwrap());
        assert!(
            is_stored_as_delta(&blob_v2_hash),
            "v2 must be packed as a delta against the loose giant base, not full"
        );

        // And it reconstructs byte-exact: the delta-base fetch really did resolve the loose,
        // over-ceiling base through the unbounded read path, rather than failing or aborting.
        assert_eq!(packs_verified(&blob_v2_hash), blob_v2_content);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (I1, FORK-47, DESIGN.html §3.1.1) An orphaned pack pair — a parseable index whose data
    /// file is missing — must not fail the whole registry load: an entirely unrelated pack's
    /// hashes stay fully readable, and the orphan itself is quarantined (kept, not silently
    /// dropped) rather than wedging every read behind one bad pair.
    ///
    /// Fixture: pack A holds X, pack B holds Y, each its own pack/index pair; delete B's `.pack`
    /// and keep its `.idx` — the orphan shape.
    ///
    /// Revert: restore the bare `?` on `load_pack_pair` in `load_packs_from_disk` (drop the
    /// quarantine fallback, back to `packs.push(load_pack_pair(&data_path, &path)?);`) → the
    /// whole load fails on B's missing data file → X's read (which never touches B) also fails →
    /// red.
    #[test]
    fn an_orphaned_pack_index_no_longer_fails_the_registry_load() {
        use crate::util::file_utils::StoreReadOutcome;

        let temp =
            std::env::temp_dir().join(format!("forklift-orphan-load-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let folder = pack_folder();

        let x_content = b"pack A's object, unrelated to B's orphan".to_vec();
        let x_hash = blake3::hash(&x_content).to_hex().to_string();
        let mut builder_a = TransportPackBuilder::new(&folder).unwrap();
        builder_a.append_full(&x_hash, &x_content).unwrap();
        builder_a.finish().unwrap();

        let y_content = b"pack B's object, about to be orphaned".to_vec();
        let y_hash = blake3::hash(&y_content).to_hex().to_string();
        let mut builder_b = TransportPackBuilder::new(&folder).unwrap();
        builder_b.append_full(&y_hash, &y_content).unwrap();
        let artifacts_b = builder_b.finish().unwrap();
        assert_eq!(artifacts_b.len(), 1, "test fixture expects exactly one pack pair for B");
        crate::util::file_utils::remove_file(&artifacts_b[0].data_path).unwrap();

        // X (an entirely unrelated pack) must still read, despite B's orphan.
        match crate::util::file_utils::read_object_classified(&x_hash).unwrap() {
            StoreReadOutcome::Verified(bytes) => assert_eq!(bytes, x_content),
            StoreReadOutcome::Unverifiable(e, _) => {
                panic!("expected X Verified, got Unverifiable: {}", e)
            }
            StoreReadOutcome::Absent => panic!("expected X Verified, got Absent"),
        }

        // The uncached load itself is `Ok`, with B quarantined and A loaded normally.
        let loaded = load_packs_from_disk(&folder, IndexCheck::Lazy)
            .expect("an orphaned pair must not fail the whole load");
        assert_eq!(loaded.packs.len(), 1, "only A's pair loaded cleanly");
        assert_eq!(
            loaded.quarantined.len(),
            1,
            "B's orphaned index must be quarantined, not dropped"
        );
        assert!(loaded.unenumerable.is_empty(), "B's index parses fine; it is not unenumerable");

        // `store` (the read-only census) must not be wedged either.
        assert!(store_status().is_ok(), "store_status must survive an orphaned pack pair");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// Read a pack index file off disk as a [`CheckedIndex`] with no data bound — a test's view of
    /// where records and buckets sit.
    fn index_on_disk(index_path: &Path) -> CheckedIndex<Vec<u8>> {
        let bytes = std::fs::read(index_path).unwrap();
        let layout =
            index_format::Layout::parse(&bytes, index_path).expect("the test index must parse");
        CheckedIndex::new(bytes, layout, None)
    }

    /// Flip one bit of `hash`'s record offset in the index at `index_path`, which fails its
    /// bucket's crc and nothing else: the header and fanout table still parse.
    fn corrupt_record_of(index_path: &Path, hash: &[u8; HASH_LEN]) {
        let index = index_on_disk(index_path);
        let position = index
            .all_records()
            .unwrap()
            .iter()
            .position(|record| record.hash == hash.as_slice())
            .expect("the hash to corrupt must be in the index");
        let at = index.record_byte_position(position) + HASH_LEN;
        let mut bytes = std::fs::read(index_path).unwrap();
        bytes[at] ^= 0x01;
        std::fs::write(index_path, &bytes).unwrap();
    }

    /// Contents for `count` distinct objects, with their raw and hex hashes.
    fn numbered_objects(tag: &str, count: usize) -> Vec<(Vec<u8>, [u8; HASH_LEN], String)> {
        (0..count)
            .map(|i| {
                let content = crate::util::object_utils::blob_bytes(
                    format!("{} object {}", tag, i).as_bytes(),
                );
                let hash = *blake3::hash(&content).as_bytes();
                (content, hash, sign_utils::to_hex(&hash))
            })
            .collect()
    }

    /// The variant of a read outcome, for a failure message (the outcome carries object bytes).
    fn outcome_name(outcome: &crate::util::file_utils::StoreReadOutcome) -> String {
        use crate::util::file_utils::StoreReadOutcome;
        match outcome {
            StoreReadOutcome::Verified(_) => "Verified".to_string(),
            StoreReadOutcome::Unverifiable(message, _) => format!("Unverifiable({})", message),
            StoreReadOutcome::Absent => "Absent".to_string(),
        }
    }

    /// Content whose hash falls in `bucket` of `index`.
    fn content_in_bucket(
        index: &CheckedIndex<Vec<u8>>,
        bucket: usize,
        tag: &str,
    ) -> (Vec<u8>, String) {
        (0..)
            .map(|i| {
                crate::util::object_utils::blob_bytes(format!("{} candidate {}", tag, i).as_bytes())
            })
            .find(|content| index.bucket_of_hash(blake3::hash(content).as_bytes()) == bucket)
            .map(|content| {
                let hash = blake3::hash(&content).to_hex().to_string();
                (content, hash)
            })
            .unwrap()
    }

    /// (FORK-118) A corrupt index bucket costs exactly its own prefix. Every hash that falls in
    /// it — the corrupted record's and its sound neighbours' alike — reads `Unverifiable` naming
    /// the index and the bucket, is not reported present, and cannot be listed by prefix; a hash
    /// in any other bucket of the same pack reads `Verified`. Storing an object into that prefix
    /// afterwards, the corrupted one itself or one the pack never held, reads it back `Verified`:
    /// the store's own write path is not blocked by the bad bucket.
    ///
    /// Mutations: make `CheckedIndex::locate` skip `bucket_is_valid` → the corrupted record's
    /// offset is off by one, so its read fails as a decode error rather than naming the bucket,
    /// and the neighbour reads `Verified` (the "bucket" assertions go red). Make `retrieve_from`
    /// treat `CorruptBucket` as `Missing` → the hashes classify `Absent` (red). Make `located_in`
    /// count `CorruptBucket` as present → `is_in_packs` reports the corrupted hash (red), and the
    /// store would skip writing it.
    #[test]
    fn a_corrupt_index_bucket_makes_only_its_prefix_unverifiable_and_a_new_store_there_reads_back()
    {
        use crate::util::file_utils::StoreReadOutcome;

        let temp =
            std::env::temp_dir().join(format!("forklift-corrupt-bucket-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let folder = pack_folder();

        // 200 objects: eight buckets of about 25 records each.
        let objects = numbered_objects("bucket", 200);
        let mut builder = TransportPackBuilder::new(&folder).unwrap();
        for (content, _, hex) in &objects {
            builder.append_full(hex, content).unwrap();
        }
        let artifacts = builder.finish().unwrap();
        assert_eq!(artifacts.len(), 1, "test fixture expects exactly one pack pair");
        let index_path = artifacts[0].index_path.clone();
        let index_name = index_path.file_name().unwrap().to_str().unwrap().to_string();

        let index = index_on_disk(&index_path);
        let (bad_content, bad_hash, bad_hex) = objects[0].clone();
        let bad_bucket = index.bucket_of_hash(&bad_hash);
        let neighbour = objects
            .iter()
            .skip(1)
            .find(|(_, hash, _)| index.bucket_of_hash(hash) == bad_bucket)
            .expect("the fixture must put a second object in the corrupted bucket");
        let elsewhere = objects
            .iter()
            .find(|(_, hash, _)| index.bucket_of_hash(hash) != bad_bucket)
            .expect("the fixture must put an object outside the corrupted bucket");

        corrupt_record_of(&index_path, &bad_hash);
        invalidate_cache();

        for hex in [&bad_hex, &neighbour.2] {
            match file_utils::read_object_classified(hex).unwrap() {
                StoreReadOutcome::Unverifiable(message, _) => assert!(
                    message.contains(&index_name)
                        && message.contains(&format!("bucket {}", bad_bucket)),
                    "the message must name the index and the bucket: {}",
                    message
                ),
                StoreReadOutcome::Verified(_) => {
                    panic!("a hash in a corrupt bucket must not read Verified")
                }
                StoreReadOutcome::Absent => {
                    panic!("a hash in a corrupt bucket must not read Absent")
                }
            }
            assert!(
                !is_in_packs(hex).unwrap(),
                "a hash in a corrupt bucket must not be reported present"
            );
        }

        match file_utils::read_object_classified(&elsewhere.2).unwrap() {
            StoreReadOutcome::Verified(bytes) => assert_eq!(bytes, elsewhere.0),
            other => panic!(
                "a hash outside the corrupt bucket must read Verified, got {}",
                outcome_name(&other)
            ),
        }

        let error = find_hashes_with_prefix(&bad_hex[..8])
            .expect_err("a corrupt bucket's prefix cannot be listed");
        assert!(error.contains(&format!("bucket {}", bad_bucket)), "{}", error);
        assert!(find_hashes_with_prefix(&elsewhere.2[..8]).unwrap().contains(&elsewhere.2));

        // Store the corrupted object again, and one the pack never held, into the bad prefix.
        let (new_content, new_hex) = content_in_bucket(&index, bad_bucket, "never packed");
        assert!(
            object_utils::store_object_bytes(&bad_hex, &bad_content).unwrap(),
            "a hash only a corrupt bucket names is not present, so storing it must write it"
        );
        assert!(object_utils::store_object_bytes(&new_hex, &new_content).unwrap());
        for (hex, content) in [(&bad_hex, &bad_content), (&new_hex, &new_content)] {
            match file_utils::read_object_classified(hex).unwrap() {
                StoreReadOutcome::Verified(bytes) => assert_eq!(&bytes, content),
                other => panic!(
                    "an object stored into a corrupt bucket's prefix must read back Verified, got {}",
                    outcome_name(&other)
                ),
            }
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-118) A quarantined index (its data file gone) with a corrupt bucket: a hash in that
    /// bucket reads `Unverifiable` even when the index never held it, because the bucket cannot
    /// rule it out; a never-stored hash in a sound bucket still reads `Absent`, and a stored one
    /// there `Unverifiable`.
    ///
    /// Mutation: make `QuarantinedPack::contains` treat `CorruptBucket` as `Missing` → the
    /// never-stored hash in the corrupt bucket classifies `Absent` (red).
    #[test]
    fn a_quarantined_index_with_a_corrupt_bucket_cannot_rule_out_any_hash_in_it() {
        use crate::util::file_utils::StoreReadOutcome;

        let temp =
            std::env::temp_dir().join(format!("forklift-quarantine-bucket-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let folder = pack_folder();

        let objects = numbered_objects("quarantine", 200);
        let mut builder = TransportPackBuilder::new(&folder).unwrap();
        for (content, _, hex) in &objects {
            builder.append_full(hex, content).unwrap();
        }
        let artifacts = builder.finish().unwrap();
        let index_path = artifacts[0].index_path.clone();
        crate::util::file_utils::remove_file(&artifacts[0].data_path).unwrap();

        let index = index_on_disk(&index_path);
        let bad_bucket = index.bucket_of_hash(&objects[0].1);
        let sound =
            objects.iter().find(|(_, hash, _)| index.bucket_of_hash(hash) != bad_bucket).unwrap();
        let sound_bucket = index.bucket_of_hash(&sound.1);
        corrupt_record_of(&index_path, &objects[0].1);
        invalidate_cache();

        let (_, unknown_in_bad) = content_in_bucket(&index, bad_bucket, "unknown bad");
        let (_, unknown_in_sound) = content_in_bucket(&index, sound_bucket, "unknown sound");

        for hex in [&objects[0].2, &unknown_in_bad, &sound.2] {
            assert!(
                matches!(
                    file_utils::read_object_classified(hex).unwrap(),
                    StoreReadOutcome::Unverifiable(..)
                ),
                "{} must read Unverifiable: the quarantined index names it or cannot rule it out",
                hex
            );
        }
        assert!(
            matches!(
                file_utils::read_object_classified(&unknown_in_sound).unwrap(),
                StoreReadOutcome::Absent
            ),
            "a never-stored hash in a sound bucket must still read Absent"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A pack index of another format version — a store written by another build — fails every
    /// read it might answer by name: a hash no readable copy holds reads `Unverifiable` naming the
    /// version, never `Absent`, while an object stored loose reads `Verified`. Short indexes name
    /// their version too: a 16-byte version-2 index has no fanout header to be measured against.
    ///
    /// Mutations: drop the foreign-version loop from `quarantine_reason` → the never-stored hash
    /// reads `Absent` (red). Leave foreign-version indexes among the unenumerable ones in the
    /// census → it lists the index as a file to move aside (red).
    #[test]
    fn a_pack_index_of_another_version_fails_reads_by_name_instead_of_reading_absent() {
        use crate::util::file_utils::StoreReadOutcome;

        let temp =
            std::env::temp_dir().join(format!("forklift-foreign-version-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let folder = pack_folder();
        std::fs::create_dir_all(&folder).unwrap();

        let mut old_index = PACK_INDEX_MAGIC.to_vec();
        old_index.extend_from_slice(&2u32.to_le_bytes());
        old_index.extend_from_slice(&0u32.to_le_bytes());
        std::fs::write(
            folder.join(format!("{}.{}", "ab".repeat(32), FILE_EXTENSION_PACK_INDEX)),
            &old_index,
        )
        .unwrap();
        invalidate_cache();

        let never_stored = blake3::hash(b"held only by the old pack, perhaps").to_hex().to_string();
        match file_utils::read_object_classified(&never_stored).unwrap() {
            StoreReadOutcome::Unverifiable(message, _) => assert!(
                message.contains("format version 2, but this build reads only version 3"),
                "{}",
                message
            ),
            other => panic!(
                "a read an old-version index might answer must fail by name, got {}",
                outcome_name(&other)
            ),
        }
        assert!(!is_in_packs(&never_stored).unwrap());

        let (content, hex) =
            (b"stored loose".to_vec(), blake3::hash(b"stored loose").to_hex().to_string());
        store_loose(&hex, &content);
        match file_utils::read_object_classified(&hex).unwrap() {
            StoreReadOutcome::Verified(bytes) => assert_eq!(bytes, content),
            other => {
                panic!("a readable copy must still read Verified, got {}", outcome_name(&other))
            }
        }

        let census = store_status().unwrap();
        assert!(
            census.unenumerable_indexes.is_empty(),
            "an old-version index is not reported as a stray file to move aside"
        );
        // A version field too large for any build to have written is rot, not another build.
        let mut rotted = old_index.clone();
        rotted[8..12].copy_from_slice(&0x0100_0003u32.to_le_bytes());
        assert_eq!(index_format::foreign_version(&rotted), None);
        assert_eq!(index_format::foreign_version(&old_index), Some(2));
        // Nor is a zeroed one, which no build ever wrote. And a well-formed index carrying either
        // version, its header crc intact, is refused as corrupt rather than read as version 3.
        for version in [0u32, 0x0100_0003] {
            let mut index = build_index_bytes(&[]);
            index[8..12].copy_from_slice(&version.to_le_bytes());
            assert_eq!(index_format::foreign_version(&index), None, "version {version}");
            let mut crc = crc32fast::Hasher::new();
            crc.update(&index[..20]);
            crc.update(&index[24..]);
            index[20..24].copy_from_slice(&crc.finalize().to_le_bytes());
            let refused = index_format::Layout::parse(&index, Path::new("v.idx")).err();
            assert!(refused.is_some_and(|error| error.contains("is corrupt")), "version {version}");
        }
        assert_eq!(census.foreign_version_indexes.len(), 1);
        assert!(
            census.foreign_version_indexes[0].error.contains("format version 2"),
            "{}",
            census.foreign_version_indexes[0].error
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194) A full repack run without salvage, as auto-maintenance runs it, leaves a pack
    /// whose index fails full validation exactly as found: reported as skipped, neither copied
    /// from, salvaged nor deleted, and the objects its sound buckets hold stay readable; the other
    /// packs are repacked as usual.
    ///
    /// Mutations: salvage regardless of the switch → a salvaged loose copy appears and the pack is
    /// dropped (red). Make a census load a pack that fails full validation instead of listing it
    /// as damaged → `store_status` fails on it (red).
    #[test]
    fn a_full_repack_without_salvage_leaves_a_damaged_pack_in_place() {
        use crate::util::file_utils::StoreReadOutcome;

        let (temp, _scope) = salvage_root("repack-no-salvage");
        let folder = pack_folder();

        let mut pairs = Vec::new();
        let mut objects = Vec::new();
        for tag in ["repack sound", "repack corrupt"] {
            let batch = numbered_objects(tag, 200);
            let mut builder = TransportPackBuilder::new(&folder).unwrap();
            for (content, _, hex) in &batch {
                builder.append_full(hex, content).unwrap();
            }
            pairs.push(builder.finish().unwrap().remove(0));
            objects.push(batch);
        }
        let (sound_pair, corrupt_pair) = (&pairs[0], &pairs[1]);

        let index = index_on_disk(&corrupt_pair.index_path);
        let bad_bucket = index.bucket_of_hash(&objects[1][0].1);
        let survivor = objects[1]
            .iter()
            .find(|(_, hash, _)| index.bucket_of_hash(hash) != bad_bucket)
            .unwrap();
        corrupt_record_of(&corrupt_pair.index_path, &objects[1][0].1);
        invalidate_cache();

        // The census tells the damaged pack apart: neither quarantined nor counted.
        let census = store_status().unwrap();
        assert_eq!(census.damaged_packs.len(), 1, "the corrupt pack must be listed as damaged");
        assert!(
            census.damaged_packs[0].error.contains(&format!("bucket {}", bad_bucket)),
            "{}",
            census.damaged_packs[0].error
        );
        assert!(
            census.quarantined_packs.is_empty(),
            "a damaged pack's data file loads, so it is not quarantined"
        );
        assert_eq!(census.packs.len(), 1, "only the sound pack is counted");

        let stats = compact(true, false, false, &Progress::NONE).unwrap();

        let (loose_folder, loose_name) = file_utils::get_path_for_object(&objects[1][0].2).unwrap();
        assert!(
            !Path::new(&loose_folder).join(&loose_name).exists(),
            "a run without salvage must write no salvaged copy"
        );
        assert_eq!(stats.damaged_packs_skipped.len(), 1, "{:?}", stats.damaged_packs_skipped);
        let index_name = corrupt_pair.index_path.file_name().unwrap().to_str().unwrap();
        assert!(
            stats.damaged_packs_skipped[0].contains(index_name),
            "{:?}",
            stats.damaged_packs_skipped
        );
        assert!(
            stats.damaged_packs_dropped.is_empty() && stats.damaged_packs_kept.is_empty(),
            "{:?}",
            stats
        );
        assert!(
            corrupt_pair.index_path.exists() && corrupt_pair.data_path.exists(),
            "a damaged pack must not be deleted without salvage"
        );
        // Nothing is reachable in this fixture, so the sound pack is dropped as garbage — the
        // repack ran for it as usual.
        assert!(!sound_pair.index_path.exists(), "the sound pack must be repacked as usual");
        match file_utils::read_object_classified(&survivor.2).unwrap() {
            StoreReadOutcome::Verified(bytes) => assert_eq!(bytes, survivor.0),
            other => panic!(
                "an object in a sound bucket of the kept pack must stay readable, got {}",
                outcome_name(&other)
            ),
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A salvage fixture's warehouse: a fresh storage root with a bay position, entered.
    fn salvage_root(name: &str) -> (PathBuf, StorageRootScope) {
        let temp = fresh_root(name);
        let scope = StorageRootScope::enter(&temp);
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        (temp, scope)
    }

    /// A blob built for a salvage fixture but not stored.
    fn salvage_blob(content: &[u8]) -> crate::model::object::loose_object::LooseObject {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::blob::Blob;

        let blob = LooseObjectBuilder::build_blob(&Blob { content: content.to_vec() });
        assert_eq!(
            object_utils::hash_object_bytes(&blob.content),
            blob.hash,
            "a built object is named by its bytes"
        );
        blob
    }

    /// A blob built for a salvage fixture, `prefix` followed by a counter, whose hash satisfies
    /// `wanted` for the bucket it falls in, in the index the writer produces for `count` records.
    fn salvage_blob_where(
        prefix: &[u8],
        count: usize,
        wanted: impl Fn(usize) -> bool,
    ) -> crate::model::object::loose_object::LooseObject {
        (0..)
            .map(|i| salvage_blob(&[prefix, format!("\nvariant {}\n", i).as_bytes()].concat()))
            .find(|blob| wanted(salvage_bucket(count, &blob.hash)))
            .unwrap()
    }

    /// The bucket `hash` falls in, in the index the writer produces for `count` records.
    fn salvage_bucket(count: usize, hash: &str) -> usize {
        index_format::bucket_in_index_of(count, &hash_to_bytes(hash).unwrap())
    }

    /// A root tree built for a salvage fixture but not stored, naming each `(name, hash, kind)`.
    fn salvage_tree(
        entries: &[(&str, &str, crate::enums::dir_entry_type::DirEntryType)],
    ) -> crate::model::object::loose_object::LooseObject {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::tree_item::TreeItem;

        let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        for (name, hash, kind) in entries {
            tree.add_child(TreeItem::new(name.to_string(), hash.to_string(), *kind));
        }
        LooseObjectBuilder::build_tree(&tree)
    }

    /// Point `main` at a parentless parcel over `tree_hash`, stored loose, so a full repack's
    /// liveness walk keeps the tree and everything it names.
    fn commit_salvage_tree(tree_hash: &str) {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::parcel::Parcel;

        let parcel = Parcel {
            tree_hash: tree_hash.to_string(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some("salvage fixture".to_string()),
        };
        let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
        parcel_object.store().unwrap();
        pallet_utils::tests::update_pallet_head_unverified(
            "main",
            pallet_utils::get_pallet_head("main").unwrap().as_deref(),
            &parcel_object.hash,
            &pallet_utils::RefPreconditions::NONE,
        )
        .unwrap();
    }

    /// Write the raw pack `<stem>` holding `records` in the given order (see [`write_raw_pack`]).
    /// Returns its index path and each record's offset in its data file.
    fn write_salvage_pack(stem: &str, records: &[(String, Vec<u8>)]) -> (PathBuf, Vec<usize>) {
        let borrowed: Vec<(&str, Vec<u8>)> =
            records.iter().map(|(hash, record)| (hash.as_str(), record.clone())).collect();
        write_raw_pack(&pack_folder(), stem, &borrowed);

        let mut offsets = Vec::new();
        let mut at = PACK_DATA_HEADER_LEN as usize;
        for (_, record) in records {
            offsets.push(at);
            at += record.len();
        }
        (pack_folder().join(format!("{}.{}", stem, FILE_EXTENSION_PACK_INDEX)), offsets)
    }

    /// The full records of `count` numbered objects that nothing names, to spread a pack over
    /// several index buckets.
    fn salvage_fillers(tag: &str, count: usize) -> Vec<(String, Vec<u8>)> {
        numbered_objects(tag, count)
            .into_iter()
            .map(|(content, _, hex)| (hex, full_record(&content)))
            .collect()
    }

    /// Destroy the record at `offset` of pack `<stem>`'s data file: its kind byte becomes one no
    /// record has, so the record neither reads nor walks.
    fn destroy_salvage_record(stem: &str, offset: usize) {
        let path = pack_folder().join(format!("{}.{}", stem, FILE_EXTENSION_PACK_DATA));
        let mut data = std::fs::read(&path).unwrap();
        assert!(
            data[offset] == RECORD_FULL || data[offset] == RECORD_DELTA,
            "offset {} must start a record",
            offset
        );
        data[offset] = 0xEE;
        std::fs::write(&path, data).unwrap();
        invalidate_cache();
    }

    /// Fail validation of the index bucket `hash` falls in, at `index_path`.
    fn corrupt_salvage_bucket(index_path: &Path, hash: &str) {
        corrupt_record_of(index_path, &hash_to_bytes(hash).unwrap());
        invalidate_cache();
    }

    /// The variant of `hash`'s uncached classified read.
    fn salvage_read(hash: &str) -> String {
        outcome_name(&file_utils::read_object_classified(hash).unwrap())
    }

    /// Whether a loose file is stored under `hash`.
    fn is_loose(hash: &str) -> bool {
        let (folder, file_name) = file_utils::get_path_for_object(hash).unwrap();
        Path::new(&folder).join(file_name).exists()
    }

    fn salvage_compact() -> Result<CompactStats, String> {
        compact(true, false, true, &Progress::NONE)
    }

    /// (FORK-194, T1) A pack whose index has a corrupt bucket but whose data is intact is
    /// salvaged by a full repack: every live object, those in the corrupt bucket included, reads
    /// verified afterwards, the damaged pack is gone, and the census reports no damaged pack.
    ///
    /// Revert: salvage nothing → the liveness walk refuses on the tree in the corrupt bucket (red).
    #[test]
    fn a_full_repack_salvages_a_pack_with_a_corrupt_bucket_and_drops_it() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-recovers");
        let blob = salvage_blob(b"salvage recovers this file\n");
        let tree = salvage_tree(&[("file.txt", &blob.hash, DirEntryType::Normal)]);
        let (index, _) = write_salvage_pack(
            "a-crafted",
            &[
                (blob.hash.clone(), full_record(&blob.content)),
                (tree.hash.clone(), full_record(&tree.content)),
            ],
        );
        corrupt_salvage_bucket(&index, &blob.hash);
        commit_salvage_tree(&tree.hash);
        assert!(
            salvage_read(&blob.hash).starts_with("Unverifiable"),
            "{}",
            salvage_read(&blob.hash)
        );

        let stats = salvage_compact().unwrap();

        assert_eq!(stats.damaged_packs_dropped.len(), 1, "{:?}", stats);
        assert!(
            stats.damaged_packs_dropped[0].contains("a-crafted.idx"),
            "{:?}",
            stats.damaged_packs_dropped
        );
        assert!(stats.damaged_packs_kept.is_empty(), "{:?}", stats.damaged_packs_kept);
        assert!(!index.exists(), "a completely recovered damaged pack must be deleted");
        for hash in [&blob.hash, &tree.hash] {
            assert_eq!(salvage_read(hash), "Verified", "{}", hash);
        }
        assert!(store_status().unwrap().damaged_packs.is_empty(), "no damaged pack may remain");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T2) A live blob in the corrupt bucket whose record is destroyed has no copy
    /// salvage can recover: the repack keeps the pack, names the blob, and the blob still reads
    /// unverifiable, never absent.
    ///
    /// Revert: drop the gate → the pack is deleted and the blob reads absent (red).
    #[test]
    fn a_full_repack_keeps_a_damaged_pack_holding_the_only_copy_of_a_live_object() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-gate");
        let blob = salvage_blob(b"only the damaged pack held this file\n");
        let tree = salvage_tree(&[("file.txt", &blob.hash, DirEntryType::Normal)]);
        let (index, offsets) = write_salvage_pack(
            "a-crafted",
            &[
                (tree.hash.clone(), full_record(&tree.content)),
                (blob.hash.clone(), full_record(&blob.content)),
            ],
        );
        destroy_salvage_record("a-crafted", offsets[1]);
        corrupt_salvage_bucket(&index, &tree.hash);
        commit_salvage_tree(&tree.hash);

        let stats = salvage_compact().unwrap();

        assert!(stats.damaged_packs_dropped.is_empty(), "{:?}", stats.damaged_packs_dropped);
        assert_eq!(stats.damaged_packs_kept.len(), 1, "{:?}", stats);
        assert_eq!(stats.damaged_packs_kept[0].unaccounted, vec![blob.hash.clone()]);
        assert!(
            stats.damaged_packs_kept[0].index_path.contains("a-crafted.idx"),
            "{:?}",
            stats.damaged_packs_kept
        );
        assert!(index.exists(), "the damaged pack holds the only copy and must be kept");
        assert!(
            salvage_read(&blob.hash).starts_with("Unverifiable"),
            "{}",
            salvage_read(&blob.hash)
        );
        assert_eq!(salvage_read(&tree.hash), "Verified", "the tree was salvaged");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T3) A delta chain inside the corrupt bucket whose records precede their bases
    /// is recovered over several salvage passes, and the pack is dropped.
    ///
    /// Revert: allow a single pass → the pack is kept naming the waiting deltas (red).
    #[test]
    fn salvage_recovers_a_delta_chain_whose_records_precede_their_bases() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-chain");
        let [c, b, t] = chain_contents("salvage chain").map(|(content, _)| salvage_blob(&content));
        let tree = salvage_tree(&[
            ("b.txt", &b.hash, DirEntryType::Normal),
            ("c.txt", &c.hash, DirEntryType::Normal),
            ("t.txt", &t.hash, DirEntryType::Normal),
        ]);
        let (index, _) = write_salvage_pack(
            "a-crafted",
            &[
                (t.hash.clone(), delta_record(&b.hash, &b.content, &t.content)),
                (b.hash.clone(), delta_record(&c.hash, &c.content, &b.content)),
                (c.hash.clone(), full_record(&c.content)),
                (tree.hash.clone(), full_record(&tree.content)),
            ],
        );
        corrupt_salvage_bucket(&index, &t.hash);
        commit_salvage_tree(&tree.hash);

        let stats = salvage_compact().unwrap();

        assert!(stats.damaged_packs_kept.is_empty(), "{:?}", stats.damaged_packs_kept);
        assert_eq!(stats.damaged_packs_dropped.len(), 1, "{:?}", stats);
        for hash in [&t.hash, &b.hash, &c.hash] {
            assert_eq!(salvage_read(hash), "Verified", "{}", hash);
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T3b) A delta in one damaged pack whose base only another damaged pack holds is
    /// recovered even when its own pack is salvaged first, and both packs are dropped.
    ///
    /// Revert: retry pending deltas only within their own pack → the first pack is kept naming the
    /// delta (red).
    #[test]
    fn salvage_recovers_a_delta_whose_base_another_damaged_pack_holds() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-cross-pack");
        let [_, b, t] =
            chain_contents("salvage cross pack").map(|(content, _)| salvage_blob(&content));
        let tree = salvage_tree(&[
            ("b.txt", &b.hash, DirEntryType::Normal),
            ("t.txt", &t.hash, DirEntryType::Normal),
        ]);
        let (dependent, _) = write_salvage_pack(
            "a-dependent",
            &[
                (t.hash.clone(), delta_record(&b.hash, &b.content, &t.content)),
                (tree.hash.clone(), full_record(&tree.content)),
            ],
        );
        let (base, _) = write_salvage_pack("b-base", &[(b.hash.clone(), full_record(&b.content))]);
        corrupt_salvage_bucket(&dependent, &t.hash);
        corrupt_salvage_bucket(&base, &b.hash);
        commit_salvage_tree(&tree.hash);

        let order: Vec<PathBuf> =
            loaded_packs().unwrap().packs.iter().map(|pack| pack.index_path()).collect();
        assert_eq!(
            order,
            vec![dependent.clone(), base.clone()],
            "the dependent pack must be salvaged first"
        );

        let stats = salvage_compact().unwrap();

        assert!(stats.damaged_packs_kept.is_empty(), "{:?}", stats.damaged_packs_kept);
        assert_eq!(stats.damaged_packs_dropped.len(), 2, "{:?}", stats);
        assert!(!dependent.exists() && !base.exists(), "both damaged packs must be deleted");
        for hash in [&t.hash, &b.hash] {
            assert_eq!(salvage_read(hash), "Verified", "{}", hash);
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T4) A live delta in a sound bucket whose base lay in the corrupt bucket survives
    /// the repack: salvage recovers the base before the delta is probed.
    ///
    /// Revert: salvage nothing → the delta fails its probe and the pack is kept naming it (red).
    #[test]
    fn a_sound_bucket_delta_survives_when_its_base_lay_in_the_corrupt_bucket() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-sound-delta");
        let count = 203;
        let base = salvage_blob(
            &[b"salvage sound delta base\n".as_slice(), &deterministic_fill(4000)].concat(),
        );
        let base_bucket = salvage_bucket(count, &base.hash);
        let delta = salvage_blob_where(&base.content[8..], count, |bucket| bucket != base_bucket);
        let tree = salvage_tree(&[("delta.txt", &delta.hash, DirEntryType::Normal)]);
        let mut records = salvage_fillers("salvage sound delta", 200);
        records.push((base.hash.clone(), full_record(&base.content)));
        records.push((delta.hash.clone(), delta_record(&base.hash, &base.content, &delta.content)));
        records.push((tree.hash.clone(), full_record(&tree.content)));
        assert_eq!(records.len(), count);
        let (index, _) = write_salvage_pack("a-crafted", &records);
        corrupt_salvage_bucket(&index, &base.hash);
        commit_salvage_tree(&tree.hash);

        let stats = salvage_compact().unwrap();

        assert!(stats.damaged_packs_kept.is_empty(), "{:?}", stats.damaged_packs_kept);
        assert_eq!(stats.damaged_packs_dropped.len(), 1, "{:?}", stats);
        assert_eq!(salvage_read(&delta.hash), "Verified");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T5) A pack whose buckets are all sound but whose records do not tile its data
    /// file (junk appended) fails full validation; with every live record readable, the repack
    /// drops it and every live object it served survives.
    #[test]
    fn a_full_repack_drops_a_pack_that_fails_only_the_tile_check() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-tile");
        let blob = salvage_blob(b"a tile-only damaged pack serves this file\n");
        let tree = salvage_tree(&[("file.txt", &blob.hash, DirEntryType::Normal)]);
        let (index, _) = write_salvage_pack(
            "a-crafted",
            &[
                (blob.hash.clone(), full_record(&blob.content)),
                (tree.hash.clone(), full_record(&tree.content)),
            ],
        );
        let data_path = index.with_extension(FILE_EXTENSION_PACK_DATA);
        let mut data = std::fs::read(&data_path).unwrap();
        data.extend_from_slice(b"\xEEtrailing junk");
        std::fs::write(&data_path, data).unwrap();
        invalidate_cache();
        commit_salvage_tree(&tree.hash);
        assert_eq!(
            store_status().unwrap().damaged_packs.len(),
            1,
            "the pack must fail full validation"
        );

        let stats = salvage_compact().unwrap();

        assert!(stats.damaged_packs_kept.is_empty(), "{:?}", stats.damaged_packs_kept);
        assert_eq!(stats.damaged_packs_dropped.len(), 1, "{:?}", stats);
        assert!(!index.exists());
        for hash in [&blob.hash, &tree.hash] {
            assert_eq!(salvage_read(hash), "Verified", "{}", hash);
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T6) A live blob that was never fetched hashes into the corrupt bucket of a
    /// completely salvaged pack. Every record the pack held is recovered and its raw table does
    /// not name the blob, so the pack never held it and is dropped.
    ///
    /// Revert: remove arm (b) of the drop gate → the pack is kept naming the blob (red).
    #[test]
    fn a_completely_salvaged_pack_is_dropped_despite_a_live_hash_it_never_held() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-sparse");
        let blob = salvage_blob(b"a stored file\n");
        let never_fetched = salvage_blob(b"a file this store never fetched\n");
        let tree = salvage_tree(&[
            ("file.txt", &blob.hash, DirEntryType::Normal),
            ("sparse.txt", &never_fetched.hash, DirEntryType::Normal),
        ]);
        let (index, _) = write_salvage_pack(
            "a-crafted",
            &[
                (blob.hash.clone(), full_record(&blob.content)),
                (tree.hash.clone(), full_record(&tree.content)),
            ],
        );
        corrupt_salvage_bucket(&index, &blob.hash);
        commit_salvage_tree(&tree.hash);

        let stats = salvage_compact().unwrap();

        assert!(stats.damaged_packs_kept.is_empty(), "{:?}", stats.damaged_packs_kept);
        assert_eq!(stats.damaged_packs_dropped.len(), 1, "{:?}", stats);
        assert_eq!(salvage_read(&never_fetched.hash), "Absent");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T7) As T6, but the damaged index names the never-fetched hash at another record's
    /// bytes, so the pack's raw table claims it: salvage recovers every record and the record
    /// count matches, yet the pack is kept naming the hash.
    ///
    /// Revert: remove the raw-table condition from arm (b) → the pack is dropped (red).
    #[test]
    fn a_completely_salvaged_pack_is_kept_while_its_raw_table_names_a_live_hash() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-raw-table");
        let blob = salvage_blob(b"a stored file, recorded twice\n");
        let claimed = salvage_blob(b"a file the index claims\n");
        let tree = salvage_tree(&[
            ("file.txt", &blob.hash, DirEntryType::Normal),
            ("claimed.txt", &claimed.hash, DirEntryType::Normal),
        ]);
        let (index, _) = write_salvage_pack(
            "a-crafted",
            &[
                (blob.hash.clone(), full_record(&blob.content)),
                (tree.hash.clone(), full_record(&tree.content)),
                (claimed.hash.clone(), full_record(&blob.content)),
            ],
        );
        corrupt_salvage_bucket(&index, &blob.hash);
        commit_salvage_tree(&tree.hash);

        let stats = salvage_compact().unwrap();

        assert!(stats.damaged_packs_dropped.is_empty(), "{:?}", stats.damaged_packs_dropped);
        assert_eq!(stats.damaged_packs_kept.len(), 1, "{:?}", stats);
        assert_eq!(stats.damaged_packs_kept[0].unaccounted, vec![claimed.hash.clone()]);
        assert!(index.exists());

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T9) A legitimately absent subtree (a shallow or narrowed store) hashes into the
    /// corrupt bucket of a completely salvaged pack: the liveness walk accepts its absence, and the
    /// repack succeeds and drops the pack.
    ///
    /// Revert: remove the exoneration from the sweep predicate → the walk refuses on the subtree
    /// (red).
    #[test]
    fn the_liveness_walk_accepts_an_absent_tree_a_completely_salvaged_pack_never_held() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-absent-tree");
        let blob = salvage_blob(b"a file beside a narrowed-away directory\n");
        let absent = salvage_tree(&[("elsewhere.txt", &blob.hash, DirEntryType::Normal)]);
        let tree = salvage_tree(&[
            ("file.txt", &blob.hash, DirEntryType::Normal),
            ("narrowed", &absent.hash, DirEntryType::Tree),
        ]);
        let (index, _) = write_salvage_pack(
            "a-crafted",
            &[
                (blob.hash.clone(), full_record(&blob.content)),
                (tree.hash.clone(), full_record(&tree.content)),
            ],
        );
        corrupt_salvage_bucket(&index, &blob.hash);
        commit_salvage_tree(&tree.hash);

        let stats = salvage_compact().unwrap();
        assert!(stats.damaged_packs_kept.is_empty(), "{:?}", stats.damaged_packs_kept);
        assert_eq!(stats.damaged_packs_dropped.len(), 1, "{:?}", stats);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T10) An over-ceiling object sits behind a damaged hash entry: the index names it
    /// under a hash one bit off, so only its decoded bytes could say what it is, and the bounded
    /// decode refuses to produce them. Salvage is incomplete, so the pack is kept naming the live
    /// object.
    ///
    /// Revert: let a refused record leave the salvage complete → the pack is dropped and the
    /// object reads absent (red).
    #[test]
    fn a_record_the_bounded_decode_refuses_leaves_the_salvage_incomplete() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-over-ceiling");
        let giant = vec![0u8; object_utils::MAX_OBJECT_BYTES + 1];
        let giant_hash = object_utils::hash_object_bytes(&giant);
        let mut damaged_entry = hash_to_bytes(&giant_hash).unwrap();
        damaged_entry[HASH_LEN - 1] ^= 0x01;
        let damaged_entry = sign_utils::to_hex(&damaged_entry);
        let tree = salvage_tree(&[("giant.bin", &giant_hash, DirEntryType::Normal)]);
        let (index, _) = write_salvage_pack(
            "a-crafted",
            &[
                (damaged_entry.clone(), full_record(&giant)),
                (tree.hash.clone(), full_record(&tree.content)),
            ],
        );
        corrupt_salvage_bucket(&index, &damaged_entry);
        commit_salvage_tree(&tree.hash);

        let stats = salvage_compact().unwrap();

        assert!(stats.damaged_packs_dropped.is_empty(), "{:?}", stats.damaged_packs_dropped);
        assert_eq!(stats.damaged_packs_kept.len(), 1, "{:?}", stats);
        assert_eq!(stats.damaged_packs_kept[0].unaccounted, vec![giant_hash.clone()]);
        assert!(
            salvage_read(&giant_hash).starts_with("Unverifiable"),
            "{}",
            salvage_read(&giant_hash)
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// An eight-bucket damaged pack `<stem>` for the probe tests: 200 fillers, then `base` (whose
    /// record is destroyed and whose bucket is corrupted), then `delta` against it in another
    /// bucket. Every record in the pack is written after the fillers, so the walk resumes at the
    /// delta past the destroyed base. Returns the index path.
    fn write_probe_pack(
        stem: &str,
        base: &crate::model::object::loose_object::LooseObject,
        delta: &crate::model::object::loose_object::LooseObject,
    ) -> PathBuf {
        let mut records = salvage_fillers(stem, 200);
        records.push((base.hash.clone(), full_record(&base.content)));
        records.push((delta.hash.clone(), delta_record(&base.hash, &base.content, &delta.content)));
        let (index, offsets) = write_salvage_pack(stem, &records);
        destroy_salvage_record(stem, offsets[200]);
        corrupt_salvage_bucket(&index, &base.hash);
        index
    }

    /// A base and a delta for [`write_probe_pack`], the delta in a different bucket of its
    /// 202-record index.
    fn probe_pair(
        tag: &str,
    ) -> (
        crate::model::object::loose_object::LooseObject,
        crate::model::object::loose_object::LooseObject,
    ) {
        let base = salvage_blob(&[tag.as_bytes(), &deterministic_fill(4000)].concat());
        let base_bucket = salvage_bucket(202, &base.hash);
        let delta = salvage_blob_where(&base.content[8..], 202, |bucket| bucket != base_bucket);
        (base, delta)
    }

    /// (FORK-194, T11) A sound-bucket delta whose base is unrecoverable fails the up-front probe:
    /// the pack is kept naming it, and the run succeeds rather than failing on a target it cannot
    /// read.
    ///
    /// Revert: make a failed probe a target → `compact --all` fails (red).
    #[test]
    fn a_sound_bucket_record_that_fails_its_probe_keeps_the_pack_without_failing_the_run() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-probe");
        let (base, delta) = probe_pair("salvage probe base");
        let index = write_probe_pack("a-damaged", &base, &delta);
        let mut tree = salvage_tree(&[("delta.txt", &delta.hash, DirEntryType::Normal)]);
        tree.store().unwrap();
        commit_salvage_tree(&tree.hash);

        let stats = salvage_compact().unwrap();
        assert_eq!(stats.damaged_packs_kept.len(), 1, "{:?}", stats);
        assert_eq!(stats.damaged_packs_kept[0].unaccounted, vec![delta.hash.clone()]);
        assert!(index.exists());

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T11, a corrupt loose copy) As T11, with a corrupt loose copy of the failing
    /// delta: the loose copy stays a skipped target and the run still succeeds.
    ///
    /// Revert: probe after the duplicate check → the loose target is demoted to a reconstruction
    /// that cannot read, and the run aborts (red).
    #[test]
    fn a_failed_probe_does_not_demote_a_corrupt_loose_copy() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-probe-loose");
        let (base, delta) = probe_pair("salvage probe loose base");
        let index = write_probe_pack("a-damaged", &base, &delta);
        store_loose(&delta.hash, b"not the delta's bytes");
        let mut tree = salvage_tree(&[("delta.txt", &delta.hash, DirEntryType::Normal)]);
        tree.store().unwrap();
        commit_salvage_tree(&tree.hash);

        let stats = salvage_compact().unwrap();
        assert_eq!(stats.damaged_packs_kept.len(), 1, "{:?}", stats);
        assert_eq!(stats.damaged_packs_kept[0].unaccounted, vec![delta.hash.clone()]);
        assert!(index.exists());

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T11, a healthy copy) As T11, with a verbatim copy of the failing delta in a
    /// healthy pack that sorts first, and its base live: that copy stays verbatim and the run
    /// still succeeds.
    ///
    /// Revert: probe after the duplicate check → the healthy copy is demoted to a reconstruction
    /// that cannot read, and the run aborts (red).
    #[test]
    fn a_failed_probe_does_not_demote_a_healthy_packs_verbatim_copy() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-probe-healthy");
        let (base, delta) = probe_pair("salvage probe healthy base");
        let healthy_delta = delta_record(&base.hash, &base.content, &delta.content);
        let (healthy, _) = write_salvage_pack("a-healthy", &[(delta.hash.clone(), healthy_delta)]);
        let damaged = write_probe_pack("b-damaged", &base, &delta);
        let mut tree = salvage_tree(&[
            ("base.txt", &base.hash, DirEntryType::Normal),
            ("delta.txt", &delta.hash, DirEntryType::Normal),
        ]);
        tree.store().unwrap();
        commit_salvage_tree(&tree.hash);

        let order: Vec<PathBuf> =
            loaded_packs().unwrap().packs.iter().map(|pack| pack.index_path()).collect();
        assert_eq!(
            order,
            vec![healthy.clone(), damaged.clone()],
            "the healthy pack must be collected first"
        );

        let stats = salvage_compact().unwrap();
        assert_eq!(stats.damaged_packs_kept.len(), 1, "{:?}", stats);
        let mut unaccounted = vec![base.hash.clone(), delta.hash.clone()];
        unaccounted.sort();
        assert_eq!(stats.damaged_packs_kept[0].unaccounted, unaccounted);
        assert!(damaged.exists());
        assert!(is_stored_as_delta(&delta.hash), "the healthy copy must be carried verbatim");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T12) A healthy pack's live delta whose base fails the probe in a damaged pack's
    /// sound bucket is copied verbatim, the run succeeds, and the kept damaged pack still holds
    /// the base.
    ///
    /// Revert: make the failed base a reconstruction target → the run aborts (red).
    #[test]
    fn a_healthy_delta_on_a_base_that_fails_its_probe_is_copied_verbatim() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-healthy-dependent");
        let count = 201;
        let base = salvage_blob(
            &[b"salvage healthy dependent base\n".as_slice(), &deterministic_fill(4000)].concat(),
        );
        let base_bucket = salvage_bucket(count, &base.hash);
        let dependent =
            salvage_blob(&[base.content.as_slice(), b"\nthe dependent adds a line\n"].concat());
        let dependent_bucket = salvage_bucket(count, &dependent.hash);
        let mut records = salvage_fillers("salvage healthy dependent", 200);
        // The corrupt bucket holds neither the base nor the dependent, so the base fails only its
        // probe and the dependent is not named.
        let corrupted = records
            .iter()
            .find(|(hash, _)| {
                ![base_bucket, dependent_bucket].contains(&salvage_bucket(count, hash))
            })
            .unwrap()
            .0
            .clone();
        records.push((base.hash.clone(), full_record(&base.content)));
        let (damaged, offsets) = write_salvage_pack("a-damaged", &records);
        destroy_salvage_record("a-damaged", offsets[200]);
        corrupt_salvage_bucket(&damaged, &corrupted);
        write_salvage_pack(
            "b-healthy",
            &[(
                dependent.hash.clone(),
                delta_record(&base.hash, &base.content, &dependent.content),
            )],
        );
        let mut tree = salvage_tree(&[
            ("base.txt", &base.hash, DirEntryType::Normal),
            ("dependent.txt", &dependent.hash, DirEntryType::Normal),
        ]);
        tree.store().unwrap();
        commit_salvage_tree(&tree.hash);

        let stats = salvage_compact().unwrap();
        assert_eq!(stats.damaged_packs_kept.len(), 1, "{:?}", stats);
        assert_eq!(stats.damaged_packs_kept[0].unaccounted, vec![base.hash.clone()]);
        assert!(damaged.exists(), "the damaged pack still holds the base");
        assert!(is_stored_as_delta(&dependent.hash), "the dependent must be carried verbatim");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T13) A live object in the corrupt bucket that also has a corrupt loose copy is
    /// recovered over that copy: it reads verified afterwards and the pack is dropped.
    ///
    /// Revert: store through the presence-gated `store_object_bytes` → the write is skipped, the
    /// object stays unverifiable and the pack is kept (red).
    #[test]
    fn salvage_writes_over_an_unreadable_loose_copy() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-corrupt-loose");
        let blob = salvage_blob(b"a file with a corrupt loose copy\n");
        let tree = salvage_tree(&[("file.txt", &blob.hash, DirEntryType::Normal)]);
        let (index, _) = write_salvage_pack(
            "a-crafted",
            &[
                (blob.hash.clone(), full_record(&blob.content)),
                (tree.hash.clone(), full_record(&tree.content)),
            ],
        );
        corrupt_salvage_bucket(&index, &blob.hash);
        store_loose(&blob.hash, b"not the blob's bytes");
        commit_salvage_tree(&tree.hash);

        let stats = salvage_compact().unwrap();

        assert!(stats.damaged_packs_kept.is_empty(), "{:?}", stats.damaged_packs_kept);
        assert_eq!(stats.damaged_packs_dropped.len(), 1, "{:?}", stats);
        assert_eq!(salvage_read(&blob.hash), "Verified");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T14) A live tree in the corrupt bucket whose record is destroyed: the liveness
    /// walk refuses, its error names the pack as not completely salvaged and says nothing was
    /// deleted, and the pack and the salvaged copies are all still on disk.
    ///
    /// Revert: register no incompletely salvaged pack → the error does not name the salvage (red).
    #[test]
    fn a_walk_refusal_on_an_incompletely_salvaged_pack_says_so() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-refusal");
        let blob = salvage_blob(b"a file beside a destroyed tree\n");
        let tree = salvage_tree(&[("file.txt", &blob.hash, DirEntryType::Normal)]);
        let (index, offsets) = write_salvage_pack(
            "a-crafted",
            &[
                (blob.hash.clone(), full_record(&blob.content)),
                (tree.hash.clone(), full_record(&tree.content)),
            ],
        );
        destroy_salvage_record("a-crafted", offsets[1]);
        corrupt_salvage_bucket(&index, &blob.hash);
        commit_salvage_tree(&tree.hash);

        let error = salvage_compact().unwrap_err();

        assert!(error.contains("could not completely salvage"), "{}", error);
        assert!(error.contains("Nothing was deleted"), "{}", error);
        assert!(error.contains("a-crafted.idx"), "{}", error);
        assert!(
            index.exists() && index.with_extension(FILE_EXTENSION_PACK_DATA).exists(),
            "nothing may be deleted"
        );
        assert!(is_loose(&blob.hash), "the salvaged copy must stay on disk");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T14b) The walk refuses on an unparseable index while an incompletely salvaged pack
    /// also exists: the error carries the unparseable index's own reason and no salvage context.
    ///
    /// Revert: add the salvage context to every walk error while an incompletely salvaged pack
    /// exists → it appears here (red).
    #[test]
    fn an_unrelated_walk_refusal_carries_no_salvage_context() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-unrelated-refusal");
        let mut records = salvage_fillers("salvage unrelated refusal", 200);
        let corrupted = records[0].0.clone();
        let corrupt_bucket = salvage_bucket(200, &corrupted);
        let (damaged, offsets) = write_salvage_pack("a-damaged", &records);
        destroy_salvage_record("a-damaged", offsets[0]);
        corrupt_salvage_bucket(&damaged, &corrupted);

        let blob = salvage_blob(b"a file beside an unparseable index\n");
        let absent = salvage_blob_where(b"an absent subtree's stand-in", 200, |bucket| {
            bucket != corrupt_bucket
        });
        let mut tree = salvage_tree(&[
            ("file.txt", &blob.hash, DirEntryType::Normal),
            ("narrowed", &absent.hash, DirEntryType::Tree),
        ]);
        tree.store().unwrap();
        commit_salvage_tree(&tree.hash);

        // Written last: while an index does not parse, nothing can be stored.
        records = salvage_fillers("salvage unrelated unparseable", 1);
        let (unparseable, _) = write_salvage_pack("b-unparseable", &records);
        let mut index = std::fs::read(&unparseable).unwrap();
        index[..8].copy_from_slice(b"NOTAPACK");
        std::fs::write(&unparseable, index).unwrap();
        invalidate_cache();

        let error = salvage_compact().unwrap_err();

        assert!(error.contains("could not be parsed"), "{}", error);
        assert!(!error.contains("could not completely salvage"), "{}", error);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T14c) A live tree is a sound-bucket delta of a damaged pack whose base sits,
    /// destroyed, in the corrupt bucket: the walk fails while loading the tree, and the load
    /// error carries the salvage context.
    ///
    /// Revert: add the context only to the sweep predicate's answer → the load error lacks it (red).
    #[test]
    fn a_load_through_an_incompletely_salvaged_corrupt_bucket_says_so() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-load");
        let blob = salvage_blob(b"a file named by both trees\n");
        let base = salvage_tree(&[("file.txt", &blob.hash, DirEntryType::Normal)]);
        let base_bucket = salvage_bucket(202, &base.hash);
        let tree = (0..)
            .map(|i| {
                salvage_tree(&[
                    ("file.txt", &blob.hash, DirEntryType::Normal),
                    (&format!("copy-{}.txt", i), &blob.hash, DirEntryType::Normal),
                ])
            })
            .find(|tree| salvage_bucket(202, &tree.hash) != base_bucket)
            .unwrap();
        let index = write_probe_pack("a-damaged", &base, &tree);
        commit_salvage_tree(&tree.hash);

        let error = salvage_compact().unwrap_err();

        assert!(error.contains("could not completely salvage"), "{}", error);
        assert!(index.exists());

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (FORK-194, T14d) A healthy pack's live delta has a dead base whose only copy sits, destroyed,
    /// in a damaged pack's corrupt bucket: the repack fails while packing reads the delta, the
    /// error carries the salvage context, and the damaged pack and the salvaged copies are still
    /// on disk.
    ///
    /// Revert: end the salvage registration with target collection → the packing error lacks the
    /// context (red).
    #[test]
    fn a_packing_read_through_an_incompletely_salvaged_corrupt_bucket_says_so() {
        use crate::enums::dir_entry_type::DirEntryType;

        let (temp, _scope) = salvage_root("salvage-packing");
        let [_, base, dependent] =
            chain_contents("salvage packing").map(|(content, _)| salvage_blob(&content));
        let salvaged = salvage_blob(b"a record salvage recovers\n");
        let (damaged, offsets) = write_salvage_pack(
            "a-damaged",
            &[
                (salvaged.hash.clone(), full_record(&salvaged.content)),
                (base.hash.clone(), full_record(&base.content)),
            ],
        );
        destroy_salvage_record("a-damaged", offsets[1]);
        corrupt_salvage_bucket(&damaged, &base.hash);
        write_salvage_pack(
            "b-healthy",
            &[(
                dependent.hash.clone(),
                delta_record(&base.hash, &base.content, &dependent.content),
            )],
        );
        let mut tree = salvage_tree(&[("dependent.txt", &dependent.hash, DirEntryType::Normal)]);
        tree.store().unwrap();
        commit_salvage_tree(&tree.hash);

        let error = salvage_compact().unwrap_err();

        assert!(error.contains(&dependent.hash), "{}", error);
        assert!(error.contains("could not completely salvage"), "{}", error);
        assert!(damaged.exists(), "nothing may be deleted");
        assert!(is_loose(&salvaged.hash), "the salvaged copy must stay on disk");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (I2, FORK-47, DESIGN.html §3.1.1) A hash named only by a quarantined (data-missing) index
    /// classifies `Unverifiable`, naming the index file — not a bare `Absent` indistinguishable
    /// from a hash that never existed anywhere.
    ///
    /// Fixture: the same orphan shape as I1 — pack B holds Y, its `.pack` deleted, its `.idx`
    /// survives — so Y is named only by B's now-quarantined index.
    ///
    /// Revert: drop the quarantine consult at the `Absent` gate (`read_object_classified`'s
    /// `PackRetrieval::NotLocated` arm reverts to unconditional `Ok(StoreReadOutcome::Absent)`) →
    /// Y classifies `Absent`, whose ordinary-read message is the generic NotFound wording — the
    /// name assertions go red (an `Absent`-derived message never names an index file).
    ///
    /// Also pins the negative half: a hash the quarantined index does
    /// *not* name must still classify `Absent`, not `Unverifiable` — `QuarantinedPack::contains`'s
    /// binary search must never over-match. Mutation: hardwire `QuarantinedPack::contains` to
    /// return `true` unconditionally → this half goes red (the never-stored hash below wrongly
    /// classifies `Unverifiable` too).
    #[test]
    fn a_hash_named_only_by_a_quarantined_index_is_unverifiable_and_names_the_index() {
        use crate::util::file_utils::StoreReadOutcome;

        let temp =
            std::env::temp_dir().join(format!("forklift-quarantine-read-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let folder = pack_folder();

        let y_content = b"named only by a quarantined index".to_vec();
        let y_hash = blake3::hash(&y_content).to_hex().to_string();
        let mut builder = TransportPackBuilder::new(&folder).unwrap();
        builder.append_full(&y_hash, &y_content).unwrap();
        let artifacts = builder.finish().unwrap();
        assert_eq!(artifacts.len(), 1, "test fixture expects exactly one pack pair");
        let index_name = artifacts[0].index_path.file_name().unwrap().to_str().unwrap().to_string();
        crate::util::file_utils::remove_file(&artifacts[0].data_path).unwrap();

        match crate::util::file_utils::read_object_classified(&y_hash).unwrap() {
            StoreReadOutcome::Unverifiable(message, _) => assert!(
                message.contains(&index_name),
                "expected the Unverifiable message to name \"{}\", got: {}",
                index_name,
                message
            ),
            StoreReadOutcome::Verified(_) => {
                panic!("a quarantine-named hash must never classify Verified")
            }
            StoreReadOutcome::Absent => {
                panic!("a quarantine-named hash must classify Unverifiable, not Absent (I2)")
            }
        }

        let error = file_utils::retrieve_object_by_hash_uncached(&y_hash)
            .expect_err("a quarantine-named hash must not read successfully");
        assert!(
            error.contains(&index_name),
            "expected the ordinary read's error to name \"{}\", got: {}",
            index_name,
            error
        );

        // Negative membership: a hash the quarantined index does NOT
        // name must still classify `Absent` — a `QuarantinedPack::contains` over-match would
        // wrongly turn every never-stored hash `Unverifiable` too.
        let never_stored_hash = "9".repeat(64);
        match crate::util::file_utils::read_object_classified(&never_stored_hash).unwrap() {
            StoreReadOutcome::Absent => {}
            StoreReadOutcome::Unverifiable(message, _) => panic!(
                "a hash the quarantined index does not name must classify Absent, not \
                Unverifiable (QuarantinedPack::contains over-matched): {}",
                message
            ),
            StoreReadOutcome::Verified(_) => {
                panic!("a never-stored hash must never classify Verified")
            }
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (I4, the read/presence half — FORK-47, DESIGN.html §3.1.1) An unenumerable (unparseable)
    /// index is inert: it changes no read or presence verdict anywhere — a sibling pack keeps
    /// serving, and a hash never stored anywhere still classifies `Absent`, never `Err`. (The
    /// `store_status`/heal-warning surfacing half of I4 is a later leg; not asserted here.)
    ///
    /// Fixture: pack A holds X; pack B's `.idx` magic is corrupted in place (both of B's files
    /// stay present, but its index no longer parses).
    ///
    /// Revert: make the `Absent` gate poison on any `unenumerable` entry (e.g. return `Err` when
    /// `loaded_packs()?.unenumerable` is non-empty, ahead of the `quarantine_reason` consult) →
    /// the never-stored hash's classified read becomes `Err` instead of `Absent` → red.
    #[test]
    fn an_unenumerable_index_is_inert() {
        use crate::util::file_utils::StoreReadOutcome;

        let temp = std::env::temp_dir()
            .join(format!("forklift-unenumerable-inert-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let folder = pack_folder();

        let x_content = b"pack A's object, unrelated to B's corrupt index".to_vec();
        let x_hash = blake3::hash(&x_content).to_hex().to_string();
        let mut builder_a = TransportPackBuilder::new(&folder).unwrap();
        builder_a.append_full(&x_hash, &x_content).unwrap();
        builder_a.finish().unwrap();

        let y_content = b"pack B's object, about to become unenumerable".to_vec();
        let y_hash = blake3::hash(&y_content).to_hex().to_string();
        let mut builder_b = TransportPackBuilder::new(&folder).unwrap();
        builder_b.append_full(&y_hash, &y_content).unwrap();
        let artifacts_b = builder_b.finish().unwrap();
        assert_eq!(artifacts_b.len(), 1, "test fixture expects exactly one pack pair for B");

        // Corrupt B's index magic in place — both files present, but the index no longer parses.
        let mut index_bytes = std::fs::read(&artifacts_b[0].index_path).unwrap();
        index_bytes[0..8].copy_from_slice(b"NOTAPACK");
        std::fs::write(&artifacts_b[0].index_path, &index_bytes).unwrap();

        // A sibling pack keeps serving.
        match crate::util::file_utils::read_object_classified(&x_hash).unwrap() {
            StoreReadOutcome::Verified(bytes) => assert_eq!(bytes, x_content),
            StoreReadOutcome::Unverifiable(e, _) => {
                panic!("expected X Verified, got Unverifiable: {}", e)
            }
            StoreReadOutcome::Absent => panic!("expected X Verified, got Absent"),
        }

        // A hash never stored anywhere still classifies `Absent`, not `Err` — the unenumerable
        // index must never poison the gate.
        let never_stored = "e".repeat(64);
        match crate::util::file_utils::read_object_classified(&never_stored).unwrap() {
            StoreReadOutcome::Absent => {}
            StoreReadOutcome::Verified(_) => {
                panic!("a never-stored hash must never classify Verified")
            }
            StoreReadOutcome::Unverifiable(e, _) => panic!(
                "a never-stored hash must classify Absent, not Unverifiable (an unenumerable index must not poison it): {}",
                e
            ),
        }

        // The uncached load places B in `unenumerable`, not `quarantined`, and A still loads.
        let loaded = load_packs_from_disk(&folder, IndexCheck::Lazy)
            .expect("an unparseable index must not fail the whole load");
        assert_eq!(loaded.packs.len(), 1, "only A's pair loaded cleanly");
        assert!(
            loaded.quarantined.is_empty(),
            "B's index does not parse; it cannot be quarantined"
        );
        assert_eq!(
            loaded.unenumerable.len(),
            1,
            "B's unparseable index must be recorded as unenumerable"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// The pack set this process has cached for the active warehouse (panics if none is cached).
    fn cached_pack_set() -> Arc<PackSet> {
        Arc::clone(
            registry()
                .lock()
                .expect("registry lock")
                .get(&file_utils::get_path_objects_root())
                .expect("a pack set is cached for this warehouse"),
        )
    }

    /// Set a file's mtime. Through a write handle: Windows needs one to set file times.
    fn set_mtime(path: &Path, modified: SystemTime) {
        std::fs::OpenOptions::new().write(true).open(path).unwrap().set_modified(modified).unwrap();
    }

    /// A fresh, empty warehouse root for one test.
    fn fresh_root(name: &str) -> PathBuf {
        let temp = std::env::temp_dir().join(format!("forklift-{}-{}", name, std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        temp
    }

    /// Publish one pack holding `content` into the active warehouse's pack folder, as another
    /// process would — no `invalidate_cache()`. Returns the object's hash and the pair's paths.
    fn publish_external_pack(content: &[u8]) -> (String, TransportPackArtifact) {
        let hash = blake3::hash(content).to_hex().to_string();
        let mut builder = TransportPackBuilder::new(&pack_folder()).unwrap();
        builder.append_full(&hash, content).unwrap();
        let mut artifacts = builder.finish().unwrap();
        assert_eq!(artifacts.len(), 1, "test fixture expects exactly one pack pair");
        (hash, artifacts.remove(0))
    }

    /// FORK-106: prefix resolution sees a pack published after this process cached its set — the
    /// same staleness the presence check had, on the `find_hashes_with_prefix` path (which never
    /// misses in the lookup sense, so it revalidates before every scan).
    ///
    /// Revert: drop the `reloaded_if_stale` call from `find_hashes_with_prefix` → the second
    /// lookup scans the stale (empty) set and returns nothing → red.
    #[test]
    fn prefix_resolution_sees_a_pack_published_after_caching() {
        let temp = fresh_root("prefix-after-caching");
        let _scope = StorageRootScope::enter(&temp);

        let content = b"an object whose short hash is resolved after an external compact".to_vec();
        let hash = blake3::hash(&content).to_hex().to_string();
        let prefix = &hash[..12];

        assert!(
            find_hashes_with_prefix(prefix).unwrap().is_empty(),
            "sanity: nothing matches yet, and the set is cached"
        );
        publish_external_pack(&content);

        assert_eq!(
            find_hashes_with_prefix(prefix).unwrap(),
            vec![hash.clone()],
            "a pack published after caching must be seen by prefix resolution"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-106, the racy half of the folder check: a publish that leaves the folder's mtime equal
    /// to the stamped one (a coarse-mtime filesystem, two changes in one tick) is still caught,
    /// because a stamp taken within the granularity margin compares the folder's names.
    ///
    /// Fixture: cache the set, publish a pack, then set the folder's mtime back to exactly the
    /// stamped value — so only the name compare can notice.
    ///
    /// Revert: make `StampTimes::is_racy` return `false` → an equal mtime is trusted, the miss
    /// reports absent → red.
    #[cfg(unix)]
    #[test]
    fn a_publish_hidden_under_an_equal_folder_mtime_is_caught_by_the_name_compare() {
        let temp = fresh_root("racy-name-compare");
        let _scope = StorageRootScope::enter(&temp);
        std::fs::create_dir_all(pack_folder()).unwrap();

        let content = b"published within the same mtime tick as the stamp".to_vec();
        let hash = blake3::hash(&content).to_hex().to_string();

        assert!(!is_in_packs(&hash).unwrap(), "sanity: absent, and the set is cached");
        let stamped = cached_pack_set()
            .stamp
            .times
            .lock()
            .unwrap()
            .modified
            .expect("the pack folder existed when the set was stamped")
            .expect("this platform reports directory mtimes");
        assert!(
            cached_pack_set().stamp.times.lock().unwrap().is_racy(),
            "sanity: a just-taken stamp is racy"
        );

        publish_external_pack(&content);
        std::fs::File::open(pack_folder()).unwrap().set_modified(stamped).unwrap();
        assert_eq!(
            std::fs::metadata(pack_folder()).unwrap().modified().unwrap(),
            stamped,
            "sanity: the folder's mtime is back at the stamped value"
        );

        assert!(
            is_in_packs(&hash).unwrap(),
            "the name compare must catch a publish the mtime hides"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-106, the `open`-failure kind: a pack whose data file could not be opened (here,
    /// permissions) is retried on the next miss once it opens, even though neither file's stamp
    /// changed — a `chmod` moves neither length, mtime nor inode.
    ///
    /// Revert: classify every `open` failure as `FailureKind::Fixed` (or make
    /// `broken_pair_changed` return `false` for `Open`) → the pair stays quarantined until the
    /// process restarts, the second presence check says absent → red.
    #[cfg(unix)]
    #[test]
    fn a_pack_whose_data_could_not_be_opened_is_retried_once_it_opens() {
        use crate::util::file_utils::StoreReadOutcome;
        use std::os::unix::fs::PermissionsExt;

        let temp = fresh_root("open-failure-retry");
        let _scope = StorageRootScope::enter(&temp);

        let (hash, artifact) =
            publish_external_pack(b"a pack whose data file is briefly unreadable");
        let readable = std::fs::metadata(&artifact.data_path).unwrap().permissions();
        std::fs::set_permissions(&artifact.data_path, std::fs::Permissions::from_mode(0o000))
            .unwrap();
        if std::fs::File::open(&artifact.data_path).is_ok() {
            // Running as root: permissions cannot make the open fail, so there is nothing to test.
            std::fs::set_permissions(&artifact.data_path, readable).unwrap();
            crate::util::file_utils::remove_dir_all(&temp).ok();
            return;
        }

        invalidate_cache();
        match file_utils::read_object_classified(&hash).unwrap() {
            StoreReadOutcome::Unverifiable(..) => {}
            StoreReadOutcome::Verified(_) => panic!("an unopenable pack must not read Verified"),
            StoreReadOutcome::Absent => {
                panic!("a quarantine-named hash must read Unverifiable, not Absent")
            }
        }
        let cached = cached_pack_set();
        assert_eq!(cached.quarantined.len(), 1, "sanity: the pair is quarantined");
        assert_eq!(cached.quarantined[0].failure, FailureKind::Open, "sanity: as an open failure");

        std::fs::set_permissions(&artifact.data_path, readable).unwrap();
        assert!(
            is_in_packs(&hash).unwrap(),
            "once the data file opens, the next miss must find the object"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-106, the retry rule per failure kind, on unchanged files: a post-`open` I/O failure is
    /// retried only once `IO_FAILURE_RETRY_INTERVAL` has passed since it was attempted; a fixed
    /// failure never; an `open` failure as soon as both files open.
    ///
    /// Revert: retry `Io` on every miss (drop the interval) → the fresh-attempt assertion goes red;
    /// never retry it → the aged-attempt assertion goes red.
    #[test]
    fn each_failure_kind_is_retried_on_its_own_schedule() {
        let temp = fresh_root("failure-kind-schedule");
        let _scope = StorageRootScope::enter(&temp);

        let (_, artifact) = publish_external_pack(b"a healthy pair standing in for a broken one");
        let index = &artifact.index_path;
        let stamp = PairStamp { settles_at: None, ..pair_stamp(index) };
        let now = Instant::now();
        let aged = now
            .checked_sub(IO_FAILURE_RETRY_INTERVAL + Duration::from_secs(1))
            .expect("the monotonic clock is past the retry interval");

        assert!(
            !broken_pair_changed(index, &stamp, FailureKind::Io, now, index),
            "an I/O failure just attempted must not be retried yet"
        );
        assert!(
            broken_pair_changed(index, &stamp, FailureKind::Io, aged, index),
            "an I/O failure attempted longer ago than the interval must be retried"
        );
        assert!(
            !broken_pair_changed(index, &stamp, FailureKind::Fixed, aged, index),
            "a fixed failure on unchanged files is never retried"
        );
        assert!(
            broken_pair_changed(index, &stamp, FailureKind::Open, now, index),
            "an open failure is retried as soon as its probe opens"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-106: a change to a broken pair's own files is seen even when the folder's names and
    /// mtime do not move. Fixture: pack B's data is gone and its index corrupt (unenumerable, so a
    /// read of Y is `Absent`); the index is then repaired *in place* — same name, same inode, no
    /// folder entry created — while the data stays missing. Y is now named by a quarantined index,
    /// so its read must turn `Unverifiable`, not stay `Absent`.
    ///
    /// Revert: drop the broken-entries loop from `pack_set_is_current` → the folder check alone
    /// finds the set current, Y stays `Absent` → red.
    #[test]
    fn an_index_repaired_in_place_turns_an_absent_read_unverifiable() {
        use crate::util::file_utils::StoreReadOutcome;

        let temp = fresh_root("repaired-in-place");
        let _scope = StorageRootScope::enter(&temp);

        let (y_hash, artifact) =
            publish_external_pack(b"named by an index that is corrupt, then repaired");
        crate::util::file_utils::remove_file(&artifact.data_path).unwrap();
        let good_index = std::fs::read(&artifact.index_path).unwrap();
        let mut corrupt = good_index.clone();
        corrupt[0..8].copy_from_slice(b"NOTAPACK");
        std::fs::write(&artifact.index_path, &corrupt).unwrap();

        invalidate_cache();
        assert!(
            matches!(
                file_utils::read_object_classified(&y_hash).unwrap(),
                StoreReadOutcome::Absent
            ),
            "sanity: an unenumerable index is inert, so Y reads Absent"
        );
        assert_eq!(cached_pack_set().unenumerable.len(), 1, "sanity: B is unenumerable");

        // Rewrite in place, and move the mtime past the stamp explicitly, so the change is
        // visible to the pair stamp on any mtime granularity (the same-tick case is
        // `a_pair_stamped_inside_an_mtime_tick_is_rechecked_once_the_tick_passes`).
        let stamped_mtime = std::fs::metadata(&artifact.index_path).unwrap().modified().unwrap();
        std::fs::write(&artifact.index_path, &good_index).unwrap();
        set_mtime(&artifact.index_path, stamped_mtime + Duration::from_secs(5));

        match file_utils::read_object_classified(&y_hash).unwrap() {
            StoreReadOutcome::Unverifiable(..) => {}
            StoreReadOutcome::Absent => panic!(
                "a repaired index naming Y must turn its read Unverifiable, not leave it Absent"
            ),
            StoreReadOutcome::Verified(_) => {
                panic!("Y's data is missing; it must not read Verified")
            }
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-106, the cost half: a fixed-state broken pair (an orphaned index) whose files do not
    /// change does not make every miss reload the pack set — the cached set survives repeated
    /// misses.
    ///
    /// Revert: make `broken_pair_changed` return `true` for `FailureKind::Fixed` → every miss
    /// reloads and replaces the cached set → red.
    #[test]
    fn an_unchanged_orphaned_index_does_not_reload_on_every_miss() {
        let temp = fresh_root("orphan-no-reload");
        let _scope = StorageRootScope::enter(&temp);

        let (_, artifact) = publish_external_pack(b"an orphaned index that stays orphaned");
        crate::util::file_utils::remove_file(&artifact.data_path).unwrap();
        // Backdate the index so its stamp is settled: a stamp inside the file's mtime tick is
        // re-checked once when the tick passes, which a slow runner could hit inside the loop.
        set_mtime(&artifact.index_path, SystemTime::now() - Duration::from_secs(60));

        invalidate_cache();
        let never_stored = "7".repeat(64);
        assert!(!is_in_packs(&never_stored).unwrap(), "sanity: absent");
        let first = cached_pack_set();
        assert_eq!(first.quarantined.len(), 1, "sanity: the orphan is quarantined");
        assert_eq!(first.quarantined[0].failure, FailureKind::Fixed, "sanity: as a fixed failure");

        for _ in 0..3 {
            assert!(!is_in_packs(&never_stored).unwrap());
        }
        assert!(
            Arc::ptr_eq(&first, &cached_pack_set()),
            "an unchanged orphan must not reload the set on a miss"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-149: a full repack is serve-exclusive — refused while the serve lock is held (a live
    /// server on this root, or a gc), with an error that says why; incremental compaction drops
    /// nothing and still runs.
    ///
    /// Revert: drop the serve-lock acquire from `compact` → the repack runs beside the "server"
    /// → red.
    #[test]
    fn a_repack_refuses_while_the_root_is_served_but_incremental_compaction_runs() {
        let temp = fresh_root("repack-serve-lock");
        let _scope = StorageRootScope::enter(&temp);
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        crate::util::park_utils::create_if_not_exists(&crate::globals::forklift_root()).unwrap();

        let content = b"content packed beside a live server".to_vec();
        store_loose(blake3::hash(&content).to_hex().as_ref(), &content);

        let served =
            lock_utils::ServeLock::acquire().expect("hold the serve lock, as a live server does");
        let error = compact(true, false, true, &Progress::NONE)
            .expect_err("a repack must refuse while the root is served");
        assert!(
            crate::error::frames_code(&error, crate::error::RefusalCode::ServeLocked),
            "the refusal should say the root is served: {}",
            error
        );
        assert!(
            compact(false, false, false, &Progress::NONE).is_ok(),
            "incremental compaction runs beside a server"
        );
        drop(served);
        assert!(
            compact(true, false, true, &Progress::NONE).is_ok(),
            "a repack runs once the root is no longer served"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-150: a full repack is refused while any writer holds the store, and the packed
    /// unreachable object it would drop survives; with no holder the same repack drops it. A
    /// writer in another bay is stood in for by a shared hold on a second open file, which the
    /// kernel treats exactly like another process's. Incremental compaction drops nothing on a
    /// liveness decision and still runs beside the writer.
    ///
    /// Revert: drop the store-access acquire from `compact` → the guarded repack drops the
    /// object → red.
    #[test]
    fn a_repack_refuses_while_a_writer_holds_the_store_and_keeps_the_object_it_would_drop() {
        let temp = fresh_root("repack-store-access");
        let _scope = StorageRootScope::enter(&temp);
        crate::util::pallet_utils::create_position_if_not_exists().unwrap();
        crate::util::park_utils::create_if_not_exists(&crate::globals::forklift_root()).unwrap();

        let content = b"unreachable, packed, and found present by another bay's dedup".to_vec();
        let hash = blake3::hash(&content).to_hex().to_string();
        store_loose(&hash, &content);
        compact(false, false, false, &Progress::NONE).unwrap();
        assert!(is_in_packs(&hash).unwrap(), "sanity: the object is packed before the repack");

        let writer =
            lock_utils::StoreAccessLock::shared(|| panic!("nothing holds the store exclusively"))
                .expect("hold the store shared, as a writer in another bay does");
        let error = compact(true, false, true, &Progress::NONE)
            .expect_err("a repack must refuse beside a writer");
        assert!(
            error.contains("using the object store"),
            "the refusal should say the store is in use: {}",
            error
        );
        assert!(
            is_in_packs(&hash).unwrap(),
            "the refused repack must leave the unreachable object packed"
        );
        assert!(
            compact(false, false, false, &Progress::NONE).is_ok(),
            "incremental compaction runs beside a writer"
        );
        drop(writer);

        compact(true, false, true, &Progress::NONE)
            .expect("a repack runs once no writer holds the store");
        assert!(
            !is_in_packs(&hash).unwrap(),
            "with no writer, the repack drops the unreachable object"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// Incremental compaction moves loose objects into a pack and deletes the loose copies, so it
    /// must not interleave with a scope prune or gc deleting loose objects on a keep-set: refused
    /// (never waiting) while a deleter holds the store, leaving the loose object where the deleter
    /// planned to find it.
    ///
    /// Revert: incremental compaction takes nothing again → it packs the object beside the deleter
    /// → red.
    #[test]
    fn incremental_compaction_refuses_while_a_deleter_holds_the_store() {
        let temp = fresh_root("compact-beside-deleter");
        let _scope = StorageRootScope::enter(&temp);

        let content = b"loose, and planned for freeing by a scope prune".to_vec();
        let hash = blake3::hash(&content).to_hex().to_string();
        store_loose(&hash, &content);

        let deleter = lock_utils::StoreAccessLock::try_exclusive()
            .expect("hold the store exclusively, as a scope prune in another bay does");
        let error = compact(false, false, false, &Progress::NONE)
            .expect_err("incremental compaction must refuse beside a deleter");
        assert!(
            error.contains("maintenance"),
            "the refusal should name the maintenance: {}",
            error
        );
        assert!(!is_in_packs(&hash).unwrap(), "the refused compaction must leave the object loose");
        drop(deleter);

        compact(false, false, false, &Progress::NONE)
            .expect("incremental compaction runs once the deleter is done");
        assert!(is_in_packs(&hash).unwrap(), "with no deleter, the object is packed");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-106, the open probe: an unenumerable pair whose index could not be opened is retried
    /// once the *index* opens, even while its data file still cannot be — re-classifying it
    /// quarantined, so a hash its index names reads `Unverifiable`, never `Absent`.
    ///
    /// Revert: probe the data file for an unenumerable pair (or require both files to open) → the
    /// pair stays unenumerable, Y keeps reading `Absent` → red.
    #[cfg(unix)]
    #[test]
    fn an_unenumerable_pair_is_retried_when_its_index_opens_though_its_data_does_not() {
        use crate::util::file_utils::StoreReadOutcome;
        use std::os::unix::fs::PermissionsExt;

        let temp = fresh_root("open-probe-index");
        let _scope = StorageRootScope::enter(&temp);

        let (y_hash, artifact) =
            publish_external_pack(b"named by an index that briefly cannot be opened");
        let readable = std::fs::metadata(&artifact.index_path).unwrap().permissions();
        let locked = std::fs::Permissions::from_mode(0o000);
        std::fs::set_permissions(&artifact.index_path, locked.clone()).unwrap();
        std::fs::set_permissions(&artifact.data_path, locked).unwrap();
        if std::fs::File::open(&artifact.index_path).is_ok() {
            // Running as root: permissions cannot make the open fail, so there is nothing to test.
            std::fs::set_permissions(&artifact.index_path, readable.clone()).unwrap();
            std::fs::set_permissions(&artifact.data_path, readable).unwrap();
            crate::util::file_utils::remove_dir_all(&temp).ok();
            return;
        }

        invalidate_cache();
        assert!(
            matches!(
                file_utils::read_object_classified(&y_hash).unwrap(),
                StoreReadOutcome::Absent
            ),
            "sanity: an unenumerable index is inert, so Y reads Absent"
        );
        let cached = cached_pack_set();
        assert_eq!(cached.unenumerable.len(), 1, "sanity: the pair is unenumerable");
        assert_eq!(cached.unenumerable[0].failure, FailureKind::Open, "sanity: as an open failure");

        std::fs::set_permissions(&artifact.index_path, readable.clone()).unwrap();
        let outcome = file_utils::read_object_classified(&y_hash).unwrap();
        std::fs::set_permissions(&artifact.data_path, readable).unwrap();
        match outcome {
            StoreReadOutcome::Unverifiable(..) => {}
            StoreReadOutcome::Absent => panic!(
                "once the index opens, Y is quarantine-named and must read Unverifiable, not Absent"
            ),
            StoreReadOutcome::Verified(_) => {
                panic!("Y's data cannot be opened; it must not read Verified")
            }
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-106, the coarse-mtime half of a pair stamp: a stamp taken within `MTIME_GRANULARITY`
    /// of a file's mtime may miss a same-length, in-place rewrite in that tick, so once the tick
    /// has passed the pair is re-classified once; a stamp taken after it is trusted.
    ///
    /// Revert: drop the `settles_at` check from `broken_pair_changed` → the unsettled stamp is
    /// trusted forever → red.
    #[test]
    fn a_pair_stamped_inside_an_mtime_tick_is_rechecked_once_the_tick_passes() {
        let temp = fresh_root("pair-stamp-settles");
        let _scope = StorageRootScope::enter(&temp);

        let (_, artifact) =
            publish_external_pack(b"a pair whose stamp may sit inside an mtime tick");
        let index = &artifact.index_path;
        assert!(
            pair_stamp(index).settles_at.is_some(),
            "sanity: a file written just now stamps unsettled"
        );

        let past = SystemTime::now() - Duration::from_secs(60);
        for path in [index, &artifact.data_path] {
            set_mtime(path, past);
        }
        let settled = pair_stamp(index);
        assert!(
            settled.settles_at.is_none(),
            "sanity: files last modified a minute ago stamp settled"
        );

        let unsettled = PairStamp { settles_at: Some(past + MTIME_GRANULARITY), ..settled.clone() };
        let now = Instant::now();
        assert!(
            broken_pair_changed(index, &unsettled, FailureKind::Fixed, now, index),
            "a stamp whose tick has passed must be re-checked once"
        );
        assert!(
            !broken_pair_changed(index, &settled, FailureKind::Fixed, now, index),
            "a settled stamp on unchanged files is trusted"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    // FORK-333: signature tables.

    /// A well-formed signature (never verified here) whose bytes differ per `seed`.
    fn fake_signature(seed: u8) -> Vec<u8> {
        let key_id = b"test-key";
        let mut bytes = crate::util::byte_utils::number_to_vlq_bytes(1);
        bytes.extend(crate::util::byte_utils::number_to_vlq_bytes(key_id.len() as u64));
        bytes.extend_from_slice(key_id);
        bytes.extend(crate::util::byte_utils::number_to_vlq_bytes(64));
        bytes.extend_from_slice(&[seed; 64]);
        bytes
    }

    /// A parcel hash (no object behind it) that starts with `prefix`, distinct per `n`.
    fn fake_parcel(prefix: &str, n: usize) -> String {
        let hash =
            blake3::hash(format!("fake parcel {} {}", prefix, n).as_bytes()).to_hex().to_string();
        format!("{}{}", prefix, &hash[prefix.len()..])
    }

    fn sidecar_path(hash: &str) -> PathBuf {
        let (folder, file_name) = file_utils::get_path_for_object(hash).unwrap();
        Path::new(&folder).join(format!("{}{}", file_name, sign_utils::FILE_SUFFIX_SIGNATURE))
    }

    fn loose_sidecars() -> Vec<String> {
        list_signature_sidecars(Path::new(&file_utils::get_path_objects_root()))
            .unwrap()
            .into_iter()
            .map(|(hash, _)| hash)
            .collect()
    }

    /// The signature tables in the pack folder: each one's path and entry count, by name.
    fn signature_tables() -> Vec<(PathBuf, usize)> {
        open_signature_tables(&pack_folder())
            .unwrap()
            .into_iter()
            .map(|file| {
                let count = file.table.as_ref().map(|table| table.count()).unwrap();
                (file.path, count)
            })
            .collect()
    }

    /// Enter a fresh full-mode warehouse root with an existing pack folder.
    fn enter_signature_root(name: &str) -> (PathBuf, StorageRootScope) {
        let temp = fresh_root(name);
        let scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        std::fs::create_dir_all(pack_folder()).unwrap();
        (temp, scope)
    }

    fn compact_signatures(bound: usize) -> CompactStats {
        compact_bounded(false, false, false, &Progress::NONE, bound).unwrap()
    }

    /// (i) An incremental compact sweeps every loose sidecar into a table, and each signature
    /// reads back byte-identical.
    ///
    /// Revert: skip the `sweep_signatures` call in `compact_bounded` → the sidecars stay → red.
    #[test]
    fn an_incremental_compact_tables_every_sidecar_and_each_reads_back_identical() {
        let (temp, _scope) = enter_signature_root("sig-sweep");

        let signed: Vec<(String, Vec<u8>)> =
            (0..7).map(|n| (fake_parcel("", n), fake_signature(n as u8))).collect();
        for (hash, bytes) in &signed {
            sign_utils::store_raw_parcel_signature(hash, bytes).unwrap();
        }

        let stats = compact_signatures(signature_table::MAX_TABLE_ENTRIES);

        assert_eq!(stats.signatures_moved, 7);
        assert!(loose_sidecars().is_empty(), "no sidecar may stay loose");
        assert_eq!(signature_tables().len(), 1);
        for (hash, bytes) in &signed {
            assert_eq!(
                sign_utils::load_raw_parcel_signature(hash).unwrap().as_ref(),
                Some(bytes),
                "{}",
                hash
            );
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (ii) A reader whose cached pack set predates a table another handle published, with the
    /// sidecar it read before then deleted, still finds the signature: once with the pack folder's
    /// mtime moved, and once with it set back to the stamped value so only the name compare of a
    /// racy stamp can notice.
    ///
    /// Reverts: drop `"sigs"` from `is_pack_file_name` → the racy run misses the table → red;
    /// make the second `tabled_signature` call in `load_raw_parcel_signature` not revalidate →
    /// both runs miss → red.
    #[cfg(unix)]
    #[test]
    fn a_table_published_after_caching_is_found_once_its_sidecar_is_gone() {
        for racy in [false, true] {
            let (temp, _scope) = enter_signature_root(&format!("sig-after-caching-{}", racy));

            let hash = fake_parcel("", 1);
            let bytes = fake_signature(1);
            sign_utils::store_raw_parcel_signature(&hash, &bytes).unwrap();
            assert_eq!(
                sign_utils::load_raw_parcel_signature(&hash).unwrap().as_ref(),
                Some(&bytes),
                "sanity: the sidecar reads, and the pack set is cached"
            );
            let stamped = cached_pack_set()
                .stamp
                .times
                .lock()
                .unwrap()
                .modified
                .expect("the pack folder existed when the set was stamped")
                .expect("this platform reports directory mtimes");

            let entries = vec![(hash_to_bytes(&hash).unwrap(), bytes.clone())];
            let name = format!(
                "{}.{}",
                signature_table::table_id(&entries),
                FILE_EXTENSION_SIGNATURE_TABLE
            );
            std::fs::write(pack_folder().join(name), signature_table::build(&entries)).unwrap();
            crate::util::file_utils::remove_file(sidecar_path(&hash)).unwrap();

            let folder_mtime = if racy { stamped } else { stamped + Duration::from_secs(5) };
            std::fs::File::open(pack_folder()).unwrap().set_modified(folder_mtime).unwrap();

            assert_eq!(
                sign_utils::load_raw_parcel_signature(&hash).unwrap().as_ref(),
                Some(&bytes),
                "racy {}: a table published after caching must be found",
                racy
            );

            crate::util::file_utils::remove_dir_all(&temp).ok();
        }
    }

    /// FORK-519: a signature table another process's compaction replaced and deleted between a
    /// reload's listing and its open is not read as damage: the read serves the signature from
    /// the merged table that replaced it. The reload is the one a read's miss triggers, so no
    /// later revalidation would have caught it.
    ///
    /// Revert: make `listing_went_stale` answer false → the reload records the deleted table as
    /// unreadable, holds no merged one, and the read refuses → red.
    #[test]
    fn a_table_deleted_between_a_reloads_listing_and_its_open_is_not_read_as_damage() {
        let (temp, _scope) = enter_signature_root("sig-listing-race");

        let hash = fake_parcel("", 1);
        let bytes = fake_signature(1);
        assert_eq!(
            tabled_signature(&hash, false).unwrap(),
            TabledSignature::Missing,
            "sanity: no table yet, and the empty pack set is cached"
        );

        let table_path = |entries: &[([u8; HASH_LEN], Vec<u8>)]| {
            pack_folder().join(format!(
                "{}.{}",
                signature_table::table_id(entries),
                FILE_EXTENSION_SIGNATURE_TABLE
            ))
        };
        let input = vec![(hash_to_bytes(&hash).unwrap(), bytes.clone())];
        let input_path = table_path(&input);
        std::fs::write(&input_path, signature_table::build(&input)).unwrap();

        let mut merged = input.clone();
        merged.push((hash_to_bytes(&fake_parcel("", 2)).unwrap(), fake_signature(2)));
        merged.sort();
        let merged_path = table_path(&merged);
        assert_ne!(merged_path, input_path, "sanity: the merged table has a name of its own");

        let ran = std::rc::Rc::new(std::cell::Cell::new(false));
        let compacted = std::rc::Rc::clone(&ran);
        let (step_input, step_merged) = (input_path.clone(), merged_path.clone());
        let _step = between_next_listing_and_opens(move || {
            // The compaction's signature merge: publish the merged table, then delete its input.
            std::fs::write(&step_merged, signature_table::build(&merged)).unwrap();
            crate::util::file_utils::remove_file(&step_input).unwrap();
            compacted.set(true);
        });

        let read = sign_utils::load_raw_parcel_signature(&hash);
        assert!(ran.get(), "the compaction ran between the reload's listing and its opens");
        assert_eq!(
            read,
            Ok(Some(bytes)),
            "a healthy parcel's signature must be served from the merged table"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-519: a pack folder that changes between every listing and its opens is an error once
    /// the listings run out, naming the folder, never the last listing's stale verdict, which
    /// would read a healthy table as unreadable.
    ///
    /// Revert: let the last attempt return its set however stale → the load succeeds, recording
    /// the deleted table as unreadable → red.
    #[test]
    fn a_pack_folder_that_changes_under_every_listing_is_an_error_not_a_stale_verdict() {
        let (temp, _scope) = enter_signature_root("sig-listing-churn");
        let steps = churn_next_listings(8, None);

        let loaded = load_packs_from_disk(&pack_folder(), IndexCheck::Lazy);

        assert_eq!(steps.get(), 8, "one compaction under each of the eight listings");
        let error = loaded.err().expect("a folder that never held still must not load");
        assert!(error.contains("kept changing while it was read: 8 times in a row"), "{}", error);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// FORK-519: a pack file deleted between a reload's listing and its open, with the pack that
    /// replaced it published first, is not read as damage, whichever of the pair's files went: a
    /// presence check, which revalidates once, finds the object in the replacement. A lone index is
    /// still a damaged pair once a listing sees it that way.
    ///
    /// Reverts: drop the index arm of `listing_went_stale`'s `pair_vanished` → the index-gone case
    /// reads the pair unenumerable and the object absent → red; drop the data arm → the data-gone
    /// case quarantines the pair, holds no replacement, and reads the object absent → red.
    #[test]
    fn a_pack_file_deleted_between_a_reloads_listing_and_its_open_is_not_read_as_damage() {
        #[derive(Debug, Clone, Copy)]
        enum Gone {
            Index,
            Data,
        }

        for gone in [Gone::Index, Gone::Data] {
            let temp = fresh_root(&format!("pack-listing-race-{:?}", gone));
            let _scope = StorageRootScope::enter(&temp);
            std::fs::create_dir_all(pack_folder()).unwrap();

            let content =
                b"an object whose pack is replaced while a reload lists the folder".to_vec();
            let hash = blake3::hash(&content).to_hex().to_string();
            assert!(
                !is_in_packs(&hash).unwrap(),
                "sanity: no pack yet, and the empty pack set is cached"
            );

            let (_, artifact) = publish_external_pack(&content);

            let ran = std::rc::Rc::new(std::cell::Cell::new(false));
            let replaced = std::rc::Rc::clone(&ran);
            let (step_hash, step_content) = (hash.clone(), content.clone());
            let (index, data) = (artifact.index_path.clone(), artifact.data_path.clone());
            let _step = between_next_listing_and_opens(move || {
                let filler =
                    b"another object, so the replacement pack has a name of its own".to_vec();
                let mut builder = TransportPackBuilder::new(&pack_folder()).unwrap();
                builder.append_full(&step_hash, step_content.as_slice()).unwrap();
                builder
                    .append_full(blake3::hash(&filler).to_hex().as_ref(), filler.as_slice())
                    .unwrap();
                builder.finish().unwrap();
                let removed = match gone {
                    Gone::Index => &index,
                    Gone::Data => &data,
                };
                crate::util::file_utils::remove_file(removed).unwrap();
                replaced.set(true);
            });

            let present = crate::util::file_utils::does_object_exist(&hash);
            assert!(
                ran.get(),
                "{:?}: the replacement ran between the reload's listing and its opens",
                gone
            );
            assert_eq!(
                present,
                Ok(true),
                "{:?}: the object the replacement holds must read present",
                gone
            );

            if let Gone::Data = gone {
                assert_eq!(
                    cached_pack_set().quarantined.len(),
                    1,
                    "a lone index the second listing saw stays a damaged pair"
                );
            }

            drop(_step);
            crate::util::file_utils::remove_dir_all(&temp).ok();
        }
    }

    /// Ingress (vi, vii) stores through a signature batch: it publishes a table each time a
    /// table's worth has gathered and the rest when it finishes, and writes no sidecar.
    ///
    /// Revert: publish only in `finish` → no table before it → red.
    #[test]
    fn a_signature_batch_publishes_a_table_at_each_bound() {
        let (temp, _scope) = enter_signature_root("sig-batch-bound");

        let mut batch = sign_utils::SignatureBatch::with_bound(sign_utils::OnConflict::Refuse, 3);
        for n in 0..7 {
            batch.add(fake_parcel("", n), fake_signature(n as u8)).unwrap();
        }
        assert_eq!(
            signature_tables().len(),
            2,
            "each full table is published as it fills, before the finish"
        );
        assert_eq!(
            sign_utils::load_raw_parcel_signature(&fake_parcel("", 6)).unwrap(),
            None,
            "the remainder waits for the finish"
        );
        let counts = batch.finish().unwrap();

        assert_eq!(counts, sign_utils::StoredSignatures { stored: 7, skipped: 0 });
        let mut sizes: Vec<usize> =
            signature_tables().into_iter().map(|(_, count)| count).collect();
        sizes.sort();
        assert_eq!(sizes, vec![1, 3, 3], "a table at each bound, then the rest");
        assert!(loose_sidecars().is_empty(), "ingress writes no sidecar");
        for n in 0..7 {
            assert_eq!(
                sign_utils::load_raw_parcel_signature(&fake_parcel("", n)).unwrap(),
                Some(fake_signature(n as u8))
            );
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A refusing batch (a fetch's) skips a signature the parcel already carries, and refuses one
    /// that differs from it, loose or tabled, storing nothing of the batch.
    ///
    /// Revert: look for the existing signature in the tables only → the loose conflict is tabled
    /// beside it → red; skip a conflict instead of refusing → the batch succeeds → red.
    #[test]
    fn a_refusing_signature_batch_stores_nothing_when_one_conflicts_in_either_layer() {
        let (temp, _scope) = enter_signature_root("sig-batch-refuse");
        let (loose, tabled, fresh) = (fake_parcel("", 0), fake_parcel("", 1), fake_parcel("", 2));
        sign_utils::store_raw_parcel_signature(&loose, &fake_signature(1)).unwrap();

        let mut batch = sign_utils::SignatureBatch::new(sign_utils::OnConflict::Refuse);
        batch.add(tabled.clone(), fake_signature(2)).unwrap();
        batch.add(loose.clone(), fake_signature(1)).unwrap();
        assert_eq!(
            batch.finish().unwrap(),
            sign_utils::StoredSignatures { stored: 1, skipped: 1 },
            "the signature the parcel already carries is skipped"
        );
        assert_eq!(signature_tables().len(), 1, "sanity: one parcel tabled");

        for (conflicting, layer) in [(&loose, "loose"), (&tabled, "tabled")] {
            let mut batch = sign_utils::SignatureBatch::new(sign_utils::OnConflict::Refuse);
            batch.add(fresh.clone(), fake_signature(3)).unwrap();
            batch.add(conflicting.clone(), fake_signature(9)).unwrap();
            let refused =
                batch.finish().expect_err(&format!("a {} conflict refuses the batch", layer));
            assert!(refused.contains("signatures are immutable"), "{}", refused);
            assert_eq!(
                sign_utils::load_raw_parcel_signature(&fresh).unwrap(),
                None,
                "{}: nothing of a refused batch is stored",
                layer
            );
            assert_eq!(signature_tables().len(), 1, "{}: no table is written", layer);
        }
        assert_eq!(loose_sidecars(), vec![loose.clone()], "the batch wrote no sidecar");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (iii) A signature is immutable across both layers: once tabled, a different one is refused
    /// and the same one is a no-op that writes no sidecar.
    ///
    /// Revert: make `store_signature_once` check the loose layer only → the different signature
    /// lands as a sidecar → red.
    #[test]
    fn a_tabled_signature_refuses_a_different_one_and_ignores_the_same() {
        let (temp, _scope) = enter_signature_root("sig-immutable");

        let hash = fake_parcel("", 1);
        sign_utils::store_raw_parcel_signature(&hash, &fake_signature(1)).unwrap();
        compact_signatures(signature_table::MAX_TABLE_ENTRIES);
        assert!(!sidecar_path(&hash).exists(), "sanity: the signature is tabled");

        let refused =
            sign_utils::store_raw_parcel_signature(&hash, &fake_signature(2)).unwrap_err();
        assert!(refused.contains("signatures are immutable"), "{}", refused);
        let signer =
            sign_utils::ParcelSignature { key_id: "test-key".to_string(), signature: vec![3; 64] };
        let refused = sign_utils::store_parcel_signature(&hash, &signer).unwrap_err();
        assert!(refused.contains("signatures are immutable"), "{}", refused);

        sign_utils::store_raw_parcel_signature(&hash, &fake_signature(1)).unwrap();
        assert!(!sidecar_path(&hash).exists(), "storing the tabled signature again writes nothing");
        assert_eq!(sign_utils::load_raw_parcel_signature(&hash).unwrap(), Some(fake_signature(1)));

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (iv) A sidecar that differs from its parcel's tabled signature stays loose and is named, the
    /// tabled one keeps answering, and every other sidecar is swept.
    ///
    /// Reverts: let the sidecar replace the tabled entry → the read returns it → red; return an
    /// error on the conflict → the compact fails → red.
    #[test]
    fn a_conflicting_sidecar_stays_loose_and_named_while_the_rest_are_swept() {
        let (temp, _scope) = enter_signature_root("sig-conflict");

        let tabled = fake_parcel("", 1);
        sign_utils::store_raw_parcel_signature(&tabled, &fake_signature(1)).unwrap();
        compact_signatures(signature_table::MAX_TABLE_ENTRIES);
        std::fs::write(sidecar_path(&tabled), fake_signature(9)).unwrap();

        let others: Vec<String> = (2..5).map(|n| fake_parcel("", n)).collect();
        for (n, hash) in others.iter().enumerate() {
            sign_utils::store_raw_parcel_signature(hash, &fake_signature(n as u8 + 2)).unwrap();
        }

        let stats = compact_signatures(signature_table::MAX_TABLE_ENTRIES);

        assert_eq!(stats.signature_conflicts.len(), 1, "{:?}", stats.signature_conflicts);
        assert_eq!(stats.signature_conflicts[0].parcel, tabled);
        assert!(
            stats.signature_conflicts[0].reason.contains("differs"),
            "{:?}",
            stats.signature_conflicts
        );
        assert_eq!(
            loose_sidecars(),
            vec![tabled.clone()],
            "only the conflicting sidecar stays loose"
        );
        assert_eq!(
            sign_utils::load_raw_parcel_signature(&tabled).unwrap(),
            Some(fake_signature(1)),
            "the tabled signature stands"
        );
        for (n, hash) in others.iter().enumerate() {
            assert_eq!(
                sign_utils::load_raw_parcel_signature(hash).unwrap(),
                Some(fake_signature(n as u8 + 2))
            );
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// Flip one byte of a signature table at `offset` (negative: from the end).
    fn flip_table_byte(path: &Path, offset: isize) {
        let mut bytes = std::fs::read(path).unwrap();
        let at = if offset < 0 { bytes.len() - offset.unsigned_abs() } else { offset as usize };
        bytes[at] ^= 0x01;
        std::fs::write(path, bytes).unwrap();
    }

    /// (x) A corrupt table, a damaged record or a damaged entry, makes a lookup it might answer
    /// fail naming the table, never read as unsigned, and a Repack refuses naming it. Moved aside,
    /// lookups answer again and its parcels read as unsigned. A table of another version fails
    /// with its own advice, not the move-aside one; a version field rot changed under this
    /// version's checksum is corrupt, with the move-aside advice.
    ///
    /// Reverts: treat a corrupt table as missing (quarantine and ignore, as for a pack index) →
    /// the lookup returns `None` → red; give the move-aside advice for a foreign version → red;
    /// classify the version before the checksum → the rotted field reads as foreign → red.
    #[test]
    fn a_corrupt_table_fails_the_lookup_and_a_foreign_one_names_its_own_advice() {
        // The record of a one-entry table starts after the 24-byte header and 256 fanout entries.
        let record = (24 + 256 * 8) as isize;
        let cases: [(&str, isize); 2] = [("record", record), ("entry", -1)];

        for (what, offset) in cases {
            let (temp, _scope) = enter_signature_root(&format!("sig-corrupt-{}", what));

            let hash = fake_parcel("", 1);
            sign_utils::store_raw_parcel_signature(&hash, &fake_signature(1)).unwrap();
            compact_signatures(signature_table::MAX_TABLE_ENTRIES);
            let (table, _) = signature_tables().remove(0);
            let name = table.file_name().unwrap().to_string_lossy().to_string();
            flip_table_byte(&table, offset);
            invalidate_cache();

            let error = sign_utils::load_raw_parcel_signature(&hash)
                .expect_err(&format!("{}: a corrupt table must not read as unsigned", what));
            assert!(
                error.contains(&name) && error.contains("Move it out of the pack folder"),
                "{}: {}",
                what,
                error
            );

            let refused = compact_bounded(
                true,
                false,
                false,
                &Progress::NONE,
                signature_table::MAX_TABLE_ENTRIES,
            )
            .expect_err(&format!("{}: a Repack must refuse", what));
            assert!(refused.contains(&name), "{}: {}", what, refused);

            let aside = temp.join(&name);
            file_utils::rename(&table, &aside).unwrap();
            assert_eq!(
                sign_utils::load_raw_parcel_signature(&hash).unwrap(),
                None,
                "{}: moved aside, its parcels read as unsigned",
                what
            );

            crate::util::file_utils::remove_dir_all(&temp).ok();
        }

        // Another build writes its own version under its own checksum; rot changes the field alone.
        for (what, rewrite_checksum) in [("foreign", true), ("rotted", false)] {
            let (temp, _scope) = enter_signature_root(&format!("sig-version-{}", what));
            let hash = fake_parcel("", 1);
            sign_utils::store_raw_parcel_signature(&hash, &fake_signature(1)).unwrap();
            compact_signatures(signature_table::MAX_TABLE_ENTRIES);
            let (table, _) = signature_tables().remove(0);
            let mut bytes = std::fs::read(&table).unwrap();
            bytes[8..12].copy_from_slice(&2u32.to_le_bytes());
            if rewrite_checksum {
                let mut crc = crc32fast::Hasher::new();
                crc.update(&bytes[..20]);
                crc.update(&bytes[24..24 + 256 * 8]);
                let crc = crc.finalize();
                bytes[20..24].copy_from_slice(&crc.to_le_bytes());
            }
            std::fs::write(&table, bytes).unwrap();
            invalidate_cache();

            let error = sign_utils::load_raw_parcel_signature(&hash)
                .expect_err(&format!("{}: the table must not read as unsigned", what));
            if rewrite_checksum {
                assert!(error.contains("Use a build that reads it"), "{}: {}", what, error);
                assert!(!error.contains("Move it out"), "{}: {}", what, error);
            } else {
                assert!(error.contains("Move it out of the pack folder"), "{}: {}", what, error);
                assert!(!error.contains("Use a build"), "{}: {}", what, error);
            }

            crate::util::file_utils::remove_dir_all(&temp).ok();
        }
    }

    /// (xi) With the bound at 3, seven signatures make tables of 3, 3 and 1. A second compact that
    /// finds only leftover copies of tabled signatures lands the partial table on its own name:
    /// it must keep it, and never write it over itself.
    ///
    /// Reverts: drop the just-published-name guard in `sweep_signatures` → the second compact
    /// deletes the table it landed on → the signature reads as unsigned → red; rewrite a table
    /// whose name already stands → a table is written → red.
    #[test]
    fn tables_split_at_the_bound_and_an_unchanged_rewrite_keeps_its_table() {
        let (temp, _scope) = enter_signature_root("sig-bound");

        let signed: Vec<(String, Vec<u8>)> =
            (0..7).map(|n| (fake_parcel("", n), fake_signature(n as u8))).collect();
        for (hash, bytes) in &signed {
            sign_utils::store_raw_parcel_signature(hash, bytes).unwrap();
        }
        compact_signatures(3);

        let mut counts: Vec<usize> =
            signature_tables().into_iter().map(|(_, count)| count).collect();
        counts.sort();
        assert_eq!(counts, vec![1, 3, 3]);
        let before: Vec<PathBuf> = signature_tables().into_iter().map(|(path, _)| path).collect();

        // Leftover copies, as a compaction killed between its publish and its deletes leaves.
        for (hash, bytes) in &signed {
            std::fs::write(sidecar_path(hash), bytes).unwrap();
        }
        let stats = compact_signatures(3);

        assert_eq!(
            (stats.signatures_moved, stats.signature_leftovers_removed),
            (0, 7),
            "every sidecar is a leftover copy of a tabled signature"
        );
        assert_eq!(
            stats.signature_tables_written, 0,
            "a table whose name already stands is never rewritten"
        );
        assert!(loose_sidecars().is_empty());
        assert_eq!(
            signature_tables().into_iter().map(|(path, _)| path).collect::<Vec<_>>(),
            before,
            "an unchanged rewrite must leave the tables in place"
        );
        for (hash, bytes) in &signed {
            assert_eq!(
                sign_utils::load_raw_parcel_signature(hash).unwrap().as_ref(),
                Some(bytes),
                "{}",
                hash
            );
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (xiv) Full tables never trigger maintenance, however many there are: there is nothing to
    /// merge them into.
    ///
    /// Revert: count every table in `count_partial_signature_tables` → two full tables exceed the
    /// threshold of 1 → red.
    #[test]
    fn full_signature_tables_never_trigger_maintenance() {
        let (temp, _scope) = enter_signature_root("sig-full-trigger");
        crate::util::config_utils::set_value(
            crate::util::config_utils::KEY_MAINTENANCE_SIGNATURE_TABLES,
            "1",
            crate::enums::config_scope::ConfigScope::Warehouse,
        )
        .unwrap();

        for n in 0..6 {
            sign_utils::store_raw_parcel_signature(&fake_parcel("", n), &fake_signature(n as u8))
                .unwrap();
        }
        compact_signatures(3);
        assert_eq!(
            signature_tables().into_iter().map(|(_, count)| count).collect::<Vec<_>>(),
            vec![3, 3]
        );

        assert!(
            matches!(auto_compaction_action_bounded(3).unwrap(), AutoCompaction::None),
            "full tables must not trigger maintenance"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (ix) A store whose only growth is signature sidecars is due for an incremental compaction:
    /// a signed warehouse otherwise accumulates one small file per parcel with nothing to sweep it.
    ///
    /// Revert: skip `.sig` names in `estimate_loose_count` → the sampled folder counts as empty →
    /// red.
    #[test]
    fn sidecars_alone_make_an_incremental_compaction_due() {
        let (temp, _scope) = enter_signature_root("sig-only-trigger");
        crate::util::config_utils::set_value(
            crate::util::config_utils::KEY_MAINTENANCE_LOOSE,
            "1",
            crate::enums::config_scope::ConfigScope::Warehouse,
        )
        .unwrap();

        assert!(
            matches!(
                auto_compaction_action_bounded(signature_table::MAX_TABLE_ENTRIES).unwrap(),
                AutoCompaction::None
            ),
            "sanity: an empty store is not due"
        );
        for n in 0..2 {
            sign_utils::store_raw_parcel_signature(
                &fake_parcel(AUTO_SAMPLE_FOLDER, n),
                &fake_signature(n as u8),
            )
            .unwrap();
        }
        assert!(
            matches!(
                auto_compaction_action_bounded(signature_table::MAX_TABLE_ENTRIES).unwrap(),
                AutoCompaction::Incremental
            ),
            "pending sidecars alone must make a compaction due"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A single partial table never makes maintenance due, even at a threshold of 0: a merge
    /// would leave it as it is, so the trigger would fire on every command.
    ///
    /// Revert: compare against the bare threshold in `signature_tables_due` → one partial table
    /// exceeds 0 → red.
    #[test]
    fn one_partial_table_never_triggers_maintenance() {
        let (temp, _scope) = enter_signature_root("sig-one-partial");
        crate::util::config_utils::set_value(
            crate::util::config_utils::KEY_MAINTENANCE_SIGNATURE_TABLES,
            "0",
            crate::enums::config_scope::ConfigScope::Warehouse,
        )
        .unwrap();

        sign_utils::store_raw_parcel_signature(&fake_parcel("", 0), &fake_signature(0)).unwrap();
        compact_signatures(signature_table::MAX_TABLE_ENTRIES);
        assert_eq!(signature_tables().len(), 1, "sanity: one partial table");

        assert!(
            matches!(
                auto_compaction_action_bounded(signature_table::MAX_TABLE_ENTRIES).unwrap(),
                AutoCompaction::None
            ),
            "one partial table must not trigger maintenance"
        );
        assert!(!store_status().unwrap().incremental_due, "nor may the census report it due");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (xvi) A conflicting sidecar in the sampled folder does not trigger maintenance, since no
    /// compaction can discharge it. Once pending sidecars grow past the threshold, one compaction
    /// sweeps all but the conflict, and maintenance is then no longer due.
    ///
    /// Reverts: count every sidecar in `estimate_loose_count` → the conflict alone triggers →
    /// red; refuse the whole sweep on a conflict → the compaction fails → red.
    #[test]
    fn a_conflicting_sidecar_never_keeps_maintenance_due() {
        let (temp, _scope) = enter_signature_root("sig-conflict-trigger");
        crate::util::config_utils::set_value(
            crate::util::config_utils::KEY_MAINTENANCE_LOOSE,
            "1",
            crate::enums::config_scope::ConfigScope::Warehouse,
        )
        .unwrap();

        let conflicting = fake_parcel(AUTO_SAMPLE_FOLDER, 0);
        sign_utils::store_raw_parcel_signature(&conflicting, &fake_signature(1)).unwrap();
        compact_signatures(signature_table::MAX_TABLE_ENTRIES);
        std::fs::write(sidecar_path(&conflicting), fake_signature(2)).unwrap();

        assert!(
            matches!(
                auto_compaction_action_bounded(signature_table::MAX_TABLE_ENTRIES).unwrap(),
                AutoCompaction::None
            ),
            "a conflicting sidecar alone must not trigger maintenance"
        );

        for n in 1..4 {
            sign_utils::store_raw_parcel_signature(
                &fake_parcel(AUTO_SAMPLE_FOLDER, n),
                &fake_signature(n as u8 + 2),
            )
            .unwrap();
        }
        assert!(
            matches!(
                auto_compaction_action_bounded(signature_table::MAX_TABLE_ENTRIES).unwrap(),
                AutoCompaction::Incremental
            ),
            "sanity: pending sidecars past the threshold trigger maintenance"
        );

        let stats = compact_signatures(signature_table::MAX_TABLE_ENTRIES);
        assert_eq!(stats.signatures_moved, 3);
        assert_eq!(loose_sidecars(), vec![conflicting.clone()]);
        assert!(
            matches!(
                auto_compaction_action_bounded(signature_table::MAX_TABLE_ENTRIES).unwrap(),
                AutoCompaction::None
            ),
            "after the sweep, the conflict alone must not keep maintenance due"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (v) A Repack keeps a tabled signature exactly while its parcel is still present once the
    /// Repack is done: live, loose, or in a damaged pack it skips. It drops the signature of a
    /// parcel it drops.
    ///
    /// Reverts: carry every entry over → the dropped parcel's signature survives → red; keep an
    /// entry only when its parcel is found in a sound pack, as membership in the live set would →
    /// the loose and the damaged-pack parcels lose theirs → red.
    #[test]
    fn a_repack_keeps_a_signature_while_its_parcel_is_present_and_drops_it_with_the_parcel() {
        let (temp, _scope) = salvage_root("sig-repack-presence");
        std::fs::create_dir_all(pack_folder()).unwrap();

        let mut live_blob = salvage_blob(b"live content");
        live_blob.store().unwrap();
        let mut live_tree = salvage_tree(&[(
            "live.txt",
            &live_blob.hash,
            crate::enums::dir_entry_type::DirEntryType::Normal,
        )]);
        live_tree.store().unwrap();
        commit_salvage_tree(&live_tree.hash);
        let live = pallet_utils::get_pallet_head("main").unwrap().unwrap();

        let dropped_content = b"packed garbage a repack drops".to_vec();
        let dropped = blake3::hash(&dropped_content).to_hex().to_string();
        store_loose(&dropped, &dropped_content);
        let loose_content = b"garbage that stays loose".to_vec();
        let loose = blake3::hash(&loose_content).to_hex().to_string();
        store_loose(&loose, &loose_content);
        let damaged_batch = numbered_objects("signed in a damaged pack", 200);
        let damaged = damaged_batch[0].2.clone();

        let signed = [(&live, 1u8), (&dropped, 2), (&loose, 3), (&damaged, 4)];
        for (hash, seed) in signed {
            sign_utils::store_raw_parcel_signature(hash, &fake_signature(seed)).unwrap();
        }
        compact(false, false, false, &Progress::NONE).unwrap();
        assert!(loose_sidecars().is_empty(), "sanity: every signature is tabled");

        store_loose(&loose, &loose_content);
        let mut builder = TransportPackBuilder::new(&pack_folder()).unwrap();
        for (content, _, hex) in &damaged_batch {
            builder.append_full(hex, content).unwrap();
        }
        let damaged_pair = builder.finish().unwrap().remove(0);
        corrupt_record_of(&damaged_pair.index_path, &damaged_batch[0].1);
        invalidate_cache();

        let stats = compact(true, false, false, &Progress::NONE).unwrap();

        assert_eq!(
            stats.damaged_packs_skipped.len(),
            1,
            "sanity: the damaged pack is skipped, not salvaged"
        );
        assert_eq!(stats.signatures_dropped, 1, "{:?}", stats);
        assert_eq!(
            sign_utils::load_raw_parcel_signature(&dropped).unwrap(),
            None,
            "the dropped parcel's signature goes with it"
        );
        for (hash, seed) in [(&live, 1u8), (&loose, 3), (&damaged, 4)] {
            assert_eq!(
                sign_utils::load_raw_parcel_signature(hash).unwrap(),
                Some(fake_signature(seed)),
                "a present parcel keeps its signature: {}",
                hash
            );
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A skipping batch (a bundle import's) skips any copy for a parcel that is already signed,
    /// malformed or not, and refuses a malformed signature only when it would store it.
    ///
    /// Revert: parse every signature before looking for the parcel's own → the malformed copy of
    /// a signed parcel fails the batch → red.
    #[test]
    fn a_skipping_signature_batch_skips_a_malformed_copy_of_a_signed_parcel() {
        let (temp, _scope) = enter_signature_root("sig-batch-malformed");
        let (signed, fresh) = (fake_parcel("", 0), fake_parcel("", 1));
        sign_utils::store_raw_parcel_signature(&signed, &fake_signature(1)).unwrap();

        let mut batch = sign_utils::SignatureBatch::new(sign_utils::OnConflict::Skip);
        batch.add(signed.clone(), b"not a signature".to_vec()).unwrap();
        batch.add(fresh.clone(), fake_signature(2)).unwrap();
        assert_eq!(batch.finish().unwrap(), sign_utils::StoredSignatures { stored: 1, skipped: 1 });
        assert_eq!(
            sign_utils::load_raw_parcel_signature(&signed).unwrap(),
            Some(fake_signature(1))
        );

        let mut batch = sign_utils::SignatureBatch::new(sign_utils::OnConflict::Skip);
        batch.add(fake_parcel("", 2), b"not a signature".to_vec()).unwrap();
        assert!(batch.finish().is_err(), "a malformed signature it would store is refused");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// The presence probes a Repack makes return the same answers, each for its own parcel,
    /// whether they run serially or fan out.
    ///
    /// Revert: reverse the fanned-out results before pairing them with their parcels → red.
    #[test]
    fn presence_probes_agree_serial_and_fanned_out() {
        let (temp, _scope) = salvage_root("sig-presence-arms");
        std::fs::create_dir_all(pack_folder()).unwrap();

        let packed = numbered_objects("packed parcel", 40);
        let mut builder = TransportPackBuilder::new(&pack_folder()).unwrap();
        for (content, _, hex) in &packed {
            builder.append_full(hex, content).unwrap();
        }
        builder.finish().unwrap();
        let loose = numbered_objects("loose parcel", 40);
        for (content, _, hex) in &loose {
            store_loose(hex, content);
        }
        invalidate_cache();

        let mut expected = Vec::new();
        expected.extend(packed.iter().map(|(_, hash, _)| (*hash, Presence::Packed)));
        expected.extend(loose.iter().map(|(_, hash, _)| (*hash, Presence::Loose)));
        expected.extend(
            (0..40).map(|n| (hash_to_bytes(&fake_parcel("", n)).unwrap(), Presence::Absent)),
        );
        let hashes: Vec<[u8; HASH_LEN]> = expected.iter().map(|(hash, _)| *hash).collect();
        let expected: HashMap<[u8; HASH_LEN], Presence> = expected.into_iter().collect();

        assert_eq!(parcel_presences_from(hashes.clone(), usize::MAX).unwrap(), expected, "serial");
        assert_eq!(parcel_presences_from(hashes, 0).unwrap(), expected, "fanned out");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// (xii) A Repack that drops no signature rewrites every table onto its own name and must
    /// keep it.
    ///
    /// Revert: drop the just-published-name guard in `sweep_signatures` → the Repack deletes the
    /// table it wrote → the signature reads as unsigned → red.
    #[test]
    fn a_repack_that_drops_nothing_keeps_every_table() {
        let (temp, _scope) = salvage_root("sig-repack-keeps");
        std::fs::create_dir_all(pack_folder()).unwrap();

        let mut blob = salvage_blob(b"live and signed");
        blob.store().unwrap();
        let mut tree = salvage_tree(&[(
            "live.txt",
            &blob.hash,
            crate::enums::dir_entry_type::DirEntryType::Normal,
        )]);
        tree.store().unwrap();
        commit_salvage_tree(&tree.hash);
        let live = pallet_utils::get_pallet_head("main").unwrap().unwrap();
        sign_utils::store_raw_parcel_signature(&live, &fake_signature(1)).unwrap();
        compact(false, false, false, &Progress::NONE).unwrap();
        let before: Vec<PathBuf> = signature_tables().into_iter().map(|(path, _)| path).collect();
        assert_eq!(before.len(), 1, "sanity: one table");

        let stats = compact(true, false, false, &Progress::NONE).unwrap();

        assert_eq!(stats.signatures_dropped, 0);
        assert_eq!(
            signature_tables().into_iter().map(|(path, _)| path).collect::<Vec<_>>(),
            before,
            "a Repack that drops nothing must leave the table in place"
        );
        assert_eq!(sign_utils::load_raw_parcel_signature(&live).unwrap(), Some(fake_signature(1)));

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    // ---- One record set, one transport pack: second spellings are refused ----

    /// A transport pack laid out by hand, so a test can spell a record or the index differently
    /// from the builder. `bits` overrides the index's fanout width.
    fn hand_laid_pack(
        records: &[(&str, Vec<u8>)],
        bits: Option<u32>,
    ) -> (Vec<u8>, Vec<(u64, u64)>) {
        let mut data = PACK_DATA_MAGIC.to_vec();
        data.extend_from_slice(&PACK_FORMAT_VERSION.to_le_bytes());
        let mut index_records = Vec::new();
        for (hash, record) in records {
            index_records.push((
                hash_to_bytes(hash).unwrap(),
                data.len() as u64,
                record.len() as u64,
            ));
            data.extend_from_slice(record);
        }
        index_records.sort();
        let index = match bits {
            Some(bits) => index_format::build_with_bits(&index_records, bits),
            None => index_format::build(&index_records),
        };
        let sections = vec![(data.len() as u64, index.len() as u64)];
        data.extend(index);
        (data, sections)
    }

    /// Import a hand-laid pack into a fresh warehouse: the verdict, and how many pack data and index
    /// files the import left published.
    fn import_hand_laid(
        name: &str,
        records: &[(&str, Vec<u8>)],
        bits: Option<u32>,
    ) -> (Result<usize, String>, usize) {
        let (bytes, sections) = hand_laid_pack(records, bits);
        let (result, published, _) = import_raw_sections(name, bytes, &sections);
        (result, published)
    }

    /// Import `bytes` as `sections` into a fresh warehouse: the verdict, how many pack data and
    /// index files the import left published, and the packed hashes the store then holds.
    fn import_raw_sections(
        name: &str,
        bytes: Vec<u8>,
        sections: &[(u64, u64)],
    ) -> (Result<usize, String>, usize, Vec<String>) {
        let temp = std::env::temp_dir().join(format!(
            "forklift-hand-laid-{}-{}",
            name,
            std::process::id()
        ));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let input_len = bytes.len();
        let (result, peak) = crate::util::peak_alloc::measure(|| {
            import_transport_packs(&mut std::io::Cursor::new(&bytes[..]), sections, |_, _| Ok(()))
                .map(|(stats, ())| stats.stored_objects)
        });
        // Measured at about 132 KiB on these inputs: a section is decoded as it is read, never sized
        // from a length or count it declares. zstd's own allocations are C-side and not counted;
        // its window is bounded by the decoders' window limit, tested on its own.
        crate::util::peak_alloc::assert_within(
            "import_transport_packs",
            name,
            input_len,
            peak,
            16,
            512 * 1024,
        );
        let published = std::fs::read_dir(temp.join(".forklift").join("objects").join("pack"))
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|entry| {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        !name.starts_with('.') && name != FILE_NAME_DENSIFY_MARKER
                    })
                    .count()
            })
            .unwrap_or(0);
        let mut held = find_hashes_with_prefix("").unwrap_or_default();
        held.sort();
        crate::util::file_utils::remove_dir_all(&temp).ok();
        (result, published, held)
    }

    fn assert_refused_unpublished(verdict: (Result<usize, String>, usize), expected: &str) {
        let (result, published) = verdict;
        let message = result.expect_err("a second spelling must be refused");
        assert!(message.contains(expected), "unexpected refusal: {}", message);
        assert_eq!(published, 0, "a refused pack must not be published");
    }

    /// A skippable zstd frame: magic 0x184D2A50, a length, and that many bytes no decoder reads.
    fn skippable_frame() -> Vec<u8> {
        let mut frame = 0x184D_2A50u32.to_le_bytes().to_vec();
        frame.extend(4u32.to_le_bytes());
        frame.extend(b"junk");
        frame
    }

    struct FullFixture {
        hash: String,
        content: Vec<u8>,
        frame: Vec<u8>,
    }

    fn full_fixture() -> FullFixture {
        let content = crate::util::object_utils::blob_bytes(
            b"one record, one spelling; one record, one spelling",
        );
        let hash = blake3::hash(&content).to_hex().to_string();
        let frame = zstd::encode_all(&content[..], 3).unwrap();
        FullFixture { hash, content, frame }
    }

    fn framed_full_record(frame: &[u8], tail: &[u8]) -> Vec<u8> {
        let mut record = vec![RECORD_FULL];
        record.extend(frame);
        record.extend(tail);
        record
    }

    #[test]
    fn a_full_record_is_its_object_in_exactly_one_zstd_frame() {
        let fixture = full_fixture();
        let plain = import_hand_laid(
            "full-plain",
            &[(&fixture.hash, framed_full_record(&fixture.frame, b""))],
            None,
        );
        assert_eq!(plain, (Ok(1), 2), "the writer's spelling imports and publishes data and index");

        let refusal = "is not exactly one zstd frame";
        for (name, tail) in
            [("skippable", skippable_frame()), ("garbage", b"\x01\x02".to_vec()), ("zero", vec![0])]
        {
            assert_refused_unpublished(
                import_hand_laid(
                    name,
                    &[(&fixture.hash, framed_full_record(&fixture.frame, &tail))],
                    None,
                ),
                refusal,
            );
        }

        let (first, second) = fixture.content.split_at(10);
        let mut two_frames = zstd::encode_all(first, 3).unwrap();
        two_frames.extend(zstd::encode_all(second, 3).unwrap());
        assert_refused_unpublished(
            import_hand_laid(
                "two-frames",
                &[(&fixture.hash, framed_full_record(&two_frames, b""))],
                None,
            ),
            refusal,
        );

        let mut led_by_skippable = skippable_frame();
        led_by_skippable.extend(&fixture.frame);
        assert_refused_unpublished(
            import_hand_laid(
                "led",
                &[(&fixture.hash, framed_full_record(&led_by_skippable, b""))],
                None,
            ),
            refusal,
        );
    }

    #[test]
    fn a_delta_record_payload_is_exactly_one_zstd_frame() {
        let base = crate::util::object_utils::blob_bytes(&b"base text for the delta ".repeat(40));
        let base_hash = blake3::hash(&base).to_hex().to_string();
        let mut target_raw = b"base text for the delta ".repeat(40);
        target_raw.extend(b"plus a tail");
        let target = crate::util::object_utils::blob_bytes(&target_raw);
        let target_hash = blake3::hash(&target).to_hex().to_string();
        let delta = crate::util::delta_utils::compress_delta(&base, &target).unwrap();
        let base_record = framed_full_record(&zstd::encode_all(&base[..], 3).unwrap(), b"");
        let delta_record = |tail: &[u8]| {
            let mut record = vec![RECORD_DELTA];
            record.extend(hash_to_bytes(&base_hash).unwrap());
            record.extend(crate::util::byte_utils::number_to_vlq_bytes(target.len() as u64));
            record.extend(&delta);
            record.extend(tail);
            record
        };
        let pack = |tail: &[u8]| {
            vec![
                (base_hash.as_str(), base_record.clone()),
                (target_hash.as_str(), delta_record(tail)),
            ]
        };

        assert_eq!(import_hand_laid("delta-plain", &pack(b""), None), (Ok(2), 2));
        for (name, tail) in
            [("delta-skippable", skippable_frame()), ("delta-garbage", b"\x01\x02".to_vec())]
        {
            assert_refused_unpublished(
                import_hand_laid(name, &pack(&tail), None),
                "is not exactly one zstd frame",
            );
        }
    }

    #[test]
    fn a_transport_index_carries_the_fanout_width_its_writer_picks() {
        let fixture = full_fixture();
        let records = [(fixture.hash.as_str(), framed_full_record(&fixture.frame, b""))];
        let writer = index_format::fanout_bits_for(1);
        assert_eq!(import_hand_laid("fanout-writer", &records, Some(writer)), (Ok(1), 2));
        for bits in [0, 1, 3].into_iter().filter(|bits| *bits != writer) {
            assert_refused_unpublished(
                import_hand_laid(&format!("fanout-{}", bits), &records, Some(bits)),
                "fanout width its writer would not pick",
            );
        }
    }

    /// A mutated transport pack is either refused, publishing nothing, or imports exactly the
    /// objects the original carries: never a panic, and never a partial or altered set. The pack
    /// holds a full record, a delta against it and a second full record; its data and index are
    /// mutated apart, with the section lengths declared to match or left as they were.
    #[test]
    fn a_mutated_transport_pack_imports_its_objects_exactly_or_nothing() {
        use crate::util::fuzz_bytes::{Rng, mutate};

        let base = crate::util::object_utils::blob_bytes(&b"base text for the delta ".repeat(40));
        let mut target_raw = b"base text for the delta ".repeat(40);
        target_raw.extend(b"plus a tail");
        let target = crate::util::object_utils::blob_bytes(&target_raw);
        let other = crate::util::object_utils::blob_bytes(b"an unrelated third object");
        let [base_hash, target_hash, other_hash] =
            [&base, &target, &other].map(|object| blake3::hash(object).to_hex().to_string());
        let mut delta_record = vec![RECORD_DELTA];
        delta_record.extend(hash_to_bytes(&base_hash).unwrap());
        delta_record.extend(crate::util::byte_utils::number_to_vlq_bytes(target.len() as u64));
        delta_record.extend(crate::util::delta_utils::compress_delta(&base, &target).unwrap());
        let records = [
            (base_hash.as_str(), framed_full_record(&zstd::encode_all(&base[..], 3).unwrap(), b"")),
            (target_hash.as_str(), delta_record),
            (
                other_hash.as_str(),
                framed_full_record(&zstd::encode_all(&other[..], 3).unwrap(), b""),
            ),
        ];
        let (bytes, sections) = hand_laid_pack(&records, None);
        let data_len = sections[0].0 as usize;
        let mut expected = vec![base_hash.clone(), target_hash.clone(), other_hash.clone()];
        expected.sort();

        let (reference, published, held) =
            import_raw_sections("fuzz-reference", bytes.clone(), &sections);
        assert_eq!(
            (reference, published, &held),
            (Ok(3), 2, &expected),
            "the unmutated pack imports"
        );

        let mut rng = Rng::new(0xF04C_0423);
        let mut accepted = 0;
        for case in 0..400 {
            let mut data = bytes[..data_len].to_vec();
            let mut index = bytes[data_len..].to_vec();
            match rng.below(3) {
                0 => mutate(&mut data, &mut rng),
                1 => mutate(&mut index, &mut rng),
                _ => {
                    mutate(&mut data, &mut rng);
                    mutate(&mut index, &mut rng);
                }
            }
            let declared = if rng.below(4) == 0 {
                sections.clone()
            } else {
                vec![(data.len() as u64, index.len() as u64)]
            };
            let mut mutated = data;
            mutated.extend(index);

            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                import_raw_sections(&format!("fuzz-{}", case), mutated.clone(), &declared)
            }));
            let (result, published, held) =
                outcome.unwrap_or_else(|_| panic!("case {} panicked", case));
            match result {
                Ok(_) => {
                    accepted += 1;
                    assert_eq!(
                        held, expected,
                        "case {}: an accepted pack imports exactly its objects",
                        case
                    );
                }
                Err(_) => assert_eq!(
                    (published, held.len()),
                    (0, 0),
                    "case {}: a refused pack publishes nothing",
                    case
                ),
            }
        }
        // Most mutations must be refused; one accepted in every case would mean the check is blind.
        assert!(accepted < 400, "every mutation was accepted");
    }
    // ---- FORK-449: a damaged pack's reads refuse with a code; heal rebuilds its index ----

    /// Write a pack of `records` (hex hash, framed record) under the name its layout derives, as a
    /// writer would. Returns its data and index paths.
    pub(crate) fn write_named_pack(records: &[(String, Vec<u8>)]) -> (PathBuf, PathBuf) {
        let mut data = PACK_DATA_MAGIC.to_vec();
        data.extend_from_slice(&PACK_FORMAT_VERSION.to_le_bytes());
        let mut index_records = Vec::new();
        for (hash, record) in records {
            index_records.push((
                hash_to_bytes(hash).unwrap(),
                data.len() as u64,
                record.len() as u64,
            ));
            data.extend_from_slice(record);
        }
        index_records.sort_by_key(|record| record.0);
        let stem = compute_pack_id(&index_records);
        let folder = pack_folder();
        std::fs::create_dir_all(&folder).unwrap();
        let (data_path, index_path) =
            (folder.join(format!("{}.pack", stem)), folder.join(format!("{}.idx", stem)));
        std::fs::write(&data_path, &data).unwrap();
        std::fs::write(&index_path, build_index_bytes(&index_records)).unwrap();
        invalidate_cache();
        (data_path, index_path)
    }

    /// One blob's bytes and hash, for a pack fixture.
    fn blob449(content: &str) -> (Vec<u8>, String) {
        let bytes = object_utils::blob_bytes(content.as_bytes());
        let hash = object_utils::hash_object_bytes(&bytes);
        (bytes, hash)
    }

    /// A full record's kind is peeked from its first decompressed bytes, without the object read
    /// whole; a delta record has no header of its own, so it is left to the whole read.
    /// Revert: peek nothing (`None` for every record) → red. A delta's body opens with its base
    /// hash, which does not decode, so dropping the record-kind check alone survives.
    #[test]
    fn a_full_records_header_is_peeked_and_a_deltas_is_not() {
        let (_temp, _scope) = salvage_root("fork497-peek");
        let content = vec![7u8; 64 * 1024];
        let base = object_utils::blob_bytes(&content);
        let base_hash = object_utils::hash_object_bytes(&base);
        let mut changed = content.clone();
        changed[0] = 8;
        let target = object_utils::blob_bytes(&changed);
        let target_hash = object_utils::hash_object_bytes(&target);
        write_named_pack(&[
            (base_hash.clone(), full_record(&base)),
            (target_hash.clone(), delta_record(&base_hash, &base, &target)),
        ]);
        invalidate_cache();

        let header = packed_header(&base_hash).expect("a full record's header");
        assert_eq!(header.len(), object_utils::MAX_HEADER_BYTES);
        assert_eq!(
            object_utils::peek_object_type(&header).unwrap(),
            crate::enums::object_type::ObjectType::Blob
        );
        assert_eq!(packed_header(&target_hash), None);
        assert_eq!(
            file_utils::object_type_of(&target_hash).unwrap(),
            Some(crate::enums::object_type::ObjectType::Blob)
        );
    }

    /// The refusal code an ordinary uncached read of `hash` fails with, if it is framed.
    fn read_code(hash: &str) -> (Option<String>, String) {
        let error =
            file_utils::retrieve_object_by_hash_uncached(hash).expect_err("the read must fail");
        (crate::error::deframe(&error).map(|(code, _, _)| code.to_string()), error)
    }

    /// Every file in the pack folder whose name starts with `prefix`.
    fn set_aside_copies(prefix: &str) -> Vec<PathBuf> {
        std::fs::read_dir(pack_folder())
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.file_name().unwrap().to_string_lossy().starts_with(prefix))
            .collect()
    }

    /// A read heal can act on refuses `object_unreadable` naming `forklift heal`: a hash a
    /// quarantined pair names, one in a corrupt bucket, and an absent hash, whose message also
    /// names an unparseable index and a data file with no index that might hold it. Mutation:
    /// classify either Unverifiable shape as `Other`, or leave the absent arm unframed → red.
    #[test]
    fn a_read_heal_can_act_on_refuses_object_unreadable() {
        let (temp, _scope) = salvage_root("fork449-read-codes");

        let (quarantined, q_hash) = blob449("named by a quarantined pair");
        let (data, _) = write_named_pack(&[(q_hash.clone(), full_record(&quarantined))]);
        file_utils::remove_file(&data).unwrap();
        invalidate_cache();
        let (code, error) = read_code(&q_hash);
        assert_eq!(code.as_deref(), Some("object_unreadable"), "{}", error);
        assert!(
            crate::error::deframe(&error).is_some_and(|(_, _, step)| step == "forklift heal"),
            "{}",
            error
        );

        let (bucketed, b_hash) = blob449("in a corrupt bucket");
        let (_, index) = write_named_pack(&[(b_hash.clone(), full_record(&bucketed))]);
        corrupt_salvage_bucket(&index, &b_hash);
        let (code, error) = read_code(&b_hash);
        assert_eq!(code.as_deref(), Some("object_unreadable"), "{}", error);
        // A corrupt bucket rules out no hash it covers, so the rest runs without it.
        crate::util::file_utils::remove_dir_all(pack_folder()).unwrap();
        invalidate_cache();

        let never = "7".repeat(64);
        let (code, error) = read_code(&never);
        assert_eq!(code.as_deref(), Some("object_unreadable"), "{}", error);
        assert!(
            !error.contains("cannot use"),
            "nothing unindexed is named while the folder holds none: {}",
            error
        );

        let (unparsed, u_hash) = blob449("behind an unparseable index");
        let (_, index) = write_named_pack(&[(u_hash.clone(), full_record(&unparsed))]);
        std::fs::write(&index, b"not an index").unwrap();
        let (orphaned, o_hash) = blob449("in a data file with no index");
        let (orphan, orphan_index) = write_named_pack(&[(o_hash.clone(), full_record(&orphaned))]);
        file_utils::remove_file(&orphan_index).unwrap();
        invalidate_cache();
        let (code, error) = read_code(&u_hash);
        assert_eq!(code.as_deref(), Some("object_unreadable"), "{}", error);
        let name = |path: &Path| path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(error.contains(&name(&index)) && error.contains(&name(&orphan)), "{}", error);
        assert!(
            matches!(
                file_utils::read_object_classified(&u_hash).unwrap(),
                file_utils::StoreReadOutcome::Absent
            ),
            "the verdict stays Absent (I4)"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A hash the caller was handed reads as plain absence when nothing accounts for it: uncoded,
    /// naming no step, while the same hash read as history's keeps `object_unreadable`. Anything
    /// left undecided keeps the frame: a data file with no index, an unreadable record of applied
    /// redactions or of unavailable content, whose reason is told without its own next step.
    /// Mutations: read named as history, drop the holders or the records test, keep the records'
    /// steps → red.
    #[test]
    fn a_named_read_of_an_absent_hash_says_only_that() {
        let (temp, _scope) = salvage_root("fork490-named-absent");

        let never = "7".repeat(64);
        let error = file_utils::retrieve_named_object_by_hash(&never).expect_err("absent");
        assert_eq!(error, format!("Object {} is not in this store.", never));
        assert!(crate::error::deframe(&error).is_none(), "{}", error);
        assert_eq!(read_code(&never).0.as_deref(), Some("object_unreadable"));

        let (orphaned, o_hash) = blob449("in a data file with no index");
        let (_, orphan_index) = write_named_pack(&[(o_hash.clone(), full_record(&orphaned))]);
        file_utils::remove_file(&orphan_index).unwrap();
        invalidate_cache();
        let error = file_utils::retrieve_named_object_by_hash(&o_hash).expect_err("unindexed");
        assert_eq!(
            crate::error::deframe(&error).map(|(code, _, _)| code),
            Some("object_unreadable"),
            "{}",
            error
        );
        crate::util::file_utils::remove_dir_all(pack_folder()).unwrap();
        invalidate_cache();

        // A record of why content is gone that cannot be read: one a newer version wrote, then a
        // damaged one.
        let digested = crate::util::record_utils::with_digest;
        for (name, bytes, undecided) in [
            (
                "redactions-applied",
                digested(b"/forklift-redactions-applied 99\n".to_vec()),
                "Whether a redaction removed it",
            ),
            ("redactions-applied", b"garbage\n".to_vec(), "Whether a redaction removed it"),
            (
                "unavailable",
                digested(b"/forklift-unavailable 99\n".to_vec()),
                "Whether its remote withholds it",
            ),
            ("unavailable", b"garbage\n".to_vec(), "Whether its remote withholds it"),
        ] {
            let record = temp.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT).join(name);
            std::fs::write(&record, bytes).unwrap();
            invalidate_cache();
            let error = file_utils::retrieve_named_object_by_hash(&never).expect_err("undecided");
            let (code, message, step) = crate::error::deframe(&error).expect("coded");
            assert_eq!((code, step), ("object_unreadable", "forklift heal"), "{}", error);
            assert!(
                message.contains(undecided) && message.contains(&*record.to_string_lossy()),
                "{}",
                message
            );
            file_utils::remove_file(&record).unwrap();
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// What heal cannot act on keeps its own wording, with no `object_unreadable` code: an index of
    /// another pack format. Mutation: frame the foreign case (or every Unverifiable) → red.
    #[test]
    fn a_read_heal_cannot_act_on_keeps_its_own_wording() {
        let (temp, _scope) = salvage_root("fork449-read-untyped");

        let (foreign, f_hash) = blob449("behind a foreign index");
        let (_, index) = write_named_pack(&[(f_hash.clone(), full_record(&foreign))]);
        let mut bytes = std::fs::read(&index).unwrap();
        bytes[8..12].copy_from_slice(&2u32.to_le_bytes());
        std::fs::write(&index, bytes).unwrap();
        invalidate_cache();
        let (code, error) = read_code(&f_hash);
        assert_ne!(code.as_deref(), Some("object_unreadable"), "{}", error);
        assert!(error.contains("version"), "{}", error);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A loose file whose bytes do not decompress, or decompress to other content, refuses
    /// `object_unreadable` naming the object and `forklift heal` (FORK-447), while a pack copy that
    /// verifies is still served over it. Mutation: leave `LooseCorrupt` unframed, or skip the scan's
    /// pack check → red.
    #[test]
    fn a_corrupt_loose_file_refuses_object_unreadable_unless_a_pack_copy_verifies() {
        let (temp, _scope) = salvage_root("fork447-loose-corrupt");
        let write_loose = |hash: &str, bytes: &[u8]| {
            let (folder, file) = file_utils::get_path_for_object(hash).unwrap();
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(Path::new(&folder).join(file), bytes).unwrap();
        };

        let (_, garbled) = blob449("a loose object that does not decompress");
        write_loose(&garbled, b"not zstd at all");
        let (_, other) = blob449("a loose object holding other bytes");
        write_loose(&other, &zstd::encode_all(&b"other bytes"[..], 0).unwrap());
        for hash in [&garbled, &other] {
            let (code, error) = read_code(hash);
            assert_eq!(code.as_deref(), Some("object_unreadable"), "{}", error);
            let (_, message, step) = crate::error::deframe(&error).unwrap();
            assert!(message.contains(hash.as_str()) && message.contains("corrupt"), "{}", message);
            assert_eq!(step, "forklift heal");
        }

        let (packed, p_hash) = blob449("a packed object whose loose copy is corrupt");
        write_named_pack(&[(p_hash.clone(), full_record(&packed))]);
        write_loose(&p_hash, b"not zstd either");
        invalidate_cache();
        assert_eq!(file_utils::retrieve_object_by_hash_uncached(&p_hash).unwrap(), packed);

        let corrupt = crate::util::recovery_utils::corrupt_loose_objects().unwrap().corrupt;
        assert_eq!(
            corrupt.keys().collect::<Vec<_>>(),
            {
                let mut expected = vec![&garbled, &other];
                expected.sort();
                expected
            },
            "a loose file a verified pack copy stands in for is not corrupt"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A pack record that does not rebuild to its object, one that does not decompress, one that
    /// decompresses to other bytes, and a delta whose base record is such a one, refuses
    /// `object_unreadable` naming the object and `forklift heal` (FORK-495); the scan lists each as
    /// damaged, and a sound record in the same pack still reads. Mutation: classify a record's own
    /// failure as `Other`, or a framed base failure as `Other` → red.
    #[test]
    fn a_damaged_pack_record_refuses_object_unreadable() {
        let (temp, _scope) = salvage_root("fork495-record-damage");

        let (_, garbled) = blob449("a packed record that does not decompress");
        let (_, other) = blob449("a packed record holding other bytes");
        let (base, base_hash) =
            blob449("a delta base whose record is damaged, padded to be a fit base");
        let (target, delta) =
            blob449("a delta target over a damaged base, padded to be a fit target");
        let (sound, sound_hash) = blob449("a sound record beside them");
        let garbage = garbled_full_record();
        write_named_pack(&[
            (garbled.clone(), garbage.clone()),
            (other.clone(), full_record(b"other bytes")),
            (base_hash.clone(), garbage),
            (delta.clone(), delta_record(&base_hash, &base, &target)),
            (sound_hash.clone(), full_record(&sound)),
        ]);

        for hash in [&garbled, &other, &base_hash, &delta] {
            let (code, error) = read_code(hash);
            assert_eq!(code.as_deref(), Some("object_unreadable"), "{}: {}", hash, error);
            let (_, message, step) = crate::error::deframe(&error).unwrap();
            assert!(message.contains(hash.as_str()), "{}", message);
            assert_eq!(step, "forklift heal");
        }
        assert_eq!(file_utils::retrieve_object_by_hash_uncached(&sound_hash).unwrap(), sound);

        let mut listed: Vec<String> =
            undecodable_records().unwrap().into_iter().map(|record| record.hash).collect();
        listed.sort();
        let mut expected = vec![garbled, other, base_hash, delta];
        expected.sort();
        assert_eq!(listed, expected);
        let reloads = FORCED_RELOADS.with(|reloads| reloads.get());
        let scan = crate::util::recovery_utils::corrupt_packed_objects().unwrap();
        assert_eq!(scan.corrupt.into_keys().collect::<Vec<_>>(), expected);
        assert_eq!(
            FORCED_RELOADS.with(|reloads| reloads.get()),
            reloads,
            "judging the records reloads no registry"
        );

        // A pack published behind a warm registry, as a repair earlier in the run leaves one, is
        // scanned too.
        let (_, late) = blob449("a damaged record published after the registry was cached");
        let (data, index) = write_named_pack(&[(late.clone(), garbled_full_record())]);
        let (data_bytes, index_bytes) =
            (std::fs::read(&data).unwrap(), std::fs::read(&index).unwrap());
        file_utils::remove_file(&data).unwrap();
        file_utils::remove_file(&index).unwrap();
        invalidate_cache();
        assert_eq!(
            file_utils::retrieve_object_by_hash_uncached(&sound_hash).unwrap(),
            sound,
            "the registry is cached"
        );
        std::fs::write(&data, data_bytes).unwrap();
        std::fs::write(&index, index_bytes).unwrap();
        assert!(
            undecodable_records().unwrap().iter().any(|record| record.hash == late),
            "the late pack is scanned"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A delta whose base the store refuses as unreadable is unreadable with it, named by its own
    /// hash and its base's, while a delta whose base fails some other way, here behind an index of
    /// another format version, keeps that wording with no code, which heal reports unchecked
    /// rather than damaged. Mutation: type every base failure as record damage, or none → red.
    #[test]
    fn a_delta_is_damaged_only_by_a_base_refused_as_unreadable() {
        let (temp, _scope) = salvage_root("fork495-delta-bases");

        let (absent_base, absent_hash) =
            blob449("a delta base never stored, padded to be a fit base");
        let (over_absent, over_absent_hash) =
            blob449("a delta over an absent base, padded to be a fit target");
        write_named_pack(&[(
            over_absent_hash.clone(),
            delta_record(&absent_hash, &absent_base, &over_absent),
        )]);
        let (code, error) = read_code(&over_absent_hash);
        assert_eq!(code.as_deref(), Some("object_unreadable"), "{}", error);
        let (_, message, _) = crate::error::deframe(&error).unwrap();
        assert!(
            message.contains(over_absent_hash.as_str()) && message.contains(absent_hash.as_str()),
            "{}",
            message
        );
        let scan = crate::util::recovery_utils::corrupt_packed_objects().unwrap();
        assert_eq!(scan.corrupt.keys().collect::<Vec<_>>(), vec![&over_absent_hash], "{:?}", scan);

        // An index of another version might hold either base: neither delta is judged.
        let (foreign_base, foreign_hash) =
            blob449("a delta base behind a foreign index, padded to be a fit base");
        let (over_foreign, over_foreign_hash) =
            blob449("a delta over a foreign base, padded to be a fit target");
        let (_, index) = write_named_pack(&[(foreign_hash.clone(), full_record(&foreign_base))]);
        let mut bytes = std::fs::read(&index).unwrap();
        bytes[8..12].copy_from_slice(&2u32.to_le_bytes());
        std::fs::write(&index, bytes).unwrap();
        write_named_pack(&[(
            over_foreign_hash.clone(),
            delta_record(&foreign_hash, &foreign_base, &over_foreign),
        )]);
        // A damaged copy beside it does not outrank the one that may still rebuild.
        write_named_pack(&[(over_foreign_hash.clone(), garbled_full_record())]);
        file_utils::forget_cached_objects();
        let (code, error) = read_code(&over_foreign_hash);
        assert_ne!(code.as_deref(), Some("object_unreadable"), "{}", error);
        assert!(error.contains("version"), "{}", error);

        let scan = crate::util::recovery_utils::corrupt_packed_objects().unwrap();
        assert!(scan.corrupt.is_empty(), "{:?}", scan);
        assert_eq!(scan.unchecked.len(), 2, "{:?}", scan);

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A delta whose base is absent while a pack file with no index might hold it is not damaged:
    /// the absence is undecided, so the scan reports the delta unchecked, never corrupt.
    /// Mutation: judge every framed absence of a base as record damage → red.
    #[test]
    fn a_delta_over_a_base_an_unindexed_pack_may_hold_is_not_damaged() {
        let (temp, _scope) = salvage_root("fork495-unindexed-base");

        let (base, base_hash) =
            blob449("a delta base only an unindexed pack holds, padded to be a fit base");
        let (target, target_hash) =
            blob449("a delta over an unindexed base, padded to be a fit target");
        let (_, index) = write_named_pack(&[(base_hash.clone(), full_record(&base))]);
        file_utils::remove_file(&index).unwrap();
        write_named_pack(&[(target_hash.clone(), delta_record(&base_hash, &base, &target))]);
        file_utils::forget_cached_objects();

        let (code, error) = read_code(&target_hash);
        assert_eq!(code.as_deref(), Some("object_unreadable"), "{}", error);
        assert!(error.contains("pack file this read cannot use"), "{}", error);
        let scan = crate::util::recovery_utils::corrupt_packed_objects().unwrap();
        assert!(scan.corrupt.is_empty(), "{:?}", scan);
        assert_eq!(
            scan.unchecked.iter().map(|(hash, _)| hash).collect::<Vec<_>>(),
            vec![&target_hash],
            "{:?}",
            scan
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A delta whose base sits behind a damaged index bucket, which heal rebuilds, is not damaged:
    /// its read names heal, and the scan reports it unchecked, never corrupt. Mutation: judge a
    /// base behind a damaged index as record damage → red.
    #[test]
    fn a_delta_over_a_base_behind_a_damaged_index_is_not_damaged() {
        let (temp, _scope) = salvage_root("fork495-damaged-index-base");

        // Enough records for two buckets, so the delta's own lookup misses the corrupt one.
        const COUNT: usize = 41;
        let (base, base_hash) =
            blob449("a delta base in a corrupt bucket, padded to be a fit base");
        let base_bucket = salvage_bucket(COUNT, &base_hash);
        let target_object = salvage_blob_where(
            b"a delta over a bucketed base, padded to be a fit target",
            COUNT,
            |bucket| bucket != base_bucket,
        );
        let (target, delta) = (target_object.content.clone(), target_object.hash.clone());
        let mut records = vec![(base_hash.clone(), full_record(&base))];
        records.extend((1..COUNT).map(|i| {
            let (filler, hash) = blob449(&format!("filler {}", i));
            (hash, full_record(&filler))
        }));
        let (_, index) = write_named_pack(&records);
        corrupt_salvage_bucket(&index, &base_hash);
        assert_eq!(
            salvage_read(&delta),
            "Absent",
            "the delta's own bucket in the damaged pack is sound"
        );
        write_named_pack(&[(delta.clone(), delta_record(&base_hash, &base, &target))]);

        let (code, error) = read_code(&delta);
        assert_eq!(code.as_deref(), Some("object_unreadable"), "{}", error);
        let (_, message, step) = crate::error::deframe(&error).unwrap();
        assert!(
            message.contains(delta.as_str()) && message.contains(base_hash.as_str()),
            "{}",
            message
        );
        assert_eq!(step, "forklift heal");
        let scan = crate::util::recovery_utils::corrupt_packed_objects().unwrap();
        assert!(scan.corrupt.is_empty(), "{:?}", scan);
        assert_eq!(
            scan.unchecked.iter().map(|(hash, _)| hash).collect::<Vec<_>>(),
            vec![&delta],
            "{:?}",
            scan
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A pack publish reads back a rename that returned an error: it counts as landed only when
    /// its source is gone and the final name stands. One row per {data, index} rename × {failed
    /// with its source left, landed and then returned an error} × {final names absent, standing
    /// with other bytes}. No row removes a final name: a standing one keeps its old bytes unless
    /// a rename put new ones there.
    /// Revert: drop the read-back, so every rename error returns as it came → the landed rows are
    /// Err → red.
    #[test]
    fn a_pack_publish_reads_back_a_failed_rename_and_removes_no_final_name() {
        let temp = fresh_root("fork634-read-back");

        for (failing, lands, standing) in [
            (PackFile::Data, false, false),
            (PackFile::Data, false, true),
            (PackFile::Data, true, false),
            (PackFile::Data, true, true),
            (PackFile::Index, false, false),
            (PackFile::Index, false, true),
            (PackFile::Index, true, false),
            (PackFile::Index, true, true),
        ] {
            let row = format!(
                "{:?} rename {} over {} finals",
                failing,
                if lands { "lands, then errs" } else { "fails" },
                if standing { "standing" } else { "absent" }
            );
            let folder = temp.join(format!("{:?}-{}-{}", failing, lands, standing));
            std::fs::create_dir_all(&folder).unwrap();
            let (data_temp, data_final) = (folder.join("d.tmp"), folder.join("p.pack"));
            let (index_temp, index_final) = (folder.join("i.tmp"), folder.join("p.idx"));
            std::fs::write(&data_temp, b"new data").unwrap();
            std::fs::write(&index_temp, b"new index").unwrap();
            if standing {
                std::fs::write(&data_final, b"old data").unwrap();
                std::fs::write(&index_final, b"old index").unwrap();
            }

            let call = std::cell::Cell::new(0);
            let scripted = |from: &Path, to: &Path| {
                let this = if call.get() == 0 { PackFile::Data } else { PackFile::Index };
                call.set(call.get() + 1);
                if this != failing {
                    return file_utils::rename(from, to);
                }
                if lands {
                    file_utils::rename(from, to).unwrap();
                }
                Err(std::io::Error::other("injected rename failure"))
            };
            let result =
                publish_pack_pair(&data_temp, &data_final, &index_temp, &index_final, scripted);

            let read = |path: &Path| std::fs::read(path).ok();
            let old_or_absent = |old: &[u8]| standing.then(|| old.to_vec());
            match (failing, lands) {
                (_, true) => {
                    assert!(
                        result.is_ok(),
                        "{}: a landed rename completes the publish: {:?}",
                        row,
                        result
                    );
                    assert_eq!(read(&data_final).as_deref(), Some(&b"new data"[..]), "{}", row);
                    assert_eq!(read(&index_final).as_deref(), Some(&b"new index"[..]), "{}", row);
                }
                (PackFile::Data, false) => {
                    assert_eq!(
                        result.as_ref().map_err(|(file, _)| *file),
                        Err(PackFile::Data),
                        "{}",
                        row
                    );
                    assert_eq!(read(&data_final), old_or_absent(b"old data"), "{}", row);
                    assert_eq!(read(&index_final), old_or_absent(b"old index"), "{}", row);
                }
                (PackFile::Index, false) => {
                    assert_eq!(
                        result.as_ref().map_err(|(file, _)| *file),
                        Err(PackFile::Index),
                        "{}",
                        row
                    );
                    assert_eq!(read(&data_final).as_deref(), Some(&b"new data"[..]), "{}", row);
                    assert_eq!(read(&index_final), old_or_absent(b"old index"), "{}", row);
                }
            }
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A store pack whose index rename fails after its data rename landed keeps its data file
    /// standing and leaves no temp; the next compaction gives that file its index, and the object
    /// reads back verified. The failure is a non-empty directory at the index's name, which a file
    /// cannot be renamed onto (observed on macOS; other platforms run in CI).
    /// Revert: remove the data file when the index rename fails → "still standing" red. Revert:
    /// skip adoption in the compaction → no index appears → red.
    #[test]
    fn a_failed_index_rename_keeps_the_data_file_and_compaction_completes_it() {
        let (temp, _scope) = salvage_root("fork634-finalize");
        let (bytes, hash) = blob449("a pack whose index rename fails");
        let compressed = zstd::encode_all(&bytes[..], 0).unwrap();
        std::fs::create_dir_all(pack_folder()).unwrap();

        let mut writer = PackWriter::new(PackPlace::Store).unwrap();
        writer.append_full(hash_to_bytes(&hash).unwrap(), &compressed, None).unwrap();
        let mut records = writer.records.clone();
        records.sort_by_key(|record| record.0);
        let pack_id = compute_pack_id(&records);
        let (data_final, index_final) =
            (DurablePath::pack(&pack_id), DurablePath::pack_index(&pack_id));
        let (data_final, index_final) =
            (data_final.as_path().to_path_buf(), index_final.as_path().to_path_buf());
        std::fs::create_dir_all(index_final.join("keep")).unwrap();

        let error =
            writer.finalize(&[]).err().expect("an index rename onto a directory fails the pack");
        assert!(error.contains("Error while finalizing pack index"), "got: {}", error);
        assert!(
            data_final.is_file(),
            "the published data file is still standing: {}",
            data_final.display()
        );
        let temps: Vec<_> = std::fs::read_dir(pack_folder())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".compact-"))
            .collect();
        assert!(temps.is_empty(), "no temp is left: {:?}", temps);

        file_utils::remove_dir_all(&index_final).unwrap();
        invalidate_cache();
        assert_ne!(salvage_read(&hash), "Verified", "an index-less data file serves no read");
        compact(false, false, false, &Progress::NONE).unwrap();
        assert!(
            index_final.is_file(),
            "compaction gave the data file its index: {}",
            index_final.display()
        );
        assert_eq!(salvage_read(&hash), "Verified");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A bundle install whose pack has no data file yet and something at its index's name renames
    /// its data in and then fails the index rename, leaving the data file standing and removing
    /// nothing that stood: here a non-empty directory, which the rename cannot replace (observed
    /// on macOS; other platforms run in CI).
    /// Revert: remove what stands at the index's name first, as the install did → the removal of
    /// the directory fails before any data rename, so no data file stands → red.
    #[test]
    fn a_bundle_install_removes_nothing_at_a_final_name_and_keeps_its_landed_data() {
        let (temp, _scope) = salvage_root("fork634-bundle");
        let staging = temp.join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let mut builder = TransportPackBuilder::new(&staging).unwrap();
        let content = crate::util::object_utils::blob_bytes(b"fork634 bundle content");
        builder.append_full(blake3::hash(&content).to_hex().as_ref(), &content).unwrap();
        let artifacts = builder.finish().unwrap();
        let pack_id = artifacts[0].data_path.file_stem().unwrap().to_string_lossy().into_owned();
        let data_bytes = std::fs::read(&artifacts[0].data_path).unwrap();
        let index_bytes = std::fs::read(&artifacts[0].index_path).unwrap();
        let sections = vec![(data_bytes.len() as u64, index_bytes.len() as u64)];
        let mut combined = data_bytes;
        combined.extend_from_slice(&index_bytes);

        let (data_final, index_final) =
            (DurablePath::pack(&pack_id), DurablePath::pack_index(&pack_id));
        let (data_final, index_final) =
            (data_final.as_path().to_path_buf(), index_final.as_path().to_path_buf());
        std::fs::create_dir_all(index_final.join("keep")).unwrap();

        let error =
            match import_transport_packs(&mut std::io::Cursor::new(combined), &sections, |_, _| {
                Ok(())
            }) {
                Err(error) => error,
                Ok(_) => panic!("an index rename onto a directory must fail the install"),
            };
        assert!(error.contains("Error while publishing bundle pack index"), "got: {}", error);
        assert!(
            data_final.is_file(),
            "the data rename landed and is kept: {}",
            data_final.display()
        );
        assert!(index_final.join("keep").is_dir(), "what stood at the index's name is not removed");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// The publish step heal's rebuild and compaction's adoption share for an index-less data file
    /// keeps an index another publisher put in place after the file was listed and decoded: the
    /// step itself, heal's rebuild of a candidate listed with no index, and an adoption.
    /// Revert: publish with a plain rename → the placed bytes are replaced → red. Revert: route
    /// heal's index-less candidate through the move-aside → the placed index is moved → red.
    #[test]
    fn an_index_placed_after_selection_is_kept_by_heal_and_adoption() {
        let (temp, _scope) = salvage_root("fork634-no-replace");
        let folder = pack_folder();
        let placed = b"an index another publisher placed".to_vec();

        for caller in ["the shared step", "heal's rebuild", "an adoption"] {
            let (bytes, hash) = blob449(&format!("fork634 no-replace via {}", caller));
            let (data_path, index_path) = write_named_pack(&[(hash, full_record(&bytes))]);
            file_utils::remove_file(&index_path).unwrap();
            let (stem, derived) = decode_index_from_data(&data_path).unwrap();
            std::fs::write(&index_path, &placed).unwrap();

            match caller {
                "the shared step" => assert_eq!(
                    place_index_if_absent(
                        &folder,
                        &DurablePath::pack_index(&stem),
                        &derived,
                        file_utils::rename_no_replace
                    ),
                    Ok(IndexPlacement::AlreadyPresent),
                    "{}",
                    caller
                ),
                "heal's rebuild" => {
                    let candidate =
                        RebuildCandidate { data_path: data_path.clone(), index_less: true };
                    let error = rebuild_index(&folder, &candidate)
                        .err()
                        .expect("an index that appeared is not replaced");
                    assert!(error.contains("appeared"), "{}: got {}", caller, error);
                }
                _ => assert_eq!(adopt_index_less_pack(&folder, &data_path), Ok(()), "{}", caller),
            }
            assert_eq!(
                std::fs::read(&index_path).unwrap(),
                placed,
                "{}: the placed index is kept",
                caller
            );
            let names: Vec<String> = std::fs::read_dir(&folder)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|name| name.starts_with(&stem) || name.starts_with(".compact-"))
                .collect();
            assert_eq!(
                names.len(),
                2,
                "{}: nothing set aside and no temp left: {:?}",
                caller,
                names
            );
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A compaction over an index-less data file that does not decode still succeeds, and leaves
    /// the file exactly as found, with no index, for heal.
    /// Revert: fail on an adoption error → the compaction fails → red.
    #[test]
    fn a_compaction_over_an_undecodable_index_less_data_file_succeeds_and_leaves_it() {
        let (temp, _scope) = salvage_root("fork634-undecodable");
        let folder = pack_folder();
        std::fs::create_dir_all(&folder).unwrap();
        let data_path = folder.join(format!("{}.{}", "ab".repeat(32), FILE_EXTENSION_PACK_DATA));
        let garbage = b"not a pack data file at all".to_vec();
        std::fs::write(&data_path, &garbage).unwrap();

        compact(false, false, false, &Progress::NONE).expect("adoption never fails the compaction");

        assert_eq!(std::fs::read(&data_path).unwrap(), garbage, "the data file is left as found");
        assert!(
            !data_path.with_extension(FILE_EXTENSION_PACK_INDEX).exists(),
            "no index is given to it"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// The no-replace publish heal's rebuild and compaction's adoption share reads back a rename
    /// that returns an error other than `AlreadyExists`: one that landed has placed the index, so
    /// its caller syncs it; one that did not leaves no index. Neither leaves a temp.
    /// Revert: drop the read-back → the landed row is Err → red.
    #[test]
    fn a_no_replace_index_publish_reads_back_a_failed_rename() {
        let (temp, _scope) = salvage_root("fork634-no-replace-read-back");
        let folder = pack_folder();

        for lands in [true, false] {
            let (bytes, hash) = blob449(&format!("fork634 no-replace read-back, lands: {}", lands));
            let (data_path, index_path) = write_named_pack(&[(hash, full_record(&bytes))]);
            file_utils::remove_file(&index_path).unwrap();
            let (stem, derived) = decode_index_from_data(&data_path).unwrap();

            let scripted = |from: &Path, to: &Path| {
                if lands {
                    file_utils::rename_no_replace(from, to).unwrap();
                }
                Err(std::io::Error::other("injected rename failure"))
            };
            let result =
                place_index_if_absent(&folder, &DurablePath::pack_index(&stem), &derived, scripted);

            if lands {
                assert_eq!(
                    result,
                    Ok(IndexPlacement::Placed),
                    "a rename that landed has placed the index"
                );
                assert_eq!(
                    std::fs::read(&index_path).unwrap(),
                    derived,
                    "the placed index is the derived one"
                );
            } else {
                assert!(
                    result.as_ref().is_err_and(|e| e.contains("injected rename failure")),
                    "got: {:?}",
                    result
                );
                assert!(!index_path.exists(), "a rename that did not land places nothing");
            }
            let temps: Vec<String> = std::fs::read_dir(&folder)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|name| name.starts_with(".compact-"))
                .collect();
            assert!(temps.is_empty(), "lands {}: no temp is left: {:?}", lands, temps);
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A pack publish that fails after its data rename landed syncs the pack folder over that data
    /// file before the error returns, through the taint funnel: with that sync failing, a taint
    /// records the data file, for a store pack's finalize and a bundle install alike. The index
    /// rename fails on a non-empty directory at its name (observed on macOS; other platforms run
    /// in CI).
    /// Revert: return the publish error with no sync → nothing is recorded → red.
    #[test]
    #[cfg(unix)]
    fn a_publish_failing_after_its_data_landed_taints_the_data_when_the_folder_sync_fails() {
        use crate::util::file_utils::SyncDirFaultGuard;
        use crate::util::taint_utils;

        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        taint_utils::activate();

        for row in ["finalize", "bundle"] {
            let (temp, _scope) = salvage_root(&format!("fork634-landed-sync-{}", row));
            let forklift = crate::globals::forklift_root();
            std::fs::create_dir_all(pack_folder()).unwrap();
            let (bytes, hash) = blob449(&format!("fork634 landed data via {}", row));

            let mut writer = PackWriter::new(PackPlace::Store).unwrap();
            writer
                .append_full(
                    hash_to_bytes(&hash).unwrap(),
                    &zstd::encode_all(&bytes[..], 0).unwrap(),
                    None,
                )
                .unwrap();
            let mut records = writer.records.clone();
            records.sort_by_key(|record| record.0);
            let pack_id = compute_pack_id(&records);
            let index_final = DurablePath::pack_index(&pack_id).as_path().to_path_buf();

            let error = if row == "finalize" {
                std::fs::create_dir_all(index_final.join("keep")).unwrap();
                let _guard = SyncDirFaultGuard::failing_exactly(&pack_folder());
                writer.finalize(&[]).err().expect("an index rename onto a directory fails the pack")
            } else {
                drop(writer);
                let staging = temp.join("staging");
                std::fs::create_dir_all(&staging).unwrap();
                let mut builder = TransportPackBuilder::new(&staging).unwrap();
                builder.append_full(&hash, &bytes).unwrap();
                let artifacts = builder.finish().unwrap();
                assert_eq!(
                    artifacts[0].data_path.file_stem().unwrap().to_string_lossy(),
                    pack_id,
                    "one layout, one id"
                );
                let data_bytes = std::fs::read(&artifacts[0].data_path).unwrap();
                let index_bytes = std::fs::read(&artifacts[0].index_path).unwrap();
                let sections = vec![(data_bytes.len() as u64, index_bytes.len() as u64)];
                let mut combined = data_bytes;
                combined.extend_from_slice(&index_bytes);

                std::fs::create_dir_all(index_final.join("keep")).unwrap();
                let _guard = SyncDirFaultGuard::failing_exactly(&pack_folder());
                match import_transport_packs(
                    &mut std::io::Cursor::new(combined),
                    &sections,
                    |_, _| Ok(()),
                ) {
                    Err(error) => error,
                    Ok(_) => panic!("an index rename onto a directory must fail the install"),
                }
            };

            assert!(
                error.contains("pack index") && error.contains("injected directory-sync failure"),
                "{}: got {}",
                row,
                error
            );
            let state = taint_utils::read_taints(&forklift).unwrap();
            let data = PathBuf::from("objects")
                .join("pack")
                .join(format!("{}.{}", pack_id, FILE_EXTENSION_PACK_DATA));
            assert_eq!(
                state.recorded.iter().collect::<Vec<_>>(),
                vec![&data],
                "{}: the landed data file is recorded",
                row
            );

            crate::util::file_utils::remove_dir_all(&temp).ok();
        }
    }

    /// An adoption is refused before any effect while a taint stands, and an adopted index whose
    /// folder sync fails is recorded by a taint: what every other pack publish does.
    /// Revert: drop the standing-taint check → the index is placed → red. Revert: skip the sync
    /// after the placement → the adoption succeeds and nothing is recorded → red.
    #[test]
    #[cfg(unix)]
    fn an_adoption_is_refused_by_a_standing_taint_and_taints_its_index_when_the_folder_sync_fails()
    {
        use crate::util::file_utils::SyncDirFaultGuard;
        use crate::util::taint_utils;

        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        taint_utils::activate();

        for row in ["standing-taint", "failed-sync"] {
            let (temp, _scope) = salvage_root(&format!("fork634-adopt-{}", row));
            let forklift = crate::globals::forklift_root();
            let (bytes, hash) = blob449(&format!("fork634 adoption, {}", row));
            let (data_path, index_path) = write_named_pack(&[(hash, full_record(&bytes))]);
            file_utils::remove_file(&index_path).unwrap();

            if row == "standing-taint" {
                let taint = forklift.join("taint");
                std::fs::create_dir_all(&taint).unwrap();
                std::fs::write(
                    taint.join("taint-99999-0"),
                    taint_utils::taint_file_bytes(["objects/zz/preexisting"]),
                )
                .unwrap();
                let error = adopt_index_less_pack(&pack_folder(), &data_path)
                    .expect_err("a standing taint refuses an adoption");
                assert!(error.contains(taint_utils::GATE_TAINT_MARKER), "{}: got {}", row, error);
                assert!(!index_path.exists(), "{}: nothing is placed", row);
            } else {
                let _guard = SyncDirFaultGuard::failing_exactly(&pack_folder());
                let error = adopt_index_less_pack(&pack_folder(), &data_path)
                    .expect_err("a failed folder sync fails the adoption");
                assert!(
                    error.contains("injected directory-sync failure"),
                    "{}: got {}",
                    row,
                    error
                );
                assert!(index_path.is_file(), "{}: the index is placed", row);
                let index =
                    PathBuf::from("objects").join("pack").join(index_path.file_name().unwrap());
                let state = taint_utils::read_taints(&forklift).unwrap();
                assert_eq!(
                    state.recorded.iter().collect::<Vec<_>>(),
                    vec![&index],
                    "{}: the index is recorded",
                    row
                );
            }

            crate::util::file_utils::remove_dir_all(&temp).ok();
        }
    }

    /// Heal's rebuild re-derives a deleted, an unparseable and a damaged index from the data file,
    /// keeping a replaced index aside, after which every object reads verified. Mutation: skip
    /// the damaged candidates, or delete instead of setting aside → red.
    #[test]
    fn the_rebuild_restores_a_deleted_an_unparseable_and_a_damaged_index() {
        let (temp, _scope) = salvage_root("fork449-rebuild");

        let objects: Vec<(Vec<u8>, String)> = ["deleted", "unparseable", "damaged"]
            .iter()
            .map(|tag| blob449(&format!("rebuild {}", tag)))
            .collect();
        let indexes: Vec<PathBuf> = objects
            .iter()
            .map(|(bytes, hash)| write_named_pack(&[(hash.clone(), full_record(bytes))]).1)
            .collect();
        file_utils::remove_file(&indexes[0]).unwrap();
        std::fs::write(&indexes[1], b"garbage").unwrap();
        corrupt_salvage_bucket(&indexes[2], &objects[2].1);
        invalidate_cache();
        for (_, hash) in &objects {
            assert_ne!(salvage_read(hash), "Verified", "{}", hash);
        }

        let report = rebuild_pack_indexes().unwrap();

        assert!(report.failed.is_empty() && report.skipped.is_none(), "{:?}", report);
        let mut rebuilt: Vec<&PathBuf> = report.rebuilt.iter().map(|(index, _)| index).collect();
        rebuilt.sort();
        let mut expected: Vec<&PathBuf> = indexes.iter().collect();
        expected.sort();
        assert_eq!(rebuilt, expected);
        for (index, set_aside) in &report.rebuilt {
            assert_eq!(set_aside.is_some(), index != &indexes[0], "{:?}", report);
            if let Some(old) = set_aside {
                assert!(old.is_file(), "the replaced index is kept: {}", old.display());
            }
        }
        for (_, hash) in &objects {
            assert_eq!(salvage_read(hash), "Verified", "{}", hash);
        }
        assert!(
            rebuild_pack_indexes().unwrap().rebuilt.is_empty(),
            "a second run has nothing to do"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A delta whose base sits in another pack with a lost index rebuilds once that pack has: the
    /// candidates are taken in rounds. The packs are chosen so the delta's pack is taken first.
    /// Mutation: one round only → the delta's pack is left unrebuilt → red.
    #[test]
    fn a_delta_whose_base_is_in_another_rebuilt_pack_rebuilds_in_a_later_round() {
        let (temp, _scope) = salvage_root("fork449-rounds");

        let (base, base_hash) =
            blob449(&format!("a base long enough to delta against {}", "x".repeat(400)));
        let (target, target_hash) =
            blob449(&format!("a base long enough to delta against {} and more", "x".repeat(400)));
        let (base_index, delta_index) = (0..)
            .find_map(|i| {
                let (filler, filler_hash) = blob449(&format!("filler {}", i));
                let (base_data, base_index) =
                    write_named_pack(&[(base_hash.clone(), full_record(&base))]);
                let (delta_data, delta_index) = write_named_pack(&[
                    (target_hash.clone(), delta_record(&base_hash, &base, &target)),
                    (filler_hash, full_record(&filler)),
                ]);
                if delta_data < base_data {
                    return Some((base_index, delta_index));
                }
                file_utils::remove_file(&delta_data).unwrap();
                file_utils::remove_file(&delta_index).unwrap();
                None
            })
            .unwrap();
        file_utils::remove_file(&base_index).unwrap();
        file_utils::remove_file(&delta_index).unwrap();
        invalidate_cache();

        let report = rebuild_pack_indexes().unwrap();

        assert!(report.failed.is_empty(), "{:?}", report);
        assert_eq!(report.rebuilt.len(), 2, "{:?}", report);
        assert_eq!(salvage_read(&target_hash), "Verified");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A data file whose records do not re-derive its name is not given an index, and the rebuild
    /// says why; so is one whose records do not walk end to end. Mutation: drop the name check →
    /// an index is published for the renamed file → red.
    #[test]
    fn the_rebuild_refuses_a_data_file_that_does_not_re_derive_its_name() {
        let (temp, _scope) = salvage_root("fork449-rebuild-refuses");

        let (bytes, hash) = blob449("in a renamed data file");
        let (data, index) = write_named_pack(&[(hash.clone(), full_record(&bytes))]);
        file_utils::remove_file(&index).unwrap();
        let renamed = pack_folder().join(format!("{}.pack", "a".repeat(64)));
        file_utils::rename(&data, &renamed).unwrap();
        let (gap_bytes, gap_hash) = blob449("in a data file with a gap");
        let (gapped, gapped_index) = write_named_pack(&[(gap_hash, full_record(&gap_bytes))]);
        file_utils::remove_file(&gapped_index).unwrap();
        let mut body = std::fs::read(&gapped).unwrap();
        body[PACK_DATA_HEADER_LEN as usize] = 0xEE;
        std::fs::write(&gapped, body).unwrap();
        invalidate_cache();

        let report = rebuild_pack_indexes().unwrap();

        assert!(report.rebuilt.is_empty(), "{:?}", report);
        let reason = |path: &Path| {
            report
                .failed
                .iter()
                .find(|(failed, _)| failed == path)
                .map(|(_, reason)| reason.clone())
        };
        assert!(
            reason(&renamed).is_some_and(|reason| reason.contains("re-derive its name")),
            "{:?}",
            report
        );
        assert!(
            reason(&gapped).is_some_and(|reason| reason.contains("do not parse end to end")),
            "{:?}",
            report
        );
        assert!(!renamed.with_extension("idx").exists());
        assert!(set_aside_copies(&format!("{}.idx", "a".repeat(64))).is_empty());

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// While another process holds the object-store lock the rebuild does not run and says why, in
    /// readable text, even when the pack folder cannot be listed before the lock is tried; a lock
    /// file that cannot be opened fails it instead.
    /// Mutation: rebuild without the lock → the index is published → red; pass the refusal on as a
    /// frame → the separator assertion is red; skip on any lock error → the unopenable leg is red;
    /// fail on the listing before the lock → the unlistable leg is red.
    #[test]
    fn the_rebuild_is_skipped_while_the_store_lock_is_held() {
        let (temp, _scope) = salvage_root("fork449-rebuild-busy");

        let (bytes, hash) = blob449("rebuilt once the lock is free");
        let (_, index) = write_named_pack(&[(hash.clone(), full_record(&bytes))]);
        file_utils::remove_file(&index).unwrap();
        invalidate_cache();

        let held = lock_utils::StoreLock::acquire().unwrap();
        let report = rebuild_pack_indexes().unwrap();
        assert!(report.skipped.is_some() && report.rebuilt.is_empty(), "{:?}", report);
        // Heal prints the reason as a note: readable text with its way out, never a frame.
        let skipped = report.skipped.as_deref().unwrap();
        assert!(!skipped.contains('\u{1f}'), "{:?}", skipped);
        assert!(
            skipped.contains("is maintaining the object store")
                && skipped.contains("run the command again"),
            "{:?}",
            skipped
        );
        assert!(!index.exists());

        // A pack folder that cannot be listed while the lock is held (as a compaction rewriting it
        // makes it) is the holder's doing: skipped, not failed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let folder = pack_folder();
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o000)).unwrap();
            let listed = std::fs::read_dir(&folder).is_ok();
            let busy = rebuild_pack_indexes();
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
            if listed {
                eprintln!("skipped: this process lists a folder it has no read permission on");
            } else {
                assert!(busy.as_ref().is_ok_and(|report| report.skipped.is_some()), "{:?}", busy);
            }
        }
        drop(held);

        // A lock file that cannot be opened (a folder in its place) is no holder: the rebuild
        // fails naming it, rather than reporting a busy store a wait would mend.
        let sidecar = crate::globals::forklift_root().join("store.lock");
        let _ = file_utils::remove_file(&sidecar);
        std::fs::create_dir(&sidecar).unwrap();
        match rebuild_pack_indexes() {
            Err(error) => assert!(
                error.contains(&*sidecar.to_string_lossy()),
                "the error names the lock file: {}",
                error
            ),
            Ok(report) => panic!("an unopenable store lock is a failure, not a skip: {:?}", report),
        }
        assert!(!index.exists());
        file_utils::remove_dir(&sidecar).unwrap();

        assert_eq!(rebuild_pack_indexes().unwrap().rebuilt.len(), 1);
        assert_eq!(salvage_read(&hash), "Verified");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// A rebuilt index whose folder sync fails is recorded by a taint naming exactly that index,
    /// stays in place, is reported rebuilt and unsynced, and is not taken again, which would move
    /// it aside as damaged. The first of two candidates, in name order, meets the failed sync; the
    /// second is published in the same round, while the first one's taint stands.
    /// Mutation: sync with a plain folder sync → nothing is recorded, red; sync with the
    /// standing-taint re-check → the second, synced index is reported unsynced over the first
    /// one's taint, red; also retry the unsynced one → it is rebuilt again and its sound index set
    /// aside, red.
    #[test]
    #[cfg(unix)]
    fn a_rebuilt_index_whose_folder_sync_fails_is_recorded_and_not_rebuilt_again() {
        use crate::util::file_utils::SyncDirFaultGuard;
        use crate::util::taint_utils;

        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        taint_utils::activate();
        let (temp, _scope) = salvage_root("fork626-rebuild-unsynced");

        let mut packs: Vec<(PathBuf, PathBuf, String)> = ["first", "second"]
            .iter()
            .map(|tag| {
                let (bytes, hash) = blob449(&format!("rebuilt over a failed sync, {}", tag));
                let (data, index) = write_named_pack(&[(hash.clone(), full_record(&bytes))]);
                file_utils::remove_file(&index).unwrap();
                (data, index, hash)
            })
            .collect();
        packs.sort();
        let [(_, unsynced_index, unsynced_hash), (_, synced_index, _)] = &packs[..] else {
            unreachable!()
        };
        invalidate_cache();

        let report = {
            let _fault = SyncDirFaultGuard::failing_exactly_once(&pack_folder());
            rebuild_pack_indexes().unwrap()
        };

        assert_eq!(
            report.rebuilt,
            vec![(unsynced_index.clone(), None), (synced_index.clone(), None)],
            "{:?}",
            report
        );
        assert!(report.failed.is_empty(), "{:?}", report);
        assert_eq!(report.unsynced.len(), 1, "{:?}", report);
        let (unsynced, error) = &report.unsynced[0];
        assert_eq!(unsynced, unsynced_index);
        assert!(error.contains("injected directory-sync failure"), "{}", error);

        let index_name = unsynced_index.file_name().unwrap().to_str().unwrap();
        let state = taint_utils::read_taints(&crate::globals::forklift_root()).unwrap();
        let expected = PathBuf::from("objects").join("pack").join(index_name);
        assert_eq!(state.recorded.iter().collect::<Vec<_>>(), vec![&expected]);
        assert_eq!(
            set_aside_copies(index_name),
            vec![unsynced_index.clone()],
            "the unsynced index stays, not set aside"
        );
        assert_eq!(salvage_read(unsynced_hash), "Verified");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// When the folder sync fails and the taint record fails too, the error that says nothing
    /// records the index reaches the report as the sync gave it, for heal to print.
    /// Mutation: report a fixed error in place of the sync's → it no longer says the record
    /// failed, red.
    #[test]
    #[cfg(unix)]
    fn a_rebuilt_index_whose_sync_and_taint_record_both_fail_says_nothing_records_it() {
        use crate::util::file_utils::{SyncDirFaultGuard, TaintRecordFaultGuard};
        use crate::util::taint_utils;

        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        taint_utils::activate();
        let (temp, _scope) = salvage_root("fork626-rebuild-unrecorded");

        let (bytes, hash) = blob449("rebuilt over a failed sync and a failed taint record");
        let (_, index) = write_named_pack(&[(hash.clone(), full_record(&bytes))]);
        file_utils::remove_file(&index).unwrap();
        invalidate_cache();

        let report = {
            let _fault = SyncDirFaultGuard::failing_exactly_once(&pack_folder());
            let _record = TaintRecordFaultGuard::failing_once();
            rebuild_pack_indexes().unwrap()
        };

        assert_eq!(report.rebuilt, vec![(index.clone(), None)], "{:?}", report);
        assert_eq!(report.unsynced.len(), 1, "{:?}", report);
        let (unsynced, error) = &report.unsynced[0];
        assert_eq!(unsynced, &index);
        assert!(
            error.contains("injected directory-sync failure")
                && file_utils::is_taint_unrecorded(error),
            "{}",
            error
        );
        assert_eq!(salvage_read(&hash), "Verified");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }
}
