use crate::enums::dir_entry_type::DirEntryType;
use crate::error::{CoreError, RefusalCode};
use crate::globals::{
    FOLDER_NAME_GRAPH_ROOT, FOLDER_NAME_INVENTORY_ROOT, FOLDER_NAME_OBJECTS_ROOT, bay_root,
    forklift_root,
};
use crate::util::load_guard_utils;
use crate::util::record_utils;
use crate::util::taint_utils;
use crate::util::taint_utils::DurablePath;
use regex::Regex;
use std::collections::BTreeSet;
use std::fs::Metadata;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The number of characters in an object hash that are used for creating the folders.
/// The remaining characters are used for the file name.
///
/// A single 2-character level (256 folders) is enough: with 10 million objects that is
/// ~39k files per folder, which modern file systems handle comfortably (git uses the same
/// scheme at monorepo scale). Deeper nesting would cost extra directory inodes and path
/// lookups per object for no practical benefit.
///
/// Public so the pack layer can recognise these fan-out folders when it sweeps the loose
/// store (everything else under the object root, e.g. the `pack/` folder, is not one).
pub const OBJECT_HASH_FOLDER_PATH_CHARACTERS: usize = 2;

/// The ignore file, at the warehouse root. Its name is also its warehouse path key.
pub const FILENAME_IGNORE: &str = ".forkliftignore";

const IGNORE_FILE_COMMENT_PREFIX: &str = "#";

/// Always ignored: the warehouse's own folder, and at any depth the folders a `.forklift` is built
/// in before it is renamed into place (`.forklift.tmp~<pid>-<n>`, see
/// `warehouse_utils::place_forklift`), which an interrupted prepare or clone leaves behind.
/// Anchored at both ends, and the staging rule on a whole path component, so a tracked sibling that
/// merely starts with the same name (`.forklift-notes`, the ignore file itself) is not swallowed.
/// The ignore file is tracked content, like `.gitignore`: its rules travel with the history.
const DEFAULT_IGNORED_PATHS: [&str; 2] =
    [r"^\.forklift(/.*)?$", r"(^|/)\.forklift\.tmp~[0-9]+-[0-9]+(/.*)?$"];

/// The path separator used in warehouse-internal paths (inventory keys, metadata entries,
/// object store paths). This is always `/`, on every platform: keys written on one platform
/// must parse identically on another. Note that `Path`/`PathBuf` values converted to strings
/// use the *native* separator (`\` on Windows), so native path strings must never be used as
/// warehouse keys directly — convert them through `WarehousePath` instead.
pub const PATH_SEPARATOR: &str = "/";
pub const PATH_SEPARATOR_CHAR: char = '/';

/// The folder under the inventory root that holds the shard store: one folder per directory key,
/// addressed by [`shard_address`], each holding that directory's data file.
pub const FOLDER_NAME_INVENTORY_STORE: &str = "inv_";

/// The name of the inventory data file.
pub const FILE_NAME_INVENTORY_DATA: &str = "data";

/// The name of the inventory metadata file.
pub const FILE_NAME_INVENTORY_METADATA: &str = "metadata";
/// The record kind and format version of the inventory metadata file (see [`record_utils`]).
pub const INVENTORY_METADATA_RECORD: &str = "inventory-metadata";
/// Version 2 is the hash-addressed shard store (see [`get_inventory_folder_for_key`]). The version
/// doubles as the layout marker: a version-1 warehouse keeps its shards at paths this layout never
/// reads, so [`get_inventory_store_root`] refuses it rather than reading every directory as
/// unstaged.
pub const INVENTORY_METADATA_VERSION: u32 = 3;

/// Create a folder if it does not exist yet.
/// All folders in the given path will be created (if they don't exist already).
/// It is safe to call this function with a path that already exists,
/// no action will be taken in that case.
///
/// # Arguments
/// * `name` - The name of the folder to create.
///
/// # Returns
/// * `Ok(true)`    - If the folder was created.
/// * `Ok(false)`   - If the folder already existed.
/// * `Err(String)` - If an error occurred while creating (or checking) the folder.
pub fn create_folder_if_not_exists(path: &Path) -> Result<bool, String> {
    let does_exist = Path::new(path).try_exists().map_err(|e| {
        format!("Error while checking if folder \"{}\" exists: {}", path.to_string_lossy(), e)
    })?;

    if !does_exist {
        std::fs::create_dir_all(path).map_err(|e| {
            format!("Error while creating folder \"{}\": {}", path.to_string_lossy(), e)
        })?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// One thread's memo of a root: the scope fingerprint it was resolved under, and the root.
type RootMemo = std::cell::RefCell<Option<((u64, u64), PathBuf)>>;

/// Resolve a shared `.forklift/<folder>` root, memoized in `memo` against the storage-root scope
/// fingerprint ([`globals::scope_fingerprint`]).
///
/// A hot read path resolves a root on every object access (for the pack-registry key, the
/// read-cache key, the graph-shard key), and each resolution reads the bay-context lock and
/// rebuilds the path. This returns a clone of the cached path while the scope is unchanged and
/// recomputes the instant it changes — so a server switching warehouses (or a bay entered
/// mid-process) is never served a stale root, while a walk within one scope pays the cost once.
///
/// The root is `forklift_root().join(folder)`, a path and never a string, so it is the folder the
/// [`DurablePath`] constructors write in whatever the root's name: a lossy string of a root whose
/// name is not UTF-8 named another folder.
fn memoized_root(memo: &'static std::thread::LocalKey<RootMemo>, folder: &str) -> PathBuf {
    let fingerprint = crate::globals::scope_fingerprint();
    memo.with(|memo| {
        let mut memo = memo.borrow_mut();
        if let Some((cached_fingerprint, root)) = memo.as_ref() {
            if *cached_fingerprint == fingerprint {
                return root.clone();
            }
        }
        let root = forklift_root().join(folder);
        *memo = Some((fingerprint, root.clone()));
        root
    })
}

/// Get the path to the "objects root" folder — memoized per scope (see [`memoized_root`]).
///
/// # Returns
/// * The path to the "objects root" folder.
pub fn get_path_objects_root() -> PathBuf {
    thread_local! {
        static MEMO: RootMemo = const { std::cell::RefCell::new(None) };
    }
    memoized_root(&MEMO, FOLDER_NAME_OBJECTS_ROOT)
}

/// Get the path to the "inventory root" folder.
/// This folder is used for storing inventory files.
///
/// # Returns
/// * The path to the "inventory root" folder.
pub fn get_path_inventory_root() -> PathBuf {
    // The inventory is bay-local: each bay stages independently. Built as a path, never through a
    // string, so it is the folder the `DurablePath` constructors write in, whatever the root's name.
    bay_root().join(FOLDER_NAME_INVENTORY_ROOT)
}

/// Get the path to the commit-graph root folder (the sharded, self-healing DAG cache, §B).
///
/// It lives next to `objects` under the shared forklift root — ancestry is warehouse-global,
/// so every bay reads the same graph — and is sharded by parcel-hash prefix underneath.
///
/// # Returns
/// * The path to the "graph root" folder.
pub fn get_path_graph_root() -> PathBuf {
    thread_local! {
        static MEMO: RootMemo = const { std::cell::RefCell::new(None) };
    }
    memoized_root(&MEMO, FOLDER_NAME_GRAPH_ROOT)
}

/// Whether `hash` is shaped like an object hash *or a prefix of one*: long enough to carve a
/// fan-out folder off of, and every character a lowercase hex digit. A full hash is
/// [`crate::util::object_utils::is_object_hash`].
///
/// Lowercase only, because loose objects are written under the lowercase spelling: an uppercase
/// path would find the object on a case-insensitive file system and miss it on a case-sensitive
/// one, while the pack index decodes the hash to bytes and finds it on both. Refusing every other
/// spelling here keeps the two stores agreeing. A caller holding a user-typed hash lowercases it
/// at that boundary (`pallet_utils::resolve_revision`). This is the one rule
/// [`get_path_for_object`] enforces (and the only one — it does not check length against any
/// particular digest's width), pulled out so a caller that needs to know *whether* a string is
/// hash-shaped, without wanting the path or the error string, has something to call instead of
/// re-deriving the condition (or, worse, inferring it from [`get_path_for_object`]'s `Err` text).
///
/// # Arguments
/// * `hash` - The candidate string.
///
/// # Returns
/// * `true`  - If `hash` is shaped like an object hash or a prefix of one.
/// * `false` - Otherwise (too short, or not all lowercase hex digits).
pub fn is_object_hash_or_prefix(hash: &str) -> bool {
    hash.len() > OBJECT_HASH_FOLDER_PATH_CHARACTERS && is_lowercase_hex(hash)
}

/// Whether `name`, as a listing of `objects/` returns it, may be an object fan-out folder: two hex
/// digits in either case. The pack folder and anything else are not. The loose-store sweeps
/// (`gc`, `compact`, a heal's restage listing) then pass each entry inside through
/// [`canonical_loose_entry`], which decides what a spelling other than lowercase holds.
pub fn is_fan_out_folder_name(name: &str) -> bool {
    name.len() == OBJECT_HASH_FOLDER_PATH_CHARACTERS && name.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The spelling [`get_path_for_object`] gives a listed loose-store entry, `(folder, file)`, if
/// that path opens this very entry; `None` if it does not.
///
/// The path builder writes lowercase, yet a folder or file spelled otherwise (`AB`, `CDEF…`) can
/// turn up. On a case-insensitive file system the lowercase path opens it, so it *is* the object:
/// gc must keep it while it is live, compact must pack it, and a store-wide heal must restage it,
/// all under the lowercase hash. On a case-sensitive one the store never opens it, so a sweep
/// leaves it alone. Which of the two holds is read from the entry's identity rather than guessed
/// from the platform. An entry already spelled in lowercase is its own answer, at no cost.
///
/// # Arguments
/// * `folder`    - The fan-out folder's path, as listed.
/// * `file_name` - The entry's name inside it, as listed.
///
/// # Returns
/// * `Some((String, String))` - The folder and file name the path builder spells.
/// * `None`                   - The path builder's spelling does not reach this entry, or either
///   spelling could not be read: a sweep leaves alone what it cannot
///   place. A caller that answers for the whole store reads
///   [`judged_loose_entry`] instead.
pub fn canonical_loose_entry(folder: &Path, file_name: &str) -> Option<(String, String)> {
    judged_loose_entry(folder, file_name).ok().flatten()
}

/// [`canonical_loose_entry`], with a spelling that could not be read told apart from one that is
/// not there.
///
/// # Returns
/// * `Ok(Some((String, String)))` - The folder and file name the path builder spells.
/// * `Ok(None)`                   - The path builder's spelling does not reach this entry: it is
///   absent under one of the two spellings, or both open different
///   entries.
/// * `Err(String)`                - If either spelling could not be read, so whether it is this
///   object is unknown.
pub fn judged_loose_entry(
    folder: &Path,
    file_name: &str,
) -> Result<Option<(String, String)>, String> {
    let Some(folder_name) = folder.file_name().and_then(|name| name.to_str()) else {
        return Ok(None);
    };
    let lower_folder = folder_name.to_ascii_lowercase();
    let lower_file = file_name.to_ascii_lowercase();

    if lower_folder == folder_name && lower_file == file_name {
        return Ok(Some((lower_folder, lower_file)));
    }

    let unread = |path: &Path, error: String| {
        format!("The object store entry {} could not be read: {}", path.display(), error)
    };
    let identity = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            get_device_and_inode(path, &metadata).map(Some).map_err(|error| unread(path, error))
        }
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(unread(path, error.to_string())),
    };
    let Some(listed) = identity(&folder.join(file_name))? else {
        return Ok(None);
    };
    let Some(spelled) = identity(&folder.with_file_name(&lower_folder).join(&lower_file))? else {
        return Ok(None);
    };

    Ok((listed == spelled).then_some((lower_folder, lower_file)))
}

/// Every byte of `text` is `0-9` or `a-f`.
pub(crate) fn is_lowercase_hex(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Get the path and file name for an object.
///
/// # Arguments
/// * `hash` - The hash of the object.
///
/// # Returns
/// * The path to the folder where the object is stored: the objects root's fan-out folder, built
///   on [`forklift_root`] (relative only when no storage-root scope or bay is entered).
/// * The file name of the object.
///
/// # Example
/// ```
/// use forklift_core::util::file_utils::{get_path_for_object, get_path_objects_root};
///
/// let (path, file_name) = get_path_for_object("9028a15ad613bcd9853a3e780cfe3c78361b56ce95a2430484ba75ade5198cdc").unwrap();
///
/// // In this example we assume that the objects root folder
/// // is ".forklift/objects", which is the
/// // case at the time of writing this example.
/// assert_eq!(get_path_objects_root(), std::path::PathBuf::from(".forklift/objects"));
///
/// assert_eq!(path, std::path::PathBuf::from(".forklift/objects/90"));
///
/// assert_eq!(file_name, String::from("28a15ad613bcd9853a3e780cfe3c78361b56ce95a2430484ba75ade5198cdc"));
/// ```
pub fn get_path_for_object(hash: &str) -> Result<(PathBuf, String), String> {
    // A corrupted or hand-entered hash must produce an error instead of a panic
    // (or a bogus path outside the object fan-out folders).
    if !is_object_hash_or_prefix(hash) {
        return Err(format!("\"{}\" is not a valid object hash.", hash));
    }

    let mut path = get_path_objects_root();
    for part in hash.as_bytes()[0..OBJECT_HASH_FOLDER_PATH_CHARACTERS].chunks(2) {
        // Lowercase hex digits only (checked above), so every chunk is its own UTF-8 name.
        path.push(std::str::from_utf8(part).expect("a hex digit is ASCII"));
    }

    Ok((path, hash[OBJECT_HASH_FOLDER_PATH_CHARACTERS..].to_string()))
}

/// The loose file of the object `hash`: [`get_path_for_object`]'s folder joined with its file
/// name, the path [`DurablePath::loose_object`] writes.
pub fn get_path_for_object_file(hash: &str) -> Result<PathBuf, String> {
    let (folder, file_name) = get_path_for_object(hash)?;
    Ok(folder.join(file_name))
}

/// Recover the object hash a loose object's final on-disk path encodes — the exact inverse of
/// [`get_path_for_object`]. It reads only the last two names, so it is sound only over a path
/// already known to have a loose object's shape (one the loose-store walk listed, or one a matched
/// taint shape declares). Other recorded paths can end in the same shape: a
/// nested pallet ref `pallets/fe/add` reads as `feadd`. A path a taint recorded is read with
/// [`heal_utils::loose_object_hash`](crate::util::heal_utils::loose_object_hash), which matches
/// the whole declared shape first.
///
/// # Returns
/// * `Some(String)` - The hash, if `path`'s last two components have the `<2 hex chars>/<rest>`
///   fan-out shape [`get_path_for_object`] produces (lowercase hex only).
/// * `None`         - `path` does not have that shape (not an object path, or corrupt).
pub fn hash_from_object_path(path: &Path) -> Option<String> {
    let file_name = path.file_name()?.to_str()?;
    let folder_name = path.parent()?.file_name()?.to_str()?;

    if folder_name.len() != OBJECT_HASH_FOLDER_PATH_CHARACTERS {
        return None;
    }

    let candidate = format!("{}{}", folder_name, file_name);

    is_lowercase_hex(&candidate).then_some(candidate)
}

/// Whether writes fsync for durability. Durable by default; set `FORKLIFT_FSYNC` to `0`, `off`,
/// `false`, or `no` to skip every fsync — a throughput escape hatch for bulk, disposable work
/// (large imports, test fixtures, CI) where a mid-run crash just means re-running the whole
/// operation. Read once and cached, because durability is a *process-wide* policy: the server head
/// serves many warehouses in one process, so it must not hang off a per-warehouse config lookup on
/// the write hot path.
///
/// This crate's own unit tests are the exception: they skip every sync unless a test holds
/// [`real_syncs`].
pub fn fsync_enabled() -> bool {
    #[cfg(test)]
    if REAL_SYNCS.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        return false;
    }

    fsync_setting()
}

/// The `FORKLIFT_FSYNC` setting, read once.
fn fsync_setting() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| parse_fsync_setting(std::env::var("FORKLIFT_FSYNC").ok().as_deref()))
}

/// How many [`RealSyncs`] guards are alive in this process.
#[cfg(test)]
static REAL_SYNCS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Runs real syncs while the returned guard lives. This crate's unit tests skip every sync
/// otherwise: under a parallel run every sync waits on all the others, so a test that took 0.1 s
/// alone took 14 s in the full suite. A test that checks a sync call site's behaviour (that it
/// syncs, what a failed sync does, a barrier count) holds one. The sync fault rigs hold one for
/// as long as they are armed, so a test that arms a sync fault always runs real syncs.
///
/// The switch is process-wide, so syncs run on every thread while any guard lives, including
/// threads the code under test spawns. Under nextest each test is its own process; under
/// `cargo test` other tests running at the same time sync too, which costs time and changes
/// nothing else.
///
/// Panics when `FORKLIFT_FSYNC` turns fsync off, since the test holding the guard would then
/// pass without running the syncs it exists for.
#[cfg(test)]
pub(crate) fn real_syncs() -> RealSyncs {
    assert!(
        fsync_setting(),
        "FORKLIFT_FSYNC turns fsync off, and this test needs real syncs; unset it"
    );
    REAL_SYNCS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    RealSyncs { _private: () }
}

/// The guard [`real_syncs`] returns; dropping it ends its hold on real syncs.
#[cfg(test)]
pub(crate) struct RealSyncs {
    _private: (),
}

#[cfg(test)]
impl Drop for RealSyncs {
    fn drop(&mut self) {
        REAL_SYNCS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Parse a `FORKLIFT_FSYNC` value: absent — or anything other than an explicit off token — means
/// durability stays on. Split out from [`fsync_enabled`] so it is testable without the process-wide
/// env read and its cache.
fn parse_fsync_setting(value: Option<&str>) -> bool {
    match value {
        Some(v) => !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "off" | "false" | "no"),
        None => true,
    }
}

/// Process-wide count of durability barriers actually paid (DESIGN.html §5.0 D item 10) — one per
/// completed immediate write ([`write_file_atomically`], outside an active bulk session) or one
/// per completed [`run_write_barrier`] call (the shared implementation behind both
/// [`WriteBatch::finish`] and [`BulkStoreSession::finish`]), incremented exactly once per barrier
/// no matter how many files/objects it covers. Gated by [`fsync_enabled`], like every other step
/// of the barrier it counts (see both increment sites): with fsync off there is no durability
/// wait to amortize, so counting a "barrier" there would count work that never happened. Not a
/// performance feature: a cheap, always-on observability hook — see [`barrier_count`] — that lets
/// the batching work's tests (`crates/forklift/tests/integration/crash_consistency.rs`'s
/// `load_pays_a_constant_number_of_barriers_regardless_of_changed_file_count`, and a maintainer
/// running `FORKLIFT_DEBUG_BARRIER_COUNT=1`) prove a burst of N writes actually collapsed to a
/// constant number of barriers, not just that the resulting state happens to be correct.
static BARRIER_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The current value of the process-wide durability-barrier counter — see [`BARRIER_COUNT`].
pub fn barrier_count() -> u64 {
    BARRIER_COUNT.load(std::sync::atomic::Ordering::Relaxed)
}

/// fsync every file and folder under `dir`, deepest first, then `dir` itself, so renaming `dir`
/// into place publishes it whole: after a power loss it is visible either with everything that was
/// in it or not at all. Links are synced as neither. A no-op when [`fsync_enabled`] is false.
pub fn sync_tree(dir: &Path) -> Result<(), String> {
    if !fsync_enabled() {
        return Ok(());
    }

    let failed = |path: &Path, e: std::io::Error| {
        format!("Error while syncing \"{}\": {}", path.display(), e)
    };

    for entry in std::fs::read_dir(dir).map_err(|e| failed(dir, e))? {
        let entry = entry.map_err(|e| failed(dir, e))?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|e| failed(&path, e))?;

        if file_type.is_dir() {
            sync_tree(&path)?;
        } else if file_type.is_file() {
            // A write handle: Windows refuses to flush a file opened read-only.
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .and_then(|file| file.sync_all())
                .map_err(|e| failed(&path, e))?;
        }
    }

    sync_dir(dir)
}

/// How long [`rename`], [`rename_no_replace`] and the deletes ([`remove_file`], [`remove_dir`],
/// [`remove_dir_all`]) keep retrying an operation that a handle is blocking, and the first and
/// longest delay between attempts (the delay doubles).
const HELD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);
const HELD_FIRST_DELAY: std::time::Duration = std::time::Duration::from_millis(2);
const HELD_MAX_DELAY: std::time::Duration = std::time::Duration::from_millis(100);

/// `std::fs::rename`, retried while an open handle blocks it. Every rename in the workspace goes
/// through here or [`rename_no_replace`]; clippy refuses a bare `std::fs::rename`.
///
/// On Windows, a rename fails while a handle on the source or the target lacks
/// `FILE_SHARE_DELETE` — an editor, a search indexer or an antivirus scanner reading the file —
/// and also while one is open on a file inside a folder being renamed. Those holds are usually
/// brief, so the rename is retried with a doubling delay for up to [`HELD_DEADLINE`]. Any
/// other error returns at once, and a hold that outlasts the deadline returns its last error
/// unchanged. A hold this process keeps itself is waited out too, and fails the same way.
///
/// A retry is a fresh rename against whatever stands there by then: a caller that checked the
/// target before calling has that check widened by up to the deadline. A held failure whose source
/// is already gone is not retried: a rename that took effect while reporting a hold still reports
/// that hold as a failure, rather than being retried into an unrelated error. A source someone
/// else removes during a wait fails the next attempt with `NotFound`. On Unix an open handle never
/// blocks a rename, and this is a plain `std::fs::rename`.
pub fn rename(from: impl AsRef<Path>, to: impl AsRef<Path>) -> std::io::Result<()> {
    crash_point();
    rename_held(from.as_ref(), to.as_ref())
}

/// [`rename`] without its [`crash_point`], for [`rename_no_replace`]'s fallback, which already
/// passed one for the same rename.
fn rename_held(from: &Path, to: &Path) -> std::io::Result<()> {
    #[allow(clippy::disallowed_methods)] // the one sanctioned call: this is the wrapper
    retry_while_held(
        || std::fs::rename(from, to),
        is_held_by_another_process,
        || path_remains(from),
    )
}

/// The exit code of a process that stopped at its [`crash_point`].
pub const CRASH_POINT_EXIT_CODE: i32 = 86;

/// Undocumented, test-only debug hook, compiled into debug builds only: a release build has an
/// empty body here and never reads the variable. A release build with debug assertions turned on
/// would carry it, and `bin/check-release-binary`, which the release and Proof Load workflows run,
/// fails a binary that holds its name. Gated on `debug_assertions` rather than a cargo feature,
/// because a feature only the tests enable would build the workspace twice, once for `cargo build`
/// and once for `cargo test`.
///
/// In a debug build, under `FORKLIFT_DEBUG_CRASH_AT_RENAME=N` (N from 1; any other value is
/// ignored), the process exits with [`CRASH_POINT_EXIT_CODE`] just before its Nth rename,
/// running no destructor, so it leaves the store as a crash there would: this rename and
/// every later one did not land. A rename another thread started earlier and has not finished may
/// or may not land, as in a real crash, and when threads rename concurrently which rename is the
/// Nth is up to the scheduler.
///
/// Every publish of a file goes through [`rename`] or [`rename_no_replace`], so stepping N from 1
/// until a run completes stops a command once at each of its publishes, in its own order where it
/// publishes from one thread, instead of wherever a kill at a guessed delay happens to land. What
/// it does not stop between are steps that are not renames: a file written or removed in place.
/// And an exit keeps everything the kernel already holds, so it models a process crash, not a
/// power loss: the order of the syncs is not what it checks.
fn crash_point() {
    // One gate over the whole hook, statics included, so a release build holds none of it.
    #[cfg(debug_assertions)]
    {
        static AT: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
        // Renames this process has started.
        static RENAME_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        let at = AT.get_or_init(|| {
            std::env::var("FORKLIFT_DEBUG_CRASH_AT_RENAME")
                .ok()
                .and_then(|n| n.parse().ok())
                .filter(|&n| n > 0)
        });

        if let Some(at) = *at {
            let nth = RENAME_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;

            if nth == at {
                std::process::exit(CRASH_POINT_EXIT_CODE);
            }

            // Another thread's rename past the crash point must not land while the exit runs.
            if nth > at {
                loop {
                    std::thread::park();
                }
            }
        }
    }
}

/// Whether a path still stands: a rename's source another attempt can still move, or a delete's
/// target another attempt can still remove.
fn path_remains(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// `std::fs::remove_file`, retried while an open handle blocks it. Every file delete in the
/// workspace goes through here; clippy refuses a bare `std::fs::remove_file`.
///
/// On Windows, a delete fails with `ERROR_SHARING_VIOLATION` while any handle on the file lacks
/// `FILE_SHARE_DELETE`, which an editor, a search indexer or an antivirus scanner reading it
/// usually does. Like [`rename`], the delete is retried with a doubling delay for up to
/// [`HELD_DEADLINE`]; any other error returns at once, a hold that outlasts the deadline returns
/// its last error unchanged, a held failure whose path is already gone is not retried, and a retry
/// that finds the path gone (another process removed it meanwhile) succeeds. Writes and truncating
/// opens are not retried: a handle that shares reading and writing but not delete lets them
/// through, and only one that refuses writing too stops them. On Unix this is a plain
/// `std::fs::remove_file`.
///
/// On Windows a link to a folder is not a file: this refuses it with `ERROR_ACCESS_DENIED`, which
/// reads as held and so waits out the deadline. Remove an entry that may be one with
/// [`remove_entry_unfollowed`].
pub fn remove_file(path: impl AsRef<Path>) -> std::io::Result<()> {
    #[allow(clippy::disallowed_methods)] // the one sanctioned call: this is the wrapper
    delete_while_held(path.as_ref(), |path| std::fs::remove_file(path))
}

/// `std::fs::remove_dir`, retried while an open handle blocks it, as [`remove_file`] retries. On
/// Windows a handle on the folder itself without `FILE_SHARE_DELETE` (a shell or a file manager
/// open in it) refuses its removal.
pub fn remove_dir(path: impl AsRef<Path>) -> std::io::Result<()> {
    #[allow(clippy::disallowed_methods)] // the one sanctioned call: this is the wrapper
    delete_while_held(path.as_ref(), |path| std::fs::remove_dir(path))
}

/// `std::fs::remove_dir_all`, retried while an open handle blocks it, as [`remove_file`] retries.
/// On Windows, a held file anywhere in the tree, or a held folder, fails the whole removal; each
/// retry starts again over what is left. Once the path is gone, a held failure is not retried.
pub fn remove_dir_all(path: impl AsRef<Path>) -> std::io::Result<()> {
    #[allow(clippy::disallowed_methods)] // the one sanctioned call: this is the wrapper
    delete_while_held(path.as_ref(), |path| std::fs::remove_dir_all(path))
}

/// Remove the entry at `path`, of type `file_type`, without following it: a real folder with
/// everything in it, a link to a folder (or a junction) as the folder entry Windows takes it for,
/// and anything else as a file. Asking the platform by type, rather than trying `remove_file` and
/// falling back, keeps a folder link on Windows from waiting out [`HELD_DEADLINE`] on the
/// `ERROR_ACCESS_DENIED` its `remove_file` returns.
pub fn remove_entry_unfollowed(
    path: impl AsRef<Path>,
    file_type: std::fs::FileType,
) -> std::io::Result<()> {
    let path = path.as_ref();
    if file_type.is_dir() {
        remove_dir_all(path)
    } else if is_folder_link(file_type) {
        remove_dir(path)
    } else {
        remove_file(path)
    }
}

/// Create a symbolic link at `link` to `target`, on every platform: Windows needs to know whether
/// the link stands for a folder (`is_dir`). For tests only.
#[cfg(test)]
pub(crate) fn link_for_test(target: &Path, link: &Path, is_dir: bool) {
    #[cfg(unix)]
    {
        let _ = is_dir;
        std::os::unix::fs::symlink(target, link).unwrap();
    }
    #[cfg(windows)]
    if is_dir {
        std::os::windows::fs::symlink_dir(target, link).unwrap();
    } else {
        std::os::windows::fs::symlink_file(target, link).unwrap();
    }
}

/// Remove the file or link at `path` without following it, as [`remove_entry_unfollowed`] does,
/// for a caller that never means to remove a real folder: one there is refused at once with
/// `IsADirectory`, never waited on.
pub fn remove_file_or_link(path: impl AsRef<Path>) -> std::io::Result<()> {
    let path = path.as_ref();
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => Err(std::io::Error::new(
            std::io::ErrorKind::IsADirectory,
            "a folder, not a file or a link",
        )),
        Ok(metadata) => remove_entry_unfollowed(path, metadata.file_type()),
        Err(error) => Err(error),
    }
}

/// Whether `file_type` is a link Windows removes as a folder: a directory symlink or a junction.
#[cfg(windows)]
pub(crate) fn is_folder_link(file_type: std::fs::FileType) -> bool {
    std::os::windows::fs::FileTypeExt::is_symlink_dir(&file_type)
}

#[cfg(not(windows))]
fn is_folder_link(_file_type: std::fs::FileType) -> bool {
    false
}

/// Run the delete `op` on `path` through [`retry_while_held`]. A retry that fails `NotFound`
/// counts as success: the path stood when the held failure was judged and is gone now, which is
/// the state this call was asked for. (Should a parent have been renamed away meanwhile, the
/// entry survives under the new name; a held file blocks that rename, so only the last sleep is
/// exposed.)
fn delete_while_held(
    path: &Path,
    op: impl Fn(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    delete_while_held_when(path, op, is_held_by_another_process)
}

/// [`delete_while_held`] with the held classifier given, so the retry rules run on every platform.
fn delete_while_held_when(
    path: &Path,
    op: impl Fn(&Path) -> std::io::Result<()>,
    is_held: impl Fn(&std::io::Error) -> bool,
) -> std::io::Result<()> {
    let mut first = true;
    retry_while_held(
        || match (op(path), std::mem::replace(&mut first, false)) {
            (Err(error), false) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            (result, _) => result,
        },
        is_held,
        || path_remains(path),
    )
}

/// Whether a failed rename or delete was refused because a handle (another process's, or this
/// process's own) forbids it. Windows reports a hold on a rename's target as `ERROR_ACCESS_DENIED`
/// and one on its source, or on a file being deleted, as `ERROR_SHARING_VIOLATION`;
/// `ERROR_LOCK_VIOLATION` is a byte-range lock. `ERROR_ACCESS_DENIED` is also a genuine permission
/// refusal, which a retry cannot help: that case costs [`HELD_DEADLINE`] before failing with
/// the same error.
#[cfg(windows)]
fn is_held_by_another_process(error: &std::io::Error) -> bool {
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
    };

    matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
    )
}

#[cfg(not(windows))]
fn is_held_by_another_process(_error: &std::io::Error) -> bool {
    false
}

/// Run `attempt` until it succeeds, fails with an error `is_held` rejects, finds `retryable` false
/// after a held failure, or [`HELD_DEADLINE`] has passed since the first attempt; the result
/// is the last attempt's.
fn retry_while_held<T>(
    mut attempt: impl FnMut() -> std::io::Result<T>,
    is_held: impl Fn(&std::io::Error) -> bool,
    retryable: impl Fn() -> bool,
) -> std::io::Result<T> {
    let started = std::time::Instant::now();
    let mut delay = HELD_FIRST_DELAY;

    loop {
        match attempt() {
            Err(error) if is_held(&error) && started.elapsed() < HELD_DEADLINE && retryable() => {
                std::thread::sleep(delay);
                delay = (delay * 2).min(HELD_MAX_DELAY);
            }
            result => return result,
        }
    }
}

/// Rename `from` to `to` only if nothing stands at `to`; otherwise fail with `AlreadyExists` and
/// leave both alone. Atomic where the platform offers it (`renamex_np` with `RENAME_EXCL` on
/// macOS, `renameat2` with `RENAME_NOREPLACE` on Linux, `MoveFileExW` without
/// `MOVEFILE_REPLACE_EXISTING` on Windows, where a rename a handle blocks is retried as [`rename`]
/// retries it). On another Unix, and on a volume that refuses the flag, a check runs just before a
/// plain rename, so a file or an empty folder created between the two is replaced.
pub fn rename_no_replace(from: &Path, to: &Path) -> std::io::Result<()> {
    crash_point();

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS};
        use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

        let (w_from, w_to) = (crate::globals::wide_path(from)?, crate::globals::wide_path(to)?);

        let moved = retry_while_held(
            || match unsafe { MoveFileExW(w_from.as_ptr(), w_to.as_ptr(), 0) } {
                0 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            },
            is_held_by_another_process,
            || path_remains(from),
        );

        match moved {
            Err(error)
                if matches!(
                    error.raw_os_error().map(|code| code as u32),
                    Some(ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS)
                ) =>
            {
                Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists))
            }
            moved => moved,
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::os::unix::ffi::OsStrExt;

        let c_path = |path: &Path| {
            std::ffi::CString::new(path.as_os_str().as_bytes())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
        };
        let (c_from, c_to) = (c_path(from)?, c_path(to)?);

        #[cfg(target_os = "macos")]
        let renamed =
            unsafe { libc::renamex_np(c_from.as_ptr(), c_to.as_ptr(), libc::RENAME_EXCL) };

        // By number: musl, which the release binaries link, has no wrapper for it.
        #[cfg(target_os = "linux")]
        let renamed = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                c_from.as_ptr(),
                libc::AT_FDCWD,
                c_to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };

        if renamed == 0 {
            return Ok(());
        }

        let error = std::io::Error::last_os_error();

        if !matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOTSUP | libc::ENOSYS)) {
            return Err(error);
        }
    }

    #[cfg(not(windows))]
    match std::fs::symlink_metadata(to) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => rename_held(from, to),
        Ok(_) => Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists)),
        Err(e) => Err(e),
    }
}

/// The folders strictly above `dir`, nearest first, up to and including the storage root
/// ([`forklift_root`]). Empty when `dir` is the root itself or lies outside it.
///
/// A folder's own entry lives in its parent, so a file synced into a folder that a power loss
/// drops is lost with it. Syncing these too makes a folder created on the way to a write durable,
/// whoever created it: a folder found already present may have been made by a writer that never
/// finished syncing its parent, or by a process that died first. The bound is the root's path,
/// never a folder name, because a pallet or bay name may itself contain a `.forklift` component.
///
/// The comparison is by spelling, so `dir` must be spelled from [`forklift_root`]; a caller that
/// names its folders from a root of its own passes that root to [`ancestors_within`] instead.
#[cfg(unix)]
pub(crate) fn ancestors_to_storage_root(dir: &Path) -> Vec<PathBuf> {
    ancestors_within(dir, &forklift_root())
}

/// The folders strictly above `dir`, nearest first, up to and including `root`, compared by
/// spelling. Empty when `dir` is `root` itself or is not spelled under it.
#[cfg(unix)]
pub(crate) fn ancestors_within(dir: &Path, root: &Path) -> Vec<PathBuf> {
    dir.ancestors()
        .skip(1)
        .take_while(|folder| folder.starts_with(root))
        .map(Path::to_path_buf)
        .collect()
}

/// `folders` together with every folder between each of them and the storage root (see
/// [`ancestors_to_storage_root`]), each once.
#[cfg(unix)]
pub(crate) fn with_ancestors_to_storage_root(folders: &BTreeSet<PathBuf>) -> BTreeSet<PathBuf> {
    folders
        .iter()
        .flat_map(|folder| std::iter::once(folder.clone()).chain(ancestors_to_storage_root(folder)))
        .collect()
}

/// fsync a directory so a create/rename/unlink inside it is durable across power loss, not merely a
/// process crash. Renaming a file into place makes its *contents* reachable, but the directory
/// entry recording the new name is itself only on disk once the directory is fsynced — without this
/// a post-crash directory could be missing an object, ref, or pack whose data was already synced.
///
/// Every folder above `dir` up to the storage root is fsynced first
/// ([`sync_ancestors_to_storage_root`]), and `dir` itself last ([`sync_dir_alone`]), whose
/// `sync_all` flushes the device on macOS for them all. Best-effort across the chain, like the
/// batched syncs: `dir` is attempted even after an ancestor fails, and the first error is returned.
///
/// A no-op when [`fsync_enabled`] is false, and on non-Unix targets, where a directory handle
/// cannot be opened for `sync_all` (NTFS gives the ordering this buys on other filesystems).
pub fn sync_dir(dir: &Path) -> Result<(), String> {
    sync_dir_within(dir, &forklift_root())
}

/// [`sync_dir`] with the walk bounded by `root` instead of [`forklift_root`], for a caller that
/// spells its folders from a root of its own (see [`ancestors_within`]).
pub(crate) fn sync_dir_within(dir: &Path, root: &Path) -> Result<(), String> {
    let ancestors = sync_ancestors_within(dir, root);
    let leaf = sync_dir_alone(dir);

    ancestors.and(leaf)
}

/// A plain fsync of every folder above `dir` up to the storage root (see
/// [`ancestors_to_storage_root`]), nearest first, with no device flush of its own. Every folder is
/// attempted; the first error is returned. For a caller whose `dir` may itself be gone, such as a
/// folder a removal took with it: its parent's entry change still needs syncing.
pub(crate) fn sync_ancestors_to_storage_root(dir: &Path) -> Result<(), String> {
    sync_ancestors_within(dir, &forklift_root())
}

/// [`sync_ancestors_to_storage_root`] with the walk bounded by `root` (see [`ancestors_within`]).
pub(crate) fn sync_ancestors_within(dir: &Path, root: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        if !fsync_enabled() {
            return Ok(());
        }

        let mut first_error: Option<String> = None;

        for ancestor in ancestors_within(dir, root) {
            #[cfg(test)]
            if let Some(injected) = injected_sync_dir_fault(&ancestor) {
                first_error.get_or_insert(injected);
                continue;
            }

            if let Err(e) = plain_fsync_dir(&ancestor) {
                first_error.get_or_insert(e);
            }
        }

        match first_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, root);
        Ok(())
    }
}

/// [`sync_dir`] for `dir` alone, without the folders above it. Only for the taint folder, whose
/// record must survive the very ancestor failure it is recording.
pub(crate) fn sync_dir_alone(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        if !fsync_enabled() {
            return Ok(());
        }

        #[cfg(test)]
        if let Some(injected) = injected_sync_dir_fault(dir) {
            return Err(injected);
        }

        std::fs::File::open(dir).and_then(|handle| handle.sync_all()).map_err(|e| {
            format!("Error while syncing directory \"{}\": {}", dir.to_string_lossy(), e)
        })
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Record `folder` with [`SYNC_DIR_FAULT`], and the injected error if it is armed to fail.
#[cfg(all(test, unix))]
fn injected_sync_dir_fault(folder: &Path) -> Option<String> {
    SYNC_DIR_FAULT.with(|f| {
        let mut f = f.borrow_mut();
        f.attempted.push(folder.to_path_buf());
        // A delayed guard lets its first matches through; a limited one fails only its first
        // failing matches; an unlimited one fails every match.
        let passes = || {
            SYNC_DIR_MATCHES_TO_PASS.with(|pass| match pass.get() {
                0 => false,
                n => {
                    pass.set(n - 1);
                    true
                }
            })
        };
        let fails = f.fails(folder)
            && !passes()
            && SYNC_DIR_FAULTS_LEFT.with(|left| match left.get() {
                None => true,
                Some(0) => false,
                Some(n) => {
                    left.set(Some(n - 1));
                    true
                }
            });
        fails.then(|| {
            format!("injected directory-sync failure for \"{}\"", folder.to_string_lossy())
        })
    })
}

#[cfg(test)]
thread_local! {
    /// Test-only fault injection for [`sync_dir`] itself (the single-directory case — the
    /// immediate write path's own sync and the pack write's own sync both call it directly,
    /// unlike the batched barrier's aggregated [`sync_touched_directories`], which has its own
    /// separate rig, [`DIR_SYNC_FAULT`]). Same shape as that rig: records every directory path
    /// it is asked to sync, in call order, and can be armed to fail for paths containing a given
    /// substring instead of touching the filesystem. `pub(crate)`-visible guard/accessor below so
    /// `pack_utils`'s tests (a different module, same crate, same `--cfg test` unit-test binary)
    /// can drive it too.
    static SYNC_DIR_FAULT: std::cell::RefCell<DirSyncFaultState> =
        const { std::cell::RefCell::new(DirSyncFaultState { attempted: Vec::new(), fail_needle: None, fail_exact: false }) };

    /// How many more matches [`SYNC_DIR_FAULT`] fails, when it is limited
    /// ([`SyncDirFaultGuard::failing_exactly_once`]); `None` fails every match.
    static SYNC_DIR_FAULTS_LEFT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };

    /// How many more matches [`SYNC_DIR_FAULT`] lets through before it fails one
    /// ([`SyncDirFaultGuard::failing_exactly_after`]).
    static SYNC_DIR_MATCHES_TO_PASS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// RAII scope for [`SYNC_DIR_FAULT`]: both construction and `Drop` reset this thread's state, so
/// neither a stale guard from a previous test on a reused thread, nor this guard's own arming
/// once the test that created it is done, can bleed into another test. `pub(crate)` for the same
/// cross-module reason as [`SYNC_DIR_FAULT`] itself.
#[cfg(test)]
pub(crate) struct SyncDirFaultGuard {
    _syncs: RealSyncs,
}

#[cfg(test)]
impl SyncDirFaultGuard {
    /// Record every directory [`sync_dir`] is asked to sync; fail none of them.
    pub(crate) fn recording() -> Self {
        // Before arming: a panic here must leave nothing armed.
        let syncs = real_syncs();
        reset_sync_dir_counters();
        SYNC_DIR_FAULT.with(|f| {
            *f.borrow_mut() =
                DirSyncFaultState { attempted: Vec::new(), fail_needle: None, fail_exact: false }
        });
        SyncDirFaultGuard { _syncs: syncs }
    }

    /// Record every directory, and fail (with a distinctive error, no filesystem access) any
    /// whose path contains `needle`.
    #[cfg(unix)]
    pub(crate) fn failing(needle: &str) -> Self {
        // Before arming: a panic here must leave nothing armed.
        let syncs = real_syncs();
        reset_sync_dir_counters();
        SYNC_DIR_FAULT.with(|f| {
            *f.borrow_mut() = DirSyncFaultState {
                attempted: Vec::new(),
                fail_needle: Some(needle.to_string()),
                fail_exact: false,
            }
        });
        SyncDirFaultGuard { _syncs: syncs }
    }

    /// Record every directory, and fail only `dir` itself (see
    /// [`DirSyncFaultGuard::failing_exactly`]).
    pub(crate) fn failing_exactly(dir: &Path) -> Self {
        // Before arming: a panic here must leave nothing armed.
        let syncs = real_syncs();
        reset_sync_dir_counters();
        SYNC_DIR_FAULT.with(|f| {
            *f.borrow_mut() = DirSyncFaultState {
                attempted: Vec::new(),
                fail_needle: Some(dir.to_string_lossy().into_owned()),
                fail_exact: true,
            }
        });
        SyncDirFaultGuard { _syncs: syncs }
    }

    /// Record every directory, and fail only the first sync of `dir` itself: a later sync of it,
    /// such as a retry, succeeds.
    #[cfg(unix)]
    pub(crate) fn failing_exactly_once(dir: &Path) -> Self {
        let guard = Self::failing_exactly(dir);
        SYNC_DIR_FAULTS_LEFT.with(|left| left.set(Some(1)));
        guard
    }

    /// Record every directory, let the first `passed` syncs of `dir` itself succeed, and fail
    /// every later one: a fault in a step that syncs `dir` after an earlier step already has.
    pub(crate) fn failing_exactly_after(dir: &Path, passed: usize) -> Self {
        let guard = Self::failing_exactly(dir);
        SYNC_DIR_MATCHES_TO_PASS.with(|pass| pass.set(passed));
        guard
    }
}

/// Clears [`SYNC_DIR_FAULTS_LEFT`] and [`SYNC_DIR_MATCHES_TO_PASS`]: every [`SyncDirFaultGuard`]
/// constructor does, before arming, and so does its `Drop`.
#[cfg(test)]
fn reset_sync_dir_counters() {
    SYNC_DIR_MATCHES_TO_PASS.with(|pass| pass.set(0));
    SYNC_DIR_FAULTS_LEFT.with(|left| left.set(None));
}

#[cfg(test)]
impl Drop for SyncDirFaultGuard {
    fn drop(&mut self) {
        reset_sync_dir_counters();
        SYNC_DIR_FAULT.with(|f| {
            *f.borrow_mut() =
                DirSyncFaultState { attempted: Vec::new(), fail_needle: None, fail_exact: false }
        });
    }
}

/// The directories [`sync_dir`] has been asked to sync on this thread since the current
/// [`SyncDirFaultGuard`] was armed, in call order.
#[cfg(test)]
pub(crate) fn sync_dir_attempts() -> Vec<PathBuf> {
    SYNC_DIR_FAULT.with(|f| f.borrow().attempted.clone())
}

/// The single routine every post-rename directory-sync failure point in this store reports
/// through (a later re-sync of what a rename may have landed goes through
/// [`sync_dir_again_or_taint`] instead, which shares only its failure half): given the already-attempted `Result` of syncing the directory (or directories) a
/// rename just landed in, and the exact FINAL object paths — never a temp, never a parent, the
/// schema [`taint_utils::record_taint`] expects — whose durability that sync was supposed to
/// prove:
///
/// - On failure: records a taint for `final_paths` and returns the sync error, with the taint
///   write's own failure (if any) appended, never substituted — the same append-never-substitute
///   discipline [`run_write_barrier`]'s rename-failure path already uses for its own combined
///   error (see [`taint_after_sync_failure`]).
/// - On success: the durable-taint re-check — refuses if a taint happens to already be standing
///   for the storage root that owns `final_paths`, so a caller only reports `Ok` once both the
///   sync and the re-check have passed (see [`taint_recheck`]). Every recorder that durably
///   records a reference off the back of this call (a pallet head, a parked-list entry) must
///   write that reference only after this returns `Ok`. This re-check comes after the effect, so
///   its refusal is of something already visible; every writer that reaches it also checks before
///   its first effect ([`refuse_if_taint_standing`]), so this one refuses only a taint recorded
///   while the write was in flight, or a taint state it cannot read.
///
/// Both halves are no-ops beyond returning `sync_result` unchanged on failure, or always
/// `Ok(())` on success — unless [`taint_utils::activate`] has been called in this process: both
/// [`taint_utils::record_taint`] and [`taint_utils::read_taints`] (which the re-check goes
/// through) gate themselves on activation, so an unactivated process sees no behavior change
/// from this routine's existence at all.
fn sync_result_or_taint(
    sync_result: Result<(), String>,
    final_paths: &[&Path],
) -> Result<(), String> {
    match sync_result {
        Ok(()) => taint_recheck(final_paths),
        Err(sync_error) => Err(taint_after_sync_failure(sync_error, final_paths)),
    }
}

/// Convenience form of [`sync_result_or_taint`] for the common single-directory case: syncs
/// `dir` and folds the result through the same taint-or-recheck decision. `pub(crate)` so the
/// pack write's own directory sync (`pack_utils`) can share it; the immediate write path below
/// uses it directly.
pub(crate) fn sync_dir_or_taint(dir: &Path, final_paths: &[&DurablePath]) -> Result<(), String> {
    sync_result_or_taint(sync_dir(dir), &final_paths_of(final_paths))
}

/// Sync `dir` again for `final_paths`, which an earlier write reported unsynced and may have
/// landed, or for heal's own first sync after a rename (the pack-index rebuild), recording a
/// taint when this sync fails, through the same
/// [`taint_after_sync_failure`] as [`sync_dir_or_taint`]. Unlike it, there is no standing-taint
/// re-check, so a sync that holds returns `Ok` whatever taint stands, or fails to read: the
/// re-check refuses whenever a taint stands, so for a sync that held it would say only that a
/// taint stands, never what the sync did. It also no longer refuses a taint a sibling process
/// recorded since the write. Its callers: heal, the process resolving taints, while
/// [`SelfTripExemptionGuard`] skips that re-check anyway; and a compensating write or removal
/// ([`write_file_compensating`]), which puts back what stood before its command.
pub(crate) fn sync_dir_again_or_taint(
    dir: &Path,
    final_paths: &[&DurablePath],
) -> Result<(), String> {
    let final_paths = final_paths_of(final_paths);
    sync_dir(dir).map_err(|sync_error| taint_after_sync_failure(sync_error, &final_paths))
}

/// The standing-taint re-check a writer runs before its first effect (a rename into place, or a
/// removal) on `final_paths`, the paths that effect would change: `Err` while a taint stands for
/// their storage root, or its state cannot be read, so a refused write changes nothing. The
/// writer then discards what it staged for them. The re-check after its folder sync stays, for a
/// taint recorded while the write was in flight. [`write_file_atomically`] and
/// [`run_write_barrier`] run the same check themselves.
pub(crate) fn refuse_if_taint_standing(final_paths: &[&DurablePath]) -> Result<(), String> {
    taint_recheck(&final_paths_of(final_paths))
}

fn final_paths_of<'a>(final_paths: &[&'a DurablePath]) -> Vec<&'a Path> {
    final_paths.iter().map(|path| path.as_path()).collect()
}

/// Record a taint for `final_paths` after a directory sync just failed, folding the taint
/// write's own failure (if any) into the returned message — appended after the original sync
/// error, never in its place, so a caller always sees the failure that actually blocked its
/// write first. A no-op recording (the original error returns unchanged) unless
/// [`taint_utils::activate`] has been called in this process — see
/// [`taint_utils::record_taint`]'s own doc comment.
fn taint_after_sync_failure(sync_error: String, final_paths: &[&Path]) -> String {
    #[cfg(test)]
    if TAINT_RECORD_FAULT.with(|fault| fault.get())
        && TAINT_RECORD_FAULTS_LEFT.with(|left| match left.get() {
            None => true,
            Some(0) => false,
            Some(n) => {
                left.set(Some(n - 1));
                true
            }
        })
    {
        return format!("{}{}injected taint-record failure)", sync_error, TAINT_UNRECORDED);
    }

    match taint_utils::record_taint(final_paths) {
        Ok(()) => sync_error,
        Err(taint_error) => format!("{}{}{})", sync_error, TAINT_UNRECORDED, taint_error),
    }
}

#[cfg(test)]
thread_local! {
    /// Makes [`taint_after_sync_failure`] report that the taint could not be recorded, as an
    /// unactivated process's record never fails. See [`TaintRecordFaultGuard`].
    static TAINT_RECORD_FAULT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };

    /// How many more taint records [`TAINT_RECORD_FAULT`] fails
    /// ([`TaintRecordFaultGuard::failing_once`]); `None` fails every one.
    static TAINT_RECORD_FAULTS_LEFT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// RAII scope for [`TAINT_RECORD_FAULT`]: armed while it lives, cleared on construction's
/// failure and on `Drop`, so it never bleeds into another test on a reused thread.
#[cfg(all(test, unix))]
pub(crate) struct TaintRecordFaultGuard;

#[cfg(all(test, unix))]
impl TaintRecordFaultGuard {
    /// Fail every taint record that follows a failed directory sync on this thread.
    pub(crate) fn failing() -> Self {
        TAINT_RECORD_FAULT.with(|fault| fault.set(true));
        TaintRecordFaultGuard
    }

    /// Fail only the first taint record that follows a failed directory sync on this thread: a
    /// later one, such as a retry's, is recorded.
    pub(crate) fn failing_once() -> Self {
        let guard = Self::failing();
        TAINT_RECORD_FAULTS_LEFT.with(|left| left.set(Some(1)));
        guard
    }
}

#[cfg(all(test, unix))]
impl Drop for TaintRecordFaultGuard {
    fn drop(&mut self) {
        TAINT_RECORD_FAULT.with(|fault| fault.set(false));
        TAINT_RECORD_FAULTS_LEFT.with(|left| left.set(None));
    }
}

#[cfg(test)]
thread_local! {
    /// Armed by [`PostRenameTaintSeam`]: which [`write_file_atomically`] on this thread plants a
    /// taint file between its rename and its folder sync, and whether it is left standing.
    static POST_RENAME_TAINT_SEAM: std::cell::RefCell<Option<SeamArming>> = const { std::cell::RefCell::new(None) };

    /// The storage root a standing seam recorded its taint under, cleared when its guard drops.
    static STANDING_SEAM_TAINT: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// What an armed [`PostRenameTaintSeam`] waits for, and what its plant does afterwards.
#[cfg(test)]
struct SeamArming {
    /// The final path of the write it fires on; `None`, the next write.
    at: Option<PathBuf>,

    /// Whether the planted taint outlives the write.
    standing: bool,
}

/// A test-only stand-in for a taint recorded while a write is in flight. Armed, the next
/// [`write_file_atomically`] or batch barrier ([`run_write_barrier`], which matches on its first
/// final path) on this thread (one-shot: the arming is spent by that call) plants a
/// complete taint file under its storage root after the rename(s) and before the folder sync, so
/// the re-check after the sync refuses a write that has landed. The planted file is removed
/// before that call returns (self-clearing), so no taint stands for the writes that follow. The
/// planted taint is read only once activated, as every taint is. Dropping the guard disarms a
/// seam no write spent.
///
/// [`PostRenameTaintSeam::arm_standing_at`] arms it instead for the write to one path, and records
/// its taint as a failed folder sync does ([`taint_utils::record_taint`], which also sets the
/// in-memory gate), leaving it standing until the guard drops: the write fails as above, having
/// landed, and everything after it runs under the taint that write's failure left. Dropping the
/// guard removes the root's taint files and clears its gate.
#[cfg(test)]
pub(crate) struct PostRenameTaintSeam;

#[cfg(test)]
impl PostRenameTaintSeam {
    pub(crate) fn arm() -> Self {
        POST_RENAME_TAINT_SEAM
            .with(|seam| seam.replace(Some(SeamArming { at: None, standing: false })));
        PostRenameTaintSeam
    }

    pub(crate) fn arm_standing_at(path: &Path) -> Self {
        POST_RENAME_TAINT_SEAM.with(|seam| {
            seam.replace(Some(SeamArming { at: Some(path.to_path_buf()), standing: true }))
        });
        PostRenameTaintSeam
    }
}

#[cfg(test)]
impl Drop for PostRenameTaintSeam {
    fn drop(&mut self) {
        POST_RENAME_TAINT_SEAM.with(|seam| seam.replace(None));

        if let Some(root) = STANDING_SEAM_TAINT.with(|standing| standing.replace(None)) {
            if let Ok(state) = taint_utils::read_taints(&root) {
                let _ = taint_utils::test_remove_taint_files(&root, &state.files);
            }
            taint_utils::test_clear_gate(&root);
        }
    }
}

/// The armed seam's plant, spending the arming: the planted taint file's path when it is to be
/// removed before the write returns, or `None` when the seam is not armed for this write or its
/// taint is left standing. A write whose path is under no storage root spends the arming and
/// plants nothing, as no taint could be read for it.
#[cfg(test)]
fn plant_post_rename_taint(file_path: &Path) -> Option<PathBuf> {
    let arming = POST_RENAME_TAINT_SEAM.with(|seam| {
        let mut seam = seam.borrow_mut();
        let fires = seam
            .as_ref()
            .is_some_and(|arming| arming.at.as_deref().is_none_or(|at| at == file_path));
        if fires { seam.take() } else { None }
    })?;
    let root = taint_utils::resolve_root_for(&[file_path])?;

    if arming.standing {
        taint_utils::record_taint(&[file_path]).expect("the standing seam's taint is recorded");
        STANDING_SEAM_TAINT.with(|standing| standing.replace(Some(root)));
        return None;
    }

    let folder = root.join("taint");
    std::fs::create_dir_all(&folder).expect("the seam's taint folder is created");
    let planted = folder.join(format!("taint-seam-{}", std::process::id()));
    std::fs::write(&planted, taint_utils::taint_file_bytes(["objects/zz/seam"]))
        .expect("the seam's taint file is written");

    Some(planted)
}

/// What [`taint_after_sync_failure`] puts between the sync error and the taint write's own.
const TAINT_UNRECORDED: &str =
    " (additionally, while recording a durability taint for the affected object(s): ";

/// Whether `error`, as a write reported it, says a directory sync failed and no taint records
/// it: what the write renamed into place is visible, not durable, and nothing will heal it. A
/// writer that reads its target back as landed must not report such a write as done. A message
/// that merely holds the same words reads the same way, which only ever refuses.
pub fn is_taint_unrecorded(error: &str) -> bool {
    error.contains(TAINT_UNRECORDED)
}

/// Process-global count of currently-armed [`SelfTripExemptionGuard`]s. A *counter*, not a bool,
/// so nested arming (e.g. a future caller inside an already-armed scope) composes instead of one
/// `Drop` clearing a still-needed exemption early. Consulted only by [`taint_recheck`]'s early
/// check; see that function and the guard's own doc comment for what arming it does and does not
/// make safe.
static SELF_TRIP_EXEMPTION_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// The no-self-trip exemption for heal's own writes (extending `heal_utils`'s own "no-self-trip
/// rule", see that module's doc comment, to the writes heal makes through the ordinary
/// [`write_file_atomically`]/[`sync_dir_or_taint`] path while the very taint it is trying to
/// resolve is still standing). While at least one guard is held, [`taint_recheck`] returns
/// `Ok(())` immediately instead of reading the durable taint files — see that function.
///
/// Two sites arm it. `forklift heal`'s command handler holds one for its whole run, from the
/// moment its arguments validate: heal repairs config, meta refs, records, positions and refs
/// before its recovery, all while a taint may stand, and each of those writes would otherwise be
/// refused before its rename. `recovery_utils::attempt_heal_driven_refetch` holds one around the
/// remote refetch, so the refetch's exemption does not depend on which caller reached the
/// recovery; inside a heal run it nests in the run's own, which the counter makes compose.
///
/// Construct with [`SelfTripExemptionGuard::arm`] and hold it for the guard's entire lifetime;
/// `Drop` decrements the count automatically.
///
/// **Must be process-global, not thread-local.** A refetch's stores do not all run on the thread
/// that armed this guard: `fetch_loose_objects`'s `JoinSet` tasks run on tokio worker threads, and
/// a fetched bundle is imported on a blocking-pool thread (`RemoteClient::import_response`). A
/// thread-local guard would not be visible to those threads, reproducing exactly the scheduling-
/// dependent bug this exemption exists to remove. This assumes the CLI's tokio runtime is
/// multithreaded, which is the default — a load-bearing assumption for anyone who later touches
/// the runtime configuration.
///
/// **Single-writer-per-process precondition.** The counter is a bare count with no notion of
/// *which* call armed it — deliberately, since that bareness is what lets it reach the worker
/// threads above. That same bareness means that while armed, **every** store in this process —
/// not just heal's — is exempted from the standing-taint refusal, because `taint_recheck` cannot
/// tell one caller's store from another's. This is sound only because heal is the sole writer in
/// the process for the guard's lifetime: no other operation in the same process may store objects
/// while a heal-owned guard is armed. The shipped CLI satisfies this by construction (one command
/// per process, so the armed window contains only heal's own stores).
///
/// Why the exemption stays sound under that precondition (see DESIGN.html §3.1.1 for the taint
/// mechanism this reasons about): the exemption is process-local and purely in-memory, while the
/// taint itself stays on disk for the whole armed window — a sibling process's own `taint_recheck`
/// call still reads the standing durable taint files exactly as before, so nothing about this
/// guard changes what a *different* process observes. And within this process, nothing clears a
/// taint off the strength of an exempted write's `Ok`: a taint file is removed only through
/// `taint_utils::resolve_taints`, whose callers decide from the closure walk's remainder and the
/// taint files left on disk — the hashes heal reports recovered come from a separate,
/// unconditional presence recheck run after the fetch attempt — never from a store call's own
/// return value. So the exemption changes what heal's writes report, and which later steps of the
/// run go ahead, but not how "recovered" is decided.
///
/// If a future long-lived process ever runs heal concurrently with another store-issuing
/// operation in the same process (for example a multi-tenant server holding one warehouse's heal
/// open while a different request stores into another), the precondition above stops holding by
/// construction, and this bare process-global counter would wrongly exempt that other operation's
/// stores too. Before any such process shape ships, this exemption must be re-scoped from
/// process-global to heal-invocation-scoped — e.g. a token threaded explicitly through the store
/// calls one heal invocation makes, or a task-local propagated into the tasks it spawns — rather
/// than a bare process-wide counter. That token must reach every write the heal run makes before
/// its recovery, not only the refetch's.
///
/// If `audit` (the other chokepoint-exempt verb) ever grows a repair-fetch of its own, it must
/// arm this same guard rather than invent a parallel exemption.
pub struct SelfTripExemptionGuard;

impl SelfTripExemptionGuard {
    /// Arm the exemption, nesting inside any guard already held: the exemption lasts until the
    /// last guard drops.
    #[must_use = "the exemption ends when the guard drops: bind it to a named variable for the scope it covers"]
    pub fn arm() -> Self {
        SELF_TRIP_EXEMPTION_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        SelfTripExemptionGuard
    }
}

impl Drop for SelfTripExemptionGuard {
    fn drop(&mut self) {
        SELF_TRIP_EXEMPTION_COUNT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// [`write_file_atomically`] for a compensating write: one that puts back what stood before the
/// command, after an earlier step of the same command failed. It runs neither standing-taint
/// re-check, before its rename or after its folder sync; a failed folder sync still records a
/// taint and returns its error. So `Ok` means the write landed with its folder synced, and an
/// `Err` means either nothing landed, or the write landed and a failed sync recorded a taint.
///
/// The forward write's own failure is what often records the taint, and the re-checks refuse
/// whenever one stands, so they would refuse every rollback after such a failure, or land it and
/// report it refused. What a compensating write puts back stood before the command, so it records
/// nothing new for a taint to doubt; the caller reports the forward failure whatever the put-back
/// returns, and the taint keeps the warehouse gated until heal.
///
/// It exempts this one write, not the writes a caller makes around it. Inside a bulk-store
/// session, which is process-wide, it is refused with nothing written or staged: a session
/// admits forward writes only, since its writes have not landed when they return, so there is
/// nothing yet for a put-back to restore, and neither staging it nor landing it at once would
/// leave what stood before.
pub(crate) fn write_file_compensating(
    file_path: &DurablePath,
    content: &[u8],
) -> Result<(), String> {
    write_file_atomically_as(file_path, content, true)
}

/// Put a record back to `before`, as read before a command step that failed with `error`, and
/// return `error` with what happened appended. `read` reads the record as it stands; `write` is
/// its compensating write ([`write_file_compensating`]). A record that still reads as `before` is
/// left alone and goes unmentioned, since the failed step did not change it; one that cannot be
/// read is written back, as it may have changed. A write can land and still return an error, when
/// its folder sync fails, so a failed put-back is read back, and the message says only what that
/// read shows: the record holds what it held before but may not be durable yet, it could not be
/// put back, or whether it was is not known. `what` names the record in those sentences ("undo
/// journal").
pub(crate) fn put_back_as_read<T: ?Sized, R: PartialEq<T>>(
    error: String,
    what: &str,
    before: &T,
    read: impl Fn() -> Result<R, String>,
    write: impl FnOnce(&T) -> Result<(), String>,
) -> String {
    if read().is_ok_and(|now| now == *before) {
        return error;
    }

    match write(before) {
        Ok(()) => format!("{} The {} was put back.", error, what),
        Err(failed) => match read() {
            Ok(now) if now == *before => format!(
                "{} The {} holds what it held before, but it may not be on disk durably yet ({}).",
                error, what, failed
            ),
            Ok(_) => format!("{} The {} could not be put back either: {}", error, what, failed),
            Err(unread) => format!(
                "{} Whether the {} was put back is not known: {} It could not be read back: {}",
                error, what, failed, unread
            ),
        },
    }
}

/// The durable-taint re-check: refuse if a taint is standing for the storage root that owns
/// `final_paths`. It reads the durable taint files rather than only the in-memory gate
/// [`taint_utils::gate_check`] covers, so it sees this process's own earlier failure and a
/// sibling process's alike. It runs at two points:
///
/// - Before a write's first effect: [`write_file_atomically`] before its rename,
///   [`run_write_barrier`] before a batch's first rename, and every other writer through
///   [`refuse_if_taint_standing`]. A taint already standing when the write begins refuses it with
///   nothing visible, so a refused write never lands.
/// - [`sync_result_or_taint`], on a directory sync's success path: closing the window between a
///   failed sync elsewhere and this call's own success, after the effect. A recorder must not
///   durably reference anything that call covered until it has returned `Ok`.
///
/// Skipped early, before any taint file is read, while a [`SelfTripExemptionGuard`] is armed
/// anywhere in this process — see that type's doc comment for what makes this sound (and the
/// precondition it depends on).
///
/// Skipped silently — the same scope tolerance [`taint_utils::record_taint`] documents — when no
/// storage root resolves, or `final_paths` are not actually under one (the shape a bare-path
/// unit test's paths take, having never entered a storage-root scope at all): there is no
/// warehouse whose taint state this call could sensibly consult. A no-op — always `Ok(())` —
/// unless [`taint_utils::activate`] has been called in this process: [`taint_utils::read_taints`]
/// gates itself on activation, so this inherits that without a separate check, and in the
/// overwhelmingly common case (no taint directory at all) it costs one `stat`.
fn taint_recheck(final_paths: &[&Path]) -> Result<(), String> {
    if SELF_TRIP_EXEMPTION_COUNT.load(std::sync::atomic::Ordering::SeqCst) != 0 {
        return Ok(());
    }

    let Some(root) = taint_utils::resolve_root_for(final_paths) else {
        return Ok(());
    };

    let state = taint_utils::read_taints(&root)?;
    if !state.standing() {
        return Ok(());
    }

    Err(taint_utils::gate_standing_message(&root))
}

/// Create `path` and write `content` to it, with no durability guarantee at all. Split out of
/// [`write_and_sync_file`] so a [`BulkStoreSession`]'s staged writes can share the exact same
/// creation/write path without paying for (or skipping past) its fsync.
fn create_and_write_file(path: &Path, content: &[u8]) -> Result<std::fs::File, String> {
    use std::io::Write;

    let mut file = std::fs::File::create(path)
        .map_err(|e| format!("Error while writing file \"{}\": {}", path.to_string_lossy(), e))?;

    #[cfg(test)]
    if TEMP_WRITE_FAULT.with(|fault| fault.get()) {
        file.write_all(&content[..content.len() / 2])
            .expect("the fault seam writes half the content");
        return Err(format!(
            "Error while writing file \"{}\": No space left on device (injected)",
            path.to_string_lossy()
        ));
    }

    file.write_all(content)
        .map_err(|e| format!("Error while writing file \"{}\": {}", path.to_string_lossy(), e))?;
    Ok(file)
}

#[cfg(test)]
thread_local! {
    /// Set by [`TempWriteFaultGuard`]: [`create_and_write_file`] creates its file, writes half the
    /// content and fails, as a write does when the disk fills up partway.
    static TEMP_WRITE_FAULT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While alive, every [`create_and_write_file`] on this thread fails after creating its file and
/// writing half the content.
#[cfg(test)]
pub(crate) struct TempWriteFaultGuard;

#[cfg(test)]
impl TempWriteFaultGuard {
    pub(crate) fn failing() -> TempWriteFaultGuard {
        // Not nestable: an inner guard's drop would end the outer guard's faults early.
        assert!(
            !TEMP_WRITE_FAULT.with(|fault| fault.replace(true)),
            "a temp write fault is already armed on this thread"
        );
        TempWriteFaultGuard
    }
}

#[cfg(test)]
impl Drop for TempWriteFaultGuard {
    fn drop(&mut self) {
        TEMP_WRITE_FAULT.with(|fault| fault.set(false));
    }
}

/// Write `content` to a fresh file at `path`, fsyncing its bytes before returning (unless
/// [`fsync_enabled`] is off). A following rename can then never publish a name whose contents never
/// reached disk — which, because object writers skip existing hashes, would otherwise be a torn
/// object that is never repaired.
pub(crate) fn write_and_sync_file(path: &Path, content: &[u8]) -> Result<(), String> {
    let file = create_and_write_file(path, content)?;
    if fsync_enabled() {
        file.sync_all().map_err(|e| {
            format!("Error while syncing file \"{}\": {}", path.to_string_lossy(), e)
        })?;
    }
    Ok(())
}

/// Remove `path` without following it: a link or a file as itself, a real folder recursively
/// (whose own removal follows no link inside it). An absent path is not a failure.
pub(crate) fn remove_unfollowed(path: &Path) -> Result<(), String> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!("Error while checking \"{}\": {}", path.to_string_lossy(), e));
        }
    };

    let removed = remove_entry_unfollowed(path, metadata.file_type());

    match removed {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Error while removing \"{}\": {}", path.to_string_lossy(), e)),
    }
}

/// The counter behind every `<name>.tmp~<pid>-<n>` this process names, shared so two kinds of
/// staging beside the same target never draw the same name.
pub(crate) static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Generate a fresh, process-unique temp-file path for `file_path`.
///
/// The temporary name must be unique per *write*, not just per process: two parallel tasks
/// writing the same path (e.g. storing identical object content) would otherwise share a
/// temporary file and race each other's rename. This counter is shared by every writer that
/// stages a temp file this way — [`write_file_atomically`] itself, [`BulkStoreSession`]'s
/// deferred writes (which call `write_file_atomically` directly), and [`WriteBatch::stage`] — so
/// no two ever collide even when several are staging concurrently.
/// `object_utils::store_object_stream` writes its own temp files off its own independent
/// counter — its `.stream.tmp` infix (vs. this function's plain `.tmp`) is deliberately
/// different so the two paths can never collide on the same temp name even if both counters
/// reach the same numeric value at the same moment (two independent counters offer no such
/// guarantee on their own). `pub(crate)` so [`heal_utils`](crate::util::heal_utils)'s restage
/// primitive shares the exact same uniqueness discipline for its own fresh temp name, rather
/// than reimplementing it — restaging never routes through `write_file_atomically` itself (see
/// that module's no-self-trip rule), but there is no reason its temp-naming should differ.
///
/// The name can already exist, as litter from a dead process that had this same process id; a
/// caller opening it `create_new` steps past that through [`create_fresh_temp`].
///
/// The name is `<file name>.tmp~<pid>-<n>`. The `~` is outside the pallet-name grammar, so a temp
/// staged in a ref folder is never a pallet name: litter a killed write leaves there cannot list
/// as a pallet, and no pallet's ref file can be the temp a write to its sibling opens and renames
/// away. `~` has no case, so no case-folding volume aliases it onto a valid name either. The
/// `.tmp` the object-store readers match on is kept. [`staged_temp_base`] recognises exactly
/// this form.
pub(crate) fn temp_path_for(file_path: &Path) -> Result<PathBuf, String> {
    let file_name = file_path
        .file_name()
        .ok_or(format!(
            "Cannot write to \"{}\": it has no file name.",
            file_path.to_string_lossy()
        ))?
        .to_string_lossy();

    let write_id = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut temporary_file_path = PathBuf::from(file_path);
    temporary_file_path.set_file_name(format!(
        "{}{}{}-{}",
        file_name,
        TEMP_INFIX,
        std::process::id(),
        write_id
    ));
    Ok(temporary_file_path)
}

/// What [`temp_path_for`] puts between a file's name and its `<pid>-<n>` suffix.
const TEMP_INFIX: &str = ".tmp~";

/// A temp file this process is about to create, or has created, and has not handed on: removed
/// when the guard drops, unless [`hand_off`](Self::hand_off) was called first. Take it before the
/// file is created, so every later `?` (the write, the sync, a refusal, the rename) removes the
/// temp on the way out. A write that fails on a full disk would otherwise leave its partial temp
/// behind, keeping the volume full for the retry its error invites.
///
/// After a rename that moved the temp, removing its old name finds nothing, so a guard dropped
/// after a rename that landed and still reported failure removes nothing it should keep. Removal is
/// best effort and never replaces the error that dropped the guard.
pub(crate) struct UnpublishedTemp {
    path: PathBuf,
    armed: bool,
}

impl UnpublishedTemp {
    pub(crate) fn new(path: PathBuf) -> UnpublishedTemp {
        UnpublishedTemp { path, armed: true }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Stop guarding the temp, and give its path to whoever now owns it: a rename that published
    /// it, or a staging list whose own cleanup removes it.
    pub(crate) fn hand_off(mut self) -> PathBuf {
        self.armed = false;
        std::mem::take(&mut self.path)
    }
}

impl Drop for UnpublishedTemp {
    fn drop(&mut self) {
        if self.armed {
            let _ = remove_file(&self.path);
        }
    }
}

/// The file name a temp [`temp_path_for`] names stands in for, if `file_name` (one path component)
/// is one: a non-empty base, then `.tmp~<digits>-<digits>`. A name with folders before it
/// yields the base with them. The pallet listing skips a temp whose
/// base is a valid ref name: the file may be the temp of a write in flight in another process,
/// and it is never a pallet.
pub(crate) fn staged_temp_base(file_name: &str) -> Option<&str> {
    let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (base, suffix) = file_name.rsplit_once(TEMP_INFIX)?;
    let (pid, write_id) = suffix.split_once('-')?;
    (!base.is_empty() && all_digits(pid) && all_digits(write_id)).then_some(base)
}

/// Create a fresh temporary file for replacing `file_path`, opened `create_new`, with names drawn
/// from `next_name` ([`temp_path_for`] outside tests). A name that already exists is skipped: it
/// can only be litter from a process that was killed mid-write and had this same process id
/// (Windows reuses ids quickly), so no live process owns it, and the litter is left for whatever
/// cleans it up. Retrying on `AlreadyExists`, rather than checking first, costs nothing when
/// nothing collides and leaves no window between the check and the create. Any other error
/// returns.
///
/// For [`Access::OwnerOnly`] the file is created `0600` on Unix (the umask can only narrow it), so
/// it is never open to anyone else, not even empty: a descriptor another user opened while it was
/// wider would read whatever is written to it later.
fn create_fresh_temp(
    file_path: &Path,
    access: Access,
    mut next_name: impl FnMut(&Path) -> Result<PathBuf, String>,
) -> Result<(PathBuf, std::fs::File), String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    if access == Access::OwnerOnly {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = access;

    loop {
        let path = next_name(file_path)?;
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "Error while writing file \"{}\": {}",
                    path.to_string_lossy(),
                    e
                ));
            }
        }
    }
}

/// Create a new file at the first of `candidates` that is not taken, opened for writing. A taken
/// name is skipped, never opened: opening it would follow a symlink, or truncate a file someone
/// else owns. A pid-numbered name is taken by litter when a process that had this one's id was
/// killed before it cleaned up (Windows reuses ids quickly). Any error but `AlreadyExists` returns
/// at once; running out of candidates returns `AlreadyExists`. On Windows a *folder* at a candidate
/// is refused as access denied, so it returns rather than being skipped: no caller draws file and
/// folder names from one sequence.
pub fn create_first_new_file(
    candidates: impl IntoIterator<Item = PathBuf>,
) -> std::io::Result<(PathBuf, std::fs::File)> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    create_first_new_file_with(options, candidates)
}

/// [`create_first_new_file`], opened with `options` (a creation mode, say) and always created new.
pub fn create_first_new_file_with(
    mut options: std::fs::OpenOptions,
    candidates: impl IntoIterator<Item = PathBuf>,
) -> std::io::Result<(PathBuf, std::fs::File)> {
    options.create_new(true);
    first_new(candidates, |path| options.open(path))
}

/// [`create_first_new_file`] for a folder: create a new, empty folder at the first of
/// `candidates` that is not taken, so nothing a dead process left in a taken one is ever adopted.
pub fn create_first_new_folder(
    candidates: impl IntoIterator<Item = PathBuf>,
) -> std::io::Result<PathBuf> {
    first_new(candidates, |path| std::fs::create_dir(path)).map(|(path, ())| path)
}

/// How many names [`pid_numbered`] offers: enough to step past any litter a few killed processes
/// with this one's id could leave, few enough that a folder filled with it fails rather than spins.
pub const PID_NUMBERED_TRIES: u64 = 64;

/// The names a temp file or folder is created at, numbered for this process: `name(pid, n)` for
/// this process's id and the next [`PID_NUMBERED_TRIES`] numbers drawn from `counter`. Sites whose
/// names can meet share one `counter` ([`TEMP_COUNTER`]), so no two calls in one process draw the
/// same name.
pub fn pid_numbered<'a>(
    counter: &'a std::sync::atomic::AtomicU64,
    name: impl Fn(u32, u64) -> PathBuf + 'a,
) -> impl Iterator<Item = PathBuf> + 'a {
    let pid = std::process::id();
    (0..PID_NUMBERED_TRIES)
        .map(move |_| name(pid, counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed)))
}

/// Call `create` on each of `candidates` until one did not exist yet; `create` must refuse one that
/// does with `AlreadyExists`.
pub(crate) fn first_new<T>(
    candidates: impl IntoIterator<Item = PathBuf>,
    create: impl Fn(&Path) -> std::io::Result<T>,
) -> std::io::Result<(PathBuf, T)> {
    let mut last = None;
    for path in candidates {
        match create(&path) {
            Ok(created) => return Ok((path, created)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(path),
            Err(e) => return Err(e),
        }
    }

    let reason = match last {
        Some(last) => format!("every name tried is already taken, the last \"{}\"", last.display()),
        None => "there was no name to try".to_string(),
    };
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, reason))
}

/// Write a file atomically: the content is written to a temporary file in the same folder first,
/// fsynced, then renamed into place, and finally the parent directory is fsynced. A crash mid-write
/// can therefore never leave a truncated file at the final path — the file either has its old
/// content or the new one — and after power loss the rename cannot resurrect empty/partial content
/// (see [`write_and_sync_file`] and [`sync_dir`]; both honour the `FORKLIFT_FSYNC` escape hatch).
///
/// # Arguments
/// * `file_path` - The path of the file to write.
/// * `content`   - The content to write.
///
/// # Returns
/// * `Ok(())`      - The file was written, renamed into place, and its directory entry's own
///   durability was proven — including the taint re-check below, if
///   `taint_utils::activate` has been called in this process (see
///   `sync_dir_or_taint`); an unactivated process sees no change here.
/// * `Err(String)` - Either nothing landed: the temp write failed, the rename failed, or (once
///   activated) a taint stood for this root when it was re-checked, after the
///   temp's bytes were synced and before the rename, which refuses the write and
///   leaves `file_path` exactly as it was. The temp is removed in each case, so
///   a write that fails on a full disk does not keep it full.
///   Or the write landed and is not proven durable: the rename succeeded but the
///   following directory sync failed (recorded as a taint, once activated), or the
///   sync held and the re-check after it found a taint recorded while the write
///   was in flight, or could not read the taint state. A caller that must know
///   which reads `file_path` back.
///
/// [`write_file_compensating`] runs neither re-check.
///
/// Inside a bulk-store session the write is only staged and returns `Ok`: its rename and both
/// re-checks run in `BulkStoreSession::finish`, which refuses the whole batch before its first
/// rename while a taint stands.
pub fn write_file_atomically(file_path: &DurablePath, content: &[u8]) -> Result<(), String> {
    write_file_atomically_as(file_path, content, false)
}

/// [`write_file_atomically`], or with `compensating` [`write_file_compensating`].
fn write_file_atomically_as(
    durable: &DurablePath,
    content: &[u8],
    compensating: bool,
) -> Result<(), String> {
    let file_path = durable.as_path();
    let temp = UnpublishedTemp::new(temp_path_for(file_path)?);

    // While a bulk-store session is active, stage the write and hand its (temp, final) pair to
    // the session instead of fsyncing and renaming here — `BulkStoreSession::finish` runs the
    // durability barrier and every rename as one batch. The invariant this function otherwise
    // enforces per-write (a final name never exists before its bytes are durable) still holds:
    // the rename simply has not happened yet, so `file_path` stays invisible until it does.
    // A session admits forward writes only. Its writes have not landed when they return, so a
    // put-back inside one would compensate for effects that have not happened, and neither
    // staging it (a batch a taint refuses whole) nor landing it at once (a staged write to the
    // same path renames over it at finish) restores what stood before. It is refused, with
    // nothing written or staged.
    {
        let mut session = bulk_session_registry().lock().expect("bulk store session lock poisoned");
        if let Some(pending) = session.as_mut() {
            if compensating {
                return Err(format!(
                    "Refusing to put back \"{}\" while a bulk store session is open: a session admits \
                    forward writes only.",
                    file_path.to_string_lossy()
                ));
            }
            return stage_write(pending, temp, file_path, content);
        }
    }

    write_and_sync_file(temp.path(), content)?;

    // A taint already standing when the write begins refuses it before anything becomes
    // visible: whether one stands is decided by taint files that predate this write, so the
    // refusal need not wait for the effect. The temp file goes, and `file_path` keeps exactly
    // what it held. A compensating write skips this re-check and the one after the folder sync
    // (see `write_file_compensating`).
    if !compensating {
        taint_recheck(&[file_path])?;
    }

    rename(temp.path(), file_path).map_err(|e| {
        format!("Error while moving file into place at \"{}\": {}", file_path.to_string_lossy(), e)
    })?;
    temp.hand_off();

    #[cfg(test)]
    let seam_taint = plant_post_rename_taint(file_path);

    // The rename is only durable once the directory entry recording the new name is on disk;
    // otherwise a power loss can undo it even though the file's bytes were already synced. A
    // sync failure here taints `file_path`. A sync success is re-checked once more, for a taint
    // recorded while this write was in flight (by another writer in this process, or by a
    // sibling process) — see `sync_dir_or_taint`. Either refusal comes after the rename: the
    // write is visible, and not proven durable.
    let synced = match file_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() && compensating => {
            sync_dir_again_or_taint(parent, &[durable])
        }
        Some(parent) if !parent.as_os_str().is_empty() => sync_dir_or_taint(parent, &[durable]),
        _ => Ok(()),
    };

    #[cfg(test)]
    if let Some(planted) = seam_taint {
        remove_file(&planted).expect("the seam's planted taint file is removed");
    }

    synced?;

    // Counted only once every step above — including the taint re-check — has actually
    // succeeded — see `BARRIER_COUNT`'s doc comment ("one per *completed* barrier"). A caller
    // that hit the `?` above already got the error; nothing durable was left half-finished for
    // this counter to over-report. Gated by `fsync_enabled` like the fsync/directory-sync steps
    // above: with fsync off, this rename paid no durability wait at all, so it is not the
    // barrier the counter exists to measure.
    if fsync_enabled() {
        BARRIER_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    Ok(())
}

/// Replace a file that is **not store content** — a configuration file, or the sealed-object
/// record (`sealed_utils`) when it is created or rewritten whole, whose writes must never be
/// staged — atomically: a fresh temporary file in the same folder, fsynced through its own write
/// handle, renamed over `file_path`, then the folder fsynced. A reader opening `file_path` at any moment sees the old
/// file or the new one, complete, never an empty or partial one; that holds even with
/// [`fsync_enabled`] off, which only gives up durability across power loss.
///
/// Deliberately not [`write_file_atomically`], which carries two object-store behaviours that are
/// wrong here. Inside an active [`BulkStoreSession`] it only *stages* the write, so a config
/// change would stay invisible until the session finishes and vanish if it aborts. And its
/// directory sync goes through the taint record, which is keyed by storage root: a warehouse
/// config would be taint-tracked like an object, and a standing store taint would refuse every
/// config write. Nor does this count towards [`BARRIER_COUNT`], which measures store barriers.
///
/// Callers serialize their own writers: this function makes one write untearable, not two
/// concurrent edits of the same file safe (see `config_utils`'s edit lock, and the ref lock the
/// sealed-object record's writers hold).
///
/// The replacement is a new file, so on Unix it is given the old file's permission bits before
/// any content is written: a configuration holding `remote.token` that its owner made `0600`
/// must not come back world-readable after the next edit. Ownership, extended attributes and
/// hard links are not carried over — the file is replaced, not rewritten.
///
/// # Arguments
/// * `file_path` - The file to replace (or create).
/// * `content`   - Its complete new content.
///
/// # Returns
/// * `Ok(())`      - `file_path` now holds `content`.
/// * `Err(String)` - The write or the rename failed, and `file_path` still holds whatever it held
///   before; or the folder sync after the rename failed, and `file_path` holds
///   `content` with the durability of its new name unproven.
pub(crate) fn replace_file_atomically(file_path: &Path, content: &[u8]) -> Result<(), String> {
    replace_file_atomically_as(file_path, content, file_path, Access::Kept)
}

/// [`replace_file_atomically`] for content that holds a secret (a remote token), with the
/// replacement's permissions taken from `mode_of` rather than `file_path` (for a new copy that
/// must start as narrow as the file it copies). On Unix the replacement gets `mode_of`'s
/// permission bits with every group and other bit cleared, or `0600` when `mode_of` is absent,
/// before any content is written: a file is never left readable beyond its owner once it holds the
/// secret, whatever the umask or its earlier mode. Elsewhere no permission is set: on Windows the
/// new file takes the folder's inherited ACL.
pub(crate) fn replace_secret_file_atomically(
    file_path: &Path,
    content: &[u8],
    mode_of: &Path,
) -> Result<(), String> {
    replace_file_atomically_as(file_path, content, mode_of, Access::OwnerOnly)
}

/// Who may read a replacement, relative to the file whose mode it takes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Access {
    /// The same permission bits.
    Kept,
    /// The same bits without any group or other bit, or `0600` for an absent file.
    OwnerOnly,
}

fn replace_file_atomically_as(
    file_path: &Path,
    content: &[u8],
    mode_of: &Path,
    access: Access,
) -> Result<(), String> {
    publish_replacement(file_path, content, true, mode_of, access)?;

    match file_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => sync_dir(parent),
        _ => Ok(()),
    }
}

/// Replace a file whose loss is harmless — a **rebuildable cache** — atomically but with no
/// durability barrier at all: a fresh temporary file in the same folder, renamed over
/// `file_path`, with no file sync, no folder sync, no taint record, no [`BulkStoreSession`]
/// staging and no [`BARRIER_COUNT`] increment.
///
/// What a reader may assume:
///
/// * **Concurrently, and after a process crash:** `file_path` holds the old content or the new
///   one, complete — the rename is atomic, and a killed process loses nothing the kernel already
///   holds.
/// * **After a power loss or kernel crash:** anything. The old content, the new content, a torn
///   or empty file, or no file at all — no filesystem's ordering is relied on.
///
/// So a caller must hold state for which every one of those outcomes is safe: a reader that
/// verifies the bytes (the commit-graph checksums each shard) and treats anything unverifiable
/// as absent, and a value that is only ever an accelerator, recomputable from durable state.
/// Never use this for anything a reader trusts unverified, or whose loss changes what the
/// warehouse means — the undo journal looked like a candidate and is not one, because a journal
/// left behind the refs makes `undo` reverse an older operation than the user's last.
///
/// # Arguments
/// * `file_path` - The file to replace (or create).
/// * `content`   - Its complete new content.
///
/// # Returns
/// * `Ok(())`      - `file_path` now holds `content` (not durably).
/// * `Err(String)` - The write or the rename failed, and `file_path` still holds whatever it held
///   before.
pub(crate) fn replace_file_unsynced(file_path: &Path, content: &[u8]) -> Result<(), String> {
    publish_replacement(file_path, content, false, file_path, Access::Kept)
}

/// Write a replacement into a fresh temporary file ([`create_fresh_temp`], then
/// [`write_replacement`]) and rename it over `file_path`, removing the temporary file if either
/// step fails. `sync` says whether the replacement's bytes are fsynced before the rename; the
/// folder sync, if any, is the caller's. The replacement takes `mode_of`'s permissions.
fn publish_replacement(
    file_path: &Path,
    content: &[u8],
    sync: bool,
    mode_of: &Path,
    access: Access,
) -> Result<(), String> {
    let (temporary_file_path, file) = create_fresh_temp(file_path, access, temp_path_for)?;
    let temporary_file_path = temporary_file_path.as_path();

    let written = write_replacement(file, temporary_file_path, mode_of, access, content, sync)
        .and_then(|()| {
            rename(temporary_file_path, file_path).map_err(|e| {
                format!(
                    "Error while moving file into place at \"{}\": {}",
                    file_path.to_string_lossy(),
                    e
                )
            })
        });

    if let Err(error) = written {
        // Nothing was published; the temporary file is litter, and nobody else knows its name.
        let _ = remove_file(temporary_file_path);
        return Err(error);
    }

    Ok(())
}

/// Fill the temporary file `file`, open at `path`, for [`replace_file_atomically`] (`sync` set) or
/// [`replace_file_unsynced`] (`sync` clear): already created fresh, given `replaced`'s
/// permission bits on Unix (when `replaced` exists; narrowed as `access` says) while still empty,
/// then filled and — when `sync` is set — fsynced through its own write handle.
///
/// The permissions are set on the open handle rather than requested at creation, because a
/// creation mode is filtered through the umask and would turn a `0664` file into `0644`.
fn write_replacement(
    mut file: std::fs::File,
    path: &Path,
    replaced: &Path,
    access: Access,
    content: &[u8],
    sync: bool,
) -> Result<(), String> {
    use std::io::Write;

    let error = |e: std::io::Error| {
        format!("Error while writing file \"{}\": {}", path.to_string_lossy(), e)
    };

    // Only a file that is truly absent has no mode to keep; any other failure to read it would
    // quietly widen the replacement to the umask's default, so it refuses instead.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let existing = match std::fs::metadata(replaced) {
            Ok(existing) => Some(existing.permissions().mode()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(format!(
                    "Error while reading the permissions of \"{}\": {}",
                    replaced.to_string_lossy(),
                    e
                ));
            }
        };
        if let Some(mode) = replacement_mode(existing, access) {
            file.set_permissions(std::fs::Permissions::from_mode(mode)).map_err(error)?;
        }
    }
    #[cfg(not(unix))]
    let _ = (replaced, access);

    file.write_all(content).map_err(error)?;

    if sync && fsync_enabled() {
        file.sync_all().map_err(|e| {
            format!("Error while syncing file \"{}\": {}", path.to_string_lossy(), e)
        })?;
    }
    Ok(())
}

/// The permission bits a replacement is given, from those of the file it takes them from
/// (`None` when that file is absent): `None` leaves the fresh file at the umask's default.
#[cfg(unix)]
fn replacement_mode(existing: Option<u32>, access: Access) -> Option<u32> {
    match (existing, access) {
        (Some(mode), Access::Kept) => Some(mode),
        (Some(mode), Access::OwnerOnly) => Some(mode & !0o077),
        (None, Access::Kept) => None,
        (None, Access::OwnerOnly) => Some(0o600),
    }
}

#[cfg(all(test, unix))]
mod replacement_mode_tests {
    use super::{Access, create_fresh_temp, replacement_mode};
    use std::os::unix::fs::PermissionsExt;

    /// A secret's temp file is never open to anyone else, even before it is narrowed and filled.
    /// Revert: create it without a mode (the umask's 0644) → red.
    #[test]
    fn a_secret_temp_is_created_owner_only() {
        let dir = std::env::temp_dir().join(format!("forklift-secret-temp-{}", std::process::id()));
        let _ = super::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("config.toml");
        let temp = target.with_extension("tmp");

        let (path, _file) =
            create_fresh_temp(&target, Access::OwnerOnly, |_| Ok(temp.clone())).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o077, 0, "the empty temp is readable beyond its owner: {:o}", mode);
        super::remove_dir_all(&dir).unwrap();
    }

    /// Revert: OwnerOnly keeps the mode (`Some(mode)`) → the 0644 row reads 0644 → red. Revert:
    /// an absent file left at the umask (`None`) → the absent row reads None → red.
    #[test]
    fn a_secret_replacement_is_narrowed_to_its_owner() {
        for (existing, access, expected) in [
            (Some(0o100644), Access::OwnerOnly, Some(0o100600)),
            (None, Access::OwnerOnly, Some(0o600)),
            (Some(0o100750), Access::OwnerOnly, Some(0o100700)),
            (Some(0o100400), Access::OwnerOnly, Some(0o100400)),
            (Some(0o100644), Access::Kept, Some(0o100644)),
            (None, Access::Kept, None),
        ] {
            assert_eq!(
                replacement_mode(existing, access),
                expected,
                "{:?} {:?}",
                existing.map(|m| format!("{:o}", m)),
                access
            );
        }
    }
}

/// A write staged into an open session's `pending` list: the bytes are written under the temp
/// name, and the temp joins the list only once they are. If the write fails, the guard removes the
/// temp and the list never holds it.
fn stage_write(
    pending: &mut StagedWrites,
    temp: UnpublishedTemp,
    file_path: &Path,
    content: &[u8],
) -> Result<(), String> {
    create_and_write_file(temp.path(), content)?;
    pending.push((temp.hand_off(), file_path.to_path_buf()));
    Ok(())
}

/// Writes staged but not yet published, each as its temp path and its final path.
type StagedWrites = Vec<(PathBuf, PathBuf)>;

/// The process-global bulk-store session registry: `Some(pending)` while a session is active,
/// where `pending` is the recorded `(temp_path, final_path)` writes staged so far. Behind a
/// `Mutex` so [`write_file_atomically`] and [`BulkStoreSession`] can share it without either
/// side needing to pass a handle around.
fn bulk_session_registry() -> &'static std::sync::Mutex<Option<StagedWrites>> {
    static SESSION: std::sync::OnceLock<std::sync::Mutex<Option<StagedWrites>>> =
        std::sync::OnceLock::new();
    SESSION.get_or_init(|| std::sync::Mutex::new(None))
}

/// Whether a [`BulkStoreSession`] is open in this process, so [`write_file_atomically`] would only
/// stage a write rather than make it durable.
pub(crate) fn is_bulk_session_open() -> bool {
    bulk_session_registry().lock().expect("bulk store session lock poisoned").is_some()
}

/// A scoped bulk-store session: batches the *publish*, not just the fsync, for a burst of loose
/// writes through [`write_file_atomically`] (only that function — `object_utils::store_object_stream`
/// and every other writer are untouched and behave exactly as before).
///
/// Every content-addressed writer in this store dedups by existence (skips writing a hash that is
/// already there), so a final name must never exist before its bytes are durable — a crash between
/// the two would leave a torn object that every future writer silently skips forever, permanent
/// silent poison (see [`write_and_sync_file`]). The per-object fsync that invariant normally costs
/// is what a bulk import spends most of its wall time on: on macOS, `File::sync_all` is
/// `F_FULLFSYNC`, a real device-cache flush (~5-15 ms), paid once per object. A session defers both
/// the durability wait and the rename for every write made while it is open to one barrier in
/// [`BulkStoreSession::finish`] — so the invariant is enforced once for the whole batch instead of
/// once per file, while still holding in every crash interleaving (see `finish`'s doc comment).
///
/// Exactly one session may be active per process (enforced by [`open`](BulkStoreSession::open)
/// through the `Mutex` in [`bulk_session_registry`]). This is deliberately not a concurrency
/// primitive: it exists for a single, sequential bulk writer (`git import --no-compact`) and must
/// never be opened by anything with concurrent writers — in particular the server head, which
/// serves many warehouses and many requests from one process, must never open one.
///
/// The facility generalizes to any other bulk, sequential loose writer (an incremental batch
/// fetch landing many objects loose, say) — it is deliberately not wired into one yet, since
/// `git import` is the only place that need has actually shown up so far.
pub struct BulkStoreSession {
    finished: bool,
}

impl BulkStoreSession {
    /// Open a bulk-store session. Fails if one is already active in this process (see the type's
    /// doc comment — only one may ever be open at a time).
    pub fn open() -> Result<BulkStoreSession, String> {
        let mut registry =
            bulk_session_registry().lock().expect("bulk store session lock poisoned");
        if registry.is_some() {
            return Err("A bulk store session is already active in this process.".to_string());
        }
        *registry = Some(Vec::new());
        Ok(BulkStoreSession { finished: false })
    }

    /// The barrier: fsync every staged write's bytes, then — only once every byte is durable —
    /// rename each into place and fsync the directories that changed.
    ///
    /// Runs in this exact order:
    /// 1. A *cheap* data-to-device fsync per staged temp file (`libc::fsync`): on Linux that
    ///    already is full durability; on macOS it only queues the write to the drive, without
    ///    flushing its cache; on Windows there is no cheaper variant, so this step falls back to
    ///    `File::sync_all` per file.
    /// 2. macOS only: one `F_FULLFSYNC` on any single staged file. The drive's write cache is
    ///    flushed device-wide, not per file, so one flush covers every write queued in step 1.
    /// 3. Only now: re-check for a standing taint, which refuses the batch with nothing renamed
    ///    (see [`run_write_barrier`]); then rename every temp file to its final name
    ///    (metadata-only, so fast) and record each distinct parent directory touched.
    /// 4. Fsync every touched parent directory, so the renames themselves survive power loss —
    ///    using the exact same cheap-then-shared-flush structure as steps 1-2, one level up: a
    ///    cheap per-directory `fsync` (Unix only — matching [`sync_dir`]'s own read-only open;
    ///    Windows has no directory handle to fsync at all, see `sync_dir`'s doc comment) queues
    ///    every touched directory's entry, then one more macOS-only `F_FULLFSYNC` (on any one of
    ///    them) flushes the device-wide write cache again — covering every directory queued in
    ///    this step, not just the file data from steps 1-2. On Linux the per-directory `fsync`
    ///    alone is already full durability (as in step 1), so no second flush runs there either.
    ///    A directory is fsynced *after* the renames into it (this step), never before — a
    ///    directory entry cannot be queued for durability before the change that creates it
    ///    exists on the filesystem.
    ///
    /// [`fsync_enabled`] gates steps 1, 2 and 4 exactly like every other writer's durability
    /// escape hatch — but the deferred-rename structure in step 3 always applies regardless,
    /// since that is what preserves the invariant, not the fsyncing.
    ///
    /// Crash analysis: before step 3 begins, only temp names exist on disk — invisible to every
    /// reader, eventually reclaimed by `gc`'s ordinary reachability sweep (see below) the same
    /// way any crashed single-file write's stranded temp already is. During step 3, the
    /// durability barrier (steps 1-2) has already
    /// completed, so every temp file's bytes are durable *before* any rename runs — a crash
    /// partway through step 3 leaves some names published (durable bytes, correctly visible) and
    /// the rest as still-invisible temps. The invariant — a final name never exists before its
    /// bytes are durable — holds in every interleaving. Step 4 only ever makes an *already*
    /// kernel-visible rename power-loss durable too (the same "visible now, power-loss durable
    /// once fsynced" gap every single-write path already has between its own rename and its own
    /// `sync_dir` call); it never widens what a crash between steps 3 and 4 can lose, since that
    /// window is exactly the one `sync_dir` closes on every other path in this codebase, applied
    /// once per directory instead of once per write.
    ///
    /// A hard kill mid-barrier is covered by that crash analysis (nothing survives that isn't
    /// either durable-and-published or an invisible temp `gc` can reclaim once it ages past the
    /// grace period — see below). A *returned* error (disk full, a permission flip) is different:
    /// the process keeps running, so `run_barrier` cleans up every staged temp itself before
    /// propagating any error — see its doc comment — which is why `finished` is only set to
    /// `true` on success below: on the error path the registry slot and every temp are already
    /// gone, so `Drop`'s own abort pass (see below) just finds nothing left to do.
    ///
    /// A rename failure partway through step 3 gets one more thing done before it returns: every
    /// directory step 3 already touched gets a best-effort attempt at step 4's own work, run early
    /// over the prefix that exists so far, *before* the error propagates — see
    /// [`run_write_barrier`]. Without that, an entry renamed before the failure is visible but not
    /// durable; a later retry would see it via `does_object_exist` and skip restaging it, and a
    /// subsequent power loss could then drop its directory entry entirely — a durable reference to
    /// an object that no longer exists. This closes that exposure only when the early sync itself
    /// succeeds. It does not in two other cases: the early sync can itself fail (`run_write_barrier`
    /// then returns the combined error, naming both the rename and the sync failure), or every
    /// rename in step 3 can succeed and it is step 4's own trailing sync that fails instead. In
    /// both, some directories end up only *attempted*, not proven durable — not even necessarily
    /// the ones that come before the first per-directory failure: `fsync_dir_data`'s own success on
    /// macOS only queues the write to the drive, and the shared device-cache flush that actually
    /// confers durability runs afterward and has its own error suppressed once an earlier
    /// per-directory error is already recorded (see [`sync_touched_directories`]'s doc comment).
    /// Both of those two remaining cases now record a durability taint for exactly the final paths
    /// left in that unproven state, and a directory sync that *succeeds* is re-checked against any
    /// taint already standing for this root before this function may return `Ok` — see
    /// `sync_result_or_taint` — though both halves stay dormant (no taint file, no re-check, no
    /// behavior change at all) unless `taint_utils::activate` has been called in this process.
    ///
    /// Unlike the *pack* folder, the loose store has no sweeper *dedicated* to `.tmp` names
    /// (`pack_utils` has one, for its own `.compact-*.tmp` staging files — see
    /// `remove_stale_temp_files`) — but a loose-store temp left behind by a hard kill (rather
    /// than a returned error, which is handled above) is not actually unreclaimed: `gc_utils`'s
    /// ordinary reachability sweep (`collect_garbage`) does not pattern-match on `.tmp` at all,
    /// it simply treats *any* non-`.sig`, unreferenced file sitting in an object fan-out folder
    /// as garbage once it ages past the mtime grace period — a stranded temp qualifies with no
    /// special-casing needed (see `gc_utils`'s own
    /// `gc_sweeps_a_stranded_write_batch_temp_past_the_grace_period` test). This is the same
    /// reclaiming path every other crashed single-file write already relied on before batching
    /// existed — batching only widens *how much* can be
    /// staged in one still-unfinished barrier, not *whether* an abandoned temp is ever reclaimed.
    pub fn finish(mut self) -> Result<(), String> {
        self.run_barrier()?;
        self.finished = true;
        Ok(())
    }

    /// Runs the four-step barrier described on [`finish`](BulkStoreSession::finish). On *any*
    /// error partway through, best-effort removes every staged temp before returning it — no
    /// staged write may survive a failed `finish`, since nothing else will ever clean it up.
    /// Harmless for an entry already renamed by the time the failure hit (its temp path is gone,
    /// so removing it again just fails `NotFound`, ignored) — that entry is durably published,
    /// which is a fine outcome for it, not a violation: the barrier had already made its bytes
    /// durable before any rename began.
    fn run_barrier(&mut self) -> Result<(), String> {
        let pending = bulk_session_registry()
            .lock()
            .expect("bulk store session lock poisoned")
            .take()
            .unwrap_or_default();

        if pending.is_empty() {
            return Ok(());
        }

        if let Err(error) = run_write_barrier(&pending) {
            discard_staged_temps(&pending);
            return Err(error);
        }

        Ok(())
    }
}

/// The four-step durability barrier shared by [`BulkStoreSession`] and [`WriteBatch`] — see
/// [`BulkStoreSession::finish`]'s doc comment for the exact steps and the crash analysis. Kept
/// as a free function (not tied to either type) so both share exactly one implementation of the
/// crash-safety-critical ordering instead of risking it drifting between two copies — including
/// the rename-failure fix below, which now applies to both callers identically.
fn run_write_barrier(pending: &[(PathBuf, PathBuf)]) -> Result<(), String> {
    if fsync_enabled() {
        for (temp, _) in pending {
            fsync_data(temp)?;
        }

        #[cfg(target_os = "macos")]
        macos_flush_device_cache(&pending[0].0)?;
    }

    // A taint already standing refuses the whole batch before its first rename, as it refuses a
    // single write (see `write_file_atomically`), with fsync on or off: nothing becomes visible,
    // and the caller discards every staged temp. The re-check after the trailing sync stays, for
    // a taint recorded while the renames ran.
    taint_recheck(&pending.iter().map(|(_, final_path)| final_path.as_path()).collect::<Vec<_>>())?;

    let mut touched_parents: BTreeSet<PathBuf> = BTreeSet::new();
    let mut first_renamed: Option<&Path> = None;
    // Every final path successfully renamed so far, in rename order — the visible prefix a
    // rename failure below must taint (never the whole batch: entries after the failure never
    // became visible at all).
    let mut renamed_finals: Vec<&Path> = Vec::new();
    for (temp, final_path) in pending {
        if let Err(e) = rename(temp, final_path) {
            let rename_error = format!(
                "Error while moving file into place at \"{}\": {}",
                final_path.to_string_lossy(),
                e
            );

            // Everything renamed above is already visible but, without this, its directory
            // entries would not yet be durable — a later retry sees these names via
            // `does_object_exist` and skips restaging them, so a power loss between here and the
            // next successful barrier could drop the dentry for an object no code path will ever
            // write again. `sync_touched_directories` attempts every directory in
            // `touched_parents` regardless of an earlier one's failure (see its own doc comment),
            // so this reaches the whole touched prefix, not just as much of it as succeeds before
            // the first per-directory failure. Skipped when nothing renamed yet (`touched_parents`
            // empty — the first rename itself is what failed, so there is nothing to sync and no
            // already-existing file to borrow for the macOS device flush).
            if fsync_enabled() && !touched_parents.is_empty() {
                if let Some(flush_via) = first_renamed {
                    if let Err(sync_error) = sync_touched_directories(&touched_parents, flush_via) {
                        // Taints exactly `renamed_finals` — the visible prefix — never the
                        // entries after the failure, which never became visible. Appends (never
                        // substitutes) the taint write's own failure, if any — see
                        // `taint_after_sync_failure`.
                        let sync_error = taint_after_sync_failure(sync_error, &renamed_finals);
                        return Err(format!(
                            "{} (additionally, failed to sync the directories of entries already \
                            renamed before this failure: {})",
                            rename_error, sync_error
                        ));
                    }
                }
            }

            return Err(rename_error);
        }

        if first_renamed.is_none() {
            first_renamed = Some(final_path.as_path());
        }
        renamed_finals.push(final_path.as_path());
        if let Some(parent) = final_path.parent() {
            if !parent.as_os_str().is_empty() {
                touched_parents.insert(parent.to_path_buf());
            }
        }
    }

    #[cfg(test)]
    let seam_taint = plant_post_rename_taint(&pending[0].1);

    let synced = barrier_sync(pending, &touched_parents, &renamed_finals);

    #[cfg(test)]
    if let Some(planted) = seam_taint {
        remove_file(&planted).expect("the seam's planted taint file is removed");
    }

    synced
}

/// The trailing step of [`run_write_barrier`]: every rename in `pending` ran, so sync the folders
/// they touched, then re-check.
fn barrier_sync(
    pending: &[(PathBuf, PathBuf)],
    touched_parents: &BTreeSet<PathBuf>,
    renamed_finals: &[&Path],
) -> Result<(), String> {
    if fsync_enabled() {
        // `pending[0].1` (a final path) is guaranteed to exist now (every rename above already
        // ran) and is an ordinary file, safely opened write-mode by `macos_flush_device_cache` —
        // unlike a directory, which `OpenOptions::write(true).open` refuses with `EISDIR` on
        // macOS. Reusing it here (rather than any of `touched_parents`) is what lets the
        // directory half of the flush share `macos_flush_device_cache` unchanged. Unlike the
        // early sync above, a failure here has nothing earlier to fall back to reporting — every
        // rename in this batch already succeeded, so this is the batch's only remaining step and
        // its error propagates directly. Like the early sync, every directory in
        // `touched_parents` is attempted here regardless of an earlier one's failure (see
        // `sync_touched_directories`'s own doc comment) — a caller catching this error still had
        // every reachable directory *attempted*, not just a prefix (only the first failure is
        // reported, so a later directory may also have failed its own fsync).
        //
        // Every rename above ran, so on failure this taints the batch's full set of final paths
        // (`renamed_finals` now covers every entry in `pending`); on success it re-checks for a
        // standing taint before this function may return `Ok` — see `sync_result_or_taint`.
        sync_result_or_taint(
            sync_touched_directories(touched_parents, &pending[0].1),
            renamed_finals,
        )?;
    }

    // One barrier no matter how many files `pending` covers — see `BARRIER_COUNT`'s doc comment.
    // Counted only here, after every step above — including the taint re-check just above — has
    // actually succeeded (every failure path above already returned past this point): both
    // callers only ever reach this function with a non-empty `pending` (each checks first), so
    // this never double-counts an empty `finish()` that had nothing staged, and never counts a
    // barrier that failed partway. Gated by `fsync_enabled`, exactly like steps 1-2 and 4 above:
    // with fsync off, the rename loop (step 3) is the only work that actually ran, and it paid no
    // durability wait to amortize.
    if fsync_enabled() {
        BARRIER_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    Ok(())
}

/// Fsync every touched directory once the renames into it are done (step 4 of
/// [`run_write_barrier`] — see [`BulkStoreSession::finish`]'s doc comment for the full
/// crash-ordering analysis). Uses the same cheap-then-shared-flush structure as the file half of
/// the barrier (steps 1-2: [`fsync_data`] + one [`macos_flush_device_cache`]), one level up:
/// batches what would otherwise be one full (`F_FULLFSYNC`-class) directory fsync *per touched
/// directory* ([`sync_dir`], called individually) into a cheap `fsync` per directory plus one
/// shared device flush — the same aggregation [`run_write_barrier`] already applies to file data,
/// applied here to directory *entries* instead.
///
/// Each folder between a touched directory and the storage root is synced too, once (see
/// [`ancestors_to_storage_root`]): a folder created on the way to a rename has its own entry in
/// the folder above, which nothing else syncs.
///
/// Best-effort across the whole set: every directory in `touched_parents` is attempted even after
/// an earlier one fails — a caller catching the returned error still needs as much of the batch
/// made durable as the filesystem will allow, not just a prefix ending at the first failure. Only
/// the *first* failure is returned (a `Result<(), String>` has room for exactly one); the macOS
/// device flush is still attempted once at least one directory was, but its own error only
/// surfaces when no per-directory fsync already failed.
///
/// # Arguments
/// * `touched_parents` - Every distinct directory a rename just landed in, synced with each folder above it.
/// * `flush_via`       - A regular file (a final, already-renamed path) to open write-mode for
///   the macOS device flush — a directory cannot be opened write-mode
///   (`EISDIR`), so the flush borrows any file guaranteed to already exist.
///
/// Unix only, exactly like [`sync_dir`]: on non-Unix targets there is no directory handle to
/// fsync at all (NTFS gives the ordering some other way — see `sync_dir`'s doc comment), so the
/// non-Unix half of this is a no-op, matching `sync_dir`'s own no-op there.
#[cfg(unix)]
fn sync_touched_directories(
    touched_parents: &BTreeSet<PathBuf>,
    #[cfg_attr(
        not(target_os = "macos"),
        expect(unused_variables, reason = "only macOS flushes the device cache")
    )]
    flush_via: &Path,
) -> Result<(), String> {
    let mut first_error: Option<String> = None;
    for parent in &with_ancestors_to_storage_root(touched_parents) {
        if let Err(e) = fsync_dir_data(parent) {
            first_error.get_or_insert(e);
        }
    }

    #[cfg(target_os = "macos")]
    if !touched_parents.is_empty() {
        if let Err(e) = macos_flush_device_cache(flush_via) {
            first_error.get_or_insert(e);
        }
    }

    match first_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(not(unix))]
fn sync_touched_directories(
    _touched_parents: &BTreeSet<PathBuf>,
    _flush_via: &Path,
) -> Result<(), String> {
    Ok(())
}

/// Process-wide count of successful per-directory `fsync()` calls [`fsync_dir_data`] actually made
/// — the directory-sync counterpart of [`BARRIER_COUNT`], incremented once per directory whose
/// entry changes were handed to the drive's queue (not once per [`sync_touched_directories`] call,
/// which may sync several directories in one barrier). That is a weaker claim than "durable": on
/// macOS `fsync_dir_data`'s own `fsync` only queues the write, and the device-cache flush that
/// actually confers durability ([`macos_flush_device_cache`], shared across the whole batch) runs
/// afterward and separately — a flush failure does not un-increment this counter. Declared
/// unconditionally so [`dir_sync_count`] needs no `cfg` at any call site; on non-Unix targets
/// `fsync_dir_data` does not exist (there is no directory handle to fsync there — see
/// [`sync_dir`]'s doc comment for the same point), so the counter simply never advances on those
/// targets and the accessor always reads back whatever it started at.
///
/// Not a performance feature: a cheap, always-on observability hook that lets a test prove a
/// barrier actually reached the filesystem for a given directory, rather than only checking the
/// resulting file state — which plain, unsynced `rename` would produce identically.
static DIR_SYNC_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The current value of the process-wide directory-fsync counter — see [`DIR_SYNC_COUNT`].
pub fn dir_sync_count() -> u64 {
    DIR_SYNC_COUNT.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(test)]
thread_local! {
    /// Test-only fault injection for [`fsync_dir_data`]: records every directory path it is
    /// asked to sync, in call order, and can be armed to fail for paths containing a given
    /// substring instead of touching the filesystem. Thread-local because unit tests run
    /// concurrently on separate threads while a given `WriteBatch::finish`/`run_write_barrier`
    /// call always runs entirely on its caller's thread — one test's arming can never be observed
    /// by a concurrently running test on another thread. The exception is a fetched bundle's
    /// import, which runs on a blocking-pool thread: a rig armed around a batch fetch
    /// does not see that import's writes. `DirSyncFaultGuard`'s construct-and-Drop
    /// reset (see its own doc comment) is what additionally isolates tests from each other when
    /// they instead run sequentially (`--test-threads=1`) and reuse the same thread.
    static DIR_SYNC_FAULT: std::cell::RefCell<DirSyncFaultState> =
        const { std::cell::RefCell::new(DirSyncFaultState { attempted: Vec::new(), fail_needle: None, fail_exact: false }) };
}

#[cfg(test)]
#[cfg_attr(not(unix), expect(dead_code, reason = "only the Unix folder syncs read what was armed"))]
struct DirSyncFaultState {
    attempted: Vec<PathBuf>,
    fail_needle: Option<String>,
    /// Whether `fail_needle` must equal the whole path rather than occur in it.
    fail_exact: bool,
}

#[cfg(all(test, unix))]
impl DirSyncFaultState {
    fn fails(&self, dir: &Path) -> bool {
        let path = dir.to_string_lossy();

        self.fail_needle.as_deref().is_some_and(|needle| {
            if self.fail_exact { path == needle } else { path.contains(needle) }
        })
    }
}

/// RAII scope for [`DIR_SYNC_FAULT`]: both construction and `Drop` reset this thread's state, so
/// neither a stale guard from a previous test on a reused thread, nor this guard's own arming
/// once the test that created it is done, can bleed into another test.
#[cfg(test)]
pub(crate) struct DirSyncFaultGuard {
    _syncs: RealSyncs,
}

#[cfg(test)]
impl DirSyncFaultGuard {
    /// Record every directory `fsync_dir_data` is asked to sync; fail none of them.
    pub(crate) fn recording() -> Self {
        // Before arming: a panic here must leave nothing armed.
        let syncs = real_syncs();
        DIR_SYNC_FAULT.with(|f| {
            *f.borrow_mut() =
                DirSyncFaultState { attempted: Vec::new(), fail_needle: None, fail_exact: false }
        });
        DirSyncFaultGuard { _syncs: syncs }
    }

    /// Record every directory, and fail (with a distinctive error, no filesystem access) any
    /// whose path contains `needle`.
    #[cfg(unix)]
    pub(crate) fn failing(needle: &str) -> Self {
        // Before arming: a panic here must leave nothing armed.
        let syncs = real_syncs();
        DIR_SYNC_FAULT.with(|f| {
            *f.borrow_mut() = DirSyncFaultState {
                attempted: Vec::new(),
                fail_needle: Some(needle.to_string()),
                fail_exact: false,
            }
        });
        DirSyncFaultGuard { _syncs: syncs }
    }

    /// Record every directory, and fail only `dir` itself. A folder's path is contained in every
    /// path below it, so [`failing`](Self::failing) cannot fail a folder without failing its
    /// descendants too.
    #[cfg(unix)]
    pub(crate) fn failing_exactly(dir: &Path) -> Self {
        // Before arming: a panic here must leave nothing armed.
        let syncs = real_syncs();
        DIR_SYNC_FAULT.with(|f| {
            *f.borrow_mut() = DirSyncFaultState {
                attempted: Vec::new(),
                fail_needle: Some(dir.to_string_lossy().into_owned()),
                fail_exact: true,
            }
        });
        DirSyncFaultGuard { _syncs: syncs }
    }
}

#[cfg(test)]
impl Drop for DirSyncFaultGuard {
    fn drop(&mut self) {
        DIR_SYNC_FAULT.with(|f| {
            *f.borrow_mut() =
                DirSyncFaultState { attempted: Vec::new(), fail_needle: None, fail_exact: false }
        });
    }
}

/// The directories [`fsync_dir_data`] has been asked to sync on this thread since the current
/// [`DirSyncFaultGuard`] was armed, in call order.
#[cfg(test)]
pub(crate) fn dir_sync_attempts() -> Vec<PathBuf> {
    DIR_SYNC_FAULT.with(|f| f.borrow().attempted.clone())
}

/// Fsync one directory's pending entry changes (e.g. a rename into it) to the drive — the
/// directory counterpart of [`fsync_data`], used by [`sync_touched_directories`]. Opens
/// read-only, exactly like [`sync_dir`]'s own open: a directory cannot be opened write-mode on
/// this platform (`EISDIR`), and POSIX `fsync` works on a read-only descriptor regardless (see
/// [`open_for_sync`]'s doc comment for the same point about files, where a write-mode open is
/// chosen only for Windows' sake — moot here, since this function is Unix-only).
///
/// `pub(crate)` so [`heal_utils`](crate::util::heal_utils)'s entry-heal can fsync a batch of
/// restaged objects' distinct parent directories directly — the same raw primitive
/// [`sync_touched_directories`] uses, never the taint-aware [`sync_dir_or_taint`] wrapper (whose
/// own re-check would refuse while the very taint the heal is resolving still stands).
#[cfg(unix)]
pub(crate) fn fsync_dir_data(dir: &Path) -> Result<(), String> {
    #[cfg(test)]
    if let Some(injected) = DIR_SYNC_FAULT.with(|f| {
        let mut f = f.borrow_mut();
        f.attempted.push(dir.to_path_buf());
        f.fails(dir)
            .then(|| format!("injected directory-sync failure for \"{}\"", dir.to_string_lossy()))
    }) {
        return Err(injected);
    }

    plain_fsync_dir(dir)?;

    DIR_SYNC_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

/// A plain `fsync` of one directory: its entries reach the device's queue, with no device flush
/// of its own (see [`fsync_dir_data`]).
#[cfg(unix)]
fn plain_fsync_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;

    let file = std::fs::File::open(dir).map_err(|e| {
        format!("Error while opening directory \"{}\" to sync it: {}", dir.to_string_lossy(), e)
    })?;

    if unsafe { libc::fsync(file.as_raw_fd()) } != 0 {
        return Err(format!(
            "Error while syncing directory \"{}\": {}",
            dir.to_string_lossy(),
            std::io::Error::last_os_error()
        ));
    }

    Ok(())
}

/// Fsync each of `folders`, and every folder between one of them and the storage root (see
/// [`ancestors_to_storage_root`]), once, so every entry change already made inside them (an unlink
/// included) is durable before the caller's next write. No device flush: the caller's next write
/// must be one whose own file sync flushes the device, such as [`replace_file_atomically`]
/// (`sync_all`, which is `F_FULLFSYNC` on macOS), and it borrows that flush for these folders.
///
/// A no-op when [`fsync_enabled`] is false, and on non-Unix targets, exactly like [`sync_dir`].
///
/// # Arguments
/// * `folders` - The folders to sync. Each must exist.
///
/// # Returns
/// * `Ok(())`      - Every folder was synced.
/// * `Err(String)` - A folder could not be opened or synced; the ones before it were.
pub(crate) fn sync_folders_before_flushed_write(folders: &BTreeSet<PathBuf>) -> Result<(), String> {
    #[cfg(unix)]
    {
        if !fsync_enabled() {
            return Ok(());
        }

        for folder in &with_ancestors_to_storage_root(folders) {
            fsync_dir_data(folder)?;
        }

        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = folders;
        Ok(())
    }
}

/// Best-effort removes every staged temp still referenced by `pending` — the cleanup a failed or
/// aborted batch needs so nothing it staged survives to be discovered later. Shared by
/// [`BulkStoreSession`]'s and [`WriteBatch`]'s failure and abort paths so the invariant ("a batch
/// that will never publish leaves no temp behind") has exactly one implementation instead of
/// several copies that could drift.
///
/// Ignores per-file errors: an entry already consumed by its own rename (see
/// [`run_write_barrier`]) simply fails removal with `NotFound`, which is not a problem here —
/// that entry is already renamed into place (visible; durability is the barrier's concern, not
/// this function's), not leaked.
fn discard_staged_temps(pending: &[(PathBuf, PathBuf)]) {
    for (temp, _) in pending {
        let _ = remove_file(temp);
    }
}

/// A local, explicitly-scoped write batch — the same deferred-publish idea as
/// [`BulkStoreSession`] (see its doc comment for the full crash analysis, which applies here
/// unchanged), but passed by the caller instead of intercepted through the process-wide
/// registry, and safe to share (via `Arc`) across concurrent writer threads.
///
/// [`BulkStoreSession`] is documented as a single-sequential-writer primitive — intercepting
/// *every* [`write_file_atomically`] call in the process through one global registry slot is
/// exactly what makes it unsafe to open around a burst of writes that come from parallel
/// workers (an unrelated concurrent write elsewhere in the process would be silently swept into
/// the same batch). `WriteBatch` avoids that by construction: nothing is intercepted — a writer
/// must explicitly call [`stage`](WriteBatch::stage) on a specific instance, so only writes the
/// caller actually hands to *this* batch ever participate in it. Every `stage` call's own file
/// write happens before it ever touches the shared list, so concurrent callers only ever
/// contend on the cheap final push.
///
/// It exists for `stack`'s and `park`'s tree build, whose object writes run from `TaskExecutor`'s
/// parallel workers (see `model::task::tree_builder::tree_builder_context::TreeBuilderContext`).
///
/// `finish` takes `&self`, not `self` by value (unlike `BulkStoreSession::finish`): a
/// `WriteBatch` is shared via `Arc` across parallel workers for the whole build, so there is no
/// single owner to consume. This is safe because `finish` (and `Drop`) both operate by taking
/// (`mem::take`/`drain`) whatever is currently staged — idempotent by construction: a successful
/// `finish` leaves `pending` empty, so a second `finish` call, or the `Drop` that eventually
/// runs, both find nothing left to do. A *failed* `finish` also leaves `pending` empty (every
/// staged temp is removed before the error is returned — see below), so nothing double-cleans up
/// there either.
///
/// The caller must not let anything that *depends on* a staged write's visibility (most
/// importantly: a ref pointing at a batched object) run until `finish` has returned `Ok` —
/// batching does not make the batch's renames atomic as a set, it only amortizes the fsyncs.
/// A crash mid-`finish` can leave some entries published and others not (exactly like
/// `BulkStoreSession` — see its doc comment), and a `finish` that *returns* an error has a
/// similar shape, though what is durable afterward depends on exactly which step failed — see
/// `finish`'s `# Returns` for the breakdown. In every case no record is kept of which entries
/// these are, so the caller must treat the whole batch as unpublished regardless.
/// `stack_utils::stack_parcel` relies on the `Ok`-gating: it never
/// batches the pallet-head ref write itself, and only calls `update_pallet_head` after the batch
/// covering every object the parcel references has already finished successfully.
pub struct WriteBatch {
    state: std::sync::Mutex<WriteBatchState>,
}

/// The mutable state behind one lock, so [`WriteBatch::reserve_final_path`] and every `stage`
/// call see (and update) the reservation set and the pending list atomically together — see
/// `reserve_final_path`'s doc comment for why that atomicity is what makes it a real dedupe
/// guard, not just a racy best-effort hint.
#[derive(Default)]
struct WriteBatchState {
    pending: StagedWrites,

    /// Every final path staged (or reserved) into this batch so far — see
    /// [`WriteBatch::reserve_final_path`].
    final_paths: std::collections::HashSet<PathBuf>,

    /// Final paths that won their [`WriteBatch::reserve_final_path`] call but have not (yet, or
    /// ever) been staged — exactly the leak set [`WriteBatch::finish`] refuses to publish
    /// through. A winning reservation inserts here; `stage` removes here (a
    /// no-op if the path was never reserved — i.e. staged directly, without going through
    /// `reserve_final_path` first). Maintained incrementally rather than recomputed from
    /// `final_paths` and `pending` on every `finish` call, so a successful finish — the common
    /// case — costs nothing proportional to the batch's size to check.
    reserved_not_staged: std::collections::HashSet<PathBuf>,
}

impl WriteBatch {
    /// Create a new, empty write batch.
    pub fn new() -> Self {
        Self { state: std::sync::Mutex::new(WriteBatchState::default()) }
    }

    /// Stage a write: create and write a fresh temp file now (no fsync — that is the whole
    /// point of batching), and record the `(temp, final)` pair to publish in [`finish`](Self::finish).
    /// `file_path` stays exactly as invisible as it was before this call until `finish` runs —
    /// the atomic-visibility rule (a final name never exists before its bytes are durable)
    /// still holds, the rename has simply not happened yet.
    ///
    /// Safe to call from multiple threads at once: each call's write happens before it ever
    /// touches the shared list, so concurrent callers never contend on anything but the final,
    /// pointer-cheap push.
    ///
    /// If the write itself fails after the temp file was created, the temp is best-effort removed
    /// before the error returns: this path never reaches `pending`, so neither a later `finish`'s
    /// [`discard_staged_temps`] nor `Drop`'s would ever see it to clean it up — and, unlike a
    /// stranded temp inside an object fan-out folder (which `gc`'s reachability sweep eventually
    /// reclaims regardless, see [`BulkStoreSession::finish`]'s doc comment), a temp staged into
    /// some other directory (an inventory folder, via [`stage`](Self::stage))
    /// has no *dedicated* sweeper of its own — it survives until whatever incidentally clears that
    /// directory wholesale (e.g. `inventory_utils::ShardLedger::replace`'s removal of the whole
    /// store), not on any schedule this crate guarantees.
    ///
    /// # Returns
    /// * `Ok(())`      - If the write was staged.
    /// * `Err(String)` - If the temp file could not be created or written.
    pub fn stage(&self, file_path: &DurablePath, content: &[u8]) -> Result<(), String> {
        let file_path = file_path.as_path();
        let temp_path = temp_path_for(file_path)?;
        if let Err(e) = create_and_write_file(&temp_path, content) {
            let _ = remove_file(&temp_path);
            return Err(e);
        }

        let mut state = self.state.lock().expect("write batch lock poisoned");
        state.final_paths.insert(file_path.to_path_buf());
        state.reserved_not_staged.remove(file_path);
        state.pending.push((temp_path, file_path.to_path_buf()));

        Ok(())
    }

    /// Atomically reserve `final_path` for staging in this batch: `true` exactly once for a
    /// given path (the caller that gets it "wins" and must go on to actually stage it, e.g. via
    /// [`write_object_to_file_deferred`]), `false` for every other call — concurrent or later —
    /// with the same path, which must *not* stage it again.
    ///
    /// This is the dedupe [`crate::model::object::loose_object::LooseObject::store_deferred`]
    /// needs: [`does_object_exist`] alone only sees
    /// packs and already-*renamed* final paths, never a write staged earlier in the very same
    /// batch (its final name does not exist yet — that is the whole point of batching). Without
    /// this, every repeated occurrence of the same content hash in one batched walk would
    /// independently decide "not on disk yet" and stage its own full compressed temp — for
    /// heavily duplicated content (many copies of the same vendored asset, say) that is a
    /// multiplier on both wall time and peak disk usage that dedupe-by-existence is supposed to
    /// prevent entirely.
    ///
    /// Checked and inserted under one lock acquisition (the same lock `stage`
    /// use) so two threads reserving the same path at the same instant can never both "win" —
    /// unlike a separate check-then-stage, which would leave a real (if narrow) race window.
    /// Reserving a path does not itself stage anything; the winning caller is still responsible
    /// for calling `stage` afterward (which records the same path into
    /// `final_paths` again — a harmless re-insert — and clears it from the leak set below).
    ///
    /// A win also adds `final_path` to `reserved_not_staged` — the set
    /// [`finish`](Self::finish) checks to catch a winner that never followed through.
    pub fn reserve_final_path(&self, final_path: &DurablePath) -> bool {
        let final_path = final_path.as_path();
        let mut state = self.state.lock().expect("write batch lock poisoned");
        let won = state.final_paths.insert(final_path.to_path_buf());
        if won {
            state.reserved_not_staged.insert(final_path.to_path_buf());
        }
        won
    }

    /// The barrier: fsync every staged write's bytes, then — only once every byte is durable —
    /// rename each into place and fsync the directories that changed. See
    /// [`BulkStoreSession::finish`]'s doc comment for the exact four steps and the full crash
    /// analysis (shared implementation, [`run_write_barrier`]): every conclusion there — no
    /// torn object survives any crash interleaving, an in-flight error leaves no stranded temp —
    /// applies here unchanged.
    ///
    /// Clears the reservation set together with the pending list (both live behind the same
    /// lock) — a batch is drained here either way, so nothing about a prior round should still
    /// influence [`reserve_final_path`] if this instance is ever reused afterward. Nothing is
    /// lost by that: once a write is durable (this call returned `Ok`), [`does_object_exist`]
    /// sees it directly, and a caller reusing a `WriteBatch` for a later round already treats
    /// each `finish` as its own barrier.
    ///
    /// Must only be called once every producer that may
    /// [`reserve_final_path`](Self::reserve_final_path) or [`stage`](Self::stage) into this batch
    /// for this round has actually finished running — the leak check below cannot distinguish a
    /// producer that is merely between winning a reservation and completing its stage from one
    /// that failed outright, so calling `finish` while producers are still in flight can misread
    /// a live, in-progress write as a leak and discard an otherwise-healthy batch. A caller that
    /// fans producers out across tasks or threads must actually wait for every one of them to
    /// complete before calling `finish` — an abort that only signals cancellation, without
    /// waiting for the signal to be observed and every producer to stop, does not satisfy this:
    /// a producer still running between a won reservation and its stage is indistinguishable from
    /// one that failed outright.
    ///
    /// Refuses to run the barrier at all if some path was
    /// [`reserve_final_path`](Self::reserve_final_path)'d but never actually staged: the winner
    /// of a reservation is trusted to go on and stage it, but a fallible step between winning
    /// and staging (in [`crate::model::object::loose_object::LooseObject::store_deferred`]:
    /// `compress()`, or the write itself) can fail after the reservation is already recorded.
    /// Every other caller for that same path already saw `reserve_final_path` return `false`
    /// and, reading that as "someone else is staging this," staged nothing of its own — so
    /// without this check `finish` would happily publish a batch whose `pending` is silently
    /// missing an entry the reservation set promised existed, and a caller downstream (a shard
    /// naming that path's hash) would end up referencing a blob that was never written.
    /// Deliberately *not* fixed by releasing the reservation on the failing caller's error path
    /// instead: a concurrent second occurrence can lose the race (and commit to "already staged,
    /// nothing to do") *before* the first occurrence's failure ever releases anything, so
    /// releasing alone cannot undo a decision another caller already made. Checking here, once,
    /// under the precondition above, catches the mismatch regardless of timing — without
    /// weakening `reserve_final_path`'s one-winner guarantee or reintroducing the redundant
    /// compress-and-stage race it exists to prevent.
    ///
    /// The check itself is `reserved_not_staged`, maintained incrementally rather than
    /// recomputed here: every winning `reserve_final_path` call adds to it, every
    /// `stage` call removes from it, so by the time `finish` runs it already
    /// holds exactly the promises nothing fulfilled — an O(1) empty check on the common,
    /// successful path, not a diff over the whole batch recomputed on every call.
    ///
    /// # Returns
    /// * `Ok(())`      - Every staged write is durable and visible at its final path, and (once
    ///   [`taint_utils::activate`] has been called in this process) no durability
    ///   taint was found standing for this batch's storage root on the re-check
    ///   that runs right before this returns — see [`sync_result_or_taint`]. An
    ///   unactivated process skips that re-check entirely.
    /// * `Err(String)` - A reserved path was never staged, a taint stood before the first rename,
    ///   or a temp-fsync, rename, or
    ///   directory-sync step of the barrier failed. Either way the batch is dead:
    ///   every remaining staged temp was best-effort removed before returning, so
    ///   nothing staged here survives to be published later — but what is already
    ///   on disk depends on which step failed. A leaked reservation is caught
    ///   before the barrier ever runs, so nothing in this batch was renamed. A
    ///   temp-fsync failure, or a taint standing (or unreadable) when the renames
    ///   would begin, means the same: no rename has happened yet, so no
    ///   final path is visible. A rename failure means every entry renamed before
    ///   it is visible, and — when [`fsync_enabled`] (skipped, like every other
    ///   sync step, when it is off) — its directory got a best-effort attempt at
    ///   being fsynced before this error returned; an attempt, not a proof, since
    ///   that attempt can itself also fail (see [`run_write_barrier`]). A failure
    ///   in the barrier's own trailing directory sync (every rename already
    ///   succeeded) means every entry is visible, but directory durability is only
    ///   best-effort attempted, not proven. In every case there is no per-path
    ///   record of which case applies — the caller must
    ///   treat the whole batch as unpublished. A failed `finish` can also leave
    ///   names visible whose directory entries are not proven durable (the
    ///   trailing-sync case above, and the rename-failure case's own visible
    ///   prefix); a retry that dedupes via [`does_object_exist`] will see such a
    ///   name and treat it as already stored. Callers whose retry correctness
    ///   depends on visible-implies-durable must not rely on that after a failed
    ///   `finish` unless [`taint_utils::activate`] has been called: activated, both
    ///   of those directory-sync failures record a durability taint for exactly the
    ///   affected final paths (see [`taint_after_sync_failure`]), which
    ///   [`does_object_exist`]'s own gate then refuses to answer past rather than
    ///   silently trusting. In an activated process a later
    ///   [`heal_utils::heal_if_tainted`](crate::util::heal_utils::heal_if_tainted)
    ///   call (run automatically at the CLI's storage-scope entry) restages exactly
    ///   those paths and clears the taint once every one of them is proven durable
    ///   again.
    pub fn finish(&self) -> Result<(), String> {
        let (pending, leaked) = {
            let mut state = self.state.lock().expect("write batch lock poisoned");
            let pending = std::mem::take(&mut state.pending);
            let leaked = std::mem::take(&mut state.reserved_not_staged);
            state.final_paths.clear();
            (pending, leaked)
        };

        if !leaked.is_empty() {
            discard_staged_temps(&pending);
            // Sorted so the message is deterministic — `reserved_not_staged` itself iterates in
            // hash order.
            let mut leaked: Vec<PathBuf> = leaked.into_iter().collect();
            leaked.sort();
            let message = format!(
                "Error while finishing a write batch: {} final path(s) were reserved but never \
                staged — a fallible step between reservation and staging must have failed (any \
                concurrent or later caller for the same path would have read the reservation as \
                already handled and staged nothing of its own either); refusing to publish this \
                batch: {}",
                leaked.len(),
                leaked.iter().map(|p| p.to_string_lossy()).collect::<Vec<_>>().join(", "),
            );
            return Err(message);
        }

        if pending.is_empty() {
            return Ok(());
        }

        if let Err(error) = run_write_barrier(&pending) {
            discard_staged_temps(&pending);
            return Err(error);
        }

        Ok(())
    }
}

impl Default for WriteBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WriteBatch {
    /// Whatever is still staged when a `WriteBatch` is dropped was never published — a
    /// successful or failed [`finish`](WriteBatch::finish) both empty `pending` on every path
    /// (see their doc comments), so this only ever finds work to do when something staged was
    /// never followed by a `finish` call that saw it: either `finish` was never called at all (an
    /// early `?` return elsewhere), or the batch was reused for a later round (see the type-level
    /// doc comment) whose writes were staged after the last `finish` and never got one of their
    /// own before the drop. Best-effort removes those temps so that case leaks nothing either —
    /// the durability invariant holds trivially, since nothing staged here was ever published.
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            discard_staged_temps(&std::mem::take(&mut state.pending));
        }
    }
}

/// Stage an object write into a [`WriteBatch`] instead of writing (and fsyncing) it immediately.
/// See [`write_object_to_file`] for the immediate form and [`WriteBatch`] for why the deferred
/// form exists.
///
/// # Arguments
/// * `object`  - The object's final path ([`DurablePath::loose_object`]); its fan-out folder is
///   created if missing.
/// * `content` - The content of the object (should be compressed).
/// * `batch`   - The batch to stage the write into.
///
/// # Returns
/// * `Ok(())`      - If the write was staged.
/// * `Err(String)` - If an error occurred while staging the write.
pub fn write_object_to_file_deferred(
    object: &DurablePath,
    content: Vec<u8>,
    batch: &WriteBatch,
) -> Result<(), String> {
    create_object_folder(object)?;

    batch.stage(object, &content)
}

impl Drop for BulkStoreSession {
    /// Dropping without calling [`finish`](BulkStoreSession::finish) aborts: no staged write was
    /// ever fsynced or renamed, so best-effort removing the temp files publishes nothing — the
    /// durability invariant holds trivially, since there is nothing to un-publish. This also runs
    /// (as a harmless no-op) after a *failed* `finish`: `run_barrier` already removed every temp
    /// and cleared the registry itself before returning its error, so there is nothing left here
    /// to find.
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if let Ok(mut registry) = bulk_session_registry().lock() {
            if let Some(pending) = registry.take() {
                discard_staged_temps(&pending);
            }
        }
    }
}

/// Open `path` for a sync/flush call that follows. A *write* handle, not a read-only one:
/// Windows refuses `FlushFileBuffers` on a handle without write access, while POSIX fsyncs any
/// descriptor — so a read-only open works on macOS/Linux and fails on Windows only (see the same
/// constraint on `pack_utils::sync_file`). Opening for write here keeps every platform's staged
/// temp file syncable through one code path.
fn open_for_sync(path: &Path) -> Result<std::fs::File, String> {
    std::fs::OpenOptions::new().write(true).open(path).map_err(|e| {
        format!("Error while opening \"{}\" to sync it: {}", path.to_string_lossy(), e)
    })
}

/// Fsync one file's data to the drive — the *cheap* half of the durability barrier compared to
/// `File::sync_all`. `libc::fsync` only queues the write to the drive: on Linux that already is
/// full durability (there is no cheaper-vs-complete distinction there), so this is the entire
/// per-file cost. On macOS it is cheaper than `sync_all`'s `F_FULLFSYNC` but leaves the drive's
/// write cache unflushed — which is why [`BulkStoreSession::finish`] still runs one
/// `F_FULLFSYNC` afterwards (see [`macos_flush_device_cache`]) to cover the whole batch.
#[cfg(unix)]
fn fsync_data(path: &Path) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;

    let file = open_for_sync(path)?;
    if unsafe { libc::fsync(file.as_raw_fd()) } != 0 {
        return Err(format!(
            "Error while syncing \"{}\": {}",
            path.to_string_lossy(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Windows has no cheaper variant than a full flush, so the per-file step of the barrier falls
/// back to `File::sync_all` here — the batch still amortizes the rename and directory syncs
/// (steps 3-4 of [`BulkStoreSession::finish`]), just not this one.
#[cfg(windows)]
fn fsync_data(path: &Path) -> Result<(), String> {
    open_for_sync(path)?
        .sync_all()
        .map_err(|e| format!("Error while syncing \"{}\": {}", path.to_string_lossy(), e))
}

/// Flush the drive's write cache once via `fcntl(F_FULLFSYNC)` — macOS's actual device-cache
/// flush, which [`fsync_data`] deliberately does not pay per file. The flush is drive-wide, not
/// file-specific, so running it on any one of the batch's files covers every write already
/// queued there by [`fsync_data`].
///
/// `pub(crate)` so [`heal_utils`](crate::util::heal_utils)'s entry-heal can share this exact
/// primitive for its own post-restage flush (via a taint file, or a small anchor file for a
/// directory on a different volume — see that module's doc comment) instead of duplicating the
/// raw `fcntl` call.
#[cfg(target_os = "macos")]
pub(crate) fn macos_flush_device_cache(path: &Path) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;

    let file = open_for_sync(path)?;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) } == -1 {
        return Err(format!(
            "Error while flushing the device cache via \"{}\": {}",
            path.to_string_lossy(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Write an object to a file (atomically, see [`write_file_atomically`]): object writes are
/// skipped when the hash already exists, so a truncated object would never be repaired.
///
/// # Arguments
/// * `object`  - The object's final path ([`DurablePath::loose_object`]); its fan-out folder is
///   created if missing.
/// * `content` - The content of the object (should be compressed).
///
/// # Returns
/// * `Ok(())`      - If the object was written to the file successfully.
/// * `Err(String)` - If an error occurred while writing the object to the file.
pub fn write_object_to_file(object: &DurablePath, content: Vec<u8>) -> Result<(), String> {
    create_object_folder(object)?;

    write_file_atomically(object, &content)
}

/// The fan-out folder a loose object's final path sits in, created if missing.
fn create_object_folder(object: &DurablePath) -> Result<(), String> {
    if let Some(folder) = object.as_path().parent() {
        create_folder_if_not_exists(folder)?;
    }
    Ok(())
}

/// Retrieve the decompressed bytes of the object with the given hash, through a bounded,
/// content-addressed read cache.
///
/// The cache is what makes reconstruction-heavy reads (`blame`, `export`, cross-revision
/// `diff`) viable: those resolve the same objects — and the same delta *bases* — over and over
/// as they walk history, so without a cache each reconstruction re-walks its whole chain. Since
/// an object's hash *is* its content (immutable), a cached value is always valid — no invalidation,
/// even across a `compact` that relocates the bytes. It is bounded by a byte budget and keyed
/// by the warehouse's object root too, so a server hosting several warehouses never serves one
/// warehouse's bytes for another's request.
///
/// # Arguments
/// * `hash` - The hash of the object to retrieve.
///
/// # Returns
/// * `Ok(Vec<u8>)` - The decompressed bytes of the object.
/// * `Err(String)` - The error message.
///
/// This owns-the-bytes form is for callers that need a `Vec` of their own. Callers that only read
/// the bytes, to parse them, bundle them or answer a request with them, should use
/// [`retrieve_object_by_hash_shared`], which hands back the cached `Arc` so a hit is a pointer
/// clone and the one cached allocation is shared instead of copied.
pub fn retrieve_object_by_hash(hash: &str) -> Result<Vec<u8>, String> {
    // The single copy an owned caller needs happens here, *outside* the cache lock — the
    // critical section is only the pointer-sized `Arc` clone inside `retrieve_object_by_hash_shared`.
    Ok(retrieve_object_by_hash_shared(hash)?.as_ref().clone())
}

/// Retrieve the decompressed bytes of the object with the given hash as a shared
/// [`std::sync::Arc`], through the same content-addressed read cache as [`retrieve_object_by_hash`].
///
/// A cache hit clones an `Arc` (a pointer bump) under the lock rather than copying the bytes, so
/// the critical section is pointer-sized regardless of object size — the lever that keeps a
/// read-bound parallel loop from serializing on the cache mutex. The caller then borrows the
/// bytes (`&*arc`) to parse them, sharing the one cached allocation. A caller that needs owned
/// bytes uses [`retrieve_object_by_hash`], which clones once at that boundary (off the lock).
///
/// The returned `Arc` is safe to hold across a storage-scope switch: an object is addressed by
/// (and verified against) its hash, so its bytes are the same bytes in every warehouse that
/// holds it — the cache key isolates *presence* per warehouse, never the content.
pub fn retrieve_object_by_hash_shared(hash: &str) -> Result<std::sync::Arc<Vec<u8>>, String> {
    retrieve_object_by_hash_shared_classified(hash).map_err(|(error, _)| error)
}

/// [`retrieve_object_by_hash_shared`], whose error also carries what [`read_object_as_classified`]
/// says of the failure, so a caller judging it need not read the object again.
pub(crate) fn retrieve_object_by_hash_shared_classified(
    hash: &str,
) -> Result<std::sync::Arc<Vec<u8>>, (String, Option<Unreadable>)> {
    if let Some(bytes) = read_cache_get(hash) {
        return Ok(bytes);
    }

    // Wrap the freshly read bytes in the `Arc` once and share that same allocation with the
    // cache — the caller and the cached entry point at one buffer, never two.
    let bytes = std::sync::Arc::new(read_object_as_classified(hash, Absence::History)?);
    read_cache_put(hash, std::sync::Arc::clone(&bytes));
    Ok(bytes)
}

/// Retrieve an object's bytes **without** consulting or populating the read cache.
///
/// The cache pays for itself on reconstruction-heavy walks that re-read the same objects and
/// delta *bases* (`blame`/`export`/`diff` over trees and blobs). It is pure overhead, though,
/// for objects read once and never delta-reconstructed — parcels, which are stored full and
/// which a full-history `history` walk reads exactly once. Reading those through this bypass
/// skips the per-read cache-key allocation and the cache churn (inserting tens of thousands of
/// single-use entries), and leaves the cache budget for the trees and blobs that reuse it.
pub fn retrieve_object_by_hash_uncached(hash: &str) -> Result<Vec<u8>, String> {
    read_object_uncached(hash)
}

/// [`retrieve_object_by_hash_uncached`], whose error also carries what [`read_object_as_classified`]
/// says of the failure.
pub(crate) fn retrieve_object_by_hash_uncached_classified(
    hash: &str,
) -> Result<Vec<u8>, (String, Option<Unreadable>)> {
    read_object_as_classified(hash, Absence::History)
}

/// Retrieve an object by a hash the caller was handed, such as one a user typed, rather than one
/// history reached. It reads as [`retrieve_object_by_hash`] does, cache refill and refusals
/// included, except for an absence nothing accounts for: the store simply not holding the hash
/// says that alone, uncoded and naming no remedy, since nothing says this warehouse ever held it.
/// An absence that leaves something undecided (a pack this read cannot use, a redaction or
/// withholding record it cannot read) keeps the ordinary [`RefusalCode::ObjectUnreadable`]
/// refusal, since heal acts on those.
///
/// Not cached: a caller-named read is one read, never a walk.
pub fn retrieve_named_object_by_hash(hash: &str) -> Result<Vec<u8>, String> {
    if let Some(bytes) = read_cache_get(hash) {
        return Ok(bytes.as_ref().clone());
    }
    read_object_as(hash, Absence::Named)
}

/// Who named the hash a read is for, which decides what an absence nothing accounts for is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Absence {
    /// History reached it, so the store should hold it: refused
    /// [`RefusalCode::ObjectUnreadable`], naming `forklift heal`.
    History,

    /// The caller was handed it: the store not holding it is all that is known.
    Named,
}

/// The classified outcome of [`read_object_classified`] — the one shape every taint recheck (see
/// `recovery_utils`/`heal_utils`) is built from, so a recheck can never disagree with what an
/// ordinary read of the same hash would actually do.
pub(crate) enum StoreReadOutcome {
    /// The ordinary read succeeds; the bytes hash to the address.
    Verified(Vec<u8>),
    /// Neither packs nor loose hold it, even after the read path's own second look at the packs
    /// (revalidated against the pack folder) on a loose miss.
    Absent,
    /// Something is at the address, but the ordinary read fails on it — this carries the exact
    /// error the read path would surface for it. Decisive, not an unknown: a subsequent ordinary
    /// read of this hash *will* fail the same way. (Except when it was produced inside a delta
    /// reconstruction, for another object's base: there the forced reload is left to the read that
    /// started the reconstruction — see [`read_object_classified`]. Every taint recheck and every
    /// ordinary read a caller makes runs outside one.) The [`Unreadable`] says whether
    /// `forklift heal` can act on it.
    Unverifiable(String, Unreadable),
}

/// What a failed read says of the object it was asked for, to a check that judges that object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadFault {
    /// The store positively decided about the object, as the [`Decided`] says. A verdict on the
    /// object, and the only one a failed read gives.
    Decided(Decided),
    /// The read says nothing of the object: the store could not be consulted, a pack index is
    /// damaged or its data file did not load (heal rebuilds it, and the object may be in it), an
    /// index of another format version or a base read failed some other way, or the absence was
    /// left undecided or is a redaction's or a withholding's.
    Untold,
    /// The store gave the object whole, its bytes matching its address, but this build cannot
    /// parse them. The store verifies every object it gives, so this is never damage: a newer
    /// Forklift may have written it, and only a build that reads it can judge it. No verdict on
    /// the object. The store's own parse of an object's verified bytes (its envelope and kind)
    /// gives this, never a [`ReadFault::Decided`]; only a whole object of a kind this build knows,
    /// which is not the kind asked for, is a verdict ([`Decided::OtherKind`]). What an object
    /// holds (a meta cell, a spine, an office record) is judged by its own reader, not as this.
    Newer,
}

/// What the store positively decided about an object a read asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decided {
    /// It is absent, and nothing leaves that undecided: no refill, redaction, withholding or
    /// pack file whose hash set is unknown accounts for it ([`read_absent`]'s causeless error).
    Absent,
    /// The bytes it holds at the address are damaged: a loose file that does not decompress to
    /// the address, a pack record that does not rebuild to it.
    Damaged,
    /// The bytes read whole, as an object of a kind this build knows that is not the kind asked
    /// for.
    OtherKind,
}

impl ReadFault {
    /// What a failure whose cause [`read_object_as_classified`] gives as `cause` says: no cause is
    /// the absence the store decided, since every read that leaves an absence undecided gives
    /// [`Unreadable::Other`].
    pub(crate) fn of(cause: Option<Unreadable>) -> ReadFault {
        match cause {
            None => ReadFault::Decided(Decided::Absent),
            Some(Unreadable::LooseCorrupt | Unreadable::RecordDamage) => {
                ReadFault::Decided(Decided::Damaged)
            }
            Some(Unreadable::PackDamage | Unreadable::Other) => ReadFault::Untold,
        }
    }
}

/// Why an [`StoreReadOutcome::Unverifiable`] read failed, as far as `forklift heal` is concerned:
/// what [`read_object_uncached`] frames as [`RefusalCode::ObjectUnreadable`] and what it leaves
/// untyped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unreadable {
    /// A pack index heal acts on: one whose data file did not load (a quarantined pair), or one
    /// with a corrupt bucket. Heal rebuilds such an index from its data file, or names what it
    /// held as lost; until it has, the read says nothing of the object (a [`ReadFault::Untold`]).
    PackDamage,
    /// A loose file at the address whose bytes do not decompress, or decompress to other content.
    /// Heal names the object as lost; the file is kept where it is.
    LooseCorrupt,
    /// A pack record whose bytes do not rebuild to the address, or a delta whose base the store
    /// refuses as unreadable. Heal names the object as lost; the pack is kept as it is.
    RecordDamage,
    /// Anything else: an index of another format version, or a delta whose base read failed
    /// some other way.
    Other,
}

/// The classifying read core (DESIGN.html §3.1.1): the single predicate [`read_object_uncached`]
/// and every durability-taint recheck are both expressed through, so a recheck can never drift
/// from what an ordinary read of the same hash would actually do — see [`read_object_uncached`],
/// which is written as a plain match over this function's result rather than a parallel
/// implementation. A prior recheck predicate that merely *resembled* the read path (rather than
/// being it) was found, more than once, to disagree with it on an edge case — this function is
/// the structural fix: there is only one read implementation now.
///
/// One input besides `hash` changes the outcome: whether this thread is inside a delta
/// reconstruction ([`pack_utils::in_reconstruction`], i.e. this hash is another object's base).
/// There, a located-but-broken record is not retried after a forced registry reload — the read
/// that started the reconstruction does that once and re-walks the whole chain, where a reload at
/// every level doubles per level. So inside a reconstruction, `Unverifiable` and the
/// loose-I/O `Err` are not final for the hash; outside one (every taint recheck, every ordinary
/// read a caller makes) they are.
///
/// Mirrors [`read_object_uncached`]'s own shape branch for branch (packs first, then loose, then
/// the packs again on a loose miss) — see that function's doc comment for why packs are consulted
/// first.
///
/// **There is no *unverified* pack→loose fall-through.** Once a pack record for a hash fails to
/// *resolve* ([`pack_utils::retrieve_from_packs`] returning [`pack_utils::PackRetrieval::Failed`]),
/// the loose store is still tried — but only bytes that content-verify to the address
/// ([`object_utils::verify_object_bytes`]) can turn that into [`StoreReadOutcome::Verified`]; a
/// missing or unverifiable loose file leaves the pack failure as the terminal
/// [`StoreReadOutcome::Unverifiable`]. This looks like it could be an omission — "the pack copy is
/// bad, isn't the loose copy worth a try?" — and in an earlier, *unverified* form it was already
/// "fixed" the wrong way once: an object that lives in a pack has no independent loose copy in the
/// common (compacted) case, so a blind fall-through would either find nothing (a wasted stat) or,
/// worse, find a stale/unrelated loose file at that path and clear a taint on an object the
/// ordinary read path can never actually serve — a false clear, strictly worse than leaving the
/// taint standing. The verification clause is what makes trying the loose store safe now: a
/// stale/unrelated file at this hash's fan-out path cannot hash to this hash's own address, so it
/// can only ever yield `Unverifiable`, never a false `Verified` — the fall-through can widen what
/// gets served, never what gets accepted. [`read_object_uncached`] shares this exact behavior by
/// construction (it is a plain match over this function's result, never a parallel
/// implementation); this function's contract is the only place this needs stating.
///
/// # Returns
/// * `Ok(StoreReadOutcome)` - See [`StoreReadOutcome`].
/// * `Err(String)`          - The store itself could not be consulted at all (the pack registry
///   failed to load, or the loose read hit an I/O error that is neither
///   `NotFound` nor content-shaped) — an environment failure, unknown
///   rather than decisive: it says nothing about whether a subsequent
///   ordinary read would succeed or fail.
pub(crate) fn read_object_classified(hash: &str) -> Result<StoreReadOutcome, String> {
    use crate::util::pack_utils::PackRetrieval;

    // Packs first (mirrors `read_object_uncached`): one index pass tries every loaded pack that
    // locates the hash, not merely the first (`retrieve_from_packs`'s own doc comment) — its `?`
    // here is the environment channel, whose only `Err` is a registry load failure, never
    // anything about this particular hash.
    match crate::util::pack_utils::retrieve_from_packs(hash)? {
        PackRetrieval::Verified(bytes) => return Ok(StoreReadOutcome::Verified(bytes)),
        PackRetrieval::NotLocated => {}
        PackRetrieval::Failed(pack_error, cause) => {
            // Every pack that located the hash failed to resolve it. A verified loose copy at
            // this hash's own fan-out path legitimately wins here (see the doc comment above: no
            // *unverified* fall-through, not no fall-through at all) — try it before giving up.
            // Matched rather than `?`-propagated: a loose *I/O* error here is handled specially
            // below, distinct from "loose absent or present-but-unverified".
            match read_loose_if_verified(hash) {
                Ok(Some(bytes)) => return Ok(StoreReadOutcome::Verified(bytes)),
                // Inside a delta reconstruction (this hash is another object's base), the read
                // that started the reconstruction does the one forced reload below and re-walks
                // the whole chain; reloading here as well, at every level, doubles the work per
                // level — 2^depth reloads behind one corrupt chain root.
                Ok(None) if crate::util::pack_utils::in_reconstruction() => {
                    return Ok(StoreReadOutcome::Unverifiable(pack_error, cause));
                }
                Err(loose_io) if crate::util::pack_utils::in_reconstruction() => {
                    return Err(format!(
                        "the loose store could not be consulted ({}) while deciding a hash \
                        whose located pack record failed ({})",
                        loose_io, pack_error
                    ));
                }
                Ok(None) => {
                    // Neither the failed pack record nor the loose store served it. One forced
                    // reload closes the window against a stale mapping, so a good copy an external
                    // `compact` wrote after this process cached its pack set is not shadowed by
                    // this broken record forever. Forced, unlike the loose-miss branch's
                    // revalidation below: the pack folder's names cannot vouch for a record that
                    // is located but broken. The
                    // original pack error stays the primary, decisive reason either way — a
                    // reload that cannot even load the registry does not get to replace a
                    // decisive pack failure with a lesser environment unknown.
                    // Note: the reload `invalidate_cache()`s and rebuilds the *whole* pack
                    // registry, not just this one entry — a persistently-broken record read
                    // repeatedly pays a full reload per read, not a one-time cost.
                    // Cold/corruption-path only (a located record already failed to resolve
                    // first) — the known reload-thrash class (FORK-50); the loose-miss branch
                    // below no longer shares it, since it revalidates rather than reloading.
                    return Ok(
                        match crate::util::pack_utils::retrieve_from_packs_reloading(hash) {
                            Ok(PackRetrieval::Verified(bytes)) => StoreReadOutcome::Verified(bytes),
                            _ => StoreReadOutcome::Unverifiable(pack_error, cause),
                        },
                    );
                }
                Err(loose_io) => {
                    // The loose store itself could not be *consulted* (a genuine I/O error, not
                    // NotFound) — an unconsulted location, not a verdict. Returning `Unverifiable`
                    // here would claim "no servable copy exists" over a copy this read merely
                    // failed to check, and that claim is exactly what clears taints
                    // (`Unverifiable` → `truly_missing` → `resolved` once unreferenced). Still
                    // attempt the one reloading pack retry first — a verified copy an external
                    // `compact` wrote must still be served ("a read that can serve must serve");
                    // only once that retry also fails to serve does this become an environment
                    // `Err` carrying both causes, never discarding the pack error. This is
                    // remainder-and-recheck-next-run, the right outcome for a transient I/O error,
                    // and it matches the `NotLocated` path below, which already treats a
                    // non-`NotFound` loose I/O error as environment `Err`. No deterministic
                    // falsifier exists for this arm (it needs a loose file made unreadable behind
                    // a broken pack record — a non-portable permission fixture; see the design's
                    // own can't-build note), so this is comment-justified, not test-pinned.
                    return match crate::util::pack_utils::retrieve_from_packs_reloading(hash) {
                        Ok(PackRetrieval::Verified(bytes)) => Ok(StoreReadOutcome::Verified(bytes)),
                        _ => Err(format!(
                            "the loose store could not be consulted ({}) while deciding a hash \
                            whose located pack record failed ({})",
                            loose_io, pack_error
                        )),
                    };
                }
            }
        }
    }

    #[cfg(test)]
    run_before_loose_read();

    // Loose fallback: a freshly written object not yet swept into a pack, or genuinely absent.
    let file_path = get_path_for_object_file(hash)?;

    let compressed = match std::fs::read(&file_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Neither the packs nor a loose file holds it. Ask the packs once more: a `compact` in
            // another process can have packed this object and swept its loose source between the
            // pack lookup above and the loose read, and `retrieve_from_packs` revalidates its
            // cached set against the pack folder on a miss, so a pack published since is seen.
            return match crate::util::pack_utils::retrieve_from_packs(hash) {
                Ok(PackRetrieval::Verified(bytes)) => Ok(StoreReadOutcome::Verified(bytes)),
                // The single `Absent`-production site (FORK-47, DESIGN.html §3.1.1): gated
                // against the *enumerable* quarantine set only (`quarantine_reason`, a binary
                // search over each quarantined index's resident bytes — no per-hash parse, and the
                // set it reads was just revalidated by the miss above). A hash a quarantined
                // (data-missing) index names is not "no surviving index names this hash," so it
                // must read `Unverifiable` naming that index rather than a bare `Absent`
                // indistinguishable from never-existed. An *unenumerable* (unparseable) index is
                // never consulted here — its hash set is unknown, so it can only ever change what
                // gets surfaced (a later leg), never this verdict (I4).
                Ok(PackRetrieval::NotLocated) => {
                    match crate::util::pack_utils::quarantine_reason(hash)? {
                        Some((reason, cause)) => Ok(StoreReadOutcome::Unverifiable(reason, cause)),
                        None => Ok(StoreReadOutcome::Absent),
                    }
                }
                Ok(PackRetrieval::Failed(e, cause)) => Ok(StoreReadOutcome::Unverifiable(e, cause)),
                // The reload itself could not consult the store at all — an environment unknown,
                // not a decisive verdict about this hash, so it must propagate as `Err` rather
                // than being misclassified `Unverifiable` (a stale reload-registry conflation).
                Err(e) => Err(e),
            };
        }
        Err(error) => {
            return Err(format!(
                "Error while reading object from file \"{}\": {}",
                file_path.display(),
                error
            ));
        }
    };

    Ok(match decode_loose(hash, &compressed) {
        Ok(bytes) => StoreReadOutcome::Verified(bytes),
        Err(e) => StoreReadOutcome::Unverifiable(e, Unreadable::LooseCorrupt),
    })
}

#[cfg(test)]
thread_local! {
    /// A step [`read_object_classified`] runs once on this thread, after the pack lookup missed and
    /// before the loose read: where a test puts another process's `compact`, which can land
    /// between the two.
    static BEFORE_LOOSE_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

/// Run `step` once on this thread, inside the next read whose pack lookup misses, just before that
/// read looks for a loose file. Dropping the guard disarms a step that has not run, so it never
/// fires inside a later read the test did not aim it at.
#[cfg(test)]
#[must_use = "the step is disarmed when the guard drops"]
pub(crate) fn before_next_loose_read(step: impl FnOnce() + 'static) -> LooseReadStep {
    BEFORE_LOOSE_READ.with(|slot| *slot.borrow_mut() = Some(Box::new(step)));
    LooseReadStep(())
}

/// The guard [`before_next_loose_read`] returns.
#[cfg(test)]
pub(crate) struct LooseReadStep(());

#[cfg(test)]
impl Drop for LooseReadStep {
    fn drop(&mut self) {
        BEFORE_LOOSE_READ.with(|slot| slot.borrow_mut().take());
    }
}

/// Take and run the step [`before_next_loose_read`] armed, if any.
#[cfg(test)]
fn run_before_loose_read() {
    let step = BEFORE_LOOSE_READ.with(|slot| slot.borrow_mut().take());
    if let Some(step) = step {
        step();
    }
}

/// A loose file's bytes, decompressed and checked against `hash`: the one decode every loose read
/// goes through. [`verify_loose`] is its streamed twin for a scan of the loose store; the two
/// share the decompression and the content-addressing check, so a change to one belongs in both.
///
/// # Returns
/// * `Ok(Vec<u8>)`  - The object's bytes; they hash to `hash`.
/// * `Err(String)`  - The bytes do not decompress, or decompress to other content; the message
///   names `hash`.
pub(crate) fn decode_loose(hash: &str, compressed: &[u8]) -> Result<Vec<u8>, String> {
    // Trusted bytes: a loose file is self-written from hash-verified plaintext, never foreign
    // compressed bytes, and the grandfathered-giant contract requires this read to stay
    // unbounded so a pre-existing over-ceiling object stays readable.
    #[allow(clippy::disallowed_methods)]
    let bytes = zstd::stream::decode_all(compressed).map_err(|e| {
        format!("Object {} is corrupt: its stored bytes do not decompress ({}).", hash, e)
    })?;

    // Same content-addressing guarantee the pack path enforces: a corrupt loose file fails the
    // read rather than silently returning wrong bytes.
    crate::util::object_utils::verify_object_bytes(hash, &bytes)?;
    Ok(bytes)
}

/// Read the loose copy at `hash`'s own fan-out path, returning it only if it decodes and
/// content-verifies. `Ok(None)` folds together "no loose file" and "a loose file exists but is
/// not a servable copy of this hash" (a decode failure or a hash mismatch) — the caller's only
/// next move in either case is the same reloading pack retry, so there is nothing for it to
/// distinguish between them for. A genuine I/O error (not `NotFound`) still propagates as an
/// environment failure, exactly as the ordinary loose branch below does.
fn read_loose_if_verified(hash: &str) -> Result<Option<Vec<u8>>, String> {
    let file_path = get_path_for_object_file(hash)?;

    let compressed = match std::fs::read(&file_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "Error while reading object from file \"{}\": {}",
                file_path.display(),
                error
            ));
        }
    };

    Ok(decode_loose(hash, &compressed).ok())
}

/// Read an object's decompressed bytes straight from the store, without consulting the read
/// cache. The uncached body of [`retrieve_object_by_hash`].
///
/// Packs are consulted *first*: locating an object in a pack is a syscall-free binary search of
/// one bucket of the mapped index, so once a warehouse is compacted (the common case at scale — most objects
/// are packed) a read is served without the guaranteed-to-fail loose `open` it used to pay on
/// every packed object. The loose store is the fallback for an object written but not yet packed.
///
/// A plain match over [`read_object_classified`] — not a parallel implementation of its own —
/// which is what makes disagreement between an ordinary read and a taint recheck built on the
/// same core structurally impossible (DESIGN.html §3.1.1).
///
/// The one place an ordinary read's failure gets its code: pack damage ([`Unreadable::PackDamage`]),
/// a corrupt loose file ([`Unreadable::LooseCorrupt`]), a pack record that does not rebuild to the
/// address ([`Unreadable::RecordDamage`]) and an absence nothing else accounts for are framed
/// [`RefusalCode::ObjectUnreadable`], whose next step is `forklift heal`. What heal cannot act on
/// stays untyped: an index of another format version, a delta whose base read failed uncoded, an
/// absence a redaction or a withholding explains. A hash the caller was
/// handed rather than reached through history is read by [`retrieve_named_object_by_hash`], whose
/// plain absence is untyped too. Classified readers never see the frame, so a reason heal itself
/// reports never embeds one.
fn read_object_uncached(hash: &str) -> Result<Vec<u8>, String> {
    read_object_as(hash, Absence::History)
}

/// [`read_object_uncached`], with the final absence told as `absence` says.
fn read_object_as(hash: &str, absence: Absence) -> Result<Vec<u8>, String> {
    read_object_as_classified(hash, absence).map_err(|(error, _)| error)
}

/// [`read_object_as`], whose error also says what is known of the failure: the cause of an
/// [`StoreReadOutcome::Unverifiable`] read, [`Unreadable::Other`] for an environment error or an
/// absence left undecided, and `None` only for an absence nothing else accounts for.
fn read_object_as_classified(
    hash: &str,
    absence: Absence,
) -> Result<Vec<u8>, (String, Option<Unreadable>)> {
    match read_object_classified(hash).map_err(|error| (error, Some(Unreadable::Other)))? {
        StoreReadOutcome::Verified(bytes) => Ok(bytes),
        StoreReadOutcome::Unverifiable(e, cause) => {
            Err((unverifiable_read_error(hash, e, cause), Some(cause)))
        }
        StoreReadOutcome::Absent => read_absent(hash, absence),
    }
}

/// The ordinary read's answer for an object [`read_object_classified`] found absent: a cache
/// warehouse's refill, a redaction's or withholding's refusal, or the missing-object refusal. The
/// error's cause is as [`read_object_as_classified`] says.
fn read_absent(hash: &str, absence: Absence) -> Result<Vec<u8>, (String, Option<Unreadable>)> {
    let other = |error: String| (error, Some(Unreadable::Other));

    // A cache warehouse fetches an object it holds by hash, then reads it as stored.
    if super::cache_miss::refill_recorded(hash).map_err(other)? {
        return match read_object_classified(hash).map_err(other)? {
            StoreReadOutcome::Verified(bytes) => Ok(bytes),
            StoreReadOutcome::Unverifiable(e, cause) => {
                Err((unverifiable_read_error(hash, e, cause), Some(cause)))
            }
            StoreReadOutcome::Absent => Err(other(format!(
                "Object {} was fetched from the origin and stored, yet the store does not hold it.",
                hash
            ))),
        };
    }

    // Absent because a redaction applied here removed it: refused as redacted, never as
    // a missing object. The cache refill above never fetches such a hash. An unreadable
    // applied record leaves the absence undecided, so the missing-object error below
    // stands, with the record's own error added rather than in its place.
    let applied = super::applied_redactions::absent_read_refusal(hash);
    if let Ok(Some(refusal)) = applied {
        return Err(other(refusal));
    }

    // Absent because this warehouse's remote withholds it and a fetch left it out: refused
    // as withheld, with the host's statement, never as a missing object. An unreadable
    // unavailable record leaves the absence undecided in the same way.
    let unavailable = super::unavailable::absent_read_refusal(hash);
    if let Ok(Some(refusal)) = unavailable {
        return Err(other(refusal));
    }

    // The same NotFound-shaped message the read path has always produced for this case —
    // reconstructed here (rather than carried on the `Absent` variant, which is bare by
    // design) since nothing about the message depends on which of the two `Absent`
    // sources in `read_object_classified` produced it.
    let records_decided = applied.is_ok() && unavailable.is_ok();
    let file_path = get_path_for_object_file(hash).map_err(other)?;
    let missing = format!(
        "Error while reading object from file \"{}\": {}",
        file_path.display(),
        std::io::Error::from(std::io::ErrorKind::NotFound)
    );
    // Each record's reason goes in without its own next step: this refusal names the step.
    let reason = crate::error::frames_without_steps;
    let missing = match applied {
        Err(record) => format!(
            "{}. Whether a redaction removed it could not be told: {}",
            missing,
            reason(&record)
        ),
        Ok(_) => missing,
    };
    let missing = match unavailable {
        Err(record) => format!(
            "{}. Whether its remote withholds it could not be told: {}",
            missing,
            reason(&record)
        ),
        Ok(_) => missing,
    };

    // Pack files whose hash set is unknown may hold it; they never change the verdict
    // (I4), only what the reader is told. A pack registry that cannot be loaded leaves the
    // absence undecided: what it would have listed may hold the object.
    let (holders, registry) = match crate::util::pack_utils::unindexed_holders() {
        Ok(holders) => (holders, None),
        Err(error) => (Vec::new(), Some(error)),
    };
    let missing = match &registry {
        Some(error) => {
            format!("{}. Whether a pack file holds it could not be told: {}", missing, error)
        }
        None => missing,
    };

    // Nothing left undecided and nothing says the store ever held it: a hash the caller
    // was handed is simply not here.
    let decided = records_decided && registry.is_none() && holders.is_empty();
    if absence == Absence::Named && decided {
        return Err((format!("Object {} is not in this store.", hash), None));
    }

    let missing = match holders.is_empty() {
        true => missing,
        false => format!(
            "{}. It may be in a pack file this read cannot use: {}",
            missing.trim_end_matches('.'),
            holders
                .iter()
                .map(|path| format!("\"{}\"", path.to_string_lossy()))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    Err((object_unreadable(missing), if decided { None } else { Some(Unreadable::Other) }))
}

/// Whether the loose file `reader` yields decompresses to content that hashes to `hash`: what
/// [`decode_loose`] decides, streamed from the file through the decoder into the hasher so neither
/// the compressed nor the decompressed object is ever held whole.
///
/// # Returns
/// * `Ok(Ok(()))`          - It does.
/// * `Ok(Err(String))`     - It does not decompress, or decompresses to other content; the message
///   names `hash`, as [`decode_loose`]'s does.
/// * `Err(std::io::Error)` - `reader` itself failed: nothing is known about the file.
pub(crate) fn verify_loose(
    hash: &str,
    reader: impl std::io::Read,
) -> std::io::Result<Result<(), String>> {
    // An environment failure is told apart from a decode failure by reading through a reader that
    // records the errors it passes on. An interruption is retried by the readers above it, so it
    // is never one.
    struct Tracked<R> {
        inner: R,
        error: Option<std::io::ErrorKind>,
    }
    impl<R: std::io::Read> std::io::Read for Tracked<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.inner.read(buf).inspect_err(|error| {
                if error.kind() != std::io::ErrorKind::Interrupted {
                    self.error = Some(error.kind());
                }
            })
        }
    }
    let mut tracked = Tracked { inner: reader, error: None };

    // Trusted bytes, read back from this store's own loose files, as in `decode_loose`, whose
    // unbounded decode this mirrors.
    #[allow(clippy::disallowed_methods)]
    let hashed = zstd::stream::read::Decoder::new(&mut tracked)
        .and_then(crate::util::object_utils::hash_object_reader);
    match (hashed, tracked.error) {
        (Ok(actual), _) => Ok(crate::util::object_utils::verify_object_hash(hash, &actual)),
        (Err(error), Some(_)) => Err(error),
        (Err(e), None) => Ok(Err(format!(
            "Object {} is corrupt: its stored bytes do not decompress ({}).",
            hash, e
        ))),
    }
}

/// The ordinary read's error for an [`StoreReadOutcome::Unverifiable`] outcome: framed
/// [`RefusalCode::ObjectUnreadable`] for pack damage, a damaged pack record and a corrupt loose
/// file (whose message already names the object), `error` itself otherwise.
fn unverifiable_read_error(hash: &str, error: String, cause: Unreadable) -> String {
    match cause {
        Unreadable::LooseCorrupt => object_unreadable(error),
        Unreadable::PackDamage | Unreadable::RecordDamage => {
            object_unreadable(format!("Object {} cannot be read: {}", hash, error))
        }
        Unreadable::Other => error,
    }
}

/// `message` framed as [`RefusalCode::ObjectUnreadable`]. A message already framed keeps its own
/// code.
fn object_unreadable(message: String) -> String {
    if crate::error::deframe(&message).is_some() {
        return message;
    }
    let message = match message.ends_with('.') {
        true => message,
        false => format!("{}.", message),
    };
    CoreError::refusal(RefusalCode::ObjectUnreadable, message, "forklift heal").into()
}

/// The read cache's byte budget. When the live generation reaches it, it is retired to the
/// second generation and a fresh one starts — an approximate LRU that never exceeds ~2× this.
pub(crate) const READ_CACHE_BUDGET: usize = 128 * 1024 * 1024;

/// Objects larger than this are not cached (one huge object must not evict the whole working
/// set of small trees and blobs a walk actually reuses).
pub(crate) const READ_CACHE_MAX_ENTRY: usize = READ_CACHE_BUDGET / 8;

/// A bounded content-addressed object cache. Entries are `Arc`-shared, so a hit clones a pointer
/// under the lock and the caller shares that one allocation — an owned-bytes caller copies out
/// afterwards, off the lock (see [`retrieve_object_by_hash`] vs [`retrieve_object_by_hash_shared`]).
/// See [`super::two_gen_cache::TwoGenCache`] for the eviction/bounding shape (shared with
/// `object_utils`'s parsed-tree cache).
fn read_cache() -> &'static super::two_gen_cache::TwoGenCache<Vec<u8>> {
    static CACHE: std::sync::OnceLock<super::two_gen_cache::TwoGenCache<Vec<u8>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        super::two_gen_cache::TwoGenCache::new(READ_CACHE_BUDGET, READ_CACHE_MAX_ENTRY)
    })
}

/// The cache key: the object hash qualified by the warehouse's object root, so a server hosting
/// several warehouses keeps them isolated (identical content shares a hash regardless, but a
/// warehouse must never be served an object it does not itself hold).
///
/// `pub(crate)` so `object_utils`'s parsed-tree cache can key itself identically — the two
/// caches must never disagree about which warehouse a hash belongs to.
///
/// The root is spelled by its debug form, which escapes every byte that is not UTF-8, so two
/// roots whose names differ only there never share a key.
pub(crate) fn read_cache_key(hash: &str) -> String {
    match FRESH_READS.get() {
        Some(walk) => format!("{}{}", fresh_reads_prefix(walk), hash),
        None => format!("{}{}", read_cache_prefix(), hash),
    }
}

/// What every [`read_cache_key`] of the current warehouse starts with, [`FreshReads`] included.
pub(crate) fn read_cache_prefix() -> String {
    format!("{:?}\u{0}", get_path_objects_root())
}

/// What the keys of the [`FreshReads`] numbered `walk` start with.
fn fresh_reads_prefix(walk: u64) -> String {
    format!("{}{}\u{0}", read_cache_prefix(), walk)
}

thread_local! {
    /// The [`FreshReads`] this thread is inside, if any.
    static FRESH_READS: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// While held, this thread's reads are answered by the store: an object, parsed tree or delta base
/// cached before the guard, or by another thread, is not used. For a walk that must learn what the
/// store holds now, since a cached copy outlives the object it was read from.
///
/// The walk still caches what it reads itself, under keys of its own that are dropped with the
/// guard, so trees and delta bases it meets again are read once. It trusts the cached pack set:
/// call `pack_utils::refresh_cached_packs` first.
pub(crate) struct FreshReads {
    walk: u64,
    outer: Option<u64>,
    /// The guard belongs to the thread that entered it.
    _not_send: std::marker::PhantomData<*const ()>,
}

impl FreshReads {
    pub(crate) fn enter() -> FreshReads {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let walk = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        FreshReads {
            walk,
            outer: FRESH_READS.replace(Some(walk)),
            _not_send: std::marker::PhantomData,
        }
    }
}

impl Drop for FreshReads {
    fn drop(&mut self) {
        FRESH_READS.set(self.outer);

        let prefix = fresh_reads_prefix(self.walk);
        read_cache().remove_prefixed(&prefix);
        super::object_utils::forget_trees_prefixed(&prefix);
        super::pack_utils::forget_unverified_bases(&prefix);
    }
}

/// The read cache's copy of `hash`, if it holds one. Every entry hashed to its key before it was
/// put there, which is why `pack_utils`'s unverified delta-base fetch looks here first.
pub(crate) fn read_cache_get(hash: &str) -> Option<std::sync::Arc<Vec<u8>>> {
    read_cache().get(&read_cache_key(hash))
}

/// Drop the current warehouse's entries from the read cache (see `pack_utils::forget_warehouse`).
pub(crate) fn forget_cached_objects() {
    read_cache().remove_prefixed(&read_cache_prefix());
}

fn read_cache_put(hash: &str, bytes: std::sync::Arc<Vec<u8>>) {
    // Weighed by its own length; store the caller's `Arc` directly — the fetched allocation is
    // shared, never re-copied.
    let weight = bytes.len();
    read_cache().put(&read_cache_key(hash), bytes, weight);
}

/// Retrieve the bytes of the inventory data file for the given warehouse path key.
///
/// # Arguments
/// * `key` - The warehouse path key of the directory to retrieve the inventory for
///   (see `WarehousePath::as_key`).
///
/// # Returns
/// * `Ok(Vec<u8>)` - The bytes of the inventory data file.
/// * `Err(String)` - If the inventory does not exist, or an error occurred while reading it.
pub fn retrieve_inventory_by_key(key: &str) -> Result<(PathBuf, Vec<u8>), String> {
    let (path, bytes_opt) = retrieve_inventory_or_none_by_key(key)?;
    let bytes = bytes_opt.ok_or(format!(
        "Inventory file not found for folder \"{}\".",
        load_guard_utils::display_path(key)
    ))?;

    Ok((path, bytes))
}

/// Retrieve the bytes of the inventory file associated with the given warehouse path key,
/// or return `None`, if no inventory exists for the given key.
///
/// # Arguments
/// * `key` - The warehouse path key of the directory to retrieve the inventory for.
///
/// # Returns
/// * `Ok((PathBuf, Some(Vec<u8>)))` - If the inventory file was found:
///    * `PathBuf`       - The path of the inventory file.
///    * `Some(Vec<u8>)` - The contents of the inventory file.
/// * `Ok((PathBuf, None))` - If the inventory file was not found:
///    * `PathBuf` - The path where the inventory file should have been.
/// * `Err(String)` - If the inventory file exists but could not be read, or the shard's address is
///   damaged (see [`judge_shard_address`]).
pub fn retrieve_inventory_or_none_by_key(key: &str) -> Result<(PathBuf, Option<Vec<u8>>), String> {
    let (file_path, present) = judge_shard_address(key)?;

    if !present {
        return Ok((file_path, None));
    }

    match std::fs::read(&file_path) {
        Ok(bytes) => Ok((file_path, Some(bytes))),
        // Removed since it was judged: a concurrent writer unstaged it.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((file_path, None)),
        Err(e) => Err(format!(
            "Error while reading the inventory of folder \"{}\" from file \"{}\": {}",
            load_guard_utils::display_path(key),
            file_path.to_string_lossy(),
            e
        )),
    }
}

/// The path of `key`'s shard, and whether a shard is there, once every level of its address has
/// been judged without following a link.
///
/// Only an absent shard is "no shard": anything else, such as a file where a shard folder belongs,
/// would otherwise read as a directory with nothing staged. And Forklift makes only real folders
/// and a regular file on a shard's address, so a link at any level is damage: read through it,
/// another folder's file would pass for this directory's staged state, and written through it, a
/// shard would land outside the staging area.
///
/// # Arguments
/// * `key` - The warehouse path key of the directory.
///
/// # Returns
/// * `Ok((PathBuf, bool))` - The shard's path, and whether a shard file is there.
/// * `Err(String)`         - If a level of the address is not what Forklift makes there, or could
///   not be read.
pub fn judge_shard_address(key: &str) -> Result<(PathBuf, bool), String> {
    let file_path = get_inventory_data_path_for_key(key)?;
    let present = judge_shard_file(key, &file_path)?;

    Ok((file_path, present))
}

/// [`judge_shard_address`] for `file_path`, `key`'s shard file however its caller built the path:
/// whether a shard file is there, once every level of its address has been judged without
/// following a link.
pub(crate) fn judge_shard_file(key: &str, file_path: &Path) -> Result<bool, String> {
    let damaged = |entry: &Path, expected: &str| {
        Err(format!(
            "The inventory of folder \"{}\" cannot be used: \"{}\" is not a {} (a link is never followed). {}",
            load_guard_utils::display_path(key),
            entry.to_string_lossy(),
            expected,
            STAGING_DAMAGE_REMEDY
        ))
    };

    // The folders first: below a non-folder, the shard itself reads as not found on Windows and as
    // not a directory elsewhere, and neither names the damage.
    if let Some(folder) = non_folder_in_shard_chain(file_path) {
        if file_path.ancestors().nth(4) == Some(folder) {
            return Err(unresolved_inventory_root(folder));
        }
        return damaged(folder, "folder");
    }

    match std::fs::symlink_metadata(file_path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => damaged(file_path, "file"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!(
            "Error while reading the inventory of folder \"{}\" from file \"{}\": {}",
            load_guard_utils::display_path(key),
            file_path.to_string_lossy(),
            e
        )),
    }
}

/// What a user does about damage Forklift never makes in the staging area, such as a link: remove
/// the entry, then reset the staging area to the pallet head.
pub const STAGING_DAMAGE_REMEDY: &str =
    "Remove it, then run \"forklift unload .\" to reset the staging area to the pallet head.";

/// The refusal for an inventory root that is there but does not resolve to a folder. It may be a
/// link to an inventory moved elsewhere whose target is out of reach, such as an unmounted drive:
/// then the way out is to bring the target back, since a reset would abandon what is staged there.
pub fn unresolved_inventory_root(inventory_root: &Path) -> String {
    format!(
        "The inventory folder \"{}\" does not resolve to a folder. If it is a link to an inventory moved \
        elsewhere, make its target available again (a drive that is not mounted, say); otherwise {}",
        inventory_root.to_string_lossy(),
        STAGING_DAMAGE_REMEDY.replacen("Remove", "remove", 1)
    )
}

/// The first entry, from a shard's own folder up to the inventory root, that exists and is not a
/// folder: the shard folder, its fan-out folder and the store root, where Forklift makes only real
/// folders and a link is damage, then the inventory root, which may be a link to the folder it was
/// moved to but must resolve to one.
fn non_folder_in_shard_chain(data_path: &Path) -> Option<&Path> {
    let mut chain = data_path.ancestors().skip(1);

    let in_store = chain
        .by_ref()
        .take(3)
        .find(|folder| std::fs::symlink_metadata(folder).is_ok_and(|meta| !meta.is_dir()));

    in_store.or_else(|| {
        chain.next().filter(|root| {
            std::fs::symlink_metadata(root).is_ok()
                && !std::fs::metadata(root).is_ok_and(|meta| meta.is_dir())
        })
    })
}

/// The path of the inventory metadata file, whether or not it exists.
pub fn get_inventory_metadata_path() -> PathBuf {
    get_path_inventory_root().join(FILE_NAME_INVENTORY_METADATA)
}

/// Retrieve the contents of the inventory metadata file (i.e. the paths of existing inventory
/// files), if it exists.
///
/// # Returns
/// * `Ok((PathBuf, Some(BTreeSet<String>)))` - If the inventory metadata was found:
///    * `PathBuf`                - The path of the inventory metadata file.
///    * `Some(BTreeSet<String>)` - The paths of inventory files in a `BTreeSet`.
/// * `Ok((PathBuf, None))` - If the inventory metadata file does not exist and the store holds no
///   shard:
///    * `PathBuf` - The path where the inventory metadata file should have been.
/// * `Err(String)` - The error message if the inventory metadata file exists, but there was an
///   error while reading it, or the inventory root does not resolve to a folder. A file that is
///   damaged, missing while the store holds a shard, or not a regular file is refused as
///   `inventory_damaged` (the last with removing it as the next step), and one in another
///   version's format with its own message.
pub fn retrieve_inventory_metadata_or_none() -> Result<(PathBuf, Option<BTreeSet<String>>), String>
{
    let metadata_store_path = get_inventory_metadata_path();

    // The registered set decides what every writer may touch, so it is never read through a link,
    // and an inventory root that is out of reach is not taken for one with nothing registered.
    match std::fs::symlink_metadata(&metadata_store_path) {
        Ok(metadata) if metadata.is_file() => {}
        // Once it is removed, the shards it registered read as a missing record over shards, which
        // only heal's rebuild mends: a reset reads the record first, and is refused.
        Ok(_) => return Err(crate::error::CoreError::refusal(
            crate::error::RefusalCode::InventoryDamaged,
            format!(
                "The inventory metadata \"{}\" is not a file (a link is never followed), so which \
                 directories have staged content is not known. Nothing was changed.",
                metadata_store_path.to_string_lossy()
            ),
            format!(
                "remove \"{}\", then run \"forklift heal\" to rebuild it from the staging on disk",
                metadata_store_path.to_string_lossy()
            ),
        )
        .into()),
        Err(e) => {
            let inventory_root = get_path_inventory_root();
            if std::fs::symlink_metadata(&inventory_root).is_ok()
                && !std::fs::metadata(&inventory_root).is_ok_and(|meta| meta.is_dir())
            {
                return Err(unresolved_inventory_root(&inventory_root));
            }
            // No writer publishes a shard before registering its key, and nothing removes the
            // metadata file, so shards with no file are damage. Read as nothing registered, they
            // would be swept by the next subtree removal.
            if e.kind() == std::io::ErrorKind::NotFound {
                return match shard_data_addresses(true)?.is_empty() {
                    true => Ok((metadata_store_path, None)),
                    false => Err(inventory_damaged(
                        &metadata_store_path,
                        "is missing, while the staging area still holds shards",
                    )),
                };
            }
            return Err(format!(
                "Error while reading inventory metadata from file \"{}\": {}",
                metadata_store_path.to_string_lossy(),
                e
            ));
        }
    }

    let metadata_bytes = std::fs::read(&metadata_store_path).map_err(|e| {
        format!(
            "Error while reading inventory metadata from file \"{}\": {}",
            metadata_store_path.to_string_lossy(),
            e
        )
    })?;
    let metadata: BTreeSet<String> = record_utils::from_bytes(
        &metadata_bytes,
        INVENTORY_METADATA_RECORD,
        INVENTORY_METADATA_VERSION,
    )
    .map_err(|e| match e {
        // Another version's header is not damage: gate_inventory_layout refuses it too.
        record_utils::RecordError::OtherVersion(_) => format!(
            "The inventory metadata file \"{}\" {}",
            metadata_store_path.to_string_lossy(),
            e.describe()
        ),
        // A zeroed or cut file loses its header, so a missing one is damage too, never the
        // older Forklift that `describe` names: the gate refuses an older layout first.
        record_utils::RecordError::Unversioned => {
            inventory_damaged(&metadata_store_path, "does not open with its format header")
        }
        _ => inventory_damaged(&metadata_store_path, e.describe().trim_end_matches('.')),
    })?
    .into_iter()
    .collect();

    Ok((metadata_store_path, Some(metadata)))
}

/// The `inventory_damaged` refusal of the metadata file at `path`, which `why` (a phrase that
/// follows "The inventory metadata file") says is damaged.
fn inventory_damaged(path: &Path, why: &str) -> String {
    crate::error::CoreError::refusal(
        crate::error::RefusalCode::InventoryDamaged,
        format!(
            "The inventory metadata file \"{}\" {}, so which directories have staged content is not \
             known. Nothing was changed.",
            path.to_string_lossy(), why
        ),
        "forklift heal",
    ).into()
}

/// The address of every shard data file in this checkout's shard store, or (with `first`) of the
/// first one found. A missing store holds none. Nothing is followed through a link: a link at the
/// fan-out or shard level, or one in place of the store, holds no shard.
///
/// # Returns
/// * `Ok(BTreeSet<(String, String)>)` - The fan-out and shard folder names of each shard found.
/// * `Err(String)`                    - If a folder of the store could not be listed.
pub fn shard_data_addresses(first: bool) -> Result<BTreeSet<(String, String)>, String> {
    let store_root = get_inventory_store_root()?;
    let mut found = BTreeSet::new();

    let list = |folder: &Path| -> Result<Vec<std::fs::DirEntry>, String> {
        std::fs::read_dir(folder)
            .and_then(|entries| entries.collect::<Result<Vec<_>, _>>())
            .map_err(|e| {
                format!(
                    "Error while listing the staging area folder \"{}\": {}",
                    folder.to_string_lossy(),
                    e
                )
            })
    };

    if !std::fs::symlink_metadata(&store_root).is_ok_and(|meta| meta.is_dir()) {
        return Ok(found);
    }
    for fan_out in list(&store_root)? {
        if !fan_out.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        for shard in list(&fan_out.path())? {
            let data = shard.path().join(FILE_NAME_INVENTORY_DATA);
            if shard.file_type().is_ok_and(|kind| kind.is_dir())
                && std::fs::symlink_metadata(&data).is_ok_and(|meta| meta.is_file())
            {
                found.insert((
                    fan_out.file_name().to_string_lossy().into_owned(),
                    shard.file_name().to_string_lossy().into_owned(),
                ));
                if first {
                    return Ok(found);
                }
            }
        }
    }

    Ok(found)
}

/// The address of a directory key's shard: the lowercase hex BLAKE3 hash of the key's UTF-8 bytes
/// (the object store's hash function), split into its first two digits (the fan-out folder) and the
/// remaining 62 (the shard's own folder).
///
/// Every name the store creates is lowercase hex or a fixed lowercase name, so two addresses never
/// differ only in case or Unicode normalization, and no name ends in a dot or space, holds a `~`,
/// or matches a Windows device name: distinct keys get distinct shard files on every volume (barring
/// a BLAKE3 collision), and every shard path has the same length whatever the key.
///
/// # Arguments
/// * `key` - The warehouse path key of the directory (see `WarehousePath::as_key`).
///
/// # Returns
/// * `(String, String)` - The fan-out folder name and the shard folder name.
pub fn shard_address(key: &str) -> (String, String) {
    let hex = blake3::hash(key.as_bytes()).to_hex();

    let (fan_out, rest) = hex.split_at(OBJECT_HASH_FOLDER_PATH_CHARACTERS);
    (fan_out.to_string(), rest.to_string())
}

/// The shard folder of `key`, relative to an inventory root: `inv_/<2 hex>/<62 hex>`. For reading
/// another inventory root's addresses (a walker naming the key of a shard it found); every shard
/// this process reads or writes goes through [`get_inventory_folder_for_key`] instead.
pub fn shard_folder_relative(key: &str) -> PathBuf {
    let (fan_out, rest) = shard_address(key);

    [FOLDER_NAME_INVENTORY_STORE, fan_out.as_str(), rest.as_str()].iter().collect()
}

/// The inventory roots whose metadata [`gate_inventory_layout`] has already passed in this
/// process. A read lock answers every shard path after the first, so parallel shard work shares it.
static PASSED_INVENTORY_ROOTS: std::sync::RwLock<BTreeSet<PathBuf>> =
    std::sync::RwLock::new(BTreeSet::new());

/// Refuse an inventory root whose metadata header names another format version, once per process
/// per root. [`get_inventory_store_root`] and `DurablePath::shard` both run it, so it guards the paths
/// that reach a shard without reading the metadata first (`git import` resets the inventory without
/// reading it). A damaged, unreadable or absent metadata file passes, as does one that is not a
/// regular file, which is never opened (a link is never followed): the metadata read reports each
/// of them, the absent one only while the store holds a shard, and a reset rewrites the file
/// without reading it.
pub(crate) fn gate_inventory_layout(inventory_root: &Path) -> Result<(), String> {
    use std::io::BufRead;

    if PASSED_INVENTORY_ROOTS
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains(inventory_root)
    {
        return Ok(());
    }

    let metadata_path = inventory_root.join(FILE_NAME_INVENTORY_METADATA);

    // The header line alone decides the version; a longer first line is not a header.
    let mut header = Vec::new();
    let regular =
        std::fs::symlink_metadata(&metadata_path).is_ok_and(|metadata| metadata.is_file());
    if let Some(file) = regular.then(|| std::fs::File::open(&metadata_path).ok()).flatten() {
        let _ =
            std::io::Read::take(std::io::BufReader::new(file), 256).read_until(b'\n', &mut header);
    }

    if header.ends_with(b"\n") {
        if let Err(e @ record_utils::RecordError::OtherVersion(_)) = record_utils::read_header(
            &header,
            INVENTORY_METADATA_RECORD,
            INVENTORY_METADATA_VERSION,
        ) {
            return Err(format!(
                "The inventory metadata file \"{}\" {}",
                metadata_path.to_string_lossy(),
                e.describe()
            ));
        }
    }

    PASSED_INVENTORY_ROOTS
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(inventory_root.to_path_buf());

    Ok(())
}

/// The root of the shard store, `inv_` under the inventory root: the one folder that holds every
/// shard, so removing it clears the whole store.
///
/// Fallible because it refuses an inventory whose metadata names another format version (see
/// [`gate_inventory_layout`]), as `DurablePath::shard` does, so no shard path either builds is
/// read or written over a layout this build does not know.
///
/// # Returns
/// * `Ok(PathBuf)` - The path of the store root.
/// * `Err(String)` - If the inventory metadata is in another format version.
pub fn get_inventory_store_root() -> Result<PathBuf, String> {
    let inventory_root = get_path_inventory_root();

    gate_inventory_layout(&inventory_root)?;

    Ok(inventory_root.join(FOLDER_NAME_INVENTORY_STORE))
}

/// Get the path of the inventory folder associated with the given warehouse path key: the store
/// root, then the key's [`shard_address`]. Folders are flat (a directory's shard folder holds no
/// other shard), so removing one removes only that directory's shard.
///
/// # Arguments
/// * `key` - The warehouse path key of the directory (see `WarehousePath::as_key`).
///
/// # Returns
/// * `Ok(PathBuf)` - The path of the inventory folder.
/// * `Err(String)` - If the inventory metadata is in another format version.
pub fn get_inventory_folder_for_key(key: &str) -> Result<PathBuf, String> {
    let (fan_out, rest) = shard_address(key);

    Ok(get_inventory_store_root()?.join(fan_out).join(rest))
}

/// Get the path of the inventory data file associated with the given warehouse path key.
/// Note that this function only calculates the path; it does not check whether the file exists.
///
/// # Arguments
/// * `key` - The warehouse path key of the directory (see `WarehousePath::as_key`).
///
/// # Returns
/// * `Ok(PathBuf)` - The path of the inventory data file.
/// * `Err(String)` - If the inventory metadata is in another format version.
pub fn get_inventory_data_path_for_key(key: &str) -> Result<PathBuf, String> {
    Ok(get_inventory_folder_for_key(key)?.join(FILE_NAME_INVENTORY_DATA))
}

/// Check if an object with the given hash exists.
///
/// A pack-registry hit answers `true` with **no** taint-gate check at all, deliberately: the
/// registry is process-local memory, loaded from disk by this process (and revalidated against the
/// pack folder on a miss — see `pack_utils::is_in_packs`), so a crash that could have lost a pack's
/// dentry also clears whatever this process's registry remembers about it. There is no stale
/// in-memory "yes" here that could outlive the crash it would need to survive, so the taint gate
/// (which exists precisely to catch such a stale "yes") has nothing to add on that path.
///
/// Only past that shortcut — a loose-path answer — does this consult
/// [`taint_utils::gate_check`]: the process-local, per-root belt that trips while a taint *this
/// process* has recorded (or seen recorded) for the root is still standing. That is
/// intentionally the weakest of the taint design's layers — it does not see a sibling process's
/// taint — the stronger, disk-backed checks are the CLI's storage-scope entry-heal
/// ([`heal_utils::heal_if_tainted`](crate::util::heal_utils::heal_if_tainted), run once per
/// command before this function is ever reachable), plus every write path's own re-check on its
/// sync's success path (see [`sync_result_or_taint`]) before it may report `Ok`. A no-op unless
/// [`taint_utils::activate`] has been called in this process.
///
/// # Arguments
/// * `hash` - The hash of the object to check.
///
/// # Returns
/// * `Ok(true)`    - If the object exists.
/// * `Ok(false)`   - If the object does not exist.
/// * `Err(String)` - If an error occurred while checking if the object exists, or (loose-path
///   only, and only once activated) a durability taint is standing for this
///   root — never a false "does not exist" in that case.
pub fn does_object_exist(hash: &str) -> Result<bool, String> {
    // Cached packs first: a resident-index lookup is syscall-free, so a packed object needs no
    // stat — and, as this function's own doc comment explains, no taint-gate check either.
    if crate::util::pack_utils::is_in_cached_packs(hash)? {
        return Ok(true);
    }

    // A standing taint means a loose-path "yes" cannot be trusted until it is healed — refuse
    // rather than silently answering as if nothing had happened. A pack hit still needs no gate,
    // so ask the revalidated packs before refusing.
    if let Err(taint) = taint_utils::gate_check(&forklift_root()) {
        return if crate::util::pack_utils::is_in_packs(hash)? { Ok(true) } else { Err(taint) };
    }

    // Otherwise it may be loose (written but not yet packed).
    if loose_dentry_exists(hash)? {
        return Ok(true);
    }

    // Last, the packs revalidated against the pack folder: a pack another process published since
    // this one cached its set — including one a compact wrote just before sweeping the loose file
    // the look above missed.
    crate::util::pack_utils::is_in_packs(hash)
}

/// The type of the object `hash` names, or `None` when the store does not hold it: presence as
/// [`does_object_exist`] answers it, and then the type in the object's header.
///
/// The header is peeked, not the object read: a full pack record's or a loose copy's first
/// [`object_utils::MAX_HEADER_BYTES`](crate::util::object_utils::MAX_HEADER_BYTES) decompressed
/// bytes, packs first as the ordinary read looks. So an object costs a short decode whatever its
/// size. A delta record has no header of its own, and a peek that fails in any way says nothing
/// of the object, so either is read whole, past the read cache, as the ordinary read would serve
/// it: a damaged loose copy beside a good packed one, or a loose object compressed with a window
/// above the decoder's bound, reads as it always has. A peeked header is not hashed with the rest,
/// so a damaged copy can name another type: [`verified_object_type_of`] reads it whole.
///
/// # Returns
/// * `Ok(Some(ObjectType))` - The object is present, of this type.
/// * `Ok(None)`             - The object is absent.
/// * `Err(String)`          - The store could not be consulted, or the object could not be read.
pub fn object_type_of(hash: &str) -> Result<Option<crate::enums::object_type::ObjectType>, String> {
    if !does_object_exist(hash)? {
        return Ok(None);
    }

    if let Some(object_type) = stored_header(hash)
        .and_then(|header| crate::util::object_utils::peek_object_type(&header).ok())
    {
        return Ok(Some(object_type));
    }
    whole_object_type(hash).map(Some)
}

/// [`object_type_of`] from the object read whole and verified against its hash: what a refusal
/// over the type rests on, since a peeked header is not verified.
pub(crate) fn verified_object_type_of(
    hash: &str,
) -> Result<Option<crate::enums::object_type::ObjectType>, String> {
    if !does_object_exist(hash)? {
        return Ok(None);
    }
    whole_object_type(hash).map(Some)
}

/// The type in `hash`'s header, from the object read whole as the ordinary read serves it.
fn whole_object_type(hash: &str) -> Result<crate::enums::object_type::ObjectType, String> {
    let bytes = retrieve_object_by_hash_uncached(hash)?;

    crate::util::object_utils::peek_object_type(&bytes).map_err(|reason| {
        format!("Object {} has a header this build cannot read: {}", hash, reason)
    })
}

/// The first decompressed bytes of a copy of `hash`, a full pack record's or else the loose one's,
/// not verified. `None` says nothing of the object: read it whole.
pub(crate) fn stored_header(hash: &str) -> Option<Vec<u8>> {
    super::pack_utils::packed_header(hash).or_else(|| loose_header(hash))
}

/// The first [`object_utils::MAX_HEADER_BYTES`](crate::util::object_utils::MAX_HEADER_BYTES)
/// decompressed bytes of `hash`'s loose copy, or `None` when it has none or they do not read.
fn loose_header(hash: &str) -> Option<Vec<u8>> {
    use std::io::Read;

    let file = std::fs::File::open(get_path_for_object_file(hash).ok()?).ok()?;
    let mut prefix = Vec::with_capacity(crate::util::object_utils::MAX_HEADER_BYTES);
    crate::util::object_utils::bounded_zstd_decoder(std::io::BufReader::new(file))
        .ok()?
        .take(crate::util::object_utils::MAX_HEADER_BYTES as u64)
        .read_to_end(&mut prefix)
        .ok()?;
    Some(prefix)
}

/// [`does_object_exist`] for the liveness walk of a sweep that deletes (`gc`, `compact --all`,
/// scope prune): `false` only when the hash is genuinely absent.
///
/// A walk that stops descending at an absent object relies on a store invariant: what is present
/// beneath an absent object is reached by another, present path from a root, or by none. A hash
/// that only an unreadable index might hold breaks it. A
/// quarantined index, a corrupt bucket of a loaded one, or an index of another format version
/// reads `false` from [`does_object_exist`], yet the object's bytes may still be on disk, and its
/// children may be present in another pack or loose. Reading that `false` as absent would leave
/// those children unmarked, and the sweep would delete them (FORK-193). So a miss is an error
/// whenever any such index might hold the hash ([`pack_utils::sweep_unreadable_reason`]). That
/// includes an index that does not parse at all, which an ordinary read treats as inert: while
/// one is in the pack folder, a sweep refuses at the first hash it cannot find.
///
/// # Returns
/// * `Ok(true)`    - The object is present.
/// * `Ok(false)`   - Neither a pack nor the loose store holds it, and no unreadable index might.
/// * `Err(String)` - The object may be present but cannot be read, so the walk cannot know what
///   it references; or the store could not be consulted.
pub(crate) fn is_present_for_sweep(hash: &str) -> Result<bool, String> {
    if does_object_exist(hash)? {
        return Ok(true);
    }

    match crate::util::pack_utils::sweep_unreadable_reason(hash)? {
        None => Ok(false),
        Some(reason) => Err(format!(
            "Object {} may be in the store but cannot be read ({}), so the objects it references \
            cannot be told apart from garbage.",
            hash, reason
        )),
    }
}

/// Whether the loose fan-out path for `hash` has a dentry (no content check).
pub(crate) fn loose_dentry_exists(hash: &str) -> Result<bool, String> {
    let file_path = get_path_for_object_file(hash)?;

    std::fs::exists(&file_path).map_err(|e| format!("Error while checking if object exists: {}", e))
}

/// The gate-free sibling of [`does_object_exist`]: checks a hash's raw presence (packed, or a
/// loose dentry) without ever consulting [`taint_utils::gate_check`].
///
/// Every ordinary caller must go through the gated form — trusting a bare "yes" for dedupe *is*
/// the soundness question a standing taint puts in doubt. The one sanctioned exception is the
/// durability-taint recovery walk itself (`heal_utils`/`recovery_utils`): it runs precisely while
/// a taint may be standing under this root, so a gate-consulting presence check would refuse on
/// its very first call and the walk could never complete — the very thing it exists to resolve.
/// It is safe here because the walk never trusts this answer as proof of durability or records a
/// reference off the back of it; it only decides whether one *already-known-suspect* hash (the
/// taint's own recorded vanished path, or a hash a vanished pack's surviving index once claimed)
/// is genuinely absent — worth chasing through the closure walk — or was a false alarm (present
/// after all, e.g. it was repacked since the taint fired). That is presence-as-a-fact for a
/// read-only walk, not existence-as-proof-of-durability for a write path — the distinction the
/// gate exists to police.
///
/// # Returns
/// * `Ok(true)`    - The object is present (packed or loose).
/// * `Ok(false)`   - Neither a pack nor the loose fan-out path holds it.
/// * `Err(String)` - The pack registry or the loose path could not be checked.
pub fn raw_object_present(hash: &str) -> Result<bool, String> {
    // The same three looks as `does_object_exist`, without its taint gate.
    if crate::util::pack_utils::is_in_cached_packs(hash)? || loose_dentry_exists(hash)? {
        return Ok(true);
    }

    crate::util::pack_utils::is_in_packs(hash)
}

/// Get the UTF-8 encoded name of a file or directory.
///
/// # Arguments
/// * `item` - The file or directory to get the name for.
///
/// # Returns
/// * `Ok(String)`  - The name of the file or directory.
/// * `Err(String)` - If an error occurred while converting the name to UTF-8.
pub fn get_name_for_file_or_directory(item: &std::fs::DirEntry) -> Result<String, String> {
    item.file_name().into_string().map_err(|_| "Error while converting name to UTF-8".to_string())
}

/// Check if a directory entry is executable.
///
/// # Arguments
/// * `metadata` - The metadata of the dir entry.
///
/// # Returns
/// * `Ok(true)`    - If the directory entry is executable.
/// * `Ok(false)`   - If the directory entry is not executable.
/// * `Err(String)` - If an error occurred while checking if the directory entry is executable.
#[cfg(unix)]
pub fn is_dir_entry_executable(metadata: &Metadata) -> bool {
    metadata.permissions().mode() & 0o111 != 0
}

/// Check if a directory entry is executable.
///
/// # Arguments
/// * `metadata` - The metadata of the dir entry.
///
/// # Returns
/// * `true`  - If the directory entry is executable.
/// * `false` - If the directory entry is not executable.
// We don't need to track UNIX executable files in windows. Treat all files as not executable
// on windows. Make sure to ignore this flag on windows even when detecting changes based on
// file metadata.
#[cfg(windows)]
pub fn is_dir_entry_executable(_metadata: &Metadata) -> bool {
    false
}

/// Read the content of a directory.
///
/// # Arguments
/// * `path` - The path to the directory.
///
/// # Returns
/// * `Ok(std::fs::ReadDir)` - The content of the directory (as a list of directory entries).
/// * `Err(String)`          - If an error occurred while reading the directory.
pub fn read_directory(path: &PathBuf) -> Result<std::fs::ReadDir, String> {
    std::fs::read_dir(path).map_err(|e| {
        format!("Error while reading directory \"{}\": {}", path.to_str().unwrap_or(""), e)
    })
}

/// Get the name of the directory or file from the given path.
///
/// # Arguments
/// * `path` - The path to the directory or file.
///
/// # Returns
/// * `Ok(Some(String))`  - The name of the directory or file, if it has one.
/// * `Ok(None)`          - If the directory or file does not have a name.
/// * `Err(String)`       - If an error occurred while getting the name of the directory or file.
pub fn get_filename_from_path(path: &Path) -> Result<Option<String>, String> {
    let file_name = path.file_name();

    if let Some(name) = file_name {
        return name.to_str().map_or_else(
            || Err("Error while converting file name to UTF-8.".to_string()),
            |s| Ok(Some(s.to_string())),
        );
    }

    Ok(None)
}

/// Try to convert a path to a UTF-8 string.
///
/// # Arguments
/// * `path` - The path to convert to a string.
///
/// # Returns
/// * `Ok(String)`  - The path as a string.
/// * `Err(String)` - If an error occurred while converting the path to a string.
pub fn path_to_string(path: &Path) -> Result<String, String> {
    path.to_str().ok_or("Error while converting path to string.".to_string()).map(|s| s.to_string())
}

/// Get the type of a directory entry.
/// Note that the given metadata must come from [`get_symlink_metadata_for_path`]
/// (i.e. `lstat` semantics), otherwise symbolic links are never detected.
///
/// # Arguments
/// * `metadata` - The metadata of the directory entry.
///
/// A plain file reads as executable only where the working tree's volume keeps the bit (see
/// [`executable_bit_is_observable`]): elsewhere every plain file reads [`DirEntryType::Normal`], as
/// on Windows, and [`effective_kind`] lends a tracked file its entry's bit.
///
/// # Returns
/// * `Ok(DirEntryType)` - The kind.
/// * `Err(String)`      - If the volume could not be probed for the bit.
pub fn get_type_of_dir_entry(metadata: &Metadata) -> Result<DirEntryType, String> {
    let file_type = metadata.file_type();

    if !file_type.is_file() {
        return Ok(type_of_dir_entry_when(metadata, false));
    }

    Ok(type_of_dir_entry_when(metadata, executable_bit_is_observable(metadata)?))
}

/// [`get_type_of_dir_entry`] on a volume that keeps the executable bit or does not.
fn type_of_dir_entry_when(metadata: &Metadata, executable_bit_is_observable: bool) -> DirEntryType {
    let is_executable = executable_bit_is_observable && is_dir_entry_executable(metadata);
    let file_type = metadata.file_type();

    if file_type.is_symlink() {
        DirEntryType::SymbolicLink
    } else if file_type.is_dir() {
        DirEntryType::Tree
    } else if is_executable {
        DirEntryType::Executable
    } else {
        DirEntryType::Normal
    }
}

/// The name prefix of the probe files [`executable_bit_is_observable`] creates in the working
/// tree's metadata folder, each removed again once measured.
pub const FILE_NAME_PREFIX_EXECUTABLE_BIT_PROBE: &str = "exec-probe-";

/// The answers [`executable_bit_is_observable`] has measured, keyed by device.
#[cfg(unix)]
type ExecutableBitProbes = std::sync::RwLock<std::collections::HashMap<u64, bool>>;

/// This process's [`ExecutableBitProbes`]: the answer belongs to a volume, and the device is in
/// every `stat`, so a lookup costs no system call.
#[cfg(unix)]
static EXECUTABLE_BIT_PROBES: std::sync::LazyLock<ExecutableBitProbes> =
    std::sync::LazyLock::new(|| std::sync::RwLock::new(std::collections::HashMap::new()));

/// Whether a `stat` of the entry `metadata` was read from reports its executable bit, which git
/// records as `core.fileMode`. Windows has no bit. On Unix a volume may not keep one either (exFAT,
/// FAT, some SMB and FUSE mounts report every file with the same mode and ignore a `chmod`), so the
/// volume is asked: a probe file in the working tree's metadata folder ([`working_forklift`], a
/// bay's own) is set to `0o644` and then to `0o755`, through the same path calls the walks and
/// materializers use, and the bit is observable only if both modes read back. Asked once per
/// process; nothing is recorded, so a warehouse copied onto another volume is measured there.
///
/// The probe measures only the metadata folder's device, and its answer is kept for that device
/// alone. An entry on any other device (a mount inside the working tree, or a working tree whose
/// metadata folder links to another volume) reads as the platform's default (Unix keeps the bit),
/// never as another volume's answer: on a blind volume that default can show a `chmod` that is not
/// there, never miss one.
///
/// A metadata folder this process cannot create a file in (no permission, a read-only mount, a full
/// volume or quota) cannot be measured, and reads as the platform's default too, so a command that
/// only reads still runs there; a command that writes to the metadata folder fails on that write.
/// Any other failure fails the caller, and is not kept: the next caller probes again, so a passing
/// one (a descriptor limit, an interrupted call) costs one command nothing but a retry.
///
/// [`working_forklift`]: crate::globals::working_forklift
///
/// # Arguments
/// * `metadata` - The (symlink) metadata of an entry in the working tree.
///
/// # Returns
/// * `Ok(bool)`    - Whether the bit is observable.
/// * `Err(String)` - If the probe could not be created, set or read for any other reason.
#[cfg(unix)]
pub fn executable_bit_is_observable(metadata: &Metadata) -> Result<bool, String> {
    executable_bit_is_observable_in(
        &EXECUTABLE_BIT_PROBES,
        std::os::unix::fs::MetadataExt::dev(metadata),
        crate::globals::working_forklift,
    )
}

/// [`executable_bit_is_observable`] for an entry on `device`, with the answers kept in `probes`,
/// probing in `root()`.
#[cfg(unix)]
fn executable_bit_is_observable_in(
    probes: &ExecutableBitProbes,
    device: u64,
    root: impl FnOnce() -> PathBuf,
) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt;

    if let Some(observable) =
        probes.read().unwrap_or_else(|poisoned| poisoned.into_inner()).get(&device)
    {
        return Ok(*observable);
    }

    let mut probes = probes.write().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(observable) = probes.get(&device) {
        return Ok(*observable);
    }

    let root = root();
    let root_device = std::fs::metadata(&root)
        .map_err(|err| {
            format!("Could not probe {} for the executable bit: {}", root.display(), err)
        })?
        .dev();
    if root_device != device {
        // Only the metadata folder's volume can be measured; another device's answer would be a
        // guess, so this one gets the platform's default.
        return Ok(true);
    }

    let observable = probe_executable_bit(&root)?;
    probes.insert(root_device, observable);

    Ok(observable)
}

/// [`executable_bit_is_observable`]: Windows keeps no executable bit.
#[cfg(not(unix))]
pub fn executable_bit_is_observable(_metadata: &Metadata) -> Result<bool, String> {
    Ok(false)
}

/// Create a fresh probe file under `folder`, measure it (see [`measure_executable_bit`]) and
/// remove it. A name already taken is skipped: it is litter from a dead process with this one's id.
#[cfg(unix)]
fn probe_executable_bit(folder: &Path) -> Result<bool, String> {
    let failed = |path: &Path, err: std::io::Error| {
        format!("Could not probe {} for the executable bit: {}", path.display(), err)
    };

    for attempt in 0..1024u32 {
        let path = folder.join(format!(
            "{}{}-{}",
            FILE_NAME_PREFIX_EXECUTABLE_BIT_PROBE,
            std::process::id(),
            attempt
        ));

        match std::fs::File::create_new(&path) {
            Ok(file) => drop(file),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::PermissionDenied
                        | std::io::ErrorKind::ReadOnlyFilesystem
                        | std::io::ErrorKind::StorageFull
                        | std::io::ErrorKind::QuotaExceeded
                ) =>
            {
                return Ok(true);
            }
            Err(err) => return Err(failed(&path, err)),
        }

        let measured = measure_executable_bit(&path).map_err(|err| failed(&path, err));
        let removed = match remove_file(&path) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(failed(&path, err)),
            _ => Ok(()),
        };

        return measured.and_then(|observable| removed.map(|_| observable));
    }

    Err(format!(
        "Could not probe {} for the executable bit: every probe name tried already exists.",
        folder.display()
    ))
}

/// Whether the file at `path` keeps the executable bit: set it to `0o644`, then `0o755`, and read
/// each back with `lstat`. A volume that refuses the `chmod` keeps no bit.
#[cfg(unix)]
fn measure_executable_bit(path: &Path) -> Result<bool, std::io::Error> {
    use std::os::unix::fs::PermissionsExt;

    for (mode, executable) in [(0o644, false), (0o755, true)] {
        match std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
            Ok(()) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
                ) =>
            {
                return Ok(false);
            }
            Err(err) => return Err(err),
        }

        if is_dir_entry_executable(&std::fs::symlink_metadata(path)?) != executable {
            return Ok(false);
        }
    }

    Ok(true)
}

/// The kind a tracked file has, given the kind a fresh `stat` reports and the kind its entry
/// records. Where `stat` cannot see the executable bit (see [`executable_bit_is_observable`]), a
/// plain file whose entry is a plain file keeps the entry's bit: what `stat` says about the bit
/// there is the volume's blind spot, not a change (git's `core.fileMode=false`). Every other kind
/// is the `stat`'s.
///
/// # Arguments
/// * `metadata`   - The (symlink) metadata `stat_kind` was read from.
/// * `stat_kind`  - The kind [`get_type_of_dir_entry`] reports for the file.
/// * `entry_kind` - The kind the file's entry records (chunked or not).
///
/// # Returns
/// * `Ok(DirEntryType)` - The file's kind as the working directory holds it (never chunked).
/// * `Err(String)`      - If the volume could not be probed for the bit.
pub fn effective_kind(
    metadata: &Metadata,
    stat_kind: DirEntryType,
    entry_kind: DirEntryType,
) -> Result<DirEntryType, String> {
    Ok(effective_kind_when(stat_kind, entry_kind, executable_bit_is_observable(metadata)?))
}

fn effective_kind_when(
    stat_kind: DirEntryType,
    entry_kind: DirEntryType,
    executable_bit_is_observable: bool,
) -> DirEntryType {
    let is_plain =
        |kind: DirEntryType| matches!(kind, DirEntryType::Normal | DirEntryType::Executable);
    let entry_on_disk = entry_kind.on_disk_kind();

    if !executable_bit_is_observable && is_plain(stat_kind) && is_plain(entry_on_disk) {
        return entry_on_disk;
    }

    stat_kind
}

/// Get the modification timestamp of the metadata of a file.
/// This always returns `0` on Windows, as Windows does not have an alternative to "ctime".
///
/// # Arguments
/// * `file_metadata` - The metadata of the file.
///
/// # Returns
/// * `u64` - The modification timestamp of the metadata. Always `0` on Windows.
#[cfg(unix)]
pub fn get_metadata_modification_timestamp_for_file(file_metadata: &Metadata) -> u64 {
    // A ctime before 1970 (or a filesystem reporting a bogus negative value) must not wrap
    // into a huge u64, as that would break metadata-based change detection.
    file_metadata.ctime().max(0) as u64
}

/// Get the modification timestamp of the metadata of a file.
/// Windows does not have an alternative to "ctime", so the content modification timestamp
/// is reused (see the documentation of `InventoryItem::metadata_change_timestamp`).
///
/// # Arguments
/// * `file_metadata` - The metadata of the file.
///
/// # Returns
/// * `u64` - The modification timestamp of the metadata.
#[cfg(windows)]
pub fn get_metadata_modification_timestamp_for_file(file_metadata: &Metadata) -> u64 {
    get_content_modification_timestamp_for_file(file_metadata).unwrap_or(0)
}

/// Get the modification timestamp of the content of a file.
///
/// # Arguments
/// * `file_metadata` - The metadata of the file.
///
/// # Returns
/// * `Ok(u64)`     - The modification timestamp of the content.
/// * `Err(String)` - If an error occurred while processing the file metadata.
pub fn get_content_modification_timestamp_for_file(
    file_metadata: &Metadata,
) -> Result<u64, String> {
    file_metadata
        .modified()
        .map_or_else(
            |err| Err(format!("Error while getting creation time for file: {}", err)),
            |time| {
                time.duration_since(std::time::SystemTime::UNIX_EPOCH)
                    .map_err(|err| format!("Error while getting creation time for file: {}", err))
            },
        )
        .map(|time| time.as_secs())
}

/// The name of the probe file, directly under the working tree's metadata folder
/// ([`working_forklift`]), whose mtime is the anchor every stat is proven against (see
/// [`StatAnchor`]).
///
/// [`working_forklift`]: crate::globals::working_forklift
pub const FILE_NAME_CLOCK_PROBE: &str = "clock";

/// What an entry's stat is proven against when it is taken: the whole-second mtime of a probe
/// file stamped *before* the stat, and the device the probe lives on.
///
/// A stat proves the content it is recorded with only if no later edit could leave the same
/// mtime behind. An edit after the probe gets an mtime of at least the probe's, so an entry whose
/// mtime `M` satisfies `M + 1 < P` was last written strictly before any time an edit can still
/// land at; the extra second covers a working file system that rounds to two-second steps. An
/// entry that fails the rule is recorded with [`UNPROVEN_MTIME`] and hashed until a later
/// anchored stat proves it. The trust decision therefore lives in the entry's own bytes, and no
/// later write of its shard, whatever mtime that write leaves, can raise it.
///
/// Both anchors are file-system timestamps, so the process clock never enters the comparison. They
/// are comparable only where one clock stamped both, which is assumed of one device and of nothing
/// wider: an entry on another device than the probe (a mount inside the working tree, a working
/// tree whose metadata folder links to another volume) is never proven, and is hashed by every
/// command instead. The device is in the identity space of [`get_device_and_inode`], the one an
/// entry records.
///
/// [`UNPROVEN_MTIME`]: crate::model::inventory::UNPROVEN_MTIME
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatAnchor {
    /// The probe's device and whole-second mtime.
    At {
        /// The device the probe lives on.
        device: u64,
        /// The probe's whole-second mtime.
        stamp: u64,
    },
    /// No anchor: every stat is recorded as unproven. For callers whose entries are never
    /// persisted, so they never write the probe.
    Unproven,
}

impl StatAnchor {
    /// Whether a stat of an entry on `device` with content mtime `mtime` (whole seconds), taken
    /// after this anchor, proves the content it is recorded with. Never on another device than
    /// the probe's.
    pub fn proves(self, device: u64, mtime: u64) -> bool {
        match self {
            StatAnchor::At { device: probed, stamp } => {
                device == probed && mtime.saturating_add(1) < stamp
            }
            StatAnchor::Unproven => false,
        }
    }

    /// The `content_change_timestamp` to record for a stat of an entry on `device` with content
    /// mtime `mtime`: the mtime itself when this anchor proves it, [`UNPROVEN_MTIME`] otherwise.
    ///
    /// [`UNPROVEN_MTIME`]: crate::model::inventory::UNPROVEN_MTIME
    pub fn record(self, device: u64, mtime: u64) -> u64 {
        if self.proves(device, mtime) { mtime } else { crate::model::inventory::UNPROVEN_MTIME }
    }
}

/// The last stamp of each probe file this process has written: when (monotonic) and the anchor
/// it produced, device included. Keyed by the probe's absolute path, as one process can work
/// several warehouses.
static CLOCK_PROBE_STAMPS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<PathBuf, (std::time::Instant, StatAnchor)>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// Take a [`StatAnchor`] for a stat about to be made in this working tree: stamp the clock probe
/// in its metadata folder ([`working_forklift`], on the working tree's own volume, a bay's too)
/// and read its mtime and device from the open handle.
///
/// [`working_forklift`]: crate::globals::working_forklift
///
/// The anchor is cached and the probe re-stamped at most once a second of monotonic time; an
/// older anchor is only ever smaller, so reusing one trusts fewer entries, never more. An anchor
/// is handed out only once its stamp has completed.
///
/// # Returns
/// * `Ok(StatAnchor)` - The anchor.
/// * `Err(String)`    - The probe could not be stamped or read. Proceeding without an anchor
///   would mean recording stats as proofs nothing backs, so the command must fail.
pub fn take_stat_anchor() -> Result<StatAnchor, String> {
    take_stat_anchor_at(&crate::globals::working_forklift().join(FILE_NAME_CLOCK_PROBE))
}

/// [`take_stat_anchor`] against an explicit probe path.
pub fn take_stat_anchor_at(probe: &Path) -> Result<StatAnchor, String> {
    let key = std::path::absolute(probe)
        .map_err(|err| format!("Could not resolve the clock probe {}: {}", probe.display(), err))?;
    let mut stamps = CLOCK_PROBE_STAMPS.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

    if let Some((stamped, anchor)) = stamps.get(&key) {
        if stamped.elapsed() < std::time::Duration::from_secs(1) {
            return Ok(*anchor);
        }
    }

    let stamped = std::time::Instant::now();
    let anchor = stamp_clock_probe(&key)?;
    stamps.insert(key, (stamped, anchor));

    Ok(anchor)
}

/// Write the clock probe and return the anchor it gives: its whole-second mtime and its device,
/// both read from the handle that wrote it.
fn stamp_clock_probe(probe: &Path) -> Result<StatAnchor, String> {
    use std::io::Write;

    let failed = |err: std::io::Error| {
        format!("Could not stamp the clock probe {}: {}", probe.display(), err)
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(probe)
        .map_err(failed)?;
    file.write_all(b"x").map_err(failed)?;
    let metadata = file.metadata().map_err(failed)?;

    #[cfg(unix)]
    let device = std::os::unix::fs::MetadataExt::dev(&metadata);
    #[cfg(windows)]
    let (device, _) = get_device_and_inode_of(&file)?;

    Ok(StatAnchor::At { device, stamp: get_content_modification_timestamp_for_file(&metadata)? })
}

/// Get the (device, inode) identity of a directory entry, without following a symlink.
///
/// On unix the pair comes straight from `metadata`, which must be the entry's `symlink_metadata`:
/// the walk already holds it, and a second, symlink-following `stat` per file was ~19% of the
/// unstaged walk's CPU on git.git (FORK-183). A symlink therefore carries its own inode, never its
/// target's, so a dangling link has an identity too.
///
/// # Arguments
/// * `_path`    - The path of the entry (unused on unix).
/// * `metadata` - The entry's `symlink_metadata`.
///
/// # Returns
/// * `Ok((u64, u64))` - The device and inode numbers.
/// * `Err(String)`    - Never on unix.
#[cfg(unix)]
pub fn get_device_and_inode(_path: &Path, metadata: &Metadata) -> Result<(u64, u64), String> {
    Ok((metadata.dev(), metadata.ino()))
}

/// Get the (volume serial, file index) identity of a directory entry, without following a
/// symlink.
///
/// Stable Rust exposes neither number through `Metadata` on Windows, so this opens the entry with
/// `FILE_FLAG_OPEN_REPARSE_POINT`, which opens a symlink itself rather than its target, as an
/// `lstat` would. A dangling link therefore has an identity too, and a link's identity never
/// changes with its target.
///
/// # Arguments
/// * `path`      - The path of the entry.
/// * `_metadata` - The entry's metadata (unused on Windows).
///
/// # Returns
/// * `Ok((u64, u64))` - The volume serial number and file index.
/// * `Err(String)`    - If the entry could not be opened or queried.
#[cfg(windows)]
pub fn get_device_and_inode(path: &Path, _metadata: &Metadata) -> Result<(u64, u64), String> {
    get_device_and_inode_of(&open_entry_unfollowed(path)?)
}

/// Whether the open `file` is still the one `path` leads to, links followed. It is not once it was
/// deleted, or another was put in its place.
///
/// # Returns
/// * `Err(io::Error)` - One of the two could not be looked at, which says nothing about the file.
#[cfg(unix)]
pub fn is_open_file_at(file: &std::fs::File, path: &Path) -> std::io::Result<bool> {
    let both = file.metadata().and_then(|held| Ok((held, std::fs::metadata(path)?)));

    match both {
        Ok((held, there)) => Ok((held.dev(), held.ino()) == (there.dev(), there.ino())),
        Err(e) if is_gone(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether the open `file` is still the one `path` leads to, links followed. It is not once it was
/// deleted, or another was put in its place. A volume without POSIX deletes keeps the name of a
/// deleted file until its last handle closes and refuses every open of it, so the handle is asked.
///
/// # Returns
/// * `Err(io::Error)` - One of the two could not be looked at, which says nothing about the file.
#[cfg(windows)]
pub fn is_open_file_at(file: &std::fs::File, path: &Path) -> std::io::Result<bool> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_STANDARD_INFO, FileStandardInfo,
        GetFileInformationByHandleEx,
    };

    // SAFETY: the handle is open for the whole call, and `info` is a plain-data out parameter of
    // the size passed, which the call fills in.
    let mut info: FILE_STANDARD_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle() as _,
            FileStandardInfo,
            (&mut info as *mut FILE_STANDARD_INFO).cast(),
            std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if info.DeletePending {
        return Ok(false);
    }

    let there = std::fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path);
    let there = match there {
        Ok(there) => there,
        Err(e) if is_gone(&e) => return Ok(false),
        Err(e) => return Err(e),
    };
    let identity = |file| get_device_and_inode_of(file).map_err(std::io::Error::other);

    Ok(identity(file)? == identity(&there)?)
}

/// Whether `error` says that nothing is at a path, or that another machine deleted the file looked
/// at on a network volume, an open one included.
fn is_gone(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;

    matches!(
        error.kind(),
        ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::StaleNetworkFileHandle
    )
}

/// The (volume serial, 64-bit file index) identity of an open file or entry.
#[cfg(windows)]
fn get_device_and_inode_of(entry: &std::fs::File) -> Result<(u64, u64), String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    // SAFETY: the handle is open for the whole call, and `info` is a plain-data out parameter
    // the call fills in.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(entry.as_raw_handle() as _, &mut info) };

    if ok == 0 {
        return Err(format!(
            "Error while getting file ID for file: {}",
            std::io::Error::last_os_error()
        ));
    }

    Ok((
        info.dwVolumeSerialNumber as u64,
        ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
    ))
}

/// Get the full (volume serial, 128-bit file id) identity of a directory entry, without following
/// a symlink. ReFS needs all 128 bits for the id to stay unique; NTFS ids fit in the low 64.
///
/// # Arguments
/// * `path` - The path of the entry.
///
/// # Returns
/// * `Ok((u64, u128))` - The volume serial number and file id.
/// * `Err(String)`     - If the entry could not be opened or queried.
#[cfg(windows)]
pub fn get_full_file_id(path: &Path) -> Result<(u64, u128), String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
    };

    let entry = open_entry_unfollowed(path)?;

    // SAFETY: the handle is open for the whole call, and `info` is a plain-data out parameter of
    // exactly the size passed.
    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            entry.as_raw_handle() as _,
            FileIdInfo,
            &mut info as *mut FILE_ID_INFO as *mut _,
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };

    // A volume without 128-bit ids (FAT, some network shares) answers the 64-bit query instead.
    if ok == 0 {
        let (volume, index) = get_device_and_inode_of(&entry)?;

        return Ok((volume, index as u128));
    }

    Ok((info.VolumeSerialNumber, u128::from_le_bytes(info.FileId.Identifier)))
}

/// Open a directory entry for querying its identity: the entry itself, never a symlink's target
/// (`FILE_FLAG_OPEN_REPARSE_POINT`, as an `lstat` would), with access mode 0, so no read access is
/// needed, and backup semantics, so a directory opens too.
#[cfg(windows)]
fn open_entry_unfollowed(path: &Path) -> Result<std::fs::File, String> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    std::fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| format!("Error while getting file ID for file: {}", e))
}

/// Get the owners of a file (user ID and group ID).
/// This always returns `(0, 0)` on Windows, as Windows does not have user or group IDs.
///
/// # Arguments
/// * `metadata` - The metadata of the given file.
///
/// # Returns
/// * `(u64, u64)` - The user ID and group ID of the file owner.
#[cfg(unix)]
pub fn get_owners_for_file(metadata: &Metadata) -> (u64, u64) {
    let user_id = metadata.uid();
    let group_id = metadata.gid();

    (user_id as u64, group_id as u64)
}

/// Get the owners of a file (user ID and group ID).
/// This always returns `(0, 0)` on Windows, as Windows does not have user or group IDs.
///
/// # Arguments
/// * `metadata` - The metadata of the given file.
///
/// # Returns
/// * `(u64, u64)` - The user ID and group ID of the file owner.
#[cfg(windows)]
pub fn get_owners_for_file(_metadata: &Metadata) -> (u64, u64) {
    (0, 0)
}

/// The ignore rules in force: the built-in rules, which keep the warehouse's own folder out of
/// tracking, and the user's rules. The user's rules are, from weakest to strongest, the
/// `.gitignore` of every directory a walk enters (a deeper one wins), the root ignore file, and
/// the fixed `.git` rule no file can remove. They speak gitignore syntax; the root ignore file
/// also takes `re:` and `!re:` regex lines.
///
/// A user rule covers only untracked paths, as in git: a file with a live entry in its parent's
/// shard, or a directory registered in the inventory metadata, is tracked whatever the rules say,
/// so its edits stay visible and are never silently overwritten. `remove` is how a path stops
/// being tracked and so becomes ignored. The built-in rules apply whether or not a path is
/// tracked. [`IgnoreRules::excludes`] takes the path's trackedness as an argument, so no caller
/// can exclude a tracked path by forgetting to ask; the walks get that answer, and the one for a
/// tracked name of the other type, from `inventory_utils::rule_verdict`.
pub struct IgnoreRules {
    built_in: Vec<Regex>,

    /// The root ignore file's rules, in file order.
    forklift: Vec<IgnoreFileRule>,

    /// What stands in the user's rules' place.
    user: UserRules,
}

/// What an [`IgnoreRules`] does where the user's rules would speak.
#[derive(Clone, Copy, PartialEq)]
enum UserRules {
    /// The ignore files are read and their rules apply.
    Apply,

    /// No user rule applies: [`IgnoreRules::built_in_only`].
    None,

    /// Every untracked path is excluded, and no ignore file is read: [`IgnoreRules::tracked_only`].
    HideUntracked,
}

/// What a directory passes down to [`IgnoreRules::excludes`] for its entries: whether a user rule
/// excludes the directory or one of its ancestors, and the `.gitignore` files in force there.
/// Opaque, so it can only feed that one method; a walk builds it once per directory, with
/// [`IgnoreRules::enter`], instead of once per entry.
#[derive(Clone, Default)]
pub struct RuleContext {
    excluded: bool,
    levels: Option<Arc<GitignoreLevel>>,
}

/// One directory's `.gitignore`, linked to the nearest one above it.
struct GitignoreLevel {
    /// The warehouse path key of the directory holding the file (`""` for the root).
    base: String,
    rules: Vec<IgnoreFileRule>,
    parent: Option<Arc<GitignoreLevel>>,
}

impl RuleContext {
    /// The context above the warehouse root, which [`IgnoreRules::enter`] takes for the root.
    pub fn above_root() -> RuleContext {
        RuleContext::default()
    }
}

impl IgnoreRules {
    /// The built-in rules alone, for a caller whose answer no user rule can change.
    pub fn built_in_only() -> Result<IgnoreRules, String> {
        Ok(IgnoreRules {
            built_in: get_default_ignored_paths()?,
            forklift: Vec::new(),
            user: UserRules::None,
        })
    }

    /// The built-in rules, with every untracked path excluded. A user rule covers only untracked
    /// paths, so a walk under these rules finds a change to a tracked path wherever a walk under
    /// the rules in force does. It does not report the same changes: a move reads as a removal of
    /// the old path, since its new path is untracked and hidden. It never reads an ignore file, so
    /// one that is refused or cannot be read does not stop it. This is for a caller that asks only
    /// which tracked paths changed.
    pub fn tracked_only() -> Result<IgnoreRules, String> {
        Ok(IgnoreRules {
            built_in: get_default_ignored_paths()?,
            forklift: Vec::new(),
            user: UserRules::HideUntracked,
        })
    }

    /// The context a directory passes to its entries, given its parent's. A directory a user rule
    /// excludes passes that down, and its `.gitignore` is not read: nothing below it can be
    /// re-included, even when the directory itself is tracked. Otherwise its `.gitignore` is read,
    /// even when a rule ignores that file, as git reads it.
    ///
    /// # Arguments
    /// * `parent`    - The context of the directory's parent ([`RuleContext::above_root`] for the
    ///   root).
    /// * `dir_key`   - The warehouse path key of the directory (`""` for the root).
    /// * `gitignore` - Reads the directory's `.gitignore` (see [`read_gitignore_in`] and
    ///   [`read_gitignore_at`]); called only when the file is needed.
    ///
    /// # Returns
    /// * `Ok(RuleContext)` - The directory's context.
    /// * `Err(String)`     - If the `.gitignore` could not be read, or was refused.
    pub fn enter(
        &self,
        parent: &RuleContext,
        dir_key: &str,
        gitignore: impl FnOnce() -> Result<Option<String>, String>,
    ) -> Result<RuleContext, String> {
        let excluded = parent.excluded
            || (!dir_key.is_empty() && self.user_verdict(dir_key, true, parent) == Some(true));

        if excluded || self.user != UserRules::Apply {
            return Ok(RuleContext { excluded, levels: parent.levels.clone() });
        }

        let levels = match gitignore()? {
            Some(content) => {
                let label = if dir_key.is_empty() {
                    FILENAME_GITIGNORE.to_string()
                } else {
                    format!("{}/{}", dir_key, FILENAME_GITIGNORE)
                };
                let rules = parse_ignore_lines(&content, &label, IgnoreFileKind::Gitignore)?;
                match rules.is_empty() {
                    true => parent.levels.clone(),
                    false => Some(Arc::new(GitignoreLevel {
                        base: dir_key.to_string(),
                        rules,
                        parent: parent.levels.clone(),
                    })),
                }
            }
            None => parent.levels.clone(),
        };

        Ok(RuleContext { excluded, levels })
    }

    /// The context of the directory with the given key, built from the root down: every
    /// `.gitignore` on the way is read from disk. For a caller that holds a key rather than a
    /// walk.
    ///
    /// # Arguments
    /// * `dir_key` - The warehouse path key of the directory (`""` for the root).
    ///
    /// # Returns
    /// * `Ok(RuleContext)` - The directory's context.
    /// * `Err(String)`     - If a `.gitignore` could not be read, or was refused.
    pub fn context_of(&self, dir_key: &str) -> Result<RuleContext, String> {
        let mut context = self.enter(&RuleContext::above_root(), "", || read_gitignore_at(""))?;

        if dir_key.is_empty() {
            return Ok(context);
        }

        let mut end = 0;
        loop {
            end =
                dir_key[end..].find(PATH_SEPARATOR_CHAR).map(|i| end + i).unwrap_or(dir_key.len());
            let key = &dir_key[..end];
            context = self.enter(&context, key, || read_gitignore_at(key))?;
            if end == dir_key.len() {
                return Ok(context);
            }
            end += 1;
        }
    }

    /// Whether the walks should skip the path with the given key.
    ///
    /// An untracked path is excluded when its parent's context is (a rule excludes an ancestor),
    /// or when the strongest user rule that matches it ignores rather than re-includes it: the
    /// `.git` rule, then the last matching line of the root ignore file, then the last matching
    /// line of the nearest `.gitignore` with one. A tracked folder a rule excludes is walked, and
    /// the untracked content beneath it stays excluded whatever the rules say of its own key.
    ///
    /// # Arguments
    /// * `key`          - The warehouse path key (see `WarehousePath::as_key`).
    /// * `is_directory` - Whether the path is a directory on disk (a symbolic link is not), for
    ///   the rules that match only directories.
    /// * `tracked`      - Whether the path is tracked as what it is on disk now: a file with a
    ///   live entry in its parent's shard, a directory whose key is registered.
    ///   The walks ask through `inventory_utils::rule_verdict`, which also tells
    ///   a tracked name of the other type apart; call this directly only with
    ///   that answer.
    /// * `parent`       - The context of the path's parent directory (see
    ///   [`IgnoreRules::enter`]).
    ///
    /// # Returns
    /// * `true`  - If the path should be skipped.
    /// * `false` - If the path should be walked.
    pub fn excludes(
        &self,
        key: &str,
        is_directory: bool,
        tracked: bool,
        parent: &RuleContext,
    ) -> bool {
        if self.built_in.iter().any(|r| r.is_match(key)) {
            return true;
        }

        if self.user == UserRules::HideUntracked {
            return !tracked;
        }

        !tracked && (parent.excluded || self.user_verdict(key, is_directory, parent) == Some(true))
    }

    /// The strongest user rule's verdict on the path: `Some(true)` ignored, `Some(false)`
    /// re-included, `None` when no user rule matches it.
    fn user_verdict(&self, key: &str, is_directory: bool, parent: &RuleContext) -> Option<bool> {
        if self.user != UserRules::Apply {
            return None;
        }

        // The fixed `.git` rule: a final component of exactly `.git`, never `.github` or
        // `.gitignore`, which are tracked content.
        if key.rsplit(PATH_SEPARATOR_CHAR).next() == Some(GIT_DIRECTORY_NAME) {
            return Some(true);
        }

        if let Some(rule) = self.forklift.iter().rev().find(|rule| rule.matches(key, is_directory))
        {
            return Some(!rule.negated);
        }

        let mut level = parent.levels.as_deref();
        while let Some(current) = level {
            let relative = match current.base.is_empty() {
                true => Some(key),
                false => key
                    .strip_prefix(current.base.as_str())
                    .and_then(|rest| rest.strip_prefix(PATH_SEPARATOR_CHAR)),
            };
            if let Some(rule) = relative.and_then(|relative| {
                current.rules.iter().rev().find(|rule| rule.matches(relative, is_directory))
            }) {
                return Some(!rule.negated);
            }
            level = current.parent.as_deref();
        }

        None
    }
}

/// The name of git's metadata folder, which the fixed `.git` rule ignores at any depth.
const GIT_DIRECTORY_NAME: &str = ".git";

/// The name of git's ignore file, honoured in every directory a walk enters.
pub const FILENAME_GITIGNORE: &str = ".gitignore";

/// Get the ignore rules in force: the built-in rules and the rules of the ignore file. The
/// `.gitignore` files are read as the walks enter their directories (see [`IgnoreRules::enter`]).
///
/// # Returns
/// * Ok(IgnoreRules) - The rules.
/// * Err(String)     - If the ignore file could not be read, or was refused: a symbolic link or
///   folder, a conflict marker, an invisible or control character, or a
///   regex line with whitespace around its regex, matching the empty string,
///   or not compiling.
pub fn get_ignore_rules() -> Result<IgnoreRules, String> {
    ignore_rules_from(read_ignore_file()?.as_deref())
}

/// Get the ignore rules in force for the given ignore file content: the built-in rules and the
/// rules the content holds.
///
/// # Arguments
/// * `content` - The ignore file's content (see [`read_ignore_file`]), or `None` for no file.
///
/// # Returns
/// * Ok(IgnoreRules) - The rules.
/// * Err(String)     - If the content was refused (see [`get_ignore_rules`]).
pub fn ignore_rules_from(content: Option<&str>) -> Result<IgnoreRules, String> {
    let built_in = get_default_ignored_paths()?;
    let forklift = match content {
        Some(content) => parse_ignore_lines(content, FILENAME_IGNORE, IgnoreFileKind::Forklift)?,
        None => Vec::new(),
    };

    Ok(IgnoreRules { built_in, forklift, user: UserRules::Apply })
}

/// Read a directory's `.gitignore` from the listing the walk already holds, so a directory
/// without one costs no extra call. Only a regular file is read: a symbolic link or a folder of
/// that name contributes no rules and fails nothing, as in git, and a folder is walked as
/// content.
///
/// # Arguments
/// * `directory` - The path of the directory, as the walk listed it.
/// * `entries`   - The directory's entries.
///
/// # Returns
/// * `Ok(Some(String))` - The file's content.
/// * `Ok(None)`         - There is no `.gitignore` that is a regular file.
/// * `Err(String)`      - If the file's type or content could not be read.
pub fn read_gitignore_in(
    directory: &Path,
    entries: &[std::fs::DirEntry],
) -> Result<Option<String>, String> {
    let Some(entry) = entries.iter().find(|entry| entry.file_name() == FILENAME_GITIGNORE) else {
        return Ok(None);
    };

    let path = directory.join(FILENAME_GITIGNORE);
    let is_file = entry
        .file_type()
        .map_err(|e| format!("Error while getting the type of \"{}\": {}", path.display(), e))?
        .is_file();

    match is_file {
        true => std::fs::read_to_string(&path)
            .map(Some)
            .map_err(|e| format!("Error while reading \"{}\": {}", path.display(), e)),
        false => Ok(None),
    }
}

/// Read the `.gitignore` of the directory with the given key from disk, under the same rule as
/// [`read_gitignore_in`]: only a regular file is read.
///
/// # Arguments
/// * `dir_key` - The warehouse path key of the directory (`""` for the root).
///
/// # Returns
/// * `Ok(Some(String))` - The file's content.
/// * `Ok(None)`         - There is no `.gitignore` that is a regular file.
/// * `Err(String)`      - If the file's type or content could not be read.
pub fn read_gitignore_at(dir_key: &str) -> Result<Option<String>, String> {
    let path = crate::globals::warehouse_root().join(dir_key).join(FILENAME_GITIGNORE);

    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_file() => std::fs::read_to_string(&path)
            .map(Some)
            .map_err(|e| format!("Error while reading \"{}\": {}", path.display(), e)),
        Ok(_) => Ok(None),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(format!("Error while reading \"{}\": {}", path.display(), e)),
    }
}

/// Read every entry of a directory, so a walk can read its `.gitignore` (see
/// [`read_gitignore_in`]) before judging any entry.
///
/// # Arguments
/// * `path` - The path to the directory.
///
/// # Returns
/// * `Ok(Vec<std::fs::DirEntry>)` - The entries, in the order the file system lists them.
/// * `Err(String)`                - If the directory or an entry could not be read.
pub fn read_directory_entries(path: &PathBuf) -> Result<Vec<std::fs::DirEntry>, String> {
    read_directory(path)?
        .map(|entry| entry.map_err(|e| format!("Error while reading directory entry: {}", e)))
        .collect()
}

/// The path of the warehouse's ignore file, at the root of the working tree.
pub fn ignore_file_path() -> PathBuf {
    crate::globals::warehouse_root().join(FILENAME_IGNORE)
}

/// Read the ignore file, if there is one.
///
/// The file is tracked content, so it can arrive as a symbolic link. Like git with a symlinked
/// `.gitignore`, that is refused rather than followed: a dangling link would silently yield no
/// rules, and a live one would read rules from outside the warehouse.
///
/// # Returns
/// * `Ok(Some(String))` - The file's content.
/// * `Ok(None)`         - There is no ignore file.
/// * `Err(IgnoreFileError)` - The file is refused (a symbolic link or not a regular file), or
///   could not be read.
pub fn read_ignore_file() -> Result<Option<String>, IgnoreFileError> {
    let path = ignore_file_path();
    let unreadable = |e: std::io::Error| {
        IgnoreFileError::Unreadable(format!("Error while reading \"{}\": {}", FILENAME_IGNORE, e))
    };

    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(unreadable(e)),
    };

    if !metadata.file_type().is_file() {
        return Err(IgnoreFileError::Refused(format!(
            "\"{}\" must be a regular file; a symbolic link or a folder is not read as ignore rules.",
            FILENAME_IGNORE
        )));
    }

    std::fs::read_to_string(&path).map(Some).map_err(unreadable)
}

/// Why [`read_ignore_file`] returned no content. The two differ in what fixes them: a refused
/// file stays refused whatever it holds, while an unreadable one may only need its permissions.
#[derive(Debug)]
pub enum IgnoreFileError {
    /// The file is a symbolic link or not a regular file. Holds the message.
    Refused(String),

    /// The file could not be read. Holds the message.
    Unreadable(String),
}

impl From<IgnoreFileError> for String {
    fn from(error: IgnoreFileError) -> String {
        match error {
            IgnoreFileError::Refused(message) | IgnoreFileError::Unreadable(message) => message,
        }
    }
}

/// Which ignore file a content was read from: the root ignore file refuses control and invisible
/// characters, edge whitespace on a regex line and a glob line that reads as a regex, and takes
/// regex lines, while a `.gitignore` means in forklift what it means in git. Both refuse conflict
/// markers.
#[derive(Clone, Copy, PartialEq)]
enum IgnoreFileKind {
    Forklift,
    Gitignore,
}

/// One rule of an ignore file.
#[derive(Debug)]
struct IgnoreFileRule {
    /// A `!` line: a match re-includes the path.
    negated: bool,
    matcher: RuleMatcher,
}

#[derive(Debug)]
enum RuleMatcher {
    /// A `re:` line: the regex, anchored at both ends, against the whole key.
    Regex(Regex),

    /// A gitignore line.
    Glob {
        /// A trailing `/`: the rule matches only directories.
        directory_only: bool,
        /// No `/` but a trailing one: matched against the final component only.
        basename: bool,
        /// `None` for a pattern git can never match (a trailing `\`, an unclosed class).
        regex: Option<Regex>,
    },
}

impl IgnoreFileRule {
    /// Whether the rule matches the path, given relative to the ignore file's directory.
    fn matches(&self, relative: &str, is_directory: bool) -> bool {
        match &self.matcher {
            RuleMatcher::Regex(regex) => regex.is_match(relative),
            RuleMatcher::Glob { directory_only, basename, regex } => {
                if *directory_only && !is_directory {
                    return false;
                }
                let Some(regex) = regex else { return false };
                let subject = match basename {
                    true => relative.rsplit(PATH_SEPARATOR_CHAR).next().unwrap_or(relative),
                    false => relative,
                };
                regex.is_match(subject)
            }
        }
    }
}

/// The prefix of a regex line in the root ignore file. A gitignore line that must begin with it
/// literally escapes it as `\re:`, which git already reads as the literal.
const REGEX_LINE_PREFIX: &str = "re:";

/// Parse an ignore file's content into rules, in file order. A byte order mark opening the file
/// is an encoding marker, not part of the first line, and is skipped as git skips it. Every line
/// is a gitignore line (see [`parse_glob_line`]); in the root ignore file, a line starting `re:`
/// or `!re:` is a regex, matched against the whole warehouse path key and anchored at both ends.
///
/// A line opening with a merge conflict marker is refused in every ignore file: consolidating
/// two edits of the file writes them, and the lines between them would apply both sides' rules
/// at once. The root ignore file is forklift's own and refuses more:
/// * a line holding a control or an invisible format character (Unicode categories Cc and Cf):
///   a tab, the carriage returns of a file with bare-CR line endings (which reads as one line
///   whose rules never match), a zero-width space, a soft hyphen, a bidirectional override that
///   makes the rule display as another, a byte order mark past the start of the file. A regex
///   that needs one writes its escape. Only the format characters of real names are accepted,
///   and only where a name holds them: a joiner (U+200C, U+200D) between two visible non-ASCII
///   characters, as in an emoji sequence or Persian script, and the tag run that spells a flag
///   emoji, right after the black flag and closed by its cancel tag;
/// * a regex line whose regex has whitespace at its start or end. It would be part of the
///   regex, so `re:build ` never matches `build`. Trimming it instead would guess: a space the
///   regex needs is written `\x20`;
/// * a regex line whose regex matches the empty string, which is no path: `re:.*` hides
///   everything, `re:x*` reads as a rule for `x`;
/// * a regex line whose regex does not compile.
///
/// The error names the refused character by code point, so an invisible one can be found.
///
/// # Arguments
/// * `content` - The file's content.
/// * `label`   - The file's warehouse path key, for the error.
/// * `kind`    - Which ignore file it is.
///
/// # Returns
/// * `Ok(Vec<IgnoreFileRule>)` - The rules, in file order.
/// * `Err(String)`             - The first refused line, by number.
fn parse_ignore_lines(
    content: &str,
    label: &str,
    kind: IgnoreFileKind,
) -> Result<Vec<IgnoreFileRule>, String> {
    static INVISIBLE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let invisible = INVISIBLE.get_or_init(|| Regex::new(r"[\p{Cc}\p{Cf}]").expect("a valid class"));

    let content = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let mut rules = Vec::new();

    for (index, line) in content.lines().enumerate() {
        if line.starts_with(IGNORE_FILE_COMMENT_PREFIX) {
            continue;
        }

        if ["<<<<<<<", "|||||||", "=======", ">>>>>>>"]
            .iter()
            .any(|marker| line.starts_with(marker))
        {
            return Err(format!(
                "\"{}\" has an unresolved conflict marker on line {}. Resolve the file first.",
                label,
                index + 1
            ));
        }

        if kind == IgnoreFileKind::Gitignore {
            rules.extend(
                parse_glob_line(line)
                    .map_err(|e| format!("\"{}\", line {}: {}", label, index + 1, e))?,
            );
            continue;
        }

        if line.trim().is_empty() {
            continue;
        }

        let regex_line =
            line.strip_prefix(REGEX_LINE_PREFIX).map(|regex| (false, regex)).or_else(|| {
                line.strip_prefix('!')
                    .and_then(|rest| rest.strip_prefix(REGEX_LINE_PREFIX))
                    .map(|regex| (true, regex))
            });

        if let Some(c) = refused_format_character(line, invisible) {
            let remedy = match (c, regex_line.is_some()) {
                ('\r', _) => "Save the file with newline line endings.".to_string(),
                (_, true) => {
                    format!("Remove it, or write it as {} if the regex needs it.", escape_for(c))
                }
                (_, false) => format!(
                    "Remove it, or match it with a {} line that writes it as {}.",
                    REGEX_LINE_PREFIX,
                    escape_for(c)
                ),
            };
            return Err(format!(
                "\"{}\", line {}: the pattern {:?} holds an invisible or control character ({}), which \
                would be part of the pattern. {}",
                label,
                index + 1,
                line,
                code_point(c),
                remedy
            ));
        }

        let Some((negated, regex)) = regex_line else {
            if reads_as_anchored_regex(line) {
                return Err(format!(
                    "\"{}\", line {}: the pattern {:?} reads as a regex, but a line without the {} \
                    prefix is a gitignore pattern, so it would match only a name holding that `^` or \
                    `$`. Prefix it with {} if it is a regex, or write the character as `\\^` or `\\$` \
                    if it is part of a name.",
                    label,
                    index + 1,
                    line,
                    REGEX_LINE_PREFIX,
                    REGEX_LINE_PREFIX
                ));
            }
            rules.extend(
                parse_glob_line(line)
                    .map_err(|e| format!("\"{}\", line {}: {}", label, index + 1, e))?,
            );
            continue;
        };

        let edge = [regex.chars().next(), regex.chars().next_back()]
            .into_iter()
            .flatten()
            .find(|c| c.is_whitespace());
        if let Some(c) = edge {
            return Err(format!(
                "\"{}\", line {}: the regex {:?} starts or ends with whitespace ({}), which would be part \
                of the regex. Remove it, or write it as {} if the regex needs it.",
                label,
                index + 1,
                regex,
                code_point(c),
                escape_for(c)
            ));
        }

        let compiled = get_regex_for_pattern(&format!("^(?:{})$", regex))
            .map_err(|e| format!("\"{}\", line {}: {}", label, index + 1, e))?;

        if compiled.is_match("") {
            return Err(format!(
                "\"{}\", line {}: the regex {:?} matches the empty string, which is no path. Write one \
                that matches only the paths it is meant to hide.",
                label,
                index + 1,
                regex
            ));
        }

        rules.push(IgnoreFileRule { negated, matcher: RuleMatcher::Regex(compiled) });
    }

    Ok(rules)
}

/// Parse one gitignore line, as git does: a blank line or a comment is no rule; trailing spaces
/// are trimmed unless escaped by `\`; a leading `!` re-includes; a trailing `/` matches only
/// directories; a pattern with no other `/` matches the final component at any depth, and one
/// with a `/` is anchored to the ignore file's directory; `*` and `?` never match a `/`, `**`
/// as a whole component matches any number of directories, `[...]` is a class, and `\` escapes
/// the next character.
///
/// # Returns
/// * `Ok(Some(IgnoreFileRule))` - The rule.
/// * `Ok(None)`                 - The line holds no rule.
/// * `Err(String)`              - If the translated pattern could not be compiled.
fn parse_glob_line(line: &str) -> Result<Option<IgnoreFileRule>, String> {
    let mut pattern = trim_trailing_spaces(line);
    if pattern.is_empty() {
        return Ok(None);
    }

    let negated = pattern.starts_with('!');
    if negated {
        pattern = &pattern[1..];
    }

    let directory_only = pattern.ends_with('/');
    if directory_only {
        pattern = &pattern[..pattern.len() - 1];
    }

    if pattern.is_empty() {
        return Ok(None);
    }

    let basename = !pattern.contains('/');
    let pattern = pattern.strip_prefix('/').unwrap_or(pattern);
    let regex = match wildmatch_to_regex(pattern) {
        Some(body) => Some(get_regex_for_pattern(&format!("^(?s:{})$", body))?),
        None => None,
    };

    Ok(Some(IgnoreFileRule {
        negated,
        matcher: RuleMatcher::Glob { directory_only, basename, regex },
    }))
}

/// Whether a glob line reads as an anchored regex of the old `.forkliftignore` format: past a
/// leading `!`, it starts with `^` or ends with a `$` no backslash escapes. Read as a glob, such a
/// line would match only names holding the character, so the rule it meant would be lost silently.
fn reads_as_anchored_regex(line: &str) -> bool {
    let pattern = trim_trailing_spaces(line);
    let pattern = pattern.strip_prefix('!').unwrap_or(pattern);
    let Some(body) = pattern.strip_suffix('$') else {
        return pattern.starts_with('^');
    };
    let escapes = body.bytes().rev().take_while(|b| *b == b'\\').count();
    pattern.starts_with('^') || escapes % 2 == 0
}

/// The line without its trailing spaces, except one escaped by a backslash, as git trims them.
fn trim_trailing_spaces(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut end = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b' ' => {}
            b'\\' => {
                i += 1;
                end = (i + 1).min(bytes.len());
            }
            _ => end = i + 1,
        }
        i += 1;
    }
    &line[..end]
}

/// A gitignore pattern as the body of a regex, matched as git's wildmatch matches a path (`*`,
/// `?` and classes never match a `/`). `None` for a pattern git never matches: a trailing `\`,
/// an unclosed class, an unknown `[:name:]`.
fn wildmatch_to_regex(pattern: &str) -> Option<String> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                let next = *chars.get(i + 1)?;
                out.push_str(&regex::escape(next.encode_utf8(&mut [0; 4])));
                i += 2;
            }
            '?' => {
                out.push_str("[^/]");
                i += 1;
            }
            '*' => {
                let start = i;
                while i < chars.len() && chars[i] == '*' {
                    i += 1;
                }
                let at_segment_start = start == 0 || chars[start - 1] == '/';
                let at_segment_end = i == chars.len()
                    || chars[i] == '/'
                    || (chars[i] == '\\' && chars.get(i + 1) == Some(&'/'));
                if i - start >= 2 && at_segment_start && at_segment_end {
                    if i == chars.len() {
                        out.push_str(".*");
                    } else {
                        // `**/`: zero or more whole directories, its slash included.
                        i += if chars[i] == '\\' { 2 } else { 1 };
                        out.push_str("(?:.*/)?");
                    }
                } else {
                    out.push_str("[^/]*");
                }
            }
            '[' => {
                let (class, next) = class_to_regex(&chars, i)?;
                out.push_str(&class);
                i = next;
            }
            c => {
                out.push_str(&regex::escape(c.encode_utf8(&mut [0; 4])));
                i += 1;
            }
        }
    }
    Some(out)
}

/// A bracket class opening at `chars[open]`, as a regex class that never matches `/`, and the
/// index past its `]`. `None` for an unclosed class or an unknown `[:name:]`.
fn class_to_regex(chars: &[char], open: usize) -> Option<(String, usize)> {
    const CLASS_NAMES: [&str; 12] = [
        "alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space",
        "upper", "xdigit",
    ];
    let escaped = |c: char| match c {
        '\\' | ']' | '[' | '^' | '-' | '&' | '~' => format!("\\{}", c),
        _ => c.to_string(),
    };

    let mut i = open + 1;
    let negated = matches!(chars.get(i), Some('!') | Some('^'));
    if negated {
        i += 1;
    }

    let mut items = String::new();
    let mut first = true;
    loop {
        let c = *chars.get(i)?;
        if c == ']' && !first {
            i += 1;
            break;
        }
        first = false;

        if c == '[' && chars.get(i + 1) == Some(&':') {
            let rest: String = chars[i + 2..].iter().collect();
            let end = rest.find(":]")?;
            let name = &rest[..end];
            if !CLASS_NAMES.contains(&name) {
                return None;
            }
            items.push_str(&format!("[:{}:]", name));
            i += 2 + name.chars().count() + 2;
            continue;
        }

        let low = if c == '\\' {
            i += 1;
            *chars.get(i)?
        } else {
            c
        };
        i += 1;
        if chars.get(i) == Some(&'-') && chars.get(i + 1).is_some_and(|&next| next != ']') {
            i += 1;
            let mut high = chars[i];
            if high == '\\' {
                i += 1;
                high = *chars.get(i)?;
            }
            i += 1;
            if low <= high {
                items.push_str(&format!("{}-{}", escaped(low), escaped(high)));
            }
            continue;
        }
        items.push_str(&escaped(low));
    }

    let class = match (negated, items.is_empty()) {
        (true, true) => "[^/]".to_string(),
        (true, false) => format!("[^/{}]", items),
        (false, true) => r"[^\x00-\x{10FFFF}]".to_string(),
        (false, false) => format!("[[{}]&&[^/]]", items),
    };
    Some((class, i))
}

/// The first control or format character in the line that no real name holds there, if any.
/// A joiner is accepted between two visible non-ASCII characters, as an emoji sequence or a
/// Persian or Indic name holds it, and the tags of a flag emoji as one run right after the black
/// flag (U+1F3F4) and closed by the cancel tag (U+E007F). Anywhere else they are invisible text,
/// as every other control and format character is: next to ASCII or pattern syntax,
/// `build\u{200D}` displays as `build` and never matches.
fn refused_format_character(line: &str, invisible: &Regex) -> Option<char> {
    const BLACK_FLAG: char = '\u{1F3F4}';
    const CANCEL_TAG: char = '\u{E007F}';
    let hidden = |c: char| invisible.is_match(c.encode_utf8(&mut [0; 4]));
    let chars: Vec<char> = line.chars().collect();
    let name_character =
        |i: usize| chars.get(i).is_some_and(|&c| !c.is_ascii() && !c.is_whitespace() && !hidden(c));

    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == BLACK_FLAG {
            let run = chars[i + 1..]
                .iter()
                .take_while(|&&t| ('\u{E0020}'..=CANCEL_TAG).contains(&t))
                .count();
            if run >= 2
                && chars[i + 1..i + 1 + run].iter().position(|&t| t == CANCEL_TAG) == Some(run - 1)
            {
                i += 1 + run;
                continue;
            }
        }
        let joiner = matches!(c, '\u{200C}' | '\u{200D}');
        if hidden(c) && !(joiner && i > 0 && name_character(i - 1) && name_character(i + 1)) {
            return Some(c);
        }
        i += 1;
    }
    None
}

/// A character as its Unicode code point, such as `U+00A0`: an invisible one stays nameable.
fn code_point(c: char) -> String {
    format!("U+{:04X}", c as u32)
}

/// The regex escape that matches the character: `\x20` for a space, `\t` for a tab, else its
/// code point as `\x{A0}`.
fn escape_for(c: char) -> String {
    match c {
        ' ' => r"\x20".to_string(),
        '\t' => r"\t".to_string(),
        _ => format!(r"\x{{{:X}}}", c as u32),
    }
}

/// Get the metadata of the file or directory at the given path.
///
/// # Arguments
/// * `path` - The path.
///
/// # Returns
/// * `Ok(Metadata)` - The metadata.
/// * `Err(String)`  - The error message if there was an error while retrieving the metadata.
pub fn get_metadata_for_path(path: &Path) -> Result<Metadata, String> {
    std::fs::metadata(path).map_err(|e| format!("Error while getting metadata for path: {}", e))
}

/// Get the metadata of the file, directory or symbolic link at the given path,
/// without following symbolic links (i.e. `lstat` semantics).
///
/// This must be used when walking the working directory: following symbolic links would make
/// symlinks undetectable, would recurse into symlinked directories (looping forever on symlink
/// cycles), and would fail on dangling symlinks.
///
/// # Arguments
/// * `path` - The path.
///
/// # Returns
/// * `Ok(Metadata)` - The metadata.
/// * `Err(String)`  - The error message if there was an error while retrieving the metadata.
pub fn get_symlink_metadata_for_path(path: &Path) -> Result<Metadata, String> {
    std::fs::symlink_metadata(path)
        .map_err(|e| format!("Error while getting metadata for path: {}", e))
}

/// Check if a path is a directory. Symbolic links are not followed, so a symbolic link
/// pointing to a directory is not considered a directory (it is tracked as a symlink entry).
///
/// # Arguments
/// * `path` - The path to check.
///
/// # Returns
/// * `true`  - If the path is a directory.
/// * `false` - If the path is a file.
pub fn is_directory(path: &Path) -> Result<bool, String> {
    get_symlink_metadata_for_path(path).map(|m| m.is_dir())
}

/// Get the path of the parent folder of the given file.
///
/// # Arguments
/// * `file_path` - The path of the file.
///
/// # Returns
/// * `Ok(&Path)`   - The path of the parent folder.
/// * `Err(String)` - The error message, if there was an error while retrieving the path of the
///   parent folder.
pub fn get_parent_folder_of_file(file_path: &str) -> Result<&Path, String> {
    Path::new(file_path).parent().ok_or("Error while getting parent folder of file.".to_string())
}

/// Get the regex patterns for paths that should be ignored by Forklift by default.
///
/// # Returns
/// * Vec<Regex> - The regex patterns for ignored paths.
fn get_default_ignored_paths() -> Result<Vec<Regex>, String> {
    DEFAULT_IGNORED_PATHS.iter().map(|p| get_regex_for_pattern(p)).collect()
}

/// Get a regex for a pattern.
///
/// # Arguments
/// * `pattern` - The pattern to create a regex for.
///
/// # Returns
/// * Ok(Regex)    - The regex for the pattern.
/// * Err(String)  - If an error occurred while parsing the pattern.
fn get_regex_for_pattern(pattern: &str) -> Result<Regex, String> {
    Regex::new(pattern).map_err(|e| format!("Error while parsing regex pattern: {}", e))
}

/// Keep `bytes`, the damaged record at `path`, beside it as `<name>.damaged-<stamp>`, under a name
/// no earlier repair took: an earlier copy may hold what a later one lost. The caller holds the
/// lock its record's repairs take, so no other repair picks a name meanwhile.
///
/// # Returns
/// * `Ok(PathBuf)`  - Where the copy is.
/// * `Err(String)`  - A name could not be checked, or the copy could not be written.
pub(crate) fn copy_aside(path: &std::path::Path, bytes: &[u8]) -> Result<PathBuf, String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let name = path.file_name().unwrap_or_default().to_string_lossy();

    for attempt in 0u32.. {
        let target = path.with_file_name(match attempt {
            0 => format!("{}.damaged-{}", name, stamp),
            n => format!("{}.damaged-{}-{}", name, stamp, n),
        });
        match std::fs::symlink_metadata(&target) {
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                replace_file_atomically(&target, bytes)?;
                return Ok(target);
            }
            Err(e) => {
                return Err(format!("Error while reading \"{}\": {}", target.to_string_lossy(), e));
            }
        }
    }

    unreachable!("a free name is found before the counter runs out")
}

#[cfg(test)]
pub(crate) mod tests {
    /// A put-back says what holds by reading the record back: unchanged, the record is not
    /// written and the error is as given; a write that lands and still fails is put back but may
    /// not be durable; one that does not land could not be put back; one that goes says nothing.
    /// Revert: write without first reading whether the record changed → the unchanged record is
    /// written → red; word a failed put-back without reading back → red.
    #[test]
    fn a_put_back_reads_the_record_back_to_say_what_holds() {
        use std::cell::Cell;

        // `unreadable` reads: the first read and the read-back each fail when their flag is set.
        let put_back = |now: u8, lands: bool, fails: bool, unreadable: (bool, bool)| {
            let record = Cell::new(now);
            let written = Cell::new(false);
            let reads = Cell::new(0);
            let read = || {
                reads.set(reads.get() + 1);
                let fails = if reads.get() == 1 { unreadable.0 } else { unreadable.1 };
                if fails { Err("unreadable".to_string()) } else { Ok(record.get()) }
            };
            let message = super::put_back_as_read(
                "Failed.".to_string(),
                "test record",
                &1u8,
                read,
                |before| {
                    written.set(true);
                    if lands {
                        record.set(*before);
                    }
                    if fails { Err("sync failed.".to_string()) } else { Ok(()) }
                },
            );

            (message, written.get(), record.get())
        };

        assert_eq!(
            put_back(1, true, false, (false, false)),
            ("Failed.".to_string(), false, 1),
            "an unchanged record is not written"
        );
        assert_eq!(
            put_back(2, true, false, (false, false)),
            ("Failed. The test record was put back.".to_string(), true, 1)
        );
        assert_eq!(
            put_back(1, true, false, (true, false)),
            ("Failed. The test record was put back.".to_string(), true, 1),
            "an unreadable record is written back"
        );
        assert_eq!(put_back(2, true, true, (false, false)), (
            "Failed. The test record holds what it held before, but it may not be on disk durably yet (sync failed.).".to_string(), true, 1,
        ));
        assert_eq!(
            put_back(2, false, true, (false, false)),
            (
                "Failed. The test record could not be put back either: sync failed.".to_string(),
                true,
                2,
            )
        );
        assert_eq!(put_back(2, true, true, (false, true)), (
            "Failed. Whether the test record was put back is not known: sync failed. It could not be read back: unreadable".to_string(), true, 1,
        ));
    }

    /// A loose object whose frame declares a window above the bounded decoder's cap, which the
    /// ordinary read decodes unbounded, still reads its kind: a header peek that fails falls back
    /// to the ordinary read, never refuses.
    ///
    /// Revert: fail the kind read on a loose peek that does not decode → red.
    #[test]
    fn a_loose_object_past_the_peeks_window_bound_reads_its_kind() {
        let temp =
            std::env::temp_dir().join(format!("forklift-kind-window-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);

        let bytes = crate::util::object_utils::blob_bytes(b"a blob compressed with a wide window");
        let hash = crate::util::object_utils::hash_object_bytes(&bytes);
        let mut frame = Vec::new();
        let mut encoder = zstd::stream::Encoder::new(&mut frame, 3).unwrap();
        encoder.window_log(crate::util::object_utils::MAX_DECODE_WINDOW_LOG + 1).unwrap();
        std::io::Write::write_all(&mut encoder, &bytes).unwrap();
        encoder.finish().unwrap();
        write_object_to_file(&DurablePath::loose_object(&hash).unwrap(), frame).unwrap();

        assert_eq!(loose_header(&hash), None, "the bounded peek refuses the frame");
        assert_eq!(
            object_type_of(&hash).unwrap(),
            Some(crate::enums::object_type::ObjectType::Blob)
        );
        let _ = remove_dir_all(&temp);
    }

    use super::*;

    /// FORK-447: `verify_loose` tells a reader's own failure (nothing known) from bytes that do not
    /// decode (corrupt), and an interruption, which the readers above it retry, is neither. Each
    /// verdict agrees with `decode_loose`. Mutation: fold the reader's failure into a decode
    /// failure, or record an interruption → red.
    #[test]
    fn verify_loose_tells_a_reader_failure_from_corrupt_bytes() {
        struct Scripted {
            interrupt: bool,
            fail: bool,
            bytes: std::io::Cursor<Vec<u8>>,
        }
        impl std::io::Read for Scripted {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::take(&mut self.interrupt) {
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                match self.fail {
                    true => Err(std::io::Error::other("the disk failed")),
                    false => self.bytes.read(buf),
                }
            }
        }
        let scripted = |interrupt, fail, bytes: &[u8]| Scripted {
            interrupt,
            fail,
            bytes: std::io::Cursor::new(bytes.to_vec()),
        };
        let bytes = crate::util::object_utils::blob_bytes(b"verify_loose");
        let hash = crate::util::object_utils::hash_object_bytes(&bytes);
        let good = zstd::encode_all(bytes.as_slice(), 0).unwrap();
        let other = zstd::encode_all(&b"other content"[..], 0).unwrap();

        assert_eq!(verify_loose(&hash, scripted(true, false, &good)).unwrap(), Ok(()));
        assert!(decode_loose(&hash, &good).is_ok());
        for corrupt in [&b"not zstd"[..], &other] {
            let verdict = verify_loose(&hash, scripted(true, false, corrupt))
                .expect("bytes that do not decode are a verdict");
            assert_eq!(
                verdict,
                decode_loose(&hash, corrupt).map(|_| ()),
                "the streamed check agrees with the read"
            );
        }
        assert!(
            verify_loose(&hash, scripted(false, true, &good)).is_err(),
            "a reader's failure is no verdict"
        );
    }

    /// A distinguishable error for the retry tests: raw code 7 is no error Windows reports for a
    /// held file, so only the test's own classifier calls it held.
    fn held() -> std::io::Error {
        std::io::Error::from_raw_os_error(7)
    }

    /// A rename refused by a hold is retried until the hold lifts, and then succeeds.
    #[test]
    fn a_held_rename_is_retried_until_the_hold_lifts() {
        let mut attempts = 0;

        let result = retry_while_held(
            || {
                attempts += 1;
                if attempts < 4 { Err(held()) } else { Ok(()) }
            },
            |error| error.raw_os_error() == Some(7),
            || true,
        );

        assert!(result.is_ok(), "{:?}", result);
        assert_eq!(attempts, 4);
    }

    /// Any error that is not a hold returns at once, unretried and unchanged.
    #[test]
    fn an_error_that_is_not_a_hold_is_not_retried() {
        let mut attempts = 0;

        let result: std::io::Result<()> = retry_while_held(
            || {
                attempts += 1;
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            },
            |error| error.raw_os_error() == Some(7),
            || true,
        );

        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::NotFound);
        assert_eq!(attempts, 1);
    }

    /// A hold that outlasts the deadline returns its last error, and only after the deadline.
    #[test]
    fn a_hold_that_outlasts_the_deadline_returns_its_error() {
        let started = std::time::Instant::now();
        let mut attempts = 0;

        let result: std::io::Result<()> = retry_while_held(
            || {
                attempts += 1;
                Err(held())
            },
            |error| error.raw_os_error() == Some(7),
            || true,
        );

        let elapsed = started.elapsed();
        assert_eq!(result.unwrap_err().raw_os_error(), Some(7));
        assert!(attempts > 1, "{}", attempts);
        assert!(elapsed >= HELD_DEADLINE, "{:?}", elapsed);
        assert!(elapsed < HELD_DEADLINE * 3, "{:?}", elapsed);
    }

    /// A held failure is not retried once the source is gone (a rename that took effect while
    /// reporting a hold): the hold's error returns, not whatever a retry would have reported.
    #[test]
    fn a_held_rename_whose_source_is_gone_is_not_retried() {
        let mut attempts = 0;

        let result: std::io::Result<()> = retry_while_held(
            || {
                attempts += 1;
                if attempts == 1 {
                    Err(held())
                } else {
                    Err(std::io::Error::from(std::io::ErrorKind::NotFound))
                }
            },
            |error| error.raw_os_error() == Some(7),
            || false,
        );

        assert_eq!(result.unwrap_err().raw_os_error(), Some(7));
        assert_eq!(attempts, 1);
    }

    /// `rename` asks whether its source remains: a vanished source ends the retry.
    #[test]
    fn a_rename_source_remains_until_it_is_moved() {
        let dir =
            std::env::temp_dir().join(format!("forklift-source-remains-{}", std::process::id()));
        let _ = remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (from, to) = (dir.join("from"), dir.join("to"));
        std::fs::write(&from, b"x").unwrap();

        assert!(path_remains(&from));
        rename(&from, &to).unwrap();
        assert!(!path_remains(&from));
        let _ = remove_dir_all(&dir);
    }

    /// Off Windows, an open handle never blocks a rename, so nothing is classified as held and no
    /// error is retried.
    #[cfg(not(windows))]
    #[test]
    fn nothing_is_held_off_windows() {
        assert!(!is_held_by_another_process(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
        assert!(!is_held_by_another_process(&std::io::Error::from_raw_os_error(libc::EACCES)));
    }

    /// Opens `path` the way an editor, indexer or scanner that forbids deleting it does: shared for
    /// reading and writing, not for delete. The hold lasts as long as the returned handle.
    #[cfg(windows)]
    fn hold_without_share_delete(path: &Path) -> std::fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(path)
            .unwrap()
    }

    /// Releases `hold` from another thread after `after`.
    #[cfg(windows)]
    fn release_later(
        hold: std::fs::File,
        after: std::time::Duration,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            std::thread::sleep(after);
            drop(hold);
        })
    }

    /// `rename_no_replace`'s Windows call, made once with no retry.
    #[cfg(windows)]
    fn unretried_no_replace(from: &Path, to: &Path) -> std::io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

        let wide = |path: &Path| {
            path.as_os_str().encode_wide().chain(std::iter::once(0)).collect::<Vec<u16>>()
        };
        match unsafe { MoveFileExW(wide(from).as_ptr(), wide(to).as_ptr(), 0) } {
            0 => Err(std::io::Error::last_os_error()),
            _ => Ok(()),
        }
    }

    #[cfg(windows)]
    fn held_rename_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "forklift-held-rename-{}-{}",
            name,
            std::process::id()
        ));
        let _ = remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Windows refuses a rename over a target another process holds without FILE_SHARE_DELETE,
    /// with an error classified as held; `rename` waits for the hold to lift and then replaces it.
    #[cfg(windows)]
    #[test]
    fn a_rename_over_a_held_target_waits_for_the_hold() {
        let dir = held_rename_dir("target");
        let (from, to) = (dir.join("new"), dir.join("old"));
        std::fs::write(&from, b"new").unwrap();
        std::fs::write(&to, b"old").unwrap();
        let hold = hold_without_share_delete(&to);

        #[allow(clippy::disallowed_methods)] // the unretried rename the hold is shown to refuse
        let refused = std::fs::rename(&from, &to).unwrap_err();
        assert!(is_held_by_another_process(&refused), "{:?}", refused);

        let releaser = release_later(hold, std::time::Duration::from_millis(200));
        rename(&from, &to).unwrap();
        releaser.join().unwrap();

        assert_eq!(std::fs::read(&to).unwrap(), b"new");
        assert!(!from.exists());
        let _ = remove_dir_all(&dir);
    }

    /// The same for a hold on the source, which a rename must open for delete.
    #[cfg(windows)]
    #[test]
    fn a_rename_of_a_held_source_waits_for_the_hold() {
        let dir = held_rename_dir("source");
        let (from, to) = (dir.join("new"), dir.join("old"));
        std::fs::write(&from, b"new").unwrap();
        let hold = hold_without_share_delete(&from);

        #[allow(clippy::disallowed_methods)] // the unretried rename the hold is shown to refuse
        let refused = std::fs::rename(&from, &to).unwrap_err();
        assert!(is_held_by_another_process(&refused), "{:?}", refused);

        let releaser = release_later(hold, std::time::Duration::from_millis(200));
        rename(&from, &to).unwrap();
        releaser.join().unwrap();

        assert_eq!(std::fs::read(&to).unwrap(), b"new");
        let _ = remove_dir_all(&dir);
    }

    /// `rename_no_replace` waits out a held source the same way.
    #[cfg(windows)]
    #[test]
    fn a_no_replace_rename_of_a_held_source_waits_for_the_hold() {
        let dir = held_rename_dir("no-replace");
        let (from, to) = (dir.join("new"), dir.join("absent"));
        std::fs::write(&from, b"new").unwrap();
        let hold = hold_without_share_delete(&from);

        let refused = unretried_no_replace(&from, &to).unwrap_err();
        assert!(is_held_by_another_process(&refused), "{:?}", refused);

        let releaser = release_later(hold, std::time::Duration::from_millis(200));
        rename_no_replace(&from, &to).unwrap();
        releaser.join().unwrap();

        assert_eq!(std::fs::read(&to).unwrap(), b"new");
        let _ = remove_dir_all(&dir);
    }

    /// A path past Windows' plain limit of 260 units is renamed like any other, and still never
    /// over a file that is there.
    #[test]
    fn a_no_replace_rename_takes_a_long_path() {
        let dir = std::env::temp_dir().join(format!("forklift-long-rename-{}", std::process::id()));
        let _ = remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (from, to) = (dir.join("new"), dir.join("n".repeat(250)));
        std::fs::write(&from, b"new").unwrap();

        rename_no_replace(&from, &to).unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"new");

        std::fs::write(&from, b"newer").unwrap();
        let refused = rename_no_replace(&from, &to).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&to).unwrap(), b"new");
        let _ = remove_dir_all(&dir);
    }

    /// A hold that outlasts the deadline fails the rename and moves nothing.
    #[cfg(windows)]
    #[test]
    fn a_rename_over_a_target_held_past_the_deadline_fails_and_moves_nothing() {
        let dir = held_rename_dir("past-deadline");
        let (from, to) = (dir.join("new"), dir.join("old"));
        std::fs::write(&from, b"new").unwrap();
        std::fs::write(&to, b"old").unwrap();
        let hold = hold_without_share_delete(&to);

        let error = rename(&from, &to).unwrap_err();
        drop(hold);

        assert!(is_held_by_another_process(&error), "{:?}", error);
        assert_eq!(std::fs::read(&to).unwrap(), b"old");
        assert_eq!(std::fs::read(&from).unwrap(), b"new");
        let _ = remove_dir_all(&dir);
    }

    /// Both atomic writers ride out a held target: a store write and a config replacement.
    #[cfg(windows)]
    #[test]
    fn the_atomic_writers_wait_for_a_held_target() {
        let dir = held_rename_dir("writers");

        for (name, write) in [
            (
                "store",
                (|path: &Path, content: &[u8]| {
                    write_file_atomically(
                        &DurablePath::outside_warehouse(path.to_path_buf()),
                        content,
                    )
                }) as fn(&Path, &[u8]) -> Result<(), String>,
            ),
            ("config", replace_file_atomically),
        ] {
            let (path, probe) = (dir.join(name), dir.join(format!("{}-probe", name)));
            std::fs::write(&path, b"old").unwrap();
            std::fs::write(&probe, b"probe").unwrap();
            let hold = hold_without_share_delete(&path);

            #[allow(clippy::disallowed_methods)] // the unretried rename the hold is shown to refuse
            let refused = std::fs::rename(&probe, &path).unwrap_err();
            assert!(is_held_by_another_process(&refused), "{}: {:?}", name, refused);

            let releaser = release_later(hold, std::time::Duration::from_millis(200));

            write(&path, b"new").unwrap_or_else(|e| panic!("{}: {}", name, e));
            releaser.join().unwrap();

            assert_eq!(std::fs::read(&path).unwrap(), b"new", "{}", name);
        }

        let _ = remove_dir_all(&dir);
    }

    /// Opens the folder `path` the way a shell or a file manager open in it does, without
    /// FILE_SHARE_DELETE. The hold lasts as long as the returned handle.
    #[cfg(windows)]
    fn hold_folder_without_share_delete(path: &Path) -> std::fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };

        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap()
    }

    /// Windows refuses to delete a file another process holds without FILE_SHARE_DELETE, with an
    /// error classified as held; `remove_file` waits for the hold to lift and then deletes it.
    #[cfg(windows)]
    #[test]
    fn a_delete_of_a_held_file_waits_for_the_hold() {
        let dir = held_rename_dir("delete-file");
        let file = dir.join("held");
        std::fs::write(&file, b"x").unwrap();
        let hold = hold_without_share_delete(&file);

        #[allow(clippy::disallowed_methods)] // the unretried delete the hold is shown to refuse
        let refused = std::fs::remove_file(&file).unwrap_err();
        assert!(is_held_by_another_process(&refused), "{:?}", refused);
        assert!(file.exists());

        let releaser = release_later(hold, std::time::Duration::from_millis(200));
        remove_file(&file).unwrap();
        releaser.join().unwrap();

        assert!(!file.exists());
        let _ = remove_dir_all(&dir);
    }

    /// A held file inside a tree refuses its removal the same way; `remove_dir_all` waits for the
    /// hold to lift and then removes the whole tree.
    #[cfg(windows)]
    #[test]
    fn a_tree_holding_a_held_file_is_removed_once_the_hold_lifts() {
        let dir = held_rename_dir("delete-tree");
        let tree = dir.join("tree");
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        std::fs::write(tree.join("loose"), b"x").unwrap();
        std::fs::write(tree.join("sub").join("held"), b"x").unwrap();
        let hold = hold_without_share_delete(&tree.join("sub").join("held"));

        #[allow(clippy::disallowed_methods)] // the unretried removal the hold is shown to refuse
        let refused = std::fs::remove_dir_all(&tree).unwrap_err();
        assert!(is_held_by_another_process(&refused), "{:?}", refused);
        assert!(tree.join("sub").join("held").exists());

        let releaser = release_later(hold, std::time::Duration::from_millis(200));
        remove_dir_all(&tree).unwrap();
        releaser.join().unwrap();

        assert!(!tree.exists());
        let _ = remove_dir_all(&dir);
    }

    /// Removes `folder` while a handle on the folder itself, without FILE_SHARE_DELETE, holds it:
    /// `unretried` is shown to refuse with a held error, then `remove` waits for the hold to lift.
    #[cfg(windows)]
    fn removal_waits_for_a_held_folder(
        folder: &Path,
        unretried: impl Fn(&Path) -> std::io::Result<()>,
        remove: impl Fn(&Path) -> std::io::Result<()>,
    ) {
        let hold = hold_folder_without_share_delete(folder);

        let refused = unretried(folder).unwrap_err();
        assert!(is_held_by_another_process(&refused), "{:?}", refused);
        assert!(folder.exists());

        let releaser = release_later(hold, std::time::Duration::from_millis(200));
        remove(folder).unwrap();
        releaser.join().unwrap();

        assert!(!folder.exists());
    }

    /// A handle on an empty folder refuses its removal; `remove_dir` waits for the hold to lift.
    #[cfg(windows)]
    #[test]
    fn a_held_empty_folder_is_removed_once_the_hold_lifts() {
        let dir = held_rename_dir("delete-empty-folder");
        let folder = dir.join("folder");
        std::fs::create_dir_all(&folder).unwrap();

        #[allow(clippy::disallowed_methods)] // the unretried removal the hold is shown to refuse
        let unretried = |p: &Path| std::fs::remove_dir(p);
        removal_waits_for_a_held_folder(&folder, unretried, |p| remove_dir(p));
        let _ = remove_dir_all(&dir);
    }

    /// The same for a folder with a file in it: `remove_dir_all` is refused while the folder is
    /// held, and waits for the hold to lift.
    #[cfg(windows)]
    #[test]
    fn a_held_folder_with_contents_is_removed_once_the_hold_lifts() {
        let dir = held_rename_dir("delete-full-folder");
        let folder = dir.join("folder");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("inside"), b"x").unwrap();

        #[allow(clippy::disallowed_methods)] // the unretried removal the hold is shown to refuse
        let unretried = |p: &Path| std::fs::remove_dir_all(p);
        removal_waits_for_a_held_folder(&folder, unretried, |p| remove_dir_all(p));
        let _ = remove_dir_all(&dir);
    }

    /// A hold that outlasts the deadline fails the delete with the held error and removes nothing.
    #[cfg(windows)]
    #[test]
    fn a_delete_of_a_file_held_past_the_deadline_fails_and_removes_nothing() {
        let dir = held_rename_dir("delete-past-deadline");
        let file = dir.join("held");
        std::fs::write(&file, b"x").unwrap();
        let hold = hold_without_share_delete(&file);

        let started = std::time::Instant::now();
        let error = remove_file(&file).unwrap_err();
        let elapsed = started.elapsed();
        drop(hold);

        assert!(is_held_by_another_process(&error), "{:?}", error);
        assert!(elapsed >= HELD_DEADLINE, "{:?}", elapsed);
        assert_eq!(std::fs::read(&file).unwrap(), b"x");
        let _ = remove_dir_all(&dir);
    }

    /// Why writes are not retried: a handle that shares reading and writing but not delete, the
    /// one that refuses deletes and renames, lets a truncating write through at once.
    #[cfg(windows)]
    #[test]
    fn a_hold_without_share_delete_lets_a_truncating_write_through() {
        let dir = held_rename_dir("write-through");
        let file = dir.join("held");
        std::fs::write(&file, b"old").unwrap();
        let hold = hold_without_share_delete(&file);

        std::fs::write(&file, b"new").unwrap();
        std::fs::File::create(&file).unwrap();
        drop(hold);

        assert_eq!(std::fs::read(&file).unwrap(), b"");
        let _ = remove_dir_all(&dir);
    }

    /// The classifier that calls only [`held`]'s error held, so the delete retry rules run on
    /// every platform.
    fn is_stand_in_held(error: &std::io::Error) -> bool {
        error.raw_os_error() == Some(7)
    }

    /// The layout gate judges the metadata's header line alone, so it refuses a newer version's
    /// header, whose digest line it never reads, as well as an older one's.
    ///
    /// Revert: judge the header line as a whole record → a newer header reads as damage, and
    /// the gate lets it through.
    #[test]
    fn the_layout_gate_refuses_an_older_or_newer_header_from_its_first_line() {
        for (name, version, refused) in [
            ("older", INVENTORY_METADATA_VERSION - 1, true),
            ("newer", INVENTORY_METADATA_VERSION + 1, true),
            ("this", INVENTORY_METADATA_VERSION, false),
        ] {
            // A fresh root per case: the gate passes a root once per process.
            let dir = std::env::temp_dir().join(format!(
                "forklift-layout-gate-{}-{}",
                name,
                std::process::id()
            ));
            let _ = remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let bytes = record_utils::to_bytes(INVENTORY_METADATA_RECORD, version, ["./"]);
            std::fs::write(dir.join(FILE_NAME_INVENTORY_METADATA), bytes).unwrap();

            let gate = gate_inventory_layout(&dir);
            assert_eq!(gate.is_err(), refused, "{}: {:?}", name, gate);
            if refused {
                assert!(gate.unwrap_err().contains("does not know"), "{}", name);
            }
            remove_dir_all(&dir).ok();
        }
    }

    /// A delete whose retry finds the path gone (another process removed it after the held
    /// failure) succeeds, rather than failing `NotFound` on a path that is gone.
    #[test]
    fn a_held_delete_whose_retry_finds_the_path_gone_succeeds() {
        let dir = std::env::temp_dir()
            .join(format!("forklift-delete-gone-on-retry-{}", std::process::id()));
        let _ = remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("file");
        std::fs::write(&file, b"x").unwrap();

        let attempts = std::cell::Cell::new(0);
        let deleted = delete_while_held_when(
            &file,
            |path| {
                attempts.set(attempts.get() + 1);
                match attempts.get() {
                    1 => Err(held()),
                    #[allow(clippy::disallowed_methods)]
                    // the other process's removal, then this one's retry
                    _ => std::fs::remove_file(path).and_then(|()| std::fs::remove_file(path)),
                }
            },
            is_stand_in_held,
        );

        deleted.unwrap();
        assert_eq!(attempts.get(), 2);
        let _ = remove_dir_all(&dir);
    }

    /// A held failure on a path that is already gone is not retried, and a first attempt's
    /// `NotFound` stays an error.
    #[test]
    fn a_held_delete_of_a_path_already_gone_is_not_retried() {
        let dir =
            std::env::temp_dir().join(format!("forklift-delete-held-gone-{}", std::process::id()));
        let _ = remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let attempts = std::cell::Cell::new(0);
        let started = std::time::Instant::now();
        let refused = delete_while_held_when(
            &dir.join("absent"),
            |_| {
                attempts.set(attempts.get() + 1);
                Err(held())
            },
            is_stand_in_held,
        )
        .unwrap_err();
        assert!(is_stand_in_held(&refused), "{:?}", refused);
        assert_eq!(attempts.get(), 1);
        assert!(started.elapsed() < HELD_DEADLINE);

        #[allow(clippy::disallowed_methods)] // the first attempt's NotFound, unretried
        let missing = delete_while_held_when(
            &dir.join("absent"),
            |path| std::fs::remove_file(path),
            is_stand_in_held,
        )
        .unwrap_err();
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
        let _ = remove_dir_all(&dir);
    }

    /// A link to a folder is removed as the link, at once: `remove_file` refuses it on Windows
    /// with an error that reads as held, so the type decides the call rather than a fallback. On
    /// Windows both kinds are tried: a directory symlink and a junction.
    #[test]
    fn a_folder_link_is_removed_at_once_and_its_target_kept() {
        let dir = std::env::temp_dir()
            .join(format!("forklift-delete-folder-link-{}", std::process::id()));
        let _ = remove_dir_all(&dir);
        let target = dir.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("kept"), b"x").unwrap();

        let mut links = Vec::new();
        #[cfg(windows)]
        {
            let symlink = dir.join("symlink");
            match std::os::windows::fs::symlink_dir(&target, &symlink) {
                Ok(()) => links.push(symlink),
                // Without symlink privilege only the junction is tried; CI has the privilege.
                Err(error) => assert!(std::env::var_os("CI").is_none(), "symlink_dir: {}", error),
            }
            let junction = dir.join("junction");
            let made = std::process::Command::new("cmd")
                .arg("/c")
                .arg("mklink")
                .arg("/J")
                .arg(&junction)
                .arg(&target)
                .output()
                .unwrap();
            assert!(made.status.success(), "mklink /J: {:?}", made);
            links.push(junction);
        }
        #[cfg(unix)]
        {
            let symlink = dir.join("symlink");
            std::os::unix::fs::symlink(&target, &symlink).unwrap();
            links.push(symlink);
        }

        for link in &links {
            let started = std::time::Instant::now();
            remove_file_or_link(link).unwrap();
            assert!(started.elapsed() < HELD_DEADLINE, "{}", link.display());
            assert!(std::fs::symlink_metadata(link).is_err(), "{}", link.display());
            assert!(target.join("kept").exists());
        }

        let refused = remove_file_or_link(&target).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::IsADirectory);
        assert!(target.join("kept").exists());
        let _ = remove_dir_all(&dir);
    }

    /// Keys a volume may fold into one spelling, and keys of any length or depth, get distinct
    /// shard folders of one fixed shape, spelled in characters no volume folds.
    #[test]
    fn shard_folders_are_distinct_for_keys_a_volume_may_fold_together() {
        let long = "x".repeat(250);
        let deep = vec!["A"; 200].join("/");
        let keys = [
            "",
            "docs",
            "Docs",
            "DOCS",
            "docs/a",
            "Docs/a",
            "caf\u{e9}",
            "cafe\u{301}",
            "a",
            "a.",
            "a ",
            "PROGRA~1",
            "progra~1",
            "stra\u{df}e",
            "strasse",
            &long,
            &deep,
        ];

        let folders: Vec<String> = keys
            .iter()
            .map(|key| shard_folder_relative(key).to_string_lossy().into_owned())
            .collect();

        let folded: BTreeSet<String> =
            folders.iter().map(|folder| crate::util::alias_utils::fold_key(folder)).collect();
        assert_eq!(folded.len(), keys.len(), "{:?}", folders);

        for folder in &shard_folder_relative_components(&keys) {
            let [store, fan_out, shard] = folder.as_slice() else { panic!("{:?}", folder) };
            assert_eq!(store, FOLDER_NAME_INVENTORY_STORE);
            assert!(
                fan_out.len() == 2
                    && fan_out.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                "{}",
                fan_out
            );
            assert!(
                shard.len() == 62
                    && shard.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                "{}",
                shard
            );
        }
    }

    /// A shard's address is the BLAKE3 hash of its key, the object store's hash function: the root
    /// key "" lands at BLAKE3's published hash of the empty input.
    #[test]
    fn a_shard_address_is_the_blake3_hash_of_its_key() {
        assert_eq!(
            shard_address(""),
            (
                "af".to_string(),
                "1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262".to_string()
            )
        );
    }

    /// Every link of a shard's folder chain is checked up to the inventory root, so a file at any of
    /// them reads as damage rather than as no shard (Windows reports a read through a file as not
    /// found).
    #[test]
    fn a_file_anywhere_in_a_shards_folder_chain_is_found() {
        let root =
            std::env::temp_dir().join(format!("forklift-shard-chain-{}", std::process::id()));
        let _ = remove_dir_all(&root);
        let data = root.join("inventory/inv_/af/rest/data");

        let chain = ["inventory/inv_/af/rest", "inventory/inv_/af", "inventory/inv_", "inventory"];
        for link in chain {
            let _ = remove_dir_all(&root);
            std::fs::create_dir_all(root.join(link).parent().unwrap()).unwrap();
            std::fs::write(root.join(link), b"not a folder").unwrap();

            assert_eq!(
                non_folder_in_shard_chain(&data),
                Some(root.join(link).as_path()),
                "{}",
                link
            );
        }

        remove_dir_all(&root).unwrap();
        std::fs::create_dir_all(data.parent().unwrap()).unwrap();
        assert_eq!(non_folder_in_shard_chain(&data), None, "an intact chain");

        // An inventory root moved behind a link to a folder is a folder; a link that resolves to
        // nothing is not. Inside the store, every link is damage, whatever it points at.
        #[cfg(unix)]
        {
            rename(root.join("inventory"), root.join("relocated")).unwrap();
            std::os::unix::fs::symlink(root.join("relocated"), root.join("inventory")).unwrap();
            assert_eq!(non_folder_in_shard_chain(&data), None, "a linked inventory root");

            rename(root.join("relocated/inv_/af"), root.join("fan-out")).unwrap();
            std::os::unix::fs::symlink(root.join("fan-out"), root.join("relocated/inv_/af"))
                .unwrap();
            assert_eq!(
                non_folder_in_shard_chain(&data),
                Some(root.join("inventory/inv_/af").as_path()),
                "a linked fan-out folder"
            );

            remove_file(root.join("inventory")).unwrap();
            std::os::unix::fs::symlink(root.join("unmounted"), root.join("inventory")).unwrap();
            assert_eq!(
                non_folder_in_shard_chain(&data),
                Some(root.join("inventory").as_path()),
                "a dangling inventory root"
            );
        }

        remove_dir_all(&root).unwrap();
    }

    fn shard_folder_relative_components(keys: &[&str]) -> Vec<Vec<String>> {
        keys.iter()
            .map(|key| {
                shard_folder_relative(key)
                    .components()
                    .map(|component| component.as_os_str().to_string_lossy().into_owned())
                    .collect()
            })
            .collect()
    }

    /// Where the bit is observable the stat's kind stands; where it is not, a plain file takes
    /// its plain entry's kind, in both directions, and nothing else is projected.
    #[test]
    fn effective_kind_projects_only_the_bit_and_only_where_it_is_unobservable() {
        use DirEntryType::*;

        for stat in [Normal, Executable, SymbolicLink] {
            for entry in [Normal, Executable, NormalChunked, ExecutableChunked, SymbolicLink] {
                assert_eq!(
                    effective_kind_when(stat, entry, true),
                    stat,
                    "observable: {:?} over {:?}",
                    stat,
                    entry
                );
            }
        }

        assert_eq!(effective_kind_when(Normal, Executable, false), Executable);
        assert_eq!(effective_kind_when(Normal, ExecutableChunked, false), Executable);
        assert_eq!(effective_kind_when(Executable, Normal, false), Normal);
        assert_eq!(effective_kind_when(Executable, NormalChunked, false), Normal);
        assert_eq!(effective_kind_when(Normal, Normal, false), Normal);
        assert_eq!(
            effective_kind_when(Normal, SymbolicLink, false),
            Normal,
            "a link replaced by a file is a change"
        );
        assert_eq!(
            effective_kind_when(SymbolicLink, Executable, false),
            SymbolicLink,
            "a file replaced by a link is a change"
        );
    }

    /// On a volume without the bit every plain file reads plain, whatever mode it reports, so a
    /// new file is recorded plain and a tracked one takes its entry's bit; where the bit is kept,
    /// the mode decides.
    #[cfg(unix)]
    #[test]
    fn a_plain_file_reads_executable_only_where_the_volume_keeps_the_bit() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("forklift-kind-when-{}", std::process::id()));
        let _ = remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tool = dir.join("tool.sh");
        let note = dir.join("note.txt");
        std::fs::write(&tool, "#!/bin/sh\n").unwrap();
        std::fs::write(&note, "note\n").unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&note, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink("note.txt", dir.join("link")).unwrap();
        let kind = |name: &str, observable: bool| {
            type_of_dir_entry_when(&std::fs::symlink_metadata(dir.join(name)).unwrap(), observable)
        };

        assert_eq!(kind("tool.sh", true), DirEntryType::Executable);
        assert_eq!(kind("note.txt", true), DirEntryType::Normal);
        assert_eq!(
            kind("tool.sh", false),
            DirEntryType::Normal,
            "a blind volume's mode says nothing"
        );
        assert_eq!(kind("note.txt", false), DirEntryType::Normal);
        assert_eq!(kind("link", false), DirEntryType::SymbolicLink);
        assert_eq!(kind("link", true), DirEntryType::SymbolicLink);
        let _ = remove_dir_all(&dir);
    }

    /// A volume that keeps the bit (the temp folder's) is measured as keeping it, the probe file is
    /// gone afterwards, and a folder that is not there fails loudly rather than reading as either
    /// answer.
    #[cfg(unix)]
    #[test]
    fn the_probe_measures_a_volume_that_keeps_the_bit_and_leaves_nothing_behind() {
        let dir = std::env::temp_dir().join(format!("forklift-exec-probe-{}", std::process::id()));
        let _ = remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        assert!(probe_executable_bit(&dir).unwrap());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "the probe file was left behind");

        let error = probe_executable_bit(&dir.join("absent")).unwrap_err();
        assert!(error.contains("Could not probe"), "{}", error);
        let _ = remove_dir_all(&dir);
    }

    /// The answer is kept per device: an entry on the metadata folder's volume is measured there,
    /// and one on another device (`/dev/null` stands in for a mount inside the working tree) gets
    /// the platform's default, never the metadata folder's answer, even a blind one. A failure is
    /// not kept, so one that passes (a descriptor limit) is retried by the next caller.
    #[cfg(unix)]
    #[test]
    fn the_answer_is_kept_per_device_and_another_device_gets_the_default() {
        use std::os::unix::fs::MetadataExt;

        let dir =
            std::env::temp_dir().join(format!("forklift-exec-probe-device-{}", std::process::id()));
        let _ = remove_dir_all(&dir);
        let root = dir.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(dir.join("note.txt"), "note\n").unwrap();
        let note = std::fs::symlink_metadata(dir.join("note.txt")).unwrap().dev();
        let elsewhere = std::fs::symlink_metadata("/dev/null").unwrap().dev();
        assert_ne!(note, elsewhere);

        let probes = ExecutableBitProbes::default();
        assert!(executable_bit_is_observable_in(&probes, note, || root.clone()).unwrap());
        assert_eq!(
            probes.read().unwrap().get(&note),
            Some(&true),
            "the root's volume was measured"
        );
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0, "the probe file was left behind");
        assert!(
            executable_bit_is_observable_in(&probes, note, || unreachable!(
                "answered from the cache"
            ))
            .unwrap()
        );

        // The metadata folder's volume measured blind: another device still gets the default.
        let blind = ExecutableBitProbes::default();
        blind.write().unwrap().insert(note, false);
        assert!(
            executable_bit_is_observable_in(&blind, elsewhere, || root.clone()).unwrap(),
            "another device must get the platform default, not the metadata folder's answer"
        );
        assert_eq!(
            blind.read().unwrap().get(&elsewhere),
            None,
            "a device nothing measured keeps no answer"
        );

        let failing = ExecutableBitProbes::default();
        let absent = dir.join("absent");
        let error = executable_bit_is_observable_in(&failing, note, || absent.clone()).unwrap_err();
        assert!(error.contains("Could not probe"), "{}", error);
        assert!(failing.read().unwrap().is_empty(), "a failure is not kept");
        assert!(
            executable_bit_is_observable_in(&failing, note, || root.clone()).unwrap(),
            "the next caller probes again"
        );
        let _ = remove_dir_all(&dir);
    }

    /// A folder this process may not create files in cannot be measured and reads as the
    /// platform's default, so a command that only reads still runs on a read-only warehouse.
    #[cfg(unix)]
    #[test]
    fn a_folder_the_probe_cannot_write_reads_as_the_platform_default() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("forklift-exec-probe-ro-{}", std::process::id()));
        let _ = remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        // Root ignores the folder's mode; the refusal is then not observable here.
        if std::fs::File::create_new(dir.join("writable")).is_err() {
            assert!(probe_executable_bit(&dir).unwrap());
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = remove_dir_all(&dir);
    }
    use crate::globals::StorageRootScope;

    /// The probe source's two promises: an anchor taken before a write is at most that write's
    /// whole-second mtime, and the probe is stamped at most once a second, so a burst of stats
    /// costs one probe write.
    #[test]
    fn a_stat_anchor_never_runs_ahead_of_a_later_write_and_is_stamped_once_a_second() {
        let dir = std::env::temp_dir().join(format!("forklift-clock-probe-{}", std::process::id()));
        let _ = remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let probe = dir.join(FILE_NAME_CLOCK_PROBE);

        let stamped = std::time::Instant::now();
        let first = take_stat_anchor_at(&probe).unwrap();
        let StatAnchor::At { device, stamp: anchor } = first else {
            panic!("a stamped probe must give an anchor");
        };
        let written = dir.join("written");
        std::fs::write(&written, b"after").unwrap();
        let written_metadata = std::fs::symlink_metadata(&written).unwrap();
        let mtime = get_content_modification_timestamp_for_file(&written_metadata).unwrap();
        assert!(
            anchor <= mtime,
            "a write after the anchor must not predate it: {} > {}",
            anchor,
            mtime
        );
        assert_eq!(
            get_device_and_inode(&written, &written_metadata).unwrap().0,
            device,
            "the anchor records its probe's device as an entry beside it records its own"
        );
        assert!(!first.proves(device, mtime), "a write after the anchor must not be proven");

        // Within the second, the cached anchor is handed out without touching the probe. A host
        // stalled past most of that second could legitimately re-stamp, so the check only runs
        // when it is still well inside it.
        remove_file(&probe).unwrap();
        let reused = take_stat_anchor_at(&probe).unwrap();
        if stamped.elapsed() < std::time::Duration::from_millis(900) {
            assert_eq!(reused, first);
            assert!(!probe.exists(), "the probe must not be re-stamped within a second");
        }

        std::thread::sleep(std::time::Duration::from_millis(1100));
        let StatAnchor::At { stamp: later, .. } = take_stat_anchor_at(&probe).unwrap() else {
            unreachable!()
        };
        assert!(probe.exists(), "the probe must be re-stamped once a second has passed");
        assert!(later >= anchor);

        // A probe that cannot be stamped fails loudly rather than handing out an anchor.
        assert!(take_stat_anchor_at(&dir.join("absent").join(FILE_NAME_CLOCK_PROBE)).is_err());

        let _ = remove_dir_all(&dir);
    }

    /// An anchor proves only entries on its own device: a stat on any other device is unproven,
    /// however old its mtime, since nothing shows one clock stamped both.
    #[test]
    fn an_anchor_proves_nothing_on_another_device() {
        let anchor = StatAnchor::At { device: 7, stamp: 1_000_000 };

        assert!(anchor.proves(7, 1_000), "an old mtime on the probe's device is proven");
        assert_eq!(anchor.record(7, 1_000), 1_000);
        assert!(!anchor.proves(8, 1_000), "an old mtime on another device must not be proven");
        assert_eq!(anchor.record(8, 1_000), crate::model::inventory::UNPROVEN_MTIME);
    }

    #[test]
    fn a_stale_temp_file_from_a_dead_process_with_the_same_id_does_not_block_a_write() {
        // A process killed mid-write leaves `<name>.tmp~<pid>-<n>` behind, and on Windows a later
        // process can reuse that pid. The name source hands out three litter names first; the
        // create must step past them to the fourth, rather than fail with "file exists", and must
        // leave the litter alone.
        let dir = std::env::temp_dir().join(format!("forklift-stale-temp-{}", std::process::id()));
        let _ = remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("metadata");
        let names: Vec<PathBuf> =
            (0..4).map(|id| dir.join(format!("metadata.tmp~1-{}", id))).collect();
        for litter in &names[..3] {
            std::fs::write(litter, b"litter").unwrap();
        }

        let mut source = names.clone().into_iter();
        let (fresh, _file) = create_fresh_temp(&target, Access::Kept, |_| {
            Ok(source.next().expect("asked past the last name"))
        })
        .expect("a stale temp must not block the write");
        assert_eq!(fresh, names[3], "the first name that does not exist must be the one created");
        for litter in &names[..3] {
            assert_eq!(std::fs::read(litter).unwrap(), b"litter", "litter must be left as it was");
        }

        // Any other failure returns rather than retrying forever.
        let missing = dir.join("absent").join("metadata.tmp~1-0");
        let mut asked = 0;
        let result = create_fresh_temp(&target, Access::Kept, |_| {
            asked += 1;
            Ok(missing.clone())
        });
        assert!(
            result.is_err() && asked == 1,
            "a missing folder must fail at once, asked {} times",
            asked
        );
        let _ = remove_dir_all(&dir);
    }

    #[test]
    fn create_first_new_steps_past_taken_names_and_stops_on_any_other_failure() {
        let dir = std::env::temp_dir().join(format!("forklift-first-new-{}", std::process::id()));
        let _ = remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let names = |stem: &str| -> Vec<PathBuf> {
            (0..3).map(|n| dir.join(format!("{}-{}", stem, n))).collect()
        };

        // Files: taken names are skipped and left as they were.
        let files = names("file");
        std::fs::write(&files[0], b"litter").unwrap();
        std::fs::write(&files[1], b"more litter").unwrap();
        let (created, _file) =
            create_first_new_file(files.clone()).expect("taken names must be stepped past");
        assert_eq!(created, files[2]);
        assert_eq!(std::fs::read(&files[0]).unwrap(), b"litter");
        assert_eq!(std::fs::read(&files[1]).unwrap(), b"more litter");

        // Folders: a taken folder with content is never adopted, and the content stays.
        let folders = names("folder");
        std::fs::create_dir(&folders[0]).unwrap();
        std::fs::write(folders[0].join("left.txt"), b"litter").unwrap();
        std::fs::write(&folders[1], b"litter").unwrap();
        assert_eq!(create_first_new_folder(folders.clone()).unwrap(), folders[2]);
        assert!(
            std::fs::read_dir(&folders[2]).unwrap().next().is_none(),
            "the folder made is new and empty"
        );
        assert_eq!(std::fs::read(folders[0].join("left.txt")).unwrap(), b"litter");

        // Every name taken: AlreadyExists, after trying each, naming the last one tried.
        let exhausted = create_first_new_folder(folders.clone()).unwrap_err();
        assert_eq!(exhausted.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(
            exhausted.to_string().contains(&folders.last().unwrap().display().to_string()),
            "{}",
            exhausted
        );
        let nothing = create_first_new_folder(std::iter::empty()).unwrap_err();
        assert_eq!(nothing.to_string(), "there was no name to try");

        // Any other failure returns at once, without trying the names after it.
        let mut tried = 0;
        let missing = dir.join("absent").join("x");
        let candidates = std::iter::repeat_with(|| {
            tried += 1;
            missing.clone()
        })
        .take(5);
        assert_eq!(
            create_first_new_file(candidates).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(tried, 1, "a failure other than a taken name must not be retried");

        let _ = remove_dir_all(&dir);
    }

    /// Whether the rules exclude the path, judged as a walk judges it: every directory above it
    /// entered from the root down, each reading its `.gitignore` from `gitignores`.
    fn walk_excludes(
        rules: &IgnoreRules,
        gitignores: &[(&str, &str)],
        key: &str,
        is_directory: bool,
        tracked: bool,
    ) -> bool {
        let read = |dir: &str| {
            let path = match dir.is_empty() {
                true => FILENAME_GITIGNORE.to_string(),
                false => format!("{}/{}", dir, FILENAME_GITIGNORE),
            };
            Ok(gitignores.iter().find(|(p, _)| *p == path).map(|(_, content)| content.to_string()))
        };
        let mut context = rules.enter(&RuleContext::above_root(), "", || read("")).unwrap();
        let mut parts: Vec<&str> = key.split('/').collect();
        parts.pop();
        for end in 1..=parts.len() {
            let dir = parts[..end].join("/");
            context = rules.enter(&context, &dir, || read(&dir)).unwrap();
        }
        rules.excludes(key, is_directory, tracked, &context)
    }

    fn rules_of(forkliftignore: &str) -> IgnoreRules {
        ignore_rules_from(Some(forkliftignore)).unwrap()
    }

    #[test]
    fn default_ignore_rules_cover_the_warehouse_folder_but_no_sibling() {
        let defaults = IgnoreRules::built_in_only().unwrap();
        let excludes = |key: &str, tracked: bool| {
            defaults.excludes(key, false, tracked, &RuleContext::above_root())
        };

        for ignored in [
            ".forklift",
            ".forklift/config/warehouse.toml",
            ".forklift.tmp~12-0",
            ".forklift.tmp~12-0/lock",
            "sub/.forklift.tmp~7-3",
            "sub/deeper/.forklift.tmp~7-3/.forklift/objects",
        ] {
            // Trackedness never overrides a built-in rule.
            assert!(excludes(ignored, true), "{} must be ignored", ignored);
        }
        // The ignore file is a sibling too: it is tracked content, like `.gitignore`.
        for tracked in [
            ".forkliftignore",
            ".forkliftignore.bak",
            ".forklift-notes",
            ".forkliftrc",
            "a/.forklift",
            "x.forklift",
            "x.forklift.tmp~1-2",
            ".forklift.tmp~1-2x",
            ".forklift.tmp~1",
            ".forklift.tmp~a-2",
            "a/b.forklift.tmp~1-2",
        ] {
            assert!(!excludes(tracked, false), "{} must not be ignored", tracked);
        }
        // The built-in rules alone know no `.git` rule: that is a user rule.
        assert!(!excludes(".git", false));
    }

    #[test]
    fn gitignore_lines_mean_what_they_mean_to_git() {
        // Every case's verdict on every file of the corpus, and on its ignore files, is git's.
        let rules = ignore_rules_from(None).unwrap();
        for (name, gitignores, ignored) in GIT_CASES {
            let mut files: Vec<&str> = GIT_CORPUS
                .iter()
                .copied()
                .chain(gitignores.iter().map(|(path, _)| *path))
                .collect();
            files.sort();
            for file in files {
                assert_eq!(
                    walk_excludes(&rules, gitignores, file, false, false),
                    ignored.contains(&file),
                    "case {}: {}",
                    name,
                    file
                );
            }
        }
    }

    /// The corpus every case below is judged on: the tree of the differential that pinned
    /// the gitignore translation to git 2.55, which recorded the verdicts below. It holds no two
    /// names differing only in case: it was recorded on a volume that folds case.
    const GIT_CORPUS: &[&str] = &[
        "build/o",
        "build/sub/o",
        "src/build/o",
        "src/rebuild.rs",
        "rebuild.rs",
        "a.log",
        "src/a.log",
        "src/b.log",
        "logs/x.txt",
        "log",
        "src/log.txt",
        ".env",
        "src/.env",
        "src/environment.md",
        "node_modules/x/i.js",
        "doc/a/b/c.md",
        "doc/c.md",
        "doc/x.md",
        "foo/bar/baz.txt",
        "a/b/foo/x",
        "xd/foo",
        "space name.txt",
        "trail ",
        "re:foo",
        "!bang",
        "#hash",
        "[x]",
        "x",
        "q?x",
        "qax",
        "star*x",
        "starx",
        "keep/keep.txt",
        "keep/drop.txt",
        "deep/a/b/c/d.txt",
        "deep/d.txt",
        "Foo.TXT",
        "out",
        "src/out/o",
        "{a,b}",
        "a.js",
        "a.ts",
        "back\\slash",
        "abc/def",
        "ab/cd",
        "bb.log",
        "cb.log",
        "_.log",
        "-.log",
        "target/debug/x",
        "vendor/lib/a.log",
        "vendor/lib/keep.log",
    ];

    /// (case, its ignore files as (path, content), the files git ignores)
    type GitCase = (&'static str, &'static [(&'static str, &'static str)], &'static [&'static str]);

    const GIT_CASES: &[GitCase] = &[
        (
            "basename-build",
            &[(".gitignore", "build\n")],
            &["build/o", "build/sub/o", "src/build/o"],
        ),
        (
            "dir-only",
            &[(".gitignore", "build/\nout/\n")],
            &["build/o", "build/sub/o", "src/build/o", "src/out/o"],
        ),
        ("anchored", &[(".gitignore", "/build\n/out\n")], &["build/o", "build/sub/o", "out"]),
        (
            "star-log",
            &[(".gitignore", "*.log\n")],
            &[
                "-.log",
                "_.log",
                "a.log",
                "bb.log",
                "cb.log",
                "src/a.log",
                "src/b.log",
                "vendor/lib/a.log",
                "vendor/lib/keep.log",
            ],
        ),
        ("log-word", &[(".gitignore", "log\n")], &["log"]),
        (
            "dstar-prefix",
            &[(".gitignore", "**/build\n")],
            &["build/o", "build/sub/o", "src/build/o"],
        ),
        ("dstar-suffix", &[(".gitignore", "build/**\n")], &["build/o", "build/sub/o"]),
        ("dstar-middle", &[(".gitignore", "doc/**/c.md\n")], &["doc/a/b/c.md", "doc/c.md"]),
        ("dir-star", &[(".gitignore", "doc/*\n")], &["doc/a/b/c.md", "doc/c.md", "doc/x.md"]),
        ("a-dstar-x", &[(".gitignore", "a/**/x\n")], &["a/b/foo/x"]),
        ("slash-middle", &[(".gitignore", "foo/bar\n")], &["foo/bar/baz.txt"]),
        (
            "star",
            &[(".gitignore", "*\n")],
            &[
                "!bang",
                "#hash",
                "-.log",
                ".env",
                ".gitignore",
                "Foo.TXT",
                "[x]",
                "_.log",
                "a.js",
                "a.log",
                "a.ts",
                "a/b/foo/x",
                "ab/cd",
                "abc/def",
                "back\\slash",
                "bb.log",
                "build/o",
                "build/sub/o",
                "cb.log",
                "deep/a/b/c/d.txt",
                "deep/d.txt",
                "doc/a/b/c.md",
                "doc/c.md",
                "doc/x.md",
                "foo/bar/baz.txt",
                "keep/drop.txt",
                "keep/keep.txt",
                "log",
                "logs/x.txt",
                "node_modules/x/i.js",
                "out",
                "q?x",
                "qax",
                "re:foo",
                "rebuild.rs",
                "space name.txt",
                "src/.env",
                "src/a.log",
                "src/b.log",
                "src/build/o",
                "src/environment.md",
                "src/log.txt",
                "src/out/o",
                "src/rebuild.rs",
                "star*x",
                "starx",
                "target/debug/x",
                "trail ",
                "vendor/lib/a.log",
                "vendor/lib/keep.log",
                "x",
                "xd/foo",
                "{a,b}",
            ],
        ),
        (
            "whitelist",
            &[(".gitignore", "*\n!*/\n!keep/keep.txt\n")],
            &[
                "!bang",
                "#hash",
                "-.log",
                ".env",
                ".gitignore",
                "Foo.TXT",
                "[x]",
                "_.log",
                "a.js",
                "a.log",
                "a.ts",
                "a/b/foo/x",
                "ab/cd",
                "abc/def",
                "back\\slash",
                "bb.log",
                "build/o",
                "build/sub/o",
                "cb.log",
                "deep/a/b/c/d.txt",
                "deep/d.txt",
                "doc/a/b/c.md",
                "doc/c.md",
                "doc/x.md",
                "foo/bar/baz.txt",
                "keep/drop.txt",
                "log",
                "logs/x.txt",
                "node_modules/x/i.js",
                "out",
                "q?x",
                "qax",
                "re:foo",
                "rebuild.rs",
                "space name.txt",
                "src/.env",
                "src/a.log",
                "src/b.log",
                "src/build/o",
                "src/environment.md",
                "src/log.txt",
                "src/out/o",
                "src/rebuild.rs",
                "star*x",
                "starx",
                "target/debug/x",
                "trail ",
                "vendor/lib/a.log",
                "vendor/lib/keep.log",
                "x",
                "xd/foo",
                "{a,b}",
            ],
        ),
        (
            "whitelist-dir",
            &[(".gitignore", "/*\n!/src\n")],
            &[
                "!bang",
                "#hash",
                "-.log",
                ".env",
                ".gitignore",
                "Foo.TXT",
                "[x]",
                "_.log",
                "a.js",
                "a.log",
                "a.ts",
                "a/b/foo/x",
                "ab/cd",
                "abc/def",
                "back\\slash",
                "bb.log",
                "build/o",
                "build/sub/o",
                "cb.log",
                "deep/a/b/c/d.txt",
                "deep/d.txt",
                "doc/a/b/c.md",
                "doc/c.md",
                "doc/x.md",
                "foo/bar/baz.txt",
                "keep/drop.txt",
                "keep/keep.txt",
                "log",
                "logs/x.txt",
                "node_modules/x/i.js",
                "out",
                "q?x",
                "qax",
                "re:foo",
                "rebuild.rs",
                "space name.txt",
                "star*x",
                "starx",
                "target/debug/x",
                "trail ",
                "vendor/lib/a.log",
                "vendor/lib/keep.log",
                "x",
                "xd/foo",
                "{a,b}",
            ],
        ),
        ("reinclude-in-dir", &[(".gitignore", "keep/*\n!keep/keep.txt\n")], &["keep/drop.txt"]),
        (
            "no-reinclude-ex-dir",
            &[(".gitignore", "build/\n!build/o\n")],
            &["build/o", "build/sub/o", "src/build/o"],
        ),
        ("escaped-bang", &[(".gitignore", "\\!bang\n")], &["!bang"]),
        ("escaped-hash", &[(".gitignore", "\\#hash\n")], &["#hash"]),
        ("escaped-class", &[(".gitignore", "\\[x\\]\n")], &["[x]"]),
        (
            "class-x",
            &[(".gitignore", "[x]\n")],
            &["a/b/foo/x", "node_modules/x/i.js", "target/debug/x", "x"],
        ),
        ("escaped-q", &[(".gitignore", "q\\?x\n")], &["q?x"]),
        ("q-wild", &[(".gitignore", "q?x\n")], &["q?x", "qax"]),
        ("space-inner", &[(".gitignore", "space name.txt\n")], &["space name.txt"]),
        (
            "trailing-spaces",
            &[(".gitignore", "a.log   \n")],
            &["a.log", "src/a.log", "vendor/lib/a.log"],
        ),
        ("escaped-trail", &[(".gitignore", "trail\\ \n")], &["trail "]),
        ("re-literal", &[(".gitignore", "re:foo\n")], &["re:foo"]),
        ("re-escaped", &[(".gitignore", "\\re:foo\n")], &["re:foo"]),
        ("case-sensitive", &[(".gitignore", "*.TXT\n")], &["Foo.TXT"]),
        (
            "dstar-all",
            &[(".gitignore", "**\n")],
            &[
                "!bang",
                "#hash",
                "-.log",
                ".env",
                ".gitignore",
                "Foo.TXT",
                "[x]",
                "_.log",
                "a.js",
                "a.log",
                "a.ts",
                "a/b/foo/x",
                "ab/cd",
                "abc/def",
                "back\\slash",
                "bb.log",
                "build/o",
                "build/sub/o",
                "cb.log",
                "deep/a/b/c/d.txt",
                "deep/d.txt",
                "doc/a/b/c.md",
                "doc/c.md",
                "doc/x.md",
                "foo/bar/baz.txt",
                "keep/drop.txt",
                "keep/keep.txt",
                "log",
                "logs/x.txt",
                "node_modules/x/i.js",
                "out",
                "q?x",
                "qax",
                "re:foo",
                "rebuild.rs",
                "space name.txt",
                "src/.env",
                "src/a.log",
                "src/b.log",
                "src/build/o",
                "src/environment.md",
                "src/log.txt",
                "src/out/o",
                "src/rebuild.rs",
                "star*x",
                "starx",
                "target/debug/x",
                "trail ",
                "vendor/lib/a.log",
                "vendor/lib/keep.log",
                "x",
                "xd/foo",
                "{a,b}",
            ],
        ),
        (
            "star-slash",
            &[(".gitignore", "*/\n")],
            &[
                "a/b/foo/x",
                "ab/cd",
                "abc/def",
                "build/o",
                "build/sub/o",
                "deep/a/b/c/d.txt",
                "deep/d.txt",
                "doc/a/b/c.md",
                "doc/c.md",
                "doc/x.md",
                "foo/bar/baz.txt",
                "keep/drop.txt",
                "keep/keep.txt",
                "logs/x.txt",
                "node_modules/x/i.js",
                "src/.env",
                "src/a.log",
                "src/b.log",
                "src/build/o",
                "src/environment.md",
                "src/log.txt",
                "src/out/o",
                "src/rebuild.rs",
                "target/debug/x",
                "vendor/lib/a.log",
                "vendor/lib/keep.log",
                "xd/foo",
            ],
        ),
        ("deep-dstar", &[(".gitignore", "deep/**/d.txt\n")], &["deep/a/b/c/d.txt", "deep/d.txt"]),
        ("deep-a-dstar", &[(".gitignore", "deep/a/**\n")], &["deep/a/b/c/d.txt"]),
        ("q-og", &[(".gitignore", "?og\n")], &["log"]),
        (
            "range",
            &[(".gitignore", "[a-c].log\n")],
            &["a.log", "src/a.log", "src/b.log", "vendor/lib/a.log"],
        ),
        (
            "neg-class",
            &[(".gitignore", "[!b].log\n")],
            &["-.log", "_.log", "a.log", "src/a.log", "vendor/lib/a.log"],
        ),
        ("caret-class", &[(".gitignore", "[^b]b.log\n")], &["cb.log"]),
        (
            "posix-class",
            &[(".gitignore", "[[:alpha:]].log\n")],
            &["a.log", "src/a.log", "src/b.log", "vendor/lib/a.log"],
        ),
        ("dash-class", &[(".gitignore", "[-_].log\n")], &["-.log", "_.log"]),
        (
            "bracket-first",
            &[(".gitignore", "[]x]\n")],
            &["a/b/foo/x", "node_modules/x/i.js", "target/debug/x", "x"],
        ),
        ("unclosed-class", &[(".gitignore", "[x\n")], &[]),
        ("src-star-log", &[(".gitignore", "src/*.log\n")], &["src/a.log", "src/b.log"]),
        ("dstar-foo-x", &[(".gitignore", "**/foo/x\n")], &["a/b/foo/x"]),
        ("braces-literal", &[(".gitignore", "*.{js,ts}\n{a,b}\n")], &["{a,b}"]),
        ("star-in-name", &[(".gitignore", "star\\*x\n")], &["star*x"]),
        ("backslash-trailing", &[(".gitignore", "log\\\n")], &[]),
        ("backslash-name", &[(".gitignore", "back\\\\slash\n")], &["back\\slash"]),
        ("triple-star", &[(".gitignore", "a/***/x\n")], &["a/b/foo/x"]),
        ("star-dstar-mid", &[(".gitignore", "a**b\nab**\n")], &["ab/cd", "abc/def"]),
        (
            "crlf",
            &[(".gitignore", "build\r\nlog\r\n")],
            &["build/o", "build/sub/o", "log", "src/build/o"],
        ),
        (
            "comment-blank",
            &[(".gitignore", "# c\n\n   \nbuild\n")],
            &["build/o", "build/sub/o", "src/build/o"],
        ),
        ("nested-basic", &[("src/.gitignore", "*.log\n!a.log\n")], &["src/b.log"]),
        ("nested-anchored", &[("doc/.gitignore", "/c.md\n")], &["doc/c.md"]),
        (
            "nested-override",
            &[(".gitignore", "*.log\n"), ("vendor/lib/.gitignore", "!keep.log\n")],
            &[
                "-.log",
                "_.log",
                "a.log",
                "bb.log",
                "cb.log",
                "src/a.log",
                "src/b.log",
                "vendor/lib/a.log",
            ],
        ),
        (
            "nested-vs-root",
            &[(".gitignore", "!src/b.log\n"), ("src/.gitignore", "*.log\n")],
            &["src/a.log", "src/b.log"],
        ),
        (
            "nested-in-ignored",
            &[(".gitignore", "vendor/\n"), ("vendor/lib/.gitignore", "!a.log\n")],
            &["vendor/lib/.gitignore", "vendor/lib/a.log", "vendor/lib/keep.log"],
        ),
        (
            "dstar-anchored-file",
            &[(".gitignore", "/**/o\n")],
            &["build/o", "build/sub/o", "src/build/o", "src/out/o"],
        ),
        (
            "dir-only-dstar",
            &[(".gitignore", "**/build/\n")],
            &["build/o", "build/sub/o", "src/build/o"],
        ),
        ("middle-slash-dir", &[(".gitignore", "target/debug/\n")], &["target/debug/x"]),
        ("dot-start", &[(".gitignore", ".*\n")], &[".env", ".gitignore", "src/.env"]),
        (
            "neg-then-pos",
            &[(".gitignore", "!a.log\n*.log\n")],
            &[
                "-.log",
                "_.log",
                "a.log",
                "bb.log",
                "cb.log",
                "src/a.log",
                "src/b.log",
                "vendor/lib/a.log",
                "vendor/lib/keep.log",
            ],
        ),
    ];

    #[test]
    fn a_rule_is_case_sensitive_on_every_volume() {
        let rules = ignore_rules_from(None).unwrap();
        let gitignores = [(".gitignore", "*.TXT\nBuild/\n")];
        assert!(walk_excludes(&rules, &gitignores, "Foo.TXT", false, false));
        assert!(!walk_excludes(&rules, &gitignores, "foo.txt", false, false));
        assert!(!walk_excludes(&rules, &gitignores, "build/x", false, false));
        assert!(!walk_excludes(&rules_of("re:a\\.log\n"), &[], "A.log", false, false));
    }

    #[test]
    fn a_user_rule_covers_only_untracked_paths_and_their_descendants() {
        let rules = rules_of("build/\n*.log\n");
        let excludes = |key: &str, is_directory: bool, tracked: bool| {
            walk_excludes(&rules, &[], key, is_directory, tracked)
        };

        // A tracked path is never excluded by a user rule, an untracked one is.
        assert!(!excludes("build", true, true));
        assert!(excludes("build", true, false));
        assert!(!excludes("a/x.log", false, true));
        assert!(excludes("a/x.log", false, false));
        // Coverage is inherited, even below a tracked folder the rule excludes.
        assert!(excludes("build/new.txt", false, false));
        assert!(excludes("build/sub/new.txt", false, false));
        assert!(!excludes("build/new.txt", false, true));
        assert!(!excludes("src/main.rs", false, false));
        // A directory-only rule never matches a file of that name.
        assert!(!excludes("build", false, false));
    }

    #[test]
    fn the_root_ignore_file_is_stronger_than_every_gitignore() {
        let gitignores =
            [(".gitignore", "*.log\n!keep.txt\n"), ("src/.gitignore", "!a.log\ngen/\n")];

        // Without it, the deeper `.gitignore` wins over the root one.
        let rules = ignore_rules_from(None).unwrap();
        assert!(walk_excludes(&rules, &gitignores, "b.log", false, false));
        assert!(!walk_excludes(&rules, &gitignores, "src/a.log", false, false));
        assert!(walk_excludes(&rules, &gitignores, "src/gen/x", false, false));

        // It overrides both, whichever way, and a gitignore line in it is anchored to the root.
        let rules = rules_of("src/a.log\n!/b.log\n!src/gen/\n");
        assert!(walk_excludes(&rules, &gitignores, "src/a.log", false, false));
        assert!(!walk_excludes(&rules, &gitignores, "b.log", false, false));
        assert!(!walk_excludes(&rules, &gitignores, "src/gen/x", false, false));
        assert!(walk_excludes(&rules, &gitignores, "src/b.log", false, false));

        // Nothing re-includes a path below an excluded directory.
        let rules = rules_of("vendor/\n!vendor/keep\n");
        assert!(walk_excludes(&rules, &[], "vendor/keep", false, false));
    }

    #[test]
    fn a_regex_line_matches_the_whole_key_and_an_escaped_one_is_a_glob() {
        let rules = rules_of("re:src/[a-z]+\\.gen\nre:build\nre:logs/.*\n!re:logs/keep(/.*)?\n");
        assert!(walk_excludes(&rules, &[], "src/main.gen", false, false));
        // Anchored at both ends: no substring, no other depth.
        assert!(!walk_excludes(&rules, &[], "lib/src/main.gen", false, false));
        assert!(!walk_excludes(&rules, &[], "src/main.gen.rs", false, false));
        assert!(!walk_excludes(&rules, &[], "rebuild", false, false));
        assert!(walk_excludes(&rules, &[], "build", true, false));
        // A negated regex re-includes, except below an excluded directory.
        assert!(!walk_excludes(&rules, &[], "logs/keep", true, false));
        assert!(!walk_excludes(&rules, &[], "logs/keep/x", false, false));
        assert!(walk_excludes(&rules, &[], "logs/x", false, false));
        assert!(walk_excludes(&rules, &[], "build/keep", false, false));

        // `\re:` is the literal name, as git reads it, and `re:` means nothing in a `.gitignore`.
        let rules = rules_of("\\re:foo\n");
        assert!(
            walk_excludes(&rules, &[], "re:foo", false, false)
                && walk_excludes(&rules, &[], "a/re:foo", false, false)
        );
        assert!(!walk_excludes(&rules, &[], "foo", false, false));
        let rules = ignore_rules_from(None).unwrap();
        assert!(walk_excludes(&rules, &[(".gitignore", "re:fo+\n")], "re:fo+", false, false));
        assert!(!walk_excludes(&rules, &[(".gitignore", "re:fo+\n")], "foo", false, false));
    }

    #[test]
    fn the_git_rule_ignores_every_git_folder_and_no_file_removes_it() {
        let gitignores = [(".gitignore", "!.git\n!.git/\n")];
        let rules = rules_of("!.git\n!re:(.*/)?\\.git\n");
        for key in [".git", "sub/.git", "a/b/.git"] {
            assert!(walk_excludes(&rules, &gitignores, key, true, false), "{}", key);
            assert!(
                walk_excludes(&rules, &gitignores, &format!("{}/HEAD", key), false, false),
                "{}",
                key
            );
        }
        // Only the exact name.
        for key in [".github", ".gitignore", ".gitmodules", "a/.git2", "x.git"] {
            assert!(!walk_excludes(&rules, &gitignores, key, true, false), "{}", key);
        }
        // A tracked `.git` stays tracked, and the untracked content below it stays covered.
        assert!(!walk_excludes(&rules, &[], ".git", true, true));
        assert!(walk_excludes(&rules, &[], ".git/config", false, false));
        assert!(!walk_excludes(&rules, &[], ".git/config", false, true));
    }

    #[test]
    fn a_gitignore_inside_an_excluded_directory_is_not_read() {
        let rules = rules_of("vendor/\n");
        let context = rules.enter(&RuleContext::above_root(), "", || Ok(None)).unwrap();
        let context = rules
            .enter(&context, "vendor", || panic!("an excluded directory's .gitignore was read"))
            .unwrap();
        assert!(rules.excludes("vendor/x", false, false, &context));
    }

    #[test]
    fn every_ignore_file_refuses_conflict_markers() {
        for marker in ["<<<<<<< ours", "||||||| base", "=======", ">>>>>>> theirs"] {
            let error = parse_ignore_lines(
                &format!("a\n{}\n", marker),
                FILENAME_IGNORE,
                IgnoreFileKind::Forklift,
            )
            .unwrap_err();
            assert!(
                error.contains("\".forkliftignore\" has an unresolved conflict marker on line 2"),
                "{}: {}",
                marker,
                error
            );
            let rules = ignore_rules_from(None).unwrap();
            let content = format!("a\n{}\n", marker);
            let error =
                rules.enter(&RuleContext::above_root(), "src", || Ok(Some(content))).err().unwrap();
            assert!(
                error.contains("\"src/.gitignore\" has an unresolved conflict marker on line 2"),
                "{}: {}",
                marker,
                error
            );
        }
    }

    #[test]
    fn a_regex_line_refuses_matching_the_empty_string_and_a_glob_line_never_does() {
        let forklift =
            |content: &str| parse_ignore_lines(content, FILENAME_IGNORE, IgnoreFileKind::Forklift);
        for regex in [".*", "x*", "a|", "|", "(a)?"] {
            let error = forklift(&format!("re:{}\n", regex)).unwrap_err();
            assert!(error.contains("matches the empty string"), "{}: {}", regex, error);
            let error = forklift(&format!("!re:{}\n", regex)).unwrap_err();
            assert!(error.contains("matches the empty string"), "{}: {}", regex, error);
        }
        let error = forklift("re:(\n").unwrap_err();
        assert!(error.contains("line 1"), "{}", error);
        // As gitignore lines these are ordinary patterns.
        assert_eq!(forklift("# comment\n\n.*\nx*\n").unwrap().len(), 2);
    }

    #[test]
    fn a_glob_line_that_reads_as_an_anchored_regex_is_refused_in_the_root_file_only() {
        let forklift =
            |content: &str| parse_ignore_lines(content, FILENAME_IGNORE, IgnoreFileKind::Forklift);
        for line in ["^target", "target$", "^target$", "!^keep", "!keep$", "^x  ", "a\\\\$"] {
            let error = forklift(&format!("ok\n{}\n", line)).unwrap_err();
            assert!(
                error.contains("line 2")
                    && error.contains("reads as a regex")
                    && error.contains("re:"),
                "{:?}: {}",
                line,
                error
            );
        }
        // Escaped, the character is part of a name; inside, it never was an anchor; as a regex
        // line it is one; and a `.gitignore` means what git means.
        for line in ["\\^target", "target\\$", "a^b", "a$b", "re:^target$", "!re:keep$"] {
            assert_eq!(forklift(&format!("{}\n", line)).unwrap().len(), 1, "{:?}", line);
        }
        let rules = rules_of("\\^t\nt\\$\n");
        assert!(
            walk_excludes(&rules, &[], "^t", false, false)
                && walk_excludes(&rules, &[], "t$", false, false)
        );
        assert!(!walk_excludes(&rules, &[], "t", false, false));
        assert_eq!(
            parse_ignore_lines("^target$\n", FILENAME_GITIGNORE, IgnoreFileKind::Gitignore)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn whitespace_is_trimmed_from_a_glob_line_and_refused_around_a_regex() {
        let forklift =
            |content: &str| parse_ignore_lines(content, FILENAME_IGNORE, IgnoreFileKind::Forklift);
        // A whitespace-only line is no rule, in either file.
        for blank in [" ", "  ", "\u{00A0}"] {
            assert!(forklift(&format!("{}\n", blank)).unwrap().is_empty(), "{:?}", blank);
        }
        assert!(
            parse_ignore_lines("   \n", FILENAME_GITIGNORE, IgnoreFileKind::Gitignore)
                .unwrap()
                .is_empty()
        );

        // A glob line's trailing spaces are trimmed as git trims them, unless escaped.
        let rules = rules_of("a.log   \ntrail\\ \n");
        assert!(walk_excludes(&rules, &[], "a.log", false, false));
        assert!(
            walk_excludes(&rules, &[], "trail ", false, false)
                && !walk_excludes(&rules, &[], "trail", false, false)
        );

        // Whitespace around a regex is refused, naming the line, rather than trimmed or kept.
        for (content, line) in [("re:a\nre:b \n", 2), ("re: a\n", 1), ("!re:a\u{00A0}\n", 1)] {
            let error = forklift(content).unwrap_err();
            assert!(
                error.contains(&format!("line {}: the regex", line))
                    && error.contains("starts or ends with whitespace"),
                "{:?}: {}",
                content,
                error
            );
        }
        assert!(forklift("re:a \n").unwrap_err().contains(r"write it as \x20"));
        assert!(forklift("re:a\u{00A0}\n").unwrap_err().contains(r"write it as \x{A0}"));

        // A space inside a regex, or spelled as its escape, still matches.
        let rules = rules_of("re:a b\\.txt\nre:.*/\\x20x\n");
        assert!(
            walk_excludes(&rules, &[], "a b.txt", false, false)
                && !walk_excludes(&rules, &[], "ab.txt", false, false)
        );
        assert!(
            walk_excludes(&rules, &[], "dir/ x", false, false)
                && !walk_excludes(&rules, &[], "dir/x", false, false)
        );

        // A CRLF file reads as its lines.
        assert_eq!(forklift("re:a\r\nb\r\n").unwrap().len(), 2);
    }

    #[test]
    fn a_control_character_in_the_root_ignore_file_is_refused_and_a_leading_bom_is_skipped() {
        let forklift =
            |content: &str| parse_ignore_lines(content, FILENAME_IGNORE, IgnoreFileKind::Forklift);
        // Each is refused wherever it stands, by code point, with the remedy that fits it. Bare-CR
        // line endings read as one line whose rules would never match; a format character makes
        // a rule silently dead, or display as another.
        for (content, c, remedy) in [
            ("a\rb\n", "U+000D", "newline line endings"),
            ("re:a\r", "U+000D", "newline line endings"),
            ("re:a\tb\n", "U+0009", r"write it as \t if the regex needs it"),
            ("a\tb\n", "U+0009", r"match it with a re: line that writes it as \t"),
            ("re:a\u{1b}b\n", "U+001B", r"write it as \x{1B}"),
            ("build\u{200B}\n", "U+200B", r"match it with a re: line that writes it as \x{200B}"),
            ("re:src/\u{202E}a\n", "U+202E", r"write it as \x{202E} if the regex needs it"),
            ("\u{FEFF}\u{FEFF}a\n", "U+FEFF", r"writes it as \x{FEFF}"),
        ] {
            let error = forklift(content).unwrap_err();
            assert!(
                error.contains("line 1: the pattern")
                    && error.contains(&format!("invisible or control character ({})", c))
                    && error.contains(remedy),
                "{:?}: {}",
                content,
                error
            );
        }

        // A byte order mark is an encoding marker, not part of the first rule or comment.
        let rules = rules_of("\u{FEFF}build\n");
        assert!(walk_excludes(&rules, &[], "build", true, false));
        assert!(forklift("\u{FEFF}# note\n").unwrap().is_empty());
        // The format characters real names hold are not refused where a name holds them: the
        // joiners of an emoji sequence and of Persian script, the tags of a flag emoji.
        for name in [
            "photos/\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}.jpg",
            "\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645}",
            "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}.png",
        ] {
            let rules = rules_of(&format!("/{}\n", name));
            assert!(walk_excludes(&rules, &[], name, false, false), "{:?}", name);
            let rules = rules_of(&format!("re:{}\n", regex::escape(name)));
            assert!(walk_excludes(&rules, &[], name, false, false), "{:?}", name);
        }
        // Anywhere else they are invisible text that leaves the rule dead or disguised, as is a
        // soft hyphen, which hyphenated copied text leaves behind.
        for (content, c) in [
            ("build\u{E0062}\u{E0075}\u{E007F}\n", "U+E0062"),
            ("build\u{1F3F4}\u{E0062}\n", "U+E0062"),
            ("\u{1F3F4}\u{E0067}\u{E007F}\u{E0062}\n", "U+E0067"),
            ("build\u{200D}\n", "U+200D"),
            ("\u{200C}build\n", "U+200C"),
            ("a\u{200D}\u{200D}b\n", "U+200D"),
            ("re:build\u{200D}\n", "U+200D"),
            ("re:\u{200C}build\n", "U+200C"),
            ("src/\u{200D}gen\n", "U+200D"),
            ("a\u{200D}b\n", "U+200D"),
            ("co\u{AD}op\n", "U+00AD"),
        ] {
            let error = forklift(content).unwrap_err();
            assert!(
                error.contains(&format!("invisible or control character ({})", c)),
                "{:?}: {}",
                content,
                error
            );
        }

        // Past the start of the file it is no encoding marker, and is refused.
        let error = forklift("a\n\u{FEFF}b\n").unwrap_err();
        assert!(error.contains("line 2: the pattern") && error.contains("(U+FEFF)"), "{}", error);

        // A `.gitignore` refuses none of these: it means in forklift what it means in git.
        assert_eq!(
            parse_ignore_lines(
                "a\tb\nbuild\u{200B}\n",
                FILENAME_GITIGNORE,
                IgnoreFileKind::Gitignore
            )
            .unwrap()
            .len(),
            2
        );
    }

    #[test]
    fn a_corrupt_loose_object_fails_the_read_instead_of_returning_wrong_bytes() {
        // The loose half of the content-hash verification guarantee: a loose file whose bytes decompress cleanly but do not hash to
        // the address they are stored under (a torn or tampered file). The read must error rather
        // than silently hand back the wrong content.
        let temp =
            std::env::temp_dir().join(format!("forklift-loose-corrupt-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);

        // Store B's compressed bytes at A's object path — a valid zstd blob, wrong content.
        let content_a = vec![3u8; 4000];
        let content_b = vec![4u8; 4000];
        let hash_a = blake3::hash(&content_a).to_hex().to_string();

        let compressed_b = zstd::encode_all(content_b.as_slice(), 0).unwrap();
        write_object_to_file(&DurablePath::loose_object(&hash_a).unwrap(), compressed_b).unwrap();

        let result = retrieve_object_by_hash(&hash_a);
        assert!(
            result.is_err(),
            "a loose file that hashes wrong must fail the read, got {:?}",
            result
        );
        assert!(result.unwrap_err().contains("corrupt"), "the error should name the corruption");

        remove_dir_all(&temp).ok();
    }

    // An absence is the store's verdict only when nothing that might hold the object is left
    // unread: a pack registry that cannot be loaded leaves it undecided, so no verdict leans on it.
    // Mutation: count a registry that fails to load as no holders → the cause is None, red.
    #[test]
    fn a_pack_registry_that_cannot_be_loaded_leaves_an_absence_undecided() {
        let temp =
            std::env::temp_dir().join(format!("forklift-absent-registry-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let hash = blake3::hash(b"never stored here").to_hex().to_string();

        // The registry loads: the store decided the object is not here.
        let (why, cause) = read_object_as_classified(&hash, Absence::Named).unwrap_err();
        assert_eq!(cause, None, "{}", why);
        assert!(matches!(ReadFault::of(cause), ReadFault::Decided(Decided::Absent)), "{}", why);

        let _failing =
            crate::util::pack_utils::fail_unindexed_holders("the pack registry could not be read");
        for absence in [Absence::Named, Absence::History] {
            let (why, cause) = read_object_as_classified(&hash, absence).unwrap_err();
            assert_eq!(cause, Some(Unreadable::Other), "{:?}: {}", absence, why);
            assert!(matches!(ReadFault::of(cause), ReadFault::Untold), "{:?}: {}", absence, why);
            assert!(why.contains("Whether a pack file holds it could not be told: the pack registry could not be read"), "{:?}: {}", absence, why);
        }

        drop(_failing);
        remove_dir_all(&temp).ok();
    }

    #[test]
    fn a_healthy_loose_object_reads_back() {
        // The companion to the corruption test: a well-formed loose object round-trips through
        // the now-verifying read path unchanged.
        let temp = std::env::temp_dir().join(format!("forklift-loose-ok-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);

        let content = vec![5u8; 4000];
        let hash = blake3::hash(&content).to_hex().to_string();

        let compressed = zstd::encode_all(content.as_slice(), 0).unwrap();
        write_object_to_file(&DurablePath::loose_object(&hash).unwrap(), compressed).unwrap();

        assert_eq!(retrieve_object_by_hash(&hash).unwrap(), content);

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn hash_from_object_path_round_trips_with_get_path_for_object() {
        // The inverse `hash_from_object_path` exists to recover: a taint records final paths, and
        // the heal needs the hash a loose object's own path claims in order to verify it — a wrong
        // answer here (a hash that does not actually match the path, or a path that should decode
        // but returns `None`) would either skip a verification that should have run or wrongly
        // reject a genuine object path.
        for hash in ["a".repeat(64), "0123456789abcdef".repeat(4), "f".repeat(65), "1".repeat(3)] {
            let (folder, file_name) = get_path_for_object(&hash).unwrap();
            let mut final_path = PathBuf::from(&folder);
            final_path.push(&file_name);

            assert_eq!(
                hash_from_object_path(&final_path),
                Some(hash.clone()),
                "must recover the exact hash \"{hash}\" that produced this path"
            );
        }
    }

    /// A respelled entry resolves to the path builder's spelling exactly when that spelling opens
    /// it: on a case-insensitive file system it does, on a case-sensitive one it does not, and
    /// there even a real lowercase entry beside it is a different file, not this one.
    ///
    /// Revert: the identity comparison answers `Some` without checking → red on a case-sensitive
    /// volume (Linux CI). Revert: a respelled entry answers `None` → red on a case-insensitive one
    /// (macOS, Windows).
    #[test]
    fn a_respelled_loose_entry_resolves_only_where_the_lowercase_path_opens_it() {
        let temp =
            std::env::temp_dir().join(format!("forklift-respelled-entry-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(temp.join("ab")).unwrap();
        std::fs::write(temp.join("ab").join("cdef"), b"object").unwrap();

        let lower = Some(("ab".to_string(), "cdef".to_string()));
        assert_eq!(
            canonical_loose_entry(&temp.join("ab"), "cdef"),
            lower,
            "lowercase is its own spelling"
        );

        rename(temp.join("ab"), temp.join("AB")).unwrap();
        rename(temp.join("AB").join("cdef"), temp.join("AB").join("CdEf")).unwrap();
        let folds = temp.join("ab").join("cdef").exists();

        let resolved = canonical_loose_entry(&temp.join("AB"), "CdEf");
        assert_eq!(resolved, if folds { lower.clone() } else { None }, "folds: {}", folds);

        if !folds {
            std::fs::create_dir_all(temp.join("ab")).unwrap();
            std::fs::write(temp.join("ab").join("cdef"), b"another file").unwrap();
            assert_eq!(
                canonical_loose_entry(&temp.join("AB"), "CdEf"),
                None,
                "a lowercase entry beside it is not this entry"
            );
        }

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn hash_from_object_path_rejects_a_shape_get_path_for_object_never_produces() {
        // Any path that does not have the fan-out shape (a 2-hex-char folder, then the rest of
        // the hash) must decode to `None`, not silently produce a garbage hash that could then
        // coincidentally (or maliciously) match a real item's recorded hash — this is exactly the
        // signal `heal_utils::restage_object` uses to skip hash verification for a non-loose-object
        // recorded path (a pack file, an inventory shard), so a false `Some` there would wrongly
        // demand a hash match from content that was never hash-addressed in the first place.
        let cases: Vec<PathBuf> = vec![
            PathBuf::from("/some/warehouse/.forklift/objects/ab/cdef"), // well-formed control case, see below
            PathBuf::from("/some/warehouse/.forklift/objects/a/bcdef"), // 1-char folder, not 2
            PathBuf::from("/some/warehouse/.forklift/objects/abc/def"), // 3-char folder, not 2
            PathBuf::from("/some/warehouse/.forklift/objects/zz/cdef"), // non-hex folder
            PathBuf::from("/some/warehouse/.forklift/objects/ab/cdeg"), // non-hex filename
            PathBuf::from("/some/warehouse/.forklift/objects/AB/cdef"), // uppercase folder
            PathBuf::from("/some/warehouse/.forklift/objects/ab/cDef"), // uppercase filename
            PathBuf::from("no-parent-at-all"),
            PathBuf::from("/"),
        ];

        // The control case (a genuinely well-formed path) must still decode correctly — proves
        // the other cases are rejected for their specific shape defect, not by some overly broad
        // check that rejects everything.
        assert_eq!(hash_from_object_path(&cases[0]), Some("abcdef".to_string()));

        for path in &cases[1..] {
            assert_eq!(
                hash_from_object_path(path),
                None,
                "must reject {path:?} instead of returning a garbage hash"
            );
        }
    }

    #[test]
    fn fsync_setting_is_on_unless_explicitly_disabled() {
        // Durability is the default: absent, blank, or any unrecognised value keeps fsync on.
        assert!(parse_fsync_setting(None), "absent means durable");
        assert!(parse_fsync_setting(Some("1")), "1 means durable");
        assert!(parse_fsync_setting(Some("on")), "on means durable");
        assert!(parse_fsync_setting(Some("yes")), "yes means durable");
        assert!(parse_fsync_setting(Some("anything")), "an unknown value stays durable");

        // Only the explicit off tokens (case/space-insensitive) disable it.
        for off in ["0", "off", "false", "no", " OFF ", "False"] {
            assert!(!parse_fsync_setting(Some(off)), "{off:?} must disable fsync");
        }
    }

    /// This crate's unit tests skip syncs unless one holds `real_syncs`, and the guard turns
    /// them on for every thread, including one the code under test spawns, until the last guard
    /// is dropped. The first check runs only where this test has its process to itself, as under
    /// nextest: under `cargo test` another test may hold a guard, or take and drop one, at any
    /// moment.
    #[test]
    fn syncs_run_only_while_a_real_syncs_guard_lives() {
        if std::env::var("NEXTEST_EXECUTION_MODE").as_deref() == Ok("process-per-test") {
            assert!(!fsync_enabled(), "with no guard alive, a unit test skips its syncs");
        }

        let outer = real_syncs();
        assert!(fsync_enabled(), "a guard turns syncs on");
        assert!(
            std::thread::spawn(fsync_enabled).join().unwrap(),
            "on a thread the test spawns too"
        );
        drop(real_syncs());
        assert!(fsync_enabled(), "dropping a nested guard leaves the outer one's syncs on");
        drop(outer);
    }

    /// A sync fault rig holds real syncs while it is armed, so a test that arms one cannot pass
    /// with the sync it injects into skipped.
    #[test]
    fn an_armed_sync_fault_rig_runs_real_syncs() {
        let rig = SyncDirFaultGuard::recording();
        assert!(fsync_enabled(), "SyncDirFaultGuard turns syncs on while armed");
        drop(rig);

        let rig = DirSyncFaultGuard::recording();
        assert!(fsync_enabled(), "DirSyncFaultGuard turns syncs on while armed");
        drop(rig);
    }

    #[test]
    fn sync_dir_succeeds_on_a_real_directory() {
        // The durable-rename helper must accept an existing directory (its no-op-on-Windows path
        // returns Ok too, so this holds on every target).
        let temp = std::env::temp_dir().join(format!("forklift-syncdir-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        std::fs::write(temp.join("entry"), b"x").unwrap();

        assert!(sync_dir(&temp).is_ok(), "fsync of an existing directory should succeed");

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn sync_dir_fault_guard_recording_mode_observes_without_failing() {
        // Pins `SyncDirFaultGuard`'s own "recording" mode (mirrors `DirSyncFaultGuard`'s and
        // `taint_utils::TaintFaultGuard`'s equivalents): the sync still succeeds, and the
        // attempted path is still observable.
        let temp = std::env::temp_dir()
            .join(format!("forklift-syncdir-fault-recording-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let _guard = SyncDirFaultGuard::recording();
        assert!(
            sync_dir(&temp).is_ok(),
            "a successful sync must still succeed while only recording"
        );
        assert_eq!(
            sync_dir_attempts(),
            vec![temp.clone()],
            "the attempted path must still be observed"
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn an_interrupted_write_never_becomes_a_readable_object() {
        // The durability contract's other half: objects are addressed by their hash and the
        // atomic write stages through a `hash.tmp…` sibling, so a crash *between* the temp write
        // and the rename leaves only that temp file — never a truncated file at the object's real
        // path. A reader keys on the hash, so that debris must be invisible: the object does not
        // exist, and a genuine object at the same address still reads back cleanly alongside it.
        let temp =
            std::env::temp_dir().join(format!("forklift-interrupted-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);

        let content = vec![7u8; 4000];
        let hash = blake3::hash(&content).to_hex().to_string();
        let (folder, file_name) = get_path_for_object(&hash).unwrap();
        create_folder_if_not_exists(Path::new(&folder)).unwrap();

        // Simulate a crashed write: only the temporary file exists, the real object never landed.
        let debris = Path::new(&folder).join(format!("{}.tmp~99999-0", file_name));
        std::fs::write(&debris, b"half-written, never renamed").unwrap();

        assert!(!does_object_exist(&hash).unwrap(), "temp debris must not read as an object");
        assert!(
            retrieve_object_by_hash(&hash).is_err(),
            "a never-renamed object must not be readable"
        );

        // Now the real object lands; the leftover temp must not have disturbed it.
        let compressed = zstd::encode_all(content.as_slice(), 0).unwrap();
        write_object_to_file(&DurablePath::loose_object(&hash).unwrap(), compressed).unwrap();
        assert_eq!(retrieve_object_by_hash(&hash).unwrap(), content);

        remove_dir_all(&temp).ok();
    }

    /// A scratch file under a temporary folder that is no warehouse's, as the write entries take
    /// it: through the escape, since no warehouse records it.
    fn scratch_file(path: &Path) -> DurablePath {
        DurablePath::outside_warehouse(path.to_path_buf())
    }

    #[test]
    fn atomic_write_lands_the_content_and_leaves_no_temp_file() {
        // The rewritten (now fsyncing) atomic write must still publish exactly the target file with
        // the intended bytes and consume its temporary — a crash-window regression guard.
        let temp = std::env::temp_dir().join(format!("forklift-atomic-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let target = temp.join("nested").join("value");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        write_file_atomically(&scratch_file(&target), b"durable bytes").unwrap();

        assert_eq!(std::fs::read(&target).unwrap(), b"durable bytes");
        // Overwrite in place — the old content must be fully replaced, still atomically.
        write_file_atomically(&scratch_file(&target), b"second").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"second");

        // No `.tmp*` sibling is left behind once the rename has consumed it.
        let leftovers: Vec<_> = std::fs::read_dir(target.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "no temporary file should survive a successful write");

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn a_failed_atomic_write_leaves_no_temp_file() {
        // A write that fails after its temp exists removes the temp: a partial temp left by a
        // write the disk filled up under keeps the disk full for the retry.
        // Revert: hand the temp off before the write instead of after the rename → each case
        // leaves its `.tmp~` file → red.
        // The staged case calls the session's staging step with a list of its own: a real session
        // is process-global and would stage other tests' writes, which run on other threads. The
        // other cases need no session open, so they take the lock the one test here that opens a
        // session holds.
        let _serial = lock_taint_activation();
        let temp =
            std::env::temp_dir().join(format!("forklift-atomic-failed-{}", std::process::id()));
        let _ = remove_dir_all(&temp);

        enum Step {
            Write,
            StagedWrite,
            Rename,
        }
        for (name, step) in
            [("write", Step::Write), ("staged write", Step::StagedWrite), ("rename", Step::Rename)]
        {
            let folder = temp.join(name);
            std::fs::create_dir_all(&folder).unwrap();
            let target = folder.join("value");

            let error = match step {
                Step::Write => {
                    let _fault = TempWriteFaultGuard::failing();
                    write_file_atomically(&scratch_file(&target), b"bytes the disk has no room for")
                }
                Step::StagedWrite => {
                    let mut pending = Vec::new();
                    let staged = {
                        let _fault = TempWriteFaultGuard::failing();
                        let temp = UnpublishedTemp::new(temp_path_for(&target).unwrap());
                        stage_write(&mut pending, temp, &target, b"bytes the disk has no room for")
                    };
                    assert!(
                        pending.is_empty(),
                        "a failed staged write joins no list: {:?}",
                        pending
                    );
                    staged
                }
                Step::Rename => {
                    // A folder with something in it at the final name refuses the rename on every
                    // platform.
                    std::fs::create_dir(&target).unwrap();
                    std::fs::write(target.join("inside"), b"x").unwrap();
                    write_file_atomically(&scratch_file(&target), b"bytes with nowhere to go")
                }
            }
            .expect_err("the write fails");

            match step {
                Step::Write | Step::StagedWrite => assert!(
                    error.contains("No space left on device (injected)"),
                    "{}: got {}",
                    name,
                    error
                ),
                Step::Rename => assert!(
                    error.contains("Error while moving file into place"),
                    "{}: got {}",
                    name,
                    error
                ),
            }
            let left: Vec<_> = std::fs::read_dir(&folder)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            let expected: Vec<std::ffi::OsString> = match step {
                Step::Rename => vec!["value".into()],
                _ => Vec::new(),
            };
            assert_eq!(left, expected, "{}: the failed write leaves no temp", name);
        }

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn a_cached_object_is_shared_by_arc_not_recopied() {
        // P1: the whole point of the shared read is that a hit hands back the *same* allocation.
        let temp = std::env::temp_dir().join(format!("forklift-arc-share-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);

        let content = vec![9u8; 4000];
        let hash = blake3::hash(&content).to_hex().to_string();
        let compressed = zstd::encode_all(content.as_slice(), 0).unwrap();
        write_object_to_file(&DurablePath::loose_object(&hash).unwrap(), compressed).unwrap();

        // First read caches the bytes; the second is a hit that must return the same `Arc`
        // (a pointer clone), not a fresh copy.
        let first = retrieve_object_by_hash_shared(&hash).unwrap();
        let second = retrieve_object_by_hash_shared(&hash).unwrap();
        assert_eq!(*first, content);
        assert!(
            std::sync::Arc::ptr_eq(&first, &second),
            "a cache hit must share the one cached allocation, not copy it"
        );

        // The owned-bytes wrapper still yields correct, independent bytes (copied off the lock).
        assert_eq!(retrieve_object_by_hash(&hash).unwrap(), content);

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn concurrent_readers_of_one_object_all_get_correct_bytes() {
        // P1: the pointer-sized critical section must stay correct under contention — many
        // threads hammering the same cached object all see the exact bytes, never a torn read.
        let temp = std::env::temp_dir().join(format!("forklift-arc-conc-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);

        let content = vec![0xABu8; 8000];
        let hash = blake3::hash(&content).to_hex().to_string();
        let compressed = zstd::encode_all(content.as_slice(), 0).unwrap();
        write_object_to_file(&DurablePath::loose_object(&hash).unwrap(), compressed).unwrap();

        let temp_ref: &Path = &temp;
        let hash_ref: &str = &hash;
        let content_ref: &Vec<u8> = &content;
        std::thread::scope(|scope| {
            for _ in 0..16 {
                scope.spawn(move || {
                    // Storage-root scopes are thread-local, so each worker re-enters it (the read
                    // cache is keyed by the resolved object root).
                    let _s = StorageRootScope::enter(temp_ref);
                    for _ in 0..200 {
                        let bytes = retrieve_object_by_hash_shared(hash_ref).unwrap();
                        assert_eq!(*bytes, *content_ref);
                    }
                });
            }
        });

        remove_dir_all(&temp).ok();
    }

    /// Inside [`FreshReads`] every cache key differs, so neither a cached object nor a parsed tree
    /// stands in for a deleted one. What was cached outside is untouched after it, and forgetting
    /// the warehouse inside it forgets that too.
    ///
    /// Revert: `read_cache_key` ignores the guard → the deleted tree reads inside it → red. The
    /// forgetting uses the guard's own prefix → the tree still reads after it → red.
    #[test]
    fn fresh_reads_see_only_what_the_store_holds() {
        use crate::util::{object_utils, pack_utils};

        let root =
            std::env::temp_dir().join(format!("forklift-fresh-reads-{}", std::process::id()));
        let _ = remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let _scope = StorageRootScope::enter(&root);
        let tree = object_utils::empty_tree_hash().unwrap();
        object_utils::load_tree_shared(&tree).unwrap();
        remove_file(get_path_for_object_file(&tree).unwrap()).unwrap();
        let outside = read_cache_key(&tree);

        {
            let _fresh = FreshReads::enter();
            assert_ne!(read_cache_key(&tree), outside, "every cache is keyed apart");
            assert!(object_utils::load_tree_shared(&tree).is_err());
            assert!(retrieve_object_by_hash_shared(&tree).is_err());
        }
        object_utils::load_tree_shared(&tree).expect("the guard leaves what was cached outside it");

        {
            let _fresh = FreshReads::enter();
            pack_utils::forget_warehouse();
        }
        assert!(object_utils::load_tree_shared(&tree).is_err(), "the warehouse was forgotten");

        remove_dir_all(&root).ok();
    }

    #[test]
    fn a_cached_object_is_not_served_across_a_scope_switch() {
        // The multi-warehouse guard: an `Arc` cached for warehouse A must never be handed to
        // warehouse B. The cache key carries the object root, so B (which does not hold the
        // object) fails the read rather than being served A's bytes — a held `Arc` cannot leak
        // across a scope switch.
        let temp_a = std::env::temp_dir().join(format!("forklift-scope-a-{}", std::process::id()));
        let temp_b = std::env::temp_dir().join(format!("forklift-scope-b-{}", std::process::id()));
        let _ = remove_dir_all(&temp_a);
        let _ = remove_dir_all(&temp_b);
        std::fs::create_dir_all(&temp_a).unwrap();
        std::fs::create_dir_all(&temp_b).unwrap();

        let content = vec![0x5Au8; 4000];
        let hash = blake3::hash(&content).to_hex().to_string();

        {
            let _a = StorageRootScope::enter(&temp_a);
            let compressed = zstd::encode_all(content.as_slice(), 0).unwrap();
            write_object_to_file(&DurablePath::loose_object(&hash).unwrap(), compressed).unwrap();
            // Cache it under A.
            assert_eq!(retrieve_object_by_hash(&hash).unwrap(), content);
        }

        {
            let _b = StorageRootScope::enter(&temp_b);
            assert!(
                retrieve_object_by_hash_shared(&hash).is_err(),
                "warehouse B must not be served warehouse A's cached object"
            );
        }

        remove_dir_all(&temp_a).ok();
        remove_dir_all(&temp_b).ok();
    }

    // `WriteBatch` tests (modeled on `tests/bulk_store_session.rs`'s coverage of the same
    // durability barrier). Unlike `BulkStoreSession`, `WriteBatch` is not a process-global
    // registry — each instance is its own, independently owned batch — so these are ordinary
    // unit tests here rather than needing their own integration-test binary: nothing about one
    // test's `WriteBatch` can intercept another's write.

    #[test]
    fn write_batch_finish_is_idempotent() {
        // `finish` takes `&self` (unlike `BulkStoreSession::finish`, which consumes `self`) so it
        // can be shared via `Arc` across parallel workers — its doc comment promises a second
        // call is a harmless no-op, since the first `finish` already took every staged write out
        // of `pending`. This is also what makes `Drop` safe to run unconditionally afterwards.
        let temp = std::env::temp_dir()
            .join(format!("forklift-writebatch-idempotent-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let target = temp.join("staged-object");
        let batch = WriteBatch::new();
        batch.stage(&scratch_file(&target), b"batch content").unwrap();

        batch.finish().unwrap();
        assert!(target.exists(), "the first finish must publish the staged write");
        assert_eq!(std::fs::read(&target).unwrap(), b"batch content");

        // A second `finish` on the same batch must succeed and change nothing further.
        batch.finish().unwrap();
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"batch content",
            "a second finish must not disturb the already-published content"
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn write_batch_dropped_without_finish_removes_every_staged_temp_and_publishes_nothing() {
        // Abort semantics, exactly like `BulkStoreSession`: a batch dropped without `finish` must
        // remove its staged temp files and must never let the final name come into existence.
        let temp =
            std::env::temp_dir().join(format!("forklift-writebatch-abort-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let target_a = temp.join("never-published-a");
        let target_b = temp.join("never-published-b");
        {
            let batch = WriteBatch::new();
            batch.stage(&scratch_file(&target_a), b"should vanish a").unwrap();
            batch.stage(&scratch_file(&target_b), b"should vanish b").unwrap();
            assert!(!target_a.exists() && !target_b.exists());
            // `batch` drops here without `finish` being called.
        }

        assert!(
            !target_a.exists() && !target_b.exists(),
            "a dropped batch must never publish its staged writes"
        );

        let leftovers: Vec<_> = std::fs::read_dir(&temp).unwrap().filter_map(|e| e.ok()).collect();
        assert!(
            leftovers.is_empty(),
            "a dropped batch must remove every staged temp, found {:?}",
            leftovers.iter().map(|e| e.file_name()).collect::<Vec<_>>()
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn write_batch_concurrent_stage_of_the_same_final_path_ends_with_the_file_intact_and_no_leftover_temps()
     {
        // The duplicate-hash race `stage`'s doc comment allows for: several parallel tree-build
        // workers can legitimately build the *same* content-addressed object (e.g. two identical
        // empty-looking directories) and all stage a write to the same final path before any of
        // them is renamed. `finish` must still end with the final file present and correct, and
        // — since every staged temp is individually consumed by its own rename, even when several
        // renames target the same destination — with none of the (many) temp files left behind.
        let temp = std::env::temp_dir()
            .join(format!("forklift-writebatch-duprace-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let target = temp.join("duplicate-object");
        let content: &[u8] = b"identical content every racer writes";
        let batch = WriteBatch::new();

        let durable = scratch_file(&target);
        let target_ref: &DurablePath = &durable;
        let batch_ref: &WriteBatch = &batch;
        std::thread::scope(|scope| {
            for _ in 0..200 {
                scope.spawn(move || {
                    batch_ref.stage(target_ref, content).unwrap();
                });
            }
        });

        // Every racer staged into the same target, and none may have been visible yet.
        assert!(!target.exists(), "nothing may be visible before finish");

        batch.finish().unwrap();

        assert!(target.exists(), "finish must publish the contested target");
        assert_eq!(std::fs::read(&target).unwrap(), content);

        let leftovers: Vec<_> = std::fs::read_dir(&temp)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path() != target)
            .collect();
        assert!(
            leftovers.is_empty(),
            "every staged temp (200 racers) must be consumed by its own rename, found {:?}",
            leftovers.iter().map(|e| e.file_name()).collect::<Vec<_>>()
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn reserve_final_path_wins_exactly_once_then_loses_forever() {
        // The dedupe primitive `LooseObject::store_deferred` needs: the first caller to reserve
        // a given final path gets `true` (it owns
        // staging that path); every later call for the same path — even after the winner has
        // gone on to actually stage it — gets `false`.
        let batch = WriteBatch::new();
        let target = DurablePath::loose_object("abcdef").unwrap();

        assert!(batch.reserve_final_path(&target), "the first reservation must win");
        assert!(
            !batch.reserve_final_path(&target),
            "a second reservation for the same path must lose"
        );
        assert!(!batch.reserve_final_path(&target), "losing is permanent, not just once");

        // An unrelated path is entirely unaffected.
        let other = DurablePath::loose_object("ab0000").unwrap();
        assert!(
            batch.reserve_final_path(&other),
            "a different path must still win its own reservation"
        );
    }

    #[test]
    fn reserve_final_path_is_race_free_under_concurrent_callers() {
        // The atomicity claim: many threads racing to reserve the *same* path must produce
        // exactly one winner, never zero and never more than one — a separate check-then-insert
        // (rather than one lock covering both) could let two racers both observe "not reserved
        // yet" and both proceed to stage (and compress) redundant work.
        let batch = WriteBatch::new();
        let target = DurablePath::loose_object("cdef01").unwrap();
        let target_ref: &DurablePath = &target;
        let batch_ref: &WriteBatch = &batch;

        let wins: Vec<bool> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..200)
                .map(|_| scope.spawn(move || batch_ref.reserve_final_path(target_ref)))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        assert_eq!(
            wins.iter().filter(|w| **w).count(),
            1,
            "exactly one of 200 concurrent reservations for the same path must win"
        );
    }

    #[test]
    fn a_staged_write_also_counts_as_reserved() {
        // `stage` populate the same reservation set `reserve_final_path`
        // checks — a caller that stages a path directly (not through `reserve_final_path` first)
        // still blocks a later reservation attempt for that same path.
        let temp = std::env::temp_dir()
            .join(format!("forklift-writebatch-reserve-stage-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let target = temp.join("object");
        let batch = WriteBatch::new();
        batch.stage(&scratch_file(&target), b"content").unwrap();

        assert!(
            !batch.reserve_final_path(&scratch_file(&target)),
            "a path already staged directly must read as already reserved"
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn finish_clears_the_reservation_set_so_a_reused_batch_starts_fresh() {
        // `finish` drains `pending` and `final_paths` together (same doc comment) — a `WriteBatch`
        // reused for a second round after a successful `finish` must not have the first round's
        // reservations linger and block the second round's otherwise-unrelated write to the same
        // path (e.g. a rewrite of the same file in a later, independent batch).
        let temp = std::env::temp_dir()
            .join(format!("forklift-writebatch-reserve-reuse-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let target = temp.join("object");
        let batch = WriteBatch::new();

        batch.stage(&scratch_file(&target), b"round one").unwrap();
        batch.finish().unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"round one");

        // A fresh reservation for the same path in the *same* batch instance, after `finish`,
        // must win again — the first round is over and published.
        assert!(
            batch.reserve_final_path(&scratch_file(&target)),
            "a path must be reservable again after the batch that staged it has finished"
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn finish_refuses_a_batch_with_a_leaked_reservation_and_discards_its_staged_temps() {
        // The reservation set is a promise list: a path reserved but never staged means some
        // producer failed between winning the reservation and staging, while every other
        // producer for that path already stood down. Publishing the rest anyway would let a
        // downstream caller durably name a blob that was never written — `finish` must refuse
        // the whole batch instead, and (like every failed finish) discard what was staged.
        let temp =
            std::env::temp_dir().join(format!("forklift-writebatch-leak-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let leaked = temp.join("promised-but-never-staged");
        let staged = temp.join("staged-fine");
        let batch = WriteBatch::new();
        assert!(batch.reserve_final_path(&scratch_file(&leaked)));
        batch.stage(&scratch_file(&staged), b"complete content").unwrap();

        let error = batch.finish().unwrap_err();
        assert!(
            error.contains("promised-but-never-staged"),
            "the error must name the leaked path, got: {}",
            error
        );

        // The leak is caught before the barrier: nothing was renamed, and the staged temp is
        // gone — the batch is discarded wholesale, not held for selective publishing.
        assert!(!staged.exists(), "a leaked reservation must keep the whole batch unpublished");
        let leftovers: Vec<_> = std::fs::read_dir(&temp).unwrap().filter_map(|e| e.ok()).collect();
        assert!(
            leftovers.is_empty(),
            "a failed finish must remove every staged temp, found {:?}",
            leftovers.iter().map(|e| e.file_name()).collect::<Vec<_>>()
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn finish_names_exactly_the_leaked_paths_in_sorted_order() {
        // The error message is the diagnostic half of the leak contract: it must name precisely
        // the reserved-but-never-staged paths (a caller invalidates decisions depending on them
        // before re-staging), in sorted order so the report is deterministic, and never a path
        // that was actually staged.
        //
        // Eight leaked paths, not two: the leak set is a `HashSet`, so its iteration order is
        // randomized per process — with only two entries, an implementation that forgot to sort
        // would still produce a message in the "right" order about half the time. Enough entries
        // make that false pass negligible: about 1 in 8! (~1/40320) even under a uniform-random
        // order, and `HashSet` iteration order is not adversarial.
        let temp = std::env::temp_dir()
            .join(format!("forklift-writebatch-leak-detail-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let names = ["zzz", "yyy", "xxx", "www", "vvv", "uuu", "ttt", "sss"];
        let leaked: Vec<_> = names.iter().map(|n| temp.join(format!("{}-leaked", n))).collect();
        let staged = temp.join("mmm-staged");

        let batch = WriteBatch::new();
        for path in &leaked {
            assert!(batch.reserve_final_path(&scratch_file(path)));
        }
        batch.stage(&scratch_file(&staged), b"content").unwrap();

        let error = batch.finish().unwrap_err();

        let mut expected_order: Vec<String> =
            leaked.iter().map(|p| p.to_string_lossy().to_string()).collect();
        expected_order.sort();
        let positions: Vec<usize> = expected_order
            .iter()
            .map(|p| {
                error.find(p.as_str()).unwrap_or_else(|| {
                    panic!("the error must name every leaked path, missing {}: {}", p, error)
                })
            })
            .collect();
        assert!(
            positions.windows(2).all(|w| w[0] < w[1]),
            "leaked paths must appear in the message in sorted order, got: {}",
            error
        );

        assert!(
            !error.contains("mmm-staged"),
            "a path that was actually staged must not be reported as missing"
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn a_leaked_reservation_fails_finish_even_when_nothing_was_staged() {
        // The empty-`pending` early return must not outrank the leak check: a batch whose only
        // producer failed before staging anything still made a promise it cannot keep.
        let batch = WriteBatch::new();
        assert!(batch.reserve_final_path(&DurablePath::loose_object("abcdef").unwrap()));

        assert!(
            batch.finish().is_err(),
            "a reservation with nothing staged at all must still refuse to finish"
        );

        // The failure drained the reservation set with everything else, so the batch is clean
        // for a full retry: a second finish (with nothing re-staged) is an ordinary empty Ok.
        batch.finish().unwrap();
    }

    #[test]
    fn a_failed_finish_leaves_the_batch_ready_for_a_full_restage_retry() {
        // Recovery under the one contract there is: after any failed finish nothing staged
        // survives, so a retry re-stages *everything* from source — which requires the failure
        // to have drained the reservation set too, or the retry's own `reserve_final_path`
        // would read the dead round's reservations as "already handled" and stand down again.
        let temp =
            std::env::temp_dir().join(format!("forklift-writebatch-retry-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let flaky = temp.join("failed-first-round");
        let steady = temp.join("staged-both-rounds");
        let batch = WriteBatch::new();
        assert!(batch.reserve_final_path(&scratch_file(&flaky)));
        batch.stage(&scratch_file(&steady), b"round one").unwrap();
        batch.finish().unwrap_err();

        assert!(
            batch.reserve_final_path(&scratch_file(&flaky)),
            "a retry must be able to win the reservation the failed round left behind"
        );
        batch.stage(&scratch_file(&flaky), b"second round, staged this time").unwrap();
        batch.stage(&scratch_file(&steady), b"round two").unwrap();
        batch.finish().unwrap();

        assert_eq!(std::fs::read(&flaky).unwrap(), b"second round, staged this time");
        assert_eq!(std::fs::read(&steady).unwrap(), b"round two");

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn a_rename_failure_partway_discards_the_batch_but_earlier_renames_stay_visible() {
        // The honest half of the failure contract: the rename loop stops at the first failure,
        // so an entry renamed *before* it is already visible — a failed finish means "treat the
        // whole batch as unpublished," not "nothing became visible." What it does promise: every
        // remaining temp is removed, nothing staged survives to be published later, and (see
        // `run_write_barrier`'s fix for the data-loss window this closes) the directory of every
        // entry renamed before the failure is best-effort fsynced before this call returns —
        // not just visible, but no less durable than the same crash point would leave it.
        let temp = std::env::temp_dir()
            .join(format!("forklift-writebatch-partway-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let first = temp.join("renamed-before-the-failure");
        let blocked = temp.join("rename-target-blocked");
        let batch = WriteBatch::new();
        batch.stage(&scratch_file(&first), b"landed").unwrap();
        batch.stage(&scratch_file(&blocked), b"never lands").unwrap();

        // Sabotage the second rename: a non-empty directory at its final path makes the rename
        // fail on every platform, after the first entry's rename already succeeded.
        std::fs::create_dir_all(blocked.join("occupant")).unwrap();

        let error = batch.finish().unwrap_err();
        assert!(
            error.contains("rename-target-blocked"),
            "the error must name the failing rename, got: {}",
            error
        );

        assert_eq!(
            std::fs::read(&first).unwrap(),
            b"landed",
            "an entry renamed before the failure stays visible — the set is not atomic"
        );
        assert!(blocked.is_dir(), "the blocked entry must not have been published");

        // Every temp is gone: the visible-first entry's was consumed by its rename, the blocked
        // entry's was removed by the failure path.
        let temps: Vec<_> = std::fs::read_dir(&temp)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(
            temps.is_empty(),
            "a failed finish must remove every remaining temp, found {:?}",
            temps.iter().map(|e| e.file_name()).collect::<Vec<_>>()
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn write_batch_finish_syncs_every_touched_directory_across_a_multi_directory_batch() {
        // `run_write_barrier`'s directory-sync step (`sync_touched_directories`) fsyncs every
        // *distinct* touched parent, not just the first — exercised here transitively: staging
        // writes into three separate directories and confirming `finish` still publishes every
        // one of them (not just the ones sharing a directory with the last-written file, which is
        // the case a bug that only synced one directory would miss). Content/visibility alone
        // cannot tell a real fsync from a bug that dropped it (plain `rename` produces the same
        // file state either way), so on Unix (where `fsync_dir_data` exists — see its own doc
        // comment) this also asserts against its attempt log and `DIR_SYNC_COUNT` that every
        // directory was actually handed to the kernel, not just renamed into.
        let temp = std::env::temp_dir()
            .join(format!("forklift-writebatch-multidir-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let dirs: Vec<_> = ["alpha", "beta", "gamma"].iter().map(|name| temp.join(name)).collect();
        for dir in &dirs {
            std::fs::create_dir_all(dir).unwrap();
        }

        let batch = WriteBatch::new();
        let targets: Vec<_> = dirs
            .iter()
            .enumerate()
            .map(|(i, dir)| {
                let target = dir.join("object");
                let content = format!("content for directory {}", i);
                batch.stage(&scratch_file(&target), content.as_bytes()).unwrap();
                (target, content)
            })
            .collect();

        for (target, _) in &targets {
            assert!(!target.exists(), "nothing may be visible before finish");
        }

        #[cfg(unix)]
        let _guard = DirSyncFaultGuard::recording();
        #[cfg(unix)]
        let count_before = dir_sync_count();

        batch.finish().unwrap();

        for (target, content) in &targets {
            assert!(target.exists(), "finish must publish every directory's staged write");
            assert_eq!(std::fs::read_to_string(target).unwrap(), *content);
        }

        #[cfg(unix)]
        {
            let attempts = dir_sync_attempts();
            for dir in &dirs {
                assert!(
                    attempts.contains(dir),
                    "every touched directory must actually be fsynced, missing {:?} from attempts {:?}",
                    dir,
                    attempts
                );
            }
            assert!(
                dir_sync_count() >= count_before + dirs.len() as u64,
                "the directory-fsync counter must advance by at least one per distinct directory"
            );
        }

        remove_dir_all(&temp).ok();
    }

    // The rest of this module exercises `run_write_barrier`'s directory-sync steps directly
    // through `fsync_dir_data`'s test-only fault injection (`DirSyncFaultGuard`,
    // `dir_sync_attempts`, `dir_sync_count`) — see their doc comments. All Unix-only: that
    // injection point does not exist on non-Unix targets (`fsync_dir_data` doesn't either).
    // An armed `DirSyncFaultGuard` holds `real_syncs`, so every `fsync_dir_data` call below is
    // live rather than vacuously skipped; with `FORKLIFT_FSYNC` set to an off value, arming it
    // panics instead.

    #[test]
    #[cfg(unix)]
    fn a_rename_failure_syncs_the_directories_already_touched_before_returning() {
        // The headline fix this module exists to pin down: on a rename failure partway through
        // the barrier, every directory a rename has *already* landed in is fsynced before the
        // error returns (`run_write_barrier`'s early-sync block) — without it, an entry renamed
        // just before the failure would be visible but not durable, and a later retry would skip
        // restaging it via `does_object_exist` (see `finish`'s `# Returns`). Two directories, not
        // one: `landed` and `blocked` live in separate parents so `touched_parents` has the
        // multi-entry shape the early sync actually has to handle in practice — the proof that the
        // sync itself ran (rather than the file just happening to already be on disk) is the
        // attempt log below, not the directory layout.
        let temp = std::env::temp_dir()
            .join(format!("forklift-writebatch-earlysync-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let dir_a = temp.join("dir-a");
        let dir_b = temp.join("dir-b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let landed = dir_a.join("landed");
        let blocked = dir_b.join("blocked");

        let batch = WriteBatch::new();
        batch.stage(&scratch_file(&landed), b"landed").unwrap();
        batch.stage(&scratch_file(&blocked), b"never lands").unwrap();

        // Sabotage the second rename exactly like the existing partway test: a non-empty
        // directory already at the final path fails `rename` on every platform.
        std::fs::create_dir_all(blocked.join("occupant")).unwrap();

        let _guard = DirSyncFaultGuard::recording();

        let error = batch.finish().unwrap_err();
        assert!(
            error.contains("blocked"),
            "the error must name the failing rename, got: {}",
            error
        );

        // The attempt log is thread-local and per-guard, so — unlike `dir_sync_count`, a
        // process-global counter any concurrently running test could also advance — this proves
        // specifically that *this* test's `dir_a` was fsynced, not just that some fsync happened
        // somewhere in the process.
        let attempts = dir_sync_attempts();
        assert!(
            attempts.contains(&dir_a),
            "the directory of the entry already renamed before the failure must be fsynced \
            before finish returns, attempts: {:?}",
            attempts
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn write_batch_finish_still_syncs_every_directory_after_one_fails() {
        // `sync_touched_directories` must be best-effort across the whole set (its doc comment,
        // and the two call sites in `run_write_barrier`): a directory whose own fsync fails must
        // not stop the others from being attempted. Three directories with the middle one armed
        // to fail proves the loop does not stop at the first failure — a `?`-short-circuit would
        // leave the last directory never attempted at all.
        let temp = std::env::temp_dir()
            .join(format!("forklift-writebatch-besteffort-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let dirs: Vec<_> = ["alpha", "beta", "gamma"].iter().map(|name| temp.join(name)).collect();
        for dir in &dirs {
            std::fs::create_dir_all(dir).unwrap();
        }

        let batch = WriteBatch::new();
        let targets: Vec<_> = dirs.iter().map(|dir| dir.join("object")).collect();
        for target in &targets {
            batch.stage(&scratch_file(target), b"content").unwrap();
        }

        // Every rename below succeeds — only the middle directory's *fsync* is sabotaged, so this
        // exercises the barrier's trailing sync (step 4), not the rename loop.
        let _guard = DirSyncFaultGuard::failing("beta");

        let error = batch.finish().unwrap_err();
        assert!(
            error.contains("injected directory-sync failure"),
            "the error must surface the injected fsync failure, got: {}",
            error
        );

        let attempts = dir_sync_attempts();
        for dir in &dirs {
            assert!(
                attempts.contains(dir),
                "every touched directory must be attempted even after another one failed, \
                missing {:?} from attempts {:?}",
                dir,
                attempts
            );
        }

        // The renames themselves already succeeded (only the directory fsync was sabotaged), so
        // every entry is visible despite the failed `finish` — matching `finish`'s `# Returns`
        // for the trailing-sync-failure case.
        for target in &targets {
            assert!(
                target.exists(),
                "a trailing directory-sync failure must not un-rename anything"
            );
        }

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn a_rename_failure_leads_the_error_even_when_the_early_sync_also_fails() {
        // Precedence: when a rename fails *and* the resulting early directory-sync also fails,
        // the rename error must lead the combined message (with the sync error appended), never
        // the other way around — `run_write_barrier`'s format string bakes this in
        // (`rename_error` first, `sync_error` parenthetically after), and a caller matching on
        // error text must see the rename failure it actually needs to react to up front.
        let temp = std::env::temp_dir()
            .join(format!("forklift-writebatch-precedence-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();

        let dir_a = temp.join("dir-a");
        let dir_b = temp.join("dir-b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let landed = dir_a.join("landed");
        let blocked = dir_b.join("blocked");

        let batch = WriteBatch::new();
        batch.stage(&scratch_file(&landed), b"landed").unwrap();
        batch.stage(&scratch_file(&blocked), b"never lands").unwrap();
        std::fs::create_dir_all(blocked.join("occupant")).unwrap();

        // Arm the early sync itself to fail for the one directory it will actually attempt.
        let _guard = DirSyncFaultGuard::failing("dir-a");

        let error = batch.finish().unwrap_err();

        let rename_pos = error
            .find("Error while moving file into place")
            .unwrap_or_else(|| panic!("the rename error must be present, got: {}", error));
        let sync_pos = error
            .find("injected directory-sync failure")
            .unwrap_or_else(|| panic!("the appended sync error must be present, got: {}", error));
        assert!(
            rename_pos < sync_pos,
            "the rename error must lead the message, with the sync error appended after it, got: {}",
            error
        );
        assert_eq!(
            rename_pos, 0,
            "the rename error must be at the very start of the message, got: {}",
            error
        );

        remove_dir_all(&temp).ok();
    }

    // Durable-taint wiring tests: `sync_result_or_taint`/`sync_dir_or_taint`/`taint_after_sync_failure`/
    // `taint_recheck` at every fire site, plus the `does_object_exist` gate. Every test that needs
    // to observe activation (on OR deliberately off) shares `taint_utils::ACTIVATION_TEST_LOCK` —
    // the same lock `taint_utils`'s own tests use — via `lock_taint_activation` below, following
    // `taint_utils`'s own tests' pattern: `ACTIVATED` is process-global, so two tests toggling it
    // concurrently would race without a shared lock. A test whose paths never enter a `StorageRootScope` is
    // unaffected by activation regardless (see `record_taint`'s scope-tolerance doc comment) —
    // which is why every *other* test in this module, none of which touch this lock, stays safe
    // even if some other test elsewhere in this binary has already activated the process.

    fn lock_taint_activation() -> std::sync::MutexGuard<'static, ()> {
        taint_utils::ACTIVATION_TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A fresh, empty storage root for the folder-chain tests below.
    #[cfg(unix)]
    fn chain_test_root(name: &str) -> PathBuf {
        let temp =
            std::env::temp_dir().join(format!("forklift-chain-{}-{}", name, std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        temp
    }

    #[test]
    #[cfg(unix)]
    fn a_write_into_a_fresh_shard_syncs_every_folder_up_to_the_storage_root() {
        // The first object in a shard lands in a folder whose own entry in `objects/` nothing
        // else syncs; a power loss would drop the folder and the object with it.
        let temp = chain_test_root("barrier");
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let shard = forklift.join("objects").join("44");
        create_folder_if_not_exists(&shard).unwrap();

        let batch = WriteBatch::new();
        batch.stage(&DurablePath::loose_object("44441a2e45").unwrap(), b"object").unwrap();

        let _guard = DirSyncFaultGuard::recording();
        batch.finish().unwrap();

        let attempts = dir_sync_attempts();
        for folder in [shard.clone(), forklift.join("objects"), forklift.clone()] {
            assert_eq!(
                attempts.iter().filter(|attempt| **attempt == folder).count(),
                1,
                "{:?} must be synced exactly once, attempts {:?}",
                folder,
                attempts
            );
        }
        assert!(
            attempts.iter().all(|attempt| attempt.starts_with(&forklift)),
            "nothing above the storage root may be synced, attempts {:?}",
            attempts
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn sync_dir_walks_to_the_storage_root_past_a_folder_named_like_it() {
        // A pallet name may hold a `.forklift` component, so the walk is bounded by the root's
        // path, never by a folder name.
        let temp = chain_test_root("named");
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let folder = forklift.join("pallets").join("team").join(".forklift");
        std::fs::create_dir_all(&folder).unwrap();

        let _guard = SyncDirFaultGuard::recording();
        sync_dir(&folder).unwrap();

        assert_eq!(
            sync_dir_attempts(),
            vec![
                forklift.join("pallets").join("team"),
                forklift.join("pallets"),
                forklift.clone(),
                folder.clone(),
            ],
            "every folder up to the root, then the folder itself last"
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn sync_dir_outside_the_storage_root_syncs_only_the_folder() {
        let temp = chain_test_root("outside");
        let outside = temp.join("export").join("nested");
        std::fs::create_dir_all(&outside).unwrap();
        let _scope = StorageRootScope::enter(&temp.join("warehouse"));

        let _guard = SyncDirFaultGuard::recording();
        sync_dir(&outside).unwrap();

        assert_eq!(sync_dir_attempts(), vec![outside.clone()]);

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn sync_dir_of_the_storage_root_syncs_nothing_above_it() {
        let temp = chain_test_root("root");
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();
        std::fs::create_dir_all(&forklift).unwrap();

        let _guard = SyncDirFaultGuard::recording();
        sync_dir(&forklift).unwrap();

        assert_eq!(
            sync_dir_attempts(),
            vec![forklift.clone()],
            "the warehouse folder above is outside the root"
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn a_walk_bounded_by_its_own_root_reaches_it_whatever_the_storage_root_is() {
        // A clone's resume sweep spells its folders from the target it was given, which need
        // not match the CLI's relative storage root; it passes that root as the bound. Nothing
        // is created: each folder is recorded, then fails to open.
        let root = std::env::temp_dir()
            .join(format!("forklift-chain-own-{}", std::process::id()))
            .join(".forklift");
        let folder = root.join("objects").join("44");
        assert!(
            ancestors_to_storage_root(&folder).is_empty(),
            "this test needs the bound to come from the caller"
        );

        let _guard = SyncDirFaultGuard::recording();
        let _ = sync_dir_within(&folder, &root);

        assert_eq!(sync_dir_attempts(), vec![root.join("objects"), root.clone(), folder.clone()]);
    }

    #[test]
    #[cfg(unix)]
    fn sync_dir_still_syncs_the_folder_after_an_ancestor_fails() {
        let temp = chain_test_root("best-effort");
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();
        let folder = forklift.join("pallets").join("team");
        std::fs::create_dir_all(&folder).unwrap();

        let _guard = SyncDirFaultGuard::failing_exactly(&forklift.join("pallets"));
        let error = sync_dir(&folder).unwrap_err();

        assert!(error.contains("pallets"), "got: {}", error);
        assert_eq!(
            sync_dir_attempts().last(),
            Some(&folder),
            "the folder itself must still be attempted"
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn a_flushed_write_syncs_its_folders_up_to_the_storage_root() {
        let temp = chain_test_root("flushed");
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();
        let folder = forklift.join("inventory").join("inv_");
        std::fs::create_dir_all(&folder).unwrap();

        let _guard = DirSyncFaultGuard::recording();
        sync_folders_before_flushed_write(&BTreeSet::from([folder.clone()])).unwrap();

        let attempts: BTreeSet<PathBuf> = dir_sync_attempts().into_iter().collect();
        assert_eq!(
            attempts,
            BTreeSet::from([folder, forklift.join("inventory"), forklift.clone()])
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn a_heal_restage_syncs_its_folders_up_to_the_storage_root() {
        let temp = chain_test_root("heal");
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();
        let shard = forklift.join("objects").join("44");
        std::fs::create_dir_all(&shard).unwrap();

        let _guard = DirSyncFaultGuard::recording();
        crate::util::heal_utils::sync_restaged_parents(&BTreeSet::from([shard.clone()])).unwrap();

        let attempts: BTreeSet<PathBuf> = dir_sync_attempts().into_iter().collect();
        assert_eq!(attempts, BTreeSet::from([shard, forklift.join("objects"), forklift.clone()]));

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn a_failing_storage_root_still_leaves_the_taint_record() {
        // The root's own fsync fails for the barrier and for every later sync_dir alike. The taint
        // record's write must not be undone by the very failure it records.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        let temp = chain_test_root("root-taint");
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let shard = forklift.join("objects").join("44");
        create_folder_if_not_exists(&shard).unwrap();

        let batch = WriteBatch::new();
        batch.stage(&DurablePath::loose_object("44441a2e45").unwrap(), b"object").unwrap();

        let _barrier = DirSyncFaultGuard::failing_exactly(&forklift);
        let _single = SyncDirFaultGuard::failing_exactly(&forklift);
        batch.finish().unwrap_err();

        let state = taint_utils::read_taints(&forklift).unwrap();
        let expected: BTreeSet<PathBuf> =
            [PathBuf::from("objects/44/441a2e45")].into_iter().collect();
        assert_eq!(state.recorded, expected);

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn a_failed_ancestor_sync_taints_the_batchs_final_once_activated() {
        // `objects/` itself fails: the object is renamed into place but its shard folder's entry
        // is not durable, so the object must be recorded as tainted. Only the barrier's rig is
        // armed, so the taint record's own write is unaffected.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        let temp = chain_test_root("ancestor-taint");
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let shard = forklift.join("objects").join("44");
        create_folder_if_not_exists(&shard).unwrap();

        let batch = WriteBatch::new();
        batch.stage(&DurablePath::loose_object("44441a2e45").unwrap(), b"object").unwrap();

        let _guard = DirSyncFaultGuard::failing_exactly(&forklift.join("objects"));
        let error = batch.finish().unwrap_err();
        assert!(error.contains("objects"), "got: {}", error);

        let state = taint_utils::read_taints(&forklift).unwrap();
        let expected: BTreeSet<PathBuf> =
            [PathBuf::from("objects/44/441a2e45")].into_iter().collect();
        assert_eq!(state.recorded, expected);

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn write_batch_trailing_sync_failure_taints_the_batchs_final_paths_once_activated() {
        // Fire-site a(i): every rename in the batch ran, but the barrier's own trailing directory
        // sync then failed. Reverting the `sync_result_or_taint` wiring in `run_write_barrier`'s
        // trailing-sync step back to a bare `sync_touched_directories(...)?` call kills this test:
        // no taint file would exist to read back.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        let temp =
            std::env::temp_dir().join(format!("forklift-taint-trailing-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let alpha_path = DurablePath::loose_object("aaa1fa").unwrap();
        let beta_path = DurablePath::loose_object("bbbe7a").unwrap();
        let (alpha, beta) = (alpha_path.as_path(), beta_path.as_path());
        std::fs::create_dir_all(alpha.parent().unwrap()).unwrap();
        std::fs::create_dir_all(beta.parent().unwrap()).unwrap();

        let batch = WriteBatch::new();
        batch.stage(&alpha_path, b"alpha content").unwrap();
        batch.stage(&beta_path, b"beta content").unwrap();

        let _guard = DirSyncFaultGuard::failing("bb");
        let error = batch.finish().unwrap_err();
        assert!(error.contains("injected directory-sync failure"), "got: {}", error);

        // Both renames landed — only the trailing fsync failed — so both are visible but unproven.
        assert!(alpha.exists() && beta.exists());

        let state = taint_utils::read_taints(&forklift).unwrap();
        assert!(!state.torn, "a freshly recorded taint must not read as torn");
        let expected: BTreeSet<PathBuf> =
            [PathBuf::from("objects/aa/a1fa"), PathBuf::from("objects/bb/be7a")]
                .into_iter()
                .collect();
        assert_eq!(
            state.recorded, expected,
            "the taint must record exactly the batch's final paths, root-relative"
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn a_batched_trailing_sync_failure_is_healed_by_restaging_both_final_paths() {
        // The entry-heal, driven end to end from a real `WriteBatch` trailing-sync failure (the
        // batched fire-site class, distinct from `heal_utils`'s own tests which mostly drive the
        // immediate path and hand-planted taint files). Mutation: skip the restage in
        // `heal_utils::heal_if_tainted` (fsync the parent directories without rewriting the
        // dentries first) — this test still catches it via the inode check, since the taint would
        // still clear (the fsync itself succeeds) but neither file's dentry would actually change.
        //
        // Both entries are genuine loose objects (real hash, real zstd-compressed content) rather
        // than mnemonic non-hex filenames ("alpha-object"/"beta-object", this test's own shape
        // before this slice): `heal_if_tainted` now gates its restage on content-addressability
        // (I1/I2, `heal_utils`'s module doc comment) *before* attempting anything, so a taint over
        // a path whose declared shape is not a loose object's (`heal_utils::loose_object_hash`)
        // would escalate instead of healing — this test needs the common, content-addressed case
        // that must still heal inline.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        let temp =
            std::env::temp_dir().join(format!("forklift-heal-batched-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let alpha_content = b"a genuine loose alpha object for the batched restage-heal test";
        let beta_content = b"a genuine loose beta object for the batched restage-heal test";
        let alpha_hash = blake3::hash(alpha_content).to_hex().to_string();
        let beta_hash = blake3::hash(beta_content).to_hex().to_string();
        let alpha_compressed = zstd::encode_all(&alpha_content[..], 0).unwrap();
        let beta_compressed = zstd::encode_all(&beta_content[..], 0).unwrap();

        let alpha_path = DurablePath::loose_object(&alpha_hash).unwrap();
        let beta_path = DurablePath::loose_object(&beta_hash).unwrap();
        let (alpha, beta) = (alpha_path.as_path(), beta_path.as_path());
        std::fs::create_dir_all(alpha.parent().unwrap()).unwrap();
        std::fs::create_dir_all(beta.parent().unwrap()).unwrap();

        let batch = WriteBatch::new();
        batch.stage(&alpha_path, &alpha_compressed).unwrap();
        batch.stage(&beta_path, &beta_compressed).unwrap();

        let inode_alpha_before = std::fs::metadata(alpha).map(|m| m.ino()).ok();
        let inode_beta_before = std::fs::metadata(beta).map(|m| m.ino()).ok();
        assert!(
            inode_alpha_before.is_none() && inode_beta_before.is_none(),
            "neither final path may exist before the batch runs"
        );

        {
            // The needle is beta's own real shard prefix (derived from its real hash, not a
            // hardcoded folder name) — guaranteed to match beta's directory regardless of what
            // either hash actually is.
            let _guard = DirSyncFaultGuard::failing(&beta_hash[..2]);
            batch.finish().unwrap_err();
        }

        assert!(
            alpha.exists() && beta.exists(),
            "both renames landed before the trailing sync failed"
        );
        assert!(!taint_utils::read_taints(&forklift).unwrap().recorded.is_empty());

        let inode_alpha_before = std::fs::metadata(alpha).unwrap().ino();
        let inode_beta_before = std::fs::metadata(beta).unwrap().ino();
        let dir_syncs_before = dir_sync_count();

        crate::util::heal_utils::heal_if_tainted().expect("a clean batched restage must heal");

        assert!(
            dir_sync_count() >= dir_syncs_before + 2,
            "both distinct parent directories must be fsynced by the heal"
        );

        assert_ne!(
            std::fs::metadata(alpha).unwrap().ino(),
            inode_alpha_before,
            "mutation check: alpha's dentry must actually be rewritten, not just fsynced"
        );
        assert_ne!(
            std::fs::metadata(beta).unwrap().ino(),
            inode_beta_before,
            "mutation check: beta's dentry must actually be rewritten, not just fsynced"
        );

        let restaged_alpha = std::fs::read(alpha).unwrap();
        // Trusted bytes: this test's own fixture content, read back to check the restage.
        #[allow(clippy::disallowed_methods)]
        let alpha_decoded = zstd::stream::decode_all(restaged_alpha.as_slice()).unwrap();
        assert_eq!(alpha_decoded, alpha_content);
        let restaged_beta = std::fs::read(beta).unwrap();
        #[allow(clippy::disallowed_methods)]
        let beta_decoded = zstd::stream::decode_all(restaged_beta.as_slice()).unwrap();
        assert_eq!(beta_decoded, beta_content);

        assert!(
            taint_utils::read_taints(&forklift).unwrap().recorded.is_empty(),
            "the taint files must be gone once every recorded path healed"
        );
        assert!(taint_utils::gate_check(&forklift).is_ok(), "the gate must be cleared");

        // The command proceeds: a fresh write under the now-healed root succeeds cleanly.
        let after_heal_dir = forklift.join("objects").join("cc");
        std::fs::create_dir_all(&after_heal_dir).unwrap();
        assert!(
            write_file_atomically(&DurablePath::loose_object("ccaf7e").unwrap(), b"ok").is_ok()
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn write_batch_early_sync_failure_after_a_rename_failure_taints_only_the_visible_prefix() {
        // Fire-site a(ii): a rename failure whose own early sync (over the renames that already
        // landed) also fails. Only the prefix that actually became visible before the failure may
        // be tainted, never the entry whose rename never ran. Reverting `renamed_finals` back to
        // tainting the *whole* `pending` set (or dropping the `taint_after_sync_failure` call
        // entirely) kills this test either way — the first by making `b10c` appear in
        // `recorded`, the second by leaving `recorded` empty.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        let temp =
            std::env::temp_dir().join(format!("forklift-taint-earlysync-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let landed_path = DurablePath::loose_object("aa1a4d").unwrap();
        let blocked_path = DurablePath::loose_object("bbb10c").unwrap();
        let (landed, blocked) = (landed_path.as_path(), blocked_path.as_path());
        std::fs::create_dir_all(landed.parent().unwrap()).unwrap();
        std::fs::create_dir_all(blocked.parent().unwrap()).unwrap();

        let batch = WriteBatch::new();
        batch.stage(&landed_path, b"landed").unwrap();
        batch.stage(&blocked_path, b"never lands").unwrap();

        // Sabotage the second rename: a non-empty directory at its final path fails `rename` on
        // every platform, after the first entry's rename already succeeded.
        std::fs::create_dir_all(blocked.join("occupant")).unwrap();

        // Arm the early sync itself to fail for the one directory it will actually attempt
        // ("aa" — `landed` is already renamed by the time the second rename fails).
        let _guard = DirSyncFaultGuard::failing("aa");

        let error = batch.finish().unwrap_err();
        assert!(error.contains("b10c"), "got: {}", error);

        let state = taint_utils::read_taints(&forklift).unwrap();
        let expected: BTreeSet<PathBuf> = [PathBuf::from("objects/aa/1a4d")].into_iter().collect();
        assert_eq!(
            state.recorded, expected,
            "only the visible prefix may be tainted, never an entry that was never renamed"
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn write_file_atomically_dir_sync_failure_taints_the_single_final_path_once_activated() {
        // Fire-site b: `write_file_atomically`'s own immediate-path directory sync. Reverting the
        // `sync_dir_or_taint` wiring back to a bare `sync_dir(parent)?` call kills this test.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        let temp =
            std::env::temp_dir().join(format!("forklift-taint-immediate-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let target_path = DurablePath::loose_object("cc1eed").unwrap();
        let target = target_path.as_path();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();

        let _guard = SyncDirFaultGuard::failing("cc");
        let error = write_file_atomically(&target_path, b"content").unwrap_err();
        assert!(error.contains("injected directory-sync failure"), "got: {}", error);

        assert!(target.exists(), "the rename must have landed before the directory sync failed");

        let state = taint_utils::read_taints(&forklift).unwrap();
        let expected: BTreeSet<PathBuf> = [PathBuf::from("objects/cc/1eed")].into_iter().collect();
        assert_eq!(
            state.recorded, expected,
            "the taint must record exactly the single final path, root-relative"
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn write_batch_finish_refuses_when_a_taint_is_already_standing_once_activated() {
        // A taint file already standing for the root (a sibling write's earlier failure, or a
        // crash survivor) refuses a batch before its first rename, with fsync off and on: no
        // staged final lands, and no staged temp is left.
        // Revert: drop the check before the renames → with fsync off the batch lands and
        // returns Ok, with fsync on it lands and the re-check after the sync refuses → red on
        // the absence assertion. Revert: run that check only with fsync on → the fsync-off row
        // lands → red. Revert: keep the temps on a refusal → red on the folder listing.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        for (row, real) in [("fsync off", false), ("fsync on", true)] {
            let _syncs = real.then(real_syncs);
            let temp = std::env::temp_dir()
                .join(format!("forklift-taint-recheck-batch-{}", std::process::id()));
            let _ = remove_dir_all(&temp);
            std::fs::create_dir_all(&temp).unwrap();
            let _scope = StorageRootScope::enter(&temp);
            let forklift = forklift_root();

            // Hand-write a complete taint file under this root, mirroring `taint_utils`'s own
            // format (a taint neither this batch nor this process caused).
            let taint_dir = forklift.join("taint");
            std::fs::create_dir_all(&taint_dir).unwrap();
            std::fs::write(
                taint_dir.join("taint-99999-0"),
                crate::util::taint_utils::taint_file_bytes(["objects/zz/preexisting"]),
            )
            .unwrap();

            let target_path = DurablePath::loose_object("ddf5e5").unwrap();
            let target = target_path.as_path();
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();

            let batch = WriteBatch::new();
            batch.stage(&target_path, b"content").unwrap();
            assert_eq!(
                std::fs::read_dir(target.parent().unwrap()).unwrap().count(),
                1,
                "{}: sanity: the write is staged",
                row
            );

            let error = batch.finish().unwrap_err();
            assert!(
                error.contains(taint_utils::GATE_TAINT_MARKER),
                "{}: the refusal must be machine-recognizable, got: {}",
                row,
                error
            );
            assert!(!target.exists(), "{}: a refused batch renames nothing", row);
            assert_eq!(
                std::fs::read_dir(target.parent().unwrap()).unwrap().count(),
                0,
                "{}: no staged temp is left",
                row
            );

            remove_dir_all(&temp).ok();
        }
    }

    #[test]
    fn write_batch_finish_refuses_a_taint_recorded_while_it_was_in_flight() {
        // The re-check after the barrier's folder sync stays: a taint recorded between the
        // renames and the sync (the seam plants one there) refuses the batch, which has landed.
        // Revert: sync the barrier's folders without the re-check after it → Ok → red.
        let _serial = lock_taint_activation();
        let _syncs = real_syncs();
        taint_utils::activate();

        let temp = std::env::temp_dir()
            .join(format!("forklift-taint-recheck-batch-in-flight-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);

        let target_path = DurablePath::loose_object("de1f11").unwrap();
        let target = target_path.as_path();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();

        let _seam = PostRenameTaintSeam::arm();
        let batch = WriteBatch::new();
        batch.stage(&target_path, b"content").unwrap();
        let error = batch.finish().unwrap_err();
        assert!(error.contains(taint_utils::GATE_TAINT_MARKER), "got: {}", error);
        assert_eq!(std::fs::read(target).unwrap(), b"content", "the refused batch has landed");

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn write_file_atomically_refuses_when_a_taint_is_already_standing_once_activated() {
        // The immediate path refuses a write a taint already standing would refuse, before its
        // rename: the final path keeps its old bytes and no temp file is left behind.
        // Revert: drop the check before the rename → the write lands (the re-check after the
        // sync still refuses), the old bytes are gone → red.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        let temp = std::env::temp_dir()
            .join(format!("forklift-taint-recheck-immediate-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let target_path = DurablePath::loose_object("ee57a4").unwrap();
        let target = target_path.as_path();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        write_file_atomically(&target_path, b"old bytes").unwrap();

        let taint_dir = forklift.join("taint");
        std::fs::create_dir_all(&taint_dir).unwrap();
        std::fs::write(
            taint_dir.join("taint-99999-0"),
            crate::util::taint_utils::taint_file_bytes(["objects/zz/preexisting"]),
        )
        .unwrap();

        let error = write_file_atomically(&target_path, b"new bytes").unwrap_err();
        assert!(error.contains(taint_utils::GATE_TAINT_MARKER), "got: {}", error);
        assert_eq!(
            std::fs::read(target).unwrap(),
            b"old bytes",
            "a refused write leaves the final path as it was"
        );
        let left: Vec<_> = std::fs::read_dir(target.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("57a4")], "no temp file is left");

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn write_file_atomically_refuses_a_taint_recorded_while_it_was_in_flight() {
        // The re-check after the folder sync stays: a taint recorded between the rename and the
        // sync (the seam plants one there) refuses the write, which has landed. The seam's taint
        // is gone once the call returns, so the next write is not refused.
        // Revert: sync the folder without the re-check after it (`sync_dir` plus
        // `taint_after_sync_failure`) → the write reports Ok → red.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        let temp = std::env::temp_dir()
            .join(format!("forklift-taint-recheck-in-flight-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let target_path = DurablePath::loose_object("ef1f11").unwrap();
        let target = target_path.as_path();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        write_file_atomically(&target_path, b"old bytes").unwrap();

        let _seam = PostRenameTaintSeam::arm();
        let error = write_file_atomically(&target_path, b"new bytes").unwrap_err();
        assert!(error.contains(taint_utils::GATE_TAINT_MARKER), "got: {}", error);
        assert_eq!(std::fs::read(target).unwrap(), b"new bytes", "the refused write has landed");

        assert!(
            !taint_utils::read_taints(&forklift).unwrap().standing(),
            "the seam's taint is cleared"
        );
        write_file_atomically(&target_path, b"later bytes").expect("the seam fires once");
        assert_eq!(std::fs::read(target).unwrap(), b"later bytes");

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn a_compensating_write_lands_under_a_standing_taint() {
        // A compensating write puts back what stood before its command, so a taint standing
        // refuses it neither before its rename nor after its folder sync. An ordinary write
        // beside it is still refused.
        // Revert: run the check before the rename for a compensating write → the put-back is
        // refused and the old bytes stay → red. Revert: run the re-check after the sync for it →
        // the put-back lands and reports Err → red. Revert: exempt every write → the ordinary
        // write lands → red.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        let temp = std::env::temp_dir()
            .join(format!("forklift-compensating-write-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let target_path = DurablePath::loose_object("edc0e5").unwrap();
        let target = target_path.as_path();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        write_file_atomically(&target_path, b"before the command").unwrap();
        write_file_atomically(&target_path, b"the failed write").unwrap();

        let taint_dir = forklift.join("taint");
        std::fs::create_dir_all(&taint_dir).unwrap();
        std::fs::write(
            taint_dir.join("taint-99999-0"),
            taint_utils::taint_file_bytes(["objects/zz/left-by-the-failure"]),
        )
        .unwrap();

        let put_back = write_file_compensating(&target_path, b"before the command");

        assert_eq!(std::fs::read(target).unwrap(), b"before the command", "the put-back landed");
        assert_eq!(put_back, Ok(()), "a put-back that landed with its folder synced reports Ok");

        let ordinary = write_file_atomically(&target_path, b"an ordinary write")
            .expect_err("an ordinary write keeps the check");
        assert!(ordinary.contains(taint_utils::GATE_TAINT_MARKER), "got: {}", ordinary);
        assert_eq!(std::fs::read(target).unwrap(), b"before the command");

        // Inside a bulk-store session a put-back is refused, with nothing written or staged.
        // Revert: land it at once → the bytes change → red. Revert: stage it like any write →
        // Ok, and the session's batch holds it → red.
        let session = BulkStoreSession::open().unwrap();
        let put_back = write_file_compensating(&target_path, b"put back inside a session");
        assert!(
            put_back.as_ref().is_err_and(|e| e.contains("admits forward writes only")),
            "got: {:?}",
            put_back
        );
        assert_eq!(
            std::fs::read(target).unwrap(),
            b"before the command",
            "a refused put-back writes nothing"
        );
        assert_eq!(
            std::fs::read_dir(target.parent().unwrap()).unwrap().count(),
            1,
            "and leaves no temp"
        );
        session.finish().unwrap();

        remove_dir_all(&temp).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_compensating_write_whose_folder_sync_fails_records_a_taint() {
        // Only the re-checks are skipped: a put-back whose folder sync fails has landed, and is
        // reported and recorded as any write is.
        // Revert: sync a compensating write's folder without recording a taint → no taint stands
        // after the failure → red.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        let temp =
            std::env::temp_dir().join(format!("forklift-compensating-sync-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let target_path = DurablePath::loose_object("ecc0e5").unwrap();
        let target = target_path.as_path();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        write_file_atomically(&target_path, b"before the command").unwrap();

        let failed = {
            let _rig = SyncDirFaultGuard::failing_exactly(target.parent().unwrap());
            write_file_compensating(&target_path, b"put back")
        };

        assert!(failed.is_err(), "a failed folder sync is reported");
        assert_eq!(std::fs::read(target).unwrap(), b"put back", "the put-back landed");
        assert!(
            taint_utils::read_taints(&forklift).unwrap().standing(),
            "the failed sync is recorded"
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn self_trip_exemption_guards_nest() {
        // A guard armed inside another keeps the exemption until the last one drops.
        // Revert: put back the assertion that the counter was zero → the inner arming panics in a
        // debug build → red; make `Drop` clear the counter → the write after the inner drop
        // refuses → red.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        let temp = std::env::temp_dir()
            .join(format!("forklift-taint-exemption-nested-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let taint_dir = forklift.join("taint");
        std::fs::create_dir_all(&taint_dir).unwrap();
        std::fs::write(
            taint_dir.join("taint-99999-0"),
            crate::util::taint_utils::taint_file_bytes(["objects/zz/preexisting"]),
        )
        .unwrap();

        let target_path = DurablePath::loose_object("9b4e57").unwrap();
        let target = target_path.as_path();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();

        let outer = SelfTripExemptionGuard::arm();
        {
            let _inner = SelfTripExemptionGuard::arm();
            write_file_atomically(&target_path, b"inner").expect("exempt under both guards");
        }
        write_file_atomically(&target_path, b"outer").expect("still exempt under the outer guard");
        drop(outer);
        let error = write_file_atomically(&target_path, b"after").unwrap_err();
        assert!(error.contains(taint_utils::GATE_TAINT_MARKER), "got: {}", error);
        assert_eq!(std::fs::read(target).unwrap(), b"outer");

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn self_trip_exemption_guard_suppresses_the_standing_taint_refusal_only_while_armed() {
        // Pins the `SelfTripExemptionGuard` mechanism itself (the mechanism, not process-global
        // scope across threads — see the remote.rs integration test for that): (a) unguarded, a
        // taint standing for the root refuses the write via `taint_recheck`; (b) with the guard
        // held, the identical write succeeds; (c) once the guard drops, the identical write
        // refuses again — not a permanent bypass.
        //
        // Mutation: drop the early-return in `taint_recheck` (or arm the guard somewhere that
        // does not actually reach `taint_recheck`) kills step (b) — the guarded write would
        // refuse just like the unguarded ones. Mutation: make the guard's `Drop` a no-op kills
        // step (c) — the post-drop write would wrongly keep succeeding.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        let temp =
            std::env::temp_dir().join(format!("forklift-taint-exemption-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let taint_dir = forklift.join("taint");
        std::fs::create_dir_all(&taint_dir).unwrap();
        std::fs::write(
            taint_dir.join("taint-99999-0"),
            crate::util::taint_utils::taint_file_bytes(["objects/zz/preexisting"]),
        )
        .unwrap();

        let target_path = DurablePath::loose_object("9af5e5").unwrap();
        let target = target_path.as_path();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();

        // (a) Unguarded: refuses.
        let error = write_file_atomically(&target_path, b"content").unwrap_err();
        assert!(
            error.contains(taint_utils::GATE_TAINT_MARKER),
            "an unguarded write must refuse while a taint stands, got: {}",
            error
        );

        // (b) Guarded: succeeds.
        {
            let _guard = SelfTripExemptionGuard::arm();
            write_file_atomically(&target_path, b"content").expect(
                "a write made while the exemption guard is armed must succeed despite the standing taint");
        }

        // (c) Guard dropped: refuses again — not a permanent bypass.
        let error = write_file_atomically(&target_path, b"content").unwrap_err();
        assert!(
            error.contains(taint_utils::GATE_TAINT_MARKER),
            "once the guard drops, the identical write must refuse again, got: {}",
            error
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn self_trip_exemption_guard_is_visible_from_a_second_os_thread_it_never_armed() {
        // Pins the design's most-defended choice: `SELF_TRIP_EXEMPTION_COUNT` must be a
        // process-global `AtomicUsize`, not a `thread_local!`. Production needs this because a
        // refetch's stores do not all run on the thread that armed the guard — `JoinSet` tasks and
        // wherever the async runtime happens to poll a future both land on worker threads the
        // arming call never touched (see `SelfTripExemptionGuard`'s own doc comment). Test 2 above
        // arms, writes, and drops all on one thread, so it passes identically under a
        // `thread_local!` implementation; it cannot tell the two designs apart. This test can:
        // it arms the guard on the main thread, then does the write from a second, explicitly
        // constructed `std::thread::spawn` thread — the same call shape a `JoinSet` task or a
        // polled future uses in production, just driven by construction instead of by scheduler
        // luck. Deliberately not a yield/retry loop waiting for thread ids to diverge: that
        // mechanism can *hang* rather than merely flake, under a `current_thread`-flavor test
        // runtime or a `worker_threads = 1` CI pin (tokio's LIFO fast-path can keep a
        // freshly-spawned task on the very worker that spawned it, with no bound on the wait).
        //
        // Mutation: this is the test that reddens if `SELF_TRIP_EXEMPTION_COUNT` is changed from
        // an `AtomicUsize` to a `thread_local!` — the child thread's runtime would then see an
        // unarmed (zero) counter and the write below would wrongly refuse.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        let temp = std::env::temp_dir()
            .join(format!("forklift-taint-exemption-cross-thread-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        let taint_dir = forklift.join("taint");
        std::fs::create_dir_all(&taint_dir).unwrap();
        std::fs::write(
            taint_dir.join("taint-99999-0"),
            crate::util::taint_utils::taint_file_bytes(["objects/zz/preexisting"]),
        )
        .unwrap();

        let target_path = DurablePath::loose_object("9cf5e5").unwrap();
        let target = target_path.as_path();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();

        // Armed on the main thread. Held across the spawn/join below so it is still armed for
        // the entire lifetime of the child thread's own write.
        let _guard = SelfTripExemptionGuard::arm();

        let child_temp = temp.clone();
        let child_target = target_path.clone();
        let child_result = std::thread::spawn(move || {
            // `StorageRootScope` is thread-local by design (unlike the exemption counter this
            // test pins) — the child thread must enter its own scope onto the same root so
            // `taint_recheck`'s `resolve_root_for` resolves the same taint directory the main
            // thread just populated, or the write would trivially succeed by skipping the taint
            // check entirely rather than by being exempted from it.
            let _child_scope = StorageRootScope::enter(&child_temp);

            // `new_current_thread`, not the default multithreaded builder: this reproduces the
            // exact call shape production uses (a sync store call driven from inside a polled
            // async task on a worker thread), on a runtime this test constructs and controls
            // rather than one whose scheduling could vary.
            let runtime =
                tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async { write_file_atomically(&child_target, b"content") })
        })
        .join()
        .expect("the child thread must not panic");

        child_result.expect(
            "a write from a different OS thread must still be exempted while the guard \
             armed on the main thread is held — the exemption counter must be process-global",
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    fn does_object_exist_refuses_a_loose_check_while_tainted_but_still_answers_pack_hits() {
        // The existence gate's documented ordering: a pack-registry hit answers with no gate
        // check at all (the registry is process-local memory that a crash also clears); only the
        // loose-path fallback consults the gate. Reverting the `taint_utils::gate_check` call in
        // `does_object_exist` kills the loose-refusal half of this test; moving the gate check
        // *before* the pack-registry lookup would kill the pack-hit half.
        let _serial = lock_taint_activation();
        taint_utils::activate();

        let temp = std::env::temp_dir().join(format!("forklift-taint-gate-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        // A packed object, packed *before* the gate ever trips.
        let packed_content = vec![0x22u8; 500];
        let packed_hash = blake3::hash(&packed_content).to_hex().to_string();
        let compressed = zstd::encode_all(packed_content.as_slice(), 0).unwrap();
        write_object_to_file(&DurablePath::loose_object(&packed_hash).unwrap(), compressed)
            .unwrap();
        crate::util::pack_utils::compact(
            false,
            false,
            false,
            &crate::util::progress_utils::Progress::NONE,
        )
        .unwrap();

        // A loose object, written *after* compaction so it stays loose.
        let loose_content = vec![0x33u8; 500];
        let loose_hash = blake3::hash(&loose_content).to_hex().to_string();
        let compressed = zstd::encode_all(loose_content.as_slice(), 0).unwrap();
        write_object_to_file(&DurablePath::loose_object(&loose_hash).unwrap(), compressed).unwrap();

        assert!(
            does_object_exist(&loose_hash).unwrap(),
            "sanity: unblocked, the loose object answers true"
        );

        // Trip the in-memory gate for this root the same way a failing write would.
        let unrelated = forklift.join("objects").join("ff").join("unrelated");
        taint_utils::record_taint(&[unrelated.as_path()]).unwrap();

        let error = does_object_exist(&loose_hash).unwrap_err();
        assert!(
            error.contains(taint_utils::GATE_TAINT_MARKER),
            "a loose-path check must refuse while the gate is standing, got: {}",
            error
        );

        assert!(
            does_object_exist(&packed_hash).unwrap(),
            "a pack-registry hit must still answer `true` regardless of the gate"
        );

        // `test_clear_gate`, not the production `resolve_taints`, deliberately: this isolates
        // `does_object_exist`'s gate consultation from taint-file state — the taint file the
        // `record_taint` call above wrote for `unrelated` is left standing on disk on purpose.
        taint_utils::test_clear_gate(&forklift);
        assert!(
            does_object_exist(&loose_hash).unwrap(),
            "clearing the gate must restore a normal answer"
        );

        remove_dir_all(&temp).ok();
    }

    #[test]
    #[cfg(unix)]
    fn taint_wiring_is_a_no_op_end_to_end_when_never_activated() {
        // The activation test for the wiring layer itself: with `taint_utils::activate` never
        // called (forced back to the unactivated state under the shared lock, in case an earlier
        // test elsewhere in this binary already activated the process), every fire site above —
        // and the existence gate — must behave exactly as it did before this feature existed: no
        // taint directory ever created, no re-check ever performed, no gate ever trips. This is
        // the regression proof for the wiring layer: every one of `record_taint`/`read_taints`/
        // `gate_check` already gates itself on activation (`taint_utils`'s own tests pin that);
        // this test pins that the *wiring* added here never bypasses that gating or activates the
        // machinery itself.
        let _serial = lock_taint_activation();
        taint_utils::reset_activation_for_test();

        let temp =
            std::env::temp_dir().join(format!("forklift-taint-baseline-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let forklift = forklift_root();

        // A real directory-sync failure, batched — must fail the batch but leave no taint trace.
        let alpha_path = DurablePath::loose_object("aaa1fa").unwrap();
        let beta_path = DurablePath::loose_object("bbbe7a").unwrap();
        let (alpha, beta) = (alpha_path.as_path(), beta_path.as_path());
        std::fs::create_dir_all(alpha.parent().unwrap()).unwrap();
        std::fs::create_dir_all(beta.parent().unwrap()).unwrap();

        let batch = WriteBatch::new();
        batch.stage(&alpha_path, b"alpha content").unwrap();
        batch.stage(&beta_path, b"beta content").unwrap();

        {
            let _guard = DirSyncFaultGuard::failing("bb");
            let error = batch.finish().unwrap_err();
            assert!(error.contains("injected directory-sync failure"), "got: {}", error);
        }

        assert!(
            !forklift.join("taint").exists(),
            "an unactivated process must never create a taint directory, even after a real \
            directory-sync failure"
        );

        // The existence gate must never trip.
        let content = vec![0x44u8; 500];
        let hash = blake3::hash(&content).to_hex().to_string();
        let compressed = zstd::encode_all(content.as_slice(), 0).unwrap();
        write_object_to_file(&DurablePath::loose_object(&hash).unwrap(), compressed).unwrap();
        assert!(does_object_exist(&hash).unwrap(), "an unactivated gate check must never refuse");

        // And a hand-written (pre-existing) taint file must not be honored by the re-check either.
        let taint_dir = forklift.join("taint");
        std::fs::create_dir_all(&taint_dir).unwrap();
        std::fs::write(
            taint_dir.join("taint-1-0"),
            crate::util::taint_utils::taint_file_bytes(["objects/zz/preexisting"]),
        )
        .unwrap();

        let target_path = DurablePath::loose_object("ccf5e5").unwrap();
        let target = target_path.as_path();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        write_file_atomically(&target_path, b"content").unwrap();
        assert!(target.exists(), "an unactivated re-check must never refuse a clean sync");

        remove_dir_all(&temp).ok();
    }

    /// Rename a just-finalized pack pair's stem, so file-name enumeration order is deterministic
    /// in a test. Pack stems are otherwise layout-derived (layout-hashed) and so arbitrary from
    /// a test's point of view; `load_pack_pair` validates magic/version/record structure, never
    /// the stem, so any stem is safe to give it.
    fn rename_pack_stem(
        artifacts: &[crate::util::pack_utils::TransportPackArtifact],
        pack_folder: &Path,
        new_stem: &str,
    ) {
        assert_eq!(artifacts.len(), 1, "test fixture expects exactly one pack artifact pair");
        for artifact_path in [&artifacts[0].data_path, &artifacts[0].index_path] {
            let extension = artifact_path.extension().unwrap().to_str().unwrap();
            let new_path = pack_folder.join(format!("{}.{}", new_stem, extension));
            rename(artifact_path, &new_path).unwrap();
        }
    }

    /// (I5, the new reload — memo §2b) A pack record that fails to resolve must not stay
    /// shadowed forever by a stale cached registry: if a *different* pack, written to disk after
    /// this warehouse's pack set was already cached, holds a verifying copy of the same hash, the
    /// `Failed`-path reload (`pack_utils::retrieve_from_packs_reloading`) must find it. This is
    /// what keeps `Unverifiable`'s own decisiveness true even across an external `compact`: without
    /// the reload, a process restart alone could change the answer for the exact same on-disk
    /// state, which is precisely what "decisive" is supposed to rule out.
    ///
    /// Fixture: cache the registry with only a broken pack for X present (an `is_in_packs` call is
    /// itself the first load, exactly like the sibling fixture at `heal_utils.rs:1233-1241`); then
    /// write a second, genuinely good pack for X directly into the pack folder *without* calling
    /// `invalidate_cache()` — a real on-disk pack sitting behind a still-live, stale registry, the
    /// same shape an external `compact` in another process would leave for this one to eventually
    /// notice. No fault hooks, no cache-poking backdoor: the registry only sees the update through
    /// the reload this fix adds.
    ///
    /// Mutation: drop the `Failed`-path reload in `read_object_classified` (serve `Unverifiable`
    /// as soon as the loose fallback also comes up empty, without ever calling
    /// `retrieve_from_packs_reloading`) → the good pack, written after caching, is never seen →
    /// `Unverifiable` → red.
    #[test]
    fn a_good_copy_written_after_caching_wins_via_the_failed_path_reload() {
        use crate::util::pack_utils::TransportPackBuilder;

        let temp = std::env::temp_dir()
            .join(format!("forklift-classified-failed-reload-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let folder = crate::util::pack_utils::pack_folder();

        let content =
            b"a good copy written by an external compact after this registry was cached".to_vec();
        let hash = blake3::hash(&content).to_hex().to_string();

        // X's only pack record at cache time: a delta against a base that was never stored —
        // located, but unresolvable.
        let never_stored_base = "5".repeat(64);
        let mut broken_builder = TransportPackBuilder::new(&folder).unwrap();
        broken_builder
            .append_delta(&hash, &never_stored_base, 10, b"not a real delta payload")
            .unwrap();
        broken_builder.finish().unwrap();

        // Force the registry to cache now, with only the broken pack present — mirrors a live
        // process whose pack set predates an external `compact`.
        assert!(
            crate::util::pack_utils::is_in_packs(&hash).unwrap(),
            "sanity: the registry is now cached with only the broken pack present"
        );

        // A second, genuine pack — written directly into the pack folder with no
        // `invalidate_cache()` call, so this is a real on-disk pack sitting behind a still-stale,
        // live registry.
        let mut good_builder = TransportPackBuilder::new(&folder).unwrap();
        good_builder.append_full(&hash, content.as_slice()).unwrap();
        good_builder.finish().unwrap();

        match read_object_classified(&hash).unwrap() {
            StoreReadOutcome::Verified(bytes) => {
                assert_eq!(bytes, content, "the good copy's bytes must be the ones served")
            }
            StoreReadOutcome::Unverifiable(e, _) => {
                panic!("expected Verified via the Failed-path reload, got Unverifiable: {}", e)
            }
            StoreReadOutcome::Absent => {
                panic!("expected Verified via the Failed-path reload, got Absent")
            }
        }

        remove_dir_all(&temp).ok();
    }

    /// FORK-106: a presence check must see a pack published after this process cached its pack
    /// set. Fixture: cache the registry while X is absent, then publish a pack holding X into the
    /// pack folder with no `invalidate_cache()` — the shape an external `compact` leaves behind a
    /// live server. `does_object_exist` and `raw_object_present` must both answer yes.
    #[test]
    fn a_pack_published_after_caching_is_seen_by_the_presence_check() {
        use crate::util::pack_utils::TransportPackBuilder;

        let temp = std::env::temp_dir()
            .join(format!("forklift-presence-after-caching-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let folder = crate::util::pack_utils::pack_folder();

        let content =
            b"an object compacted by another process after this registry was cached".to_vec();
        let hash = blake3::hash(&content).to_hex().to_string();
        let other_content = b"a second object, published after the first one was seen".to_vec();
        let other_hash = blake3::hash(&other_content).to_hex().to_string();

        assert!(
            !does_object_exist(&hash).unwrap(),
            "sanity: X is absent, and the registry is now cached"
        );

        let mut builder = TransportPackBuilder::new(&folder).unwrap();
        builder.append_full(&hash, content.as_slice()).unwrap();
        builder.finish().unwrap();

        assert!(does_object_exist(&hash).unwrap(), "a pack published after caching must be seen");

        // A second publish against the set the check above refreshed, so the gate-free check
        // faces a stale cache of its own.
        let mut builder = TransportPackBuilder::new(&folder).unwrap();
        builder.append_full(&other_hash, other_content.as_slice()).unwrap();
        builder.finish().unwrap();

        assert!(
            raw_object_present(&other_hash).unwrap(),
            "the gate-free presence check must see it too"
        );

        remove_dir_all(&temp).ok();
    }

    /// FORK-491: a read that a `compact` in another process overtakes still serves the object. The
    /// server checks that an object exists, then reads it; the compact packs the loose object and
    /// sweeps its loose file between the read's pack lookup, which misses on the set this process
    /// cached at the check, and its loose read, which finds nothing. The read asks the packs again,
    /// revalidated against the pack folder, so it serves the object rather than refusing a healthy
    /// store as `object_unreadable`.
    ///
    /// Revert: the second pack lookup after a loose miss is dropped → the read refuses
    /// `object_unreadable` → red.
    #[test]
    fn a_read_overtaken_by_a_compact_after_its_pack_lookup_still_serves() {
        use crate::util::pack_utils::TransportPackBuilder;

        let temp = std::env::temp_dir()
            .join(format!("forklift-read-overtaken-by-compact-{}", std::process::id()));
        let _ = remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        // A served warehouse has its pack folder, so the read must notice a change to an existing
        // folder, not merely its creation.
        let folder = crate::util::pack_utils::pack_folder();
        std::fs::create_dir_all(&folder).unwrap();

        let content = b"a loose object another process packs while this one reads it".to_vec();
        let hash = blake3::hash(&content).to_hex().to_string();
        let (loose_folder, file_name) = get_path_for_object(&hash).unwrap();
        write_object_to_file(
            &DurablePath::loose_object(&hash).unwrap(),
            zstd::encode_all(content.as_slice(), 0).unwrap(),
        )
        .unwrap();
        let loose_path = Path::new(&loose_folder).join(&file_name);

        // The server's existence check: it finds the loose file, and caches a pack set without
        // the pack the compact is about to write.
        assert!(does_object_exist(&hash).unwrap(), "sanity: the loose object is present");

        let compacted = std::rc::Rc::new(std::cell::Cell::new(false));
        let ran = std::rc::Rc::clone(&compacted);
        let (step_hash, step_content, step_folder, step_loose) =
            (hash.clone(), content.clone(), folder.clone(), loose_path.clone());
        let _step = before_next_loose_read(move || {
            // The other process's compact: publish the pack, then sweep the loose file. Nothing
            // here touches this process's cached pack set.
            let mut builder = TransportPackBuilder::new(&step_folder).unwrap();
            builder.append_full(&step_hash, step_content.as_slice()).unwrap();
            builder.finish().unwrap();
            remove_file(&step_loose).unwrap();
            ran.set(true);
        });

        let read = retrieve_object_by_hash(&hash);
        assert!(compacted.get(), "the compact ran between the pack lookup and the loose read");
        assert!(!loose_path.exists(), "the compact swept the loose file");
        assert_eq!(
            read.as_deref(),
            Ok(content.as_slice()),
            "the read must serve the object the compact packed"
        );

        remove_dir_all(&temp).ok();
    }

    /// (I6) The `Failed`-path fall-through to the loose store is verification-gated, never a
    /// blind "anything at this path will do": a loose file at a broken hash's own fan-out path
    /// only turns the terminal verdict `Verified` when its bytes actually hash to that address; a
    /// present-but-wrong-content loose file leaves the pack's own decisive failure standing as
    /// `Unverifiable` — this is the standing falsifier for the historical false-clear lesson (see
    /// `read_object_classified`'s own doc comment).
    ///
    /// Mutations: (a) remove the `Failed`→loose fall-through entirely → the correct-loose-copy
    /// case degrades from `Verified` to `Unverifiable` → red. (b) serve the loose bytes without
    /// calling `verify_object_bytes` → the wrong-content-loose case wrongly becomes `Verified` →
    /// red.
    #[test]
    fn a_broken_pack_record_is_served_by_a_verified_loose_copy_and_never_an_unverified_one() {
        use crate::util::pack_utils::TransportPackBuilder;

        #[derive(Debug, Clone, Copy)]
        enum LooseCopy {
            Correct,
            WrongContent,
        }

        for case in [LooseCopy::Correct, LooseCopy::WrongContent] {
            let temp = std::env::temp_dir().join(format!(
                "forklift-classified-failed-loose-{:?}-{}",
                case,
                std::process::id()
            ));
            let _ = remove_dir_all(&temp);
            std::fs::create_dir_all(&temp).unwrap();
            let _scope = StorageRootScope::enter(&temp);

            let content = b"the genuine bytes that belong at X's own fan-out address".to_vec();
            let hash = blake3::hash(&content).to_hex().to_string();

            // X's only pack record: a delta against a base that was never stored — located, but
            // unresolvable.
            let never_stored_base = "6".repeat(64);
            let mut builder =
                TransportPackBuilder::new(&crate::util::pack_utils::pack_folder()).unwrap();
            builder
                .append_delta(&hash, &never_stored_base, 10, b"not a real delta payload")
                .unwrap();
            builder.finish().unwrap();

            // A loose file at X's own fan-out path: either the genuine bytes, or an unrelated
            // payload that decodes cleanly but does not hash to X's address.
            let (folder, _) = get_path_for_object(&hash).unwrap();
            std::fs::create_dir_all(&folder).unwrap();
            let loose_bytes = match case {
                LooseCopy::Correct => content.clone(),
                LooseCopy::WrongContent => {
                    b"unrelated bytes that do not hash to X's address".to_vec()
                }
            };
            let compressed = zstd::encode_all(loose_bytes.as_slice(), 0).unwrap();
            write_object_to_file(&DurablePath::loose_object(&hash).unwrap(), compressed).unwrap();

            match read_object_classified(&hash).unwrap() {
                StoreReadOutcome::Verified(bytes) => {
                    assert!(
                        matches!(case, LooseCopy::Correct),
                        "[{:?}] a wrong-content loose file must never verify",
                        case
                    );
                    assert_eq!(bytes, content, "[{:?}] the verified loose copy's bytes", case);
                }
                StoreReadOutcome::Unverifiable(..) => {
                    assert!(
                        matches!(case, LooseCopy::WrongContent),
                        "[{:?}] a correct loose copy must be served, not left Unverifiable",
                        case
                    );
                }
                StoreReadOutcome::Absent => {
                    panic!("[{:?}] a pack-located hash must never classify Absent", case)
                }
            }

            remove_dir_all(&temp).ok();
        }
    }

    /// Falsifying test (DESIGN.html §3.1.1): [`read_object_classified`]'s outcome class must agree
    /// with [`retrieve_object_by_hash_uncached`]'s (the ordinary read path's) success/failure
    /// across every shape the store can hand back — a genuinely verified object (loose or packed),
    /// a present-but-unreadable one (loose content that does not hash-verify; a packed delta whose
    /// base was never stored), and one genuinely absent everywhere. This is the structural
    /// guarantee the whole module doc comment on [`read_object_classified`] rests on: since
    /// [`read_object_uncached`] is written as a plain match over this function's own result, the
    /// two can never disagree *by construction* — this test pins that contract so a future edit
    /// that reintroduces two independent implementations (rather than one core plus a match) is
    /// caught here rather than trusted on faith. Mutation: reorder the branches in either
    /// `read_object_classified` or `read_object_uncached` (e.g. check loose before packs in one but
    /// not the other) → at least one case's classified/ordinary pairing disagrees → red.
    #[test]
    fn read_object_classified_agrees_with_the_ordinary_read_across_every_shape() {
        use crate::util::pack_utils::TransportPackBuilder;

        #[derive(Debug, Clone, Copy)]
        enum Shape {
            VerifiedLoose,
            CorruptLoose,
            PackedGood,
            PackedUnreconstructable,
            Absent,
            // (I5/I6, PR 1) A located pack record that fails to resolve must not be the terminal
            // verdict when a verifiable copy is reachable some other way.
            PackedBrokenThenGoodCopy,
            PackedBrokenThenVerifiedLoose,
        }

        for shape in [
            Shape::VerifiedLoose,
            Shape::CorruptLoose,
            Shape::PackedGood,
            Shape::PackedUnreconstructable,
            Shape::Absent,
            Shape::PackedBrokenThenGoodCopy,
            Shape::PackedBrokenThenVerifiedLoose,
        ] {
            let temp = std::env::temp_dir().join(format!(
                "forklift-classified-agreement-{:?}-{}",
                shape,
                std::process::id()
            ));
            let _ = remove_dir_all(&temp);
            std::fs::create_dir_all(&temp).unwrap();
            let _scope = StorageRootScope::enter(&temp);

            let hash = match shape {
                Shape::VerifiedLoose => {
                    let content = b"a genuinely verified loose object";
                    let hash = blake3::hash(content).to_hex().to_string();
                    let (folder, _) = get_path_for_object(&hash).unwrap();
                    std::fs::create_dir_all(&folder).unwrap();
                    let compressed = zstd::encode_all(content.as_slice(), 0).unwrap();
                    write_object_to_file(&DurablePath::loose_object(&hash).unwrap(), compressed)
                        .unwrap();
                    hash
                }
                Shape::CorruptLoose => {
                    let hash = "1".repeat(64);
                    let mismatched = zstd::encode_all(
                        b"these bytes do not hash to the claimed address".as_slice(),
                        0,
                    )
                    .unwrap();
                    write_object_to_file(&DurablePath::loose_object(&hash).unwrap(), mismatched)
                        .unwrap();
                    hash
                }
                Shape::PackedGood => {
                    let content = b"a genuinely verified packed object";
                    let hash = blake3::hash(content).to_hex().to_string();
                    let mut builder =
                        TransportPackBuilder::new(&crate::util::pack_utils::pack_folder()).unwrap();
                    builder.append_full(&hash, content.as_slice()).unwrap();
                    builder.finish().unwrap();
                    hash
                }
                Shape::PackedUnreconstructable => {
                    let hash = "2".repeat(64);
                    let never_stored_base = "3".repeat(64);
                    let mut builder =
                        TransportPackBuilder::new(&crate::util::pack_utils::pack_folder()).unwrap();
                    builder
                        .append_delta(&hash, &never_stored_base, 10, b"not a real delta payload")
                        .unwrap();
                    builder.finish().unwrap();
                    hash
                }
                Shape::Absent => "4".repeat(64),
                Shape::PackedBrokenThenGoodCopy => {
                    let content =
                        b"a genuinely verified packed object found only after a broken copy";
                    let hash = blake3::hash(content).to_hex().to_string();
                    let folder = crate::util::pack_utils::pack_folder();

                    // Pack sorted first: a delta against a base that was never stored — located,
                    // but unresolvable.
                    let never_stored_base = "7".repeat(64);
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

                    hash
                }
                Shape::PackedBrokenThenVerifiedLoose => {
                    let content =
                        b"a genuinely verified loose object found after a broken pack record";
                    let hash = blake3::hash(content).to_hex().to_string();

                    let never_stored_base = "8".repeat(64);
                    let mut builder =
                        TransportPackBuilder::new(&crate::util::pack_utils::pack_folder()).unwrap();
                    builder
                        .append_delta(&hash, &never_stored_base, 10, b"not a real delta payload")
                        .unwrap();
                    builder.finish().unwrap();

                    let (folder, _) = get_path_for_object(&hash).unwrap();
                    std::fs::create_dir_all(&folder).unwrap();
                    let compressed = zstd::encode_all(content.as_slice(), 0).unwrap();
                    write_object_to_file(&DurablePath::loose_object(&hash).unwrap(), compressed)
                        .unwrap();

                    hash
                }
            };

            let classified = read_object_classified(&hash).unwrap_or_else(|e| {
                panic!("[{:?}] the store itself must be consultable: {}", shape, e)
            });
            let ordinary = retrieve_object_by_hash_uncached(&hash);

            match shape {
                Shape::VerifiedLoose
                | Shape::PackedGood
                | Shape::PackedBrokenThenGoodCopy
                | Shape::PackedBrokenThenVerifiedLoose => {
                    assert!(
                        matches!(classified, StoreReadOutcome::Verified(_)),
                        "[{:?}] expected Verified",
                        shape
                    );
                    assert!(
                        ordinary.is_ok(),
                        "[{:?}] classified Verified but the ordinary read failed: {:?}",
                        shape,
                        ordinary
                    );
                }
                Shape::CorruptLoose | Shape::PackedUnreconstructable => {
                    assert!(
                        matches!(classified, StoreReadOutcome::Unverifiable(..)),
                        "[{:?}] expected Unverifiable, got a different classification",
                        shape
                    );
                    assert!(
                        ordinary.is_err(),
                        "[{:?}] classified Unverifiable but the ordinary read succeeded",
                        shape
                    );
                }
                Shape::Absent => {
                    assert!(
                        matches!(classified, StoreReadOutcome::Absent),
                        "[{:?}] expected Absent, got a different classification",
                        shape
                    );
                    assert!(
                        ordinary.is_err(),
                        "[{:?}] classified Absent but the ordinary read succeeded",
                        shape
                    );
                }
            }

            remove_dir_all(&temp).ok();
        }
    }

    // -----------------------------------------------------------------------------------
    // SPIKE FORK-92 S1 — measure does_object_exist's real per-hash cost, the primitive
    // missing_objects/upload_targets loop over. Throwaway diagnostic instrumentation for the
    // FORK-92 rate spike, not a standing regression pin — #[ignore]d, run explicitly with
    // `cargo test --release -p forklift-core spike_fork92_presence_rate -- --ignored --nocapture`.
    // Release build: CI and real deployments run release, and a debug number here would be
    // meaningless for sizing a production constant (this crate's own debug/release gap is large
    // — see the spike report for the measured ratio).
    //
    // Checks against `crate::util::remote_utils::PRESENCE_ALLOWANCE_MS_PER_OP` directly — the
    // production constant `RemoteClient::presence_negotiation_budget` actually prices — rather
    // than a local mirror literal: a spike whose ceiling is a second, unlinked copy of the
    // production number looks checked and is not, since changing production would leave the
    // spike passing against the old value.
    // -----------------------------------------------------------------------------------
    #[test]
    #[ignore]
    fn spike_fork92_presence_rate() {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::blob::Blob;
        use crate::model::parcel::Parcel;
        use crate::model::tree_item::TreeItem;
        use crate::util::remote_utils::PRESENCE_ALLOWANCE_MS_PER_OP;
        use std::time::Instant;

        fn scratch(name: &str) -> (PathBuf, StorageRootScope) {
            let root = std::env::temp_dir().join(format!(
                "forklift-spike-presence-{}-{}",
                name,
                std::process::id()
            ));
            let _ = remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            let scope = StorageRootScope::enter(&root);
            (root, scope)
        }

        println!(
            "\nSPIKE FORK-92 S1 — PRESENCE_RATE (does_object_exist), release={}",
            !cfg!(debug_assertions)
        );
        println!(
            "{:>8} | {:>14} | {:>14} | {:>14}",
            "n", "loose-present", "packed-present", "packed-absent"
        );

        for &n in &[10usize, 100, 1_000, 10_000] {
            let (root, scope) = scratch(&format!("n{}", n));

            // n distinct real blobs, referenced from one tree, one parcel, main's head — the
            // shape compact's live-set walk needs to keep them instead of collecting them as
            // garbage.
            let mut hashes: Vec<String> = Vec::with_capacity(n);
            let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);

            for i in 0..n {
                let mut blob = LooseObjectBuilder::build_blob(&Blob {
                    content: format!("spike-fork92-presence-{}-{}", n, i).into_bytes(),
                });
                blob.store().unwrap();
                tree.add_child(TreeItem::new(
                    format!("f{}", i),
                    blob.hash.clone(),
                    DirEntryType::Normal,
                ));
                hashes.push(blob.hash);
            }

            // Warm loose-path presence check (nothing packed yet): each of the n real hashes.
            let start = Instant::now();
            for hash in &hashes {
                assert!(does_object_exist(hash).unwrap(), "must be present (loose)");
            }
            let loose_present = start.elapsed();
            let loose_present_ms_per_op = loose_present.as_secs_f64() * 1000.0 / n as f64;
            assert!(
                loose_present_ms_per_op < PRESENCE_ALLOWANCE_MS_PER_OP,
                "loose-present at n={}: {:.4}ms/op exceeds the production {}ms/op ceiling",
                n,
                loose_present_ms_per_op,
                PRESENCE_ALLOWANCE_MS_PER_OP,
            );

            // Pack everything, so the packed (index-probe) path is what the rest measures — the
            // design's own rationale text assumes a warm presence check is "a stat plus a
            // pack-index probe", i.e. the packed case.
            let mut tree_object = LooseObjectBuilder::build_tree(&tree);
            tree_object.store().unwrap();
            let parcel = Parcel {
                tree_hash: tree_object.hash.clone(),
                parents: Vec::new(),
                actions: Vec::new(),
                description: Some("spike fork92 s1".to_string()),
            };
            let mut parcel_object = LooseObjectBuilder::build_parcel(&parcel);
            parcel_object.store().unwrap();
            crate::util::pallet_utils::update_pallet_head(
                "main",
                crate::util::pallet_utils::get_pallet_head("main").unwrap().as_deref(),
                &parcel_object.hash,
                &crate::util::pallet_utils::RefPreconditions::NONE,
            )
            .unwrap();
            crate::util::pack_utils::compact(
                false,
                false,
                false,
                &crate::util::progress_utils::Progress::NONE,
            )
            .unwrap();

            let start = Instant::now();
            for hash in &hashes {
                assert!(does_object_exist(hash).unwrap(), "must be present (packed)");
            }
            let packed_present = start.elapsed();
            let packed_present_ms_per_op = packed_present.as_secs_f64() * 1000.0 / n as f64;
            assert!(
                packed_present_ms_per_op < PRESENCE_ALLOWANCE_MS_PER_OP,
                "packed-present at n={}: {:.4}ms/op exceeds the production {}ms/op ceiling",
                n,
                packed_present_ms_per_op,
                PRESENCE_ALLOWANCE_MS_PER_OP,
            );

            // n hashes that name no real object at all — the "still missing" case
            // missing_objects's own loop spends most of its time on for a first negotiation.
            let absent_hashes: Vec<String> = (0..n)
                .map(|i| {
                    crate::util::object_utils::hash_object_bytes(
                        format!("spike-fork92-absent-{}-{}", n, i).as_bytes(),
                    )
                })
                .collect();

            let start = Instant::now();
            for hash in &absent_hashes {
                assert!(!does_object_exist(hash).unwrap(), "must be absent");
            }
            let packed_absent = start.elapsed();
            let packed_absent_ms_per_op = packed_absent.as_secs_f64() * 1000.0 / n as f64;
            assert!(
                packed_absent_ms_per_op < PRESENCE_ALLOWANCE_MS_PER_OP,
                "packed-absent at n={}: {:.4}ms/op exceeds the production {}ms/op ceiling",
                n,
                packed_absent_ms_per_op,
                PRESENCE_ALLOWANCE_MS_PER_OP,
            );

            println!(
                "{:>8} | {:>10.3}ms/op | {:>10.3}ms/op | {:>10.3}ms/op   (totals: loose {:?}, packed-present {:?}, packed-absent {:?})",
                n,
                loose_present.as_secs_f64() * 1000.0 / n as f64,
                packed_present.as_secs_f64() * 1000.0 / n as f64,
                packed_absent.as_secs_f64() * 1000.0 / n as f64,
                loose_present,
                packed_present,
                packed_absent,
            );

            drop(scope);
            let _ = remove_dir_all(&root);
        }
    }

    /// The functions that put a path into a taint record: the record writer, heal's unchecked
    /// remainder writer, and the funnel. Of the funnel, the two folder syncs take `DurablePath`s,
    /// and so do the write entries that feed `run_write_barrier`; `sync_result_or_taint`,
    /// `taint_after_sync_failure` and `run_write_barrier` take bare paths and are private, so
    /// this census is what pins their callers.
    const TAINT_FAMILY: [&str; 9] = [
        "record_taint",
        "resolve_taints",
        "taint_after_sync_failure",
        "sync_result_or_taint",
        "sync_dir_or_taint",
        "sync_dir_again_or_taint",
        "sync_pack_folder_or_taint",
        "sync_pack_folder_again_or_taint",
        "run_write_barrier",
    ];

    /// Every mention of one of `names` in non-test source, as (file under `crates/`, the function
    /// it is in, the name). A call, the function taken as a value, a name anywhere in a macro's
    /// tokens, and the original name of a renamed import all count. An item under `#[cfg(test)]`
    /// or `#[cfg(all(test, …))]` is skipped whole, and so is the file of an out-of-line module
    /// declared under one.
    struct TaintCallers {
        names: &'static [&'static str],
        file: String,
        within: Vec<String>,
        found: Vec<(String, String, String)>,
    }

    /// Whether a `cfg` predicate holds only in a test build: `test`, or an `all(…)` holding one
    /// that does. `any(test, …)` also holds in another build, so it is not test-only.
    fn cfg_requires_test(meta: &syn::Meta) -> bool {
        match meta {
            syn::Meta::Path(path) => path.is_ident("test"),
            syn::Meta::List(list) if list.path.is_ident("all") => list
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                )
                .is_ok_and(|predicates| predicates.iter().any(cfg_requires_test)),
            _ => false,
        }
    }

    pub(crate) fn is_test_only(attributes: &[syn::Attribute]) -> bool {
        attributes.iter().any(|attribute| {
            attribute.path().is_ident("cfg")
                && attribute.parse_args::<syn::Meta>().is_ok_and(|meta| cfg_requires_test(&meta))
        })
    }

    /// The folders and files of the out-of-line modules `file` declares under a test-only `cfg`.
    fn test_only_module_paths(file: &Path, parsed: &syn::File) -> Vec<PathBuf> {
        let folder = match file.file_stem().and_then(|stem| stem.to_str()) {
            Some("lib" | "main" | "mod") => file.parent().unwrap().to_path_buf(),
            Some(stem) => file.parent().unwrap().join(stem),
            None => return Vec::new(),
        };
        parsed
            .items
            .iter()
            .filter_map(|item| match item {
                syn::Item::Mod(module)
                    if module.content.is_none() && is_test_only(&module.attrs) =>
                {
                    Some(module.ident.to_string())
                }
                _ => None,
            })
            .flat_map(|name| [folder.join(format!("{}.rs", name)), folder.join(name)])
            .collect()
    }

    impl TaintCallers {
        fn new(names: &'static [&'static str]) -> TaintCallers {
            TaintCallers { names, file: String::new(), within: Vec::new(), found: Vec::new() }
        }

        fn note(&mut self, name: &str) {
            if self.names.contains(&name) {
                let within = self.within.last().cloned().unwrap_or_else(|| "<item>".to_string());
                self.found.push((self.file.clone(), within, name.to_string()));
            }
        }
    }

    impl<'ast> syn::visit::Visit<'ast> for TaintCallers {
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

        fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
            if !is_test_only(&item.attrs) {
                self.within.push(item.sig.ident.to_string());
                syn::visit::visit_trait_item_fn(self, item);
                self.within.pop();
            }
        }

        fn visit_use_rename(&mut self, rename: &'ast syn::UseRename) {
            self.note(&rename.ident.to_string());
            syn::visit::visit_use_rename(self, rename);
        }

        fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
            if let Some(last) = path.path.segments.last() {
                self.note(&last.ident.to_string());
            }
            syn::visit::visit_expr_path(self, path);
        }

        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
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
            walk(syn::buffer::TokenBuffer::new2(mac.tokens.clone()).begin(), &mut words);
            for word in words {
                self.note(&word);
            }
            syn::visit::visit_macro(self, mac);
        }
    }

    /// What the census visitor counts, over literal sources: a renamed import, a trait's default
    /// method and an `any(test, …)` item count; an `all(test, …)` item does not, and an out-of-line
    /// module under `cfg(test)` names its files for skipping.
    /// Revert: drop `visit_use_rename` → the renamed row is missing → red; read only a bare
    /// `cfg(test)` → the `all(test, unix)` row is counted → red.
    #[test]
    fn the_census_visitor_counts_what_it_claims() {
        let census_of = |names: &'static [&'static str], source: &str| {
            let mut callers = TaintCallers { file: "f.rs".to_string(), ..TaintCallers::new(names) };
            syn::visit::Visit::visit_file(&mut callers, &syn::parse_file(source).unwrap());
            callers
                .found
                .into_iter()
                .map(|(_, within, name)| format!("{} {}", within, name))
                .collect::<Vec<_>>()
        };
        let census = |source: &str| census_of(&TAINT_FAMILY, source);

        assert_eq!(
            census_of(
                &["outside_warehouse"],
                "fn f() { DurablePath::outside_warehouse(p); record_taint(); }"
            ),
            vec!["f outside_warehouse"]
        );

        assert_eq!(
            census("use crate::util::taint_utils::record_taint as note;\nfn f() { note(); }"),
            vec!["<item> record_taint"]
        );
        assert_eq!(census("trait T { fn f() { resolve_taints(); } }"), vec!["f resolve_taints"]);
        assert_eq!(
            census("#[cfg(any(test, feature = \"docgen\"))]\nfn f() { record_taint(); }"),
            vec!["f record_taint"]
        );
        assert_eq!(
            census("#[cfg(all(test, unix))]\nmod m { fn f() { record_taint(); } }"),
            Vec::<String>::new()
        );
        assert_eq!(
            census("#[cfg(all(unix, not(test)))]\nfn f() { record_taint(); }"),
            vec!["f record_taint"]
        );

        let module = syn::parse_file("#[cfg(test)]\nmod helper;\nmod kept;").unwrap();
        assert_eq!(
            test_only_module_paths(Path::new("/c/src/util.rs"), &module),
            vec![PathBuf::from("/c/src/util/helper.rs"), PathBuf::from("/c/src/util/helper")]
        );
        assert_eq!(
            test_only_module_paths(Path::new("/c/src/main.rs"), &module),
            vec![PathBuf::from("/c/src/helper.rs"), PathBuf::from("/c/src/helper")]
        );
    }

    fn rust_files_under(folder: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_files_under(&path, out);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                out.push(path);
            }
        }
    }

    /// Every mention of one of `names` in non-test source under every crate's `src/`, sorted,
    /// as [`TaintCallers`] counts them.
    fn census_of_non_test_mentions(
        names: &'static [&'static str],
    ) -> Vec<(String, String, String)> {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut files = Vec::new();
        for entry in std::fs::read_dir(crates).unwrap() {
            let source = entry.unwrap().path().join("src");
            if source.is_dir() {
                rust_files_under(&source, &mut files);
            }
        }
        files.sort();
        assert!(
            files.iter().any(|file| file.ends_with("forklift-server/src/server.rs")),
            "sanity: the scan reads every crate, not only this one: {:?}",
            files.len()
        );

        let parsed: Vec<(&PathBuf, syn::File)> = files
            .iter()
            .map(|file| {
                let source = std::fs::read_to_string(file).unwrap();
                (
                    file,
                    syn::parse_file(&source)
                        .unwrap_or_else(|e| panic!("parse {}: {}", file.display(), e)),
                )
            })
            .collect();
        let test_only: Vec<PathBuf> =
            parsed.iter().flat_map(|(file, syntax)| test_only_module_paths(file, syntax)).collect();
        assert!(
            test_only.iter().any(|path| path.ends_with("forklift/src/test_support.rs")),
            "sanity: an out-of-line test module is found: {:?}",
            test_only
        );

        let mut callers = TaintCallers::new(names);
        for (file, syntax) in &parsed {
            if test_only.iter().any(|path| file.starts_with(path)) {
                continue;
            }
            callers.file = file
                .strip_prefix(crates)
                .unwrap()
                .components()
                .map(|component| component.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            syn::visit::Visit::visit_file(&mut callers, syntax);
        }
        let mut found = callers.found;
        found.sort();
        found
    }

    /// The census of the taint family's callers: every non-test caller, in every crate's `src/`,
    /// of the record writer, heal's remainder writer and the funnel, as a literal multiset. A new
    /// direct caller of `record_taint` or `resolve_taints`, or a new way into the funnel that
    /// passes by its typed entries, turns it red; so does a new caller of the batch barrier. It
    /// sees what a source scan names, not what is reachable: a call through a function pointer
    /// stored elsewhere is outside it, and so is test code, which may call any of them.
    /// Revert: add a `record_taint` call to a non-test function under any crate's `src/` → red;
    /// add a `resolve_taints` call outside heal's five sites → red.
    #[test]
    fn the_taint_family_has_exactly_its_census_of_callers() {
        let found = census_of_non_test_mentions(&TAINT_FAMILY);

        let mut expected: Vec<(String, String, String)> = [
            // The one writer of a new record, from the end of a failed folder sync only.
            ("forklift-core/src/util/file_utils.rs", "taint_after_sync_failure", "record_taint"),
            // Heal's remainder writer, unchecked, from heal's five sites only.
            ("forklift-core/src/util/heal_utils.rs", "heal_if_tainted", "resolve_taints"),
            ("forklift-core/src/util/heal_utils.rs", "finish_clean_heal", "resolve_taints"),
            ("forklift-core/src/util/recovery_utils.rs", "run_pass", "resolve_taints"),
            ("forklift-core/src/util/recovery_utils.rs", "resolve_the_rest", "resolve_taints"),
            ("forklift-core/src/util/recovery_utils.rs", "rescan_torn_taint", "resolve_taints"),
            // Inside the funnel: its two untyped steps, from the typed folder syncs and from the
            // batch barrier.
            (
                "forklift-core/src/util/file_utils.rs",
                "sync_result_or_taint",
                "taint_after_sync_failure",
            ),
            (
                "forklift-core/src/util/file_utils.rs",
                "sync_dir_again_or_taint",
                "taint_after_sync_failure",
            ),
            (
                "forklift-core/src/util/file_utils.rs",
                "run_write_barrier",
                "taint_after_sync_failure",
            ),
            ("forklift-core/src/util/file_utils.rs", "sync_dir_or_taint", "sync_result_or_taint"),
            // The barrier's trailing folder sync and its re-check.
            ("forklift-core/src/util/file_utils.rs", "barrier_sync", "sync_result_or_taint"),
            // The batch barrier's two callers: a bulk-store session's finish and a write batch's.
            // Their lists hold bare paths; at this writing only write_file_atomically_as and
            // stage push into them, both from a DurablePath, and nothing here pins that.
            ("forklift-core/src/util/file_utils.rs", "run_barrier", "run_write_barrier"),
            ("forklift-core/src/util/file_utils.rs", "finish", "run_write_barrier"),
            // The funnel's callers.
            (
                "forklift-core/src/util/file_utils.rs",
                "write_file_atomically_as",
                "sync_dir_again_or_taint",
            ),
            (
                "forklift-core/src/util/file_utils.rs",
                "write_file_atomically_as",
                "sync_dir_or_taint",
            ),
            ("forklift-core/src/util/object_utils.rs", "store_object_stream", "sync_dir_or_taint"),
            ("forklift-core/src/util/bay_utils.rs", "write_bay_redirect", "sync_dir_or_taint"),
            // The pack folder's syncs, through the one helper that types their paths.
            (
                "forklift-core/src/util/pack_utils.rs",
                "sync_pack_folder_or_taint",
                "sync_dir_or_taint",
            ),
            (
                "forklift-core/src/util/pack_utils.rs",
                "import_transport_packs",
                "sync_pack_folder_or_taint",
            ),
            ("forklift-core/src/util/pack_utils.rs", "compact_held", "sync_pack_folder_or_taint"),
            (
                "forklift-core/src/util/pack_utils.rs",
                "adopt_index_less_pack",
                "sync_pack_folder_or_taint",
            ),
            (
                "forklift-core/src/util/pack_utils.rs",
                "sync_after_failed_publish",
                "sync_pack_folder_or_taint",
            ),
            (
                "forklift-core/src/util/pack_utils.rs",
                "write_signature_tables",
                "sync_pack_folder_or_taint",
            ),
            ("forklift-core/src/util/pack_utils.rs", "finish", "sync_pack_folder_or_taint"),
            // Heal's index rebuild, through the pack folder's form with no standing-taint re-check.
            (
                "forklift-core/src/util/pack_utils.rs",
                "sync_pack_folder_again_or_taint",
                "sync_dir_again_or_taint",
            ),
            (
                "forklift-core/src/util/pack_utils.rs",
                "publish_rebuilt_index",
                "sync_pack_folder_again_or_taint",
            ),
            (
                "forklift-core/src/util/pack_utils.rs",
                "rebuild_index",
                "sync_pack_folder_again_or_taint",
            ),
            ("forklift-core/src/util/pallet_utils.rs", "restore_copy", "sync_dir_again_or_taint"),
            // The removal of an empty folder chain at a copy path, compensating or not.
            (
                "forklift-core/src/util/pallet_utils.rs",
                "clear_copy_path",
                "sync_dir_again_or_taint",
            ),
            ("forklift-core/src/util/pallet_utils.rs", "clear_copy_path", "sync_dir_or_taint"),
            ("forklift-core/src/util/pallet_utils.rs", "unlink_ref", "sync_dir_or_taint"),
            ("forklift-core/src/util/ref_heal.rs", "sync_files_again", "sync_dir_again_or_taint"),
        ]
        .into_iter()
        .map(|(file, within, name)| (file.to_string(), within.to_string(), name.to_string()))
        .collect();
        expected.sort();

        assert_eq!(found, expected);
    }

    /// The census of the escape's callers: every non-test mention, in every crate's `src/`, of
    /// `DurablePath::outside_warehouse`, the one constructor that takes a caller's path, as a
    /// literal set. A new caller turns it red until it is added here. The scan is the one the
    /// taint family's census above runs, which finds its members.
    /// Revert: add an `outside_warehouse` mention to a non-test function → red.
    #[test]
    fn the_escape_has_exactly_its_census_of_callers() {
        let found = census_of_non_test_mentions(&["outside_warehouse"]);

        let expected: Vec<(String, String, String)> = [
            // A bay's redirect, written in its staging folder and synced at its place in the bay's
            // working directory.
            ("forklift-core/src/util/bay_utils.rs", "write_bay_redirect", "outside_warehouse"),
            ("forklift-core/src/util/bay_utils.rs", "write_bay_redirect", "outside_warehouse"),
            // The key-owner manifest, in the keys folder, which no warehouse root contains.
            ("forklift-core/src/util/sign_utils.rs", "record_key_owner", "outside_warehouse"),
        ]
        .into_iter()
        .map(|(file, within, name)| (file.to_string(), within.to_string(), name.to_string()))
        .collect();
        assert_eq!(found, expected);
    }
}
