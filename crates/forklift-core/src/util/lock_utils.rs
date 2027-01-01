use crate::error::{CoreError, RefusalCode};
use crate::globals::{bay_root, forklift_root};
use crate::util::file_utils;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// The name of the warehouse lock file (inside the forklift root folder).
const FILE_NAME_LOCK: &str = "lock";

/// The name of the shared object-store lock file (inside the forklift root folder).
const FILE_NAME_STORE_LOCK: &str = "store.lock";

/// The name of the serve lock file (inside the forklift root folder).
const FILE_NAME_SERVE_LOCK: &str = "serve.lock";

/// The name of the store-access lock sidecar (inside the forklift root folder). Never deleted.
const FILE_NAME_STORE_ACCESS_LOCK: &str = "store-access.lock";

/// The name of the ref lock sidecar (inside the shared forklift root folder). Never deleted.
const FILE_NAME_REF_LOCK: &str = "refs.lock";

/// The name of the parked-work lock sidecar, in the shared forklift root folder. Never deleted.
pub const FILE_NAME_PARKED_LOCK: &str = "parked.lock";

/// The name of the mirror lock sidecar (inside the shared forklift root folder). Never deleted.
pub const FILE_NAME_MIRROR_LOCK: &str = "mirror.lock";

/// The name of the origin-move lock sidecar (inside the shared forklift root folder). Never
/// deleted, read or written.
pub const FILE_NAME_MOVE_LOCK: &str = "origin-move.lock";

/// The name of the base-folder lock sidecar of a multi-warehouse server (inside the base folder).
/// Never deleted. It starts with a dot, which no warehouse id may, so it is never served as one.
pub const FILE_NAME_BASE_SERVE_LOCK: &str = ".forklift-server.lock";

/// The name of the format lease sidecar (inside the warehouse's forklift root folder, never a
/// bay's). Never read, written or deleted by Forklift.
pub const FILE_NAME_FORMAT_LOCK: &str = "format.lock";

/// A shared hold on a warehouse's format: while any process holds one, nothing can upgrade the
/// warehouse under it. Every process that opens a warehouse takes it before reading the format, and
/// keeps it until it exits (a server: for as long as it serves the warehouse), since a command that
/// passed the format gate goes on reading and writing records of that format for its whole run.
///
/// No existing lock serves: the warehouse lock is bay-local, and commands that only read hold
/// nothing. Like [`StoreAccessLock`] this is a *kernel* lock on a sidecar, so a process that dies
/// leaves nothing behind. Unlike it, a shared hold never waits: a warehouse being upgraded refuses.
/// Whether kernel locks hold on a network filesystem is unverified, so the lease only speaks for
/// the machine it is taken on.
#[derive(Debug)]
pub struct FormatLease {
    // Held only to keep the lock: closing the handle releases it.
    _file: std::fs::File,
}

impl FormatLease {
    /// Take the shared hold on the warehouse whose forklift root folder is `forklift`. Opens the
    /// sidecar read-only, since a warehouse may be readable by a user who cannot write it, and a
    /// kernel lock needs only a read handle. A sidecar that is missing is created again.
    ///
    /// # Returns
    /// * `Ok(FormatLease)` - The shared hold (released when dropped).
    /// * `Err(CoreError)`  - A `warehouse_upgrade_running` refusal when an upgrade holds it, a
    ///   `warehouse_lease_missing` refusal when it is missing and cannot be
    ///   created, or it could not be opened or locked.
    pub fn shared(forklift: &Path) -> Result<FormatLease, CoreError> {
        let (file, path) = open_format_sidecar(forklift)?;

        match file.try_lock_shared() {
            Ok(()) => Ok(FormatLease { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(CoreError::refusal(
                RefusalCode::WarehouseUpgradeRunning,
                format!(
                    "The warehouse at \"{}\" is being upgraded right now.",
                    warehouse_root_of(&path)
                ),
                "Wait for the upgrade to finish, then run the command again.",
            )),
            Err(std::fs::TryLockError::Error(e)) => Err(lock_error(&path, &e).into()),
        }
    }

    /// Take the exclusive hold an upgrade works under on the warehouse whose forklift root folder is
    /// `forklift`. It never waits: a warehouse anyone has open is refused, whoever holds it.
    ///
    /// # Returns
    /// * `Ok(FormatLease)` - The exclusive hold (released when dropped).
    /// * `Err(CoreError)`  - A `warehouse_in_use` refusal when any other process holds it, a
    ///   `warehouse_lease_missing` refusal when it is missing and cannot be
    ///   created, or it could not be opened or locked.
    pub fn exclusive(forklift: &Path) -> Result<FormatLease, CoreError> {
        let (file, path) = open_format_sidecar(forklift)?;

        match file.try_lock() {
            Ok(()) => Ok(FormatLease { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(CoreError::refusal(
                RefusalCode::WarehouseInUse,
                format!(
                    "The warehouse at \"{}\" is in use: another Forklift process has it open, a command in \
                    it or in one of its bays, a server serving it, or another upgrade.",
                    warehouse_root_of(&path)
                ),
                "Let every Forklift command working there finish and stop any server serving it, then run \
                the upgrade again.",
            )),
            Err(std::fs::TryLockError::Error(e)) => Err(lock_error(&path, &e).into()),
        }
    }

    /// Keep the hold until the process exits, when the kernel releases it. For a process that
    /// opens its warehouse once and works in it to the end; the handle is left open on purpose.
    pub fn hold_until_exit(self) {
        std::mem::forget(self);
    }
}

/// Open the format lease sidecar in the forklift root folder `forklift` read-only, creating it when
/// it is missing, and say where it is.
fn open_format_sidecar(forklift: &Path) -> Result<(std::fs::File, PathBuf), CoreError> {
    let path = absolute(forklift.join(FILE_NAME_FORMAT_LOCK));

    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create_format_sidecar(&path)?,
        Err(e) => {
            return Err(format!(
                "Error while opening the lock file \"{}\": {}",
                path.to_string_lossy(),
                e
            )
            .into());
        }
    };

    Ok((file, path))
}

/// Create the format lease sidecar at `path`, for [`FormatLease::shared`] and for prepare. One
/// already there is opened read-only, so a warehouse this user cannot write is not refused for a
/// lock it has.
fn create_format_sidecar(path: &Path) -> Result<std::fs::File, CoreError> {
    create_format_sidecar_with(path, open_writable_sidecar, |path: &Path| std::fs::File::open(path))
}

/// [`create_format_sidecar`] with its read-write and read-only opens passed in, so a test can
/// refuse them the way a read-only volume or a file's mode does.
fn create_format_sidecar_with(
    path: &Path,
    open_writable: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
    open_read_only: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> Result<std::fs::File, CoreError> {
    match open_writable(path) {
        Ok(file) => Ok(file),
        Err(e) if write_refused(&e) && path.is_file() => {
            Ok(open_read_only_after(path, &e, open_read_only)?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::ReadOnlyFilesystem => Err(CoreError::refusal(
            RefusalCode::WarehouseLeaseMissing,
            format!(
                "The warehouse at \"{}\" has no lock file \"{}\", and the volume it is on is mounted \
                read-only, so it cannot be created, and Forklift cannot keep the warehouse from being \
                upgraded while this command runs.",
                warehouse_root_of(path),
                path.to_string_lossy()
            ),
            "Create that empty file where the volume is mounted read-write, then run the command again.",
        )),
        Err(e) if write_refused(&e) => Err(CoreError::refusal(
            RefusalCode::WarehouseLeaseMissing,
            format!(
                "The warehouse at \"{}\" has no lock file \"{}\", and this user cannot create it, so \
                Forklift cannot keep the warehouse from being upgraded while this command runs.",
                warehouse_root_of(path),
                path.to_string_lossy()
            ),
            format!(
                "Create that empty file as a user who can write there, or restore write access to \"{}\".",
                path.parent().unwrap_or(path).to_string_lossy()
            ),
        )),
        Err(e) => {
            Err(format!("Error while creating the lock file \"{}\": {}", path.to_string_lossy(), e)
                .into())
        }
    }
}

/// Create the format lease sidecar in the forklift root folder `forklift`, if it is missing.
pub fn create_format_lock(forklift: &Path) -> Result<(), String> {
    create_format_sidecar(&absolute(forklift.join(FILE_NAME_FORMAT_LOCK)))
        .map(|_| ())
        .map_err(String::from)
}

/// An exclusive lock on the warehouse, held for the duration of a mutating command.
///
/// This is the staging-area atomicity story (see the design document): commands that
/// mutate the inventory, the object store bookkeeping or pallet refs take this lock, so
/// that e.g. `stack` can never read a staging area that another forklift process is
/// halfway through rewriting. Read-only commands (`store peek`, `stocktake`) do not take it —
/// at worst they report an in-flight intermediate state. Every process that fills a bay's
/// working directory holds that bay's lock, which is what lets [`WarehouseLock::acquire`] clear
/// the bay's assembly folder.
///
/// A *kernel* lock (`File::try_lock`) on the bay's sidecar `lock`, which is never deleted, like
/// [`StoreAccessLock`]. A process that dies holding it, however it dies, holds nothing: the
/// kernel releases the lock when the process's handle closes, so a hard kill leaves nothing that
/// refuses the next command. A command that finds it held does not wait: it is refused with a
/// `warehouse_locked` refusal.
pub struct WarehouseLock {
    // Held only to keep the lock: closing the handle releases it.
    _file: std::fs::File,
}

impl WarehouseLock {
    /// Acquire the warehouse lock without waiting. The current directory must be the warehouse
    /// root (see `warehouse_utils::enter_warehouse`). Once it is held, everything in the bay's
    /// assembly folder is removed as a leftover, so a process takes a bay's lock before it writes
    /// a working file.
    ///
    /// # Returns
    /// * `Ok(WarehouseLock)` - The acquired lock (released when dropped).
    /// * `Err(CoreError)`    - A `warehouse_locked` refusal when another forklift process holds
    ///   it, or the sidecar could not be opened or locked.
    pub fn acquire() -> Result<WarehouseLock, CoreError> {
        // The lock is bay-local: each bay serializes its own mutations independently. Pallet
        // refs are shared by every bay, so a ref write does not rely on this lock: it is a
        // compare-and-set (`pallet_utils::update_pallet_head_in`) under the shared `RefLock`.
        let path = absolute(bay_root().join(FILE_NAME_LOCK));
        let file = try_lock_sidecar(&path, || {
            CoreError::refusal(
                RefusalCode::WarehouseLocked,
                "Another forklift process that is still running holds the warehouse lock of this bay.",
                "Wait for the other forklift process to finish, then run the command again.",
            )
        })?;

        // Holding the lock is what makes anything in the bay's assembly folder a leftover.
        crate::util::shift_utils::clear_assembly_leftovers();
        Ok(WarehouseLock { _file: file })
    }
}

/// An exclusive lock on the **shared object store** — the objects, packs and commit-graph that
/// live at the warehouse root and are shared by every bay, as opposed to the bay-local
/// [`WarehouseLock`].
///
/// `compact` (and, later, `gc`/repack) take it so two bays — or two processes — cannot run
/// destructive store maintenance against the same loose/pack set at once and race each other's
/// deletions. It is deliberately a *distinct* lock from the bay lock: an ordinary mutating command
/// never takes it, while two compactions serialize even across bays that each hold their own bay
/// lock. It orders compaction against compaction only; ordering a full repack against the store's
/// writers is [`StoreAccessLock`]'s job.
///
/// Like the bay lock it is a kernel lock on a never-deleted sidecar (`store.lock`), so a holder
/// that dies holds nothing. It never waits: a taker that finds it held gets a `store_locked`
/// refusal.
pub struct StoreLock {
    // Held only to keep the lock: closing the handle releases it.
    _file: std::fs::File,
}

impl StoreLock {
    /// Acquire the shared object-store lock. Errors immediately (does not block) if another
    /// process or bay already holds it — the caller decides whether that is fatal (an explicit
    /// `compact`) or a reason to skip (auto-maintenance, which already ignores compaction errors).
    ///
    /// # Returns
    /// * `Ok(StoreLock)`  - The acquired lock (released when dropped).
    /// * `Err(CoreError)` - A `store_locked` refusal when another forklift process holds it, or
    ///   the sidecar could not be opened or locked.
    pub fn acquire() -> Result<StoreLock, CoreError> {
        // Shared across bays: the store lives at `forklift_root`, not `bay_root`.
        let path = absolute(forklift_root().join(FILE_NAME_STORE_LOCK));
        let file = try_lock_sidecar(&path, || {
            CoreError::refusal(
                RefusalCode::StoreLocked,
                format!(
                    "Another forklift process that is still running is maintaining the object store of the \
                warehouse at \"{}\".",
                    warehouse_root_of(&path)
                ),
                "Wait for that maintenance to finish, then run the command again.",
            )
        })?;

        Ok(StoreLock { _file: file })
    }
}

/// An exclusive lock marking a warehouse root as **served by a live server** (or held for the
/// duration of a serve-exclusive maintenance command).
///
/// The server head acquires it once at startup — for the single served root, or per warehouse in
/// multi-warehouse mode — and holds it while it serves that root: the whole process lifetime for
/// a single root, until the warehouse is let go as idle in multi-warehouse mode; `gc` acquires it for its
/// duration, and so does a full repack (`compact --all`, FORK-149), which drops every packed object
/// outside the live set with no grace period at all. That makes them mutually exclusive on a given
/// root: neither can sweep a live server's in-flight objects (a lift slower than the grace period —
/// or any lift, for a repack — would otherwise lose its staged objects and then fail its ref
/// update), and a second server accidentally started on the same root is refused up front, keeping
/// one serving process per root. `bundle` deliberately does *not* take it — it never deletes an
/// object, writes atomically, and a stale bundle is self-healing, so it is safe against a live server.
///
/// Distinct from [`StoreLock`], which serializes destructive store *maintenance* against itself
/// (compaction vs compaction) — a server never compacts, so it never takes that lock; this one is
/// the serve-vs-maintenance gate. It is not what orders a deleter against the objects a server
/// writes: a served warehouse also holds [`StoreAccessLock`] shared, which every deleter's
/// exclusive try refuses beside, scope prune included.
///
/// A kernel lock on a never-deleted sidecar (`serve.lock`), like the bay lock. A server that dies
/// holds nothing, however it dies, so a supervisor restarting a killed server is not refused, and
/// neither is a `gc` or a repack after it. A held lock means its holder is still running. A taker
/// that finds it held does not wait: it gets a `serve_locked` refusal.
pub struct ServeLock {
    // Held only to keep the lock: closing the handle releases it.
    _file: std::fs::File,

    /// The sidecar's absolute path, and the identity of the file locked there. The open file keeps
    /// that identity from being given to another.
    path: PathBuf,
    identity: (u64, u64),
}

impl ServeLock {
    /// Acquire the serve lock at the current storage root. Errors immediately (does not block) if
    /// another process already holds it — a live server on this root, or a `gc` or full repack
    /// already running against it.
    ///
    /// # Returns
    /// * `Ok(ServeLock)`  - The acquired lock (released when dropped).
    /// * `Err(CoreError)` - A `serve_locked` refusal when another forklift process holds it, or
    ///   the sidecar could not be opened or locked.
    pub fn acquire() -> Result<ServeLock, CoreError> {
        ServeLock::try_acquire().map_err(CoreError::Other)?
    }

    /// [`ServeLock::acquire`] for a caller that treats another holder apart from a failure.
    ///
    /// # Returns
    /// * `Ok(Ok(ServeLock))`    - The acquired lock (released when dropped).
    /// * `Ok(Err(CoreError))`   - The `serve_locked` refusal: another forklift process holds it.
    /// * `Err(String)`          - The sidecar could not be opened or locked.
    pub fn try_acquire() -> Result<Result<ServeLock, CoreError>, String> {
        // Lives at `forklift_root` (the shared store root), like the store lock: the server, `gc`
        // and a repack all enter the same storage-root scope, so they agree on the path.
        let path = absolute(forklift_root().join(FILE_NAME_SERVE_LOCK));
        let file = open_lock_sidecar(&path)?;

        match file.try_lock() {
            Ok(()) => {
                let identity = file_utils::get_device_and_inode_of(&file)?;

                Ok(Ok(ServeLock { _file: file, path, identity }))
            }
            Err(std::fs::TryLockError::WouldBlock) => Ok(Err(ServeLock::held_refusal(&path))),
            Err(std::fs::TryLockError::Error(e)) => Err(lock_error(&path, &e)),
        }
    }

    /// Whether the locked file is still the one at the sidecar's path. It is not once the
    /// warehouse's folder was deleted, or moved away and made again: this lock then holds nobody
    /// out of the folder there now.
    ///
    /// # Returns
    /// * `Err(String)` - The path could not be read, which says nothing about the lock.
    pub fn is_in_place(&self) -> Result<bool, String> {
        use std::io::ErrorKind;

        let metadata = match std::fs::metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return Ok(false);
            }
            Err(e) => {
                return Err(format!(
                    "Error while checking the lock file \"{}\": {}",
                    self.path.to_string_lossy(),
                    e
                ));
            }
        };

        Ok(file_utils::get_device_and_inode(&self.path, &metadata)? == self.identity)
    }

    /// The `serve_locked` refusal for the sidecar at `path`.
    fn held_refusal(path: &Path) -> CoreError {
        CoreError::refusal(
            RefusalCode::ServeLocked,
            format!(
                "Another forklift process that is still running holds the warehouse root at \"{}\": a \
                server serving it, or a gc, a full repack or another operation that must not run beside \
                a server.",
                warehouse_root_of(path)
            ),
            "Stop the server serving it, or wait for the other operation to finish, then run the command again.",
        )
    }
}

/// A lock refusal with the operation it refused named first, keeping its code and next step: a
/// caller that wrapped the refusal's text in its own (`format!("Refusing to …: {}", e)`) would lose
/// the code on the way to the failure document.
pub fn refusing_to(what: &str, error: CoreError) -> CoreError {
    match error {
        CoreError::Refusal { code, message, next_step, details } => CoreError::Refusal {
            code,
            message: format!("Refusing to {}: {}", what, message),
            next_step,
            details,
        },
        CoreError::Other(message) => CoreError::Other(format!("Refusing to {}: {}", what, message)),
    }
}

/// A store-wide **reader/writer** lock ordering every writer of the shared object store against
/// every operation that deletes objects on a liveness or scope decision. This is the shared hold:
/// writers hold it together; [`StoreAccessExclusive`] is the deleters' side.
///
/// A writer's dedup ("this object is present, skip the write") says nothing about whether the
/// object is *live*: unreachable garbage stays present until a deleter removes it. A deleter
/// computes its keep-set once and then deletes everything outside it — a full repack
/// (`pack_utils::compact` with `all`), the loose sweep (`gc_utils::collect_garbage`) and
/// scope prune. Without an order between the two, a writer in another bay can dedup against an
/// object the deleter has already excluded, publish a root that references it, and be left with
/// a dangling reference when the deletion lands. Holding this lock shared across the writer's
/// whole decide-then-publish window, and exclusive from before the keep-set is computed until the
/// deletions end, orders the two.
///
/// Who holds which side:
/// * **shared, waiting** — every CLI command that takes the warehouse lock, except `compact` and
///   `scope prune`, which host deleters (a process's own shared hold refuses its own exclusive
///   try). Taken right after the bay lock, so the order is always bay lock first and no cycle is
///   possible; released before auto-maintenance, which may repack.
/// * **shared, try** — a server, for every warehouse it serves, for as long as it keeps that
///   warehouse live; and
///   incremental compaction (explicit or automatic), which moves loose objects into a pack and
///   deletes the loose copies, so it must not interleave with a deleter's loose deletions.
/// * **exclusive, try** — the deleters, at the deleter itself so no caller can forget it.
///
/// Like every lock in this module, this is a *kernel* lock (`File::lock_shared` / `File::try_lock`:
/// `flock` on Unix, `LockFileEx` on Windows) on a sidecar that is never deleted. A hard-killed
/// holder leaves nothing stale, because the kernel drops the lock with the process. That is what
/// makes it safe for a writer to *wait*:
/// a wait can only end, never hang on a dead holder. Deleters never wait on anything a writer
/// holds, so the waits cannot deadlock. The sidecar is never read or written, so Windows'
/// mandatory locking blocks nothing else.
pub struct StoreAccessLock {
    // Held only to keep the lock: closing the handle releases it.
    _file: std::fs::File,
}

impl StoreAccessLock {
    /// Take the shared hold at the current storage root, waiting while a deleter holds it
    /// exclusively. Tries first; only when that would block is `on_wait` called — once, before
    /// the wait — so the caller can say why it is waiting (core never prints).
    ///
    /// # Returns
    /// * `Ok(StoreAccessLock)` - The shared hold (released when dropped).
    /// * `Err(String)`         - The sidecar could not be opened or locked.
    pub fn shared(on_wait: impl FnOnce()) -> Result<StoreAccessLock, String> {
        let (file, path) = open_store_access_sidecar()?;

        match file.try_lock_shared() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                on_wait();
                file.lock_shared().map_err(|e| lock_error(&path, &e))?;
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(lock_error(&path, &e)),
        }

        Ok(StoreAccessLock { _file: file })
    }

    /// Take the shared hold at the current storage root without waiting: refused while a deleter
    /// holds it exclusively. For the server, which must not block a runtime thread, and for
    /// incremental compaction, which is maintenance and is retried later rather than waiting.
    ///
    /// # Returns
    /// * `Ok(StoreAccessLock)` - The shared hold (released when dropped).
    /// * `Err(String)`         - A deleter is running on this store, or the sidecar could not be
    ///   opened or locked.
    pub fn try_shared() -> Result<StoreAccessLock, String> {
        StoreAccessLock::try_shared_or_held()?
    }

    /// [`StoreAccessLock::try_shared`] for a caller that treats a deleter's hold apart from a
    /// failure: one that waits out the hold, but must not report a sidecar it cannot open as one.
    ///
    /// # Returns
    /// * `Ok(Ok(StoreAccessLock))` - The shared hold (released when dropped).
    /// * `Ok(Err(String))`         - A deleter holds the store exclusively: why, naming the
    ///   warehouse whose sidecar was tried.
    /// * `Err(String)`             - The sidecar could not be opened or locked.
    pub fn try_shared_or_held() -> Result<Result<StoreAccessLock, String>, String> {
        let (file, path) = open_store_access_sidecar()?;

        match file.try_lock_shared() {
            Ok(()) => Ok(Ok(StoreAccessLock { _file: file })),
            Err(std::fs::TryLockError::WouldBlock) => Ok(Err(format!(
                "Object-store maintenance (a full repack, gc or scope prune) is running on the \
                warehouse at \"{}\". Try again once it finishes.",
                warehouse_root_of(&path)
            ))),
            Err(std::fs::TryLockError::Error(e)) => Err(lock_error(&path, &e)),
        }
    }

    /// Take the exclusive hold at the current storage root, for an operation that deletes objects
    /// on a liveness or scope decision. Never waits: refused while any other holder exists, shared
    /// or exclusive — including a shared hold this same process took on another open file.
    ///
    /// # Returns
    /// * `Ok(StoreAccessExclusive)` - The exclusive hold (released when dropped).
    /// * `Err(String)`              - Another forklift process is using the store, or the sidecar
    ///   could not be opened or locked.
    pub fn try_exclusive() -> Result<StoreAccessExclusive, String> {
        StoreAccessLock::try_exclusive_or_held()?
    }

    /// [`StoreAccessLock::try_exclusive`] for a caller that treats another holder apart from a
    /// failure: one that leaves its deletion owed while the store is in use, but must not report a
    /// sidecar it cannot open or lock as a holder.
    ///
    /// # Returns
    /// * `Ok(Ok(StoreAccessExclusive))` - The exclusive hold (released when dropped).
    /// * `Ok(Err(String))`              - Another holder exists: why, naming the warehouse whose
    ///   sidecar was tried.
    /// * `Err(String)`                  - The sidecar could not be opened or locked.
    pub fn try_exclusive_or_held() -> Result<Result<StoreAccessExclusive, String>, String> {
        let (file, path) = open_store_access_sidecar()?;

        match file.try_lock() {
            Ok(()) => Ok(Ok(StoreAccessExclusive { _file: file })),
            Err(std::fs::TryLockError::WouldBlock) => Ok(Err(format!(
                "Another forklift process is using the object store of the warehouse at \"{}\" \
                (a command in another bay, a server serving it, or other maintenance). Try again \
                once it finishes.",
                warehouse_root_of(&path)
            ))),
            Err(std::fs::TryLockError::Error(e)) => Err(lock_error(&path, &e)),
        }
    }
}

/// The exclusive side of [`StoreAccessLock`], held by a deleter from before its keep-set is
/// computed until its deletions end. Functions that delete on a keep-set take a reference to it,
/// so the type proves the caller holds the guard.
pub struct StoreAccessExclusive {
    // Held only to keep the lock: closing the handle releases it.
    _file: std::fs::File,
}

/// `OPEN_MAX` from macOS's `<sys/syslimits.h>`, which the `libc` crate does not export: the first
/// limit tried when macOS refuses the hard limit (an unlimited one).
#[cfg(target_os = "macos")]
const MACOS_OPEN_MAX: libc::rlim_t = 10240;

/// Raise this process's soft limit on open files toward its hard limit. A server keeps a serve
/// lock, a store-access hold and a format lease (three open files) per warehouse it serves, for as
/// long as it serves it, so in multi-warehouse mode the count grows with the warehouses served, and the default soft limit
/// (256 on macOS) is far below what the hard limit allows. Tries the hard limit, then searches for
/// the largest limit below it the kernel accepts (on macOS, whose kernel also caps the limit at
/// `kern.maxfilesperproc`, trying `OPEN_MAX` first when it is above the current limit); never
/// lowers the limit. Best-effort: a limit that cannot be read or raised is left as it is. A no-op
/// off Unix, which has no such per-process soft limit.
///
/// # Returns
/// The soft limit in force afterwards, or `None` when there is none to read (off Unix, or
/// `getrlimit` failed).
pub fn raise_open_file_limit() -> Option<u64> {
    #[cfg(unix)]
    {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: `getrlimit` writes into the `rlimit` it is given and reads nothing else.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
            return None;
        }

        let hard = limit.rlim_max;
        #[cfg(target_os = "macos")]
        let fallback = Some(MACOS_OPEN_MAX);
        #[cfg(not(target_os = "macos"))]
        let fallback = None;

        let reached = largest_accepted_limit(limit.rlim_cur, hard, fallback, |target| {
            let raised = libc::rlimit { rlim_cur: target, rlim_max: hard };
            // SAFETY: `setrlimit` only reads the `rlimit` it is given.
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 }
        });
        Some(reached)
    }
    #[cfg(not(unix))]
    None
}

/// The search behind [`raise_open_file_limit`], apart from the kernel so it can be tested against
/// any ceiling: `accept` sets a soft limit and says whether the kernel took it. Tries `hard`, then
/// `fallback` (capped at `hard`), then searches between the largest accepted limit and the
/// smallest refused one. Only limits above `current` are ever tried, so the limit never drops.
///
/// # Returns
/// The limit in force at the end: the largest one accepted, or `current` if none was.
#[cfg(unix)]
fn largest_accepted_limit(
    current: libc::rlim_t,
    hard: libc::rlim_t,
    fallback: Option<libc::rlim_t>,
    mut accept: impl FnMut(libc::rlim_t) -> bool,
) -> libc::rlim_t {
    let mut try_raise = |target: libc::rlim_t| target > current && accept(target);
    if try_raise(hard) {
        return hard;
    }

    // The largest limit known to be accepted, and the smallest known to be refused.
    let (mut accepted, mut refused) = (current, hard);
    if let Some(start) = fallback.map(|start| start.min(hard)).filter(|&start| start > current) {
        if try_raise(start) {
            accepted = start;
        } else {
            refused = start;
        }
    }
    while refused > accepted && refused - accepted > 1 {
        let middle = accepted + (refused - accepted) / 2;
        if try_raise(middle) {
            accepted = middle;
        } else {
            refused = middle;
        }
    }

    accepted
}

/// The lock a multi-warehouse server holds on its base folder for as long as it runs, so one base
/// folder is served by at most one server process. Per-warehouse serve locks cannot give that: a
/// second server on the same base would only collide warehouse by warehouse, and the work a server
/// does in the base folder itself (warehouse creation, and sweeping what an interrupted creation
/// left behind) assumes no other server is doing it at the same time.
///
/// A *kernel* lock (`File::try_lock`) on a sidecar that is never deleted, like
/// [`StoreAccessLock`], so a hard-killed server leaves nothing stale that would refuse its restart.
pub struct BaseServeLock {
    // Held only to keep the lock: closing the handle releases it.
    _file: std::fs::File,
}

impl BaseServeLock {
    /// Take the lock on `base` without waiting.
    ///
    /// # Returns
    /// * `Ok(BaseServeLock)` - The lock (released when dropped).
    /// * `Err(String)`       - Another server holds it, or the sidecar could not be opened or
    ///   locked.
    pub fn try_acquire(base: &Path) -> Result<BaseServeLock, String> {
        let path = absolute(base.join(FILE_NAME_BASE_SERVE_LOCK));
        let file = open_lock_sidecar(&path)?;

        match file.try_lock() {
            Ok(()) => Ok(BaseServeLock { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(format!(
                "Another forklift server is already serving the warehouses folder \"{}\".",
                base.to_string_lossy()
            )),
            Err(std::fs::TryLockError::Error(e)) => Err(lock_error(&path, &e)),
        }
    }
}

/// The lock a git mirror run holds for its whole run (§9.8): the mirror repository
/// (`.forklift/mirror.git`) and the mirror roots record are shared by every bay, so two runs, from
/// any bays, never write them at once.
///
/// A *kernel* lock (`File::try_lock`) on a sidecar in the shared forklift root that is never
/// deleted, like [`StoreAccessLock`], so a killed run leaves nothing stale. A run that finds it
/// held does not wait: it reports the mirror busy.
pub struct MirrorLock {
    // Held only to keep the lock: closing the handle releases it.
    _file: std::fs::File,
}

impl MirrorLock {
    /// Take the mirror lock without waiting.
    ///
    /// # Returns
    /// * `Ok(Some(MirrorLock))` - The lock (released when dropped).
    /// * `Ok(None)`             - Another mirror run holds it.
    /// * `Err(String)`          - If the sidecar could not be opened or locked.
    pub fn try_acquire() -> Result<Option<MirrorLock>, String> {
        let path = absolute(forklift_root().join(FILE_NAME_MIRROR_LOCK));
        let file = open_lock_sidecar(&path)?;

        match file.try_lock() {
            Ok(()) => Ok(Some(MirrorLock { _file: file })),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(e)) => Err(lock_error(&path, &e)),
        }
    }
}

/// The lock a move of a partial warehouse's origin holds for its whole run, and that `remote abort`
/// takes too: the move's intent ([`origin_move`](crate::util::origin_move)) names one owner at a
/// time, and a holder of this lock knows that any intent it finds belongs to a move that is no
/// longer running.
///
/// A *kernel* lock on a sidecar in the shared forklift root that is never deleted, read or
/// written, like [`MirrorLock`], so a killed move leaves nothing stale. A move that finds it held
/// does not wait: another move is running.
pub struct MoveLock {
    // Held only to keep the lock: closing the handle releases it.
    _file: std::fs::File,
}

impl MoveLock {
    /// Take the move lock without waiting.
    ///
    /// # Returns
    /// * `Ok(Some(MoveLock))` - The lock (released when dropped).
    /// * `Ok(None)`           - Another move holds it.
    /// * `Err(String)`        - If the sidecar could not be opened or locked.
    pub fn try_acquire() -> Result<Option<MoveLock>, String> {
        let path = absolute(forklift_root().join(FILE_NAME_MOVE_LOCK));
        let file = open_lock_sidecar(&path)?;

        match file.try_lock() {
            Ok(()) => Ok(Some(MoveLock { _file: file })),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(e)) => Err(lock_error(&path, &e)),
        }
    }
}

/// An exclusive lock on the pallet refs (user and meta) and the trust anchor that every bay of a
/// warehouse shares, held for a read → compare → write and no longer.
///
/// The bay lock ([`WarehouseLock`]) is bay-local, so it cannot order two bays' ref writes; this
/// lock lives in the shared forklift root (`forklift_root()/refs.lock`), which is the same file
/// from every bay. It is a kernel lock on a never-deleted sidecar, like [`StoreAccessLock`], so a
/// hard-killed holder leaves nothing stale and a writer may wait. A ref write's hold spans the
/// reads of the refs (and anchor) the write's decision consumed, then one durable write (its
/// fsyncs included) — or, for a trust install, the anchor write and the office write of that one
/// install — and nothing else, so the wait is short and is not announced; a holder stalled inside
/// a write stalls every ref writer. A sealed-object record write holds it longest: it re-reads
/// the whole record, and a compaction rewrites it, so that wait grows with the record. A trust
/// install and a levelling of the trust file's copy judge the copy under it, which verifies the
/// office's history where this process has not verified it yet.
///
/// It also orders the fetched-heads ledger of a sparse warehouse
/// ([`fetch_ledger`](crate::util::fetch_ledger)) against the ref writes and the fetch scope: a
/// scoped fetch records its head, and re-checks the scope when its transfer completes, under it;
/// a ref write records a head it leaves unreached in the same hold as the write, and re-reads the
/// scope its closure check ran against; `scope fetch` compares and writes the scope and the ledger
/// under it.
/// None of them holds it across a transfer or a walk. It also serializes the read-modify-write of
/// the held-heads record ([`held_heads`](crate::util::held_heads)), which walks history before
/// taking it, and every write to the sealed-object record
/// ([`sealed_utils`](crate::util::sealed_utils)), which re-reads the record under it.
///
/// It is not reentrant: a thread that holds it must not take it again (on Unix a second open
/// file description conflicts with the first, and on Windows a lock is per handle). Only the
/// ref compare-and-set (which writes and clears tombstones in its hold), the trust install, the
/// levelling of the trust file's copy, `heal`'s
/// restage of a ref or the anchor, the scoped fetch's record and re-check, `scope fetch`'s commit, the
/// held-heads write, a sealed-object record write, a withheld-record write, the first served mark,
/// and a tombstone drop and a redaction deletion's chunk-list digest fill (each taken inside its
/// serve lock) take it, and none of them calls another: work inside a hold uses the lock-free variants, which take the held lock as
/// an argument.
pub struct RefLock {
    // Held only to keep the lock: closing the handle releases it.
    _file: std::fs::File,
    // Whose hold this is.
    holder: Holder,
    // Not `Send`: the hold is counted against the thread that took it, so it stays there.
    _thread_bound: std::marker::PhantomData<*const ()>,
}

/// A [`RefLock`]'s holder: the thread that took it, and the sidecar's absolute path.
type Holder = (std::thread::ThreadId, PathBuf);

/// How many [`RefLock`]s each thread of this process took, by sidecar path. Counted against the
/// taking thread, so a lock dropped on another thread still clears its own count.
static REF_LOCKS_HELD: std::sync::LazyLock<std::sync::Mutex<HashMap<Holder, usize>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

impl RefLock {
    /// Count a hold this thread just took on the sidecar at `path`.
    fn held(file: std::fs::File, path: PathBuf) -> RefLock {
        let holder = (std::thread::current().id(), path);
        *REF_LOCKS_HELD
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(holder.clone())
            .or_default() += 1;
        RefLock { _file: file, holder, _thread_bound: std::marker::PhantomData }
    }

    /// Whether this thread holds the active warehouse's ref lock, so that taking it again would
    /// wait on itself: the cache-miss refill, which writes the sealed-object record, does not run
    /// then. Another thread's hold is waited out like any other holder's.
    pub(crate) fn held_by_this_thread() -> bool {
        let holder =
            (std::thread::current().id(), absolute(forklift_root().join(FILE_NAME_REF_LOCK)));
        REF_LOCKS_HELD
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&holder)
            .is_some_and(|held| *held > 0)
    }
}

impl Drop for RefLock {
    fn drop(&mut self) {
        let mut held = REF_LOCKS_HELD.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(count) = held.get_mut(&self.holder) {
            *count -= 1;

            if *count == 0 {
                held.remove(&self.holder);
            }
        }
    }
}

impl RefLock {
    /// Take the ref lock of the active warehouse, waiting while another thread or process holds
    /// it. The forklift root folder must exist.
    ///
    /// # Returns
    /// * `Ok(RefLock)` - The acquired lock (released when dropped).
    /// * `Err(String)` - The sidecar could not be opened or locked.
    pub fn acquire() -> Result<RefLock, String> {
        RefLock::acquire_in(&forklift_root())
    }

    /// [`RefLock::acquire`] for the warehouse whose forklift root is `root`, for a caller that
    /// was handed the root explicitly (heal's restage).
    pub fn acquire_in(root: &Path) -> Result<RefLock, String> {
        let path = absolute(root.join(FILE_NAME_REF_LOCK));

        let file = open_lock_sidecar(&path)?;
        file.lock().map_err(|e| lock_error(&path, &e))?;

        Ok(RefLock::held(file, path))
    }

    /// Take the ref lock of the active warehouse without waiting, for a caller that must not block
    /// on another holder.
    ///
    /// # Returns
    /// As [`RefLock::try_acquire_in`].
    pub fn try_acquire() -> Result<Option<RefLock>, String> {
        RefLock::try_acquire_in(&forklift_root())
    }

    /// Take the ref lock of the warehouse whose forklift root is `root` without waiting, for a
    /// caller that must not block on a bay (the server's first serve of a root) and for a test that
    /// checks the lock is held.
    ///
    /// # Returns
    /// * `Ok(Some(RefLock))` - The lock was free, and is now held.
    /// * `Ok(None)`          - Another thread or process holds it.
    /// * `Err(String)`       - The sidecar could not be opened or locked.
    pub(crate) fn try_acquire_in(root: &Path) -> Result<Option<RefLock>, String> {
        let path = absolute(root.join(FILE_NAME_REF_LOCK));
        let file = open_lock_sidecar(&path)?;

        match file.try_lock() {
            Ok(()) => Ok(Some(RefLock::held(file, path))),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(e)) => Err(lock_error(&path, &e)),
        }
    }
}

/// The lock over the warehouse's parked-work record (`park_utils`), shared by every bay: a kernel
/// lock on the never-deleted sidecar `forklift_root()/parked.lock`, like [`RefLock`], so a
/// hard-killed holder leaves nothing stale and a writer waits. It is the innermost lock: a holder
/// takes no other lock inside it and reaches no network, so whatever it needs from an origin is
/// fetched before it takes the lock. A holder keeps it across one read of the record, the writes
/// that decision makes, and the record's write; for a pop those writes include applying the parked
/// changes to the working tree and staging them, so two bays never both apply one park. Readers
/// that only read the record take no lock: it is replaced whole and atomically.
///
/// It is not reentrant, so a thread that holds it is refused a second hold rather than left
/// waiting on itself.
pub struct ParkedLock {
    // Held only to keep the lock: closing the handle releases it.
    _file: std::fs::File,
    // Not `Send`: the hold is counted against the thread that took it.
    _thread_bound: std::marker::PhantomData<*const ()>,
}

thread_local! {
    /// Whether this thread holds a [`ParkedLock`].
    static PARKED_LOCK_HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl ParkedLock {
    /// Take the parked-work lock of the active warehouse, waiting while another thread or process
    /// holds it. The forklift root folder must exist.
    ///
    /// # Returns
    /// * `Ok(ParkedLock)` - The acquired lock (released when dropped).
    /// * `Err(String)`    - This thread holds it already, or the sidecar could not be opened or
    ///   locked.
    pub fn acquire() -> Result<ParkedLock, String> {
        if PARKED_LOCK_HELD.with(|held| held.get()) {
            return Err(
                "The parked-work lock is not taken again by the thread that holds it.".to_string()
            );
        }

        let path = absolute(forklift_root().join(FILE_NAME_PARKED_LOCK));
        let file = open_lock_sidecar(&path)?;
        file.lock().map_err(|e| lock_error(&path, &e))?;
        PARKED_LOCK_HELD.with(|held| held.set(true));

        Ok(ParkedLock { _file: file, _thread_bound: std::marker::PhantomData })
    }

    /// Take the parked-work lock without waiting, for a test that checks it is held.
    ///
    /// # Returns
    /// * `Ok(Some(ParkedLock))` - The lock was free, and is now held.
    /// * `Ok(None)`             - Another thread or process holds it.
    /// * `Err(String)`          - The sidecar could not be opened or locked.
    pub fn try_acquire() -> Result<Option<ParkedLock>, String> {
        let path = absolute(forklift_root().join(FILE_NAME_PARKED_LOCK));
        let file = open_lock_sidecar(&path)?;

        match file.try_lock() {
            Ok(()) => {
                PARKED_LOCK_HELD.with(|held| held.set(true));
                Ok(Some(ParkedLock { _file: file, _thread_bound: std::marker::PhantomData }))
            }
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(e)) => Err(lock_error(&path, &e)),
        }
    }
}

impl Drop for ParkedLock {
    fn drop(&mut self) {
        PARKED_LOCK_HELD.with(|held| held.set(false));
    }
}

/// Open (creating if needed) the store-access sidecar at the current storage root, at an absolute
/// path. The forklift root folder must exist.
fn open_store_access_sidecar() -> Result<(std::fs::File, PathBuf), String> {
    let path = absolute(forklift_root().join(FILE_NAME_STORE_ACCESS_LOCK));
    let file = open_lock_sidecar(&path)?;

    Ok((file, path))
}

/// Open (creating if needed) the sidecar of a kernel lock. A sidecar is never deleted, so it
/// outlives the process that created it, and on a shared warehouse it may belong to a user whose
/// file mode leaves it read-only to us, or sit on a volume mounted read-only. On a local volume a
/// kernel lock needs only a read handle, so a read-write open refused for either reason falls back
/// to a read-only one rather than locking that user out. On Linux's NFS client, which runs `flock`
/// as a POSIX lock (flock(2)) unless the mount sets `local_lock=flock`, an exclusive lock needs a
/// write handle (fcntl(2), `EBADF`), so there the exclusive side may still fail, as a fault.
fn open_lock_sidecar(path: &Path) -> Result<std::fs::File, String> {
    open_lock_sidecar_with(path, open_writable_sidecar, |path: &Path| std::fs::File::open(path))
}

/// [`open_lock_sidecar`] with its read-write and read-only opens passed in, so a test can refuse
/// them the way a read-only volume or a file's mode does.
fn open_lock_sidecar_with(
    path: &Path,
    open_writable: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
    open_read_only: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> Result<std::fs::File, String> {
    match open_writable(path) {
        Err(e) if write_refused(&e) && path.is_file() => {
            open_read_only_after(path, &e, open_read_only)
        }
        opened => opened.map_err(|e| {
            format!("Error while opening the lock file \"{}\": {}", path.to_string_lossy(), e)
        }),
    }
}

/// Open a lock sidecar for reading and writing, creating it when it is missing.
fn open_writable_sidecar(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)
}

/// Open the lock sidecar at `path` with `open_read_only`, after its read-write open was refused
/// with `refused`. When that fails too, both errors are named.
fn open_read_only_after(
    path: &Path,
    refused: &std::io::Error,
    open_read_only: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> Result<std::fs::File, String> {
    open_read_only(path).map_err(|e| format!(
        "Error while opening the lock file \"{}\": it cannot be opened for writing ({}), and opening it \
        read-only failed: {}",
        path.to_string_lossy(), refused, e
    ))
}

/// Whether an open for writing was refused because this user may not write the file (its mode) or
/// nobody may (a read-only volume: `EROFS` on Unix, `ERROR_WRITE_PROTECT` on Windows). A read-only
/// open of the same file can still succeed.
fn write_refused(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
    )
}

/// What [`probe_holder`] found on a kernel lock's sidecar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockProbe {
    /// Another handle holds the lock.
    Held,
    /// Nothing holds it, or the sidecar is missing.
    Free,
    /// The sidecar could not be opened, read or tried, or is not a file, for this reason, so
    /// whether anything holds it cannot be told.
    Unknown(String),
}

/// Whether another handle — in this process or another — holds the kernel lock on the sidecar at
/// `path`, which [`WarehouseLock`] takes. A missing sidecar is held by nothing. Only a refused try
/// is a holder: a sidecar that cannot be opened or read, one that is not a file once opened, or a
/// try that fails with an error, is
/// [`LockProbe::Unknown`], never either answer. The probe never creates the sidecar. It tries the
/// lock *shared*, which an exclusive holder refuses, and releases it at once: for that instant a
/// command taking the lock exclusively is refused as if another forklift process held it, and
/// running it again succeeds.
pub fn probe_holder(path: &Path) -> LockProbe {
    let sidecar = match std::fs::File::open(path) {
        Ok(sidecar) => sidecar,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return LockProbe::Free,
        Err(e) => {
            return LockProbe::Unknown(format!(
                "Error while opening the lock file \"{}\": {}",
                path.to_string_lossy(),
                e
            ));
        }
    };

    // A read-only open and a lock both succeed on a folder on Unix, while the lock itself opens its
    // sidecar for writing and fails there: an opened sidecar that is not a file is a fault, not a
    // free lock.
    match sidecar.metadata() {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => {
            return LockProbe::Unknown(format!(
                "The lock file \"{}\" is not a file",
                path.to_string_lossy()
            ));
        }
        Err(e) => {
            return LockProbe::Unknown(format!(
                "Error while reading the lock file \"{}\": {}",
                path.to_string_lossy(),
                e
            ));
        }
    }

    match sidecar.try_lock_shared() {
        Ok(()) => LockProbe::Free,
        Err(std::fs::TryLockError::WouldBlock) => LockProbe::Held,
        Err(std::fs::TryLockError::Error(e)) => LockProbe::Unknown(lock_error(path, &e)),
    }
}

/// Open the sidecar at `path` (creating it if needed) and take its kernel lock without waiting.
/// `refused` builds the refusal for a lock another handle holds, in this process or another.
fn try_lock_sidecar(
    path: &Path,
    refused: impl FnOnce() -> CoreError,
) -> Result<std::fs::File, CoreError> {
    let file = open_lock_sidecar(path)?;

    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(refused()),
        Err(std::fs::TryLockError::Error(e)) => Err(lock_error(path, &e).into()),
    }
}

fn lock_error(path: &Path, error: &std::io::Error) -> String {
    format!("Error while locking \"{}\": {}", path.to_string_lossy(), error)
}

/// The warehouse root a sidecar in the forklift root folder belongs to, for messages.
fn warehouse_root_of(sidecar: &Path) -> String {
    sidecar.parent().and_then(Path::parent).unwrap_or(sidecar).to_string_lossy().into_owned()
}

/// An exclusive lock serializing every edit of one **configuration file**, held for one
/// load → edit → write and no longer.
///
/// Like the other locks here, this is a *kernel* lock (`File::lock`: `flock` on Unix,
/// `LockFileEx` on Windows) on a sidecar `<config file>.lock` that is never deleted, so a
/// hard-killed holder leaves nothing stale: the kernel drops the lock with the process. Unlike the
/// warehouse, store and serve locks, a second writer **waits** instead of failing: config edits
/// are short, and the cost of refusing is high (operator identity is minted on first use by any
/// command).
///
/// The lock is on a sidecar, never the config file itself: a write replaces the config by rename,
/// so a lock on the old file would exclude nothing, and on Windows the lock may be mandatory and
/// would then block the readers, which deliberately take no lock.
///
/// A thread holds at most one config lock at a time and runs no other config operation while
/// holding it, so two config locks can never deadlock.
pub struct ConfigFileLock {
    // Held only to keep the lock: closing the handle releases it.
    _file: std::fs::File,
}

impl ConfigFileLock {
    /// Acquire the edit lock for the configuration file at `config_path`, waiting while another
    /// thread or process holds it. The folder of `config_path` must exist.
    ///
    /// # Returns
    /// * `Ok(ConfigFileLock)` - The acquired lock (released when dropped).
    /// * `Err(String)`        - The sidecar could not be opened or locked.
    pub fn acquire(config_path: &Path) -> Result<ConfigFileLock, String> {
        let path = config_lock_path(config_path)?;

        let file = open_lock_sidecar(&path)?;
        file.lock().map_err(|e| lock_error(&path, &e))?;

        Ok(ConfigFileLock { _file: file })
    }
}

/// The sidecar lock file of a configuration file: `<config file>.lock`, beside it.
fn config_lock_path(config_path: &Path) -> Result<PathBuf, String> {
    let file_name = config_path.file_name().ok_or_else(|| {
        format!("Cannot lock \"{}\": it has no file name.", config_path.to_string_lossy())
    })?;

    let mut lock_name = file_name.to_os_string();
    lock_name.push(".lock");

    Ok(config_path.with_file_name(lock_name))
}

/// Resolve a path against the current directory when it is relative, so it stays valid if
/// the working directory later changes.
fn absolute(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        std::env::current_dir().map(|cwd| cwd.join(&path)).unwrap_or(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::globals::StorageRootScope;

    /// The parked-work lock is one per warehouse: a second open file, standing in for another
    /// bay's process, is refused while it is held and granted once it is dropped, and the thread
    /// that holds it cannot take it again. Revert the reentry check and the second `acquire`
    /// waits on itself forever instead of refusing.
    #[test]
    fn the_parked_lock_is_one_per_warehouse_and_never_taken_twice_by_its_holder() {
        let temp = std::env::temp_dir().join(format!("forklift-parkedlock-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(temp.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&temp);

        let held = ParkedLock::acquire().expect("the first hold");
        assert!(
            ParkedLock::try_acquire().unwrap().is_none(),
            "another open file is refused while held"
        );
        let error = ParkedLock::acquire().err().expect("the holder cannot take it again");
        assert!(error.contains("not taken again"), "{}", error);
        drop(held);

        let again =
            ParkedLock::try_acquire().unwrap().expect("free once the first hold is dropped");
        drop(again);
        ParkedLock::acquire().expect("and the thread may take it again once it let go");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    #[test]
    fn the_store_lock_is_exclusive_and_releases_on_drop() {
        let temp = std::env::temp_dir().join(format!("forklift-storelock-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        // The shared lock lives in `forklift_root` (the `.forklift` folder), which must exist for
        // its sidecar.
        std::fs::create_dir_all(temp.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&temp);

        let first = StoreLock::acquire().expect("the first acquire succeeds");
        assert!(
            StoreLock::acquire().is_err(),
            "a second store lock must be refused while the first is held",
        );
        drop(first);
        StoreLock::acquire().expect("after the first is dropped the lock is free again");

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// Writers share the store; a deleter's exclusive try is refused beside any of them; a
    /// writer's try is refused beside a deleter, and its waiting acquire announces the wait once
    /// and is granted when the deleter releases. Separate open files stand in for separate
    /// processes: the kernel lock is per open file.
    #[test]
    fn store_access_is_shared_among_writers_and_exclusive_against_deleters() {
        let temp =
            std::env::temp_dir().join(format!("forklift-storeaccess-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(temp.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&temp);

        let first = StoreAccessLock::shared(|| panic!("an uncontended shared hold must not wait"))
            .expect("the first writer");
        let second = StoreAccessLock::try_shared().expect("a second writer shares the store");
        let error = match StoreAccessLock::try_exclusive() {
            Ok(_) => panic!("a deleter must be refused while a writer holds the store"),
            Err(error) => error,
        };
        assert!(
            error.contains("using the object store"),
            "the refusal names the contention: {}",
            error
        );
        drop(first);
        assert!(
            StoreAccessLock::try_exclusive().is_err(),
            "one remaining writer still refuses a deleter"
        );
        drop(second);

        let deleter = StoreAccessLock::try_exclusive()
            .expect("a deleter runs once no writer holds the store");
        assert!(
            StoreAccessLock::try_shared().is_err(),
            "a server's try is refused while a deleter runs"
        );
        assert!(StoreAccessLock::try_exclusive().is_err(), "two deleters never run together");

        let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
        let root = temp.clone();
        let writer = std::thread::spawn(move || {
            let _scope = StorageRootScope::enter(&root);
            StoreAccessLock::shared(move || waiting_tx.send(()).unwrap()).map(|_| ())
        });
        waiting_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("a writer blocked by a deleter announces its wait");
        drop(deleter);
        writer.join().unwrap().expect("the waiting writer is granted once the deleter releases");

        assert!(
            temp.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)
                .join(FILE_NAME_STORE_ACCESS_LOCK)
                .is_file(),
            "the sidecar stays: it is never deleted"
        );

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// One base folder, one server: a second hold on it is refused while the first lives, and
    /// taken once it is dropped. The lock is per open file, so this holds within one process too.
    #[test]
    fn a_base_folder_serve_lock_admits_one_holder() {
        let base = std::env::temp_dir().join(format!("forklift-base-lock-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();

        let first = BaseServeLock::try_acquire(&base).unwrap();
        let refused = BaseServeLock::try_acquire(&base).err().expect("a second holder is refused");
        assert!(refused.contains("Another forklift server"), "{}", refused);

        drop(first);
        let _again = BaseServeLock::try_acquire(&base).expect("released with its holder");

        drop(_again);
        let _ = crate::util::file_utils::remove_dir_all(&base);
    }

    /// The open-file search against a fake kernel: it lands on the largest limit the ceiling
    /// allows, from below or above the fallback, and never tries a limit at or under the current
    /// one — including when the current limit is already above the fallback, where a search that
    /// started from the fallback would run downward.
    #[cfg(unix)]
    #[test]
    fn the_open_file_search_finds_the_largest_accepted_limit_and_never_lowers() {
        let search = |current, hard, fallback, ceiling| {
            let mut tried = Vec::new();
            let mut limit = current;
            let final_limit = largest_accepted_limit(current, hard, fallback, |target| {
                tried.push(target);
                let ok = target <= ceiling;
                if ok {
                    limit = target;
                }
                ok
            });
            assert!(
                tried.iter().all(|&target| target > current),
                "tried a limit at or under the current one: {:?}",
                tried
            );
            assert_eq!(final_limit, limit, "the result is the limit in force");
            final_limit
        };
        let infinity = libc::RLIM_INFINITY;

        assert_eq!(search(256, 65536, None, 65536), 65536, "the hard limit, when accepted");
        assert_eq!(search(256, infinity, Some(10240), 8000), 8000, "a ceiling under the fallback");
        assert_eq!(
            search(256, infinity, Some(10240), 245760),
            245760,
            "a ceiling over the fallback"
        );
        assert_eq!(search(1024, 4096, None, 3000), 3000, "a ceiling under a finite hard limit");
        assert_eq!(
            search(1_048_576, infinity, Some(10240), 245760),
            1_048_576,
            "a current limit above everything the kernel accepts stays"
        );
        assert_eq!(search(256, 256, Some(10240), infinity), 256, "nothing to raise");
    }

    /// A sidecar another user created can be read-only to this one. Taking either side of the lock
    /// needs only a read handle, so a read-only sidecar must not lock this user out of the store.
    /// The read-only permission stands in for another owner's file mode.
    #[test]
    fn a_read_only_store_access_sidecar_still_locks_both_ways() {
        let temp =
            std::env::temp_dir().join(format!("forklift-storeaccess-ro-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(temp.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let sidecar =
            temp.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT).join(FILE_NAME_STORE_ACCESS_LOCK);
        std::fs::write(&sidecar, b"").unwrap();
        let mut permissions = std::fs::metadata(&sidecar).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&sidecar, permissions.clone()).unwrap();

        let writer = StoreAccessLock::try_shared();
        let writer_ok = writer.is_ok();
        drop(writer);
        let deleter = StoreAccessLock::try_exclusive();
        let deleter_ok = deleter.is_ok();
        drop(deleter);

        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&sidecar, permissions).unwrap();
        crate::util::file_utils::remove_dir_all(&temp).ok();

        assert!(writer_ok, "a writer takes the shared side through a read-only sidecar");
        assert!(deleter_ok, "a deleter takes the exclusive side through a read-only sidecar");
    }

    /// A format lock that is missing and cannot be created is refused, and the way out depends on
    /// why: a user who may not write the folder needs one who may, while on a volume mounted
    /// read-only nobody can, so the step is to create it where the volume is writable. One that is
    /// there is opened read-only instead, and when that fails too, both errors are named.
    #[test]
    fn a_missing_format_lock_names_the_way_out_its_refusal_allows() {
        let temp =
            std::env::temp_dir().join(format!("forklift-format-erofs-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let missing = temp.join(FILE_NAME_FORMAT_LOCK);
        let present = temp.join("present.lock");
        std::fs::write(&present, b"").unwrap();
        let refused = |kind: std::io::ErrorKind| {
            move |_: &Path| -> std::io::Result<std::fs::File> { Err(std::io::Error::from(kind)) }
        };
        let read = |path: &Path| std::fs::File::open(path);

        let volume = create_format_sidecar_with(
            &missing,
            refused(std::io::ErrorKind::ReadOnlyFilesystem),
            read,
        );
        let mode = create_format_sidecar_with(
            &missing,
            refused(std::io::ErrorKind::PermissionDenied),
            read,
        );
        let there = create_format_sidecar_with(
            &present,
            refused(std::io::ErrorKind::ReadOnlyFilesystem),
            read,
        )
        .map(|file| file.try_lock_shared().is_ok());
        let neither = create_format_sidecar_with(
            &present,
            refused(std::io::ErrorKind::ReadOnlyFilesystem),
            refused(std::io::ErrorKind::PermissionDenied),
        );
        crate::util::file_utils::remove_dir_all(&temp).ok();

        assert!(
            matches!(there, Ok(true)),
            "a format lock there on a read-only volume is opened read-only and locks: {:?}",
            there.err()
        );
        let volume_refusal =
            std::io::Error::from(std::io::ErrorKind::ReadOnlyFilesystem).to_string();
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied).to_string();
        match neither {
            Err(CoreError::Other(e)) => assert!(
                e.contains(&volume_refusal) && e.contains(&denied),
                "a format lock neither open can take names both refusals, got: {}",
                e
            ),
            other => {
                panic!("a format lock neither open can take is a fault, got: {:?}", other.err())
            }
        }

        match volume {
            Err(CoreError::Refusal {
                code: RefusalCode::WarehouseLeaseMissing,
                message,
                next_step,
                ..
            }) => {
                assert!(
                    message.contains("read-only"),
                    "the refusal says the volume is read-only: {}",
                    message
                );
                assert!(
                    next_step.contains("mounted read-write"),
                    "on a read-only volume the step is a writable mount: {}",
                    next_step
                );
                assert!(
                    !next_step.contains("as a user who can write there"),
                    "not another user: {}",
                    next_step
                );
            }
            other => panic!(
                "a format lock missing on a read-only volume is refused, got: {:?}",
                other.err()
            ),
        }
        match mode {
            Err(CoreError::Refusal {
                code: RefusalCode::WarehouseLeaseMissing, next_step, ..
            }) => assert!(
                next_step.contains("as a user who can write there"),
                "a mode refusal asks for a user who can write: {}",
                next_step
            ),
            other => {
                panic!("a format lock this user cannot create is refused, got: {:?}", other.err())
            }
        }
    }

    /// On a volume mounted read-only, the read-write open of a sidecar that is there is refused for
    /// the volume, not the file's mode, and a read-only open still gives a handle that takes either
    /// side of a kernel lock. Where the sidecar is missing, or is not a file, there is nothing to
    /// open read-only, and the refusal is the error. Where the read-only open fails too, both
    /// errors are named. The refusals are injected, as a read-only volume reports them, since
    /// mounting one needs privileges a test does not have.
    #[test]
    fn a_sidecar_on_a_read_only_volume_is_opened_read_only_only_when_it_is_a_file() {
        let temp =
            std::env::temp_dir().join(format!("forklift-sidecar-erofs-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(temp.join("folder.lock")).unwrap();
        let sidecar = temp.join("present.lock");
        std::fs::write(&sidecar, b"").unwrap();
        let read_only_volume = |_: &Path| -> std::io::Result<std::fs::File> {
            Err(std::io::Error::from(std::io::ErrorKind::ReadOnlyFilesystem))
        };
        let read = |path: &Path| std::fs::File::open(path);
        let unreadable = |_: &Path| -> std::io::Result<std::fs::File> {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        };

        let present = open_lock_sidecar_with(&sidecar, read_only_volume, read);
        let (shared, exclusive) = match &present {
            Ok(file) => {
                let shared = file.try_lock_shared().is_ok();
                let _ = file.unlock();
                (shared, file.try_lock().is_ok())
            }
            Err(_) => (false, false),
        };
        drop(present);
        let missing = open_lock_sidecar_with(&temp.join("missing.lock"), read_only_volume, read);
        let folder = open_lock_sidecar_with(&temp.join("folder.lock"), read_only_volume, read);
        let neither = open_lock_sidecar_with(&sidecar, read_only_volume, unreadable);
        crate::util::file_utils::remove_dir_all(&temp).ok();

        assert!(
            shared,
            "a sidecar on a read-only volume is opened read-only and takes the shared side"
        );
        assert!(exclusive, "and the exclusive side");
        let refusal = std::io::Error::from(std::io::ErrorKind::ReadOnlyFilesystem).to_string();
        for (what, opened) in [("a missing sidecar", missing), ("a folder in its place", folder)] {
            match opened {
                Err(e) => assert!(
                    e.contains(&refusal),
                    "{} reports the volume's refusal, got: {}",
                    what,
                    e
                ),
                Ok(_) => panic!("{} on a read-only volume is opened anyway", what),
            }
        }
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied).to_string();
        match neither {
            Err(e) => assert!(
                e.contains(&refusal) && e.contains(&denied),
                "a sidecar neither open can take names both refusals, got: {}",
                e
            ),
            Ok(_) => panic!("a sidecar that cannot be read is opened anyway"),
        }
    }

    #[test]
    fn the_serve_lock_is_exclusive_releases_on_drop_and_is_distinct_from_the_store_lock() {
        let temp = std::env::temp_dir().join(format!("forklift-servelock-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(temp.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&temp);

        let first = ServeLock::acquire().expect("the first serve-lock acquire succeeds");
        assert!(
            ServeLock::acquire().is_err(),
            "a second serve lock must be refused while the first is held (a live server, or a \
             gc/bundle already running, blocks the other)",
        );
        // The serve lock and the store lock are different files: a compaction and a running server
        // are independent concerns and must be able to coexist.
        let store = StoreLock::acquire()
            .expect("the store lock is a distinct file — holding the serve lock must not block it");
        drop(store);

        drop(first);
        let again =
            ServeLock::acquire().expect("after the first is dropped the serve lock is free again");

        // A lock on a file no longer at its path, gone or another's, is not in place.
        let sidecar =
            temp.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT).join(FILE_NAME_SERVE_LOCK);
        assert_eq!(again.is_in_place(), Ok(true));
        crate::util::file_utils::remove_file(&sidecar).unwrap();
        assert_eq!(again.is_in_place(), Ok(false));
        std::fs::write(&sidecar, b"").unwrap();
        assert_eq!(again.is_in_place(), Ok(false));

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }

    /// Each of the three refusing locks is a kernel lock on a sidecar that stays: while one is
    /// held, a second taker is refused with that lock's own code and a next step that removes
    /// nothing, and any other handle's try on the sidecar is refused by the kernel; once it is
    /// dropped, the sidecar is still there and the lock is free. A sidecar that cannot be opened at
    /// all is an error, never that lock's refusal: nothing holds it, and waiting would not help.
    #[test]
    fn each_refusing_lock_is_a_kernel_lock_on_a_sidecar_that_stays() {
        let temp =
            std::env::temp_dir().join(format!("forklift-kernel-locks-{}", std::process::id()));
        let _ = crate::util::file_utils::remove_dir_all(&temp);
        std::fs::create_dir_all(temp.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&temp);
        let forklift = temp.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT);

        type Take = fn() -> Result<Box<dyn std::any::Any>, CoreError>;
        let cases: [(&str, &str, Take); 3] = [
            ("lock", "warehouse_locked", || {
                WarehouseLock::acquire().map(|l| Box::new(l) as Box<dyn std::any::Any>)
            }),
            ("store.lock", "store_locked", || {
                StoreLock::acquire().map(|l| Box::new(l) as Box<dyn std::any::Any>)
            }),
            ("serve.lock", "serve_locked", || {
                ServeLock::acquire().map(|l| Box::new(l) as Box<dyn std::any::Any>)
            }),
        ];
        for (file, code, take) in cases {
            let sidecar = forklift.join(file);
            let held =
                take().unwrap_or_else(|e| panic!("{}: the first acquire succeeds: {}", file, e));

            match take() {
                Err(CoreError::Refusal { code: refused, message, next_step, .. }) => {
                    assert_eq!(refused.as_str(), code, "{}", file);
                    for text in [&message, &next_step] {
                        assert!(
                            !text.to_lowercase().contains("remov"),
                            "{}: {:?} names a removal",
                            file,
                            text
                        );
                    }
                }
                Err(other) => {
                    panic!("{}: a held lock is refused with a code, not {:?}", file, other)
                }
                Ok(_) => {
                    panic!("{}: a second acquire must be refused while the first is held", file)
                }
            }
            let other_handle =
                std::fs::OpenOptions::new().read(true).write(true).open(&sidecar).unwrap();
            assert!(
                matches!(other_handle.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
                "{}: the kernel refuses another handle while the lock is held",
                file,
            );
            drop(other_handle);

            drop(held);
            assert!(sidecar.exists(), "{}: dropping the lock leaves its sidecar in place", file);
            drop(take().unwrap_or_else(|e| panic!("{}: free again once dropped: {}", file, e)));

            // A sidecar that cannot be opened (here a folder in its place, which every platform
            // refuses to open as a file, standing in for a full or read-only volume) is no holder:
            // the error names the file and the system's reason, and never the lock's code.
            crate::util::file_utils::remove_file(&sidecar).unwrap();
            std::fs::create_dir(&sidecar).unwrap();
            match take() {
                Err(CoreError::Other(message)) => assert!(
                    message.contains("Error while opening the lock file")
                        && message.contains(&*sidecar.to_string_lossy()),
                    "{}: the error names the sidecar it could not open: {}",
                    file,
                    message,
                ),
                Err(other) => {
                    panic!("{}: an unopenable sidecar is refused as if held: {:?}", file, other)
                }
                Ok(_) => panic!("{}: a folder in the sidecar's place cannot be locked", file),
            }
            crate::util::file_utils::remove_dir(&sidecar).unwrap();
        }

        crate::util::file_utils::remove_dir_all(&temp).ok();
    }
}
