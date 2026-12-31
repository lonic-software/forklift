use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

pub const FOLDER_NAME_FORKLIFT_ROOT: &str = ".forklift";
pub const FOLDER_NAME_OBJECTS_ROOT: &str = "objects";
pub const FOLDER_NAME_INVENTORY_ROOT: &str = "inventory";

/// The folder under the forklift root that holds the commit-graph shards (design note §B):
/// a derived, self-healing cache of the parcel DAG. Warehouse-global like `objects`, not
/// bay-local — ancestry is a property of the shared history, not of a bay's staging.
pub const FOLDER_NAME_GRAPH_ROOT: &str = "graph";

/// The folder under the forklift root that holds each named bay's local state (§7.5).
pub const FOLDER_NAME_BAYS_ROOT: &str = "bays";
pub const BYTE_NEW_LINE: u8 = 10;
pub const BYTE_SPACE: u8 = 32;
pub const BYTE_END_OF_TEXT: u8 = 3;
pub const BYTE_NULL: u8 = 0;

thread_local! {
    /// The warehouse root for storage-path resolution on this thread, when one is
    /// entered (see `StorageRootScope`).
    static STORAGE_ROOT: RefCell<Option<PathBuf>> = const { RefCell::new(None) };

    /// Bumped whenever this thread's storage-root *scope* changes (a `StorageRootScope`
    /// enter or exit). Half of the [`scope_fingerprint`] that lets storage-path helpers
    /// memoize the resolved root instead of rebuilding it on every object read.
    static SCOPE_GENERATION: Cell<u64> = const { Cell::new(0) };
}

/// Bumped whenever the process-global bay context changes ([`set_bay_context`]) — the other
/// half of [`scope_fingerprint`]. Global (not thread-local) so a bay change invalidates every
/// thread's memoized root, matching the bay context's own process-global scope.
static BAY_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Note this thread just changed its storage-root scope, so any memoized root is stale.
fn bump_scope_generation() {
    SCOPE_GENERATION.with(|generation| generation.set(generation.get().wrapping_add(1)));
}

/// A fingerprint of everything [`forklift_root`] depends on — the thread's scope generation and
/// the global bay generation. It changes iff the resolved root could have changed, so a helper
/// that caches `(fingerprint, root)` can return the cached root while the fingerprint holds and
/// safely recompute the moment it does not. Cheap: a thread-local read and one relaxed atomic
/// load, versus the `RwLock` read and path allocations `forklift_root` does.
pub fn scope_fingerprint() -> (u64, u64) {
    (SCOPE_GENERATION.with(|generation| generation.get()), BAY_GENERATION.load(Ordering::Relaxed))
}

/// An entered storage-root scope: while it is alive, `forklift_root()` resolves under
/// the given warehouse root on this thread. The previous scope is restored on drop.
///
/// The scope is thread-local and strictly synchronous: never hold a guard across an
/// `.await` (the task may resume on another thread), and never assume spawned tasks
/// (`TaskExecutor` workers included) inherit it. The CLI does not need scopes at all —
/// it enters the warehouse by changing the working directory once. The server head
/// enters a scope inside each blocking storage closure, which is what lets one process
/// serve more than one warehouse root.
pub struct StorageRootScope {
    previous: Option<PathBuf>,
}

impl StorageRootScope {
    /// Enter a storage-root scope for `root` on this thread.
    pub fn enter(root: &Path) -> StorageRootScope {
        let previous = STORAGE_ROOT.with(|cell| cell.replace(Some(normalize_root(root))));
        bump_scope_generation();

        StorageRootScope { previous }
    }
}

/// Strip a `\\?\` verbatim prefix from `path`, yielding the ordinary form. A no-op on
/// other platforms, and on a path that is not verbatim.
///
/// **The one copy of this rule.** `std::fs::canonicalize` returns *verbatim* paths on
/// Windows (`\\?\C:\…`, or `\\?\UNC\server\share`), and three unrelated things in this
/// repo break on them, each for its own reason:
///
/// * [`normalize_root`] — verbatim paths take their separators **literally**, so any forward
///   slash a path built on the storage root carries (a written-out relative path, a record's
///   `/`-keyed name) becomes a filename character and is rejected as invalid (os error 123).
/// * `commands::alias`'s shim — `cmd.exe` cannot execute a `\\?\`-prefixed path at all
///   ("The system cannot find the path specified").
/// * `config_utils`'s not-valid refusal — the one message whose whole job is naming a file
///   for a human to open in an editor.
///
/// Stripping unconditionally is deliberate (not e.g. via the `dunce` crate, which keeps the
/// verbatim form for long paths): the forward-slash model above is incompatible with *any*
/// verbatim root, and the other two callers want the human/shell-legible spelling regardless
/// of length. This was a private copy here plus a second one in `commands::alias`, the two
/// kept in step by a comment asking the next editor to do so; it is one function now so that
/// there is nothing to keep in step.
///
/// The prefix is stripped from the path's own UTF-16 units ([`strip_verbatim_units`]), never
/// from a lossy string of it: a name holding an unpaired surrogate would otherwise come back with
/// U+FFFD in its place, another folder.
#[cfg(windows)]
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    let units: Vec<u16> = path.as_os_str().encode_wide().collect();
    match strip_verbatim_units(&units) {
        Some(stripped) => PathBuf::from(std::ffi::OsString::from_wide(&stripped)),
        None => path.to_path_buf(),
    }
}

/// [`strip_verbatim_prefix`]'s rule over a Windows path's UTF-16 units: `\\?\UNC\server\…` becomes
/// `\\server\…`, `\\?\C:\…` becomes `C:\…`, and `None` means the path is not verbatim. Every unit
/// after the prefix is kept as it is, whether or not it is valid UTF-16. Built on every platform
/// so its tests run everywhere.
#[cfg_attr(not(windows), allow(dead_code))]
fn strip_verbatim_units(units: &[u16]) -> Option<Vec<u16>> {
    let wide = |text: &str| text.encode_utf16().collect::<Vec<u16>>();

    if let Some(rest) = units.strip_prefix(wide(r"\\?\UNC\").as_slice()) {
        let mut stripped = wide(r"\\");
        stripped.extend_from_slice(rest);
        Some(stripped)
    } else {
        units.strip_prefix(wide(r"\\?\").as_slice()).map(<[u16]>::to_vec)
    }
}

/// `path` as a Windows call made directly takes it: wide and NUL-ended. The plain form of a path
/// is refused from 260 units on, so a long one goes in its verbatim form, as in `std`'s own calls.
#[cfg(windows)]
pub(crate) fn wide_path(path: &Path) -> std::io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;

    let full: Vec<u16> = std::path::absolute(path)?.as_os_str().encode_wide().collect();
    let mut wide = verbatim_units(full);
    wide.push(0);

    Ok(wide)
}

/// The absolute Windows path `full` in its verbatim form if it is too long for the plain one: the
/// reverse of [`strip_verbatim_units`], built on every platform for the same reason.
#[cfg_attr(not(windows), allow(dead_code))]
fn verbatim_units(full: Vec<u16>) -> Vec<u16> {
    /// What `std` still passes plain: a folder's limit, 12 units below a file's.
    const LONGEST_PLAIN: usize = 247;

    let wide = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
    let prefixed = |prefix: &str, rest: &[u16]| [wide(prefix).as_slice(), rest].concat();

    if full.len() <= LONGEST_PLAIN
        || full.starts_with(&wide(r"\\?\"))
        || full.starts_with(&wide(r"\\.\"))
    {
        return full;
    }

    match full.strip_prefix(wide(r"\\").as_slice()) {
        Some(share) => prefixed(r"\\?\UNC\", share),
        None => prefixed(r"\\?\", &full),
    }
}

#[cfg(not(windows))]
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Normalize a storage root to a form the storage layer's path model can build on — see
/// [`strip_verbatim_prefix`], which owns the rule and the reason.
fn normalize_root(root: &Path) -> PathBuf {
    strip_verbatim_prefix(root)
}

impl Drop for StorageRootScope {
    fn drop(&mut self) {
        let previous = self.previous.take();
        STORAGE_ROOT.with(|cell| *cell.borrow_mut() = previous);
        bump_scope_generation();
    }
}

/// Capture this thread's entered storage-root scope, so a worker thread spawned to share
/// the work can adopt the *same* warehouse root. Storage-root scopes are thread-local and
/// are **not** inherited by spawned threads (see [`StorageRootScope`]), so a fan-out that
/// reads objects must re-enter this on each worker:
///
/// ```ignore
/// let scope_root = globals::current_scope_root();
/// std::thread::scope(|scope| {
///     scope.spawn(|| {
///         let _scope = scope_root.as_deref().map(StorageRootScope::enter);
///         // object reads here now resolve under the caller's warehouse root
///     });
/// });
/// ```
///
/// `None` means resolution is by working directory (the CLI) or by the process-global bay
/// context — both of which a spawned thread already sees — so the worker adopts nothing.
pub fn current_scope_root() -> Option<PathBuf> {
    STORAGE_ROOT.with(|cell| cell.borrow().clone())
}

/// A bay context (§7.5): the shared `.forklift` a bay borrows, the bay's own `.forklift` folder,
/// and the bay's name. A bay's working directory is *not* the warehouse, so unlike the main tree
/// its cwd cannot locate the shared `.forklift` — this records it. Process-global (not
/// thread-local) on purpose: the CLI's parallel walks (`TaskExecutor` workers) run on threads
/// that do not inherit thread-locals, and they must see the same shared root and bay.
struct BayContext {
    shared_forklift: PathBuf,
    working_forklift: PathBuf,
    name: String,
}

static BAY_CONTEXT: RwLock<Option<BayContext>> = RwLock::new(None);

/// Enter a bay for the rest of this process (the CLI sets this once, after discovery, when
/// it was invoked inside a bay). `shared_forklift` is the warehouse's `.forklift` folder
/// the bay shares; `working_forklift` is the bay's own `.forklift` folder in its working
/// directory (see [`working_forklift`]), absolute; `name` is the bay.
pub fn set_bay_context(shared_forklift: PathBuf, working_forklift: PathBuf, name: String) {
    *BAY_CONTEXT.write().expect("the bay context lock is poisoned") = Some(BayContext {
        shared_forklift: normalize_root(&shared_forklift),
        working_forklift: normalize_root(&working_forklift),
        name,
    });
    BAY_GENERATION.fetch_add(1, Ordering::Relaxed);
}

/// The active bay's name (`None` when running in the main working tree).
pub fn active_bay() -> Option<String> {
    BAY_CONTEXT
        .read()
        .expect("the bay context lock is poisoned")
        .as_ref()
        .map(|context| context.name.clone())
}

/// The `.forklift` folder of the active warehouse. Shared across bays: objects, refs
/// (pallets/meta), trust and configuration all live here.
///
/// Resolution order: a bay's shared `.forklift` (its cwd is the bay, not the warehouse);
/// otherwise the entered storage-root scope (the server); otherwise relative to the
/// working directory (the main CLI, which changes into the warehouse root at startup).
///
/// Every *shared* storage path must derive from this function, never from
/// `FOLDER_NAME_FORKLIFT_ROOT` directly — that keeps the storage layer root-relocatable.
/// Bay-*local* paths derive from [`bay_root`] instead.
pub fn forklift_root() -> PathBuf {
    if let Some(context) = BAY_CONTEXT.read().expect("the bay context lock is poisoned").as_ref() {
        return context.shared_forklift.clone();
    }

    STORAGE_ROOT.with(|cell| match cell.borrow().as_ref() {
        Some(root) => root.join(FOLDER_NAME_FORKLIFT_ROOT),
        None => PathBuf::from(FOLDER_NAME_FORKLIFT_ROOT),
    })
}

/// The root for *bay-local* storage — the inventory, current pallet, lock, parked and
/// consolidation state — so bays share one object store and one set of refs while each
/// keeps its own working state. The main working tree keeps this state directly in
/// `.forklift/`; a named bay keeps it under `.forklift/bays/<name>/`.
pub fn bay_root() -> PathBuf {
    match active_bay() {
        None => forklift_root(),
        Some(name) => forklift_root().join(FOLDER_NAME_BAYS_ROOT).join(name),
    }
}

/// The `.forklift` folder in the working tree's own root: a bay's own folder (which holds its
/// redirect), and [`forklift_root`] otherwise. It lives on the working tree's volume even when the
/// shared `.forklift` does not, so the probes that learn how that volume stamps times and keeps
/// the executable bit are written here. Nothing creates it on demand: a bay whose folder was
/// removed fails its probes rather than growing an empty `.forklift` that would read as a
/// warehouse.
pub fn working_forklift() -> PathBuf {
    if let Some(context) = BAY_CONTEXT.read().expect("the bay context lock is poisoned").as_ref() {
        return context.working_forklift.clone();
    }

    forklift_root()
}

/// The root folder of the active warehouse itself (see [`forklift_root`]) — for the
/// few root-level files that live next to `.forklift`, like the ignore file.
pub fn warehouse_root() -> PathBuf {
    STORAGE_ROOT.with(|cell| match cell.borrow().as_ref() {
        Some(root) => root.clone(),
        None => PathBuf::from("."),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a path too long for Windows' plain form changes, and it keeps what it names.
    #[test]
    fn a_long_windows_path_takes_its_verbatim_form() {
        let units = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
        let long = "n".repeat(250);

        for (full, expected) in [
            (r"C:\wh\a".to_string(), r"C:\wh\a".to_string()),
            (format!(r"C:\{}", "n".repeat(244)), format!(r"C:\{}", "n".repeat(244))),
            (format!(r"C:\{}", "n".repeat(245)), format!(r"\\?\C:\{}", "n".repeat(245))),
            (format!(r"C:\{long}"), format!(r"\\?\C:\{long}")),
            (format!(r"\\server\share\{long}"), format!(r"\\?\UNC\server\share\{long}")),
            (format!(r"\\?\C:\{long}"), format!(r"\\?\C:\{long}")),
            (format!(r"\\.\C:\{long}"), format!(r"\\.\C:\{long}")),
        ] {
            assert_eq!(String::from_utf16(&verbatim_units(units(&full))).unwrap(), expected);
        }
    }

    #[test]
    fn the_root_is_relative_without_a_scope() {
        assert_eq!(forklift_root(), PathBuf::from(".forklift"));
    }

    /// The leg of [`strip_verbatim_prefix`] that holds on every platform: a path that is not
    /// verbatim comes back untouched. Worth pinning on its own now that three unrelated
    /// callers — the storage root, the Windows shim and `config_utils`'s hand-edit refusal —
    /// pass ordinary paths through it on the way to something a user or a shell reads.
    #[test]
    fn an_ordinary_path_passes_through_unchanged() {
        for path in ["/warehouses/alpha", "relative/warehouse.toml", "."] {
            assert_eq!(strip_verbatim_prefix(Path::new(path)), PathBuf::from(path));
        }
    }

    /// The stripping itself, which only Windows can exercise — `canonicalize` returns the
    /// verbatim form there and nowhere else, and the function is deliberately a no-op
    /// elsewhere, so a cross-platform version of this test would assert the opposite thing on
    /// each platform. Runs on the Windows CI job; the `\\?\UNC\` case is included because it
    /// is the one that needs a different rewrite rather than a plain prefix removal.
    #[cfg(windows)]
    #[test]
    fn a_verbatim_path_loses_its_prefix() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\C:\warehouses\alpha")),
            PathBuf::from(r"C:\warehouses\alpha")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\server\share\alpha")),
            PathBuf::from(r"\\server\share\alpha")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"C:\warehouses\alpha")),
            PathBuf::from(r"C:\warehouses\alpha")
        );
    }

    /// The stripping rule over UTF-16 units, on every platform: the prefix goes, and every unit
    /// after it is kept as it was, an unpaired surrogate included (0xD800 here), so a verbatim root
    /// whose name is not valid Unicode is not rebuilt as another folder.
    #[test]
    fn a_verbatim_prefix_is_stripped_from_the_units_and_keeps_an_unpaired_surrogate() {
        let wide = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
        let with_surrogate = |prefix: &str| {
            let mut units = wide(prefix);
            units.extend([0xD800, u16::from(b'x')]);
            units
        };

        assert_eq!(
            strip_verbatim_units(&with_surrogate(r"\\?\C:\wh\")),
            Some(with_surrogate(r"C:\wh\"))
        );
        assert_eq!(
            strip_verbatim_units(&with_surrogate(r"\\?\UNC\server\share\")),
            Some(with_surrogate(r"\\server\share\"))
        );
        assert_eq!(
            strip_verbatim_units(&with_surrogate(r"C:\wh\")),
            None,
            "a path that is not verbatim"
        );
    }

    #[test]
    fn scopes_apply_nest_and_restore() {
        let _outer = StorageRootScope::enter(Path::new("/warehouses/alpha"));
        assert_eq!(forklift_root(), PathBuf::from("/warehouses/alpha/.forklift"));

        {
            let _inner = StorageRootScope::enter(Path::new("/warehouses/beta"));
            assert_eq!(forklift_root(), PathBuf::from("/warehouses/beta/.forklift"));
        }

        assert_eq!(forklift_root(), PathBuf::from("/warehouses/alpha/.forklift"));
    }

    #[test]
    fn scopes_are_thread_local() {
        let _scope = StorageRootScope::enter(Path::new("/warehouses/alpha"));

        let other = std::thread::spawn(forklift_root).join().unwrap();

        assert_eq!(other, PathBuf::from(".forklift"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_verbatim_prefix_is_stripped_on_entry() {
        // A verbatim root would make the forward-slash subpaths the storage layer
        // appends (`.forklift/objects`) invalid; the scope must strip the prefix so
        // `forklift_root()` is an ordinary path Windows accepts `/` in.
        let _drive = StorageRootScope::enter(Path::new(r"\\?\C:\wh"));
        assert_eq!(forklift_root(), PathBuf::from(r"C:\wh").join(FOLDER_NAME_FORKLIFT_ROOT));

        let _unc = StorageRootScope::enter(Path::new(r"\\?\UNC\server\share\wh"));
        assert_eq!(
            forklift_root(),
            PathBuf::from(r"\\server\share\wh").join(FOLDER_NAME_FORKLIFT_ROOT)
        );
    }
}
