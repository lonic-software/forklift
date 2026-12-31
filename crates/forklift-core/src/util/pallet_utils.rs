use crate::error::{CoreError, RefusalCode};
use crate::globals::{bay_root, forklift_root};
use crate::util::scope_utils::PathScope;
use crate::util::sealed_utils::Tolerated;
use crate::util::taint_utils::{Checkout, DurablePath};
use crate::util::{file_utils, object_utils};
use std::path::{Path, PathBuf};

/// The folder inside the forklift root that holds the *user* pallet ref files (branches).
/// Each pallet is a file named after the pallet, containing the hash of its head parcel
/// (followed by a new line). Pallet names may contain `/`, which maps to subfolders.
pub(crate) const FOLDER_NAME_PALLETS_ROOT: &str = "pallets";

/// The folder inside the forklift root that holds the *meta* pallet ref files: real
/// pallets (they hash, sign and transport like any other) that carry tracked metadata
/// rather than working-directory content — the office (users + keys) today, post-metadata
/// and provenance later. Kept in their own namespace so no user pallet
/// name is ever reserved (DESIGN.html §3.3). Mirrors git's `refs/heads/*` vs `refs/notes/*`.
pub(crate) const FOLDER_NAME_META_ROOT: &str = "meta";

/// The folder inside the forklift root that holds each meta ref's copy: a second record of its
/// head, the same bytes as the ref in the same format, written by every head change of it (see
/// [`write_head_locked`]). It sits outside the meta folder, so listing the meta pallets never
/// takes a copy for a pallet.
pub(crate) const FOLDER_NAME_META_COPY_ROOT: &str = "meta-copy";

/// The folder inside the forklift root that holds each user pallet ref's copy, spelled as the
/// pallets folder spells the ref (each `/`-separated part of the name a folder): a second record
/// of its head, written by every head change of it, as a meta ref's copy is (see
/// [`write_head_locked`]). Heal sets it to an intact ref's bytes (`ref_heal`); no ref is rebuilt
/// from it yet.
pub(crate) const FOLDER_NAME_PALLETS_COPY_ROOT: &str = "pallets-copy";

/// The character that qualifies a meta pallet in a revision/wire reference (`@office`).
/// A bare name is always a user pallet; user names can never start with `@`
/// (see [`validate_pallet_name`]), so the qualifier is unambiguous.
pub const META_QUALIFIER: char = '@';

/// The bay-local file that holds the bay's position: its current pallet and the parcel its files
/// stand on (see [`BayPosition`]).
pub const FILE_NAME_POSITION: &str = "position";

/// The bay-local copy of the position file, written after it with the same bytes: the witness
/// `heal` rebuilds a lost or damaged position from (see [`write_position_for`]).
pub const FILE_NAME_POSITION_COPY: &str = "position-copy";

/// The name of the default pallet (used when a warehouse is prepared).
pub const DEFAULT_PALLET_NAME: &str = "main";

/// The two pallet namespaces: user pallets (branches) and meta pallets (tracked
/// metadata). They share one ref space split into two storage folders; only the
/// namespace decides where a ref lives and how it is addressed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PalletNamespace {
    /// Working-directory branches — the pallets users create and stack on.
    User,
    /// Tracked-metadata pallets (the office, and future meta pallets).
    Meta,
}

impl PalletNamespace {
    /// The storage folder (under the forklift root) this namespace's refs live in.
    fn folder_name(self) -> &'static str {
        match self {
            PalletNamespace::User => FOLDER_NAME_PALLETS_ROOT,
            PalletNamespace::Meta => FOLDER_NAME_META_ROOT,
        }
    }
}

/// A namespaced reference to a pallet: which namespace, and the bare (validated) name.
/// This is the parsed form of a revision/wire string — `main` is `(User, "main")`,
/// `@office` is `(Meta, "office")`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PalletRef {
    pub namespace: PalletNamespace,
    pub name: String,
}

impl PalletRef {
    /// A reference to a user pallet.
    pub fn user(name: impl Into<String>) -> Self {
        PalletRef { namespace: PalletNamespace::User, name: name.into() }
    }

    /// A reference to a meta pallet.
    pub fn meta(name: impl Into<String>) -> Self {
        PalletRef { namespace: PalletNamespace::Meta, name: name.into() }
    }

    /// Parse a reference string: a leading [`META_QUALIFIER`] selects the meta
    /// namespace, anything else is a user pallet. The bare name is validated.
    ///
    /// # Arguments
    /// * `reference` - The reference string (`main`, `feature/x`, `@office`).
    ///
    /// # Returns
    /// * `Ok(PalletRef)` - The parsed, name-validated reference.
    /// * `Err(String)`   - If the bare name is not a valid pallet name.
    pub fn parse(reference: &str) -> Result<Self, String> {
        let (namespace, name) = match reference.strip_prefix(META_QUALIFIER) {
            Some(rest) => (PalletNamespace::Meta, rest),
            None => (PalletNamespace::User, reference),
        };

        validate_pallet_name(name)?;

        Ok(PalletRef { namespace, name: name.to_string() })
    }

    /// The reference string form (the wire and display form): meta pallets carry the
    /// qualifier, user pallets are bare. Round-trips with [`PalletRef::parse`].
    pub fn to_wire(&self) -> String {
        match self.namespace {
            PalletNamespace::User => self.name.clone(),
            PalletNamespace::Meta => format!("{}{}", META_QUALIFIER, self.name),
        }
    }
}

/// Get the path of a namespace's pallets folder.
///
/// # Arguments
/// * `namespace` - The pallet namespace.
///
/// # Returns
/// * `PathBuf` - The path of the folder (relative to the warehouse root).
fn get_namespace_folder(namespace: PalletNamespace) -> PathBuf {
    forklift_root().join(namespace.folder_name())
}

/// Get the path of the (user) pallets folder.
///
/// # Returns
/// * `PathBuf` - The path of the pallets folder (relative to the warehouse root).
pub fn get_pallets_folder() -> PathBuf {
    get_namespace_folder(PalletNamespace::User)
}

/// Get the path of the active bay's position file. The position is bay-local: each bay stands on
/// its own pallet and base.
fn get_position_path() -> PathBuf {
    bay_root().join(FILE_NAME_POSITION)
}

/// Get the path of the ref file of the given pallet, in the given namespace.
/// The name must already be validated (see [`validate_pallet_name`]).
///
/// # Arguments
/// * `namespace` - The pallet namespace.
/// * `name`      - The name of the pallet.
///
/// # Returns
/// * `PathBuf` - The path of the pallet's ref file (which may not exist yet).
pub(crate) fn get_pallet_ref_path(namespace: PalletNamespace, name: &str) -> PathBuf {
    let mut path = get_namespace_folder(namespace);

    for component in name.split('/') {
        path.push(component);
    }

    path
}

/// Refuse `doing` (a write of meta pallet `name`'s ref or copy) unless `name` is a meta pallet
/// this forklift knows. Nothing has been written when it refuses.
fn refuse_unknown_meta_pallet(name: &str, doing: &str) -> Result<(), String> {
    match crate::util::meta_tree::check_meta_pallet_name(name) {
        Ok(()) => Ok(()),
        Err(_) => Err(format!(
            "Refusing to {}: @{} is not a meta pallet this forklift knows. It may have been written \
            by a newer forklift; upgrade to change it. Nothing was written.",
            doing, name
        )),
    }
}

/// The final path of a write or a removal of pallet `name`'s ref in `namespace`: the
/// [`DurablePath`] of [`get_pallet_ref_path`]'s file. A meta pallet's name must be one of
/// [`META_PALLET_NAMES`](crate::util::meta_tree::META_PALLET_NAMES); a debug build refuses any
/// other.
pub(crate) fn ref_durable_path(namespace: PalletNamespace, name: &str) -> DurablePath {
    match namespace {
        PalletNamespace::User => DurablePath::pallet_ref(name),
        PalletNamespace::Meta => DurablePath::meta_ref(name),
    }
}

/// The path of pallet `name`'s ref's copy in `namespace`: a user ref's under
/// [`FOLDER_NAME_PALLETS_COPY_ROOT`], a meta ref's under [`FOLDER_NAME_META_COPY_ROOT`].
pub(crate) fn copy_durable_path(namespace: PalletNamespace, name: &str) -> DurablePath {
    match namespace {
        PalletNamespace::User => DurablePath::pallet_copy(name),
        PalletNamespace::Meta => DurablePath::meta_copy(name),
    }
}

/// Get the path of the copy of meta pallet `name`'s ref (see [`FOLDER_NAME_META_COPY_ROOT`]).
/// The name must already be validated.
pub(crate) fn get_meta_copy_path(name: &str) -> PathBuf {
    let mut path = forklift_root().join(FOLDER_NAME_META_COPY_ROOT);

    for component in name.split('/') {
        path.push(component);
    }

    path
}

/// Sync every folder that can hold a pallet ref or a ref's copy, so a ref write whose folder sync
/// failed, with no taint recording that, is synced again: nothing on disk says which ref it was,
/// and heal runs this first. That is every folder of the user ref tree and of the user copy tree
/// ([`FOLDER_NAME_PALLETS_COPY_ROOT`]), and the folders of each meta ref and each meta copy (their
/// names are fixed, see [`META_PALLET_NAMES`]), each with the folders above it.
///
/// Each tree is walked from its root: a link at the root is followed, and no link inside it is. A
/// sync reads and writes no ref, so it does not refuse a link at a tree's root as the readers of
/// refs do ([`link_on_the_way`]). A folder that is not there, or is gone by the time it is synced, has nothing
/// to sync. Each folder gets a plain sync, and each tree's root a full one last, which flushes the
/// device for all of them.
///
/// [`META_PALLET_NAMES`]: crate::util::meta_tree::META_PALLET_NAMES
///
/// # Returns
/// * `Ok(())`     - Every folder synced, or syncs are off ([`file_utils::fsync_enabled`], and on
///   every target but Unix, where a folder sync is a no-op), when nothing is read at all.
/// * `Err(error)` - The first folder that could not be synced or listed, with the error. Every
///   folder is attempted all the same.
pub fn sync_ref_folders() -> Result<(), String> {
    #[cfg(unix)]
    {
        if !file_utils::fsync_enabled() {
            return Ok(());
        }

        let mut first: Option<String> = None;
        // A folder another process removed after it was listed (an emptied ref folder is pruned).
        let gone = |folder: &Path| matches!(std::fs::symlink_metadata(folder), Err(error) if error.kind() == std::io::ErrorKind::NotFound);

        // The user ref tree and the user copy tree, every folder inside each.
        let tree = get_namespace_folder(PalletNamespace::User);
        let copy_tree = forklift_root().join(FOLDER_NAME_PALLETS_COPY_ROOT);
        for walked in [&tree, &copy_tree] {
            if !walked.is_dir() {
                continue;
            }
            let mut pending = vec![walked.clone()];
            while let Some(folder) = pending.pop() {
                let entries = match std::fs::read_dir(&folder) {
                    Ok(entries) => entries,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => {
                        first.get_or_insert(format!(
                            "Error while listing directory \"{}\": {}",
                            folder.to_string_lossy(),
                            error
                        ));
                        continue;
                    }
                };
                for entry in entries {
                    // A directory entry's type is the entry's own, never a link's target.
                    match entry.and_then(|entry| {
                        entry.file_type().map(|kind| (kind.is_dir(), entry.path()))
                    }) {
                        Ok((true, inner)) => {
                            if let Err(error) = file_utils::fsync_dir_data(&inner) {
                                if !gone(&inner) {
                                    first.get_or_insert(error);
                                }
                            }
                            pending.push(inner);
                        }
                        Ok((false, _)) => {}
                        Err(error) => {
                            first.get_or_insert(format!(
                                "Error while listing directory \"{}\": {}",
                                folder.to_string_lossy(),
                                error
                            ));
                        }
                    }
                }
            }
        }

        // The folders of the meta refs and of their copies, at fixed names, then each tree's root
        // and the folders above it, flushing the device.
        let mut folders = std::collections::BTreeSet::new();
        for name in crate::util::meta_tree::META_PALLET_NAMES {
            for path in [get_pallet_ref_path(PalletNamespace::Meta, name), get_meta_copy_path(name)]
            {
                if let Some(parent) = path.parent() {
                    folders.insert(parent.to_path_buf());
                }
            }
        }
        let roots = [
            tree,
            copy_tree,
            get_namespace_folder(PalletNamespace::Meta),
            forklift_root().join(FOLDER_NAME_META_COPY_ROOT),
        ];
        for folder in folders.iter().filter(|folder| !roots.contains(folder)) {
            if let Err(error) = file_utils::fsync_dir_data(folder) {
                if !gone(folder) {
                    first.get_or_insert(error);
                }
            }
        }
        for root in &roots {
            if !root.is_dir() {
                continue;
            }
            if let Err(error) = file_utils::sync_dir(root) {
                if !gone(root) {
                    first.get_or_insert(error);
                }
            }
        }

        first.map_or(Ok(()), Err)
    }
    #[cfg(not(unix))]
    {
        Ok(())
    }
}

/// What stands at a ref's copy path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetaCopyState {
    /// Nothing stands there.
    Absent,

    /// A file with these bytes, whether or not they parse as a head.
    Bytes(Vec<u8>),

    /// Something that is not a file: a folder, which no copy write replaces, or a link, which a
    /// copy write replaces and nothing puts back.
    Other,
}

/// Read what stands at the copy path of meta pallet `name`, never following a link.
pub fn read_meta_copy_state(name: &str) -> Result<MetaCopyState, String> {
    validate_pallet_name(name)?;
    read_file_state(&get_meta_copy_path(name))
}

/// The first link standing at a folder on the way to `path`, the path of a ref, of a ref's copy,
/// or of a removed ref's keepsake: every folder from its tree folder (the folder below
/// [`forklift_root`] it lies in: pallets, pallets-copy, meta, meta-copy or removed-refs, that
/// folder included) down to the folder that holds its last part is judged without following a
/// link. Nothing behind such a link is read, written or listed as a ref, a copy or a keepsake of
/// this warehouse. [`forklift_root`] and the folders above it are never
/// judged: where the warehouse lives is the user's to choose. The last part is not judged here;
/// each reader judges it as it stands. A folder on the way that is not there, or that is something
/// other than a folder or a link (such as the ref of a shorter name), ends the walk with no link
/// found: nothing stands below it, and the read of `path` itself meets that.
///
/// # Returns
/// * `Ok(None)`       - No link stands on the way.
/// * `Ok(Some(link))` - The first link on the way, from the tree folder down.
/// * `Err(String)`    - A folder on the way could not be judged, or `path` does not lie below
///   [`forklift_root`], where every ref, copy and keepsake path is built, so nothing on its way
///   can be judged.
pub(crate) fn link_on_the_way(path: &Path) -> Result<Option<PathBuf>, String> {
    let root = forklift_root();
    let below = path.strip_prefix(&root).map_err(|_| format!(
        "Refusing to read \"{}\" as a ref, a ref's copy or a kept ref: it does not lie in the warehouse's folder (\"{}\")",
        path.to_string_lossy(), root.to_string_lossy()
    ))?;
    let parts: Vec<_> = below.components().collect();

    let mut folder = root;
    for part in &parts[..parts.len().saturating_sub(1)] {
        folder.push(part);
        match std::fs::symlink_metadata(&folder) {
            Ok(metadata) if metadata.file_type().is_symlink() => return Ok(Some(folder)),
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Ok(None),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(None);
            }
            Err(e) => {
                return Err(format!("Error while reading \"{}\": {}", folder.to_string_lossy(), e));
            }
        }
    }

    Ok(None)
}

/// The fact a refusal of a ref or copy path behind `link` states: the link, by its absolute path.
fn behind_link(link: &Path) -> String {
    format!(
        "a link stands at \"{}\", a folder on the way to it, and no ref or copy is read through a link",
        std::path::absolute(link).unwrap_or_else(|_| link.to_path_buf()).to_string_lossy()
    )
}

/// Read what stands at `path`, a ref's or a copy's, never following a link: neither at `path`
/// itself nor at a folder on the way to it ([`link_on_the_way`]). The reading every ref and copy
/// is judged by.
///
/// # Returns
/// * `Ok(state)`   - What stands at `path`: nothing, a file's bytes, or something that is not a
///   file (a folder, or a link at `path` itself).
/// * `Err(String)` - A link stands at a folder on the way, naming it; or `path` or a folder on the
///   way could not be read.
pub fn read_file_state(path: &Path) -> Result<MetaCopyState, String> {
    let unreadable =
        |e: std::io::Error| format!("Error while reading \"{}\": {}", path.to_string_lossy(), e);

    if let Some(link) = link_on_the_way(path)? {
        return Err(format!(
            "Error while reading \"{}\": {}",
            path.to_string_lossy(),
            behind_link(&link)
        ));
    }

    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(MetaCopyState::Absent),
        Err(e) => Err(unreadable(e)),
        Ok(metadata) if metadata.is_file() => {
            bytes_or_absent(std::fs::read(path)).map_err(unreadable)
        }
        Ok(_) => Ok(MetaCopyState::Other),
    }
}

/// The state a file's read gives, made after its metadata said a file stands: NotFound means it
/// was removed since, as a pallet's deletion removes its ref and its copy beside a reader that
/// does not hold the store exclusively, so nothing stands, as the metadata would have said a
/// moment later.
fn bytes_or_absent(read: std::io::Result<Vec<u8>>) -> std::io::Result<MetaCopyState> {
    match read {
        Ok(bytes) => Ok(MetaCopyState::Bytes(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(MetaCopyState::Absent),
        Err(e) => Err(e),
    }
}

/// The Windows device names. A file whose stem (the text before its first `.`) is one of these
/// opens the device on Windows, whatever its extension, so no portable name may use one.
const RESERVED_DEVICE_STEMS: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Check one component of a portable name: one path component that means the same file on every
/// host. It holds only lowercase ASCII letters, digits, `.`, `_` and `-`; it is not `.` or `..`;
/// it does not start with `-` or end with `.`; and its stem is not a Windows device name. Case
/// is refused rather than folded, so two names that differ as strings never share a file on a
/// case-folding volume. The caller refuses an empty component.
///
/// # Arguments
/// * `component` - The component (non-empty).
/// * `allowed`   - The character list the refusal names (the caller's separator, if any).
///
/// # Returns
/// * `None`         - If the component is portable.
/// * `Some(String)` - The reason it is not.
pub(crate) fn portable_component_problem(component: &str, allowed: &str) -> Option<String> {
    if component == "." || component == ".." {
        return Some("\".\" and \"..\" are not allowed as path components".to_string());
    }

    if component.starts_with('-') {
        return Some("path components must not start with \"-\"".to_string());
    }

    let is_valid_char =
        |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-';

    if !component.chars().all(is_valid_char) {
        return Some(format!("only lowercase ASCII letters, digits, {} are allowed", allowed));
    }

    if component.ends_with('.') {
        return Some("path components must not end with \".\"".to_string());
    }

    let stem = component.split('.').next().unwrap_or(component);

    if RESERVED_DEVICE_STEMS.contains(&stem) {
        return Some(format!("\"{}\" is a reserved device name on Windows", stem));
    }

    None
}

/// Append the lowercase spelling of `name` to a refusal when lowercasing alone would make it
/// valid. The spelling is only suggested: a name is never folded to it.
pub(crate) fn with_lowercase_hint(
    reason: String,
    name: &str,
    is_valid: impl Fn(&str) -> bool,
) -> String {
    let lowered = name.to_ascii_lowercase();

    if lowered != name && is_valid(&lowered) {
        format!("{}; the lowercase \"{}\" is valid", reason, lowered)
    } else {
        reason
    }
}

/// Validate a pallet name.
///
/// Names are `/`-separated components, each a portable component (see
/// [`portable_component_problem`]): lowercase ASCII letters, digits, `.`, `_` and `-`, not `.`
/// or `..`, not starting with `-` (such a name would be indistinguishable from a flag on the
/// command line), not ending with `.`, and not a Windows device name. Components must not be
/// empty.
///
/// # Arguments
/// * `name` - The pallet name to validate.
///
/// # Returns
/// * `Ok(())`      - If the name is valid.
/// * `Err(String)` - If the name is not valid.
pub fn validate_pallet_name(name: &str) -> Result<(), String> {
    match pallet_name_problem(name) {
        None => Ok(()),
        Some(reason) => {
            let reason =
                with_lowercase_hint(reason, name, |lowered| pallet_name_problem(lowered).is_none());
            Err(format!("\"{}\" is not a valid pallet name: {}", name, reason))
        }
    }
}

/// The reason `name` is not a valid pallet name, if it is not (see [`validate_pallet_name`]),
/// without the lowercase hint that function adds.
pub fn pallet_name_problem(name: &str) -> Option<String> {
    if name.is_empty() {
        return Some("it is empty".to_string());
    }

    for component in name.split('/') {
        if component.is_empty() {
            return Some("it contains an empty path component".to_string());
        }

        if let Some(reason) = portable_component_problem(component, "\".\", \"_\", \"-\" and \"/\"")
        {
            return Some(reason);
        }
    }

    None
}

/// Check whether a user pallet exists (i.e. it has a ref file — it was stacked on at least
/// once or explicitly created at an existing head).
///
/// # Arguments
/// * `name` - The name of the pallet.
///
/// # Returns
/// * `Ok(true)`    - If the pallet has a ref file.
/// * `Ok(false)`   - If `name` is no pallet name, or names a path no file can have (too long, or
///                   invalid on this host), or nothing, or a folder (the refs of names below it),
///                   stands at its path.
/// * `Err(String)` - If a link or anything else that is neither a file nor a folder stands at its
///                   path, or a link stands at a folder on the way to it, or its state could not
///                   be read: refused as [`get_pallet_head`] refuses it, never followed and never
///                   read as absent.
pub fn does_pallet_exist(name: &str) -> Result<bool, String> {
    // No ref can stand at a name that is not a pallet's: a caller asking of any argument (a
    // revision that may be a hash) is answered, never refused for the name.
    if validate_pallet_name(name).is_err() {
        return Ok(false);
    }

    let path = get_pallet_ref_path(PalletNamespace::User, name);
    // A link at a folder on the way, or a folder there that could not be judged, is refused as
    // the head read refuses it, never followed.
    if !matches!(link_on_the_way(&path), Ok(None)) {
        return get_pallet_head_in(PalletNamespace::User, name).map(|head| head.is_some());
    }

    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(metadata) if metadata.is_dir() => Ok(false),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::NotADirectory
                    | std::io::ErrorKind::InvalidFilename
            ) =>
        {
            Ok(false)
        }
        _ => get_pallet_head_in(PalletNamespace::User, name).map(|head| head.is_some()),
    }
}

/// Where a bay stands: its current pallet, and the base — the parcel its inventory and working
/// directory were last materialized from or stacked as (`None` while the pallet is unborn). The
/// pallet's ref is shared by every bay on it and can move under this bay; the base cannot, so
/// whatever treats "the head" as the tree this bay holds reads the base, and whatever treats it as
/// the pallet's history reads the ref.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BayPosition {
    /// The current pallet (the one new parcels are stacked on — git's HEAD equivalent).
    pub pallet: String,

    /// The parcel the bay's files stand on, or `None` for an unborn pallet.
    pub base: Option<String>,
}

impl BayPosition {
    /// A position on `pallet`, standing on `base`.
    pub fn new(pallet: impl Into<String>, base: Option<String>) -> Self {
        BayPosition { pallet: pallet.into(), base }
    }

    /// The head the pallet's ref holds now, which another bay may have moved past [`Self::base`].
    pub fn head(&self) -> Result<Option<String>, String> {
        get_pallet_head(&self.pallet)
    }

    /// Refuse, unless the bay stands on its pallet's head (an unborn pallet and an unborn base
    /// count as equal). Every command that moves the current pallet asks this first: building on a
    /// base the pallet has moved past would revert what moved it. The compare-and-set from the
    /// base, not this check, is what closes the race; the check gives the message, before any
    /// object is written.
    ///
    /// # Arguments
    /// * `operation` - What is refused, such as "stacked" ("Nothing was <operation>.").
    pub fn require_current(&self, operation: &str) -> Result<(), String> {
        let head = self.head()?;

        if head == self.base {
            return Ok(());
        }

        Err(behind_refusal(&self.pallet, self.base.as_deref(), head.as_deref(), operation).into())
    }
}

/// Why a bay standing on `base` may not move `pallet`, whose head is `head`: see
/// [`BayPosition::require_current`]. A pallet with no head under a bay standing on a parcel is
/// not behind but lost: its ref is gone, and [`ref_lost_refusal`] says so.
pub fn behind_refusal(
    pallet: &str,
    base: Option<&str>,
    head: Option<&str>,
    operation: &str,
) -> CoreError {
    if let (Some(base), None) = (base, head) {
        return ref_lost_refusal(pallet, base, operation);
    }

    CoreError::refusal(
        RefusalCode::Behind,
        format!(
            "This bay is behind pallet \"{}\": its files stand on {}, but the pallet is at {}, moved \
            since by another bay or process. Nothing was {}; catch up, then try again.",
            pallet,
            base.map(|base| format!("parcel {}", base)).unwrap_or("no parcel".to_string()),
            head.map(|head| format!("parcel {}", head)).unwrap_or("no parcel".to_string()),
            operation
        ),
        catch_up_step(pallet),
    )
}

/// The [`RefusalCode::RefDamaged`] refusal for user pallet `pallet`, which has no ref while a bay
/// stands on its parcel `base`. A checkout keeps its pallet from being deleted, so the ref was
/// lost rather than removed, and the shift a behind bay would take refuses too. `heal` rebuilds
/// it.
///
/// # Arguments
/// * `operation` - What is refused, such as "stacked" ("Nothing was <operation>.").
pub fn ref_lost_refusal(pallet: &str, base: &str, operation: &str) -> CoreError {
    CoreError::refusal(
        RefusalCode::RefDamaged,
        format!(
            "Pallet \"{}\" has no ref, but this bay's files stand on its parcel {}: the ref was lost \
            or damaged. Nothing was {}.",
            pallet, base, operation
        ),
        "forklift heal",
    )
}

/// A [`RefusalCode::RemoteAhead`] refusal saying `message`: `lower` brings the remote's parcels in.
#[track_caller]
pub fn remote_ahead_refusal(message: String) -> CoreError {
    CoreError::refusal(RefusalCode::RemoteAhead, message, "forklift lower")
}

/// The [`RefusalCode::PalletNotFound`] refusal for `reference`, a pallet this warehouse holds no
/// ref for. A user pallet may exist on the remote, so with a remote configured the next step is
/// `lower <name>`, which brings it in; without one it is `pallet create <name>`, which creates it. A
/// meta pallet is never created by hand: a bare `lower` syncs the remote's, and without a remote
/// the next step lists the ones there are.
pub fn pallet_not_found_refusal(reference: &PalletRef) -> CoreError {
    let wire = reference.to_wire();
    let remote = crate::util::remote_utils::RemoteClient::is_configured();

    if reference.namespace == PalletNamespace::Meta && remote {
        return CoreError::refusal(
            RefusalCode::PalletNotFound,
            format!(
                "No meta pallet \"{}\" exists in this warehouse. The next step syncs the remote's meta \
                pallets.",
                wire
            ),
            "forklift lower",
        );
    }

    if reference.namespace == PalletNamespace::Meta {
        return CoreError::refusal(
            RefusalCode::PalletNotFound,
            format!("No meta pallet \"{}\" exists in this warehouse.", wire),
            "forklift pallet list --all",
        );
    }

    if remote {
        return CoreError::refusal(
            RefusalCode::PalletNotFound,
            format!(
                "No pallet named \"{p}\" exists in this warehouse (or it has nothing stacked). If the \
                remote has one, the next step brings it in; \"forklift pallet create {p}\" creates a new \
                one.",
                p = wire
            ),
            format!("forklift lower {}", wire),
        );
    }

    CoreError::refusal(
        RefusalCode::PalletNotFound,
        format!(
            "No pallet named \"{p}\" exists in this warehouse (or it has nothing stacked); the next \
            step creates it.",
            p = wire
        ),
        format!("forklift pallet create {}", wire),
    )
}

/// The refusal a remote head answers a ref update with when the pallet's head is `current`, not
/// the `expected` the client sent: the remote moved since the client read it.
pub fn pallet_moved_refusal(current: Option<&str>, expected: Option<&str>) -> CoreError {
    remote_ahead_refusal(format!(
        "The pallet moved: its head is {}, not {}. Lower and retry.",
        current.unwrap_or("unborn"),
        expected.unwrap_or("unborn")
    ))
}

/// The refusal for a ref update or a delete that expected user pallet `pallet` at a head and found
/// it deleted on the remote at `head`: lowering cannot resolve it (a lift after a lower would be a creation,
/// which the tombstone binds), so it names the deletion and the way back. `offers_drop` is whether
/// the remote's head has an operator command that drops a tombstone, which the message then names.
pub fn pallet_deleted_refusal(pallet: &str, head: &str, offers_drop: bool) -> CoreError {
    deleted_on_remote(
        pallet,
        format!(
            "Pallet \"{}\" was deleted on this remote at {}, and the name stays reserved for that \
        history. The next step brings it back; otherwise use another name for new work{}. Nothing \
        was written.",
            pallet,
            head,
            tombstone_drop_clause(pallet, offers_drop)
        ),
    )
}

/// The refusal for a creation of user pallet `pallet`, deleted on the remote at `head`: the writer
/// did not acknowledge the tombstone (`acknowledged` false), or did and the new head does not
/// descend from its head. `offers_drop` as for [`pallet_deleted_refusal`].
pub fn pallet_recreation_refusal(
    pallet: &str,
    head: &str,
    acknowledged: bool,
    offers_drop: bool,
) -> CoreError {
    let drop = tombstone_drop_clause(pallet, offers_drop);
    let message = match acknowledged {
        false => format!(
            "Pallet \"{}\" was deleted on this remote at {}, and the name stays reserved for that \
            history: re-creating it must acknowledge the deletion (\"forklift lift --recreate\", for \
            work that descends from it). The next step brings it back instead; otherwise lift the work \
            under another name{}. Nothing was written.",
            pallet, head, drop
        ),
        true => format!(
            "Pallet \"{}\" was deleted on this remote at {}, and the new head does not descend from \
            it: the name stays reserved for that history. The next step brings it back, to lower and \
            consolidate into this work; otherwise lift the work under another name{}. Nothing was \
            written.",
            pallet, head, drop
        ),
    };

    deleted_on_remote(pallet, message)
}

/// The clause naming the operator's tombstone drop, when the remote's head has one.
fn tombstone_drop_clause(pallet: &str, offers_drop: bool) -> String {
    match offers_drop {
        true => format!(
            ", or ask the remote's operator to drop the tombstone \
            (\"forklift-server tombstone drop --root <warehouse> {}\")",
            pallet
        ),
        false => String::new(),
    }
}

/// The [`RefusalCode::PalletDeletedOnRemote`] refusal carrying `message`, for user pallet `pallet`.
#[track_caller]
fn deleted_on_remote(pallet: &str, message: String) -> CoreError {
    CoreError::refusal(
        RefusalCode::PalletDeletedOnRemote,
        message,
        format!("forklift pallet restore {} --remote", pallet),
    )
}

/// The next step of a [`RefusalCode::Behind`] refusal with nothing in progress: catch up.
fn catch_up_step(pallet: &str) -> String {
    format!("forklift shift {}", pallet)
}

/// The [`record_utils`] kind and version of a bay's position file: the pallet name, then the base
/// parcel hash (an empty entry for an unborn pallet).
const POSITION_RECORD: &str = "position";
const POSITION_VERSION: u32 = 2;

/// Read the active bay's position.
///
/// # Returns
/// * `Ok(BayPosition)` - Where the bay stands.
/// * `Err(String)`     - If the position file is missing, unreadable or malformed: a
///                       `bay_position_damaged` refusal whose next step is `forklift heal`, unless
///                       a newer version wrote it. There is no default: a prepared bay always has
///                       one, and guessing a pallet would pair it with no base.
pub fn read_position() -> Result<BayPosition, String> {
    read_position_at(&bay_root(), HEAL)
}

/// Read the position of the bay whose bay-local state dir is `dir` (see [`read_position`]). A
/// damaged one names `heal` only when `dir` is the bay this process runs in: `heal` mends only
/// that bay, and this may be another bay's, or a bay whose creation never finished.
pub fn read_position_in(dir: &Path) -> Result<BayPosition, String> {
    read_position_at(dir, if dir == bay_root() { HEAL } else { "" })
}

/// The next step of a damaged position of the bay a command runs in.
const HEAL: &str = "forklift heal";

/// Read the position file in `dir`, refusing a damaged one with `next_step`.
fn read_position_at(dir: &Path, next_step: &str) -> Result<BayPosition, String> {
    let path = dir.join(FILE_NAME_POSITION);

    let bytes = std::fs::read(&path).map_err(|e| {
        position_damaged(
            &path,
            &match e.kind() {
                std::io::ErrorKind::NotFound => "is missing.".to_string(),
                _ => format!("cannot be read: {}.", e),
            },
            next_step,
        )
    })?;

    decode_position(&bytes).map_err(|why| match why {
        PositionUnread::Newer(reason) => format!(
            "The bay position file \"{}\" {} This version of Forklift never writes over it.",
            path.to_string_lossy(),
            reason
        ),
        PositionUnread::Damaged(reason) => position_damaged(&path, &reason, next_step),
    })
}

/// Why a position record's bytes do not read: a newer version wrote them, or they are damaged.
/// Each carries a phrase that follows "The <file> ".
pub enum PositionUnread {
    Newer(String),
    Damaged(String),
}

/// Decode the position record `bytes`.
pub fn decode_position(bytes: &[u8]) -> Result<BayPosition, PositionUnread> {
    let entries = crate::util::record_utils::from_bytes(bytes, POSITION_RECORD, POSITION_VERSION)
        .map_err(|e| {
        match crate::util::record_utils::written_by_newer(bytes, POSITION_RECORD, POSITION_VERSION)
        {
            true => PositionUnread::Newer(e.describe()),
            false => PositionUnread::Damaged(e.describe()),
        }
    })?;

    let malformed = || PositionUnread::Damaged("is malformed.".to_string());

    let [pallet, base] = <[String; 2]>::try_from(entries).map_err(|_| malformed())?;

    validate_pallet_name(&pallet)
        .map_err(|e| PositionUnread::Damaged(format!("names an invalid pallet: {}", e)))?;

    let base = match base.as_str() {
        "" => None,
        hash if object_utils::is_object_hash(hash) => Some(base),
        _ => return Err(malformed()),
    };

    Ok(BayPosition { pallet, base })
}

/// The `bay_position_damaged` refusal for the position file at `path`, which `reason` (a phrase
/// that follows "The bay position file <path> ") says why it does not read.
pub fn position_damaged(path: &Path, reason: &str, next_step: &str) -> String {
    CoreError::refusal(
        RefusalCode::BayPositionDamaged,
        format!("The bay position file \"{}\" {} Which pallet this bay stands on, and which parcel its files stand on, cannot be told.",
            path.to_string_lossy(), reason),
        next_step,
    ).into()
}

/// What the copy of the position (see [`write_position_for`]) holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PositionCopy {
    /// The position it holds.
    Reads(BayPosition),

    /// A newer version wrote it, for this reason: that version's record, never written over.
    Newer(String),

    /// There is none, or it is damaged: no witness of anything.
    Unusable,

    /// It is there but cannot be read now, for this reason: it may be sound.
    Unreadable(String),
}

/// Read the copy of `checkout`'s position, where [`write_position_copy_for`] writes it. Read once,
/// so every decision about it is made on the same bytes.
pub fn read_position_copy_for(checkout: &Checkout) -> PositionCopy {
    match std::fs::read(DurablePath::position_copy(checkout).as_path()) {
        Ok(bytes) => match decode_position(&bytes) {
            Ok(position) => PositionCopy::Reads(position),
            Err(PositionUnread::Newer(reason)) => PositionCopy::Newer(reason),
            Err(PositionUnread::Damaged(_)) => PositionCopy::Unusable,
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => PositionCopy::Unusable,
        Err(e) => PositionCopy::Unreadable(e.to_string()),
    }
}

/// Write the copy of `checkout`'s position to match `position`.
pub fn write_position_copy_for(checkout: &Checkout, position: &BayPosition) -> Result<(), String> {
    file_utils::write_file_atomically(
        &DurablePath::position_copy(checkout),
        &position_bytes(position),
    )
}

/// The record bytes of `position`.
fn position_bytes(position: &BayPosition) -> Vec<u8> {
    let base = position.base.as_deref().unwrap_or("");
    crate::util::record_utils::to_bytes(
        POSITION_RECORD,
        POSITION_VERSION,
        [position.pallet.as_str(), base],
    )
}

/// Write the active bay's position (atomically: the pallet and the base change together).
///
/// # Returns
/// * `Ok(())`      - If the position was written.
/// * `Err(String)` - If the pallet name is invalid or the file could not be written.
pub fn write_position(position: &BayPosition) -> Result<(), String> {
    write_position_for(&Checkout::active(), position)
}

/// Record that the active bay now stands on `head`, the parcel this command just moved `pallet`
/// to. The ref already holds `head`, so a failure says so (see [`landed_but`]).
pub fn record_landed(pallet: &str, head: &str) -> Result<(), String> {
    write_position(&BayPosition::new(pallet, Some(head.to_string())))
        .map_err(|e| landed_but(pallet, head, &e))
}

/// The error for a step that failed after this command moved `pallet` to `head`: the move stands,
/// and catching up (`shift <pallet>`) brings the bay to it — recording the position alone when
/// the files already match it.
pub fn landed_but(pallet: &str, head: &str, error: &str) -> String {
    format!(
        "Pallet \"{}\" now holds parcel {}, but a step after that write failed: {} The parcel \
        stands; run \"forklift shift {}\" to bring this bay up to it.",
        pallet, head, error, pallet
    )
}

/// [`write_position`] for `checkout`, whichever bay it is.
///
/// The same record is then written to a copy beside it, the witness `heal` rebuilds a lost or
/// damaged position from: every position a bay is given is written here, so the copy holds the
/// last one. A copy that cannot be written is removed instead, since a stale copy would rebuild a
/// position the bay has left; only when neither can be done does the write fail (the position
/// itself stands).
pub fn write_position_for(checkout: &Checkout, position: &BayPosition) -> Result<(), String> {
    validate_pallet_name(&position.pallet)?;

    let bytes = position_bytes(position);
    let (path, copy) = (DurablePath::position(checkout), DurablePath::position_copy(checkout));

    file_utils::write_file_atomically(&path, &bytes)?;

    file_utils::write_file_atomically(&copy, &bytes).or_else(|written| match file_utils::remove_file(copy.as_path()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(removed) => Err(format!(
            "The bay position was written, but its copy \"{}\" could neither be written ({}) nor removed ({}).",
            copy.as_path().to_string_lossy(), written.trim_end_matches('.'), removed
        )),
    })
}

/// Create the active bay's position (the default pallet, unborn) if it has none, along with the
/// pallets folder. Called by `prepare`.
///
/// A position missing beside its copy, or in a warehouse that has pallets, was lost rather than
/// never made: writing the default over it would put the bay on a pallet it never stood on, and
/// write over the copy `heal` rebuilds it from, so that is refused instead.
///
/// # Returns
/// * `Ok(true)`    - If the position file was created.
/// * `Ok(false)`   - If it already existed.
/// * `Err(String)` - A `bay_position_damaged` refusal for a lost position, or an error occurred.
pub fn create_position_if_not_exists() -> Result<bool, String> {
    file_utils::create_folder_if_not_exists(&get_pallets_folder())?;

    let path = get_position_path();

    // Only an absent file is a position never made; one that cannot be judged is not written over.
    // Heal cannot mend an entry it cannot read either, so that refusal names no next step.
    let absent = |path: &Path| matches!(std::fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => return Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(position_damaged(&path, &format!("cannot be read: {}.", e), "")),
    }

    if !absent(&bay_root().join(FILE_NAME_POSITION_COPY)) || !list_pallets()?.is_empty() {
        return Err(position_damaged(&path, "is missing.", "forklift heal"));
    }

    write_position(&BayPosition::new(DEFAULT_PALLET_NAME, None))?;

    Ok(true)
}

/// Get the head parcel hash of the given pallet.
///
/// # Arguments
/// * `name` - The name of the pallet. Must be a valid pallet name.
///
/// # Returns
/// * `Ok(Some(String))` - The hash of the pallet's head parcel.
/// * `Ok(None)`         - If the pallet is unborn (it has no ref file yet; it will be
///                        born by the first parcel stacked on it).
/// * `Err(String)`      - If the name is invalid, or the ref file could not be read or
///                        does not contain a valid hash.
pub fn get_pallet_head(name: &str) -> Result<Option<String>, String> {
    get_pallet_head_in(PalletNamespace::User, name)
}

/// Get the head parcel hash of the given meta pallet (e.g. the office).
///
/// # Arguments
/// * `name` - The name of the meta pallet. Must be a valid pallet name.
///
/// # Returns
/// * `Ok(Some(String))` - The hash of the pallet's head parcel.
/// * `Ok(None)`         - If the meta pallet is unborn.
/// * `Err(String)`      - If the name is invalid, or the ref could not be read.
pub fn get_meta_pallet_head(name: &str) -> Result<Option<String>, String> {
    get_pallet_head_in(PalletNamespace::Meta, name)
}

/// Get the head parcel hash of a pallet in the given namespace.
///
/// # Arguments
/// * `namespace` - The pallet namespace.
/// * `name`      - The name of the pallet. Must be a valid pallet name.
///
/// # Returns
/// * `Ok(Some(String))` - The hash of the pallet's head parcel.
/// * `Ok(None)`         - If the pallet is unborn: it has no ref file, and, for a meta pallet,
///   no copy either.
/// * `Err(String)`      - If the name is invalid, or the ref file could not be read, or it
///   does not contain a valid hash, or a link or anything else that is neither a file nor a folder
///   stands at its path, or a link stands at a folder on the way to it ([`link_on_the_way`]), or a
///   meta pallet's ref file is missing while its copy stands (each a [`RefusalCode::RefDamaged`]
///   refusal but the first two). Something other than a folder or a link at a folder on the way
///   (the ref of a shorter name) reads as unborn: no ref stands below it.
pub fn get_pallet_head_in(
    namespace: PalletNamespace,
    name: &str,
) -> Result<Option<String>, String> {
    validate_pallet_name(name)?;

    let path = get_pallet_ref_path(namespace, name);

    // A ref behind a link at a folder on the way is refused, never read through the link and never
    // unborn: the link's target may hold it. Its way out is at the link, not at the ref's path.
    match link_on_the_way(&path) {
        Ok(None) => {}
        Ok(Some(link)) => return Err(CoreError::refusal(
            RefusalCode::RefDamaged,
            format!(
                "The ref of pallet \"{}\" (\"{}\") is blocked: {}. Nothing was changed.",
                PalletRef { namespace, name: name.to_string() }.to_wire(),
                path.to_string_lossy(),
                behind_link(&link)
            ),
            link_step(&link, RERUN),
        ).into()),
        Err(error) => return Err(CoreError::refusal(
            RefusalCode::RefDamaged,
            format!(
                "The ref of pallet \"{}\" (\"{}\") cannot be read: a folder on the way to it could not be read ({}). \
                Nothing was changed.",
                PalletRef { namespace, name: name.to_string() }.to_wire(),
                path.to_string_lossy(),
                error
            ),
            REF_READABLE_STEP,
        ).into()),
    }

    // A ref is judged as it stands, never through a link: nothing writes one at a ref's path, and
    // heal, which reads it the same way, judges no ref a link stands at. A folder holds the refs of
    // names below this one, so it is no ref of this one. A path whose state cannot be read is no
    // unborn pallet: the ref may stand there.
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() => return read_ref_file(namespace, name, &path),
        Ok(metadata) if !metadata.is_dir() => return Err(CoreError::refusal(
            RefusalCode::RefDamaged,
            format!(
                "The ref of pallet \"{}\" (\"{}\") is blocked: something that is not a file stands at its path. \
                Nothing was changed.",
                PalletRef { namespace, name: name.to_string() }.to_wire(),
                path.to_string_lossy()
            ),
            BLOCKED_REF_STEP,
        ).into()),
        Ok(_) => {}
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => {}
        Err(e) => return Err(CoreError::refusal(
            RefusalCode::RefDamaged,
            format!(
                "The ref of pallet \"{}\" (\"{}\") cannot be read: its file could not be read ({}). Nothing was changed.",
                PalletRef { namespace, name: name.to_string() }.to_wire(),
                path.to_string_lossy(),
                e
            ),
            REF_READABLE_STEP,
        ).into()),
    }

    if namespace == PalletNamespace::User {
        return Ok(None);
    }

    // A meta ref's copy is written before a forward move and after a birth, so a copy standing
    // without its ref is a loss, or a birth whose ref landed after the first check: the second
    // check below tells the two apart, since nothing but a removal takes a born meta ref away.
    // Only a file at the copy path is a copy, as `heal` reads it. A folder holds the copies of
    // names below this one, as the meta folder holds their refs, so it is no copy of this one. A
    // link, or anything else, is never followed: nothing writes one there, so the ref is refused.
    let copy_path = get_meta_copy_path(name);

    let shown = copy_path.to_string_lossy();
    let copy_state = read_file_state(&copy_path);
    let copy_read = copy_state.is_ok();
    let (copy_said, copy_step) = match copy_state {
        Ok(MetaCopyState::Absent) => return Ok(None),
        Ok(MetaCopyState::Other)
            if std::fs::symlink_metadata(&copy_path).is_ok_and(|metadata| metadata.is_dir()) =>
        {
            return Ok(None);
        }
        Ok(MetaCopyState::Other) => (
            format!("something that is not a file stands at its copy's path (\"{}\")", shown),
            blocked_copy_step(name, RERUN),
        ),
        Ok(MetaCopyState::Bytes(bytes)) if parse_ref_bytes(&bytes).is_some() => {
            (format!("its copy (\"{}\") still stands", shown), HEAL_STEP.to_string())
        }
        // Neither the lost ref nor its copy names a head, so heal has nothing to rebuild it at.
        Ok(MetaCopyState::Bytes(_)) => (
            format!("its copy (\"{}\") stands but does not hold a parcel hash", shown),
            crate::util::ref_heal::read_step(name, None, RERUN)
                .unwrap_or_else(|| HEAL_STEP.to_string()),
        ),
        // Whether the ref was lost or never written cannot be told until the copy reads.
        Err(error) => (
            format!("its copy (\"{}\") could not be read: {}", shown, error.trim_end_matches('.')),
            unreadable_copy_step(&copy_path),
        ),
    };

    if std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_file()) {
        return read_ref_file(namespace, name, &path);
    }

    // What stands at the ref's own path, when it is not a file, decides the way out first.
    let (verdict, ref_said, step) = match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (
            if copy_read { "is lost" } else { "may be lost" },
            "its file is missing".to_string(),
            copy_step,
        ),
        Err(e) => (
            "cannot be read",
            format!("its file could not be read ({})", e),
            REF_READABLE_STEP.to_string(),
        ),
        Ok(_) => (
            "is blocked",
            "something that is not a file stands at its path".to_string(),
            BLOCKED_REF_STEP.to_string(),
        ),
    };

    Err(CoreError::refusal(
        RefusalCode::RefDamaged,
        format!(
            "The ref of pallet \"{}\" (\"{}\") {}: {}, and {}. Nothing was changed.",
            PalletRef { namespace, name: name.to_string() }.to_wire(),
            path.to_string_lossy(),
            verdict,
            ref_said,
            copy_said
        ),
        step,
    )
    .into())
}

/// The way out of a ref read that heal settles.
pub(crate) const HEAL_STEP: &str = "forklift heal";

/// How a read's way out that is done by hand closes.
const RERUN: &str = "run the command again";

/// The step for a ref something that is not a file stands at: heal judges no such ref.
const BLOCKED_REF_STEP: &str =
    "Move aside what stands at the ref's path, then run the command again.";

/// The step for a ref or a copy behind a link at a folder on the way to it, closed by `rerun`: the
/// link, not the path behind it, is what stands in the way. What the link points to may hold the
/// only record of a head, so it is copied into the folder rather than left behind.
pub(crate) fn link_on_the_way_step(rerun: &str) -> String {
    format!(
        "Put a folder where the link stands, moving the link aside (with what it points to copied into the folder, \
        if it belongs to this warehouse), then {}.",
        rerun
    )
}

/// The step for what stands behind `link`, a link on the way, closed by `rerun`: the folder step
/// ([`link_on_the_way_step`]) where it points to a folder, which may hold records of heads; else
/// (a link to a file, or to nothing) the link is only moved aside.
pub(crate) fn link_step(link: &Path, rerun: &str) -> String {
    match links_to_folder(link) {
        true => link_on_the_way_step(rerun),
        false => format!("Move the link aside, then {}.", rerun),
    }
}

/// Whether a link to a folder stands at `at`, read without following it and then through it.
pub(crate) fn links_to_folder(at: &Path) -> bool {
    std::fs::symlink_metadata(at).is_ok_and(|metadata| metadata.file_type().is_symlink())
        && std::fs::metadata(at).is_ok_and(|metadata| metadata.is_dir())
}

/// The step for a meta ref whose copy at `copy_path` could not be read: the link's own step where
/// a link to a folder on the way is what failed the read, else [`COPY_READABLE_STEP`].
fn unreadable_copy_step(copy_path: &Path) -> String {
    match link_on_the_way(copy_path) {
        Ok(Some(link)) if links_to_folder(&link) => link_on_the_way_step(RERUN),
        _ => COPY_READABLE_STEP.to_string(),
    }
}

/// The step for a ref whose file could not be read: what fails may be the file or a folder on
/// the way to it.
const REF_READABLE_STEP: &str =
    "Make the ref's file and the folders on the way to it readable, then run the command again.";

/// The step for a meta ref whose copy could not be read: `heal` skips such a ref, and what fails
/// may be the copy or a folder on the way to it.
const COPY_READABLE_STEP: &str = "Make the copy and the folders on the way to it readable, moving aside anything that \
    stands where one of those folders goes, then run the command again.";

/// Read the ref file at `path`, which stands, as [`get_pallet_head_in`] does.
fn read_ref_file(
    namespace: PalletNamespace,
    name: &str,
    path: &Path,
) -> Result<Option<String>, String> {
    let bytes = std::fs::read(path).map_err(|e| {
        format!(
            "Error while reading the ref of pallet \"{}\": {}",
            PalletRef { namespace, name: name.to_string() }.to_wire(),
            e
        )
    })?;

    if let Some(hash) = parse_ref_bytes(&bytes) {
        return Ok(Some(hash));
    }

    // `heal` rebuilds a meta ref only from its copy or from what its own bytes still name.
    let step = match namespace {
        PalletNamespace::User => HEAL_STEP.to_string(),
        PalletNamespace::Meta => {
            let copy_path = get_meta_copy_path(name);
            match read_file_state(&copy_path) {
                Ok(MetaCopyState::Bytes(copy)) if parse_ref_bytes(&copy).is_some() => {
                    HEAL_STEP.to_string()
                }
                // heal judges no ref whose copy it cannot read, whatever the ref's own bytes name.
                Err(_) => unreadable_copy_step(&copy_path),
                // What is not a file at the copy's path is replaced, or the ref restored, first.
                Ok(copy) if copy_blocks(name, &copy) => blocked_copy_step(name, RERUN),
                // With no head named by the copy, the bytes decide: where they name none, the
                // backup, since heal has nothing to rebuild at; where they name a prefix, heal,
                // which judges what the store holds for it.
                _ => crate::util::ref_heal::read_step(name, Some(&bytes), RERUN)
                    .unwrap_or_else(|| HEAL_STEP.to_string()),
            }
        }
    };

    Err(CoreError::refusal(
        RefusalCode::RefDamaged,
        format!(
            "The ref of pallet \"{}\" (\"{}\") is damaged: it does not hold a parcel hash. Nothing \
            was changed.",
            PalletRef { namespace, name: name.to_string() }.to_wire(),
            path.to_string_lossy()
        ),
        step,
    )
    .into())
}

/// The head a ref file's `bytes` hold: one object hash, followed by any number of newlines.
/// `None` for anything else, which the reader refuses as damaged.
pub(crate) fn parse_ref_bytes(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?.trim_end_matches('\n');

    object_utils::is_object_hash(text).then(|| text.to_string())
}

/// A ref write refused because the ref no longer held the head the writer's work was based on:
/// another bay or process moved it while this command ran. Nothing was written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefMoved {
    /// The ref that moved.
    pub reference: PalletRef,

    /// The head the writer expected (`None`: the ref was expected not to exist).
    pub expected: Option<String>,

    /// The head the ref held instead (`None`: it no longer exists).
    pub found: Option<String>,
}

impl RefMoved {
    /// This move as a [`RefusalCode::Behind`] refusal, for a writer moving the pallet its bay
    /// stands on: the bay is now behind it. Only such a writer may use it; a move of any other ref
    /// (a delivery's target) is retried, not caught up with.
    pub fn behind_refusal(&self) -> CoreError {
        let pallet = self.reference.to_wire();

        if let (Some(base), None) = (&self.expected, &self.found) {
            return ref_lost_refusal(&pallet, base, "changed");
        }

        CoreError::refusal(
            RefusalCode::Behind,
            format!("{} Catch up, then try again.", self),
            catch_up_step(&pallet),
        )
    }
}

impl std::fmt::Display for RefMoved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let describe = |head: &Option<String>| match head {
            Some(head) => head.clone(),
            None => "no head".to_string(),
        };

        write!(
            f,
            "Another bay or process moved pallet \"{}\" while this command ran (it expected {}, \
            found {}); this command did not move it.",
            self.reference.to_wire(),
            describe(&self.expected),
            describe(&self.found)
        )
    }
}

/// Why a ref compare-and-set did not write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefUpdateError {
    /// The ref moved under the writer (see [`RefMoved`]).
    Moved(RefMoved),

    /// The office pallet no longer held the head the writer's decision was based on
    /// ([`OfficePrecondition::At`]); nothing was written.
    OfficeMoved {
        /// The head the office held instead (`None`: unborn).
        found: Option<String>,
    },

    /// The trust anchor was no longer what the writer's decision read
    /// ([`AnchorPrecondition`]); nothing was written.
    AnchorMoved,

    /// A pallet head was outside the boundary the writer recorded
    /// ([`PalletsPrecondition::WithinBoundary`]); nothing was written.
    PalletsMoved {
        /// The pallet whose head is not in the boundary.
        pallet: PalletRef,

        /// Its head.
        found: String,
    },

    /// The pallet a delete's decision named as holding the deleted work was no longer at the head
    /// it was read at ([`PalletsPrecondition::Witness`]); nothing was written.
    WitnessMoved {
        /// The witness pallet.
        pallet: String,

        /// The head the decision read.
        expected: String,

        /// The head it holds now (`None`: it no longer exists).
        found: Option<String>,
    },

    /// The new head of a user pallet does not have its history completely present in this
    /// warehouse, within its fetch scope: a parcel, tree, blob or chunk it needs is missing, as a
    /// fetch that stopped part-way leaves it; nothing was written.
    Incomplete {
        /// The pallet whose ref was to move.
        pallet: String,

        /// The refused head.
        head: String,

        /// What is missing, as the closure check reported it.
        missing: String,
    },

    /// A creation of a user pallet that was deleted in this served warehouse, whose tombstone
    /// still stands: re-creating the name must acknowledge that tombstone and descend from its
    /// head (see [`update_pallet_head_in`]); nothing was written.
    Deleted {
        /// The deleted pallet.
        pallet: String,

        /// The head it was deleted at, which its tombstone holds.
        head: String,

        /// Whether the writer acknowledged the tombstone: then the refusal is that the new head
        /// does not descend from its head.
        acknowledged: bool,
    },

    /// A move in this served warehouse back off a head the warehouse's clones may rely on: a
    /// user pallet's to a parcel that does not descend from it, or a meta pallet's to one of its
    /// ancestors (see [`update_pallet_head_in`]); nothing was written.
    Backward {
        /// The pallet whose ref was to move.
        pallet: PalletRef,

        /// The head it holds, which the move would leave.
        head: String,
    },

    /// The new head would name content a redaction removes (see
    /// [`redaction_utils::check_head_write`](crate::util::redaction_utils::check_head_write)): a
    /// user pallet's head tree holds the file, or a meta pallet's new parcel adds a cell holding
    /// it; nothing was written.
    Redacted {
        /// The pallet whose ref was to move.
        pallet: PalletRef,

        /// The refused head.
        head: String,

        /// Where the head's tree holds the redacted content.
        path: String,

        /// The redacted hash.
        hash: String,

        /// Whether this warehouse has applied that redaction, so the head came from a remote whose
        /// history still names the content, which this warehouse can never take again.
        applied: bool,
    },

    /// Anything else: an invalid name or value, or the ref could not be read or written.
    Failed(String),
}

impl RefUpdateError {
    /// The [`RefusalCode::ContentRedacted`](crate::error::RefusalCode::ContentRedacted) refusal a
    /// [`RefUpdateError::Redacted`] crosses a String-typed caller as, with `message`, so the code
    /// reaches the command boundary, with `next_step` when the caller knows how its user takes the
    /// content out. `None` for every other variant.
    pub(crate) fn redacted_refusal(
        &self,
        message: String,
        next_step: Option<String>,
    ) -> Option<crate::error::CoreError> {
        let RefUpdateError::Redacted { pallet, head, path, hash, applied } = self else {
            return None;
        };

        // No caller's way of taking the content out helps once the redaction is applied here.
        let next_step = match applied {
            true => crate::util::redaction_utils::fresh_clone_next_step(),
            false => next_step
                .unwrap_or_else(|| format!("leave \"{}\" out of what this command writes", path)),
        };

        Some(crate::error::CoreError::refusal_with_details(
            crate::error::RefusalCode::ContentRedacted,
            message,
            next_step,
            serde_json::json!({ "pallet": pallet.to_wire(), "head": head, "path": path, "hash": hash }),
        ))
    }

    /// This refusal as a caller reports it after writing elsewhere first, such as a remote: a
    /// refusal whose message says "Nothing was written." (`Incomplete`, `Deleted`, `Backward` and
    /// `Redacted`) says `outcome` there instead, and a redaction refusal keeps its code, as the
    /// `String` conversion does. Every other variant's message is unchanged, so a caller that has
    /// written elsewhere words those itself.
    pub fn reported_with(&self, outcome: &str) -> String {
        let message = WithOutcome(self, outcome).to_string();

        match self.redacted_refusal(message.clone(), None) {
            Some(refusal) => refusal.into(),
            None => message,
        }
    }
}

/// A [`RefUpdateError`]'s message with its outcome sentence given.
struct WithOutcome<'a>(&'a RefUpdateError, &'a str);

impl std::fmt::Display for RefUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        WithOutcome(self, "Nothing was written.").fmt(f)
    }
}

impl std::fmt::Display for WithOutcome<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let WithOutcome(error, outcome) = *self;

        match error {
            RefUpdateError::Moved(moved) => moved.fmt(f),
            RefUpdateError::OfficeMoved { found } => write!(
                f,
                "Another bay or process changed the office while this command ran (its head is now \
                {}); this command wrote nothing. Run it again.",
                found.as_deref().unwrap_or("unborn")
            ),
            RefUpdateError::Incomplete { pallet, head, missing } => write!(
                f,
                "Refusing to set pallet \"{}\" to {}: its history is not completely present in this \
                warehouse ({}). {} If a fetch of it stopped part-way, run that fetch again before \
                this command.",
                pallet,
                &head[..head.len().min(12)],
                missing,
                outcome
            ),
            RefUpdateError::AnchorMoved => f.write_str(
                "Another bay or process changed this warehouse's trust anchor while this command \
                ran; this command wrote nothing. Run it again.",
            ),
            RefUpdateError::PalletsMoved { pallet, found } => write!(
                f,
                "Another bay or process moved pallet \"{}\" to {} while this command ran, after it \
                recorded the pallet heads it vouches for; this command wrote nothing. Run it again.",
                pallet.to_wire(),
                found
            ),
            RefUpdateError::WitnessMoved { pallet, expected, found } => write!(
                f,
                "Another bay or process moved pallet \"{}\", which holds this work, while this command \
                ran (it was at {}, and is now at {}); this command wrote nothing. Run it again.",
                pallet,
                expected,
                found.as_deref().unwrap_or("no head")
            ),
            RefUpdateError::Deleted { pallet, head, acknowledged } => {
                match acknowledged {
                    false => write!(
                        f,
                        "Pallet \"{}\" was deleted at {}, and this warehouse has been served, so the \
                        name stays reserved for that history. {}",
                        pallet, head, outcome
                    )?,
                    true => write!(
                        f,
                        "Refusing to re-create deleted pallet \"{}\": the new head does not descend \
                        from {}, the head it was deleted at, and this warehouse has been served, so \
                        the name stays reserved for that history. {}",
                        pallet, head, outcome
                    )?,
                }

                write!(
                    f,
                    " Run \"forklift pallet restore {}\" to bring it back at that head; or, \
                    where the warehouse is served from, \"forklift-server tombstone drop --root <warehouse> {}\" frees \
                    the name for unrelated history (and lets the deleted history be collected).",
                    pallet, pallet
                )
            }
            RefUpdateError::Backward { pallet, head } => write!(
                f,
                "Refusing to move pallet \"{}\" off {}: this warehouse has been served, so its clones \
                may rely on that head, and {}. {} To take a change out, {} that reverts it.",
                pallet.to_wire(),
                head,
                if pallet.namespace == PalletNamespace::Meta {
                    "the move takes the pallet back to an older head"
                } else {
                    "the new head does not descend from it"
                },
                outcome,
                if pallet.namespace == PalletNamespace::Meta {
                    "make a new change"
                } else {
                    "stack a parcel"
                }
            ),
            RefUpdateError::Redacted { pallet, head, path, hash, applied } => write!(
                f,
                "Refusing to set pallet \"{}\" to {}: it names \"{}\", whose content ({}) is \
                redacted in this warehouse and may never be named by a new head{}. {}",
                pallet.to_wire(),
                &head[..head.len().min(12)],
                path,
                hash,
                if *applied {
                    ", not even one the remote serves, since the redaction is applied here"
                } else {
                    ""
                },
                outcome
            ),
            RefUpdateError::Failed(message) => f.write_str(message),
        }
    }
}

/// What a ref write's decision consumed besides the ref itself, re-checked under the
/// [`RefLock`](crate::util::lock_utils::RefLock) hold of the write: a decision judged against an
/// office, an anchor or a set of pallet heads is only written while they still hold. Read once,
/// earlier in the same command, from the same storage root as the target.
///
/// There is no default: every writer states what it consumed, and [`RefPreconditions::NONE`] is
/// the explicit spelling for a decision that consumed none of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefPreconditions {
    pub office: OfficePrecondition,
    pub anchor: AnchorPrecondition,
    pub pallets: PalletsPrecondition,
}

impl RefPreconditions {
    /// A decision that consumed neither the office, the anchor nor any other pallet head.
    pub const NONE: RefPreconditions = RefPreconditions {
        office: OfficePrecondition::NotConsumed,
        anchor: AnchorPrecondition::NotConsumed,
        pallets: PalletsPrecondition::NotConsumed,
    };
}

/// The office head a write's decision was based on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfficePrecondition {
    /// The decision did not read the office.
    NotConsumed,

    /// The office must still be at this head (`None`: unborn).
    At(Option<String>),
}

/// The trust anchor a write's decision was based on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorPrecondition {
    /// The decision did not read the anchor.
    NotConsumed,

    /// The decision read no anchor: there must still be none, read through the witnesses, so a
    /// trust file lost since trust was established refuses the write (`Failed`, `trust_damaged`).
    Absent,

    /// The anchor file must still hold exactly these bytes. Compared as bytes, not as a decoded
    /// anchor: any rewrite refuses.
    Bytes(Vec<u8>),

    /// The trust file and its copy must each still stand as they did: a decision that judged
    /// both, as heal's rebuild of the office ref does, taking the copy's anchor only where the
    /// trust file's does not serve. [`AnchorPrecondition::Bytes`] reads the trust file only, so a
    /// copy, or a trust file the decision found lost or unusable, would move unseen.
    Files { trust: TrustEntryState, copy: TrustEntryState },
}

/// What stood at the trust file's path, or its copy's, when a decision read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustEntryState {
    /// Nothing.
    Absent,

    /// Something other than a file, or a link to one.
    NotAFile,

    /// A file holding exactly these bytes.
    Bytes(Vec<u8>),
}

/// The pallet heads a trust write recorded as its boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PalletsPrecondition {
    /// The decision recorded no boundary.
    NotConsumed,

    /// Every head of the scope's pallets must be a member of `boundary`. Membership, not a
    /// snapshot: a boundary head no pallet holds (a remote's, or a deleted pallet's) never
    /// refuses, while a moved head or a new pallet always does.
    WithinBoundary { boundary: Vec<String>, scope: BoundaryScope },

    /// User pallet `pallet` must still be at `head`: the pallet a decision read as holding some
    /// work (a delete's containment judgement).
    Witness { pallet: String, head: String },
}

/// The pallets a boundary was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundaryScope {
    /// The user pallets.
    UserPallets,

    /// The user pallets and every meta pallet except the office.
    AllButOffice,
}

/// Check `preconditions` against the warehouse as it is now. Lock-free: the caller holds the
/// [`RefLock`](crate::util::lock_utils::RefLock) the write that follows takes place under.
///
/// # Returns
/// * `Ok(())`              - Every precondition holds.
/// * `Err(RefUpdateError)` - `OfficeMoved`, `AnchorMoved`, then `PalletsMoved` or `WitnessMoved`
///                           for the first one that does not hold (checked in that order), or
///                           `Failed` if one could not be read, or for an `Absent` anchor whose
///                           trust file was lost (a `trust_damaged` refusal).
pub(crate) fn check_preconditions(
    _lock: &crate::util::lock_utils::RefLock,
    preconditions: &RefPreconditions,
) -> Result<(), RefUpdateError> {
    if let OfficePrecondition::At(expected) = &preconditions.office {
        let found = get_pallet_head_in(
            PalletNamespace::Meta,
            crate::util::office_utils::OFFICE_PALLET_NAME,
        )?;

        if &found != expected {
            return Err(RefUpdateError::OfficeMoved { found });
        }
    }

    let anchor = match &preconditions.anchor {
        AnchorPrecondition::NotConsumed | AnchorPrecondition::Files { .. } => None,
        AnchorPrecondition::Absent => Some(None),
        AnchorPrecondition::Bytes(bytes) => Some(Some(bytes.as_slice())),
    };

    if let AnchorPrecondition::Files { trust, copy } = &preconditions.anchor {
        let (found_trust, found_copy) = crate::util::office_utils::observe_trust_files()?;

        if &found_trust != trust || &found_copy != copy {
            return Err(RefUpdateError::AnchorMoved);
        }
    }

    if let Some(expected) = anchor {
        if crate::util::office_utils::read_trust_anchor_bytes()?.as_deref() != expected {
            return Err(RefUpdateError::AnchorMoved);
        }
    }

    // No trust file is no anchor only where nothing says trust was established: an enrollment
    // whose file was lost since the decision read none must not take an unsigned write, whatever
    // office head the decision read after its anchor.
    if preconditions.anchor == AnchorPrecondition::Absent {
        crate::util::office_utils::read_trust_anchor()?;
    }

    match &preconditions.pallets {
        PalletsPrecondition::NotConsumed => {}
        PalletsPrecondition::WithinBoundary { boundary, scope } => {
            check_within_boundary(boundary, *scope)?
        }
        PalletsPrecondition::Witness { pallet, head } => {
            let found = get_pallet_head_in(PalletNamespace::User, pallet)?;

            if found.as_deref() != Some(head.as_str()) {
                return Err(RefUpdateError::WitnessMoved {
                    pallet: pallet.clone(),
                    expected: head.clone(),
                    found,
                });
            }
        }
    }

    Ok(())
}

/// [`PalletsPrecondition::WithinBoundary`]: every head of `scope`'s pallets is in `boundary`.
fn check_within_boundary(boundary: &[String], scope: BoundaryScope) -> Result<(), RefUpdateError> {
    let boundary: std::collections::HashSet<&str> = boundary.iter().map(String::as_str).collect();

    let namespaces: &[PalletNamespace] = match scope {
        BoundaryScope::UserPallets => &[PalletNamespace::User],
        BoundaryScope::AllButOffice => &[PalletNamespace::User, PalletNamespace::Meta],
    };

    for &namespace in namespaces {
        for name in list_pallets_in(namespace)? {
            if namespace == PalletNamespace::Meta
                && name == crate::util::office_utils::OFFICE_PALLET_NAME
            {
                continue;
            }

            if let Some(found) = get_pallet_head_in(namespace, &name)? {
                if !boundary.contains(found.as_str()) {
                    return Err(RefUpdateError::PalletsMoved {
                        pallet: PalletRef { namespace, name },
                        found,
                    });
                }
            }
        }
    }

    Ok(())
}

impl From<String> for RefUpdateError {
    fn from(message: String) -> Self {
        RefUpdateError::Failed(message)
    }
}

impl From<RefUpdateError> for String {
    fn from(error: RefUpdateError) -> Self {
        match error.redacted_refusal(error.to_string(), None) {
            Some(refusal) => refusal.into(),
            None => error.to_string(),
        }
    }
}

/// Move the head of the given pallet from `expected` to `new` (see [`update_pallet_head_in`]).
///
/// # Arguments
/// * `name`     - The name of the pallet. Must be a valid pallet name.
/// * `expected` - The head the caller's work was based on (`None`: the pallet is unborn).
/// * `new`      - The hash of the new head parcel.
/// * `preconditions` - What the caller's decision consumed besides the ref.
///
/// # Returns
/// * `Ok(())`                - The head was moved.
/// * `Err(RefUpdateError)`   - The ref or a precondition moved under the caller, or the write
///                             failed.
pub fn update_pallet_head(
    name: &str,
    expected: Option<&str>,
    new: &str,
    preconditions: &RefPreconditions,
) -> Result<(), RefUpdateError> {
    update_pallet_head_in(PalletNamespace::User, name, expected, new, preconditions)
}

/// Move the head of the given meta pallet from `expected` to `new` (see
/// [`update_pallet_head_in`]).
///
/// # Arguments
/// * `name`     - The name of the meta pallet. Must be a valid pallet name.
/// * `expected` - The head the caller's work was based on (`None`: the pallet is unborn).
/// * `new`      - The hash of the new head parcel.
/// * `preconditions` - What the caller's decision consumed besides the ref.
///
/// # Returns
/// * `Ok(())`                - The head was moved.
/// * `Err(RefUpdateError)`   - The ref or a precondition moved under the caller, or the write
///                             failed.
pub fn update_meta_pallet_head(
    name: &str,
    expected: Option<&str>,
    new: &str,
    preconditions: &RefPreconditions,
) -> Result<(), RefUpdateError> {
    update_pallet_head_in(PalletNamespace::Meta, name, expected, new, preconditions)
}

/// [`update_meta_pallet_head`] for a write that takes the chain of `served`, a head the remote
/// served for this meta pallet in the same command: a lower's fast-forward to it, or a replay
/// stacked onto it. The history `served` reaches is not judged against the redactions (see
/// [`redaction_utils::check_head_write`](crate::util::redaction_utils::check_head_write)); the
/// remote judged it when it took it. Never for a write a remote sends this warehouse.
pub fn update_meta_pallet_head_served(
    name: &str,
    expected: Option<&str>,
    new: &str,
    served: &str,
    preconditions: &RefPreconditions,
) -> Result<(), RefUpdateError> {
    let served = crate::util::redaction_utils::Served::chain(served);

    update_pallet_head_checked(
        PalletNamespace::Meta,
        name,
        expected,
        new,
        preconditions,
        ClosureSource::Verify,
        None,
        Some(served),
        None,
        None,
        None,
        WriteOrder::Forward,
    )
}

/// [`update_pallet_head`] for a client adopting `served`, what the remote served for this user
/// pallet in the same command: a lower or clone taking the remote's head. When `new` is exactly
/// that head and this root has never been served, the redactions the remote reports pending do
/// not refuse it (see
/// [`redaction_utils::check_head_write`](crate::util::redaction_utils::check_head_write));
/// otherwise the write is checked like any other. Never for a write a remote sends this
/// warehouse.
pub fn adopt_pallet_head(
    name: &str,
    expected: Option<&str>,
    new: &str,
    served: crate::util::redaction_utils::Served,
    preconditions: &RefPreconditions,
) -> Result<(), RefUpdateError> {
    update_pallet_head_checked(
        PalletNamespace::User,
        name,
        expected,
        new,
        preconditions,
        ClosureSource::Verify,
        None,
        Some(served),
        None,
        None,
        None,
        WriteOrder::Forward,
    )
}

/// Move the head of a pallet from `expected` to `new`: a compare-and-set, and the only way a
/// pallet ref is written. Under the warehouse's [`RefLock`](crate::util::lock_utils::RefLock),
/// which every bay shares, the head is read and then the `preconditions` are checked; when either
/// does not hold nothing is written and the write is refused (a moved head is reported first). Otherwise the ref file is replaced
/// atomically, created (with any subfolders a `/`-separated name needs) when the pallet is unborn.
///
/// `expected` is the head the caller's work was based on, and `preconditions` the office, anchor
/// and boundary its decision consumed, all read earlier in the same command, so a move by another
/// bay or process anywhere between those reads and this write is refused rather than overwritten.
/// A target that is the office itself may carry an [`OfficePrecondition::At`] too; both must hold.
///
/// In a served warehouse (see [`tombstone_utils`](crate::util::tombstone_utils)), creating a user
/// pallet whose name has a tombstone is refused with [`RefUpdateError::Deleted`]: only a creation
/// that acknowledges that tombstone and whose new head descends from (or is) the tombstone's head
/// may take the name, through [`recreate_pallet_head`] or a remote's acknowledged update, and it
/// clears the tombstone in the same hold, since the new ref then reaches everything it held.
/// Moving a user pallet there to a parcel that does not descend from its head is refused with
/// [`RefUpdateError::Backward`]: a clone may have freed its own copy of that head's history
/// because the remote holds it, and nothing else would root it once the ref leaves. The wire is
/// fast-forward-only already; this holds the local writers (an `undo`) to the same rule. A meta
/// pallet there may not move to an ancestor of its head either, since a clone holding that head
/// would lift it straight back as a fast-forward. Its other non-descending moves stay open: a meta
/// pallet never merges, so a replay of local changes onto another head and the office lift after
/// a re-genesis both leave a head that way, and a clone still holding it finds the ref moved and
/// replays in turn.
///
/// # Arguments
/// * `namespace`     - The pallet namespace.
/// * `name`          - The name of the pallet. Must be a valid pallet name.
/// * `expected`      - The head the ref must hold (`None`: the ref must not exist).
/// * `new`           - The hash of the new head parcel.
/// * `preconditions` - What the caller's decision consumed besides the ref.
///
/// # Returns
/// * `Ok(())`                         - The head was moved.
/// * `Err(RefUpdateError::Moved)`     - The ref did not hold `expected`; nothing was written.
/// * `Err(RefUpdateError::OfficeMoved | AnchorMoved | PalletsMoved | WitnessMoved)`
///                                    - A precondition did not hold; nothing was written.
/// * `Err(RefUpdateError::Incomplete)` - A user pallet's new head does not have its history
///                                      completely present; nothing was written.
/// * `Err(RefUpdateError::Deleted)`   - The pallet was deleted in this served warehouse; nothing
///                                      was written.
/// * `Err(RefUpdateError::Backward)`  - In this served warehouse, a user pallet would move to a
///                                      parcel not descending from its head, or a meta pallet to
///                                      one of its head's ancestors; nothing was written.
/// * `Err(RefUpdateError::Failed)`    - The name is invalid, `new` is not an object hash, or the
///                                      ref could not be locked, read or written (the write may
///                                      still have landed: read the ref back to tell).
pub fn update_pallet_head_in(
    namespace: PalletNamespace,
    name: &str,
    expected: Option<&str>,
    new: &str,
    preconditions: &RefPreconditions,
) -> Result<(), RefUpdateError> {
    update_pallet_head_checked(
        namespace,
        name,
        expected,
        new,
        preconditions,
        ClosureSource::Verify,
        None,
        None,
        None,
        None,
        None,
        WriteOrder::Forward,
    )
}

/// [`update_pallet_head_in`] for undo's put-back, which moves a ref back from the head its
/// journaled operation left to the one before it: the write is ordered as a backward move, so the
/// ref's copy is written only after the ref write returned Ok (see [`write_head_locked`]).
pub(crate) fn put_back_pallet_head_in(
    namespace: PalletNamespace,
    name: &str,
    expected: &str,
    new: &str,
) -> Result<(), RefUpdateError> {
    update_pallet_head_checked(
        namespace,
        name,
        Some(expected),
        new,
        &RefPreconditions::NONE,
        ClosureSource::Verify,
        None,
        None,
        None,
        None,
        None,
        WriteOrder::Backward,
    )
}

/// What a compensating write of user pallet `name` back to the head it holds now is judged
/// against ([`compensating_head_write`]): the pallet, that head, the fetch scope, and the records
/// the ordinary write's closure walk would tolerate an absence by, all read in one hold of the ref
/// lock, which every writer of the scope and the sealed-by-hash record commits under. It borrows
/// the command's shared store-access hold, so the hold outlives every write judged by it, and
/// objects the basis vouches for are not deleted meanwhile.
///
/// A head a user ref holds is one the ordinary write already trusts, as complete at the scope and
/// against the records standing then (see
/// [`audit_utils::verify_ref_head_closure`](crate::util::audit_utils::verify_ref_head_closure)), so
/// the basis stands in for that write's walk of it. The tolerated records are read as
/// [`verify_new_head`] reads them, so they hold everything any one walk could have leaned on.
pub(crate) struct PutBackBasis<'a> {
    pallet: String,
    head: String,
    scope: PathScope,
    tolerated: Tolerated,
    _store_access: &'a crate::util::lock_utils::StoreAccessLock,
}

impl std::fmt::Debug for PutBackBasis<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PutBackBasis")
            .field("pallet", &self.pallet)
            .field("head", &self.head)
            .field("scope", &self.scope)
            .field("tolerated", &self.tolerated)
            .finish_non_exhaustive()
    }
}

impl<'a> PutBackBasis<'a> {
    /// Read the basis of user pallet `name` as it stands now, under `store_access`, the command's
    /// shared store-access hold.
    ///
    /// # Returns
    /// * `Err(String)` - The ref holds no head, or it, the fetch scope, the warehouse's mode or a
    ///                   record could not be read, or the ref lock could not be taken.
    pub(crate) fn read(
        name: &str,
        store_access: &'a crate::util::lock_utils::StoreAccessLock,
    ) -> Result<PutBackBasis<'a>, String> {
        let _lock = crate::util::lock_utils::RefLock::acquire()?;

        let head = get_pallet_head_in(PalletNamespace::User, name)?
            .ok_or_else(|| format!("Pallet \"{}\" holds no head to put back.", name))?;
        let scope = crate::util::scope_utils::read_fetch_scope()?;
        let tolerated = crate::util::sealed_utils::read_tolerated_for(
            crate::util::scope_utils::content_may_be_absent()?,
        )?;

        Ok(PutBackBasis {
            pallet: name.to_string(),
            head,
            scope,
            tolerated,
            _store_access: store_access,
        })
    }
}

/// Move user pallet `name` from `expected` back to `new`, a head it held when `basis` was read,
/// after a later step of the same command failed: a compensating write. It is the ordinary
/// checked write ([`update_pallet_head_in`]) with two differences, taken only when `basis` was
/// read for `name` and records `new` as its head. The basis stands in for the walk of `new`'s closure, and
/// the ref file is written as a compensating write
/// ([`file_utils::write_file_compensating`]), so a taint the failed step left standing does not
/// refuse it.
///
/// Every other check runs as in the ordinary write, the redaction check and the fetched-heads
/// ledger record included. The hold re-reads the fetch scope and the records the basis tolerated,
/// and when the scope changed or an entry left a record, the write is the ordinary one in full:
/// it walks `new` and writes as any other write does, and while a taint stands it is refused.
/// So is a write whose basis could not be read or was read for another pallet or head.
///
/// The basis borrows the store-access hold it was read under, so that hold stands through this
/// write. The basis is read while the ref holds `new`, before the write that may fail moves it;
/// nothing here can check that.
///
/// # Returns
/// The returns of [`update_pallet_head_in`].
pub(crate) fn compensating_head_write(
    name: &str,
    expected: &str,
    new: &str,
    basis: &Result<PutBackBasis<'_>, String>,
) -> Result<(), RefUpdateError> {
    let source = match basis {
        Ok(basis) if basis.pallet == name && basis.head == new => ClosureSource::PutBack(basis),
        _ => ClosureSource::Verify,
    };

    // Undo's put-back moved the ref back to `expected`; this write moves it on to `new`, the head
    // the operation left, so it takes the forward order: the copy is written first, as a
    // compensating write too, and never left behind the ref (see `write_head_locked`).
    update_pallet_head_checked(
        PalletNamespace::User,
        name,
        Some(expected),
        new,
        &RefPreconditions::NONE,
        source,
        None,
        None,
        None,
        None,
        None,
        WriteOrder::Forward,
    )
}

/// Where a head write's judgement of the new head's closure comes from.
#[derive(Clone, Copy, Debug)]
enum ClosureSource<'a> {
    /// The write walks the closure itself ([`verify_new_head`]).
    Verify,
    /// The caller walked it: taken when it is for this head, scope and bound, else walked again.
    Verified(&'a VerifiedClosure),
    /// A compensating write's basis, which records the head ([`compensating_head_write`]): no
    /// walk, and the ref file is written as a compensating write.
    PutBack(&'a PutBackBasis<'a>),
}

/// Which way a head write moves its ref, which orders the ref's copy write against the ref write
/// (see [`write_head_locked`]). Only undo's put-back is backward.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteOrder {
    Forward,
    Backward,
}

/// Create user pallet `name` at `new`, acknowledging the tombstone a delete in this served
/// warehouse left at `tombstone` (see [`update_pallet_head_in`]): the creation is refused unless
/// that is the name's tombstone and `new` descends from it, and clears it when it lands. A name
/// with no tombstone is created as [`update_pallet_head_in`] creates it.
pub fn recreate_pallet_head(
    name: &str,
    new: &str,
    preconditions: &RefPreconditions,
    tombstone: &str,
) -> Result<(), RefUpdateError> {
    update_pallet_head_checked(
        PalletNamespace::User,
        name,
        None,
        new,
        preconditions,
        ClosureSource::Verify,
        Some(tombstone),
        None,
        None,
        None,
        None,
        WriteOrder::Forward,
    )
}

/// [`update_pallet_head_in`] for a caller that has just verified `new`'s closure itself (a
/// remote's ref update, after its own closure check): the write skips its own verification when
/// `verified` is for `new` at the current fetch scope, walked for `namespace` and bounded at
/// `expected`, and verifies as usual otherwise. A creation
/// may acknowledge the name's tombstone, as [`recreate_pallet_head`]'s does.
pub fn update_pallet_head_verified(
    namespace: PalletNamespace,
    name: &str,
    expected: Option<&str>,
    new: &str,
    preconditions: &RefPreconditions,
    verified: &VerifiedClosure,
    tombstone: Option<&str>,
) -> Result<(), RefUpdateError> {
    update_pallet_head_checked(
        namespace,
        name,
        expected,
        new,
        preconditions,
        ClosureSource::Verified(verified),
        tombstone,
        None,
        None,
        None,
        None,
        WriteOrder::Forward,
    )
}

/// How a pallet's ref is damaged, as the repairs expect to find it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefDamage {
    /// No ref file stands where the ref belongs.
    Missing,

    /// The ref file holds these bytes, which are not a head the reader accepts.
    Unreadable(Vec<u8>),

    /// The ref file holds these bytes, which name in full a head the store has decided is absent:
    /// they parse as it, or begin with its 64 characters and do not parse. Only a meta ref is
    /// judged so, and only beside a copy naming another head the store holds.
    AbsentHead(Vec<u8>),
}

/// Set damaged user pallet `name` to `new`: the repair of a ref that is missing or does not hold
/// a hash. The compare-and-set of [`update_pallet_head_in`], expecting `damage` in place of a head,
/// re-read inside the hold, so a ref anything wrote or removed since it was judged is refused as
/// moved. The write is judged as a creation: `new`'s closure is verified, and the tombstone and
/// redaction checks apply. `preconditions` pins the trust state `new` was verified against (a
/// rebuilt head becomes a local head, which a take does not verify again).
///
/// `copy`, when given, is what heal judged at the ref's copy path: the hold also expects the copy
/// to still stand as it, so a copy file whose bytes changed since, or a copy that came or went, is
/// refused as moved, and one the hold cannot read fails the write, before anything is written. A
/// folder and a link compare as one state ([`MetaCopyState::Other`]).
pub fn repair_pallet_head(
    name: &str,
    damage: &RefDamage,
    copy: Option<&MetaCopyState>,
    new: &str,
    preconditions: &RefPreconditions,
) -> Result<(), RefUpdateError> {
    update_pallet_head_checked(
        PalletNamespace::User,
        name,
        None,
        new,
        preconditions,
        ClosureSource::Verify,
        None,
        None,
        Some(damage),
        copy,
        None,
        WriteOrder::Forward,
    )
}

/// Set damaged meta pallet `name` to `new`: heal's rebuild of a meta ref that is missing or does
/// not hold a hash, from its copy or from what its own bytes still name. The compare-and-set of
/// [`repair_pallet_head`], always given the copy heal judged: it expects the copy to still stand
/// as `copy`.
/// A meta write that landed since is refused by the ref's own compare-and-set; the copy's catches
/// a copy changed alone, as a hand edit changes it. The redaction
/// check applies; a meta pallet's history is verified by the caller, which pins the trust state it
/// verified against in `preconditions`. The ref is written first and the copy only once the ref
/// reads back at `new`, and a copy already holding those bytes is not written again, so a rebuild
/// from the copy leaves it as it was.
///
/// `judged` is the head heal chose for a lost or damaged `@redactions` ref, when heal rebuilds
/// that ref, or one beside it, before `@redactions` reads: the redaction check runs against it
/// ([`check_head_write_judged`]), and the write is refused as moved, never checked again, when
/// `@redactions`' ref or copy no longer stands as heal judged it.
///
/// [`check_head_write_judged`]: crate::util::redaction_utils::check_head_write_judged
pub fn repair_meta_pallet_head(
    name: &str,
    damage: &RefDamage,
    copy: &MetaCopyState,
    new: &str,
    preconditions: &RefPreconditions,
    judged: Option<&crate::util::redaction_utils::JudgedRedactions>,
) -> Result<(), RefUpdateError> {
    update_pallet_head_checked(
        PalletNamespace::Meta,
        name,
        None,
        new,
        preconditions,
        ClosureSource::Verify,
        None,
        None,
        Some(damage),
        Some(copy),
        judged,
        WriteOrder::Forward,
    )
}

/// Whether the ref of meta pallet `name` is still damaged as `damage` says and its copy still
/// stands as `copy`.
///
/// # Returns
/// * `Ok(false)` - Either moved.
/// * `Err`       - Either could not be read.
pub(crate) fn meta_ref_stands_as(
    name: &str,
    damage: &RefDamage,
    copy: &MetaCopyState,
) -> Result<bool, RefUpdateError> {
    match require_damage(PalletNamespace::Meta, name, damage)
        .and_then(|()| require_copy(PalletNamespace::Meta, name, copy))
    {
        Ok(()) => Ok(true),
        Err(RefUpdateError::Moved(_)) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Refuse with [`RefUpdateError::Moved`] unless the copy of pallet `name` in `namespace` still
/// stands as `judged`, read at the path a write of that ref writes its copy at. A copy that cannot
/// be read is a failure.
fn require_copy(
    namespace: PalletNamespace,
    name: &str,
    judged: &MetaCopyState,
) -> Result<(), RefUpdateError> {
    if read_file_state(copy_durable_path(namespace, name).as_path())? != *judged {
        return Err(moved(namespace, name));
    }

    Ok(())
}

/// Remove the unreadable ref of user pallet `name`, which must still hold exactly `bytes` inside
/// the ref lock, after keeping those bytes in the new file `kept`. Its copy must still stand as
/// `copy`, the state the caller judged, read under the same lock after the ref's compare: a copy
/// changed since refuses with [`RefUpdateError::Moved`], and one that cannot be read is a failure,
/// both before anything is written. Nothing else is written: no tombstone and no journal entry,
/// since nothing the ref held could be read, and the copy is left as it stands. What only that
/// ref reached is no longer rooted.
pub fn remove_damaged_ref(
    name: &str,
    bytes: &[u8],
    copy: &MetaCopyState,
    kept: &DurablePath,
) -> Result<(), RefUpdateError> {
    let _lock = crate::util::lock_utils::RefLock::acquire()?;

    require_damage(PalletNamespace::User, name, &RefDamage::Unreadable(bytes.to_vec()))?;
    require_copy(PalletNamespace::User, name, copy)?;

    keep_removed(kept, bytes, name)?;

    unlink_ref(Unlinked::Ref(PalletNamespace::User), &ref_durable_path(PalletNamespace::User, name))
        .map_err(RefUpdateError::Failed)
}

/// Whether what stands at meta pallet `name`'s copy path, read as `copy`, blocks it: something
/// that is neither a file nor a folder, which holds other names' copies and is read as no copy.
pub fn copy_blocks(name: &str, copy: &MetaCopyState) -> bool {
    *copy == MetaCopyState::Other
        && !std::fs::symlink_metadata(get_meta_copy_path(name))
            .is_ok_and(|metadata| metadata.is_dir())
}

/// The way out for meta pallet `name` while its copy path is blocked ([`copy_blocks`]), closed
/// by `rerun`: what a read of the pallet names.
pub fn blocked_copy_step(name: &str, rerun: &str) -> String {
    format!(
        "Replace what stands at the copy's path (\"{}\") with the copy's file, or restore the ref's file from a backup, then {}.",
        get_meta_copy_path(name).to_string_lossy(),
        rerun
    )
}

/// Judge `kept`, the path the removed ref of pallet `name` is to be kept in, before anything is
/// written, never following a link: a link at a folder the kept file needs ([`link_on_the_way`])
/// is refused naming it, whatever it points to, since no ref's bytes are kept through a link.
/// Nothing is written.
pub(crate) fn judge_keep_path(kept: &Path, name: &str) -> Result<(), RefUpdateError> {
    let link = link_on_the_way(kept).map_err(|e| RefUpdateError::Failed(format!(
        "Could not judge whether the file \"{}\" the ref of pallet \"{}\" was to be kept in can be written: {}",
        kept.to_string_lossy(), name, e
    )))?;
    match link {
        None => Ok(()),
        Some(link) => Err(RefUpdateError::Failed(format!(
            "Refusing to keep the ref of pallet \"{}\" in \"{}\": a link stands where a folder the kept file needs \
            must be (\"{}\"), and no ref's bytes are kept through a link. Nothing was written. {}",
            name,
            kept.to_string_lossy(),
            std::path::absolute(&link).unwrap_or_else(|_| link.clone()).to_string_lossy(),
            link_step(&link, RERUN)
        ))),
    }
}

/// Keep `bytes`, removed from a file of pallet `name`, in `kept`, a new file, judged first
/// ([`judge_keep_path`]).
fn keep_removed(durable: &DurablePath, bytes: &[u8], name: &str) -> Result<(), RefUpdateError> {
    let kept = durable.as_path();
    judge_keep_path(kept, name)?;

    // A file there whose state cannot be read may hold other bytes: it is never written over.
    if stands(kept).map_err(|e| RefUpdateError::Failed(format!(
        "Whether the file \"{}\" the ref of pallet \"{}\" was to be kept in already exists could not be read: {}",
        kept.to_string_lossy(), name, e
    )))? {
        return Err(RefUpdateError::Failed(format!(
            "The file \"{}\" the ref of pallet \"{}\" was to be kept in already exists.",
            kept.to_string_lossy(), name
        )));
    }

    if let Some(parent) = kept.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!("Error while creating the folder \"{}\": {}", parent.to_string_lossy(), e)
        })?;
    }

    file_utils::write_file_atomically(durable, bytes)?;
    Ok(())
}

/// Whether anything stands at `path`, links unfollowed: only the answer that nothing does reads as
/// absent, so a read that fails is an error, never taken for an absence (as `Path::exists` takes
/// it).
fn stands(path: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Refuse with [`RefUpdateError::Moved`] unless the ref of `name` is damaged exactly as `damage`
/// says: still absent, or still holding exactly those bytes. A link at a folder on the way
/// ([`link_on_the_way`]) is refused with [`RefUpdateError::Failed`] naming it, never read through:
/// a link appearing there is no move of the ref.
fn require_damage(
    namespace: PalletNamespace,
    name: &str,
    damage: &RefDamage,
) -> Result<(), RefUpdateError> {
    let path = get_pallet_ref_path(namespace, name);

    let reference = PalletRef { namespace, name: name.to_string() }.to_wire();
    if let Some(link) = link_on_the_way(&path).map_err(|e| {
        RefUpdateError::Failed(format!(
            "Could not judge whether the ref of pallet \"{}\" stands: {}",
            reference, e
        ))
    })? {
        return Err(RefUpdateError::Failed(format!(
            "Refusing to change the damaged ref of pallet \"{}\": {}. Nothing was written. {}",
            reference,
            behind_link(&link),
            link_step(&link, RERUN)
        )));
    }

    let holds = match damage {
        // A ref whose state cannot be read is not known to be lost.
        RefDamage::Missing => !stands(&path).map_err(|e| {
            RefUpdateError::Failed(format!(
                "Error while reading whether the ref of pallet \"{}\" stands: {}",
                reference, e
            ))
        })?,
        // Nor is one whose state cannot be read known to have moved: a stat that fails is no
        // answer, and filed as moved it would be judged again into the same failure.
        RefDamage::Unreadable(bytes) | RefDamage::AbsentHead(bytes) => {
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_file() => {
                    std::fs::read(&path).map_err(|e| {
                        RefUpdateError::Failed(format!(
                            "Error while reading the ref of pallet \"{}\": {}",
                            reference, e
                        ))
                    })? == *bytes
                }
                Ok(_) => false,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => {
                    return Err(RefUpdateError::Failed(format!(
                        "Error while reading whether the ref of pallet \"{}\" stands: {}",
                        reference, e
                    )));
                }
            }
        }
    };

    if !holds {
        return Err(moved(namespace, name));
    }

    Ok(())
}

/// [`RefUpdateError::Moved`] for a damaged ref of `name` in `namespace` that no longer stands as
/// judged, naming the head it reads at now, if any.
fn moved(namespace: PalletNamespace, name: &str) -> RefUpdateError {
    RefUpdateError::Moved(RefMoved {
        reference: PalletRef { namespace, name: name.to_string() },
        expected: None,
        found: get_pallet_head_in(namespace, name).ok().flatten(),
    })
}

/// The heads of every user pallet whose ref can be read; a damaged ref is skipped. The bound of a
/// closure walk, which a missing bound only makes check more.
pub(crate) fn readable_user_heads() -> Result<Vec<String>, String> {
    Ok(list_pallets_in(PalletNamespace::User)?
        .into_iter()
        .filter_map(|name| get_pallet_head_in(PalletNamespace::User, &name).ok().flatten())
        .collect())
}

/// That a head's closure was verified, at which fetch scope, and down to which bound. The bound matters
/// because the walk trusts what the bound reaches, a root it carries included: a write takes the
/// proof only when the bound is the head its compare-and-set pins the ref to. Minted only by the verifier
/// ([`audit_utils::verify_parcel_closure_for_write`](crate::util::audit_utils::verify_parcel_closure_for_write)),
/// so holding one means the check ran.
#[derive(Clone, Debug)]
pub struct VerifiedClosure {
    head: String,
    scope: PathScope,
    bound: Option<String>,
}

impl VerifiedClosure {
    pub(crate) fn new(head: &str, scope: PathScope, bound: Option<&str>) -> VerifiedClosure {
        VerifiedClosure { head: head.to_string(), scope, bound: bound.map(str::to_string) }
    }
}

/// The compare-and-set behind [`update_pallet_head_in`] and [`update_pallet_head_verified`].
///
/// A user-pallet ref moving to a new parcel first has that parcel's closure verified (see
/// [`verify_new_head`]), before the lock, since the walk can be long and the hold does no walking.
/// Objects cannot vanish between the walk and the write: every command that writes a ref holds
/// the store-access lock shared, which every deleter needs exclusively. The fetch scope can change
/// in between, though (a `scope fetch` in another bay commits a widened one under the lock), so the
/// hold re-reads it, and when it is no longer the scope verified against, the hold is released and
/// the closure verified again at the new one. A verification that held an absence by the
/// sealed-by-hash record has the hold re-read the record the same way, since its writers commit
/// under the lock too.
///
/// The redaction check ([`redaction_utils::check_head_write`]) walks before the lock as well, and
/// the hold re-reads the `@redactions` head it was checked against, and in a partial warehouse
/// whether what the walk skipped as absent is still absent, starting over when either moved
/// (see [`HeadWriteCheck::stands`]).
///
/// [`HeadWriteCheck::stands`]: crate::util::redaction_utils::HeadWriteCheck::stands
///
/// [`redaction_utils::check_head_write`]: crate::util::redaction_utils::check_head_write
///
/// A creation's tombstone check works the same way: whether `new` descends from the tombstone's
/// head is walked before the lock, and the hold re-reads the tombstone, starting over when it
/// changed meanwhile. So does a served warehouse's refusal of a move off a head `new` does not
/// descend from: the hold re-reads the served mark.
fn update_pallet_head_checked(
    namespace: PalletNamespace,
    name: &str,
    expected: Option<&str>,
    new: &str,
    preconditions: &RefPreconditions,
    source: ClosureSource,
    acknowledged: Option<&str>,
    served: Option<crate::util::redaction_utils::Served>,
    damaged: Option<&RefDamage>,
    copy: Option<&MetaCopyState>,
    judged: Option<&crate::util::redaction_utils::JudgedRedactions>,
    order: WriteOrder,
) -> Result<(), RefUpdateError> {
    // A repair judges the write as a creation: nothing it replaces is a head.
    debug_assert!(damaged.is_none() || expected.is_none(), "a repair expects no head");
    debug_assert!(copy.is_none() || damaged.is_some(), "only a repair expects a copy");
    debug_assert!(
        judged.is_none() || (copy.is_some() && namespace == PalletNamespace::Meta),
        "only a meta repair is judged against a chosen @redactions head"
    );
    debug_assert!(
        !matches!(source, ClosureSource::PutBack(_))
            || (namespace == PalletNamespace::User && expected.is_some()),
        "only a user ref's put-back over a head is judged against a basis"
    );
    let mut source = source;

    // Checked before the lock too, so an invalid write never waits for it.
    validate_head_write(name, new)?;

    // The fetch scope the closure was verified at, and the sealed-by-hash record when an absence
    // it holds let the head pass. A put-back's basis was read at a scope, beside records any walk
    // of a head the ref held could have leaned on, so the hold judges it as it judges a walk.
    let mut verified_at = match (closure_to_verify(namespace, expected, new), source) {
        (false, _) => None,
        (true, ClosureSource::PutBack(basis)) => {
            Some((basis.scope.clone(), Some(basis.tolerated.clone())))
        }
        (true, source) => {
            let scope = crate::util::scope_utils::read_fetch_scope()?;

            let leaned_on = match source {
                ClosureSource::Verified(verified)
                    if verified.head == new
                        && verified.scope == scope
                        && verified.bound.as_deref() == expected =>
                {
                    None
                }
                _ => verify_new_head(name, expected, new, &scope)?,
            };

            Some((scope, leaned_on))
        }
    };

    // Worked out before the lock, since it can walk history: the compare-and-set pins the ref to
    // `expected`, so what it says about `expected` holds inside the hold too. After the closure
    // check, so a head whose ancestry is missing is refused as incomplete rather than failing
    // this walk first.
    let left = left_unreached(namespace, expected, new)?;

    let mut tombstone = recreated_tombstone(namespace, name, expected, new, acknowledged)?;
    let mut backward = served_backward(namespace, expected, new)?;
    // Its refusal, or a walk that failed, is reported only inside the hold and after the compares,
    // so a ref or precondition that moved meanwhile is what the caller hears.
    let check_redactions = || match judged {
        Some(judged) => crate::util::redaction_utils::check_head_write_judged(
            namespace, name, expected, new, judged,
        ),
        None => {
            crate::util::redaction_utils::check_head_write(namespace, name, expected, new, served)
        }
    };
    let mut redaction = check_redactions();

    loop {
        #[cfg(test)]
        tests::before_hold_checkpoint();

        let lock = crate::util::lock_utils::RefLock::acquire()?;

        // The ref's own compare goes first: a ref another writer moved, perhaps to this very
        // parcel (which callers read as landed), reports that move, never a precondition it
        // would mask.
        match damaged {
            Some(damage) => require_damage(namespace, name, damage)?,
            None => {
                require_head(namespace, name, expected)?;
            }
        }
        if let Some(copy) = copy {
            require_copy(namespace, name, copy)?;
        }
        check_preconditions(&lock, preconditions)?;

        if tombstone_of(namespace, name, expected)?
            != tombstone.as_ref().map(|(head, _)| head.clone())
        {
            drop(lock);
            tombstone = recreated_tombstone(namespace, name, expected, new, acknowledged)?;
            continue;
        }

        if let Some((head, descends)) = &tombstone {
            let acknowledged = acknowledged == Some(head.as_str());

            if !acknowledged || !descends {
                return Err(RefUpdateError::Deleted {
                    pallet: name.to_string(),
                    head: head.clone(),
                    acknowledged,
                });
            }
        }

        // `mark_served` writes the mark under this lock, so a move judged here either lands
        // before the warehouse is first served or is judged against the mark.
        if served_move(expected, new)? != backward.is_some() {
            drop(lock);
            backward = served_backward(namespace, expected, new)?;
            continue;
        }

        if backward == Some(true) {
            return Err(RefUpdateError::Backward {
                pallet: PalletRef { namespace, name: name.to_string() },
                head: expected.unwrap_or_default().to_string(),
            });
        }

        if let Some((scope, leaned_on)) = &verified_at {
            let current = crate::util::scope_utils::read_fetch_scope()?;

            // A record the verification leaned on is read again too: a refill or a repair may
            // have dropped the sealed entry that held an absence, and heal or a prune the
            // unavailable one. An entry added since undoes nothing, and the applied redactions and
            // the withheld content only ever grow. A full warehouse leaned on no sealed entry, so
            // it reads that record only when it holds one.
            let record_moved = match leaned_on {
                Some(tolerated) => {
                    (!tolerated.sealed.is_empty()
                        && !crate::util::sealed_utils::read_sealed()?
                            .holds_all_of(&tolerated.sealed))
                        || (!tolerated.unavailable.is_empty() && {
                            let now = crate::util::unavailable::read_unavailable()?;
                            tolerated.unavailable.entries().any(|(hash, _)| !now.contains(hash))
                        })
                }
                None => false,
            };

            if &current != scope || record_moved {
                drop(lock);
                // From here the write is the ordinary one in full: walked, and written as any.
                source = ClosureSource::Verify;
                let leaned_on = verify_new_head(name, expected, new, &current)?;
                verified_at = Some((current, leaned_on));
                // What a partial warehouse holds decided what the redaction walk skipped.
                redaction = check_redactions();
                continue;
            }
        }

        // `@redactions` is written under this lock too, so a redaction either lands before this
        // hold, and the head is checked against it, or after the write.
        if !redaction.stands(&lock)? {
            // A judged head was chosen from `@redactions` as heal found it, so once that moved,
            // checking again would only choose the same head: the write is refused as moved.
            if redaction.judged().is_some() {
                return Err(moved(
                    PalletNamespace::Meta,
                    crate::util::redaction_utils::REDACTIONS_PALLET_NAME,
                ));
            }

            drop(lock);
            redaction = check_redactions();
            continue;
        }

        let check = redaction.outcome()?;

        let compensating = matches!(source, ClosureSource::PutBack(_));
        let written = write_head_locked(
            &lock,
            namespace,
            name,
            expected,
            new,
            left,
            check,
            damaged,
            order,
            compensating,
        );

        // A write can land and still report a failure, so the ref is read back before the
        // tombstone is kept. Once it has landed, a tombstone that cannot be cleared fails nothing:
        // beside a live ref it only over-roots, and the next removal of the name replaces it.
        if tombstone.is_some()
            && (written.is_ok()
                || get_pallet_head_in(namespace, name).ok().flatten().as_deref() == Some(new))
        {
            let _ = clear_tombstone(&lock, name);
        }

        return written;
    }
}

/// The head of the tombstone a write of `new` over `expected` would re-create, and whether the
/// write may: `acknowledged` names that head and `new` descends from (or is) it. `None` unless the
/// write creates a user pallet whose name has a tombstone (see [`tombstone_of`]).
fn recreated_tombstone(
    namespace: PalletNamespace,
    name: &str,
    expected: Option<&str>,
    new: &str,
    acknowledged: Option<&str>,
) -> Result<Option<(String, bool)>, String> {
    let Some(head) = tombstone_of(namespace, name, expected)? else {
        return Ok(None);
    };

    // A creation that does not acknowledge the tombstone is refused whatever it descends from, so
    // its history is not walked.
    let descends =
        acknowledged == Some(head.as_str()) && crate::util::merge_utils::is_ancestor(&head, new)?;

    Ok(Some((head, descends)))
}

/// The head of the tombstone of user pallet `name`, when a write over `expected` creates it: only
/// a creation is bound by a tombstone, and only a served warehouse has any. The mark is read
/// fail-closed.
fn tombstone_of(
    namespace: PalletNamespace,
    name: &str,
    expected: Option<&str>,
) -> Result<Option<String>, String> {
    use crate::util::tombstone_utils;

    if expected.is_some() || namespace != PalletNamespace::User || !tombstone_utils::is_served()? {
        return Ok(None);
    }

    Ok(tombstone_utils::read_tombstones()?.named.remove(name))
}

/// Whether a write of `new` over `expected` moves a pallet of a served warehouse, whose clones may
/// rely on the head it leaves. The mark is read fail-closed.
fn served_move(expected: Option<&str>, new: &str) -> Result<bool, String> {
    Ok(expected.is_some_and(|old| old != new) && crate::util::tombstone_utils::is_served()?)
}

/// For a [`served_move`], whether it moves back off the head it leaves, which refuses it: for a
/// user pallet, `new` does not descend from that head; for a meta pallet, `new` is one of its
/// ancestors (see [`update_pallet_head_in`]). `None` for any other write.
pub(crate) fn served_backward(
    namespace: PalletNamespace,
    expected: Option<&str>,
    new: &str,
) -> Result<Option<bool>, String> {
    use crate::util::merge_utils::is_ancestor;

    match expected {
        Some(old) if served_move(expected, new)? => Ok(Some(match namespace {
            PalletNamespace::User => !is_ancestor(old, new)?,
            PalletNamespace::Meta => is_ancestor(new, old)?,
        })),
        _ => Ok(None),
    }
}

/// Remove `name`'s tombstone from the list, under the held ref lock.
fn clear_tombstone(lock: &crate::util::lock_utils::RefLock, name: &str) -> Result<(), String> {
    use crate::util::tombstone_utils;

    let mut tombstones = tombstone_utils::read_tombstones()?;

    if tombstones.named.remove(name).is_some() {
        tombstone_utils::write_tombstones(lock, &tombstones)?;
    }

    Ok(())
}

/// Whether a write of `new` over `expected` must verify `new`'s closure: a user-pallet ref moving
/// to a parcel it does not already hold. A meta pallet's writers verify their own history.
fn closure_to_verify(namespace: PalletNamespace, expected: Option<&str>, new: &str) -> bool {
    namespace == PalletNamespace::User && expected != Some(new)
}

/// Verify that `new`'s history is completely present at the fetch scope `scope`, back to what
/// some user-pallet ref already reaches ([`audit_utils::verify_ref_head_closure`]), refusing with
/// [`RefUpdateError::Incomplete`] otherwise. `expected`, the ref's current head, is one of those.
///
/// Any warehouse tolerates an absent file's content a redaction it applied names, or its head
/// withholds. A partial warehouse
/// (sparse, or a cache) also tolerates one the sealed-by-hash record holds; a full warehouse
/// tolerates nothing else. The mode and the records are read only when the walk without them
/// fails, so a warehouse holding the whole closure never depends on them.
///
/// # Returns
/// * `Ok(None)`            - Everything is present.
/// * `Ok(Some(tolerated))` - Everything is present or held by `tolerated`, which the walk leaned
///                           on.
///
/// [`audit_utils::verify_ref_head_closure`]: crate::util::audit_utils::verify_ref_head_closure
pub(crate) fn verify_new_head(
    name: &str,
    expected: Option<&str>,
    new: &str,
    scope: &PathScope,
) -> Result<Option<Tolerated>, RefUpdateError> {
    // Bounded by the readable user refs only: a damaged ref bounds nothing, and a narrower bound
    // only makes the walk check more, so a damaged ref never reads as "history incomplete".
    let heads = readable_user_heads()?;

    let verify = |sealed| {
        crate::util::audit_utils::verify_ref_head_closure(new, &heads, expected, scope, sealed)
    };
    let incomplete = |missing| RefUpdateError::Incomplete {
        pallet: name.to_string(),
        head: new.to_string(),
        missing,
    };
    let missing = match verify(None) {
        Ok(()) => return Ok(None),
        Err(missing) => missing,
    };

    // Only a partial warehouse holds anything by hash alone: a full one must hold every object a
    // redaction it applied, a withholding or the unavailable record does not name. Any warehouse
    // may lack those, since its history names bytes taken away or never fetched.
    let partial = crate::util::scope_utils::content_may_be_absent().map_err(|error| RefUpdateError::Failed(format!(
        "Cannot tell whether the history of {} is complete: {}, and whether this warehouse may lack \
        content cannot be read. {}",
        &new[..new.len().min(12)], missing.trim_end_matches('.'), error
    )))?;

    let unreadable = |error: String| {
        RefUpdateError::Failed(format!(
            "Cannot tell whether the history of {} is complete: {}, and the record of objects held by \
        hash, of the redactions applied here, of the content withheld here or of the content recorded \
        unavailable, cannot be read. {}",
            &new[..new.len().min(12)],
            missing.trim_end_matches('.'),
            error
        ))
    };

    let tolerated = crate::util::sealed_utils::read_tolerated_for(partial).map_err(unreadable)?;

    if tolerated.is_empty() {
        return Err(incomplete(missing));
    }

    verify(Some(&tolerated)).map_err(incomplete)?;

    Ok(Some(tolerated))
}

/// The head a write of `new` over `expected` leaves no longer reached from its ref, when that
/// matters: a user-pallet ref in a sparse warehouse moving to a parcel that does not descend from
/// its old head. Such a head goes into the fetched-heads ledger with the write, so a `scope fetch`
/// walks it before an `undo` can write it back.
fn left_unreached<'a>(
    namespace: PalletNamespace,
    expected: Option<&'a str>,
    new: &str,
) -> Result<Option<&'a str>, String> {
    let old = match expected {
        Some(old) if namespace == PalletNamespace::User && old != new => old,
        _ => return Ok(None),
    };

    if crate::util::scope_utils::read_fetch_scope()?.is_full()
        || crate::util::merge_utils::is_ancestor(old, new)?
    {
        return Ok(None);
    }

    Ok(Some(old))
}

/// Refuse with [`RefUpdateError::Moved`] unless the ref holds `expected`; the head it holds.
fn require_head(
    namespace: PalletNamespace,
    name: &str,
    expected: Option<&str>,
) -> Result<Option<String>, RefUpdateError> {
    let found = get_pallet_head_in(namespace, name)?;

    if found.as_deref() != expected {
        return Err(RefUpdateError::Moved(RefMoved {
            reference: PalletRef { namespace, name: name.to_string() },
            expected: expected.map(str::to_string),
            found,
        }));
    }

    Ok(found)
}

/// The refusals of a head write that need no lock: an invalid name, or a value the reader would
/// refuse.
fn validate_head_write(name: &str, new: &str) -> Result<(), RefUpdateError> {
    validate_pallet_name(name)?;

    // The writer holds the reader's rule: a ref `get_pallet_head_in` would refuse is never stored.
    if !object_utils::is_object_hash(new) {
        return Err(RefUpdateError::Failed(format!(
            "Refusing to set the head of pallet \"{}\": the value is not an object hash (64 \
            lowercase hex characters).",
            name
        )));
    }

    Ok(())
}

/// [`update_pallet_head_in`]'s compare-and-set without its lock or its preconditions, for a writer
/// that already holds the [`RefLock`](crate::util::lock_utils::RefLock) and checked what it
/// consumed under it (a trust install, which writes the anchor and the office in one hold). Keeps
/// the readback and the write log.
///
/// It is where `left`, the head the write leaves unreached ([`left_unreached`], worked out before
/// the hold), is recorded in the fetched-heads ledger, in the same hold as the write. It takes the
/// write's [`RedactionCheck`](crate::util::redaction_utils::RedactionCheck), which only the
/// redaction walk builds, and refuses one for another write or one `@redactions` has moved past,
/// so no head reaches the ref unchecked. It verifies no closure, so a user-pallet head write must reach it through [`update_pallet_head_checked`],
/// which verifies the new head, takes a [`VerifiedClosure`] for exactly that head, scope and
/// namespace, or judges a put-back against a [`PutBackBasis`] recording that head. Its one other caller, the trust install, writes the meta office ref, whose writer
/// verifies its own history.
pub(crate) fn update_pallet_head_locked(
    lock: &crate::util::lock_utils::RefLock,
    namespace: PalletNamespace,
    name: &str,
    expected: Option<&str>,
    new: &str,
    left: Option<&str>,
    redaction: &crate::util::redaction_utils::RedactionCheck,
) -> Result<(), RefUpdateError> {
    write_head_locked(
        lock,
        namespace,
        name,
        expected,
        new,
        left,
        redaction,
        None,
        WriteOrder::Forward,
        false,
    )
}

/// [`update_pallet_head_locked`], or with `damaged`, the repair of a ref damaged that way
/// ([`repair_pallet_head`]): the compare inside the hold expects the damage, not a head.
///
/// A ref's write also writes its copy, under this same hold: a user ref's in
/// [`FOLDER_NAME_PALLETS_COPY_ROOT`], a meta ref's in [`FOLDER_NAME_META_COPY_ROOT`], in the same
/// orders. Outside a write in flight, the copy names the ref's head, its own prior head, or the
/// head of a forward write that passed every check of its own (left ahead by a crash or a failed
/// restore); a backward write never leaves it at a head older than the ref's:
/// - A forward write over a standing ref (every write but undo's put-back, a move to an ancestor
///   or a re-genesis included) writes the copy first, unless it already holds the new bytes. When
///   the copy write or the ref write returns an error, both files are read back (a write can land
///   and still return an error). A copy that landed beside a ref that read back at another head
///   is restored to its own prior state, its prior bytes or its absence, and never to the ref's
///   bytes; beside a ref that does not read back, it is left at the new head. A restore that does
///   not land leaves the copy at the new head too, which passed every check of this write.
/// - A birth (the ref held no head) writes the ref first, and the copy only when the ref, read
///   back, holds the new bytes. A birth refused before any rename writes no copy.
/// - A backward write (undo's put-back) writes the ref first, and the copy only when the ref
///   write returned Ok: one that returned an error may have renamed into place without a durable
///   folder, so a copy written after it could outlive it across a power cut. The copy is then left
///   at its prior head, the newer one. Once the ref write returned Ok the put-back has happened,
///   so a copy write that fails after it fails nothing: the copy stays at its prior head, the
///   newer one, as after an error, until a mend sets it to the ref ([`mend_ref_copy`], heal's
///   mend of the copy beside an intact ref, user or meta). A birth's copy failure, by contrast,
///   is returned beside a ref that stands, as a ref write that lands and still fails is: a
///   put-back's caller undoes the rest of its operation on an error, which would leave the undo
///   half applied.
///
/// Before anything is written, the fetch ledger included, and in every order, the ref path is
/// judged ([`judge_ref_path`]) and then the copy path ([`clear_copy_path`]). The ref path comes
/// first because a user ref's copy path mirrors its ref path: a standing pallet whose name extends
/// this one, or that this one extends, blocks both, and only the ref path's refusal leaves its
/// copy where it is. At the copy path, a link, something other than a folder where a folder is needed,
/// or a folder at the copy path that holds anything but folders is refused, and a folder there
/// that holds only folders is removed. A copy that outlived its ref can leave either blockage
/// for a nested name; for a meta ref, whose names are fixed, only a hand edit can, and a
/// put-back refused for one fails like any other.
///
/// With `compensating`, a user ref and its copy are written as compensating writes
/// ([`file_utils::write_file_compensating`]), so a taint standing does not refuse them: only for
/// a write judged against a put-back's basis ([`compensating_head_write`]).
#[allow(clippy::too_many_arguments)]
fn write_head_locked(
    lock: &crate::util::lock_utils::RefLock,
    namespace: PalletNamespace,
    name: &str,
    expected: Option<&str>,
    new: &str,
    left: Option<&str>,
    redaction: &crate::util::redaction_utils::RedactionCheck,
    damaged: Option<&RefDamage>,
    order: WriteOrder,
    compensating: bool,
) -> Result<(), RefUpdateError> {
    debug_assert!(
        !compensating || namespace == PalletNamespace::User,
        "only a user ref is written as a compensating write"
    );
    validate_head_write(name, new)?;
    if namespace == PalletNamespace::Meta {
        // A name read from elsewhere, such as an undo entry, may be no meta pallet's, and only a
        // meta pallet has a ref and a copy here. After the head's own check, as the message cuts
        // the head at a byte offset.
        refuse_unknown_meta_pallet(
            name,
            &format!("set pallet \"@{}\" to {}", name, &new[..new.len().min(12)]),
        )?;
    }

    if !redaction.is_for(namespace, name, expected, new) || !redaction.holds(lock)? {
        return Err(RefUpdateError::Failed(format!(
            "Refusing to set pallet \"{}\" to {}: its check against the redactions is for another \
            write, or what it was checked against changed since. The pallet was not moved. Run the \
            command again.",
            PalletRef { namespace, name: name.to_string() }.to_wire(),
            &new[..new.len().min(12)]
        )));
    }

    let found = match damaged {
        Some(damage) => {
            require_damage(namespace, name, damage)?;
            None
        }
        None => require_head(namespace, name, expected)?,
    };

    // The ref path before the copy path: what blocks a copy path may be the copy of a standing
    // ref, whose own path is refused here without a way out that would move it.
    judge_ref_path(namespace, name)?;
    let copy = copy_durable_path(namespace, name);
    clear_copy_path(namespace, name, &copy, compensating, CopyPathFor::Write)?;

    if let Some(old) = left {
        crate::util::fetch_ledger::record_fetch(lock, old, name)?;
    }

    let path = ref_durable_path(namespace, name);
    let bytes = format!("{}\n", new).into_bytes();
    let landed = || get_pallet_head_in(namespace, name).ok().flatten().as_deref() == Some(new);
    let write_ref = || match compensating {
        false => write_ref_file(&path, name, &bytes),
        true => write_ref_file_with(&path, name, &bytes, file_utils::write_file_compensating),
    };
    let write_copy = || write_copy_file(&copy, &bytes, compensating);

    let written = match (order, found.is_some()) {
        (WriteOrder::Backward, _) => write_ref().map(|()| {
            let _ = write_copy();
        }),
        (WriteOrder::Forward, false) => {
            let written = write_ref();

            match landed() {
                true => written.and(write_copy()),
                false => written,
            }
        }
        (WriteOrder::Forward, true) => {
            let prior = read_file_state(copy.as_path())?;
            // A copy already at the new bytes is not written again (`write_copy_file`), and
            // `restore_copy` finds it at its prior state.
            match write_copy() {
                Ok(()) => match write_ref() {
                    // Restored only beside a ref that reads back at another head: one that does
                    // not read back may have landed.
                    Err(e)
                        if get_pallet_head_in(namespace, name)
                            .is_ok_and(|head| head.as_deref() != Some(new)) =>
                    {
                        Err(restore_copy(&copy, &prior, e))
                    }
                    written => written,
                },
                // The ref is not written, so it holds its prior head.
                Err(e) => Err(restore_copy(&copy, &prior, e)),
            }
        }
    };

    // A failed write can still have landed (the rename went through, the directory sync did not);
    // the log records what the ref now holds, so it is read back rather than inferred.
    if written.is_ok() || landed() {
        log_write(
            PalletRef { namespace, name: name.to_string() }.to_wire(),
            found,
            Some(new.to_string()),
        );
    }

    written?;

    Ok(())
}

/// Write the ref file at `path` of pallet `name`, creating its folder. A folder standing where
/// the ref file must go is refused before anything is written.
fn write_ref_file(path: &DurablePath, name: &str, bytes: &[u8]) -> Result<(), String> {
    write_ref_file_with(path, name, bytes, file_utils::write_file_atomically)
}

/// [`write_ref_file`], writing the bytes with `write`.
fn write_ref_file_with(
    durable: &DurablePath,
    name: &str,
    bytes: &[u8],
    write: fn(&DurablePath, &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let path = durable.as_path();
    // A folder where the ref file must go (left by a nested name whose emptied folders could not
    // be removed) reads as an unborn pallet; writing over it is refused by name, never attempted.
    // `judge_ref_path` refuses it first; this is the guard at the write.
    if path.is_dir() {
        return Err(folder_at_ref_path(name, path));
    }

    if let Some(parent) = path.parent() {
        file_utils::create_folder_if_not_exists(parent)?;
    }

    write(durable, bytes)
}

/// The refusal of a folder at pallet `name`'s ref path `path` that holds no pallet's ref.
fn folder_at_ref_path(name: &str, path: &Path) -> String {
    format!(
        "Refusing to write the ref of pallet \"{}\": a folder stands where its ref file must go \
        (\"{}\"). Move that folder out of the pallets folder, and run the command again.",
        name,
        std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()).to_string_lossy()
    )
}

/// Judge pallet `name`'s ref path in `namespace` before its write writes anything, never following
/// a link: a link at a folder the ref needs, from the namespace folder down, is refused naming it
/// ([`link_on_the_way`]), since no ref is written through a link. A folder at the ref path is
/// refused. For a user ref, when the folder holds the ref of a pallet whose name extends this
/// one ([`collect_pallet_names`]), the refusal states that fact and names no way out, since moving
/// the folder would move that pallet's ref; otherwise, as for a meta ref, it is the write's own
/// refusal. (A link at the ref path never reaches here: the head's read refuses it first.) Something other than a folder at a folder the ref needs, such as the ref of a pallet
/// this name extends, is refused stating the fact. Nothing is removed.
fn judge_ref_path(namespace: PalletNamespace, name: &str) -> Result<(), RefUpdateError> {
    let durable = ref_durable_path(namespace, name);
    let path = durable.as_path();
    let absolute = |at: &Path| {
        std::path::absolute(at).unwrap_or_else(|_| at.to_path_buf()).to_string_lossy().into_owned()
    };

    if let Some(link) = link_on_the_way(path).map_err(RefUpdateError::Failed)? {
        return Err(RefUpdateError::Failed(format!(
            "Refusing to write the ref of pallet \"{}\": a link stands where a folder its ref needs must be \
            (\"{}\"), and no ref is written through a link. Nothing was written. {}",
            name,
            absolute(&link),
            link_step(&link, RERUN)
        )));
    }

    if path.is_dir() {
        if namespace == PalletNamespace::User {
            let mut below = Vec::new();
            collect_pallet_names(path, name, &mut below)?;
            if let Some(standing) = below.first() {
                return Err(RefUpdateError::Failed(format!(
                    "Refusing to write the ref of pallet \"{}\": a folder stands where its ref file \
                    must go (\"{}\"), and the ref of pallet \"{}\" stands below it. Nothing was \
                    written.",
                    name,
                    absolute(path),
                    standing
                )));
            }
        }

        return Err(RefUpdateError::Failed(folder_at_ref_path(name, path)));
    }

    // Every folder the ref needs, from the namespace folder down to the ref's own folder.
    let root = get_namespace_folder(namespace);
    let mut needed = vec![root.clone()];
    if let Some(parent) = path.parent().and_then(|parent| parent.strip_prefix(&root).ok()) {
        let mut folder = root.clone();
        for part in parent.components() {
            folder.push(part);
            needed.push(folder.clone());
        }
    }
    for folder in &needed {
        match std::fs::symlink_metadata(folder) {
            // Nothing stands below a folder that is not there; the write creates it.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(RefUpdateError::Failed(format!(
                    "Error while reading \"{}\": {}",
                    folder.to_string_lossy(),
                    e
                )));
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(RefUpdateError::Failed(format!(
                    "Refusing to write the ref of pallet \"{}\": something other than a folder stands \
                where a folder its ref needs must be (\"{}\"), such as the ref of a pallet whose \
                name this one extends. Nothing was written.",
                    name,
                    absolute(folder)
                )));
            }
            Ok(_) => {}
        }
    }

    Ok(())
}

/// Write a ref's copy at `durable` with `bytes`, unless it already holds exactly them; with
/// `compensating`, as a compensating write ([`file_utils::write_file_compensating`]).
fn write_copy_file(durable: &DurablePath, bytes: &[u8], compensating: bool) -> Result<(), String> {
    let path = durable.as_path();
    if read_file_state(path).ok() == Some(MetaCopyState::Bytes(bytes.to_vec())) {
        return Ok(());
    }

    if let Some(parent) = path.parent() {
        file_utils::create_folder_if_not_exists(parent)?;
    }

    match compensating {
        false => file_utils::write_file_atomically(durable, bytes),
        true => file_utils::write_file_compensating(durable, bytes),
    }
}

/// What a judgment of a copy path ([`clear_copy_path`]) comes before, which its refusal names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CopyPathFor {
    /// A write of the ref and its copy.
    Write,
    /// A removal of a user ref, whose copy goes first.
    Removal,
}

/// Judge the copy path `copy` of pallet `name` in `namespace` before its write or removal (`for_`)
/// changes anything, never following a link, from the copy folder down. A link at the copy path or
/// at a folder it needs, something other than a folder at a folder it needs, or a folder at the
/// copy path that holds anything but folders is refused, naming its absolute path. A folder at the
/// copy path that holds only folders holds no head, and is removed, deepest first, each removal's
/// folder synced; unless the write is `compensating`, a standing taint refuses it first, with
/// nothing changed. A file there is left for the copy write, which replaces it, or for the
/// removal, which unlinks it with its ref; a write never removes a file here, since one may hold
/// the only remaining record of a lost ref's head.
fn clear_copy_path(
    namespace: PalletNamespace,
    name: &str,
    copy: &DurablePath,
    compensating: bool,
    for_: CopyPathFor,
) -> Result<(), RefUpdateError> {
    let folder_name = match namespace {
        PalletNamespace::User => FOLDER_NAME_PALLETS_COPY_ROOT,
        PalletNamespace::Meta => FOLDER_NAME_META_COPY_ROOT,
    };
    let root = forklift_root().join(folder_name);
    let path = copy.as_path();
    let wire = PalletRef { namespace, name: name.to_string() }.to_wire();
    let move_out = format!("Move it out of the {} folder, and run the command again.", folder_name);
    let refuse = |at: &Path, what: &str, step: &str| {
        let at = std::path::absolute(at).unwrap_or_else(|_| at.to_path_buf());
        RefUpdateError::Failed(match for_ {
            CopyPathFor::Write => format!(
                "Refusing to write the copy of pallet \"{}\"'s ref: {} (\"{}\"). Nothing was written. {}",
                wire,
                what,
                at.to_string_lossy(),
                step
            ),
            CopyPathFor::Removal => format!(
                "Refusing to remove pallet \"{}\" with its ref's copy: {} (\"{}\"). Nothing was \
                changed. {}",
                wire,
                what,
                at.to_string_lossy(),
                step
            ),
        })
    };
    let unreadable = |at: &Path, e: std::io::Error| {
        RefUpdateError::Failed(format!("Error while reading \"{}\": {}", at.to_string_lossy(), e))
    };

    // Every folder the copy needs, from the copy folder down to the copy's own folder.
    let mut needed = vec![root.clone()];
    if let Some(parent) = path.parent().and_then(|parent| parent.strip_prefix(&root).ok()) {
        let mut folder = root.clone();
        for part in parent.components() {
            folder.push(part);
            needed.push(folder.clone());
        }
    }
    for folder in &needed {
        match std::fs::symlink_metadata(folder) {
            // Nothing stands below a folder that is not there.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(unreadable(folder, e)),
            // The copies a link to a folder points to may hold the only record of a head: they go
            // into the folder put in its place, never out of the warehouse with the link.
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(refuse(
                    folder,
                    "a link stands where a folder it needs must be",
                    &match links_to_folder(folder) {
                        true => link_on_the_way_step(RERUN),
                        false => move_out.clone(),
                    },
                ));
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(refuse(
                    folder,
                    "something other than a folder stands where a folder it needs must be",
                    &move_out,
                ));
            }
            Ok(_) => {}
        }
    }

    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(unreadable(path, e)),
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(refuse(path, "a link stands where the copy must go", &move_out))
        }
        Ok(metadata) if metadata.is_dir() => {
            // Every folder of the tree at the copy path, each listed before the folders inside it.
            let mut folders = vec![path.to_path_buf()];
            let mut index = 0;
            while index < folders.len() {
                let folder = folders[index].clone();
                index += 1;
                for entry in std::fs::read_dir(&folder).map_err(|e| unreadable(&folder, e))? {
                    // A directory entry's type is the entry's own, never a link's target.
                    let entry = entry.map_err(|e| unreadable(&folder, e))?;
                    match entry.file_type().map_err(|e| unreadable(&entry.path(), e))?.is_dir() {
                        true => folders.push(entry.path()),
                        false => {
                            return Err(refuse(
                                path,
                                "a folder that holds more than empty folders stands where the copy must go",
                                &move_out,
                            ));
                        }
                    }
                }
            }

            if !compensating {
                file_utils::refuse_if_taint_standing(&[copy])?;
            }
            // Deepest first: each folder is listed before the folders inside it.
            for folder in folders.iter().rev() {
                file_utils::remove_dir(folder).map_err(|e| {
                    format!(
                        "Error while removing the folder \"{}\": {}",
                        folder.to_string_lossy(),
                        e
                    )
                })?;
                if let Some(parent) = folder.parent() {
                    match compensating {
                        false => file_utils::sync_dir_or_taint(parent, &[copy])?,
                        true => file_utils::sync_dir_again_or_taint(parent, &[copy])?,
                    }
                }
            }

            Ok(())
        }
        // A file, which the copy write replaces.
        Ok(_) => Ok(()),
    }
}

/// Put a ref's copy at `durable` back to `prior`, after the write `error` left the ref at its
/// own prior head, and return the error to report. The restore is read back, since a write can
/// land and still return an error; one that did not land leaves the copy at the new head, which
/// passed every check of the write, and says so. A compensating write
/// ([`file_utils::write_file_compensating`]): a taint the failed write left standing does not stop
/// it, and a failed folder sync records one.
fn restore_copy(durable: &DurablePath, prior: &MetaCopyState, error: String) -> String {
    let path = durable.as_path();
    let restored = match read_file_state(path) {
        Ok(state) if state == *prior => return error,
        _ => match prior {
            MetaCopyState::Bytes(bytes) => file_utils::write_file_compensating(durable, bytes),
            MetaCopyState::Absent => match file_utils::remove_file(path) {
                Ok(()) => path.parent().map_or(Ok(()), |parent| {
                    file_utils::sync_dir_again_or_taint(parent, &[durable])
                }),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.to_string()),
            },
            // A link a copy write replaced is not put back; a folder was never replaced, and
            // reads as its prior state above.
            MetaCopyState::Other => Err("what stood there was not a file".to_string()),
        },
    };

    match read_file_state(path) {
        Ok(state) if state == *prior => error,
        _ => format!(
            "{} Its copy \"{}\" could not be put back as it was ({}), so it names the new head.",
            error.trim_end(),
            path.to_string_lossy(),
            restored
                .err()
                .unwrap_or_else(|| "it did not read back".to_string())
                .trim_end_matches('.')
        ),
    }
}

/// What [`mend_ref_copy`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyMend {
    /// The copy now holds the ref's bytes.
    Mended,

    /// A taint record stands, so nothing was written: the copy is left to be mended once
    /// taint recovery has resolved every record.
    AfterTaint,
}

/// Set the copy of pallet `name`'s ref in `namespace` to the ref's bytes: heal's mend of a copy
/// left ahead of the ref, behind it, or missing. The only copy writer besides
/// [`write_head_locked`].
///
/// Under the [`RefLock`](crate::util::lock_utils::RefLock) it reads the ref and the copy again,
/// and writes only when the ref still holds `judged_ref` and the copy still stands as
/// `judged_copy`, what the caller judged before the hold. A copy left ahead of its ref may name the
/// head a later loss of the ref needs, so while any taint record stands, torn or not, nothing is
/// written and the mend is reported as left for after the taint. A user copy's path is then judged
/// as a ref write judges it ([`clear_copy_path`]), since a user name nests and a link at a folder
/// above the copy would send the write elsewhere: a refusal there changes nothing, and a chain of
/// empty folders at the copy path is removed.
///
/// # Returns
/// * `Ok(CopyMend::Mended)`            - The copy was written with the ref's bytes.
/// * `Ok(CopyMend::AfterTaint)`        - A taint record stands; nothing was written.
/// * `Err(CopyMendError::Moved)`       - The ref no longer holds `judged_ref`; nothing was written.
/// * `Err(CopyMendError::Refused)`     - `name` is not a pallet name, `judged_ref` is not a head,
///                                       the copy changed since it was judged, a user copy's path
///                                       was refused, or a read (a link on the way to the ref or
///                                       the copy included) or the hold failed; the copy was
///                                       not written (a refusal of a user copy's path may follow
///                                       its removal of a chain of empty folders there).
/// * `Err(CopyMendError::WriteFailed)` - The copy's write failed, and may still have landed: read
///                                       the copy back to tell.
pub fn mend_ref_copy(
    namespace: PalletNamespace,
    name: &str,
    judged_ref: &[u8],
    judged_copy: &MetaCopyState,
) -> Result<CopyMend, CopyMendError> {
    validate_pallet_name(name).map_err(CopyMendError::Refused)?;
    if namespace == PalletNamespace::Meta {
        refuse_unknown_meta_pallet(name, &format!("mend the copy of pallet \"@{}\"", name))
            .map_err(CopyMendError::Refused)?;
    }

    let reference = PalletRef { namespace, name: name.to_string() };
    let Some(head) = parse_ref_bytes(judged_ref) else {
        return Err(CopyMendError::Refused(format!(
            "Refusing to mend the copy of pallet \"{}\": the ref bytes it was given are not a head.",
            reference.to_wire()
        )));
    };

    let _lock = crate::util::lock_utils::RefLock::acquire().map_err(CopyMendError::Refused)?;

    // A read that fails, a link on the way included, says nothing of the ref, so it is no move.
    let found = match read_file_state(&get_pallet_ref_path(namespace, name)).map_err(|e| {
        CopyMendError::Refused(format!(
            "Could not judge whether the ref of pallet \"{}\" moved: {}",
            reference.to_wire(),
            e
        ))
    })? {
        MetaCopyState::Bytes(bytes) => Some(bytes),
        MetaCopyState::Absent | MetaCopyState::Other => None,
    };

    if found.as_deref() != Some(judged_ref) {
        return Err(CopyMendError::Moved(RefMoved {
            reference,
            expected: Some(head),
            found: found.as_deref().and_then(parse_ref_bytes),
        }));
    }

    let copy = copy_durable_path(namespace, name);

    if read_file_state(copy.as_path()).map_err(CopyMendError::Refused)? != *judged_copy {
        return Err(CopyMendError::Refused(format!(
            "Refusing to mend the copy of pallet \"{}\" (\"{}\"): it changed since it was judged. \
            Nothing was written. Run the command again.",
            reference.to_wire(),
            copy.as_path().to_string_lossy()
        )));
    }

    let taints =
        crate::util::taint_utils::read_taints(&forklift_root()).map_err(CopyMendError::Refused)?;

    if taints.standing() {
        return Ok(CopyMend::AfterTaint);
    }

    // A meta copy's names are fixed, so only a user copy's path is judged.
    if namespace == PalletNamespace::User {
        clear_copy_path(namespace, name, &copy, false, CopyPathFor::Write)
            .map_err(|error| CopyMendError::Refused(error.to_string()))?;
    }

    write_copy_file(&copy, judged_ref, false).map_err(CopyMendError::WriteFailed)?;

    Ok(CopyMend::Mended)
}

/// Why [`mend_ref_copy`] did not mend the copy. There is no `From<String>`: each failure is
/// sorted by hand into one that wrote nothing and the copy's write, which may have landed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CopyMendError {
    /// The ref no longer holds the bytes the mend was judged against; nothing was written.
    Moved(RefMoved),
    /// The mend refused before writing: nothing was written.
    Refused(String),
    /// The copy's write failed, anywhere from its folder to the sync after its rename, so it may
    /// have landed.
    WriteFailed(String),
}

impl std::fmt::Display for CopyMendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CopyMendError::Moved(moved) => RefUpdateError::Moved(moved.clone()).fmt(f),
            CopyMendError::Refused(message) | CopyMendError::WriteFailed(message) => {
                f.write_str(message)
            }
        }
    }
}

/// Remove the ref of user pallet `name`, which must hold `expected`: the compare-and-set core's
/// one removing write. Objects are untouched. What keeps the removed head stored depends on the
/// warehouse: in a served one (see [`tombstone_utils`](crate::util::tombstone_utils)) the removal
/// leaves a tombstone, which gc, compaction and prune root until it is cleared or dropped; in any
/// other, `journal`, the delete's undo entry, whose live entries they root while the delete can be
/// undone (see [`journal_utils::removed_heads`](crate::util::journal_utils::removed_heads)). A
/// removal with no undo entry (a remote's delete, which no bay made) is refused outside a served
/// warehouse, since nothing would root its head.
///
/// Under the [`RefLock`](crate::util::lock_utils::RefLock), in this order: the ref's own compare,
/// the `preconditions`, the served mark, read fail-closed, the fetched-heads ledger (a sparse
/// warehouse records the removed head, which this ref no longer reaches, so `scope fetch` walks it),
/// then the tombstone (in a served warehouse, replacing any the name had) and `journal` appended
/// to the bay's undo journal, each durably, before the ref's copy and then the ref file are
/// unlinked. Each unlink and every folder a nested name leaves empty are synced through the
/// durability taint, so what is visible is durable.
///
/// The copy (`pallets-copy/<name>`) goes first, so no copy outlives its ref, where it would block
/// every name nesting with the removed one; a ref left with no copy gets one at its next write.
/// Its path is judged as a write judges it ([`clear_copy_path`]) before anything is written, so a
/// shape there that a write refuses refuses the removal with nothing changed. The copy is removed
/// unread, whatever head it names: the head recorded is the ref's, the one asked to be removed. A
/// copy that is not there counts as removed. When the copy's unlink fails, the ref is never
/// touched, and the tombstone list and the journal are written back at once as below.
///
/// A failed unlink or sync of the ref can still have landed, so the ref is read back inside the
/// hold. Still at `expected`: the ref was not removed (its copy was, which its next write puts
/// back), and the tombstone list and the journal are written back exactly as they were read
/// before (not the appended journal with its last entry popped: an append to a full journal drops
/// the oldest entry, which can itself root a removed head). Gone: the removal is logged and the
/// failure reported; the caller reads the ref back to tell.
/// Unreadable: both records stay. A tombstone beside a live ref of its name only keeps its head,
/// and an undo of the entry finds the ref either absent or at `expected`, both of which it handles.
///
/// # Arguments
/// * `namespace`     - The pallet namespace; a meta pallet is refused.
/// * `name`          - The name of the pallet. Must be a valid pallet name.
/// * `expected`      - The head the ref must hold.
/// * `preconditions` - What the caller's decision consumed besides the ref.
/// * `journal`       - The undo entry to append in the hold, for a delete a bay makes. It must
///                     record exactly this removal (`name` at `expected`): outside a served
///                     warehouse the entry is what keeps the head rooted while the delete can be
///                     undone, so a removal it does not record is refused.
///
/// # Returns
/// * `Ok(())`                       - The ref was removed.
/// * `Err(RefUpdateError::Moved)`   - The ref did not hold `expected`; nothing was written.
/// * `Err(RefUpdateError::OfficeMoved | AnchorMoved | PalletsMoved | WitnessMoved)`
///                                  - A precondition did not hold; nothing was written.
/// * `Err(RefUpdateError::Failed)`  - The pallet is a meta pallet, the name is invalid, `journal`
///                                    does not record this removal, there is no `journal` and the
///                                    warehouse is not served, a bulk store session is open,
///                                    something a write refuses stands at the copy's path
///                                    (nothing was written), or a read or write failed (the
///                                    removal may still have landed: read the ref back to tell).
pub fn remove_pallet_head_in(
    namespace: PalletNamespace,
    name: &str,
    expected: &str,
    preconditions: &RefPreconditions,
    journal: Option<&crate::util::journal_utils::JournalEntry>,
) -> Result<(), RefUpdateError> {
    if namespace == PalletNamespace::Meta {
        return Err(RefUpdateError::Failed(format!(
            "Refusing to remove meta pallet \"{}\": meta pallets hold the office, hauls and tags, \
            and are never removed.",
            PalletRef { namespace, name: name.to_string() }.to_wire()
        )));
    }

    validate_pallet_name(name)?;

    let wire = PalletRef { namespace, name: name.to_string() }.to_wire();

    if let Some(journal) = journal {
        if crate::util::journal_utils::removed_by(journal)
            != vec![(wire.clone(), expected.to_string())]
        {
            return Err(RefUpdateError::Failed(format!(
                "Refusing to remove pallet \"{}\": the undo entry written with the removal does not \
                record removing it at {}.",
                wire, expected
            )));
        }

        // Before anything is written, the ledger record included: an entry the journal would refuse.
        crate::util::journal_utils::validate_entry(journal).map_err(|e| {
            RefUpdateError::Failed(format!(
                "Refusing to remove pallet \"{}\": its undo entry {}.",
                wire, e
            ))
        })?;
    }

    // The records must be durable before the unlink; a bulk session would only stage them.
    if file_utils::is_bulk_session_open() {
        return Err(RefUpdateError::Failed(
            "A pallet ref cannot be removed while a bulk store session is open.".to_string(),
        ));
    }

    // A removal has no new head, so its old head is always left unreached by this ref: in a
    // sparse warehouse it goes into the fetched-heads ledger, as a non-descendant move's does.
    let sparse = !crate::util::scope_utils::read_fetch_scope()?.is_full();

    let lock = crate::util::lock_utils::RefLock::acquire()?;

    // Under a move of the origin no pallet is removed: a sparse removal adds its head to the
    // ledger the move checks, which refuses there too, and a cache's removal, which adds nothing,
    // is held to the same rule here.
    crate::util::origin_move::refuse_if_pending(&lock)?;

    require_head(namespace, name, Some(expected))?;
    check_preconditions(&lock, preconditions)?;

    // Read before anything is written, so the refusal below leaves the ledger as it was. A first
    // serve that did not finish is refused: whether a clone was served this head cannot be told.
    let served = crate::util::tombstone_utils::served_for_removal()?;

    if !served && journal.is_none() {
        return Err(RefUpdateError::Failed(format!(
            "Refusing to remove pallet \"{}\": this warehouse has never been served, so it keeps no \
            tombstones, and a removal no bay can undo would leave its head held by nothing.",
            wire
        )));
    }

    // The copy's path is judged as a write judges it, before anything is written, so a shape a
    // removal would refuse at it leaves no record to put back.
    let copy = DurablePath::pallet_copy(name);
    clear_copy_path(namespace, name, &copy, false, CopyPathFor::Removal)?;

    if sparse {
        crate::util::fetch_ledger::record_fetch(&lock, expected, name)?;
    }

    let tombstones_before = match served {
        true => {
            let read = crate::util::tombstone_utils::read_tombstones()?;
            let mut tombstones = read.clone();
            tombstones.named.insert(wire.clone(), expected.to_string());
            // A write can land and still fail: the list goes back to what was read.
            crate::util::tombstone_utils::write_tombstones(&lock, &tombstones)
                .map_err(|e| crate::util::tombstone_utils::put_back_tombstones(&lock, &read, e))?;

            Some(read)
        }
        false => None,
    };

    // The journal puts its own failed append back; the tombstones go back here.
    let journal_before = match journal {
        Some(journal) => match crate::util::journal_utils::append_in_hold(&lock, journal) {
            Ok(read) => Some(read),
            Err(e) => {
                return Err(RefUpdateError::Failed(match &tombstones_before {
                    Some(read) => crate::util::tombstone_utils::put_back_tombstones(&lock, read, e),
                    None => e,
                }));
            }
        },
        None => None,
    };

    // Not removed: both records go back to what they held before.
    let put_back = |mut error: String| {
        if let Some(read) = &journal_before {
            error = crate::util::journal_utils::put_back_in_hold(&lock, read, error);
        }

        if let Some(read) = &tombstones_before {
            error = crate::util::tombstone_utils::put_back_tombstones(&lock, read, error);
        }

        RefUpdateError::Failed(error)
    };

    // The copy before the ref: a ref left with no copy gets one at its next write, while a copy
    // left with no ref blocks every name nesting with it. Its failure leaves the ref untouched,
    // so the records go back at once.
    unlink_ref(Unlinked::Copy, &copy).map_err(|e| {
        put_back(format!(
            "Pallet \"{}\" was not removed, since removing its ref's copy failed: {}",
            wire, e
        ))
    })?;

    let unlinked = unlink_ref(Unlinked::Ref(namespace), &ref_durable_path(namespace, name));

    match get_pallet_head_in(namespace, name) {
        Ok(None) => {
            log_write(wire, Some(expected.to_string()), None);
            unlinked.map_err(RefUpdateError::Failed)
        }
        Ok(Some(_)) => Err(put_back(unlinked.err().unwrap_or_else(|| {
            format!("The ref of pallet \"{}\" was still there after it was removed.", name)
        }))),
        // Not known to stand: a failed unlink can still have removed the file, so both records
        // stay, and putting them back over a removed ref would leave its head rooted by nothing.
        Err(read) => Err(RefUpdateError::Failed(match unlinked {
            Ok(()) => format!(
                "The ref of pallet \"{}\" could not be read back after it was removed: {}",
                name, read
            ),
            Err(e) => format!("{} The ref could not be read back either: {}", e, read),
        })),
    }
}

/// What [`unlink_ref`] removes, which sets the folder its pruning stops at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unlinked {
    /// A ref in its namespace's folder.
    Ref(PalletNamespace),
    /// A user ref's copy in [`FOLDER_NAME_PALLETS_COPY_ROOT`]; one that is not there counts as
    /// unlinked, since a ref from before copies, or a birth whose copy write failed, has none.
    Copy,
}

/// Unlink the file at `durable`, a ref or a user ref's copy (`what`), and every folder of a nested
/// name it leaves empty, up to but never including its namespace's folder or the copy folder,
/// syncing each removal's parent through the durability taint. Folder removal stops at the first
/// that does not go (it holds another ref or copy, or anything else). A taint already standing
/// refuses it before the file is removed.
fn unlink_ref(what: Unlinked, durable: &DurablePath) -> Result<(), String> {
    let path = durable.as_path();
    file_utils::refuse_if_taint_standing(&[durable])?;
    let (top, kind) = match what {
        Unlinked::Ref(namespace) => (get_namespace_folder(namespace), "ref"),
        Unlinked::Copy => (forklift_root().join(FOLDER_NAME_PALLETS_COPY_ROOT), "copy"),
    };
    // Whether the folder above the walk's position lost an entry, so its sync is owed.
    let mut changed = match file_utils::remove_file(path) {
        Err(e) if what == Unlinked::Copy && e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(format!(
                "Error while removing the {} file \"{}\": {}",
                kind,
                path.to_string_lossy(),
                e
            ));
        }
        Ok(()) => true,
    };

    // An absent copy still prunes the folders of its name left empty, as by a removal of a folder
    // holding only folders at its path.
    let mut removed: &Path = path;

    while let Some(parent) = removed.parent() {
        if changed {
            file_utils::sync_dir_or_taint(parent, &[durable])?;
        }

        if parent == top || !parent.starts_with(&top) || file_utils::remove_dir(parent).is_err() {
            break;
        }

        changed = true;
        removed = parent;
    }

    Ok(())
}

/// One head write the compare-and-set core made: the ref's wire form, the head it replaced
/// (`None` for a ref it created) and the head it wrote (`None` for a ref it removed).
pub type LoggedWrite = (String, Option<String>, Option<String>);

/// The write log: the head writes made under each recording warehouse, keyed by its
/// `forklift_root`. This is how a journaled command learns which refs it moved itself, rather than
/// diffing snapshots that would also catch what other bays or processes moved meanwhile. Keyed by
/// root, not per thread, because a command's writes can run on any runtime thread, and so
/// parallel tests in separate scratch warehouses neither see each other's writes nor switch each
/// other's recording off.
static WRITE_LOG: std::sync::Mutex<std::collections::BTreeMap<PathBuf, Vec<LoggedWrite>>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn write_log()
-> std::sync::MutexGuard<'static, std::collections::BTreeMap<PathBuf, Vec<LoggedWrite>>> {
    WRITE_LOG.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Start recording this warehouse's head writes, discarding any recorded before.
pub fn start_write_log() {
    write_log().insert(forklift_root(), Vec::new());
}

/// Stop recording this warehouse's head writes and return them, oldest first (empty if it was
/// not recording).
pub fn take_write_log() -> Vec<LoggedWrite> {
    write_log().remove(&forklift_root()).unwrap_or_default()
}

fn log_write(reference: String, old: Option<String>, new: Option<String>) {
    if let Some(entries) = write_log().get_mut(&forklift_root()) {
        entries.push((reference, old, new));
    }
}

/// List the names of all user pallets that have a ref file, sorted alphabetically.
///
/// # Returns
/// * `Ok(Vec<String>)` - The pallet names.
/// * `Err(String)`     - If the pallets folder could not be read.
pub fn list_pallets() -> Result<Vec<String>, String> {
    list_pallets_in(PalletNamespace::User)
}

/// List the names of all meta pallets that have a ref file, sorted alphabetically.
///
/// # Returns
/// * `Ok(Vec<String>)` - The meta pallet names.
/// * `Err(String)`     - If the meta folder could not be read.
pub fn list_meta_pallets() -> Result<Vec<String>, String> {
    list_pallets_in(PalletNamespace::Meta)
}

/// List the names of all pallets with a ref file in the given namespace, sorted, and for the meta
/// namespace every meta pallet this forklift knows with something other than a folder at its copy
/// too: a meta ref lost beside its copy is listed, so a reader of the whole namespace meets the
/// refusal its head read gives rather than leaving it out. The copies are looked up by name, never
/// their folder listed, as `heal` finds them, so a stray file there names no pallet.
///
/// # Arguments
/// * `namespace` - The pallet namespace.
///
/// # Returns
/// * `Ok(Vec<String>)` - The pallet names.
/// * `Err(String)`     - If the folder could not be read or judged, or a link stands at the
///                       namespace folder itself. Nothing there, or something other than a
///                       folder or a link, lists no refs from it.
pub fn list_pallets_in(namespace: PalletNamespace) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = Vec::new();
    let folder = get_namespace_folder(namespace);

    // The namespace folder is judged as it stands: no ref is listed through a link, as none is
    // read through one ([`link_on_the_way`]).
    let standing = std::fs::symlink_metadata(&folder);
    match standing {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(format!(
                "Refusing to list the pallets: a link stands at \"{}\", the folder that holds their refs, and no ref is \
            listed through a link. Nothing was changed. {}",
                std::path::absolute(&folder).unwrap_or_else(|_| folder.clone()).to_string_lossy(),
                link_step(&folder, RERUN)
            ));
        }
        Ok(metadata) if metadata.is_dir() => collect_pallet_names(&folder, "", &mut names)?,
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        // A folder that cannot be judged is not known to hold no refs.
        Err(e) => {
            return Err(format!(
                "Error while reading \"{}\", the folder that holds the pallets' refs: {}",
                folder.to_string_lossy(),
                e
            ));
        }
    }

    if namespace == PalletNamespace::Meta {
        for name in crate::util::meta_tree::META_PALLET_NAMES {
            // A folder at the copy path holds the copies of names below this one; anything else
            // there is a copy, or something the head read refuses. A copy behind a link on the
            // way, or whose way cannot be judged, is not known to be absent, so it is listed too
            // and its head read names the link or the fault.
            let path = get_meta_copy_path(name);
            if !matches!(link_on_the_way(&path), Ok(None)) {
                names.push(name.to_string());
                continue;
            }
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) if !metadata.is_dir() => names.push(name.to_string()),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                // Listed, so its head read says why the copy could not be read, or reads the ref.
                Err(_) => names.push(name.to_string()),
            }
        }
    }

    names.sort();
    names.dedup();

    Ok(names)
}

/// Every born pallet across *both* namespaces, as `(ref, head)` pairs. This is the full
/// reachable-ref set: use it wherever the whole warehouse matters and meta pallets must
/// not be forgotten — GC roots, bundle contents, the re-genesis boundary, the handshake.
///
/// # Returns
/// * `Ok(Vec<(PalletRef, String)>)` - Every pallet with a head, user then meta.
/// * `Err(String)`                  - If a ref folder or file could not be read.
pub fn all_pallet_refs() -> Result<Vec<(PalletRef, String)>, String> {
    let mut refs: Vec<(PalletRef, String)> = Vec::new();

    for namespace in [PalletNamespace::User, PalletNamespace::Meta] {
        for name in list_pallets_in(namespace)? {
            if let Some(head) = get_pallet_head_in(namespace, &name)? {
                refs.push((PalletRef { namespace, name }, head));
            }
        }
    }

    Ok(refs)
}

/// Recursively collect pallet names from the pallets folder.
///
/// # Arguments
/// * `folder` - The folder to collect from.
/// * `prefix` - The name prefix accumulated so far (`""` at the top level).
/// * `names`  - The collected names.
///
/// # Returns
/// * `Ok(())`      - If the folder was processed.
/// * `Err(String)` - If a folder or entry could not be read, or a ref file's name is not a
///                   valid pallet name.
/// Files an operating system leaves in any folder a file browser opens. None is a valid pallet
/// name, so none can be a ref file, and skipping them hides no pallet.
pub(crate) const OS_LITTER_FILE_NAMES: [&str; 2] = [".DS_Store", "Thumbs.db"];

fn collect_pallet_names(
    folder: &Path,
    prefix: &str,
    names: &mut Vec<String>,
) -> Result<(), String> {
    for entry_result in file_utils::read_directory(&folder.to_path_buf())? {
        let entry =
            entry_result.map_err(|e| format!("Error while reading directory entry: {}", e))?;
        let entry_name = file_utils::get_name_for_file_or_directory(&entry)?;

        let full_name =
            if prefix.is_empty() { entry_name } else { format!("{}/{}", prefix, entry_name) };

        let metadata = file_utils::get_symlink_metadata_for_path(&entry.path())?;

        if metadata.is_dir() {
            collect_pallet_names(&entry.path(), &full_name, names)?;
        } else if OS_LITTER_FILE_NAMES
            .iter()
            .any(|litter| full_name.rsplit('/').next() == Some(*litter))
        {
            continue;
        } else if file_utils::staged_temp_base(&full_name)
            .is_some_and(|ref_name| validate_pallet_name(ref_name).is_ok())
        {
            // An atomic ref write's temp beside a valid ref name: a write in flight, or litter from
            // one that was killed before its rename. Its spelling is never a valid pallet name,
            // and this listing holds no ref lock, so it is neither listed nor refused.
            continue;
        } else {
            // A ref file is a pallet only under a valid name. One that is not was written by
            // hand or by an older grammar, and listing it would hand every reader a name it
            // refuses (or, on a case-folding volume, an alias of another pallet).
            validate_pallet_name(&full_name).map_err(|e| format!(
                "The ref file \"{}\" does not name a valid pallet: {}. Rename it to a valid pallet \
                name, or move it out of the pallets folder, and run the command again.",
                std::path::absolute(entry.path()).unwrap_or_else(|_| entry.path()).to_string_lossy(), e
            ))?;
            names.push(full_name);
        }
    }

    Ok(())
}

/// What the walk of the copy folder ([`list_user_copies`]) met beside the names it lists. Each
/// path is absolute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CopyFinding {
    /// The copy folder itself could not be read.
    FolderUnread { path: PathBuf, error: String },
    /// A folder in the copy folder could not be listed, or an entry in it could not be read.
    Unread { path: PathBuf, error: String },
    /// An entry the listing named was gone when it was read ([`entry_finding`]).
    Gone { path: PathBuf, error: String },
    /// A link at the copy folder itself (`at_folder`), or at an entry in it. It is never followed,
    /// so no copy behind it is read.
    Link { path: PathBuf, at_folder: bool },
    /// An entry whose name is not UTF-8.
    NotUtf8 { path: PathBuf },
    /// An entry whose path names no valid pallet; `error` is the name's refusal.
    InvalidName { path: PathBuf, error: String },
}

impl CopyFinding {
    /// What a reader that keeps the heads the copies name refuses with, or `None` where the finding
    /// hides no copy: a copy may stand behind an unreadable path or a link, and what it names
    /// cannot be kept unread. An entry gone since the listing, and a name no pallet can have, hide
    /// none.
    pub(crate) fn refusal(&self) -> Option<String> {
        match self {
            Self::FolderUnread { path, error } | Self::Unread { path, error } => Some(format!(
                "{}: \"{}\" could not be read: {}. Make it readable, then run the command again.",
                COPIES_UNREAD,
                path.to_string_lossy(),
                error
            )),
            Self::Link { path, at_folder } => Some(format!(
                "{}: a link stands at \"{}\", {}the folder that holds them, and no copy is read through a link. {}",
                COPIES_UNREAD,
                path.to_string_lossy(),
                if *at_folder { "" } else { "in " },
                link_step(path, RERUN)
            )),
            Self::Gone { .. } | Self::NotUtf8 { .. } | Self::InvalidName { .. } => None,
        }
    }
}

/// The opening of every refusal a reader that keeps the heads the user refs' copies name gives
/// over a copy it cannot read.
const COPIES_UNREAD: &str =
    "The copies of the pallets' refs could not all be read, so what they name cannot be kept";

/// The refusal of a reader that keeps the heads the user refs' copies name, where the copy at
/// `path` failed its read ([`read_file_state`]) with `error`.
pub(crate) fn unreadable_user_copy(path: &Path, error: &str) -> String {
    format!("{}: {}. {}", COPIES_UNREAD, error, unreadable_copy_step(path))
}

/// The refusal of a reader that keeps the heads the user refs' copies name, where user pallet
/// `pallet`'s copy stands at `copy` and the read of its ref path `ref_path` failed with `error`
/// ([`read_file_state`]): whether the ref is gone, and so whether the copy roots, cannot be told.
/// Only a file on the way to the ref gets a step. Such a file is another pallet's ref, beneath
/// which this pallet cannot stand, and moving the copy out lets the reader run. Any other failure
/// names the path it failed at, which may be the refs folder, a folder on the way or the ref
/// itself, each with a different way out, so the error is said alone.
pub(crate) fn unread_copy_ref_path(
    pallet: &str,
    copy: &Path,
    ref_path: &Path,
    error: &str,
) -> String {
    let refusal = format!(
        "The ref of pallet \"{}\" could not be read, so what its copy at \"{}\" names cannot be kept: {}.",
        pallet,
        absolute(copy).to_string_lossy(),
        error.trim_end_matches('.')
    );
    match file_on_the_way(ref_path) {
        true => format!(
            "{} If pallet \"{}\" is not wanted, move its copy out of the warehouse folder, then run the command again.",
            refusal, pallet
        ),
        false => refusal,
    }
}

/// Whether a file stands at a folder on the way to `path`, inside the warehouse's folder, read
/// without following a link.
fn file_on_the_way(path: &Path) -> bool {
    let root = forklift_root();
    path.ancestors()
        .skip(1)
        .take_while(|folder| folder.starts_with(&root) && *folder != root)
        .any(|folder| std::fs::symlink_metadata(folder).is_ok_and(|metadata| metadata.is_file()))
}

/// The finding for an entry of the copy folder that the listing named and whose read then failed
/// with `error`. NotFound means it was removed since the listing, by a ref's removal or a copy's
/// write racing the walk, so it names no copy; every other failure leaves it unread.
pub(crate) fn entry_finding(path: PathBuf, error: std::io::Error) -> CopyFinding {
    match error.kind() {
        std::io::ErrorKind::NotFound => CopyFinding::Gone { path, error: error.to_string() },
        _ => CopyFinding::Unread { path, error: error.to_string() },
    }
}

/// The names of the user pallets whose ref's copy stands in [`FOLDER_NAME_PALLETS_COPY_ROOT`],
/// each `/`-part of a name a folder, sorted, with a finding for every entry that is not listed
/// and is not skipped. A stray entry never ends the walk: unlike [`collect_pallet_names`], an entry
/// whose path is not a valid pallet name, or a folder that cannot be read, is a finding and the
/// walk goes on. The caller decides what each finding means for it.
///
/// No link is followed: each entry is judged by its own metadata, so a link is a finding, never
/// listed and never descended, and a link at the copy folder itself lists nothing. A file at the
/// copy folder lists nothing either. OS litter files and the temps of atomic writes beside a valid
/// name are skipped, as [`collect_pallet_names`] skips them.
pub(crate) fn list_user_copies() -> (Vec<String>, Vec<CopyFinding>) {
    let folder = forklift_root().join(FOLDER_NAME_PALLETS_COPY_ROOT);
    let (mut names, mut findings) = (Vec::new(), Vec::new());

    match std::fs::symlink_metadata(&folder) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            findings.push(CopyFinding::Link { path: absolute(&folder), at_folder: true })
        }
        Ok(metadata) if metadata.is_dir() => {
            walk_user_copies(&folder, "", &mut names, &mut findings)
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => findings
            .push(CopyFinding::FolderUnread { path: absolute(&folder), error: e.to_string() }),
    }

    names.sort();
    (names, findings)
}

/// `path` made absolute, or as it is where it cannot be.
fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// The walk of [`list_user_copies`] below `folder`, whose names start with `prefix`.
fn walk_user_copies(
    folder: &Path,
    prefix: &str,
    names: &mut Vec<String>,
    findings: &mut Vec<CopyFinding>,
) {
    let entries = match std::fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(e) => return findings.push(entry_finding(absolute(folder), e)),
    };

    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                findings.push(entry_finding(absolute(folder), e));
                continue;
            }
        };
        let path = entry.path();
        let full_name = match entry.file_name().into_string() {
            Ok(name) if prefix.is_empty() => name,
            Ok(name) => format!("{}/{}", prefix, name),
            Err(_) => {
                findings.push(CopyFinding::NotUtf8 { path: absolute(&path) });
                continue;
            }
        };

        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => {
                walk_user_copies(&path, &full_name, names, findings)
            }
            // Never followed, as the copy folder itself is not: what stands behind it is named.
            Ok(metadata) if metadata.file_type().is_symlink() => {
                findings.push(CopyFinding::Link { path: absolute(&path), at_folder: false })
            }
            Ok(_)
                if OS_LITTER_FILE_NAMES
                    .iter()
                    .any(|litter| full_name.rsplit('/').next() == Some(*litter)) => {}
            Ok(_)
                if file_utils::staged_temp_base(&full_name)
                    .is_some_and(|name| validate_pallet_name(name).is_ok()) => {}
            Ok(_) => match validate_pallet_name(&full_name) {
                Ok(()) => names.push(full_name),
                Err(error) => {
                    findings.push(CopyFinding::InvalidName { path: absolute(&path), error })
                }
            },
            Err(e) => findings.push(entry_finding(absolute(&path), e)),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::globals::StorageRootScope;

    thread_local! {
        /// Run once by the next head write on this thread, between its closure check and its hold.
        static BEFORE_HOLD: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    }

    /// Set what the next head write on this thread runs between its closure check and its hold,
    /// for tests outside this module.
    pub(crate) fn set_before_hold(run: impl FnOnce() + 'static) {
        BEFORE_HOLD.with(|slot| *slot.borrow_mut() = Some(Box::new(run)));
    }

    /// The seam [`update_pallet_head_checked`] calls before each hold.
    pub(super) fn before_hold_checkpoint() {
        if let Some(run) = BEFORE_HOLD.with(|slot| slot.borrow_mut().take()) {
            run();
        }
    }

    // An entry of the copy folder gone by the time it is read names no copy, so a reader that
    // keeps what copies name passes it over; any other failure may hide one, so that reader
    // refuses. A real vanishing entry cannot be staged deterministically, so the classifier is
    // pinned directly. Mutation: read NotFound as unread → the gone entry refuses, red.
    // A copy's ref path that fails its read with no file on the way gets the error alone: the step
    // to move the copy out is for a file on the way only (the other arm is gc's refusal test).
    // Mutation: give the step whatever failed → red.
    #[test]
    fn a_copy_whose_ref_path_fails_with_no_file_on_the_way_is_refused_with_the_error_alone() {
        let root = forklift_root();
        let refused = unread_copy_ref_path(
            "a/b",
            &root.join("pallets-copy/a/b"),
            &root.join("pallets/a/b"),
            "Error while reading \"x\": Permission denied (os error 13).",
        );
        assert_eq!(
            refused,
            format!(
                "The ref of pallet \"a/b\" could not be read, so what its copy at \"{}\" names cannot be kept: Error while reading \"x\": \
            Permission denied (os error 13).",
                absolute(&root.join("pallets-copy/a/b")).to_string_lossy()
            )
        );
    }

    #[test]
    fn a_copy_entry_gone_since_the_listing_hides_no_copy() {
        let path = PathBuf::from("/w/.forklift/pallets-copy/a");
        let gone = entry_finding(path.clone(), std::io::Error::from(std::io::ErrorKind::NotFound));
        let unread =
            entry_finding(path.clone(), std::io::Error::from(std::io::ErrorKind::PermissionDenied));

        assert!(matches!(gone, CopyFinding::Gone { .. }) && gone.refusal().is_none(), "{:?}", gone);
        assert!(matches!(unread, CopyFinding::Unread { .. }), "{:?}", unread);
        assert_eq!(
            unread.refusal().unwrap(),
            format!(
                "The copies of the pallets' refs could not all be read, so what they name cannot be kept: \"/w/.forklift/pallets-copy/a\" \
            could not be read: {}. Make it readable, then run the command again.",
                std::io::Error::from(std::io::ErrorKind::PermissionDenied)
            )
        );
    }

    // A ref or copy removed between its metadata read and its read stands no more, as a pallet's
    // deletion beside a reader that does not hold the store exclusively leaves it; any other
    // failure is unread. The race cannot be staged deterministically, so the classifier is pinned
    // directly. Mutation: let NotFound through as an error → the removed copy reads unread, red.
    #[test]
    fn a_file_removed_after_its_metadata_read_reads_absent() {
        let removed = bytes_or_absent(Err(std::io::Error::from(std::io::ErrorKind::NotFound)));
        let unread =
            bytes_or_absent(Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)));
        let read = bytes_or_absent(Ok(b"bytes".to_vec()));

        assert!(
            matches!(removed, Ok(MetaCopyState::Absent)),
            "{:?}",
            removed.map_err(|e| e.kind())
        );
        assert!(
            matches!(unread, Err(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied),
            "{:?}",
            unread.map_err(|e| e.kind())
        );
        assert!(matches!(read, Ok(MetaCopyState::Bytes(ref bytes)) if bytes == b"bytes"));
    }

    // Every folder that can hold a ref is synced: each folder of the user ref tree, the meta refs'
    // and copies' folders, and each tree's root with the folders above it; nothing a link inside
    // the tree points to, and no folder of the copies' tree that holds no copy. A folder that
    // fails is named, and the folders after it are synced all the same. Mutations: skip the
    // nested folders → "a" unsynced, red; sync a root alone → ".forklift" unsynced, red; follow a
    // link inside the tree → the linked folder synced, red; walk all of ".forklift" → "junk"
    // synced, red; stop at the first failure → the copies' root unsynced, red.
    // Unix only: a folder sync is a no-op elsewhere, so nothing is recorded.
    #[cfg(unix)]
    #[test]
    fn every_folder_of_a_ref_is_synced() {
        use crate::util::file_utils::{
            DirSyncFaultGuard, SyncDirFaultGuard, dir_sync_attempts, sync_dir_attempts,
        };

        // A root and its ancestors take the full sync, every other folder the plain one.
        let attempts = || [sync_dir_attempts(), dir_sync_attempts()].concat();
        let (root, _scope) = scratch("sync-ref-folders");
        let user = get_pallet_ref_path(PalletNamespace::User, "a/b/c");
        let meta =
            get_pallet_ref_path(PalletNamespace::Meta, crate::util::tag_utils::TAGS_PALLET_NAME);
        let copy = get_meta_copy_path(crate::util::tag_utils::TAGS_PALLET_NAME);
        let user_copy = DurablePath::pallet_copy("a/b/c").as_path().to_path_buf();
        for path in [&user, &meta, &copy, &user_copy] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"ref").unwrap();
        }
        let outside = root.join("outside");
        std::fs::create_dir_all(outside.join("inner")).unwrap();
        let link = user.parent().unwrap().join("linked");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let copies = forklift_root().join(FOLDER_NAME_META_COPY_ROOT);
        std::fs::create_dir_all(copies.join("junk")).unwrap();

        let pallets = get_namespace_folder(PalletNamespace::User);
        let user_copies = forklift_root().join(FOLDER_NAME_PALLETS_COPY_ROOT);
        let folders = [
            forklift_root(),
            pallets.clone(),
            pallets.join("a"),
            pallets.join("a").join("b"),
            get_namespace_folder(PalletNamespace::Meta),
            copies.clone(),
            user_copies.clone(),
            user_copies.join("a"),
            user_copies.join("a").join("b"),
        ];
        {
            let _full = SyncDirFaultGuard::recording();
            let _plain = DirSyncFaultGuard::recording();
            assert_eq!(sync_ref_folders(), Ok(()));
            let attempted = attempts();
            for folder in &folders {
                assert!(attempted.contains(folder), "{:?} unsynced: {:?}", folder, attempted);
            }
            assert!(
                !attempted
                    .iter()
                    .any(|folder| folder.starts_with(&outside) || folder.starts_with(&link)),
                "a link is followed: {:?}",
                attempted
            );
            assert!(
                !attempted.contains(&copies.join("junk")),
                "a folder holding no copy is synced: {:?}",
                attempted
            );
        }

        {
            let failing = pallets.join("a");
            let _full = SyncDirFaultGuard::recording();
            let _fault = DirSyncFaultGuard::failing_exactly(&failing);
            assert_eq!(
                sync_ref_folders(),
                Err(format!(
                    "injected directory-sync failure for \"{}\"",
                    failing.to_string_lossy()
                ))
            );
            let attempted = attempts();
            assert!(
                attempted.contains(&copies),
                "the folders after the failure are synced: {:?}",
                attempted
            );
        }

        // A nested folder of the user copy tree is walked too: its failure is returned.
        let failing = user_copies.join("a").join("b");
        let _full = SyncDirFaultGuard::recording();
        let _fault = DirSyncFaultGuard::failing_exactly(&failing);
        assert_eq!(
            sync_ref_folders(),
            Err(format!("injected directory-sync failure for \"{}\"", failing.to_string_lossy()))
        );
    }

    /// A position and its copy land in their own checkout's folder, each under its own name: the
    /// working tree's in the root, a bay's under its state folder.
    /// Revert: build the copy's path from the position's constructor → no copy file → red.
    #[test]
    fn a_position_and_its_copy_land_in_their_checkouts_folder() {
        let (root, _scope) = scratch("position-and-copy");
        let dir = forklift_root();
        std::fs::create_dir_all(dir.join("bays").join("b")).unwrap();

        for (checkout, folder, pallet) in [
            (Checkout::Main, dir.clone(), "main"),
            (Checkout::Bay("b".to_string()), dir.join("bays/b"), "side"),
        ] {
            let position = BayPosition::new(pallet, None);
            write_position_for(&checkout, &position).unwrap();
            for file in ["position", "position-copy"] {
                let bytes = std::fs::read(folder.join(file))
                    .unwrap_or_else(|e| panic!("{:?} has no {}: {}", checkout, file, e));
                assert_eq!(
                    decode_position(&bytes).ok(),
                    Some(position.clone()),
                    "{:?} {}",
                    checkout,
                    file
                );
            }
        }

        let _ = file_utils::remove_dir_all(&root);
    }

    /// A copy that can be neither written nor removed fails the write loudly, after the primary
    /// has landed, so a stale copy is never left standing in silence.
    /// Revert: map a failed copy removal to Ok → the write reports success → red.
    #[test]
    fn a_copy_that_can_neither_be_written_nor_removed_fails_the_write() {
        let (root, _scope) = scratch("position-copy");
        let dir = forklift_root();
        std::fs::create_dir_all(dir.join(FILE_NAME_POSITION_COPY).join("in-the-way")).unwrap();

        let position = BayPosition::new("main", None);
        let error = write_position_for(&Checkout::Main, &position).unwrap_err();
        assert!(error.contains("could neither be written"), "{}", error);
        assert_eq!(
            decode_position(&std::fs::read(dir.join(FILE_NAME_POSITION)).unwrap()).ok(),
            Some(position)
        );

        let _ = file_utils::remove_dir_all(&root);
    }

    // What a removal reads back to tell whether a file still stands: only the answer that nothing
    // stands there is an absence; a read that itself fails is an error, never taken for one.
    // Mutation: answer false for every error, as `Path::exists` does → the path under a file
    // reads as gone, red.
    #[test]
    fn only_nothing_standing_reads_as_absent() {
        let dir = std::env::temp_dir().join(format!("forklift-stands-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("file"), b"bytes").unwrap();

        assert_eq!(stands(&dir.join("file")).ok(), Some(true), "a file stands");
        assert_eq!(stands(&dir.join("missing")).ok(), Some(false), "nothing stands at a free name");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("missing"), dir.join("dangling")).unwrap();
            assert_eq!(
                stands(&dir.join("dangling")).ok(),
                Some(true),
                "a dangling link stands, unfollowed"
            );
            // A name under a file cannot be read (not a folder): no answer, not an absence.
            let under = stands(&dir.join("file").join("ref"));
            assert!(under.is_err(), "{:?}", under);
        }

        let _ = file_utils::remove_dir_all(&dir);
    }

    /// A fresh warehouse root (its `.forklift` folder exists) entered for this thread.
    pub(crate) fn scratch(name: &str) -> (PathBuf, StorageRootScope) {
        let root = std::env::temp_dir().join(format!(
            "forklift-pallet-utils-{}-{}",
            name,
            std::process::id()
        ));
        let _ = file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        (root, scope)
    }

    fn hash(c: char) -> String {
        stub_parcel(&c.to_string())
    }

    /// A parcel over `parent` whose objects are all loose and reached by no ref: a blob in "src",
    /// and in a sparse warehouse an out-of-scope "lib" subtree the store lacks, as one holds it.
    fn loose_parcel(parent: &str, tag: &str, sparse: bool) -> String {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::tree_item::TreeItem;

        let mut blob = LooseObjectBuilder::build_blob(&crate::model::blob::Blob {
            content: format!("new {}", tag).into_bytes(),
        });
        blob.store().unwrap();
        let mut src = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        src.add_child(TreeItem::new("a".to_string(), blob.hash.clone(), DirEntryType::Normal));
        let mut src = LooseObjectBuilder::build_tree(&src);
        src.store().unwrap();
        let mut top = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        top.add_child(TreeItem::new("src".to_string(), src.hash.clone(), DirEntryType::Tree));
        if sparse {
            top.add_child(TreeItem::new("lib".to_string(), "9".repeat(64), DirEntryType::Tree));
        }
        let mut top = LooseObjectBuilder::build_tree(&top);
        top.store().unwrap();
        let mut parcel = LooseObjectBuilder::build_parcel(&crate::model::parcel::Parcel {
            tree_hash: top.hash.clone(),
            parents: vec![parent.to_string()],
            actions: Vec::new(),
            description: None,
        });
        parcel.store().unwrap();

        parcel.hash
    }

    /// Clear every taint standing in the current warehouse, as `forklift heal` does.
    fn clear_taints() {
        let root = crate::globals::forklift_root();
        let state = crate::util::taint_utils::read_taints(&root).unwrap();
        let _ = crate::util::taint_utils::test_remove_taint_files(&root, &state.files);
        crate::util::taint_utils::test_clear_gate(&root);
    }

    /// What a compensating write does, in one warehouse.
    #[derive(Clone, Copy, Debug)]
    enum Then {
        /// It lands: the ref reads back at the head written.
        Lands,
        /// Refused as incomplete, naming the taint: the write fell back to the ordinary walk.
        Incomplete,
        /// Refused as failed, naming the taint.
        Failed,
        /// Refused with some error, naming nothing in particular.
        Refused,
        /// Refused as moved.
        Moved,
    }

    /// What happens to the warehouse around a compensating write's basis.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Around {
        /// Nothing.
        Kept,
        /// An unavailable entry is added after the basis was read.
        UnavailableAdded,
        /// The fetch scope is widened after the basis was read.
        ScopeWidened,
        /// The basis's unavailable entry is dropped after it was read.
        UnavailableDropped,
        /// The basis's sealed entry is dropped after it was read.
        SealedDropped,
        /// As `UnavailableDropped`, with another ref holding the head written, so the fall-back's
        /// walk reads no parcel.
        DroppedReachedElsewhere,
        /// The basis is read after the forward write, beside the head that write left.
        BasisAtOtherHead,
        /// The basis could not be read.
        BasisUnread,
        /// The basis is read for another pallet holding the head written.
        BasisForOtherPallet,
        /// The unavailable record turns unreadable between the closure step and the hold.
        HoldReadFails,
        /// A redaction is recorded before the write.
        Redacted,
        /// The write expects a head the ref does not hold.
        NotAtExpected,
        /// The forward write advanced the ref, so the put-back reverses an advance whose old head
        /// the fetched-heads ledger does not hold yet.
        ReversesAdvance,
    }

    // A compensating write of "main" back to the head it held, after a forward write moved it:
    // judged against its basis it lands under the taint the failed write left standing, and
    // otherwise it is the ordinary checked write, refused loudly while the taint stands. Each case
    // runs with no taint standing and with one; every refused write leaves the ref where it was.
    // The head written (2) has loose objects no other ref reaches, so a write that walks it under
    // the taint is refused as incomplete, and descends from the head the ref holds (1), so nothing
    // is left unreached, except in "reverses an advance".
    // Mutations: the put-back arm walks the closure → "kept, tainted" refused, red; record_moved
    // on any change to the unavailable record → "unavailable added, tainted" refused, red; the
    // hold's scope compare dropped → "scope widened, tainted" lands, red; its dropped-entry test
    // dropped → "unavailable dropped, tainted" lands, red; the drift branch keeps the put-back
    // source → "dropped, reached elsewhere, tainted" lands, red; the basis.head guard dropped →
    // "basis at another head, tainted" lands, red; the basis.pallet guard dropped → "basis for
    // another pallet, tainted" lands, red; the hold's unreadable record read as unmoved → "hold
    // read fails" lands, red; a cache basis read without the sealed record → "sealed dropped,
    // Cache, tainted" lands, red.
    #[test]
    fn a_compensating_head_write_lands_under_a_taint_only_on_a_basis_that_still_judges_its_head() {
        use crate::util::sealed_utils::{SealOp, append};
        use crate::util::warehouse_utils::WarehouseMode::{self, Cache, Full, Sparse};

        // A cache warehouse reads the sealed record into its basis as a sparse one does, and its
        // reads refill sealed content routinely.
        const BOTH: &[WarehouseMode] = &[Full, Sparse, Cache];
        const PARTIAL: &[WarehouseMode] = &[Sparse, Cache];
        const SPARSE: &[WarehouseMode] = &[Sparse];
        // A label, the warehouses, what happens around the basis, and the outcome with no taint
        // standing and with one.
        let cases: &[(&str, &[WarehouseMode], Around, Then, Then)] = &[
            ("1 kept", BOTH, Around::Kept, Then::Lands, Then::Lands),
            ("2 unavailable added", BOTH, Around::UnavailableAdded, Then::Lands, Then::Lands),
            ("3 scope widened", SPARSE, Around::ScopeWidened, Then::Lands, Then::Incomplete),
            (
                "3 unavailable dropped",
                BOTH,
                Around::UnavailableDropped,
                Then::Lands,
                Then::Incomplete,
            ),
            ("3 sealed dropped", PARTIAL, Around::SealedDropped, Then::Lands, Then::Incomplete),
            (
                "3 dropped, reached elsewhere",
                BOTH,
                Around::DroppedReachedElsewhere,
                Then::Lands,
                Then::Failed,
            ),
            (
                "4 basis at another head",
                BOTH,
                Around::BasisAtOtherHead,
                Then::Lands,
                Then::Incomplete,
            ),
            ("4 basis unread", BOTH, Around::BasisUnread, Then::Lands, Then::Incomplete),
            (
                "4 basis for another pallet",
                BOTH,
                Around::BasisForOtherPallet,
                Then::Lands,
                Then::Failed,
            ),
            ("5 hold read fails", BOTH, Around::HoldReadFails, Then::Refused, Then::Refused),
            ("6 redacted", SPARSE, Around::Redacted, Then::Lands, Then::Failed),
            ("7 not at expected", BOTH, Around::NotAtExpected, Then::Moved, Then::Moved),
            ("8 reverses an advance", SPARSE, Around::ReversesAdvance, Then::Lands, Then::Failed),
        ];

        let serial = crate::util::taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        crate::util::taint_utils::activate();

        for &(label, modes, around, untainted, tainted_then) in cases {
            for &mode in modes {
                for tainted in [false, true] {
                    let label =
                        format!("{}, {:?}{}", label, mode, if tainted { ", tainted" } else { "" });
                    let (_root, _scope) =
                        scratch(&format!("compensating-{}", label.replace([' ', ','], "-")));
                    crate::util::warehouse_utils::mark_for_test(mode);
                    let store_access =
                        crate::util::lock_utils::StoreAccessLock::shared(|| {}).unwrap();
                    if mode == Sparse {
                        crate::util::scope_utils::set_fetch_scope(&PathScope::from_prefixes([
                            "src",
                        ]))
                        .unwrap();
                    }
                    if mode != Full {
                        // Only a partial warehouse holds anything by hash alone.
                        append(&[(SealOp::Record, hash('s').as_str())]).unwrap();
                    }
                    crate::util::unavailable::record([(hash('u'), "notice 1".to_string())])
                        .unwrap();

                    let one = hash('1');
                    update_pallet_head("main", None, &one, &RefPreconditions::NONE).unwrap();
                    let two = loose_parcel(&one, &label, mode == Sparse);

                    // The head the put-back writes, the head it expects, and its basis. The ref
                    // holds `from` when the basis is read and `to` before the put-back.
                    let (from, to) = match around {
                        Around::ReversesAdvance => (one.clone(), two.clone()),
                        _ => {
                            update_pallet_head("main", Some(&one), &two, &RefPreconditions::NONE)
                                .unwrap();
                            (two.clone(), one.clone())
                        }
                    };
                    if matches!(
                        around,
                        Around::DroppedReachedElsewhere | Around::BasisForOtherPallet
                    ) {
                        update_pallet_head("other", None, &two, &RefPreconditions::NONE).unwrap();
                    }
                    let mut basis = PutBackBasis::read(
                        if around == Around::BasisForOtherPallet { "other" } else { "main" },
                        &store_access,
                    );
                    assert_eq!(
                        basis.as_ref().map(|basis| basis.head.clone()),
                        Ok(from.clone()),
                        "{}",
                        label
                    );
                    update_pallet_head("main", Some(&from), &to, &RefPreconditions::NONE).unwrap();

                    // Made before a taint stands, which refuses writing the records.
                    let mut expected = to.clone();
                    match around {
                        Around::Kept | Around::ReversesAdvance | Around::BasisForOtherPallet => {}
                        Around::UnavailableAdded => {
                            crate::util::unavailable::record([(hash('v'), "notice 2".to_string())])
                                .unwrap()
                        }
                        Around::ScopeWidened => {
                            crate::util::scope_utils::set_fetch_scope(&PathScope::from_prefixes([
                                "src", "web",
                            ]))
                            .unwrap()
                        }
                        Around::UnavailableDropped | Around::DroppedReachedElsewhere => {
                            assert_eq!(crate::util::unavailable::drop_present().unwrap(), 1)
                        }
                        Around::SealedDropped => {
                            append(&[(SealOp::Remove, hash('s').as_str())]).unwrap();
                        }
                        Around::BasisAtOtherHead => {
                            basis = PutBackBasis::read("main", &store_access)
                        }
                        Around::BasisUnread => {
                            basis = Err("the basis could not be read".to_string())
                        }
                        Around::HoldReadFails => set_before_hold(|| {
                            std::fs::write(
                                crate::globals::forklift_root().join("unavailable"),
                                b"not a record",
                            )
                            .unwrap();
                        }),
                        Around::Redacted => {
                            let redaction = crate::util::redaction_utils::Redaction {
                                hash: hash('z'),
                                reason: "leaked".to_string(),
                                redacted_at: 0,
                                chunks: None,
                            };
                            let operator =
                                crate::model::operator::Operator { identifier: "test".to_string() };
                            crate::util::redaction_utils::record_redaction(
                                &redaction,
                                &crate::util::meta_tree::MetaWriter::Unsigned,
                                &operator,
                            )
                            .unwrap();
                        }
                        Around::NotAtExpected => expected = hash('3'),
                    }
                    if tainted {
                        crate::util::taint_utils::record_taint(&[&get_pallet_ref_path(
                            PalletNamespace::User,
                            "main",
                        )])
                        .unwrap();
                    }

                    let written = compensating_head_write("main", &expected, &from, &basis);
                    let after = get_pallet_head("main").unwrap();

                    let names_taint = |error: &RefUpdateError| error.to_string().contains("taint");
                    match if tainted { tainted_then } else { untainted } {
                        Then::Lands => {
                            assert_eq!(written, Ok(()), "{}", label);
                            assert_eq!(
                                after.as_ref(),
                                Some(&from),
                                "{}: the write must land",
                                label
                            );
                            assert_eq!(
                                read_file_state(DurablePath::pallet_copy("main").as_path())
                                    .unwrap(),
                                MetaCopyState::Bytes(format!("{}\n", from).into_bytes()),
                                "{}: the copy lands at the operation's head beside the ref",
                                label
                            );
                        }
                        refused => {
                            match refused {
                                Then::Incomplete => assert!(
                                    matches!(&written, Err(error @ RefUpdateError::Incomplete { .. }) if names_taint(error)),
                                    "{}: refused as incomplete, naming the taint: {:?}",
                                    label,
                                    written
                                ),
                                Then::Failed => assert!(
                                    matches!(&written, Err(error @ RefUpdateError::Failed(_)) if names_taint(error)),
                                    "{}: refused as failed, naming the taint: {:?}",
                                    label,
                                    written
                                ),
                                Then::Moved => assert!(
                                    matches!(written, Err(RefUpdateError::Moved(_))),
                                    "{}: {:?}",
                                    label,
                                    written
                                ),
                                // The hold's own read of the record refuses, with that read's error
                                // unwrapped, not an error from another reader of the file.
                                _ => assert_eq!(
                                    written,
                                    Err(RefUpdateError::Failed(
                                        crate::util::unavailable::read_unavailable().unwrap_err()
                                    )),
                                    "{}: refused by the hold's re-read",
                                    label
                                ),
                            }
                            assert_eq!(
                                after.as_ref(),
                                Some(&to),
                                "{}: a refused write leaves the ref where it was",
                                label
                            );
                        }
                    }
                    if around == Around::ReversesAdvance && !tainted {
                        let ledger = crate::util::fetch_ledger::read_ledger().unwrap();
                        assert!(
                            ledger.iter().any(|entry| entry.head == two && entry.pallet == "main"),
                            "{}: the head left unreached is in the ledger: {:?}",
                            label,
                            ledger
                        );
                    }

                    clear_taints();
                }
            }
        }

        drop(serial);
    }

    // The ordinary checked write is never a compensating one: a write whose verified token skips
    // the walk still gets every hold read answered under a standing taint, and is refused before
    // its rename, naming the taint, with the ref where it was.
    // Mutation: write every user ref as a compensating write → the write lands, red.
    #[test]
    fn an_ordinary_head_write_is_refused_before_its_rename_under_a_standing_taint() {
        use crate::util::warehouse_utils::WarehouseMode::{Full, Sparse};

        let serial = crate::util::taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        crate::util::taint_utils::activate();

        for (mode, redacting) in [(Full, false), (Full, true), (Sparse, false)] {
            let label = format!("{:?}{}", mode, if redacting { ", redacting" } else { "" });
            let (_root, _scope) =
                scratch(&format!("ordinary-under-taint-{}", label.replace([' ', ','], "-")));
            crate::util::warehouse_utils::mark_for_test(mode);
            if mode == Sparse {
                crate::util::scope_utils::set_fetch_scope(&PathScope::from_prefixes(["src"]))
                    .unwrap();
            }
            let one = hash('1');
            update_pallet_head("main", None, &one, &RefPreconditions::NONE).unwrap();
            let two = loose_parcel(&one, &label, mode == Sparse);
            if redacting {
                let redaction = crate::util::redaction_utils::Redaction {
                    hash: hash('z'),
                    reason: "leaked".to_string(),
                    redacted_at: 0,
                    chunks: None,
                };
                let operator = crate::model::operator::Operator { identifier: "test".to_string() };
                crate::util::redaction_utils::record_redaction(
                    &redaction,
                    &crate::util::meta_tree::MetaWriter::Unsigned,
                    &operator,
                )
                .unwrap();
            }
            crate::util::taint_utils::record_taint(&[&get_pallet_ref_path(
                PalletNamespace::User,
                "main",
            )])
            .unwrap();

            let token = VerifiedClosure::new(
                &two,
                crate::util::scope_utils::read_fetch_scope().unwrap(),
                Some(&one),
            );
            let written = update_pallet_head_verified(
                PalletNamespace::User,
                "main",
                Some(&one),
                &two,
                &RefPreconditions::NONE,
                &token,
                None,
            );
            assert!(
                matches!(&written, Err(error @ RefUpdateError::Failed(_)) if error.to_string().contains("taint")),
                "{}: {:?}",
                label,
                written
            );
            assert_eq!(
                get_pallet_head("main").unwrap(),
                Some(one.clone()),
                "{}: nothing landed",
                label
            );

            clear_taints();
        }

        drop(serial);
    }

    /// Point a user pallet at `new` without verifying `new`'s closure: a warehouse whose history
    /// went missing after a ref write that found it complete, for a test of what reads and
    /// repairs do then.
    pub(crate) fn update_pallet_head_unverified(
        name: &str,
        expected: Option<&str>,
        new: &str,
        preconditions: &RefPreconditions,
    ) -> Result<(), RefUpdateError> {
        update_pallet_head_in_unverified(PalletNamespace::User, name, expected, new, preconditions)
    }

    /// [`update_pallet_head_unverified`] in `namespace`.
    pub(crate) fn update_pallet_head_in_unverified(
        namespace: PalletNamespace,
        name: &str,
        expected: Option<&str>,
        new: &str,
        preconditions: &RefPreconditions,
    ) -> Result<(), RefUpdateError> {
        let verified =
            VerifiedClosure::new(new, crate::util::scope_utils::read_fetch_scope()?, expected);
        update_pallet_head_verified(namespace, name, expected, new, preconditions, &verified, None)
    }

    /// A parcel over an empty tree, stored with its tree and distinct per `tag`: a head whose
    /// closure is complete, for a test that needs only some pallet head. Deterministic, so a test
    /// may compare a ref against a second call.
    pub(crate) fn stub_parcel(tag: &str) -> String {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::tree_item::TreeItem;

        let mut tree = LooseObjectBuilder::build_tree(&TreeItem::new(
            String::new(),
            String::new(),
            crate::enums::dir_entry_type::DirEntryType::Tree,
        ));
        tree.store().unwrap();

        let mut parcel = LooseObjectBuilder::build_parcel(&crate::model::parcel::Parcel {
            tree_hash: tree.hash.clone(),
            parents: Vec::new(),
            actions: Vec::new(),
            description: Some(tag.to_string()),
        });
        parcel.store().unwrap();
        parcel.hash
    }

    /// A taint already standing refuses a ref's unlink before the file is removed.
    /// Revert: drop the check before the removal → the ref is gone (the re-check after the
    /// folder sync still refuses) → red.
    #[test]
    fn a_standing_taint_refuses_a_refs_unlink_before_it_is_removed() {
        use crate::util::taint_utils;

        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (_root, _scope) = scratch("unlink-standing-taint");
        let durable = ref_durable_path(PalletNamespace::User, "feature");
        std::fs::create_dir_all(durable.as_path().parent().unwrap()).unwrap();
        std::fs::write(durable.as_path(), "abc\n").unwrap();

        let taint = forklift_root().join("taint");
        std::fs::create_dir_all(&taint).unwrap();
        std::fs::write(
            taint.join("taint-99999-0"),
            taint_utils::taint_file_bytes(["objects/zz/preexisting"]),
        )
        .unwrap();
        taint_utils::activate();

        let error = unlink_ref(Unlinked::Ref(PalletNamespace::User), &durable).unwrap_err();
        assert!(error.contains(taint_utils::GATE_TAINT_MARKER), "got: {}", error);
        assert_eq!(
            std::fs::read(durable.as_path()).unwrap(),
            b"abc\n",
            "a refused unlink removes nothing"
        );
    }

    /// A meta ref's copy: written beside every head change of the ref, under the same hold, in the
    /// order that leaves it at the newer head when a write is interrupted (see `write_head_locked`),
    /// and mended from the ref by `mend_ref_copy`.
    mod meta_copy {
        use super::*;
        use crate::util::taint_utils;

        fn copy_state(name: &str) -> MetaCopyState {
            read_meta_copy_state(name).unwrap()
        }

        fn ref_bytes(head: &str) -> MetaCopyState {
            MetaCopyState::Bytes(format!("{}\n", head).into_bytes())
        }

        fn head(name: &str) -> Option<String> {
            get_meta_pallet_head(name).unwrap()
        }

        fn write(name: &str, expected: Option<&str>, new: &str) -> Result<(), RefUpdateError> {
            update_meta_pallet_head(name, expected, new, &RefPreconditions::NONE)
        }

        fn set_copy(name: &str, head: &str) {
            std::fs::write(get_meta_copy_path(name), format!("{}\n", head)).unwrap();
        }

        /// The pallets an ordering test runs over: meta pallet `meta`, and a user pallet with a
        /// nested name, whose copy is written in the same orders.
        fn both(meta: &'static str) -> [(PalletNamespace, &'static str); 2] {
            [(PalletNamespace::Meta, meta), (PalletNamespace::User, "team/main")]
        }

        fn copy_path_in(namespace: PalletNamespace, name: &str) -> PathBuf {
            match namespace {
                PalletNamespace::User => DurablePath::pallet_copy(name),
                PalletNamespace::Meta => DurablePath::meta_copy(name),
            }
            .as_path()
            .to_path_buf()
        }

        fn copy_state_in(namespace: PalletNamespace, name: &str) -> MetaCopyState {
            read_file_state(&copy_path_in(namespace, name)).unwrap()
        }

        fn head_in(namespace: PalletNamespace, name: &str) -> Option<String> {
            get_pallet_head_in(namespace, name).unwrap()
        }

        fn write_in(
            namespace: PalletNamespace,
            name: &str,
            expected: Option<&str>,
            new: &str,
        ) -> Result<(), RefUpdateError> {
            update_pallet_head_in(namespace, name, expected, new, &RefPreconditions::NONE)
        }

        fn set_copy_in(namespace: PalletNamespace, name: &str, head: &str) {
            std::fs::write(copy_path_in(namespace, name), format!("{}\n", head)).unwrap();
        }

        /// The folder of the copy at `path` made read-only, so no copy write can land there,
        /// until the guard drops; nothing the up-front check judges stands in the way.
        #[cfg(unix)]
        struct CopyFolderBlocked(PathBuf);

        #[cfg(unix)]
        impl CopyFolderBlocked {
            fn at(path: &Path) -> Self {
                use std::os::unix::fs::PermissionsExt;
                let folder = path.parent().unwrap().to_path_buf();
                std::fs::create_dir_all(&folder).unwrap();
                std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o555)).unwrap();
                CopyFolderBlocked(folder)
            }
        }

        #[cfg(unix)]
        impl Drop for CopyFolderBlocked {
            fn drop(&mut self) {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            }
        }

        /// A folder where a file must go, which no write renames over.
        fn plant_folder(path: &Path) {
            if path.is_file() {
                file_utils::remove_file(path).unwrap();
            }
            std::fs::create_dir_all(path.join("in-the-way")).unwrap();
        }

        /// The taint machinery activated (serialized with every test that observes activation),
        /// with a taint record standing for `paths` in this warehouse: every write is then refused
        /// before its rename.
        fn plant_taint(paths: &[&str]) -> std::sync::MutexGuard<'static, ()> {
            let serial = taint_utils::ACTIVATION_TEST_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let folder = forklift_root().join("taint");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(
                folder.join("taint-99999-0"),
                taint_utils::taint_file_bytes(paths.iter().copied()),
            )
            .unwrap();
            taint_utils::activate();
            serial
        }

        /// The taint machinery activated, and the next write landing with an error: a taint is
        /// recorded while it is in flight, and cleared before it returns, so the writes after it
        /// run with no taint standing.
        fn land_next_write_with_an_error()
        -> (file_utils::PostRenameTaintSeam, std::sync::MutexGuard<'static, ()>) {
            let serial = taint_utils::ACTIVATION_TEST_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            taint_utils::activate();
            (file_utils::PostRenameTaintSeam::arm(), serial)
        }

        /// The taint machinery activated, and the write to `path` landing with an error that leaves
        /// a taint standing, as a failed folder sync does: every write after it runs under that
        /// taint, until the guard drops. The seam comes first in the pair, so a pair dropped whole
        /// clears the taint before it releases the activation lock.
        pub(super) fn land_next_write_leaving_a_taint(
            path: &Path,
        ) -> (file_utils::PostRenameTaintSeam, std::sync::MutexGuard<'static, ()>) {
            let serial = taint_utils::ACTIVATION_TEST_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            taint_utils::activate();
            (file_utils::PostRenameTaintSeam::arm_standing_at(path), serial)
        }

        /// A forward write over a standing ref writes the copy first, and a copy that cannot be
        /// written fails the write with the ref still at its prior head; for a meta ref and a
        /// user ref alike.
        /// Revert: write the ref before the copy → the ref moves to H2 → red. Drop the user
        /// copy write → the user row's copy is absent → red.
        /// Unix only: the copy is kept from landing by a read-only folder.
        #[cfg(unix)]
        #[test]
        fn a_copy_that_cannot_be_written_leaves_a_standing_ref_where_it_was() {
            for (namespace, name) in both("tags") {
                let (_root, _scope) = scratch(&format!("copy-forward-{:?}", namespace));
                let (h1, h2) = (stub_parcel("h1"), stub_parcel("h2"));
                write_in(namespace, name, None, &h1).unwrap();
                assert_eq!(
                    copy_state_in(namespace, name),
                    ref_bytes(&h1),
                    "{:?}: the copy holds the ref's own bytes",
                    namespace
                );

                let written = {
                    let _blocked = CopyFolderBlocked::at(&copy_path_in(namespace, name));
                    write_in(namespace, name, Some(&h1), &h2)
                };

                assert!(written.is_err(), "{:?}: {:?}", namespace, written);
                assert_eq!(
                    head_in(namespace, name).as_deref(),
                    Some(h1.as_str()),
                    "{:?}: the ref must stay at its prior head",
                    namespace
                );
            }
        }

        /// A forward write whose copy landed and whose ref was never written puts the copy back to
        /// its own prior state: its prior bytes, or its absence, never the ref's bytes. It does so
        /// too when the copy write's failure leaves a taint standing.
        /// Revert: drop the restore → every case red; restore to the ref's bytes → the absent and
        /// older cases red; write the prior bytes back as an ordinary write → the bytes standing
        /// cases red.
        #[test]
        fn a_copy_that_landed_beside_a_ref_that_did_not_is_put_back_as_it_was() {
            for (namespace, name) in both("tags") {
                for case in [
                    "same",
                    "absent",
                    "older",
                    "same, taint standing",
                    "absent, taint standing",
                    "older, taint standing",
                ] {
                    let case = format!("{:?}, {}", namespace, case);
                    let (_root, _scope) =
                        scratch(&format!("copy-restore-{}", case.replace([' ', ','], "-")));
                    let (h0, h1, h2) = (stub_parcel("h0"), stub_parcel("h1"), stub_parcel("h2"));
                    write_in(namespace, name, None, &h0).unwrap();
                    write_in(namespace, name, Some(&h0), &h1).unwrap();

                    // Both parse, so the write takes the forward path over a standing ref.
                    if case.contains("absent") {
                        file_utils::remove_file(copy_path_in(namespace, name)).unwrap();
                    } else if case.contains("older") {
                        set_copy_in(namespace, name, &h0);
                    }
                    let before = copy_state_in(namespace, name);
                    let standing = case.ends_with("taint standing");
                    let _landed = if standing {
                        land_next_write_leaving_a_taint(&copy_path_in(namespace, name))
                    } else {
                        land_next_write_with_an_error()
                    };

                    let written = write_in(namespace, name, Some(&h1), &h2);

                    assert!(written.is_err(), "{}: the copy write returns the taint's error", case);
                    assert_eq!(
                        head_in(namespace, name).as_deref(),
                        Some(h1.as_str()),
                        "{}: the ref is never written",
                        case
                    );
                    assert_eq!(
                        copy_state_in(namespace, name),
                        before,
                        "{}: the copy must be back as it was",
                        case
                    );
                    let Err(RefUpdateError::Failed(message)) = written else {
                        panic!("{}: {:?}", case, written)
                    };
                    assert!(!message.contains("could not be put back"), "{}: {}", case, message);
                    assert_eq!(
                        taint_utils::read_taints(&forklift_root()).unwrap().standing(),
                        standing,
                        "{}",
                        case
                    );
                }
            }
        }

        /// A meta pallet this forklift does not know, such as one an undo entry from a newer
        /// forklift names, is refused before its ref or copy is written, in every build: a put-back
        /// and a mend each return an error naming it, and leave the ref and the copy as they were.
        /// Revert: drop either refusal → that call writes a stray (release) or panics (debug), red.
        #[test]
        fn a_meta_pallet_this_forklift_does_not_know_is_refused_before_any_write() {
            let (_root, _scope) = scratch("meta-unknown-name");
            let (h1, h2) = (stub_parcel("h1"), stub_parcel("h2"));
            let reference = get_pallet_ref_path(PalletNamespace::Meta, "newpallet");
            std::fs::create_dir_all(reference.parent().unwrap()).unwrap();
            std::fs::write(&reference, ref_bytes_of(&h2)).unwrap();

            let put_back = put_back_pallet_head_in(PalletNamespace::Meta, "newpallet", &h2, &h1);
            let mend = mend_ref_copy(
                PalletNamespace::Meta,
                "newpallet",
                &ref_bytes_of(&h2),
                &MetaCopyState::Absent,
            );

            let Err(RefUpdateError::Failed(message)) = put_back else { panic!("{:?}", put_back) };
            assert!(message.starts_with("Refusing to set pallet \"@newpallet\" to ") && message.ends_with(
                "@newpallet is not a meta pallet this forklift knows. It may have been written by a newer \
                forklift; upgrade to change it. Nothing was written."), "{}", message);
            let Err(CopyMendError::Refused(message)) = mend else { panic!("{:?}", mend) };
            assert_eq!(
                message,
                "Refusing to mend the copy of pallet \"@newpallet\": @newpallet is not a meta \
                pallet this forklift knows. It may have been written by a newer forklift; upgrade to change it. \
                Nothing was written."
            );
            assert_eq!(
                std::fs::read(&reference).unwrap(),
                ref_bytes_of(&h2),
                "the ref is as it was"
            );
            assert!(
                std::fs::symlink_metadata(get_meta_copy_path("newpallet")).is_err(),
                "no copy is written"
            );
        }

        fn ref_bytes_of(head: &str) -> Vec<u8> {
            format!("{}\n", head).into_bytes()
        }

        /// A copy put back to its absence, whose folder sync fails, records the copy's own path in
        /// the taint and nothing else. The copy write before it lands with an error whose taint is
        /// cleared, and its own folder sync passes, so the put-back's sync is the only record.
        /// Revert: record another final path for the put-back's sync, or none → red.
        /// Unix only: a folder sync is a no-op elsewhere, so none can fail.
        #[cfg(unix)]
        #[test]
        fn a_copy_put_back_to_its_absence_whose_folder_sync_fails_taints_the_copy() {
            for ((namespace, name), recorded) in
                both("tags").into_iter().zip(["meta-copy/tags", "pallets-copy/team/main"])
            {
                let (_root, _scope) = scratch(&format!("copy-restore-sync-{:?}", namespace));
                let (h0, h1) = (stub_parcel("h0"), stub_parcel("h1"));
                write_in(namespace, name, None, &h0).unwrap();
                file_utils::remove_file(copy_path_in(namespace, name)).unwrap();
                let before = copy_state_in(namespace, name);
                let _landed = land_next_write_with_an_error();

                let written = {
                    let copies = copy_path_in(namespace, name).parent().unwrap().to_path_buf();
                    let _fault = file_utils::SyncDirFaultGuard::failing_exactly_after(&copies, 1);
                    write_in(namespace, name, Some(&h0), &h1)
                };

                assert!(written.is_err(), "{:?}: {:?}", namespace, written);
                assert_eq!(
                    head_in(namespace, name).as_deref(),
                    Some(h0.as_str()),
                    "{:?}: the ref is never written",
                    namespace
                );
                assert_eq!(
                    copy_state_in(namespace, name),
                    before,
                    "{:?}: the copy is back to its absence",
                    namespace
                );
                assert_eq!(
                    taint_utils::read_taints(&forklift_root()).unwrap().recorded,
                    [PathBuf::from(recorded)].into_iter().collect(),
                    "{:?}: the copy alone is recorded",
                    namespace
                );
            }
        }

        /// A copy already holding the new bytes is not written again.
        /// Revert: drop the skip → the copy write is the one that lands with the error, and the
        /// ref stays at H1 → red.
        #[test]
        fn a_copy_already_at_the_new_head_is_not_written_again() {
            for (namespace, name) in both("tags") {
                let (_root, _scope) = scratch(&format!("copy-skip-{:?}", namespace));
                let (h1, h2) = (stub_parcel("h1"), stub_parcel("h2"));
                write_in(namespace, name, None, &h1).unwrap();
                set_copy_in(namespace, name, &h2);
                let _landed = land_next_write_with_an_error();

                let written = write_in(namespace, name, Some(&h1), &h2);

                assert!(
                    written.is_err(),
                    "{:?}: the ref write returns the taint's error",
                    namespace
                );
                assert_eq!(
                    head_in(namespace, name).as_deref(),
                    Some(h2.as_str()),
                    "{:?}: the ref write is the first write, and it lands",
                    namespace
                );
                assert_eq!(copy_state_in(namespace, name), ref_bytes(&h2), "{:?}", namespace);
            }
        }

        /// What stands at a meta ref's copy path, and at its own path, decides the read and the
        /// listing: a copy that cannot be read is listed and refused, asking for it to be readable,
        /// beside a missing ref and a damaged one alike; a link at the copy path is listed and
        /// refused, never followed; something other than a file at the ref's path asks for it to be
        /// moved aside.
        // Revert: list a copy path that errors as no copy → the never-written @tags is not listed, red.
        // Revert: name heal for a copy that cannot be read → the step is heal, red.
        // Revert: read a link at the copy path as no copy → the read is unborn, red.
        // Revert: read a folder at the ref's path as missing → the step is heal, red.
        // Revert: name heal beside a damaged ref whose copy cannot be read → the step is heal, red.
        // Revert: judge the ref's salvage ahead of a copy that cannot be read → the step is heal, red.
        #[cfg(unix)]
        #[test]
        fn a_missing_meta_ref_is_judged_by_what_stands_at_its_copy_and_its_path() {
            let step = |name: &str| {
                crate::error::deframe(&get_meta_pallet_head(name).unwrap_err())
                    .map(|(_, message, step)| (message.into_owned(), step.to_string()))
                    .unwrap()
            };

            // A file where the copy folder goes: every copy path under it errors.
            let (_root, _scope) = scratch("meta-read-copy-root-a-file");
            let copies = forklift_root().join(FOLDER_NAME_META_COPY_ROOT);
            if copies.is_dir() {
                file_utils::remove_dir_all(&copies).unwrap();
            }
            std::fs::write(&copies, "not a folder\n").unwrap();
            assert!(
                list_pallets_in(PalletNamespace::Meta).unwrap().contains(&"tags".to_string()),
                "a copy path that errors is listed"
            );
            let (message, next) = step("tags");
            assert!(
                message.contains("may be lost: its file is missing, and its copy"),
                "{}",
                message
            );
            assert!(message.contains("could not be read"), "{}", message);
            assert_eq!(
                next,
                "Make the copy and the folders on the way to it readable, moving aside anything that stands where one of those folders goes, then run the command again."
            );

            // Beside a damaged ref, too: heal rebuilds from the copy once it reads.
            std::fs::create_dir_all(forklift_root().join("meta")).unwrap();
            std::fs::write(get_pallet_ref_path(PalletNamespace::Meta, "tags"), "not a hash\n")
                .unwrap();
            let (message, next) = step("tags");
            assert!(message.contains("is damaged"), "{}", message);
            assert!(
                next.starts_with("Make the copy and the folders on the way to it readable"),
                "{}",
                next
            );

            // Even when its bytes name one parcel: heal does not judge the ref while its copy cannot be read.
            let named = stub_parcel("named");
            std::fs::write(
                get_pallet_ref_path(PalletNamespace::Meta, "tags"),
                &named.as_bytes()[..12],
            )
            .unwrap();
            assert!(
                crate::util::ref_heal::salvage_finds(&named.as_bytes()[..12]),
                "the fixture's bytes salvage"
            );
            let (_, next) = step("tags");
            assert!(
                next.starts_with("Make the copy and the folders on the way to it readable"),
                "{}",
                next
            );
            drop(_scope);

            // A link at the copy path is never followed: nothing writes one, so it is refused.
            let (_root, _scope) = scratch("meta-read-copy-a-link");
            let h1 = stub_parcel("h1");
            write("tags", None, &h1).unwrap();
            file_utils::remove_file(get_pallet_ref_path(PalletNamespace::Meta, "tags")).unwrap();
            let target = forklift_root().join("elsewhere");
            std::fs::write(&target, format!("{}\n", h1)).unwrap();
            file_utils::remove_file(get_meta_copy_path("tags")).unwrap();
            std::os::unix::fs::symlink(&target, get_meta_copy_path("tags")).unwrap();
            assert!(
                list_pallets_in(PalletNamespace::Meta).unwrap().contains(&"tags".to_string()),
                "a link at the copy path is listed"
            );
            let (message, next) = step("tags");
            assert!(message.contains("is lost: its file is missing, and something that is not a file stands at its copy's path"), "{}", message);
            assert_eq!(
                next,
                format!(
                    "Replace what stands at the copy's path (\"{}\") with the copy's file, or restore the ref's file from a backup, then run the command again.",
                    get_meta_copy_path("tags").to_string_lossy()
                )
            );
            drop(_scope);

            // A folder at the ref's path beside a copy that names a head: moved aside, not healed.
            let (_root, _scope) = scratch("meta-read-ref-a-folder");
            write("tags", None, &h1).unwrap();
            plant_folder(&get_pallet_ref_path(PalletNamespace::Meta, "tags"));
            let (message, next) = step("tags");
            assert!(
                message.contains("is blocked: something that is not a file stands at its path"),
                "{}",
                message
            );
            assert_eq!(
                next,
                "Move aside what stands at the ref's path, then run the command again."
            );
            drop(_scope);

            // A link at the ref's path is never followed, in either namespace, though what it
            // points at names a head: nothing writes one, and heal judges no ref a link stands at,
            // so heal is never the step, and heal names the same one.
            let (_root, _scope) = scratch("ref-a-link");
            write("tags", None, &h1).unwrap();
            let target = forklift_root().join("elsewhere");
            std::fs::write(&target, format!("{}\n", h1)).unwrap();
            for (namespace, name) in
                [(PalletNamespace::Meta, "tags"), (PalletNamespace::User, "main")]
            {
                let path = get_pallet_ref_path(namespace, name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                if path.is_file() {
                    file_utils::remove_file(&path).unwrap();
                }
                std::os::unix::fs::symlink(&target, &path).unwrap();
                let refused = get_pallet_head_in(namespace, name).map_err(|e| e.to_string());
                let refused = refused.expect_err(name);
                let (_, message, next) = crate::error::deframe(&refused).unwrap();
                assert!(
                    message.contains("is blocked: something that is not a file stands at its path"),
                    "{}: {}",
                    name,
                    message
                );
                assert_eq!(
                    next, "Move aside what stands at the ref's path, then run the command again.",
                    "{}",
                    name
                );
            }
            // Asking whether the pallet exists refuses it the same way, never following it.
            // Revert: judge it through the link (`is_file()`) → `Ok(true)`, red.
            let asked =
                does_pallet_exist("main").expect_err("a link at a pallet's ref is no answer");
            assert!(
                asked.contains("is blocked: something that is not a file stands at its path"),
                "{}",
                asked
            );

            // A link pointing nowhere is judged as it stands too: a checkout on the pallet finds
            // something at its ref's path, so the ref is not lost.
            // Revert: judge the checkout's ref through the link (`exists()`) → filed missing, red.
            let main = get_pallet_ref_path(PalletNamespace::User, "main");
            file_utils::remove_file(&main).unwrap();
            std::os::unix::fs::symlink(forklift_root().join("nowhere"), &main).unwrap();
            write_position(&BayPosition::new("main", Some(h1.clone()))).unwrap();
            let mut notes = Vec::new();
            let found = crate::util::ref_heal::detect(&mut notes).unwrap();
            assert!(
                found.is_empty(),
                "heal files no ref a link stands at: {:?}",
                found.iter().map(|d| &d.pallet).collect::<Vec<_>>()
            );
            assert!(
                notes.iter().any(|note| note.contains("ref of pallet \"main\"")
                    && note.contains("Move it aside")),
                "{:?}",
                notes
            );

            // A folder at the checkout's ref path is no ref standing there either: it is named,
            // never passed over, and never filed lost (heal could write no ref there).
            // Revert: count anything standing at the path as the ref → no note, red.
            file_utils::remove_file(&main).unwrap();
            plant_folder(&main);
            let mut notes = Vec::new();
            let found = crate::util::ref_heal::detect(&mut notes).unwrap();
            assert!(
                found.is_empty(),
                "heal files no ref a folder stands at: {:?}",
                found.iter().map(|d| &d.pallet).collect::<Vec<_>>()
            );
            // A folder there may hold the refs of pallets named under it, so the step moves the
            // checkout, never the folder. Revert: name moving it aside, as for a link → red.
            let said = format!(
                "A folder stands at the ref of pallet \"main\" (\"{}\"), which the warehouse's own working tree stands on, so heal did not judge it. \
                It may hold the refs of pallets named under \"main/\", so do not move it aside: \
                run \"forklift pallet create <new pallet>\" in the warehouse's own working tree to put it on a new pallet at the parcel it stands on, \
                which keeps that parcel held, then run heal again.",
                main.to_string_lossy()
            );
            assert!(notes.contains(&said), "{:?}", notes);
        }
        /// A read of a damaged meta ref names the backup heal names where neither its copy nor its
        /// own bytes name a head, whatever else stands damaged, and heal where the bytes name a
        /// prefix, whose match only heal judges. Where nothing else stands in heal's way, heal's
        /// own step for the ref is that backup too.
        /// Revert: name the backup for any bytes → the prefix rows name the backup → red.
        /// Revert: name heal at the lost-ref site → the first row names heal → red.
        /// Revert: name heal at the damaged-ref site → the second row names heal → red.
        #[test]
        fn a_read_names_the_backup_where_nothing_names_a_head() {
            use crate::util::ref_heal::{self, Pass};
            let step = |name: &str| {
                crate::error::deframe(&get_meta_pallet_head(name).unwrap_err())
                    .map(|(_, _, step)| step.to_string())
                    .unwrap()
            };
            let backup = |wire: &str| {
                format!(
                    "Restore the ref of {} and its copy from a backup, then run the command again.",
                    wire
                )
            };
            let heal_step = |wire: &str| {
                let refused = ref_heal::repair_meta(Pass::AfterTaint).unwrap().repair.refused;
                let at = refused.iter().find(|refused| refused.pallet == wire).expect(wire);
                ref_heal::meta_step(at, &refused)
            };
            let heal_backup = |wire: &str| {
                format!(
                    "Restore the ref of {} and its copy from a backup, then run \"forklift heal\" again.",
                    wire
                )
            };
            let lost_beside_a_bad_copy = |name: &str| {
                let path = get_pallet_ref_path(PalletNamespace::Meta, name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                if path.exists() {
                    file_utils::remove_file(&path).unwrap();
                }
                std::fs::create_dir_all(get_meta_copy_path(name).parent().unwrap()).unwrap();
                std::fs::write(get_meta_copy_path(name), "not a hash\n").unwrap();
            };
            let damaged = |name: &str, bytes: &str| {
                std::fs::write(get_pallet_ref_path(PalletNamespace::Meta, name), bytes).unwrap()
            };

            // Nothing names a head: lost beside a copy that does not parse, damaged beside it, and
            // damaged with no copy; heal names the same backup.
            let (_root, _scope) = scratch("meta-read-backup");
            lost_beside_a_bad_copy("tags");
            assert_eq!(step("tags"), backup("@tags"));
            assert_eq!(heal_step("@tags"), heal_backup("@tags"));
            damaged("tags", "not a hash\n");
            assert_eq!(step("tags"), backup("@tags"));
            file_utils::remove_file(get_meta_copy_path("tags")).unwrap();
            assert_eq!(step("tags"), backup("@tags"));
            assert_eq!(heal_step("@tags"), heal_backup("@tags"));

            // Bytes that name a prefix, a leading hex run or 64 characters with one flipped: the
            // store may hold a match, so the read names heal, which judges it.
            damaged("tags", "abcdef0123\n");
            assert_eq!(step("tags"), "forklift heal");
            damaged("tags", &format!("{}x{}\n", "a".repeat(5), "b".repeat(58)));
            assert_eq!(step("tags"), "forklift heal");
            damaged("tags", "abcdef01\n");
            assert_eq!(step("tags"), "forklift heal");
            // One short of either: a hex run of 7, and 63 characters with one flipped.
            damaged("tags", "abcdef0\n");
            assert_eq!(step("tags"), backup("@tags"));
            damaged("tags", &format!("{}x{}", "a".repeat(5), "b".repeat(57)));
            assert_eq!(step("tags"), backup("@tags"));
            drop(_scope);

            // A standing taint leaves the bytes naming nothing, so the read and heal still name
            // the backup.
            let (_root, _scope) = scratch("meta-read-backup-taint");
            lost_beside_a_bad_copy("tags");
            let _taint = plant_taint(&["objects/ab/cdef"]);
            assert_eq!(step("tags"), backup("@tags"));
            assert_eq!(heal_step("@tags"), heal_backup("@tags"));
            drop(_taint);
            drop(_scope);

            // Another meta ref damaged, or the trust file's anchor beside an unborn office: heal
            // may name their step first, and this ref's way out is still the backup.
            let (_root, _scope) = scratch("meta-read-backup-others");
            lost_beside_a_bad_copy("tags");
            damaged("redactions", "not a hash\n");
            assert_eq!(step("tags"), backup("@tags"));
            file_utils::remove_file(get_pallet_ref_path(PalletNamespace::Meta, "redactions"))
                .unwrap();
            std::fs::write(
                forklift_root().join(crate::util::office_utils::FILE_NAME_TRUST),
                "version = 2\ngenesis = \"genesis-hash\"\nenabled_at = 1\nboundary = []\n",
            )
            .unwrap();
            assert_eq!(step("tags"), backup("@tags"));
            lost_beside_a_bad_copy("office");
            assert_eq!(step("office"), backup("@office"));
        }

        /// A meta ref's repair is a compare-and-set on its copy as well as its ref: a copy that
        /// moved since heal judged it leaves the ref unwritten, and an unmoved one lets it land.
        /// Revert: drop the copy check → the ref is written beside the moved copy → red.
        #[test]
        fn a_meta_repair_refuses_when_the_copy_moved_since_it_was_judged() {
            let (_root, _scope) = scratch("meta-repair-copy-moved");
            let (h1, h2) = (stub_parcel("h1"), stub_parcel("h2"));
            write("tags", None, &h1).unwrap();
            file_utils::remove_file(get_pallet_ref_path(PalletNamespace::Meta, "tags")).unwrap();
            let judged = copy_state("tags");
            assert_eq!(judged, ref_bytes(&h1));

            set_copy("tags", &h2);
            let moved = repair_meta_pallet_head(
                "tags",
                &RefDamage::Missing,
                &judged,
                &h1,
                &RefPreconditions::NONE,
                None,
            );
            assert!(matches!(moved, Err(RefUpdateError::Moved(_))), "{:?}", moved);
            assert!(
                get_meta_pallet_head("tags").unwrap_err().contains("is lost"),
                "the ref must stay lost"
            );

            set_copy("tags", &h1);
            repair_meta_pallet_head(
                "tags",
                &RefDamage::Missing,
                &judged,
                &h1,
                &RefPreconditions::NONE,
                None,
            )
            .unwrap();
            assert_eq!(head("tags").as_deref(), Some(h1.as_str()));
        }

        /// A birth writes the ref first: a copy that cannot be written fails the write with the
        /// ref born at the new head.
        /// Revert: write the copy first on a birth → the ref is never written → red.
        /// Unix only: the copy is kept from landing by a read-only folder.
        #[cfg(unix)]
        #[test]
        fn a_birth_whose_copy_cannot_be_written_leaves_the_ref_born() {
            for (namespace, name) in both("kv") {
                let (_root, _scope) = scratch(&format!("copy-birth-{:?}", namespace));
                let h1 = stub_parcel("h1");

                let written = {
                    let _blocked = CopyFolderBlocked::at(&copy_path_in(namespace, name));
                    write_in(namespace, name, None, &h1)
                };

                assert!(written.is_err(), "{:?}: the copy's failure is reported", namespace);
                assert_eq!(
                    head_in(namespace, name).as_deref(),
                    Some(h1.as_str()),
                    "{:?}: the ref must stand at the new head",
                    namespace
                );
            }
        }

        /// A birth refused before any rename writes no copy.
        /// Revert: write the birth's copy whatever the ref write returned → a copy stands for a
        /// pallet never born → red.
        #[test]
        fn a_refused_birth_leaves_no_copy() {
            for (namespace, name) in both("kv") {
                let (_root, _scope) = scratch(&format!("copy-refused-birth-{:?}", namespace));
                plant_folder(&get_pallet_ref_path(namespace, name));

                match write_in(namespace, name, None, &stub_parcel("h1")) {
                    Err(RefUpdateError::Failed(why)) => assert!(
                        why.contains("a folder stands where its ref file must go"),
                        "{:?}: {}",
                        namespace,
                        why
                    ),
                    other => {
                        panic!("{:?}: expected the folder refusal, got {:?}", namespace, other)
                    }
                }
                assert_eq!(
                    copy_state_in(namespace, name),
                    MetaCopyState::Absent,
                    "{:?}",
                    namespace
                );
                assert_eq!(get_pallet_head_in(namespace, name), Ok(None), "{:?}", namespace);
            }
        }

        /// `compensating_head_write` moves the ref forward again after a put-back, so its copy is
        /// written first: a copy that cannot be written refuses the write with the ref where the
        /// put-back left it, never moved on ahead of its copy. This pins the order only: on an
        /// unread basis the write is an ordinary verified one, not a compensating write, whose
        /// copy writer is pinned by
        /// `a_compensating_head_write_lands_under_a_taint_only_on_a_basis_that_still_judges_its_head`.
        /// Revert: pass the backward order in `compensating_head_write` → the ref is written and
        /// the copy's failure discarded → red.
        #[test]
        #[cfg(unix)]
        fn the_write_after_a_put_back_takes_the_forward_order() {
            let (_root, _scope) = scratch("copy-compensating-blocked");
            let (h1, h2) = (stub_parcel("h1"), stub_parcel("h2"));
            write_in(PalletNamespace::User, "team/main", None, &h1).unwrap();
            let unread: Result<PutBackBasis<'_>, String> =
                Err("the basis could not be read".to_string());

            let written = {
                let _blocked =
                    CopyFolderBlocked::at(&copy_path_in(PalletNamespace::User, "team/main"));
                compensating_head_write("team/main", &h1, &h2, &unread)
            };

            assert!(written.is_err(), "the copy's failure refuses the write: {:?}", written);
            assert_eq!(
                head_in(PalletNamespace::User, "team/main").as_deref(),
                Some(h1.as_str()),
                "the ref stays where the put-back left it"
            );
            assert_eq!(
                copy_state_in(PalletNamespace::User, "team/main"),
                ref_bytes(&h1),
                "the copy stays beside it"
            );

            // With the folder writable again, the same write lands with its copy.
            assert_eq!(compensating_head_write("team/main", &h1, &h2, &unread), Ok(()));
            assert_eq!(head_in(PalletNamespace::User, "team/main").as_deref(), Some(h2.as_str()));
            assert_eq!(copy_state_in(PalletNamespace::User, "team/main"), ref_bytes(&h2));
        }

        /// Undo's put-back writes the copy only after the ref write returned Ok: a ref write that
        /// landed and returned an error leaves the copy at the head it moved off.
        /// Revert: write the backward write's copy whatever the ref write returned → the copy
        /// follows the ref to H1 → red.
        #[test]
        fn a_put_back_whose_ref_write_failed_leaves_the_copy_at_the_newer_head() {
            for (namespace, name) in both("office") {
                let (_root, _scope) = scratch(&format!("copy-put-back-{:?}", namespace));
                let (h1, h2) = (stub_parcel("h1"), stub_parcel("h2"));
                write_in(namespace, name, None, &h1).unwrap();
                write_in(namespace, name, Some(&h1), &h2).unwrap();
                let _landed = land_next_write_with_an_error();

                let written = put_back_pallet_head_in(namespace, name, &h2, &h1);

                assert!(
                    written.is_err(),
                    "{:?}: the ref write returns the taint's error",
                    namespace
                );
                assert_eq!(
                    head_in(namespace, name).as_deref(),
                    Some(h1.as_str()),
                    "{:?}: the ref write lands",
                    namespace
                );
                assert_eq!(
                    copy_state_in(namespace, name),
                    ref_bytes(&h2),
                    "{:?}: the copy must stay at the newer head",
                    namespace
                );
            }
        }

        /// What stands in a copy's way is judged before anything is written: a folder holding a
        /// file at the copy path, a file where a folder is needed and a link where a folder is
        /// needed are each refused, naming the path, with no ref born and what stood there
        /// unchanged; for a meta ref too. A folder at the copy path holding only folders is
        /// removed, and the birth lands with its copy.
        /// Revert: drop the up-front check → the user rows' births leave the ref born, red. Drop
        /// the empty-folder removal → the empty-chain row is refused, red.
        #[test]
        fn what_stands_in_a_copys_way_is_refused_before_the_ref_is_born() {
            let file_below = |copies: &Path| {
                std::fs::create_dir_all(copies.join("a")).unwrap();
                std::fs::write(copies.join("a/b"), "kept\n").unwrap();
                copies.join("a")
            };
            let file_at = |copies: &Path| {
                std::fs::create_dir_all(copies).unwrap();
                std::fs::write(copies.join("a"), "kept\n").unwrap();
                copies.join("a")
            };
            let meta_file_below = |copies: &Path| {
                std::fs::create_dir_all(copies.join("kv")).unwrap();
                std::fs::write(copies.join("kv/f"), "kept\n").unwrap();
                copies.join("kv")
            };
            type Plant = Box<dyn Fn(&Path) -> PathBuf>;
            // A label, the pallet born, its copy folder's name, what is planted there (returning
            // the path it names), and the refusal's middle.
            let mut rows: Vec<(&str, PalletNamespace, &str, &str, Plant, &str)> = vec![
                (
                    "a file below the copy path",
                    PalletNamespace::User,
                    "a",
                    "pallets-copy",
                    Box::new(file_below),
                    "a folder that holds more than empty folders stands where the copy must go",
                ),
                (
                    "a file where a folder is needed",
                    PalletNamespace::User,
                    "a/b",
                    "pallets-copy",
                    Box::new(file_at),
                    "something other than a folder stands where a folder it needs must be",
                ),
                (
                    "a meta copy path holding a file",
                    PalletNamespace::Meta,
                    "kv",
                    "meta-copy",
                    Box::new(meta_file_below),
                    "a folder that holds more than empty folders stands where the copy must go",
                ),
            ];
            #[cfg(unix)]
            rows.push((
                "a link where a folder is needed",
                PalletNamespace::User,
                "a/b",
                "pallets-copy",
                Box::new(|copies: &Path| {
                    let elsewhere = copies.parent().unwrap().join("elsewhere");
                    std::fs::create_dir_all(&elsewhere).unwrap();
                    std::fs::create_dir_all(copies).unwrap();
                    std::os::unix::fs::symlink(&elsewhere, copies.join("a")).unwrap();
                    copies.join("a")
                }),
                "a link stands where a folder it needs must be",
            ));

            for (label, namespace, name, folder, plant, middle) in rows {
                let (_root, _scope) =
                    scratch(&format!("copy-in-the-way-{}", label.replace(' ', "-")));
                let planted = plant(&forklift_root().join(folder));
                let before = std::fs::symlink_metadata(&planted).unwrap().file_type();
                let wire = PalletRef { namespace, name: name.to_string() }.to_wire();

                let written = write_in(namespace, name, None, &stub_parcel("h1"));

                // A link's target may hold copies, so its step keeps them rather than moving them out.
                let step = match middle.starts_with("a link") {
                    true => "Put a folder where the link stands, moving the link aside (with what it points to copied \
                        into the folder, if it belongs to this warehouse), then run the command again.".to_string(),
                    false => format!("Move it out of the {} folder, and run the command again.", folder),
                };
                assert_eq!(
                    written,
                    Err(RefUpdateError::Failed(format!(
                        "Refusing to write the copy of pallet \"{}\"'s ref: {} (\"{}\"). Nothing was written. {}",
                        wire,
                        middle,
                        std::path::absolute(&planted).unwrap().to_string_lossy(),
                        step
                    ))),
                    "{}",
                    label
                );
                assert_eq!(
                    get_pallet_head_in(namespace, name),
                    Ok(None),
                    "{}: no ref is born",
                    label
                );
                assert_eq!(
                    std::fs::symlink_metadata(&planted).unwrap().file_type(),
                    before,
                    "{}: what stood there is unchanged",
                    label
                );
                assert!(
                    planted.is_dir() || std::fs::read(&planted).unwrap() == b"kept\n",
                    "{}: the file is kept",
                    label
                );
                if planted.join("b").exists() {
                    assert_eq!(
                        std::fs::read(planted.join("b")).unwrap(),
                        b"kept\n",
                        "{}: the file below is kept",
                        label
                    );
                }
            }

            // An empty folder chain at the copy path holds no head: it is removed, and the birth
            // lands with its copy.
            let (_root, _scope) = scratch("copy-in-the-way-empty-chain");
            std::fs::create_dir_all(forklift_root().join("pallets-copy/a/x/y")).unwrap();
            let h1 = stub_parcel("h1");
            assert_eq!(write_in(PalletNamespace::User, "a", None, &h1), Ok(()));
            assert_eq!(head_in(PalletNamespace::User, "a").as_deref(), Some(h1.as_str()));
            assert_eq!(
                copy_state_in(PalletNamespace::User, "a"),
                ref_bytes(&h1),
                "the copy is written where the folders stood"
            );
        }

        /// A standing pallet whose name extends the one born, at any depth, or that the one born
        /// extends, blocks its ref path and its copy path alike. The ref path is judged first, and
        /// its refusal states the fact with no way out, leaving the standing pallet's ref and copy
        /// at its head. A folder at the ref path that holds only litter holds no pallet, and gets
        /// the write's own refusal with its way out. A link there is refused as a damaged ref
        /// before the ref path is judged, with that refusal's way out.
        /// Revert: drop the ref-path judgment, or judge it after the copy path → the copy-side
        /// refusal is returned, and the "pallets-copy" assertion goes red. List only the folder's
        /// direct entries → the t/x/y row gets the way out, red. Refuse a folder holding any file
        /// as standing → the litter row loses its way out, red.
        /// No fetch-ledger assertion: both shapes read as no head, so each write is a birth, which
        /// leaves no head unreached to record.
        #[test]
        fn a_standing_pallet_in_a_births_way_is_refused_at_its_ref_path() {
            // The pallet standing, the one born, the path refused (relative to the warehouse
            // root), and the refusal's middle after the pallet's name.
            let rows = [
                (
                    "t/x",
                    "t",
                    "pallets/t",
                    ": a folder stands where its ref file must go (\"{}\"), and the ref of pallet \"t/x\" stands below it. Nothing was written.",
                ),
                (
                    "t/x/y",
                    "t",
                    "pallets/t",
                    ": a folder stands where its ref file must go (\"{}\"), and the ref of pallet \"t/x/y\" stands below it. Nothing was written.",
                ),
                (
                    "a",
                    "a/b",
                    "pallets/a",
                    ": something other than a folder stands where a folder its ref needs must be (\"{}\"), such as the ref of a pallet whose name this one extends. Nothing was written.",
                ),
            ];

            for (standing, born, refused_at, middle) in rows {
                let (_root, _scope) =
                    scratch(&format!("ref-in-the-way-{}", standing.replace('/', "-")));
                let (h1, h2) = (stub_parcel("h1"), stub_parcel("h2"));
                write_in(PalletNamespace::User, standing, None, &h1).unwrap();
                let at = std::path::absolute(forklift_root().join(refused_at)).unwrap();

                let written = write_in(PalletNamespace::User, born, None, &h2);

                let expected = format!(
                    "Refusing to write the ref of pallet \"{}\"{}",
                    born,
                    middle.replace("{}", &at.to_string_lossy())
                );
                assert_eq!(
                    written,
                    Err(RefUpdateError::Failed(expected)),
                    "{} then {}",
                    standing,
                    born
                );
                let Err(RefUpdateError::Failed(message)) = written else { unreachable!() };
                assert!(
                    !message.contains("pallets-copy"),
                    "{} then {}: the copy path is never named: {}",
                    standing,
                    born,
                    message
                );
                assert!(
                    !message.contains("Move that folder out"),
                    "{} then {}: no way out moves a standing ref: {}",
                    standing,
                    born,
                    message
                );
                assert_eq!(
                    get_pallet_head_in(PalletNamespace::User, born),
                    Ok(None),
                    "{} then {}: no ref is born",
                    standing,
                    born
                );
                assert_eq!(
                    head_in(PalletNamespace::User, standing).as_deref(),
                    Some(h1.as_str()),
                    "{} then {}: the standing ref holds its head",
                    standing,
                    born
                );
                assert_eq!(
                    copy_state_in(PalletNamespace::User, standing),
                    ref_bytes(&h1),
                    "{} then {}: the standing copy holds its head",
                    standing,
                    born
                );
            }

            // Litter alone holds no pallet: the write's own refusal, with its way out.
            let (_root, _scope) = scratch("ref-in-the-way-litter");
            let folder = forklift_root().join("pallets/t");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join(".DS_Store"), "litter").unwrap();
            std::fs::write(folder.join("x.tmp~123-4"), "litter").unwrap();

            let written = write_in(PalletNamespace::User, "t", None, &stub_parcel("h1"));

            assert_eq!(
                written,
                Err(RefUpdateError::Failed(format!(
                    "Refusing to write the ref of pallet \"t\": a folder stands where its ref file must go (\"{}\"). Move that \
                folder out of the pallets folder, and run the command again.",
                    std::path::absolute(&folder).unwrap().to_string_lossy()
                )))
            );

            // A link at the ref path, whatever its target holds, is refused as a damaged ref by the
            // head's read, before the ref path is judged: its way out moves the link, never a
            // standing pallet.
            #[cfg(unix)]
            {
                let (_root, _scope) = scratch("ref-in-the-way-link");
                let elsewhere = forklift_root().join("elsewhere");
                std::fs::create_dir_all(&elsewhere).unwrap();
                std::fs::write(elsewhere.join("x"), format!("{}\n", stub_parcel("h1"))).unwrap();
                let link = forklift_root().join("pallets/t");
                std::fs::create_dir_all(link.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(&elsewhere, &link).unwrap();

                let written = write_in(PalletNamespace::User, "t", None, &stub_parcel("h2"));

                let Err(RefUpdateError::Failed(message)) = written else {
                    panic!("a link at the ref path is refused: {:?}", written)
                };
                assert!(
                    message.contains("ref_damaged")
                        && message.contains("Move aside what stands at the ref's path"),
                    "a link at the ref path gets the damaged ref's way out: {}",
                    message
                );
                assert!(
                    !message.contains("stands below it"),
                    "a link's target names no standing pallet: {}",
                    message
                );
            }
        }

        /// A refused copy path is refused before the fetched-heads ledger is written: a move that
        /// leaves a head unreached in a sparse warehouse records nothing while a folder holding a
        /// file stands at its copy path, and records the head once that folder is moved out.
        /// Revert: judge the copy path after the ledger write → the ledger holds the head while
        /// the write is refused, red.
        #[test]
        fn a_refused_copy_path_records_no_fetched_head() {
            let (_root, _scope) = scratch("copy-in-the-way-ledger");
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Sparse,
            );
            crate::util::scope_utils::set_fetch_scope(&PathScope::from_prefixes(["src"])).unwrap();
            let (h1, h2) = (stub_parcel("h1"), stub_parcel("h2"));
            write_in(PalletNamespace::User, "a", None, &h1).unwrap();
            let copy = copy_path_in(PalletNamespace::User, "a");
            file_utils::remove_file(&copy).unwrap();
            std::fs::create_dir_all(&copy).unwrap();
            std::fs::write(copy.join("f"), "kept\n").unwrap();

            let refused = write_in(PalletNamespace::User, "a", Some(&h1), &h2);

            assert!(
                matches!(&refused, Err(RefUpdateError::Failed(why)) if why.starts_with("Refusing to write the copy")),
                "{:?}",
                refused
            );
            assert_eq!(head_in(PalletNamespace::User, "a").as_deref(), Some(h1.as_str()));
            let ledger = crate::util::fetch_ledger::read_ledger().unwrap();
            assert!(ledger.is_empty(), "a refused write records no fetched head: {:?}", ledger);

            // The same move with the copy path clear records it: the refusal is what kept it out.
            file_utils::remove_file(copy.join("f")).unwrap();
            assert_eq!(write_in(PalletNamespace::User, "a", Some(&h1), &h2), Ok(()));
            let ledger = crate::util::fetch_ledger::read_ledger().unwrap();
            assert!(
                ledger.iter().any(|entry| entry.head == h1 && entry.pallet == "a"),
                "{:?}",
                ledger
            );
        }

        /// The removal of an empty folder chain at a copy path is a write's first effect: under a
        /// standing taint an ordinary write is refused before it, with the chain still standing,
        /// and a compensating write removes it, syncing each folder without the taint's re-check.
        /// Revert: drop the re-check before the removal → the ordinary row's chain is gone, red.
        /// Run the re-check for a compensating write too, or sync with the re-checking sync →
        /// the compensating row is refused, red.
        #[test]
        fn an_empty_chain_at_a_copy_path_is_removed_only_as_a_taint_allows() {
            for compensating in [false, true] {
                let (_root, _scope) = scratch(&format!("copy-empty-chain-taint-{}", compensating));
                let copy = DurablePath::pallet_copy("a");
                std::fs::create_dir_all(copy.as_path().join("x/y")).unwrap();
                let _taint = plant_taint(&["objects/zz/preexisting"]);

                let cleared = clear_copy_path(
                    PalletNamespace::User,
                    "a",
                    &copy,
                    compensating,
                    CopyPathFor::Write,
                );

                match compensating {
                    false => {
                        assert!(
                            matches!(&cleared, Err(RefUpdateError::Failed(why)) if why.contains(taint_utils::GATE_TAINT_MARKER)),
                            "{:?}",
                            cleared
                        );
                        assert!(
                            copy.as_path().join("x/y").is_dir(),
                            "a refused removal leaves the chain standing"
                        );
                    }
                    true => {
                        assert_eq!(cleared, Ok(()), "a compensating write lands under the taint");
                        assert!(
                            std::fs::symlink_metadata(copy.as_path()).is_err(),
                            "the chain is removed"
                        );
                    }
                }
            }
        }

        /// A ref whose state cannot be read has not moved: a stat that fails is a failure, never
        /// a move, since a move is judged again and would meet the same failure. So for the
        /// check a rebuild or removal makes, and for the mend.
        /// Revert: read a failed stat as no file → `Ok(false)` / `Moved`, red.
        #[cfg(unix)]
        #[test]
        fn a_ref_whose_state_cannot_be_read_has_not_moved() {
            use std::os::unix::fs::PermissionsExt;

            // Root reads a file or folder whatever its mode, so the test runs only as another user.
            if unsafe { libc::geteuid() } == 0 {
                return;
            }
            let (_root, _scope) = scratch("meta-ref-stat-fails");
            let h1 = stub_parcel("h1");
            write("tags", None, &h1).unwrap();
            let bytes = format!("{}\n", h1).into_bytes();
            let folder =
                get_pallet_ref_path(PalletNamespace::Meta, "tags").parent().unwrap().to_path_buf();
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o000)).unwrap();
            let stands =
                meta_ref_stands_as("tags", &RefDamage::Unreadable(bytes.clone()), &ref_bytes(&h1));
            let mended = mend_ref_copy(PalletNamespace::Meta, "tags", &bytes, &ref_bytes(&h1));
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                matches!(&stands, Err(RefUpdateError::Failed(message)) if message.contains("Error while reading whether the ref of pallet \"@tags\" stands")),
                "{:?}",
                stands
            );
            assert_eq!(
                mended,
                Err(CopyMendError::Refused(format!(
                    "Could not judge whether the ref of pallet \"@tags\" moved: Error while reading \"{}\": Permission denied (os error 13)",
                    get_pallet_ref_path(PalletNamespace::Meta, "tags").to_string_lossy()
                )))
            );

            // Readable again, the same check holds: the domain was the stat alone.
            assert_eq!(
                meta_ref_stands_as("tags", &RefDamage::Unreadable(bytes.clone()), &ref_bytes(&h1)),
                Ok(true)
            );

            // A meta ref that stands but cannot be read is named by its wire name, never as the
            // user pallet of the same name. Mutation: name it bare → "tags", red.
            let path = get_pallet_ref_path(PalletNamespace::Meta, "tags");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
            let read = get_meta_pallet_head("tags");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(read, Err("Error while reading the ref of pallet \"@tags\": Permission denied (os error 13)".to_string()));
        }

        /// The mend re-reads the ref under the hold, and writes nothing when the ref moved since
        /// it was judged; one judged against what stands mends the copy to the ref.
        /// Revert: drop the re-read → the copy is set to the judged bytes → red.
        #[test]
        fn a_mend_judged_against_a_ref_that_moved_is_refused() {
            let (_root, _scope) = scratch("meta-copy-mend-moved");
            let (h1, h2, h3) = (stub_parcel("h1"), stub_parcel("h2"), stub_parcel("h3"));
            write("tags", None, &h1).unwrap();
            set_copy("tags", &h2);
            std::fs::write(get_pallet_ref_path(PalletNamespace::Meta, "tags"), format!("{}\n", h3))
                .unwrap();

            match mend_ref_copy(
                PalletNamespace::Meta,
                "tags",
                format!("{}\n", h1).as_bytes(),
                &ref_bytes(&h2),
            ) {
                Err(CopyMendError::Moved(moved)) => {
                    assert_eq!(moved.found.as_deref(), Some(h3.as_str()))
                }
                other => panic!("expected the mend refused as moved, got {:?}", other),
            }
            assert_eq!(copy_state("tags"), ref_bytes(&h2), "nothing is written");

            assert_eq!(
                mend_ref_copy(
                    PalletNamespace::Meta,
                    "tags",
                    format!("{}\n", h3).as_bytes(),
                    &ref_bytes(&h2)
                ),
                Ok(CopyMend::Mended)
            );
            assert_eq!(copy_state("tags"), ref_bytes(&h3));
        }

        /// The mend waits for the taint: while any taint record stands, a copy left ahead may name
        /// the head a later loss of the ref needs, so nothing is written.
        /// Revert: drop the taint check, or read it through ref_heal's view (which drops a record
        /// naming the ref) → the copy is set to H1 → red.
        #[test]
        fn a_mend_under_a_standing_taint_writes_nothing() {
            let (_root, _scope) = scratch("meta-copy-mend-taint");
            let (h1, h2) = (stub_parcel("h1"), stub_parcel("h2"));
            write("tags", None, &h1).unwrap();
            set_copy("tags", &h2);
            let _taint = plant_taint(&["meta/tags"]);

            assert_eq!(
                mend_ref_copy(
                    PalletNamespace::Meta,
                    "tags",
                    format!("{}\n", h1).as_bytes(),
                    &ref_bytes(&h2)
                ),
                Ok(CopyMend::AfterTaint)
            );
            assert_eq!(copy_state("tags"), ref_bytes(&h2), "nothing is written");
        }
    }

    /// The closure check at a user-pallet head write: a head whose history is not completely
    /// present at the fetch scope is refused, back to what some ref already reaches.
    mod closure_at_write {
        use super::*;
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::model::blob::Blob;
        use crate::model::tree_item::TreeItem;

        pub(super) fn blob(content: &str) -> String {
            let mut object =
                LooseObjectBuilder::build_blob(&Blob { content: content.as_bytes().to_vec() });
            object.store().unwrap();
            object.hash
        }

        pub(super) fn tree(entries: &[(&str, &str, DirEntryType)]) -> String {
            let mut tree = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
            for (name, hash, item_type) in entries {
                tree.add_child(TreeItem::new(name.to_string(), hash.to_string(), *item_type));
            }
            let mut object = LooseObjectBuilder::build_tree(&tree);
            object.store().unwrap();
            object.hash
        }

        /// A tree with `src/a` and `web/b`, holding `src` and `web` as their contents.
        pub(super) fn two_dirs(src: &str, web: &str) -> String {
            let src = tree(&[("a", &blob(src), DirEntryType::Normal)]);
            let web = tree(&[("b", &blob(web), DirEntryType::Normal)]);
            tree(&[("src", &src, DirEntryType::Tree), ("web", &web, DirEntryType::Tree)])
        }

        pub(super) fn parcel(tree_hash: &str, parents: &[&str]) -> String {
            let mut object = LooseObjectBuilder::build_parcel(&crate::model::parcel::Parcel {
                tree_hash: tree_hash.to_string(),
                parents: parents.iter().map(|parent| parent.to_string()).collect(),
                actions: Vec::new(),
                description: None,
            });
            object.store().unwrap();
            object.hash
        }

        pub(super) fn remove(hash: &str) {
            let (folder, file) = file_utils::get_path_for_object(hash).unwrap();
            file_utils::remove_file(std::path::Path::new(&folder).join(file)).unwrap();
        }

        pub(super) fn write(
            name: &str,
            expected: Option<&str>,
            new: &str,
        ) -> Result<(), RefUpdateError> {
            update_pallet_head(name, expected, new, &RefPreconditions::NONE)
        }

        fn assert_incomplete(
            result: Result<(), RefUpdateError>,
            name: &str,
            expected: Option<&str>,
        ) {
            assert!(matches!(result, Err(RefUpdateError::Incomplete { .. })), "{:?}", result);
            assert_eq!(get_pallet_head(name).unwrap().as_deref(), expected, "nothing was written");
        }

        // Revert: skip the closure check → both writes land over the missing blob; or refuse
        // every new head → the head stays refused once the blob arrives.
        #[test]
        fn a_head_and_an_intermediate_parcel_with_a_missing_blob_are_refused_until_it_arrives() {
            let (_root, _scope) = scratch("closure-full");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();

            let mid = parcel(&two_dirs("a1", "b1"), &[&base]);
            let head = parcel(&two_dirs("a2", "b1"), &[&mid]);
            let missing = blob("b1");
            remove(&missing);

            assert_incomplete(write("main", Some(&base), &head), "main", Some(&base));
            assert_incomplete(write("main", Some(&base), &mid), "main", Some(&base));
            assert_incomplete(write("side", None, &head), "side", None);

            // The fetch completes.
            blob("b1");
            write("main", Some(&base), &head).unwrap();
        }

        // Revert: drop the error's name for the missing object → the message names nothing.
        #[test]
        fn the_refusal_names_the_head_and_the_missing_object() {
            let (_root, _scope) = scratch("closure-message");
            let missing = blob("lost");
            let head = parcel(&tree(&[("f", &missing, DirEntryType::Normal)]), &[]);
            remove(&missing);

            let message = write("main", None, &head).unwrap_err().to_string();
            assert!(message.contains(&head[..12]) && message.contains(&missing), "{}", message);
            assert!(message.contains("Nothing was written"), "{}", message);
        }

        // Revert: check only the head parcel itself → the write lands over a deleted ancestor.
        #[test]
        fn a_head_whose_ancestor_parcel_is_gone_is_refused() {
            let (_root, _scope) = scratch("closure-ancestor");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let mid = parcel(&two_dirs("a1", "b0"), &[&base]);
            let head = parcel(&two_dirs("a2", "b0"), &[&mid]);
            remove(&mid);

            assert_incomplete(write("main", Some(&base), &head), "main", Some(&base));
        }

        // Revert: work out the head the write leaves unreached before the closure check → its
        // ancestry walk meets the gone parcel first and the write fails, not refused as incomplete.
        #[test]
        fn a_sparse_move_off_a_non_ancestor_onto_a_gone_ancestry_is_refused_as_incomplete() {
            let (_root, _scope) = scratch("closure-sparse-unreached");
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Sparse,
            );
            crate::util::scope_utils::set_fetch_scope(&PathScope::from_prefixes(["src"])).unwrap();
            let other = parcel(&two_dirs("x0", "y0"), &[]);
            write("main", None, &other).unwrap();
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            let mid = parcel(&two_dirs("a1", "b0"), &[&base]);
            let head = parcel(&two_dirs("a2", "b0"), &[&mid]);
            remove(&mid);

            assert_incomplete(write("main", Some(&other), &head), "main", Some(&other));
        }

        // Revert: check only the first parent's side → the merge lands over the part-way side.
        #[test]
        fn a_merge_onto_a_part_way_parcel_is_refused() {
            let (_root, _scope) = scratch("closure-merge");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();

            // A lower that stopped part-way: the parcel arrived, a blob of its tree did not.
            let lowered = parcel(&two_dirs("a0", "b-lowered"), &[&base]);
            remove(&blob("b-lowered"));
            let merge = parcel(&two_dirs("a-merged", "b0"), &[&base, &lowered]);

            assert_incomplete(write("main", Some(&base), &merge), "main", Some(&base));
        }

        // Revert: refuse a head no ref reaches → a complete stray parcel is refused.
        #[test]
        fn a_complete_parcel_no_ref_reaches_is_accepted() {
            let (_root, _scope) = scratch("closure-stray");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            let head = parcel(&two_dirs("a1", "b1"), &[&base]);

            write("feature", None, &head).unwrap();
            assert_eq!(get_pallet_head("feature").unwrap(), Some(head));
        }

        // Revert: bound the walk by the written ref's own head only → the walk enters `other`'s
        // head, whose damage is not this write's, and refuses.
        #[test]
        fn the_walk_stops_at_every_ref_head() {
            let (_root, _scope) = scratch("closure-bounds");
            let theirs = parcel(&two_dirs("a0", "b-theirs"), &[]);
            write("other", None, &theirs).unwrap();
            let first = parcel(&two_dirs("a0", "b0"), &[&theirs]);
            let head = parcel(&two_dirs("a1", "b0"), &[&first]);
            remove(&blob("b-theirs"));
            remove(&blob("b0"));

            // `first` is walked and refused; once it is whole, `theirs` bounds the walk.
            assert_incomplete(write("feature", None, &head), "feature", None);
            blob("b0");
            write("feature", None, &head).unwrap();
        }

        // Revert: drop the base-tree prune → `web`, carried unchanged from the current head, is
        // walked and its damaged blob refuses a write that changed only `src`.
        #[test]
        fn a_subtree_the_current_head_carries_is_not_walked_again() {
            let (_root, _scope) = scratch("closure-prune");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let head = parcel(&two_dirs("a1", "b0"), &[&base]);
            remove(&blob("b0"));

            write("main", Some(&base), &head).unwrap();
        }

        // Revert: verify at the full scope in a sparse warehouse → an out-of-scope blob that was
        // never fetched refuses the write; or skip the scoped walk → the in-scope one does not.
        #[test]
        fn a_sparse_warehouse_checks_only_what_its_scope_holds() {
            let (_root, _scope) = scratch("closure-sparse");
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Sparse,
            );
            crate::util::scope_utils::set_fetch_scope(&PathScope::from_prefixes(["src"])).unwrap();
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();

            let sealed = parcel(&two_dirs("a1", "b-sealed"), &[&base]);
            let part_way = parcel(&two_dirs("a-lost", "b-sealed"), &[&sealed]);
            remove(&blob("b-sealed"));
            write("main", Some(&base), &sealed).unwrap();

            remove(&blob("a-lost"));
            assert_incomplete(write("main", Some(&sealed), &part_way), "main", Some(&sealed));
        }

        // Revert: pass no bases to the in-scope walk below a spine tree → `src`, carried unchanged
        // from the current head, is walked and its damaged blob refuses a write that changed only
        // `web`, which is out of scope.
        #[test]
        fn a_sparse_warehouse_keeps_the_base_tree_prune() {
            let (_root, _scope) = scratch("closure-sparse-prune");
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Sparse,
            );
            crate::util::scope_utils::set_fetch_scope(&PathScope::from_prefixes(["src"])).unwrap();
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let head = parcel(&two_dirs("a0", "b1"), &[&base]);
            remove(&blob("a0"));

            write("main", Some(&base), &head).unwrap();
        }

        // Revert: walk the tree recursively → the write overflows the small stack below and aborts.
        #[test]
        fn a_deeply_nested_tree_is_checked_without_overflowing_the_stack() {
            let (root, _scope) = scratch("closure-deep");
            let mut current = tree(&[("f", &blob("leaf"), DirEntryType::Normal)]);

            // Written without the store's durability steps, which would dominate the test.
            for _ in 0..2_000 {
                let mut level = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
                level.add_child(TreeItem::new("d".to_string(), current, DirEntryType::Tree));
                let mut object = LooseObjectBuilder::build_tree(&level);
                let (folder, file) = file_utils::get_path_for_object(&object.hash).unwrap();
                std::fs::create_dir_all(&folder).unwrap();
                std::fs::write(
                    std::path::Path::new(&folder).join(file),
                    object.compress().unwrap(),
                )
                .unwrap();
                current = object.hash;
            }
            let head = parcel(&current, &[]);

            let written = std::thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || {
                    let _scope = StorageRootScope::enter(&root);
                    write("main", None, &head)
                })
                .unwrap()
                .join()
                .expect("the write thread must not panic");
            written.unwrap();
        }

        // Revert: never re-read the scope inside the hold → the write lands over `web`, which
        // the widened scope holds and this warehouse lacks.
        #[test]
        fn a_scope_widened_between_the_check_and_the_hold_is_checked_again() {
            let (_root, _scope) = scratch("closure-widened");
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Sparse,
            );
            crate::util::scope_utils::set_fetch_scope(&PathScope::from_prefixes(["src"])).unwrap();
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let head = parcel(&two_dirs("a1", "b-sealed"), &[&base]);
            remove(&blob("b-sealed"));

            BEFORE_HOLD.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(|| {
                    crate::util::warehouse_utils::mark_for_test(
                        crate::util::warehouse_utils::WarehouseMode::Sparse,
                    );
                    crate::util::scope_utils::set_fetch_scope(&PathScope::from_prefixes([
                        "src", "web",
                    ]))
                    .unwrap();
                }))
            });

            assert_incomplete(write("main", Some(&base), &head), "main", Some(&base));
        }

        /// Record `hash` as held by hash alone.
        fn record(hash: &str) {
            crate::util::sealed_utils::append(&[(crate::util::sealed_utils::SealOp::Record, hash)])
                .unwrap();
        }

        // Revert: pass no record to the closure check → the write is refused over the recorded
        // absence.
        #[test]
        fn a_head_whose_root_tree_is_recorded_and_absent_is_accepted() {
            let (_root, _scope) = scratch("closure-recorded");
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Cache,
            );
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let root_tree = two_dirs("a1", "b1");
            let head = parcel(&root_tree, &[&base]);
            record(&root_tree);
            remove(&root_tree);

            write("main", Some(&base), &head).unwrap();
            assert_eq!(get_pallet_head("main").unwrap().as_deref(), Some(head.as_str()));
        }

        // Revert: tolerate a recorded absence whatever the mode → the write lands in a full
        // warehouse over a root it lacks.
        #[test]
        fn a_full_warehouse_tolerates_no_recorded_absence() {
            let (_root, _scope) = scratch("closure-recorded-full");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let root_tree = two_dirs("a1", "b1");
            let head = parcel(&root_tree, &[&base]);
            // A full warehouse records no origin, so nothing appends an entry to it; the fixture
            // writes one anyway, so the gate itself is what refuses.
            crate::util::origin_utils::write_for_tests("http://origin.test");
            record(&root_tree);
            remove(&root_tree);

            assert_incomplete(write("main", Some(&base), &head), "main", Some(&base));

            // The same absence in a cache moves the ref.
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Cache,
            );
            write("main", Some(&base), &head).unwrap();
        }

        // Revert: read no applied set in a full warehouse → the write is refused over the blob
        // the applied redaction removed; tolerate any absence once something is applied → the
        // second write lands over a blob nothing redacted.
        #[test]
        fn a_full_warehouse_tolerates_the_absence_of_an_applied_redaction_alone() {
            let (_root, _scope) = scratch("closure-applied-full");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let head = parcel(&two_dirs("a1", "b-redacted"), &[&base]);
            crate::util::applied_redactions::apply_for_test(&[&blob("b-redacted")]);
            remove(&blob("b-redacted"));

            write("main", Some(&base), &head).unwrap();
            assert_eq!(get_pallet_head("main").unwrap().as_deref(), Some(head.as_str()));

            let next = parcel(&two_dirs("a2", "b-lost"), &[&head]);
            remove(&blob("b-lost"));
            assert_incomplete(write("main", Some(&head), &next), "main", Some(&head));
        }

        // Revert: hold an applied hash wherever the walk meets it → the write lands over the
        // absent subtree a redaction can never have taken away.
        #[test]
        fn an_applied_hash_absent_as_a_tree_is_refused() {
            let (_root, _scope) = scratch("closure-applied-tree");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let web = tree(&[("b", &blob("b1"), DirEntryType::Normal)]);
            let src = tree(&[("a", &blob("a1"), DirEntryType::Normal)]);
            let head = parcel(
                &tree(&[("src", &src, DirEntryType::Tree), ("web", &web, DirEntryType::Tree)]),
                &[&base],
            );
            crate::util::applied_redactions::apply_for_test(&[&web]);
            remove(&web);

            assert_incomplete(write("main", Some(&base), &head), "main", Some(&base));
        }

        // Revert: tolerate any absence once a record exists → the write lands over a root no
        // entry names.
        #[test]
        fn a_head_whose_root_tree_is_absent_and_unrecorded_is_refused() {
            let (_root, _scope) = scratch("closure-unrecorded");
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Cache,
            );
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let root_tree = two_dirs("a1", "b1");
            let head = parcel(&root_tree, &[&base]);
            // A record that names something else: the gate reads it and still refuses.
            record(&blob("elsewhere"));
            remove(&root_tree);

            assert_incomplete(write("main", Some(&base), &head), "main", Some(&base));
        }

        // Revert: let a recorded hash seal its closure whether or not it is present → the write
        // lands over the missing blob under the present recorded tree.
        #[test]
        fn a_present_recorded_tree_with_a_missing_child_is_refused() {
            let (_root, _scope) = scratch("closure-present-recorded");
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Cache,
            );
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let root_tree = two_dirs("a1", "b1");
            let head = parcel(&root_tree, &[&base]);
            record(&root_tree);
            remove(&blob("b1"));

            assert_incomplete(write("main", Some(&base), &head), "main", Some(&base));
        }

        // Revert: never re-read the record inside the hold → the write lands over a root tree
        // the record stopped naming.
        #[test]
        fn a_record_entry_removed_between_the_check_and_the_hold_is_checked_again() {
            let (_root, _scope) = scratch("closure-record-moved");
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Cache,
            );
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let root_tree = two_dirs("a1", "b1");
            let head = parcel(&root_tree, &[&base]);
            record(&root_tree);
            remove(&root_tree);

            let removed = root_tree.clone();
            BEFORE_HOLD.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    crate::util::sealed_utils::append(&[(
                        crate::util::sealed_utils::SealOp::Remove,
                        removed.as_str(),
                    )])
                    .unwrap();
                }))
            });

            assert_incomplete(write("main", Some(&base), &head), "main", Some(&base));
        }

        // Revert: read the record before the strict check → the complete head is refused over a
        // record it never needed; or degrade an unreadable record to empty → the incomplete head
        // is refused as `Incomplete`, hiding that the record could not be read.
        #[test]
        fn an_unreadable_record_blocks_only_a_head_that_needs_it() {
            let (_root, _scope) = scratch("closure-record-unreadable");
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Cache,
            );
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            std::fs::write(crate::util::sealed_utils::sealed_path(), b"not a record").unwrap();

            let complete = parcel(&two_dirs("a1", "b1"), &[&base]);
            write("main", Some(&base), &complete).unwrap();

            let root_tree = two_dirs("a2", "b2");
            let head = parcel(&root_tree, &[&complete]);
            remove(&root_tree);

            let result = write("main", Some(&complete), &head);
            assert!(
                matches!(&result, Err(RefUpdateError::Failed(message)) if message.contains("cannot be read")),
                "{:?}",
                result
            );
            assert_eq!(get_pallet_head("main").unwrap().as_deref(), Some(complete.as_str()));
        }

        // Revert: re-verify a head the caller verified → the write refuses although it was told
        // `head` was verified; or skip on any token → a token for another head or scope skips.
        #[test]
        fn a_verification_token_skips_the_check_only_for_its_own_head_and_scope() {
            let (_root, _scope) = scratch("closure-token");
            let missing = blob("lost");
            let head = parcel(&tree(&[("f", &missing, DirEntryType::Normal)]), &[]);
            let other = stub_parcel("other");
            remove(&missing);
            let full = PathScope::full();

            let wrong_head = VerifiedClosure::new(&other, full.clone(), None);
            assert_incomplete(
                update_pallet_head_verified(
                    PalletNamespace::User,
                    "main",
                    None,
                    &head,
                    &RefPreconditions::NONE,
                    &wrong_head,
                    None,
                ),
                "main",
                None,
            );

            let wrong_scope = VerifiedClosure::new(&head, PathScope::from_prefixes(["src"]), None);
            assert_incomplete(
                update_pallet_head_verified(
                    PalletNamespace::User,
                    "main",
                    None,
                    &head,
                    &RefPreconditions::NONE,
                    &wrong_scope,
                    None,
                ),
                "main",
                None,
            );

            // The token stands for a verification its caller made: the write takes its word.
            let token = VerifiedClosure::new(&head, full, None);
            update_pallet_head_verified(
                PalletNamespace::User,
                "main",
                None,
                &head,
                &RefPreconditions::NONE,
                &token,
                None,
            )
            .unwrap();
        }

        // Revert: verify meta-pallet writes too → the office write walks a parcel it never needed.
        #[test]
        fn a_meta_pallet_write_is_not_checked_here() {
            let (_root, _scope) = scratch("closure-meta");
            update_meta_pallet_head(OFFICE, None, &"e".repeat(64), &RefPreconditions::NONE)
                .unwrap();
        }

        // Revert: verify the server's write strictly again → a head whose history names content a
        // redaction applied here took away is refused as incomplete.
        #[test]
        fn a_server_write_tolerates_only_an_absence_an_applied_redaction_names() {
            let (_root, _scope) = scratch("closure-applied");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let leaked = parcel(&two_dirs("secret", "b0"), &[&base]);
            let head = parcel(&two_dirs("a1", "b0"), &[&leaked]);
            let secret = blob("secret");
            remove(&secret);

            let refused =
                crate::util::audit_utils::verify_parcel_closure_for_write(&head, Some(&base));
            assert!(refused.is_err(), "an absence nothing names is damage");

            crate::util::applied_redactions::apply_for_test(&[&secret]);
            let token =
                crate::util::audit_utils::verify_parcel_closure_for_write(&head, Some(&base))
                    .unwrap();
            update_pallet_head_verified(
                PalletNamespace::User,
                "main",
                Some(&base),
                &head,
                &RefPreconditions::NONE,
                &token,
                None,
            )
            .unwrap();
            assert_eq!(get_pallet_head("main").unwrap().as_deref(), Some(head.as_str()));

            // Anything else absent is still refused.
            let damaged = parcel(&two_dirs("a2", "b0"), &[&head]);
            let lost = blob("a2");
            remove(&lost);
            assert!(
                crate::util::audit_utils::verify_parcel_closure_for_write(&damaged, Some(&head))
                    .is_err()
            );

            // Nor does a server lean on the unavailable record: a served root lacks nothing it
            // lists. Revert: read `read_removed` at the push gate → accepted.
            crate::util::unavailable::record([(lost.clone(), "DMCA notice 6".to_string())])
                .unwrap();
            assert!(
                crate::util::audit_utils::verify_parcel_closure_for_write(&damaged, Some(&head))
                    .is_err(),
                "a push gate never tolerates unavailable content"
            );
        }

        /// The closure check a remote's ref update runs over its own store, with `removed` as the
        /// redactions it applied and the content it withholds.
        fn remote_closure(
            head: &str,
            base: Option<&str>,
            removed: (
                crate::util::applied_redactions::AppliedSet,
                crate::util::withholding::WithheldSet,
            ),
        ) -> Result<(), crate::util::audit_utils::ClosureRefusal> {
            crate::util::audit_utils::verify_parcel_closure_with(
                head,
                base,
                &|hash| {
                    file_utils::does_object_exist(hash)
                        .map(crate::util::audit_utils::ObjectProbe::presence)
                },
                &|_| Ok(Default::default()),
                &|hash| crate::util::object_utils::recipe_chunk_hashes(hash),
                &|hash| crate::util::object_utils::load_tree(hash),
                &|| {
                    Ok(crate::util::sealed_utils::Tolerated::removed_only(
                        removed.0.clone(),
                        removed.1.clone(),
                    ))
                },
                &|hash| crate::util::object_utils::load_parcel(hash),
            )
        }

        /// The path and hash a closure check refused as withheld content it cannot judge.
        fn uncomparable(
            result: Result<(), crate::util::audit_utils::ClosureRefusal>,
        ) -> (String, String) {
            match result {
                Err(crate::util::audit_utils::ClosureRefusal::Uncomparable(refused)) => {
                    (refused.path, refused.hash)
                }
                other => panic!("not refused as uncomparable: {:?}", other),
            }
        }

        /// Withheld content the host holds no digest for, absent from its store: the state a
        /// takedown recorded before the host held the file leaves until a lift sends the recipe.
        fn withheld_undigested(content: &str) -> String {
            let hash = blob(content);
            remove(&hash);
            crate::util::withholding::withhold(&hash, "court order 11").unwrap();
            hash
        }

        // Revert: tolerate absent withheld content as before, whatever its entry and digest → the
        // chunked entry lands. Refuse it whatever its digest → the head lands no more once the
        // digest is recorded. Drop the expected head's exemption → the move is refused. Judge every
        // entry as chunked → the plain entry is refused.
        #[test]
        fn a_remote_closure_refuses_withheld_content_newly_named_chunked_without_a_digest() {
            let (_root, _scope) = scratch("closure-withheld-undigested");
            let notes = blob("notes");
            let base = parcel(&tree(&[("notes", &notes, DirEntryType::Normal)]), &[]);
            let film = withheld_undigested("film");
            let removed =
                || (Default::default(), crate::util::withholding::read_withheld().unwrap());

            // A plain entry is tolerated as before.
            let plain = parcel(
                &tree(&[
                    ("notes", &notes, DirEntryType::Normal),
                    ("film.mkv", &film, DirEntryType::Normal),
                ]),
                &[&base],
            );
            remote_closure(&plain, Some(&base), removed())
                .expect("withheld content at a plain entry is tolerated");

            // At a chunked entry it is refused, as an update and as a creation.
            let media = tree(&[("film.mkv", &film, DirEntryType::NormalChunked)]);
            let chunked = parcel(
                &tree(&[
                    ("notes", &notes, DirEntryType::Normal),
                    ("media", &media, DirEntryType::Tree),
                ]),
                &[&base],
            );
            assert_eq!(
                uncomparable(remote_closure(&chunked, Some(&base), removed())),
                ("media/film.mkv".to_string(), film.clone())
            );
            assert_eq!(
                uncomparable(remote_closure(&chunked, None, removed())),
                ("media/film.mkv".to_string(), film.clone())
            );

            // Also when only an earlier parcel of the new segment names it.
            let later = parcel(&tree(&[("notes", &notes, DirEntryType::Normal)]), &[&chunked]);
            assert_eq!(
                uncomparable(remote_closure(&later, Some(&base), removed())),
                ("media/film.mkv".to_string(), film.clone())
            );

            // A head whose expected head already names it chunked, here at another path, lands.
            let moved = parcel(
                &tree(&[
                    ("notes", &notes, DirEntryType::Normal),
                    ("film.mkv", &film, DirEntryType::NormalChunked),
                ]),
                &[&chunked],
            );
            remote_closure(&moved, Some(&chunked), removed())
                .expect("the expected head names it chunked");

            // Once the digest is recorded, the host can judge the file, and the head lands.
            assert!(crate::util::withholding::record_digest(&film, &"a".repeat(64)).unwrap());
            remote_closure(&chunked, Some(&base), removed())
                .expect("a recorded digest is tolerated");
            remote_closure(&later, None, removed())
                .expect("a recorded digest is tolerated in a creation too");
        }

        // Revert: key the file prune by hash alone → the entry turned chunked is pruned against the
        // plain one, and lands.
        #[test]
        fn a_remote_closure_judges_withheld_content_by_hash_and_entry_type() {
            let (_root, _scope) = scratch("closure-withheld-type");
            let notes = blob("notes");
            let base = parcel(&tree(&[("notes", &notes, DirEntryType::Normal)]), &[]);
            let film = withheld_undigested("film");
            let removed =
                || (Default::default(), crate::util::withholding::read_withheld().unwrap());

            let plain = parcel(&tree(&[("film.mkv", &film, DirEntryType::Normal)]), &[&base]);
            remote_closure(&plain, Some(&base), removed()).expect("a plain entry is tolerated");

            // The same path and hash, its entry turned chunked.
            let flipped =
                parcel(&tree(&[("film.mkv", &film, DirEntryType::NormalChunked)]), &[&plain]);
            assert_eq!(
                uncomparable(remote_closure(&flipped, Some(&plain), removed())),
                ("film.mkv".to_string(), film.clone())
            );

            // One hash, plain at one path and chunked at another.
            let both = parcel(
                &tree(&[
                    ("a", &film, DirEntryType::Normal),
                    ("b", &film, DirEntryType::ExecutableChunked),
                ]),
                &[&base],
            );
            assert_eq!(
                uncomparable(remote_closure(&both, Some(&base), removed())),
                ("b".to_string(), film)
            );
        }

        // Revert: pass `WithheldSet::default()` to the tolerance again → the head naming the
        // withheld blob is refused. Revert: tolerate withheld content wherever it is met → the
        // absent root tree is accepted. Revert: drop the `withheld_beyond_files` mapping → the
        // refusal over the root tree does not say the host withholds it. Revert: classify every
        // refusal as incomplete → the withheld tree's refusal reads as one an upload could fix.
        #[test]
        fn a_remote_closure_tolerates_withheld_content_only_as_a_file() {
            let (_root, _scope) = scratch("closure-withheld-remote");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            let head = parcel(&two_dirs("a1", "withheld"), &[&base]);
            let withheld = blob("withheld");
            remove(&withheld);
            let none = || (Default::default(), Default::default());

            use crate::util::audit_utils::ClosureRefusal;

            let damage = remote_closure(&head, Some(&base), none())
                .expect_err("an absence nothing names is damage");
            assert!(matches!(damage, ClosureRefusal::Incomplete(_)), "{:?}", damage);

            crate::util::withholding::withhold(&withheld, "court order 9").unwrap();
            let removed =
                || (Default::default(), crate::util::withholding::read_withheld().unwrap());
            remote_closure(&head, Some(&base), removed())
                .expect("withheld file content is tolerated");

            let root_tree = two_dirs("a2", "b2");
            let next = parcel(&root_tree, &[&head]);
            remove(&root_tree);
            crate::util::withholding::withhold(&root_tree, "court order 10").unwrap();
            let refused = remote_closure(&next, Some(&head), removed())
                .expect_err("a withheld tree is damage");
            assert!(
                matches!(refused, ClosureRefusal::Withheld(_)),
                "no upload fixes it: {:?}",
                refused
            );
            assert!(
                refused.message().contains(&format!("This server's host withholds {}", root_tree)),
                "{:?}",
                refused
            );

            // With the withholding recorded, an absence it does not name is still incomplete.
            let lost = two_dirs("a3", "b2");
            let after = parcel(&lost, &[&head]);
            remove(&blob("a3"));
            let incomplete =
                remote_closure(&after, Some(&head), removed()).expect_err("a lost blob is damage");
            assert!(matches!(incomplete, ClosureRefusal::Incomplete(_)), "{:?}", incomplete);
        }

        // Revert: stop comparing the token's bound → a walk cut at a parcel no ref reaches skips the
        // root `head` reuses from it, so the write takes that token and lands over a lost blob.
        #[test]
        fn a_token_walked_to_another_bound_does_not_let_a_write_skip_the_walk() {
            let (_root, _scope) = scratch("closure-bound");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let shared_root = two_dirs("a1", "b1");
            let elsewhere = parcel(&shared_root, &[]);
            let head = parcel(&shared_root, &[&base]);
            remove(&blob("a1"));

            let token =
                crate::util::audit_utils::verify_parcel_closure_for_write(&head, Some(&elsewhere))
                    .expect("the bound carries the root, so the walk skips it");
            let refused = update_pallet_head_verified(
                PalletNamespace::User,
                "main",
                Some(&base),
                &head,
                &RefPreconditions::NONE,
                &token,
                None,
            );
            assert!(matches!(&refused, Err(RefUpdateError::Incomplete { .. })), "{:?}", refused);
            assert_eq!(
                get_pallet_head("main").unwrap().as_deref(),
                Some(base.as_str()),
                "nothing was written"
            );
        }

        // Revert: refuse a `.forklift` entry on a ref write again → a push of such a head is refused
        // there rather than at the commands that materialize it.
        #[test]
        fn a_user_head_holding_the_metadata_folder_is_written() {
            let (_root, _scope) = scratch("closure-metadata-root");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let metadata = tree(&[("state", &blob("m"), DirEntryType::Normal)]);
            let root =
                tree(&[(crate::globals::FOLDER_NAME_FORKLIFT_ROOT, &metadata, DirEntryType::Tree)]);
            let head = parcel(&root, &[&base]);

            write("main", Some(&base), &head).unwrap();
            assert_eq!(get_pallet_head("main").unwrap(), Some(head));
        }
    }

    /// The redaction check at a head write: no new head may name a redacted hash.
    mod redaction_at_write {
        use super::closure_at_write::{blob, parcel, remove, tree, two_dirs, write};
        use super::*;
        use crate::enums::dir_entry_type::DirEntryType;
        use crate::util::redaction_utils::{Redaction, record_redaction};

        /// The meta pallet these tests write. Only a meta pallet's name has a meta ref
        /// constructor; a debug build refuses any other.
        const META: &str = crate::util::kv_utils::KV_PALLET_NAME;

        /// Record an unsigned redaction of `hash`.
        fn redact(hash: &str) {
            let redaction = Redaction {
                hash: hash.to_string(),
                reason: "leaked".to_string(),
                redacted_at: 0,
                chunks: None,
            };
            let operator = crate::model::operator::Operator { identifier: "test".to_string() };
            record_redaction(&redaction, &crate::util::meta_tree::MetaWriter::Unsigned, &operator)
                .unwrap();
        }

        fn assert_redacted(result: Result<(), RefUpdateError>, path: &str, hash: &str) {
            match result {
                Err(RefUpdateError::Redacted { path: named, hash: found, .. }) => {
                    assert_eq!((named.as_str(), found.as_str()), (path, hash));
                }
                other => panic!("expected a redacted refusal, got {:?}", other),
            }
        }

        /// A meta rebuild judged against the head heal chose for a damaged `@redactions` is checked
        /// against that head, not the ref, and is refused as moved, not checked again, once that
        /// ref's copy or the ref itself changed before the hold, a refusal included; with both as
        /// judged, it lands. Revert: have the hold read the `@redactions` head for a judged check
        /// too → the damaged ref fails it, red; judge the copy alone → the ref set by hand is
        /// written past, red; report a judged refusal without the re-read → redacted, not moved, red.
        #[test]
        fn a_rebuild_judged_against_a_chosen_redactions_head_is_refused_once_that_ref_moves() {
            use crate::util::redaction_utils::{JudgedRedactions, REDACTIONS_PALLET_NAME};

            let (_root, _scope) = scratch("redacted-judged");
            redact(&blob("unrelated"));
            let chosen = get_meta_pallet_head(REDACTIONS_PALLET_NAME).unwrap().unwrap();
            let copy = read_meta_copy_state(REDACTIONS_PALLET_NAME).unwrap();
            let damaged = b"not a head\n".to_vec();
            std::fs::write(
                get_pallet_ref_path(PalletNamespace::Meta, REDACTIONS_PALLET_NAME),
                &damaged,
            )
            .unwrap();
            let judged = JudgedRedactions {
                head: chosen.clone(),
                damage: RefDamage::Unreadable(damaged.clone()),
                copy: copy.clone(),
            };

            let h1 = super::stub_parcel("h1");
            let tags = read_meta_copy_state("tags").unwrap();
            let copy_path = get_meta_copy_path(REDACTIONS_PALLET_NAME);

            let moved_path = copy_path.clone();
            BEFORE_HOLD.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    std::fs::write(&moved_path, format!("{}\n", super::stub_parcel("other")))
                        .unwrap();
                }))
            });

            match repair_meta_pallet_head(
                "tags",
                &RefDamage::Missing,
                &tags,
                &h1,
                &RefPreconditions::NONE,
                Some(&judged),
            ) {
                Err(RefUpdateError::Moved(moved)) => {
                    assert_eq!(moved.reference, PalletRef::meta(REDACTIONS_PALLET_NAME))
                }
                other => panic!("expected @redactions moved, got {:?}", other),
            }
            assert_eq!(get_meta_pallet_head("tags").unwrap(), None, "nothing was written");

            let MetaCopyState::Bytes(bytes) = &copy else { panic!("the redaction wrote a copy") };
            std::fs::write(&copy_path, bytes).unwrap();

            // The ref set by hand to another head before the hold, its copy as judged.
            let ref_path = get_pallet_ref_path(PalletNamespace::Meta, REDACTIONS_PALLET_NAME);
            let moved_ref = ref_path.clone();
            BEFORE_HOLD.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    std::fs::write(&moved_ref, format!("{}\n", super::stub_parcel("other")))
                        .unwrap();
                }))
            });
            match repair_meta_pallet_head(
                "tags",
                &RefDamage::Missing,
                &tags,
                &h1,
                &RefPreconditions::NONE,
                Some(&judged),
            ) {
                Err(RefUpdateError::Moved(moved)) => {
                    assert_eq!(moved.reference, PalletRef::meta(REDACTIONS_PALLET_NAME))
                }
                other => panic!("expected @redactions moved by its ref, got {:?}", other),
            }
            assert_eq!(get_meta_pallet_head("tags").unwrap(), None, "nothing was written");

            std::fs::write(&ref_path, &damaged).unwrap();

            // A head naming the redacted blob, judged against the chosen head, while the copy
            // moves before the hold: the move is the answer, not the redaction.
            let named = parcel(&tree(&[("a", &blob("unrelated"), DirEntryType::Normal)]), &[]);
            let moved_copy = copy_path.clone();
            BEFORE_HOLD.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    std::fs::write(&moved_copy, format!("{}\n", super::stub_parcel("other")))
                        .unwrap();
                }))
            });
            match repair_meta_pallet_head(
                "tags",
                &RefDamage::Missing,
                &tags,
                &named,
                &RefPreconditions::NONE,
                Some(&judged),
            ) {
                Err(RefUpdateError::Moved(moved)) => {
                    assert_eq!(moved.reference, PalletRef::meta(REDACTIONS_PALLET_NAME))
                }
                other => panic!("expected @redactions moved over the redaction, got {:?}", other),
            }
            std::fs::write(&copy_path, bytes).unwrap();
            assert_redacted(
                repair_meta_pallet_head(
                    "tags",
                    &RefDamage::Missing,
                    &tags,
                    &named,
                    &RefPreconditions::NONE,
                    Some(&judged),
                ),
                "a",
                &blob("unrelated"),
            );

            repair_meta_pallet_head(
                "tags",
                &RefDamage::Missing,
                &tags,
                &h1,
                &RefPreconditions::NONE,
                Some(&judged),
            )
            .unwrap();
            assert_eq!(get_meta_pallet_head("tags").unwrap().as_deref(), Some(h1.as_str()));
        }

        // Revert: skip the check → the head naming the redacted blob lands; or refuse every head
        // once anything is redacted → the head without it is refused too.
        #[test]
        fn a_user_head_naming_a_redacted_blob_is_refused_and_one_without_it_lands() {
            let (_root, _scope) = scratch("redacted-user");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let secret = blob("secret");
            redact(&secret);

            let head = parcel(&two_dirs("a1", "secret"), &[&base]);
            assert_redacted(write("main", Some(&base), &head), "web/b", &secret);
            assert_eq!(
                get_pallet_head("main").unwrap().as_deref(),
                Some(base.as_str()),
                "nothing was written"
            );

            // The same content under another name is the same hash.
            let renamed = parcel(&tree(&[("copy.env", &secret, DirEntryType::Normal)]), &[&base]);
            assert_redacted(write("main", Some(&base), &renamed), "copy.env", &secret);

            let clean = parcel(&two_dirs("a1", "b1"), &[&base]);
            write("main", Some(&base), &clean).unwrap();
            assert_eq!(get_pallet_head("main").unwrap(), Some(clean));
        }

        // Revert: never re-read the @redactions head inside the hold (in the loop and in the
        // locked write both) → the write lands over a redaction recorded after its walk.
        #[test]
        fn a_redaction_recorded_between_the_check_and_the_hold_is_checked_again() {
            let (_root, _scope) = scratch("redacted-meanwhile");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            redact(&blob("unrelated"));
            let secret = blob("secret");
            let head = parcel(&two_dirs("a1", "secret"), &[&base]);

            BEFORE_HOLD.with(|slot| *slot.borrow_mut() = Some(Box::new(move || redact(&secret))));

            assert_redacted(write("main", Some(&base), &head), "web/b", &blob("secret"));
            assert_eq!(
                get_pallet_head("main").unwrap().as_deref(),
                Some(base.as_str()),
                "nothing was written"
            );
        }

        // Revert: report the check's refusal before the ref's compare → a write another writer
        // already landed reads as refused, not as landed.
        #[test]
        fn a_ref_already_moved_reports_the_move_before_the_redaction() {
            let (_root, _scope) = scratch("redacted-moved");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let secret = blob("secret");
            let head = parcel(&two_dirs("a1", "secret"), &[&base]);
            write("main", Some(&base), &head).unwrap();
            redact(&secret);

            match write("main", Some(&base), &head) {
                Err(RefUpdateError::Moved(moved)) => {
                    assert_eq!(moved.found.as_deref(), Some(head.as_str()))
                }
                other => panic!("expected the move, got {:?}", other),
            }
        }

        // Revert: keep the redaction check when the scope moves inside the hold → the subtree
        // the first walk skipped as absent lands unchecked once the scope holds it.
        #[test]
        fn a_scope_widened_before_the_hold_walks_the_redactions_again() {
            let (_root, _scope) = scratch("redacted-widened");
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Sparse,
            );
            crate::util::scope_utils::set_fetch_scope(&PathScope::from_prefixes(["src"])).unwrap();
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let secret = blob("secret");
            redact(&secret);

            let web = tree(&[("b", &secret, DirEntryType::Normal)]);
            let src = tree(&[("a", &blob("a1"), DirEntryType::Normal)]);
            let head = parcel(
                &tree(&[("src", &src, DirEntryType::Tree), ("web", &web, DirEntryType::Tree)]),
                &[&base],
            );
            remove(&web);

            BEFORE_HOLD.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(|| {
                    tree(&[("b", &blob("secret"), DirEntryType::Normal)]);
                    crate::util::warehouse_utils::mark_for_test(
                        crate::util::warehouse_utils::WarehouseMode::Sparse,
                    );
                    crate::util::scope_utils::set_fetch_scope(&PathScope::from_prefixes([
                        "src", "web",
                    ]))
                    .unwrap();
                }))
            });

            assert_redacted(write("main", Some(&base), &head), "web/b", &secret);
            assert_eq!(
                get_pallet_head("main").unwrap().as_deref(),
                Some(base.as_str()),
                "nothing was written"
            );
        }

        // Revert: leave what the walk skipped as absent out of the hold's re-check → the subtree a
        // fill stored between the walk and the hold, within the same scope, lands unchecked.
        #[test]
        fn a_skipped_subtree_stored_between_the_walk_and_the_hold_walks_the_redactions_again() {
            let (_root, _scope) = scratch("redacted-filled");
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Sparse,
            );
            crate::util::scope_utils::set_fetch_scope(&PathScope::from_prefixes(["src"])).unwrap();
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let secret = blob("secret");
            redact(&secret);

            let web = tree(&[("b", &secret, DirEntryType::Normal)]);
            let src = tree(&[("a", &blob("a1"), DirEntryType::Normal)]);
            let head = parcel(
                &tree(&[("src", &src, DirEntryType::Tree), ("web", &web, DirEntryType::Tree)]),
                &[&base],
            );
            remove(&web);

            BEFORE_HOLD.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(|| {
                    tree(&[("b", &blob("secret"), DirEntryType::Normal)]);
                }))
            });

            assert_redacted(write("main", Some(&base), &head), "web/b", &secret);
            assert_eq!(
                get_pallet_head("main").unwrap().as_deref(),
                Some(base.as_str()),
                "nothing was written"
            );
        }

        // Revert: keep a failed walk as final inside the hold → the write reports the failure,
        // not the redaction recorded after it, once the object it lacked is back.
        #[test]
        fn a_failed_walk_is_retried_once_a_redaction_lands() {
            let (_root, _scope) = scratch("redacted-failed");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            redact(&blob("unrelated"));
            let secret = blob("secret");
            let head = parcel(&two_dirs("a1", "secret"), &[&base]);

            // The @redactions head parcel is missing, so the first walk fails.
            let redactions =
                get_meta_pallet_head(crate::util::redaction_utils::REDACTIONS_PALLET_NAME)
                    .unwrap()
                    .unwrap();
            let (folder, file) = file_utils::get_path_for_object(&redactions).unwrap();
            let path = std::path::Path::new(&folder).join(file);
            let bytes = std::fs::read(&path).unwrap();
            file_utils::remove_file(&path).unwrap();
            assert!(matches!(
                crate::util::redaction_utils::check_head_write(
                    PalletNamespace::User,
                    "main",
                    Some(&base),
                    &head,
                    None
                )
                .outcome(),
                Err(RefUpdateError::Failed(_))
            ));

            BEFORE_HOLD.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    std::fs::write(&path, &bytes).unwrap();
                    redact(&secret);
                }))
            });

            assert_redacted(write("main", Some(&base), &head), "web/b", &blob("secret"));
            assert_eq!(
                get_pallet_head("main").unwrap().as_deref(),
                Some(base.as_str()),
                "nothing was written"
            );
        }

        // Revert: retry a check whose @redactions read failed whenever the hold reads it → the
        // write lands on a check that never ran, rather than reporting the failure.
        #[test]
        fn a_check_that_could_not_read_the_redactions_reports_the_failure() {
            let (_root, _scope) = scratch("redacted-unread");
            let held = blob("held");
            let base = parcel(&tree(&[("held", &held, DirEntryType::Normal)]), &[]);
            update_meta_pallet_head(META, None, &base, &RefPreconditions::NONE).unwrap();
            redact(&blob("unrelated"));

            let path = get_pallet_ref_path(
                PalletNamespace::Meta,
                crate::util::redaction_utils::REDACTIONS_PALLET_NAME,
            );
            let bytes = std::fs::read(&path).unwrap();
            std::fs::write(&path, "not a hash\n").unwrap();
            BEFORE_HOLD.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || std::fs::write(&path, &bytes).unwrap()))
            });

            let next = parcel(&tree(&[("more", &blob("more"), DirEntryType::Normal)]), &[&base]);
            let written =
                update_meta_pallet_head(META, Some(&base), &next, &RefPreconditions::NONE);
            match &written {
                Err(RefUpdateError::Failed(why)) => {
                    assert!(why.contains("pallet \"@redactions\""), "{}", why);
                    // Its copy still names a head, so `heal` rebuilds it: that is the way out.
                    assert!(why.contains("forklift heal") && !why.contains("by hand"), "{}", why);
                }
                other => panic!("expected the @redactions read's failure, got {:?}", other),
            }
            assert_eq!(
                get_meta_pallet_head(META).unwrap().as_deref(),
                Some(base.as_str()),
                "nothing was written"
            );
        }

        // Revert: report the refusal's own message → it says "Nothing was written" after a
        // remote was written; or drop the frame → the code is lost.
        #[test]
        fn a_refusal_reported_after_another_write_says_what_was_written() {
            let refused = RefUpdateError::Redacted {
                pallet: PalletRef { namespace: PalletNamespace::Meta, name: "notes".to_string() },
                head: "a".repeat(64),
                path: "secret.env".to_string(),
                hash: "b".repeat(64),
                applied: false,
            };

            let reported = crate::error::CoreError::from(
                refused.reported_with("Only the remote was written."),
            );
            match reported {
                crate::error::CoreError::Refusal { code, message, .. } => {
                    assert_eq!(code, crate::error::RefusalCode::ContentRedacted);
                    assert!(
                        message.ends_with(
                            "may never be named by a new head. Only the remote was written."
                        ),
                        "{}",
                        message
                    );
                    assert!(!message.contains("Nothing was written"), "{}", message);
                }
                other => panic!("expected a framed refusal, got {:?}", other),
            }

            let backward = RefUpdateError::Backward {
                pallet: PalletRef { namespace: PalletNamespace::Meta, name: "notes".to_string() },
                head: "c".repeat(64),
            };
            let reported = backward.reported_with("Only the remote was written.");
            assert!(
                reported.contains("older head. Only the remote was written. To take a change out"),
                "{}",
                reported
            );
            assert!(
                backward
                    .to_string()
                    .contains("older head. Nothing was written. To take a change out"),
                "{}",
                backward
            );
        }

        // Revert: walk a partial warehouse's tree as a full one's → the write fails over the
        // subtree outside the scope.
        #[test]
        fn a_sparse_warehouse_skips_what_it_does_not_hold() {
            let (_root, _scope) = scratch("redacted-sparse");
            crate::util::warehouse_utils::mark_for_test(
                crate::util::warehouse_utils::WarehouseMode::Sparse,
            );
            crate::util::scope_utils::set_fetch_scope(&PathScope::from_prefixes(["src"])).unwrap();
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            redact(&blob("secret"));

            let web = tree(&[("b", &blob("b1"), DirEntryType::Normal)]);
            let src = tree(&[("a", &blob("a1"), DirEntryType::Normal)]);
            let head = parcel(
                &tree(&[("src", &src, DirEntryType::Tree), ("web", &web, DirEntryType::Tree)]),
                &[&base],
            );
            remove(&web);

            write("main", Some(&base), &head).unwrap();
            assert_eq!(get_pallet_head("main").unwrap(), Some(head));
        }

        // Revert: judge a meta parcel by its whole tree → the parcel inheriting the redacted blob
        // is refused; or skip meta parcels → the one adding a redacted blob lands.
        #[test]
        fn a_meta_parcel_is_judged_by_what_it_adds_to_its_parents() {
            let (_root, _scope) = scratch("redacted-meta");
            let held = blob("held");
            let base = parcel(&tree(&[("held", &held, DirEntryType::Normal)]), &[]);
            update_meta_pallet_head(META, None, &base, &RefPreconditions::NONE).unwrap();
            redact(&held);

            let inherits = parcel(
                &tree(&[
                    ("held", &held, DirEntryType::Normal),
                    ("more", &blob("more"), DirEntryType::Normal),
                ]),
                &[&base],
            );
            update_meta_pallet_head(META, Some(&base), &inherits, &RefPreconditions::NONE).unwrap();

            let later = blob("later");
            redact(&later);
            let adds = parcel(
                &tree(&[
                    ("held", &held, DirEntryType::Normal),
                    ("later", &later, DirEntryType::Normal),
                ]),
                &[&inherits],
            );
            assert_redacted(
                update_meta_pallet_head(META, Some(&inherits), &adds, &RefPreconditions::NONE),
                "later",
                &later,
            );
            assert_eq!(get_meta_pallet_head(META).unwrap().as_deref(), Some(inherits.as_str()));
        }

        // Revert: drop `served` from the walk's reached set → the served chain adding the redacted
        // blob is refused; or exempt the whole new chain → the replay adding one lands.
        #[test]
        fn a_served_meta_chain_is_taken_and_only_what_it_reaches() {
            let (_root, _scope) = scratch("redacted-served");
            let held = blob("held");
            let base = parcel(&tree(&[("held", &held, DirEntryType::Normal)]), &[]);
            update_meta_pallet_head(META, None, &base, &RefPreconditions::NONE).unwrap();
            let local = parcel(
                &tree(&[
                    ("held", &held, DirEntryType::Normal),
                    ("mine", &blob("mine"), DirEntryType::Normal),
                ]),
                &[&base],
            );
            update_meta_pallet_head(META, Some(&base), &local, &RefPreconditions::NONE).unwrap();

            let secret = blob("secret");
            redact(&secret);
            let remote = parcel(
                &tree(&[
                    ("held", &held, DirEntryType::Normal),
                    ("secret", &secret, DirEntryType::Normal),
                ]),
                &[&base],
            );

            // A replay of the local parcel onto the served head, adding a redacted blob of its own.
            let later = blob("later");
            redact(&later);
            let mine = blob("mine");
            let replay = |extra: &[(&str, &str, DirEntryType)]| {
                let mut entries = vec![
                    ("held", held.as_str(), DirEntryType::Normal),
                    ("mine", mine.as_str(), DirEntryType::Normal),
                    ("secret", secret.as_str(), DirEntryType::Normal),
                ];
                entries.extend_from_slice(extra);
                parcel(&tree(&entries), &[&remote])
            };
            let refused = replay(&[("later", &later, DirEntryType::Normal)]);
            assert_redacted(
                update_meta_pallet_head_served(
                    META,
                    Some(&local),
                    &refused,
                    &remote,
                    &RefPreconditions::NONE,
                ),
                "later",
                &later,
            );
            assert_eq!(get_meta_pallet_head(META).unwrap().as_deref(), Some(local.as_str()));

            let taken = replay(&[]);
            update_meta_pallet_head_served(
                META,
                Some(&local),
                &taken,
                &remote,
                &RefPreconditions::NONE,
            )
            .unwrap();
            assert_eq!(get_meta_pallet_head(META).unwrap().as_deref(), Some(taken.as_str()));
        }

        /// A remote's `@redactions` head holding a redaction of `pending`, then one recorded only here
        /// of `local`: the head the remote served, and the redactions it reports.
        fn pending_then_local(pending: &str, local: &str) -> String {
            redact(pending);
            let served = get_meta_pallet_head(crate::util::redaction_utils::REDACTIONS_PALLET_NAME)
                .unwrap()
                .unwrap();
            redact(local);
            served
        }

        // Revert: never exempt a user head → adopting the served head naming the pending
        // redaction is refused; or exempt every redaction once adopting → the one recorded only
        // here lands too; or exempt any head while adopting → a parcel stacked on the served
        // head lands naming it.
        #[test]
        fn adopting_the_served_head_is_exempt_from_what_the_remote_holds_pending_only() {
            use crate::util::redaction_utils::Served;

            let (_root, _scope) = scratch("redacted-adopted");
            let pending = blob("pending");
            let local = blob("local");
            let redactions = pending_then_local(&pending, &local);
            let served = parcel(&two_dirs("a0", "pending"), &[]);
            let adopting = Served { head: &served, redactions: Some(&redactions), report: None };

            // Another head on the served one is a new parcel, judged in full.
            let stacked = parcel(&two_dirs("a1", "pending"), &[&served]);
            assert_redacted(
                adopt_pallet_head("side", None, &stacked, adopting, &RefPreconditions::NONE),
                "web/b",
                &pending,
            );

            // So is the served head without what the remote reports.
            assert_redacted(
                adopt_pallet_head(
                    "side",
                    None,
                    &served,
                    Served { redactions: None, ..adopting },
                    &RefPreconditions::NONE,
                ),
                "web/b",
                &pending,
            );

            adopt_pallet_head("side", None, &served, adopting, &RefPreconditions::NONE).unwrap();
            assert_eq!(get_pallet_head("side").unwrap().as_deref(), Some(served.as_str()));

            // A redaction the remote does not hold still refuses its served head.
            let names_local = parcel(&two_dirs("a0", "local"), &[]);
            let adopting =
                Served { head: &names_local, redactions: Some(&redactions), report: None };
            assert_redacted(
                adopt_pallet_head("other", None, &names_local, adopting, &RefPreconditions::NONE),
                "web/b",
                &local,
            );
            assert_eq!(get_pallet_head("other").unwrap(), None, "nothing was written");
        }

        // Revert: ignore the remote's report → adopting a head naming a redaction the remote
        // reports applied lands; or read any reported state as pending → a state this build does
        // not know exempts too.
        #[test]
        fn adopting_is_exempt_only_from_what_the_remote_reports_pending() {
            use crate::model::remote::{ServedRedaction, ServedRedactionState};
            use crate::util::redaction_utils::Served;

            let (_root, _scope) = scratch("redacted-adopted-report");
            let pending = blob("pending");
            let redactions = pending_then_local(&pending, &blob("local"));
            let served = parcel(&two_dirs("a0", "pending"), &[]);
            let reported = |state| vec![ServedRedaction { hash: pending.clone(), state }];

            for state in [
                ServedRedactionState::DeletionOwed,
                ServedRedactionState::Deleted,
                ServedRedactionState::Unknown,
            ] {
                let report = reported(state);
                let adopting =
                    Served { head: &served, redactions: Some(&redactions), report: Some(&report) };
                assert_redacted(
                    adopt_pallet_head("side", None, &served, adopting, &RefPreconditions::NONE),
                    "web/b",
                    &pending,
                );
                assert_eq!(
                    get_pallet_head("side").unwrap(),
                    None,
                    "nothing was written for {:?}",
                    state
                );
            }

            let report = reported(ServedRedactionState::Pending);
            let adopting =
                Served { head: &served, redactions: Some(&redactions), report: Some(&report) };
            adopt_pallet_head("side", None, &served, adopting, &RefPreconditions::NONE).unwrap();
            assert_eq!(get_pallet_head("side").unwrap().as_deref(), Some(served.as_str()));
        }

        // Revert: exempt any served `@redactions` head the store holds → one this warehouse never
        // took exempts the redaction recorded here.
        #[test]
        fn a_served_redactions_head_this_warehouse_never_took_exempts_nothing() {
            use crate::util::redaction_utils::{REDACTIONS_PALLET_NAME, Served};

            let (_root, _scope) = scratch("redacted-adopted-untaken");
            let secret = blob("secret");
            redact(&secret);
            let taken = get_meta_pallet_head(REDACTIONS_PALLET_NAME).unwrap().unwrap();
            redact(&blob("other"));
            let untaken = get_meta_pallet_head(REDACTIONS_PALLET_NAME).unwrap().unwrap();
            update_meta_pallet_head(
                REDACTIONS_PALLET_NAME,
                Some(&untaken),
                &taken,
                &RefPreconditions::NONE,
            )
            .unwrap();

            // Stored here, and naming the content, but not on this warehouse's chain.
            let served = parcel(&two_dirs("a0", "secret"), &[]);
            let adopting = Served { head: &served, redactions: Some(&untaken), report: None };
            assert_redacted(
                adopt_pallet_head("side", None, &served, adopting, &RefPreconditions::NONE),
                "web/b",
                &secret,
            );
            assert_eq!(get_pallet_head("side").unwrap(), None, "nothing was written");
        }

        // Revert: drop the served-mark read from the adoption (in the check, or in the hold's
        // re-check) → the adoption lands in a served root, or in one served between the check
        // and the hold.
        #[test]
        fn adopting_into_a_served_root_is_checked_in_full() {
            use crate::util::redaction_utils::Served;

            let (_root, _scope) = scratch("redacted-adopted-served");
            let pending = blob("pending");
            let redactions = pending_then_local(&pending, &blob("local"));
            let served = parcel(&two_dirs("a0", "pending"), &[]);
            let adopting = Served { head: &served, redactions: Some(&redactions), report: None };

            BEFORE_HOLD.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(|| {
                    crate::util::tombstone_utils::mark_served(true).unwrap();
                }))
            });
            assert_redacted(
                adopt_pallet_head("side", None, &served, adopting, &RefPreconditions::NONE),
                "web/b",
                &pending,
            );
            assert_eq!(get_pallet_head("side").unwrap(), None, "nothing was written");

            // Served before the write began, too.
            assert_redacted(
                adopt_pallet_head("side", None, &served, adopting, &RefPreconditions::NONE),
                "web/b",
                &pending,
            );
        }

        // Revert: accept a locked write whatever check it is handed, or ignore the pallet's name
        // → the write lands under a check made for another head, or another pallet.
        #[test]
        fn a_locked_write_refuses_a_check_made_for_another_write() {
            let (_root, _scope) = scratch("redacted-token");
            let base = parcel(&two_dirs("a0", "b0"), &[]);
            write("main", None, &base).unwrap();
            let other = parcel(&two_dirs("a1", "b1"), &[&base]);
            let head = parcel(&two_dirs("a2", "b2"), &[&base]);
            let check = crate::util::redaction_utils::check_head_write(
                PalletNamespace::User,
                "main",
                Some(&base),
                &other,
                None,
            );

            let lock = crate::util::lock_utils::RefLock::acquire().unwrap();
            let refused = update_pallet_head_locked(
                &lock,
                PalletNamespace::User,
                "main",
                Some(&base),
                &head,
                None,
                check.outcome().unwrap(),
            );
            assert!(matches!(refused, Err(RefUpdateError::Failed(_))), "{:?}", refused);

            // Made for the same move of another pallet.
            let side = crate::util::redaction_utils::check_head_write(
                PalletNamespace::User,
                "side",
                Some(&base),
                &head,
                None,
            );
            let refused = update_pallet_head_locked(
                &lock,
                PalletNamespace::User,
                "main",
                Some(&base),
                &head,
                None,
                side.outcome().unwrap(),
            );
            assert!(matches!(refused, Err(RefUpdateError::Failed(_))), "{:?}", refused);
            drop(lock);
            assert_eq!(get_pallet_head("main").unwrap().as_deref(), Some(base.as_str()));
        }
    }

    fn ref_bytes(name: &str) -> Vec<u8> {
        std::fs::read(get_pallet_ref_path(PalletNamespace::User, name)).unwrap()
    }

    const OFFICE: &str = crate::util::office_utils::OFFICE_PALLET_NAME;

    /// Plant a trust anchor; returns the trust file's bytes.
    fn plant_anchor(genesis: char) -> Vec<u8> {
        crate::util::office_utils::write_trust_anchor(&crate::util::office_utils::TrustAnchor {
            genesis: hash(genesis),
            enabled_at: 1,
            boundary: Vec::new(),
            prior_genesis: None,
            adopts: None,
            replaced: Vec::new(),
        })
        .unwrap();

        crate::util::office_utils::read_trust_anchor_bytes().unwrap().unwrap()
    }

    fn office_at(head: &str) -> RefPreconditions {
        RefPreconditions {
            office: OfficePrecondition::At(Some(head.to_string())),
            ..RefPreconditions::NONE
        }
    }

    fn anchor_is(anchor: AnchorPrecondition) -> RefPreconditions {
        RefPreconditions { anchor, ..RefPreconditions::NONE }
    }

    fn within(boundary: &[&str], scope: BoundaryScope) -> RefPreconditions {
        RefPreconditions {
            pallets: PalletsPrecondition::WithinBoundary {
                boundary: boundary.iter().map(|h| h.to_string()).collect(),
                scope,
            },
            ..RefPreconditions::NONE
        }
    }

    // Revert: drop the office comparison in `check_preconditions` → the write lands.
    #[test]
    fn a_write_judged_against_an_office_that_moved_is_refused_and_writes_nothing() {
        let (_root, _scope) = scratch("office-moved");
        update_meta_pallet_head(OFFICE, None, &hash('a'), &RefPreconditions::NONE).unwrap();
        update_pallet_head("main", None, &hash('1'), &RefPreconditions::NONE).unwrap();
        update_meta_pallet_head(OFFICE, Some(&hash('a')), &hash('b'), &RefPreconditions::NONE)
            .unwrap();

        let refused =
            update_pallet_head("main", Some(&hash('1')), &hash('2'), &office_at(&hash('a')));

        assert_eq!(
            get_pallet_head("main").unwrap(),
            Some(hash('1')),
            "the target must be unchanged"
        );
        assert_eq!(refused, Err(RefUpdateError::OfficeMoved { found: Some(hash('b')) }));
    }

    // Revert: skip the office check when the target is the office itself → the write lands.
    #[test]
    fn an_office_write_whose_office_precondition_disagrees_is_refused() {
        let (_root, _scope) = scratch("office-on-itself");
        update_meta_pallet_head(OFFICE, None, &hash('a'), &RefPreconditions::NONE).unwrap();

        let refused =
            update_meta_pallet_head(OFFICE, Some(&hash('a')), &hash('c'), &office_at(&hash('b')));

        assert_eq!(
            get_meta_pallet_head(OFFICE).unwrap(),
            Some(hash('a')),
            "the office must be unchanged"
        );
        assert_eq!(refused, Err(RefUpdateError::OfficeMoved { found: Some(hash('a')) }));
    }

    // Revert: drop the anchor comparison in `check_preconditions` → the write lands.
    #[test]
    fn a_write_judged_against_an_anchor_that_was_replaced_is_refused() {
        let (root, _scope) = scratch("anchor-replaced");
        let read = plant_anchor('0');
        update_pallet_head("main", None, &hash('1'), &RefPreconditions::NONE).unwrap();
        std::fs::write(
            root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT).join("trust"),
            crate::util::office_utils::encode_trust_anchor(
                &crate::util::office_utils::TrustAnchor {
                    genesis: hash('9'),
                    enabled_at: 2,
                    boundary: Vec::new(),
                    prior_genesis: Some(hash('0')),
                    adopts: None,
                    replaced: Vec::new(),
                },
            ),
        )
        .unwrap();

        let refused = update_pallet_head(
            "main",
            Some(&hash('1')),
            &hash('2'),
            &anchor_is(AnchorPrecondition::Bytes(read)),
        );

        assert_eq!(
            get_pallet_head("main").unwrap(),
            Some(hash('1')),
            "the target must be unchanged"
        );
        assert_eq!(refused, Err(RefUpdateError::AnchorMoved));
    }

    // Revert: compare the decoded anchors rather than the bytes → the write lands.
    #[test]
    fn a_write_judged_against_an_anchor_respelled_in_other_bytes_is_refused() {
        let (root, _scope) = scratch("anchor-respelled");
        let read = plant_anchor('0');
        update_pallet_head("main", None, &hash('1'), &RefPreconditions::NONE).unwrap();
        let trust = root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT).join("trust");
        let mut respelled = read.clone();
        respelled.extend_from_slice(b"# respelled\n");
        std::fs::write(&trust, &respelled).unwrap();
        assert_eq!(
            crate::util::office_utils::read_trust_anchor().unwrap().map(|anchor| anchor.genesis),
            Some(hash('0')),
            "the respelled file must decode to the same anchor"
        );

        let refused = update_pallet_head(
            "main",
            Some(&hash('1')),
            &hash('2'),
            &anchor_is(AnchorPrecondition::Bytes(read)),
        );

        assert_eq!(
            get_pallet_head("main").unwrap(),
            Some(hash('1')),
            "the target must be unchanged"
        );
        assert_eq!(refused, Err(RefUpdateError::AnchorMoved));
    }

    // Revert: drop the witness read from `Absent` → the unsigned write lands under a born office
    // whose trust file was lost, pinned or not.
    #[test]
    fn a_write_judged_without_an_anchor_is_refused_once_trust_was_established_and_lost() {
        let (_root, _scope) = scratch("anchor-established-lost");
        // The positive: with no witness, an unsigned write judged without an anchor lands.
        update_pallet_head("main", None, &hash('0'), &anchor_is(AnchorPrecondition::Absent))
            .unwrap();
        update_pallet_head("main", Some(&hash('0')), &hash('1'), &RefPreconditions::NONE).unwrap();
        update_meta_pallet_head(
            crate::util::office_utils::OFFICE_PALLET_NAME,
            None,
            &hash('9'),
            &RefPreconditions::NONE,
        )
        .unwrap();

        let refused = update_pallet_head(
            "main",
            Some(&hash('1')),
            &hash('2'),
            &anchor_is(AnchorPrecondition::Absent),
        );

        assert_eq!(
            get_pallet_head("main").unwrap(),
            Some(hash('1')),
            "the target must be unchanged"
        );
        match refused {
            Err(RefUpdateError::Failed(why)) => assert!(
                crate::error::frames_code(&why, crate::error::RefusalCode::TrustDamaged),
                "{}",
                why
            ),
            other => panic!("expected the lost anchor refused: {:?}", other),
        }

        // Pinning the office it read after the anchor does not let it through.
        let pinned = RefPreconditions {
            office: OfficePrecondition::At(Some(hash('9'))),
            anchor: AnchorPrecondition::Absent,
            ..RefPreconditions::NONE
        };
        let refused = update_pallet_head("main", Some(&hash('1')), &hash('2'), &pinned);
        assert_eq!(
            get_pallet_head("main").unwrap(),
            Some(hash('1')),
            "the pinned write must not land"
        );
        match refused {
            Err(RefUpdateError::Failed(why)) => assert!(
                crate::error::frames_code(&why, crate::error::RefusalCode::TrustDamaged),
                "{}",
                why
            ),
            other => panic!("expected the pinned write refused: {:?}", other),
        }
    }

    // Revert: check the install's pallets before its re-read of the missing anchor → a first
    // anchor whose boundary also moved reports the pallets, not the anchor installed meanwhile.
    #[test]
    fn a_first_anchor_over_one_installed_meanwhile_is_refused_as_the_anchor_moving() {
        let (_root, _scope) = scratch("first-anchor-order");
        update_pallet_head("main", None, &hash('1'), &RefPreconditions::NONE).unwrap();
        plant_anchor('0');

        let refused =
            crate::util::office_utils::install_trust(&crate::util::office_utils::TrustInstall {
                anchor: &crate::util::office_utils::TrustAnchor {
                    genesis: hash('5'),
                    enabled_at: 1,
                    boundary: Vec::new(),
                    prior_genesis: None,
                    adopts: None,
                    replaced: Vec::new(),
                },
                replaces: None,
                office: None,
                new_office: None,
                served: None,
                pallets: PalletsPrecondition::WithinBoundary {
                    boundary: Vec::new(),
                    scope: BoundaryScope::AllButOffice,
                },
                mode: crate::util::office_utils::TrustReadMode::Checked,
            });

        assert_eq!(refused, Err(RefUpdateError::AnchorMoved));
        assert_eq!(
            crate::util::office_utils::read_trust_anchor().unwrap().map(|anchor| anchor.genesis),
            Some(hash('0'))
        );
    }

    // Revert: compare only the copy, or only the trust file, under `Files` → that case's write
    // lands beside the file that moved.
    #[test]
    fn a_write_judged_against_both_trust_files_is_refused_when_either_moved() {
        let (root, _scope) = scratch("anchor-files");
        let forklift = root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT);
        let read = plant_anchor('0');
        std::fs::write(forklift.join("trust-copy"), &read).unwrap();
        file_utils::remove_file(forklift.join("trust")).unwrap();
        let judged = AnchorPrecondition::Files {
            trust: TrustEntryState::Absent,
            copy: TrustEntryState::Bytes(read.clone()),
        };
        update_pallet_head("main", None, &hash('1'), &RefPreconditions::NONE).unwrap();

        // The positive: both as judged, and the write lands.
        update_pallet_head("main", Some(&hash('1')), &hash('2'), &anchor_is(judged.clone()))
            .unwrap();

        // A trust file put back meanwhile, beside the copy as judged.
        std::fs::write(forklift.join("trust"), &read).unwrap();
        let refused =
            update_pallet_head("main", Some(&hash('2')), &hash('3'), &anchor_is(judged.clone()));
        assert_eq!(refused, Err(RefUpdateError::AnchorMoved), "the trust file moved");

        // The copy rewritten meanwhile, beside the trust file as judged (lost).
        file_utils::remove_file(forklift.join("trust")).unwrap();
        let mut respelled = read.clone();
        respelled.extend_from_slice(b"# respelled\n");
        std::fs::write(forklift.join("trust-copy"), &respelled).unwrap();
        let refused = update_pallet_head("main", Some(&hash('2')), &hash('3'), &anchor_is(judged));
        assert_eq!(refused, Err(RefUpdateError::AnchorMoved), "the copy moved");
        assert_eq!(
            get_pallet_head("main").unwrap(),
            Some(hash('2')),
            "neither refused write landed"
        );
    }

    // Revert: treat `Absent` as `NotConsumed` → an unsigned write lands under an anchor.
    #[test]
    fn a_write_judged_without_an_anchor_is_refused_once_one_exists() {
        let (_root, _scope) = scratch("anchor-appeared");
        update_pallet_head("main", None, &hash('1'), &RefPreconditions::NONE).unwrap();
        plant_anchor('0');

        let refused = update_pallet_head(
            "main",
            Some(&hash('1')),
            &hash('2'),
            &anchor_is(AnchorPrecondition::Absent),
        );

        assert_eq!(
            get_pallet_head("main").unwrap(),
            Some(hash('1')),
            "the target must be unchanged"
        );
        assert_eq!(refused, Err(RefUpdateError::AnchorMoved));
    }

    // Guards against an always-refusing check.
    #[test]
    fn a_write_whose_preconditions_all_hold_lands() {
        let (_root, _scope) = scratch("preconditions-hold");
        let read = plant_anchor('0');
        update_meta_pallet_head(OFFICE, None, &hash('a'), &RefPreconditions::NONE).unwrap();
        update_pallet_head("main", None, &hash('1'), &RefPreconditions::NONE).unwrap();

        update_pallet_head(
            "main",
            Some(&hash('1')),
            &hash('2'),
            &RefPreconditions {
                office: OfficePrecondition::At(Some(hash('a'))),
                anchor: AnchorPrecondition::Bytes(read),
                pallets: PalletsPrecondition::WithinBoundary {
                    boundary: vec![hash('1')],
                    scope: BoundaryScope::AllButOffice,
                },
            },
        )
        .unwrap();

        assert_eq!(get_pallet_head("main").unwrap(), Some(hash('2')));
    }

    // Revert: check the preconditions before the ref's own compare → the moved office is reported,
    // hiding that another bay already landed this very parcel.
    #[test]
    fn a_ref_already_moved_reports_the_move_before_a_precondition() {
        let (_root, _scope) = scratch("moved-before-precondition");
        update_meta_pallet_head(OFFICE, None, &hash('a'), &RefPreconditions::NONE).unwrap();
        update_pallet_head("main", None, &hash('1'), &RefPreconditions::NONE).unwrap();

        // Another bay lands the same parcel, then the office moves.
        update_pallet_head("main", Some(&hash('1')), &hash('2'), &RefPreconditions::NONE).unwrap();
        update_meta_pallet_head(OFFICE, Some(&hash('a')), &hash('b'), &RefPreconditions::NONE)
            .unwrap();

        assert_eq!(
            update_pallet_head("main", Some(&hash('1')), &hash('2'), &office_at(&hash('a'))),
            Err(RefUpdateError::Moved(RefMoved {
                reference: PalletRef { namespace: PalletNamespace::User, name: "main".to_string() },
                expected: Some(hash('1')),
                found: Some(hash('2')),
            }))
        );
    }

    // Revert: drop the lost-ref arm of `RefMoved::behind_refusal` → the vanished ref reads as
    // `behind`, whose catch-up shift cannot run → red.
    #[test]
    fn a_ref_that_vanished_under_a_writer_is_refused_as_damaged_not_behind() {
        let code = |moved: RefMoved| match moved.behind_refusal() {
            crate::error::CoreError::Refusal { code, .. } => code,
            other => panic!("expected a framed refusal, got {:?}", other),
        };

        let vanished =
            RefMoved { reference: PalletRef::user("main"), expected: Some(hash('1')), found: None };
        assert_eq!(code(vanished), crate::error::RefusalCode::RefDamaged);

        let moved = RefMoved {
            reference: PalletRef::user("main"),
            expected: Some(hash('1')),
            found: Some(hash('2')),
        };
        assert_eq!(code(moved), crate::error::RefusalCode::Behind);

        let created =
            RefMoved { reference: PalletRef::user("main"), expected: None, found: Some(hash('2')) };
        assert_eq!(code(created), crate::error::RefusalCode::Behind);
    }

    // Revert: drop the boundary check → the first two land. Compare the boundary as a snapshot of
    // the heads rather than by membership → the last two are refused.
    #[test]
    fn a_boundary_refuses_a_moved_or_new_pallet_and_tolerates_a_deleted_one_or_an_extra_head() {
        let (_root, _scope) = scratch("boundary");
        update_pallet_head("main", None, &hash('1'), &RefPreconditions::NONE).unwrap();
        update_pallet_head("side", None, &hash('2'), &RefPreconditions::NONE).unwrap();
        update_meta_pallet_head(OFFICE, None, &hash('a'), &RefPreconditions::NONE).unwrap();
        let boundary = [hash('1'), hash('2')];
        let boundary: Vec<&str> = boundary.iter().map(String::as_str).collect();
        let write = |preconditions: &RefPreconditions| {
            update_meta_pallet_head(OFFICE, Some(&hash('a')), &hash('b'), preconditions)
        };

        update_pallet_head("main", Some(&hash('1')), &hash('3'), &RefPreconditions::NONE).unwrap();
        assert_eq!(
            write(&within(&boundary, BoundaryScope::UserPallets)),
            Err(RefUpdateError::PalletsMoved {
                pallet: PalletRef { namespace: PalletNamespace::User, name: "main".to_string() },
                found: hash('3'),
            }),
            "a moved head"
        );
        update_pallet_head("main", Some(&hash('3')), &hash('1'), &RefPreconditions::NONE).unwrap();

        update_pallet_head("new", None, &hash('4'), &RefPreconditions::NONE).unwrap();
        assert!(
            matches!(
                write(&within(&boundary, BoundaryScope::UserPallets)),
                Err(RefUpdateError::PalletsMoved { .. })
            ),
            "a new pallet"
        );
        assert_eq!(
            get_meta_pallet_head(OFFICE).unwrap(),
            Some(hash('a')),
            "a refusal writes nothing"
        );
        file_utils::remove_file(get_pallet_ref_path(PalletNamespace::User, "new")).unwrap();

        file_utils::remove_file(get_pallet_ref_path(PalletNamespace::User, "side")).unwrap();
        let remote_only = hash('e');
        let extra = [boundary.as_slice(), &[remote_only.as_str()]].concat();
        assert_eq!(
            write(&within(&extra, BoundaryScope::UserPallets)),
            Ok(()),
            "a deleted pallet and a head only the remote holds stand inside the boundary"
        );
    }

    // Revert: let `AllButOffice` read the user namespace only → a moved meta pallet passes.
    #[test]
    fn an_all_but_office_boundary_holds_meta_pallets_but_not_the_office() {
        let (_root, _scope) = scratch("boundary-meta");
        update_meta_pallet_head(OFFICE, None, &hash('a'), &RefPreconditions::NONE).unwrap();
        update_meta_pallet_head("kv", None, &hash('c'), &RefPreconditions::NONE).unwrap();
        let boundary = [hash('c')];
        let boundary: Vec<&str> = boundary.iter().map(String::as_str).collect();

        update_meta_pallet_head("kv", Some(&hash('c')), &hash('d'), &RefPreconditions::NONE)
            .unwrap();
        let refused = update_pallet_head(
            "main",
            None,
            &hash('1'),
            &within(&boundary, BoundaryScope::AllButOffice),
        );

        assert!(
            matches!(&refused, Err(RefUpdateError::PalletsMoved { pallet, .. }) if pallet.name == "kv"),
            "{:?}",
            refused
        );
        assert_eq!(get_pallet_head("main").unwrap(), None);
    }

    /// A loose file whose name is respelled in uppercase resolves, by prefix, to its lowercase hash
    /// where reads open it under that hash, and is not a match where they do not. Matching the
    /// listed name, it was missed on a case-insensitive file system (`CD…` never starts with `cd`),
    /// and a digit-only prefix would have returned the listed spelling.
    ///
    /// Revert: match the listed name (skip `file_utils::canonical_loose_entry`) → red on macOS
    /// and Windows.
    #[test]
    fn a_prefix_resolves_a_respelled_loose_file_to_its_lowercase_hash_where_reads_reach_it() {
        let (root, _scope) = scratch("respelled-prefix");
        let hash = "ab".to_string() + &"cd".repeat(31);
        let (folder, file_name) = file_utils::get_path_for_object(&hash).unwrap();
        file_utils::write_object_to_file(
            &crate::util::taint_utils::DurablePath::loose_object(&hash).unwrap(),
            b"bytes".to_vec(),
        )
        .unwrap();
        let listed = Path::new(&folder).join(&file_name);
        file_utils::rename(&listed, listed.with_file_name(file_name.to_ascii_uppercase())).unwrap();
        let folds = listed.exists();

        let resolved = resolve_object_hash_prefix("abcd");
        if folds {
            assert_eq!(resolved, Ok(hash.clone()));
        } else {
            assert!(resolved.is_err(), "no read opens it, so it is no match: {:?}", resolved);
        }

        file_utils::remove_dir_all(&root).ok();
    }

    /// A fan-out folder that is there but cannot be listed is an error naming it, not an empty
    /// answer; an absent one, or a file in its place, holds nothing. The unlistable half is skipped
    /// as root, which lists any folder.
    ///
    /// Revert: treat every listing error as an absent folder → `Ok([])` → red. Revert: treat only
    /// `NotFound` as absent → the stray file is an error → red.
    #[cfg(unix)]
    #[test]
    fn an_unlistable_fan_out_folder_is_an_error_and_an_absent_one_holds_nothing() {
        use std::os::unix::fs::PermissionsExt;

        let (root, _scope) = scratch("unlistable-fan-out");
        let hash = "ab".to_string() + &"cd".repeat(31);
        let (folder, _) = file_utils::get_path_for_object(&hash).unwrap();
        file_utils::write_object_to_file(
            &crate::util::taint_utils::DurablePath::loose_object(&hash).unwrap(),
            b"bytes".to_vec(),
        )
        .unwrap();
        assert_eq!(
            object_hashes_with_prefix("ab"),
            Ok(vec![hash.clone()]),
            "the folder lists while it is readable"
        );
        assert_eq!(object_hashes_with_prefix("ef"), Ok(vec![]), "an absent folder holds nothing");
        std::fs::write(Path::new(&file_utils::get_path_objects_root()).join("12"), b"stray")
            .unwrap();
        assert_eq!(
            object_hashes_with_prefix("12"),
            Ok(vec![]),
            "a file in a folder's place holds nothing"
        );

        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o000)).unwrap();
        let listed = object_hashes_with_prefix("ab");
        let resolved = resolve_object_hash_prefix("abcd");
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();

        if unsafe { libc::geteuid() } != 0 {
            let error = listed.unwrap_err();
            assert!(
                error.contains("could not be listed")
                    && error.contains(&format!("objects{}ab", std::path::MAIN_SEPARATOR)),
                "{}",
                error
            );
            let error = resolved.unwrap_err();
            assert!(
                error.contains("could not be listed"),
                "a typed prefix is not told no object exists: {}",
                error
            );
        }

        file_utils::remove_dir_all(&root).ok();
    }

    /// A mixed-case entry whose spellings cannot be read leaves a prefix it cannot spell answered:
    /// beside a match, it is no reason the match is not found. One it may spell still makes the
    /// answer an error. The folder lists but cannot be searched, so lowercase entries are matched
    /// by name and a mixed-case one only by reading it, which fails; skipped as root.
    ///
    /// Revert: judge every entry before checking the prefix → the unrelated entry's read fails the
    /// answer, `Err` → red.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_entry_that_cannot_spell_the_prefix_leaves_its_match_found() {
        use std::os::unix::fs::PermissionsExt;

        let (root, _scope) = scratch("unreadable-other-entry");
        let hash = "ab".to_string() + &"cd".repeat(31);
        let (folder, _) = file_utils::get_path_for_object(&hash).unwrap();
        file_utils::write_object_to_file(
            &crate::util::taint_utils::DurablePath::loose_object(&hash).unwrap(),
            b"bytes".to_vec(),
        )
        .unwrap();
        std::fs::write(Path::new(&folder).join("EF".repeat(31)), b"other").unwrap();

        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o444)).unwrap();
        let found = object_hashes_with_prefix("abcd");
        let other = object_hashes_with_prefix("abef");
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();

        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(
                found,
                Ok(vec![hash.clone()]),
                "the match is found beside an entry that cannot spell it"
            );
            let error = other.unwrap_err();
            assert!(
                error.contains("could not be read"),
                "an entry that may spell the prefix is no answer: {}",
                error
            );
        }

        file_utils::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_position_that_cannot_be_recorded_after_the_ref_moved_says_the_parcel_stands() {
        let (root, _scope) = scratch("record-landed");
        update_pallet_head("main", None, &hash('a'), &RefPreconditions::NONE).unwrap();

        // A non-empty directory where the position goes: the atomic rename onto it fails.
        std::fs::create_dir_all(get_position_path().join("blocker")).unwrap();

        let error = record_landed("main", &hash('a')).unwrap_err();
        assert!(
            error.contains(&format!("now holds parcel {}", hash('a')))
                && error.contains("The parcel stands")
                && error.contains("forklift shift main"),
            "{}",
            error
        );

        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn the_write_log_records_only_its_own_recording_root() {
        let (root, _scope) = scratch("write-log");

        // Written before recording started: not logged.
        update_pallet_head("main", None, &hash('a'), &RefPreconditions::NONE).unwrap();

        start_write_log();
        update_pallet_head("main", Some(&hash('a')), &hash('b'), &RefPreconditions::NONE).unwrap();
        update_pallet_head("main", Some(&hash('b')), &hash('c'), &RefPreconditions::NONE).unwrap();
        update_meta_pallet_head("office", None, &hash('d'), &RefPreconditions::NONE).unwrap();

        // A refused write moved nothing, so it is not logged.
        assert!(
            update_pallet_head("main", Some(&hash('a')), &hash('e'), &RefPreconditions::NONE)
                .is_err()
        );

        {
            // Another warehouse, not recording: its writes go nowhere, and it reads back nothing.
            let (other, _other_scope) = scratch("write-log-other");
            update_pallet_head("main", None, &hash('f'), &RefPreconditions::NONE).unwrap();
            assert!(
                take_write_log().is_empty(),
                "a root that is not recording must read back nothing"
            );
            let _ = file_utils::remove_dir_all(&other);
        }

        assert_eq!(
            take_write_log(),
            vec![
                ("main".to_string(), Some(hash('a')), Some(hash('b'))),
                ("main".to_string(), Some(hash('b')), Some(hash('c'))),
                ("@office".to_string(), None, Some(hash('d'))),
            ]
        );

        // Taking the log stopped recording.
        update_pallet_head("main", Some(&hash('c')), &hash('a'), &RefPreconditions::NONE).unwrap();
        assert!(take_write_log().is_empty(), "taking the log must stop recording");

        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn a_head_write_with_a_stale_expectation_is_refused_and_leaves_the_ref_unchanged() {
        let (root, _scope) = scratch("cas-mismatch");

        update_pallet_head("main", None, &hash('a'), &RefPreconditions::NONE).unwrap();
        let before = ref_bytes("main");

        match update_pallet_head("main", Some(&hash('b')), &hash('c'), &RefPreconditions::NONE) {
            Err(RefUpdateError::Moved(moved)) => {
                assert_eq!(moved.reference, PalletRef::user("main"));
                assert_eq!(moved.expected, Some(hash('b')));
                assert_eq!(moved.found, Some(hash('a')));
            }
            other => panic!(
                "a stale expectation must be refused as moved: {:?}",
                other.err().map(|e| e.to_string())
            ),
        }

        assert_eq!(ref_bytes("main"), before, "a refused write must leave the ref byte-identical");

        // Expecting no head against a ref that exists is a stale expectation too.
        assert!(matches!(
            update_pallet_head("main", None, &hash('c'), &RefPreconditions::NONE),
            Err(RefUpdateError::Moved(_))
        ));
        assert_eq!(ref_bytes("main"), before);

        // A matching expectation writes.
        update_pallet_head("main", Some(&hash('a')), &hash('c'), &RefPreconditions::NONE).unwrap();
        assert_eq!(get_pallet_head("main").unwrap(), Some(hash('c')));

        file_utils::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_head_write_waits_for_the_ref_lock() {
        let (root, _scope) = scratch("cas-lock");

        update_pallet_head("main", None, &hash('a'), &RefPreconditions::NONE).unwrap();

        let held = crate::util::lock_utils::RefLock::acquire().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();

        let writer = {
            let root = root.clone();
            std::thread::spawn(move || {
                let _scope = StorageRootScope::enter(&root);
                let result = update_pallet_head(
                    "main",
                    Some(&hash('a')),
                    &hash('b'),
                    &RefPreconditions::NONE,
                )
                .map_err(String::from);
                done_tx.send(()).unwrap();
                result
            })
        };

        // A bounded wait can only err toward passing: a writer that is not blocked finishes well
        // inside it.
        assert!(
            done_rx.recv_timeout(std::time::Duration::from_millis(500)).is_err(),
            "the write must wait while another holder has the ref lock"
        );
        assert_eq!(get_pallet_head("main").unwrap(), Some(hash('a')));

        drop(held);
        writer.join().unwrap().unwrap();
        assert_eq!(get_pallet_head("main").unwrap(), Some(hash('b')));

        file_utils::remove_dir_all(&root).ok();
    }

    #[test]
    fn valid_pallet_names_are_accepted() {
        for name in [
            "main",
            "mainline",
            "feature/load-command",
            "v1.2",
            "a_b-c",
            "fix/fork-17",
            ".hidden",
            "a.b.c",
        ] {
            assert!(validate_pallet_name(name).is_ok(), "expected valid: {}", name);
        }
    }

    #[test]
    fn invalid_pallet_names_are_rejected() {
        for name in [
            "",
            "/",
            "a/",
            "/a",
            "a//b",
            ".",
            "..",
            "a/../b",
            "-main",
            "fix/-x",
            "with space",
            "emoji📦",
            "new\nline",
            "@office",
        ] {
            assert!(validate_pallet_name(name).is_err(), "expected invalid: {}", name);
        }
    }

    /// The portable grammar: no uppercase, no trailing `.`, no Windows device stem, in any
    /// component. Each refusal is pinned to its own reason, so a rule that stops firing cannot
    /// hide behind another one.
    #[test]
    fn names_that_are_not_portable_are_refused_for_their_own_reason() {
        let cases = [
            ("Main", "only lowercase ASCII letters"),
            ("feature/X", "only lowercase ASCII letters"),
            ("LPT1", "only lowercase ASCII letters"),
            ("main.", "must not end with \".\""),
            ("a./b", "must not end with \".\""),
            ("nul", "\"nul\" is a reserved device name"),
            ("con.txt", "\"con\" is a reserved device name"),
            ("com1.x", "\"com1\" is a reserved device name"),
            ("a/lpt9", "\"lpt9\" is a reserved device name"),
        ];

        for (name, reason) in cases {
            let error = validate_pallet_name(name).expect_err(name);
            assert!(
                error.contains(reason),
                "{}: expected the reason {:?}, got {}",
                name,
                reason,
                error
            );
        }
    }

    /// The other side of the device-name rule: only the exact stem before the first `.` is
    /// reserved, so longer or numbered-out names and a device name as an extension stay valid.
    #[test]
    fn names_that_only_resemble_a_device_name_are_accepted() {
        for name in [
            "console", "null", "com10", "com0", "lpt0", "aux_x", "x.con", "nul-x", "prnt",
            "a/con-b",
        ] {
            assert!(validate_pallet_name(name).is_ok(), "expected valid: {}", name);
        }
    }

    /// The refusal suggests the lowercase spelling exactly when lowercasing alone makes the name
    /// valid; it never applies it.
    #[test]
    fn a_refusal_suggests_the_lowercase_spelling_only_when_that_alone_is_valid() {
        let error = validate_pallet_name("Feature/X").unwrap_err();
        assert!(error.contains("the lowercase \"feature/x\" is valid"), "{}", error);

        for name in ["MAIN.", "CON", "With Space"] {
            let error = validate_pallet_name(name).unwrap_err();
            assert!(
                !error.contains("the lowercase"),
                "{}: lowercasing does not make it valid: {}",
                name,
                error
            );
        }

        let error = validate_pallet_name("main.").unwrap_err();
        assert!(
            !error.contains("the lowercase"),
            "an already lowercase name gets no suggestion: {}",
            error
        );
    }

    #[test]
    fn every_built_in_pallet_name_is_valid_and_round_trips() {
        let built_in = [
            DEFAULT_PALLET_NAME,
            crate::util::office_utils::OFFICE_PALLET_NAME,
            crate::util::haul_utils::HAUL_PALLET_NAME,
            crate::util::kv_utils::KV_PALLET_NAME,
            crate::util::manifest_utils::MANIFEST_PALLET_NAME,
            crate::util::tag_utils::TAGS_PALLET_NAME,
            crate::util::redaction_utils::REDACTIONS_PALLET_NAME,
        ];

        for name in built_in {
            assert!(validate_pallet_name(name).is_ok(), "built-in name refused: {}", name);

            for wire in [name.to_string(), format!("{}{}", META_QUALIFIER, name)] {
                assert_eq!(PalletRef::parse(&wire).unwrap().to_wire(), wire);
            }
        }

        for wire in ["feature/x", "v1.2", "@x.con"] {
            assert_eq!(PalletRef::parse(wire).unwrap().to_wire(), wire);
        }
    }

    /// A ref file under a name the grammar refuses is never listed as a pallet: the listing fails
    /// naming it. Valid neighbours that share a prefix list as before.
    #[test]
    fn a_ref_file_with_an_invalid_name_fails_the_listing_naming_it() {
        let (root, _scope) = scratch("invalid-ref-entry");
        update_pallet_head("main", None, &hash('a'), &RefPreconditions::NONE).unwrap();
        update_pallet_head("mainline", None, &hash('b'), &RefPreconditions::NONE).unwrap();
        assert_eq!(list_pallets_in(PalletNamespace::User).unwrap(), vec!["main", "mainline"]);

        let folder = get_pallets_folder().join("feature");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("X"), format!("{}\n", hash('c'))).unwrap();

        let error = list_pallets_in(PalletNamespace::User).unwrap_err();
        assert!(
            error.contains("\"feature/X\" is not a valid pallet name")
                && error.contains("does not name a valid pallet"),
            "{}",
            error
        );
        assert!(all_pallet_refs().is_err(), "the reachable-ref set must not skip the entry either");
        assert!(
            error.contains("Rename it to a valid pallet name"),
            "the way out is named: {}",
            error
        );

        // The named way out: renamed to a valid name, the entry lists as that pallet.
        file_utils::rename(folder.join("X"), folder.join("x2")).unwrap();
        assert_eq!(
            list_pallets_in(PalletNamespace::User).unwrap(),
            vec!["feature/x2", "main", "mainline"]
        );

        let _ = file_utils::remove_dir_all(&root);
    }

    /// The files a file browser leaves in any folder it opens are not ref files and never valid
    /// pallet names, so the listing passes over them at every level instead of failing on them.
    #[test]
    fn os_litter_in_the_pallets_folder_is_not_a_pallet() {
        let (root, _scope) = scratch("pallet-os-litter");
        update_pallet_head("feature/x", None, &hash('a'), &RefPreconditions::NONE).unwrap();

        let folder = get_pallets_folder();
        for litter in [
            folder.join(".DS_Store"),
            folder.join("feature").join(".DS_Store"),
            folder.join("Thumbs.db"),
        ] {
            std::fs::write(litter, b"\0\0\0\x01Bud1").unwrap();
        }

        assert_eq!(list_pallets_in(PalletNamespace::User).unwrap(), vec!["feature/x"]);

        let _ = file_utils::remove_dir_all(&root);
    }

    /// The temp an atomic ref write stages beside the ref is never a pallet name, in either
    /// namespace or under a nested name, and the recognizer the listing skips by accepts exactly
    /// that spelling.
    #[test]
    fn a_ref_write_temp_is_never_a_pallet_name() {
        let (root, _scope) = scratch("temp-spelling");
        for (namespace, name) in [
            (PalletNamespace::User, "main"),
            (PalletNamespace::User, "a-b/x"),
            (PalletNamespace::Meta, "office"),
        ] {
            let temp = file_utils::temp_path_for(&get_pallet_ref_path(namespace, name)).unwrap();
            let temp_name = temp.file_name().unwrap().to_str().unwrap().to_string();
            let sibling = match name.rsplit_once('/') {
                Some((parent, _)) => format!("{}/{}", parent, temp_name),
                None => temp_name.clone(),
            };
            assert!(
                validate_pallet_name(&sibling).is_err(),
                "a temp must never be a pallet name: {}",
                sibling
            );
            assert_eq!(
                file_utils::staged_temp_base(&temp_name),
                name.rsplit('/').next(),
                "the recognizer must accept {} as a temp of its ref",
                temp_name
            );
        }

        for not_a_temp in [
            "main",
            "main.tmp1-2",
            "main.tmp~",
            "main.tmp~1-",
            "main.tmp~-2",
            ".tmp~1-2",
            "main.tmp~1-2x",
            "main.tmp~1",
        ] {
            assert_eq!(
                file_utils::staged_temp_base(not_a_temp),
                None,
                "the recognizer must refuse {}",
                not_a_temp
            );
        }

        let _ = file_utils::remove_dir_all(&root);
    }

    /// What a ref write killed between its temp write and its rename leaves beside the ref, at the
    /// top level and under a nested name, is neither listed as a pallet nor counted as a ref.
    #[test]
    fn a_killed_ref_write_leaves_no_pallet_behind() {
        let (root, _scope) = scratch("temp-litter");
        update_pallet_head("main", None, &hash('a'), &RefPreconditions::NONE).unwrap();
        update_pallet_head("a-b/x", None, &hash('b'), &RefPreconditions::NONE).unwrap();

        for name in ["main", "a-b/x"] {
            let temp = file_utils::temp_path_for(&get_pallet_ref_path(PalletNamespace::User, name))
                .unwrap();
            std::fs::write(&temp, format!("{}\n", hash('c'))).unwrap();
        }

        assert_eq!(list_pallets_in(PalletNamespace::User).unwrap(), vec!["a-b/x", "main"]);
        let refs = all_pallet_refs().unwrap();
        assert!(
            refs.iter().all(|(_, head)| *head != hash('c')),
            "a temp's head must not be a ref: {:?}",
            refs
        );
        assert_eq!(refs.len(), 2, "{:?}", refs);

        let _ = file_utils::remove_dir_all(&root);
    }

    /// A pallet whose name is a temp name under the old `.tmp<pid>-<n>` spelling survives a write
    /// to its sibling: the write's temp can no longer be that pallet's ref file. Other tests in this
    /// process draw from the same counter, so the victims cover a window of values, and an attempt
    /// counts only if the counter read after the write shows the write drew inside that window.
    /// Under a loaded full run concurrent tests can draw past the window on many attempts in a
    /// row, so there are enough attempts for one to land.
    #[test]
    fn a_ref_write_never_consumes_a_neighbouring_pallet() {
        let (root, _scope) = scratch("temp-clobber");
        update_pallet_head("x", None, &hash('a'), &RefPreconditions::NONE).unwrap();
        let next_write_id = || {
            let probe = file_utils::temp_path_for(&get_pallet_ref_path(PalletNamespace::User, "x"))
                .unwrap();
            probe
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .rsplit_once('-')
                .unwrap()
                .1
                .parse::<u64>()
                .unwrap()
                + 1
        };

        let mut certified = false;
        for attempt in 0..64u64 {
            let next = next_write_id();
            let victims: Vec<String> =
                (next..next + 64).map(|n| format!("x.tmp{}-{}", std::process::id(), n)).collect();
            for victim in &victims {
                validate_pallet_name(victim).unwrap();
                std::fs::write(
                    get_pallet_ref_path(PalletNamespace::User, victim),
                    format!("{}\n", hash('c')),
                )
                .unwrap();
            }

            let (old, new) =
                if attempt % 2 == 0 { (hash('a'), hash('b')) } else { (hash('b'), hash('a')) };
            update_pallet_head("x", Some(&old), &new, &RefPreconditions::NONE).unwrap();
            let in_window = next_write_id() <= next + 64;

            let listed = list_pallets_in(PalletNamespace::User).unwrap();
            for victim in &victims {
                assert!(listed.contains(victim), "the pallet {} must survive a write to x", victim);
                assert_eq!(get_pallet_head(victim).unwrap().as_deref(), Some(hash('c').as_str()));
                file_utils::remove_file(get_pallet_ref_path(PalletNamespace::User, victim))
                    .unwrap();
            }
            assert_eq!(get_pallet_head("x").unwrap().as_deref(), Some(new.as_str()));

            if in_window {
                certified = true;
                break;
            }
        }
        assert!(certified, "the write never drew a counter value inside the victims' window");

        let _ = file_utils::remove_dir_all(&root);
    }

    /// The listing skips only the exact temp spelling of a valid ref name: a ref file whose name
    /// merely contains `~`, looks like a temp without being one, or is a temp of a name the
    /// grammar refuses, still fails the listing naming it.
    #[test]
    fn a_name_that_only_resembles_a_temp_still_fails_the_listing() {
        for impostor in ["x~", "main.tmp~1-", "Main.tmp~1-2", "-x.tmp~1-1", "bad name.tmp~3-4"] {
            let (root, _scope) = scratch("temp-impostor");
            update_pallet_head("main", None, &hash('a'), &RefPreconditions::NONE).unwrap();
            std::fs::write(get_pallets_folder().join(impostor), format!("{}\n", hash('c')))
                .unwrap();

            let error = list_pallets_in(PalletNamespace::User).unwrap_err();
            assert!(
                error.contains(&format!("\"{}\" is not a valid pallet name", impostor))
                    && error.contains("does not name a valid pallet"),
                "{}",
                error
            );

            let _ = file_utils::remove_dir_all(&root);
        }
    }

    #[test]
    fn pallet_ref_parses_and_round_trips() {
        // Bare names are user pallets; the `@` qualifier selects the meta namespace.
        let user = PalletRef::parse("main").unwrap();
        assert_eq!(user, PalletRef::user("main"));
        assert_eq!(user.namespace, PalletNamespace::User);
        assert_eq!(user.to_wire(), "main");

        let meta = PalletRef::parse("@office").unwrap();
        assert_eq!(meta, PalletRef::meta("office"));
        assert_eq!(meta.namespace, PalletNamespace::Meta);
        assert_eq!(meta.to_wire(), "@office");

        // A subfoldered user name keeps its slashes and stays in the user namespace.
        let nested = PalletRef::parse("feature/x").unwrap();
        assert_eq!(nested.namespace, PalletNamespace::User);
        assert_eq!(nested.to_wire(), "feature/x");
    }

    #[test]
    fn pallet_ref_rejects_invalid_bare_names() {
        // The qualifier alone, or an otherwise invalid bare name, is not a valid ref.
        for reference in ["@", "@ ", "with space", "@a//b"] {
            assert!(PalletRef::parse(reference).is_err(), "expected invalid: {}", reference);
        }
    }

    /// The undo entry of deleting `name` at `head`.
    fn deleting(name: &str, head: &str) -> crate::util::journal_utils::JournalEntry {
        crate::util::journal_utils::delete_entry_for_test(name, head)
    }

    fn witness(pallet: &str, head: &str) -> RefPreconditions {
        RefPreconditions {
            office: OfficePrecondition::NotConsumed,
            anchor: AnchorPrecondition::NotConsumed,
            pallets: PalletsPrecondition::Witness {
                pallet: pallet.to_string(),
                head: head.to_string(),
            },
        }
    }

    /// A parcel on `parent`, so a head on it descends from `parent`.
    pub(crate) fn child_of(parent: &str, tag: &str) -> String {
        use crate::builder::object::loose_object_builder::LooseObjectBuilder;
        use crate::model::tree_item::TreeItem;

        let mut tree = LooseObjectBuilder::build_tree(&TreeItem::new(
            String::new(),
            String::new(),
            crate::enums::dir_entry_type::DirEntryType::Tree,
        ));
        tree.store().unwrap();

        let mut parcel = LooseObjectBuilder::build_parcel(&crate::model::parcel::Parcel {
            tree_hash: tree.hash.clone(),
            parents: vec![parent.to_string()],
            actions: Vec::new(),
            description: Some(tag.to_string()),
        });
        parcel.store().unwrap();
        parcel.hash
    }

    /// The tombstones a removal in a served root leaves, and the rule they put on re-creating the
    /// name.
    mod tombstones {
        use super::*;
        use crate::util::tombstone_utils;
        use std::collections::BTreeMap;

        #[test]
        fn a_removal_in_a_served_root_leaves_a_tombstone_and_one_in_an_unserved_root_none() {
            let (root, _scope) = scratch("tombstone-left");
            update_pallet_head("kept", None, &hash('a'), &RefPreconditions::NONE).unwrap();
            update_pallet_head("gone", None, &hash('b'), &RefPreconditions::NONE).unwrap();

            remove_pallet_head_in(
                PalletNamespace::User,
                "kept",
                &hash('a'),
                &RefPreconditions::NONE,
                Some(&deleting("kept", &hash('a'))),
            )
            .unwrap();
            assert!(
                tombstone_utils::read_tombstones().unwrap().is_empty(),
                "a root never served keeps no tombstones"
            );

            assert!(tombstone_utils::mark_served(false).unwrap());
            remove_pallet_head_in(
                PalletNamespace::User,
                "gone",
                &hash('b'),
                &RefPreconditions::NONE,
                None,
            )
            .unwrap();

            assert_eq!(get_pallet_head("gone").unwrap(), None);
            assert_eq!(
                tombstone_utils::read_tombstones().unwrap().named,
                BTreeMap::from([("gone".to_string(), hash('b'))])
            );
            let _ = file_utils::remove_dir_all(&root);
        }

        #[test]
        fn a_removal_with_no_undo_entry_is_refused_in_a_root_never_served() {
            let (root, _scope) = scratch("tombstone-unserved");
            update_pallet_head("gone", None, &hash('a'), &RefPreconditions::NONE).unwrap();

            let refused = remove_pallet_head_in(
                PalletNamespace::User,
                "gone",
                &hash('a'),
                &RefPreconditions::NONE,
                None,
            )
            .unwrap_err();

            assert!(refused.to_string().contains("never been served"), "{}", refused);
            assert_eq!(get_pallet_head("gone").unwrap(), Some(hash('a')), "nothing was removed");
            let _ = file_utils::remove_dir_all(&root);
        }

        #[test]
        fn a_refused_removal_leaves_the_tombstones_as_they_were() {
            let (root, _scope) = scratch("tombstone-refused");
            update_pallet_head("gone", None, &hash('a'), &RefPreconditions::NONE).unwrap();
            assert!(tombstone_utils::mark_served(false).unwrap());

            let refused = remove_pallet_head_in(
                PalletNamespace::User,
                "gone",
                &hash('b'),
                &RefPreconditions::NONE,
                None,
            );

            assert!(matches!(refused, Err(RefUpdateError::Moved(_))), "{:?}", refused);
            assert!(tombstone_utils::read_tombstones().unwrap().is_empty());
            let _ = file_utils::remove_dir_all(&root);
        }

        /// Revert: read an absent served mark as never served → the removal is made with no
        /// tombstone (an undo entry is passed, so "never served" does not refuse it) → red.
        #[test]
        fn a_removal_beside_tombstones_whose_mark_was_lost_is_refused_as_damage() {
            let (root, _scope) = deleted_in_a_served_root("tombstone-mark-lost");
            update_pallet_head("other", None, &hash('b'), &RefPreconditions::NONE).unwrap();
            crate::util::file_utils::remove_file(tombstone_utils::served_path()).unwrap();

            let refused = remove_pallet_head_in(
                PalletNamespace::User,
                "other",
                &hash('b'),
                &RefPreconditions::NONE,
                Some(&deleting("other", &hash('b'))),
            )
            .unwrap_err();

            let refused = refused.to_string();
            assert!(
                crate::error::deframe(&refused)
                    .is_some_and(|(code, _, _)| code == "tombstones_damaged"),
                "{}",
                refused
            );
            assert_eq!(get_pallet_head("other").unwrap(), Some(hash('b')), "nothing was removed");
            let _ = file_utils::remove_dir_all(&root);
        }

        /// A served root holding pallet "gone" at `hash('b')`, after "first" (at `hash('a')`) was
        /// removed with its undo entry: the journal and the tombstone list both hold an entry, so
        /// a put-back that wrote them empty is told apart from one that wrote them back.
        fn one_removal_recorded(
            name: &str,
        ) -> (
            PathBuf,
            StorageRootScope,
            Option<crate::util::journal_utils::JournalEntry>,
            tombstone_utils::Tombstones,
        ) {
            let (root, scope) = scratch(name);
            update_pallet_head("first", None, &hash('a'), &RefPreconditions::NONE).unwrap();
            update_pallet_head("gone", None, &hash('b'), &RefPreconditions::NONE).unwrap();
            assert!(tombstone_utils::mark_served(false).unwrap());
            remove_pallet_head_in(
                PalletNamespace::User,
                "first",
                &hash('a'),
                &RefPreconditions::NONE,
                Some(&deleting("first", &hash('a'))),
            )
            .unwrap();

            let journal = crate::util::journal_utils::peek().unwrap();
            let tombstones = tombstone_utils::read_tombstones().unwrap();
            assert_eq!(journal, Some(deleting("first", &hash('a'))));
            assert_eq!(tombstones.named, BTreeMap::from([("first".to_string(), hash('a'))]));

            (root, scope, journal, tombstones)
        }

        /// A removal whose journal append lands with an error, leaving a taint standing, puts the
        /// journal and the tombstone list back as they were read, under that taint, and leaves
        /// the ref standing.
        /// Revert: either put-back an ordinary write (refused by the standing taint), or the
        /// append not putting back its own write → the delete entry or the tombstone stays → red.
        #[test]
        fn a_journal_append_that_lands_with_an_error_puts_both_records_back_under_its_taint() {
            let (root, _scope, journal, tombstones) =
                one_removal_recorded("tombstone-journal-landed");
            let seam = super::meta_copy::land_next_write_leaving_a_taint(
                &crate::util::journal_utils::path_for_test(),
            );

            let failed = remove_pallet_head_in(
                PalletNamespace::User,
                "gone",
                &hash('b'),
                &RefPreconditions::NONE,
                Some(&deleting("gone", &hash('b'))),
            );

            assert!(matches!(failed, Err(RefUpdateError::Failed(_))), "{:?}", failed);
            assert!(
                crate::util::taint_utils::read_taints(&forklift_root()).unwrap().standing(),
                "the failed append's taint stands"
            );
            assert_eq!(
                crate::util::journal_utils::peek().unwrap(),
                journal,
                "the delete entry is put back out"
            );
            assert_eq!(
                tombstone_utils::read_tombstones().unwrap(),
                tombstones,
                "the tombstone is put back out"
            );
            drop(seam);
            assert_eq!(get_pallet_head("gone").unwrap(), Some(hash('b')), "nothing was removed");
            let _ = file_utils::remove_dir_all(&root);
        }

        /// A removal whose tombstone write lands with an error, leaving a taint standing, puts the
        /// list back as it was read and appends nothing to the journal.
        /// Revert: return the write's error with no put-back → the tombstone stays → red.
        #[test]
        fn a_tombstone_write_that_lands_with_an_error_puts_the_list_back_under_its_taint() {
            let (root, _scope, journal, tombstones) =
                one_removal_recorded("tombstone-write-landed");
            let seam = super::meta_copy::land_next_write_leaving_a_taint(
                &tombstone_utils::tombstones_path(),
            );

            let failed = remove_pallet_head_in(
                PalletNamespace::User,
                "gone",
                &hash('b'),
                &RefPreconditions::NONE,
                Some(&deleting("gone", &hash('b'))),
            );

            assert!(matches!(failed, Err(RefUpdateError::Failed(_))), "{:?}", failed);
            assert!(
                crate::util::taint_utils::read_taints(&forklift_root()).unwrap().standing(),
                "the failed write's taint stands"
            );
            assert_eq!(
                tombstone_utils::read_tombstones().unwrap(),
                tombstones,
                "the tombstone is put back out"
            );
            assert_eq!(
                crate::util::journal_utils::peek().unwrap(),
                journal,
                "nothing was appended"
            );
            drop(seam);
            assert_eq!(get_pallet_head("gone").unwrap(), Some(hash('b')), "nothing was removed");
            let _ = file_utils::remove_dir_all(&root);
        }

        /// A ref, or its copy, that cannot be unlinked puts the journal and the tombstone list back
        /// as they were read, and the ref stands; skipped as root, which unlinks anyway. A copy
        /// that cannot be unlinked stops the removal before the ref.
        /// Revert: drop either put-back after the ref's unlink → its record keeps the removal → red.
        /// Revert: go on to the ref after the copy's error → the ref is gone → red.
        #[cfg(unix)]
        #[test]
        fn a_ref_or_a_copy_that_cannot_be_unlinked_puts_both_records_back() {
            use std::os::unix::fs::PermissionsExt;

            for copy in [false, true] {
                let (root, _scope, journal, tombstones) = one_removal_recorded(match copy {
                    false => "tombstone-unlink-refused",
                    true => "tombstone-copy-unlink-refused",
                });
                let folder = match copy {
                    false => get_namespace_folder(PalletNamespace::User),
                    true => forklift_root().join(FOLDER_NAME_PALLETS_COPY_ROOT),
                };

                std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o555)).unwrap();
                let failed = remove_pallet_head_in(
                    PalletNamespace::User,
                    "gone",
                    &hash('b'),
                    &RefPreconditions::NONE,
                    Some(&deleting("gone", &hash('b'))),
                );
                std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();

                if unsafe { libc::geteuid() } != 0 {
                    assert!(matches!(&failed, Err(RefUpdateError::Failed(_))), "{:?}", failed);
                    assert_eq!(
                        crate::util::journal_utils::peek().unwrap(),
                        journal,
                        "the delete entry is put back out"
                    );
                    assert_eq!(
                        tombstone_utils::read_tombstones().unwrap(),
                        tombstones,
                        "the tombstone is put back out"
                    );
                    assert_eq!(
                        get_pallet_head("gone").unwrap(),
                        Some(hash('b')),
                        "the ref was not removed"
                    );
                    match copy {
                        true => {
                            assert!(failed.unwrap_err().to_string().starts_with(
                                "Pallet \"gone\" was not removed, since removing its ref's copy failed: Error while removing the copy file \""
                            ));
                            assert!(
                                DurablePath::pallet_copy("gone").as_path().is_file(),
                                "the copy stands"
                            );
                        }
                        false => assert!(
                            !DurablePath::pallet_copy("gone").as_path().exists(),
                            "the copy went first"
                        ),
                    }
                }

                let _ = file_utils::remove_dir_all(&root);
            }
        }

        /// A copy whose folder sync fails records the copy alone in the taint and stops the
        /// removal before the ref: the journal and the tombstone list go back as they were read,
        /// and heal resolves the removed copy, leaving the ref standing.
        /// Revert: unlink the ref before the copy → the ref is gone → red.
        /// Unix only: a folder sync is a no-op elsewhere, so none can fail.
        #[cfg(unix)]
        #[test]
        fn a_copy_whose_folder_sync_fails_stops_the_removal_before_the_ref() {
            let (root, _scope, journal, tombstones) = one_removal_recorded("tombstone-copy-sync");
            // Taken before the taint stands, since storing the stub parcel is refused under it.
            let head = hash('b');
            let entry = deleting("gone", &head);
            let _serial = crate::util::taint_utils::ACTIVATION_TEST_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            crate::util::taint_utils::activate();

            let failed = {
                let _fault = file_utils::SyncDirFaultGuard::failing_exactly(
                    &forklift_root().join(FOLDER_NAME_PALLETS_COPY_ROOT),
                );
                remove_pallet_head_in(
                    PalletNamespace::User,
                    "gone",
                    &head,
                    &RefPreconditions::NONE,
                    Some(&entry),
                )
            };

            assert!(matches!(failed, Err(RefUpdateError::Failed(_))), "{:?}", failed);
            assert_eq!(
                get_pallet_head("gone").unwrap(),
                Some(head.clone()),
                "the removal stopped before the ref"
            );
            assert_eq!(
                crate::util::journal_utils::peek().unwrap(),
                journal,
                "the delete entry is put back out"
            );
            assert_eq!(
                tombstone_utils::read_tombstones().unwrap(),
                tombstones,
                "the tombstone is put back out"
            );
            assert_eq!(
                crate::util::taint_utils::read_taints(&forklift_root()).unwrap().recorded,
                [PathBuf::from("pallets-copy/gone")].into_iter().collect(),
                "the removed copy alone is recorded"
            );

            let runtime =
                tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime
                .block_on(crate::util::recovery_utils::run(None))
                .expect("heal resolves the removed copy");
            assert!(
                crate::util::taint_utils::read_taints(&forklift_root())
                    .unwrap()
                    .recorded
                    .is_empty(),
                "nothing remains recorded"
            );
            assert_eq!(
                get_pallet_head("gone").unwrap(),
                Some(head),
                "heal leaves the ref standing"
            );

            let _ = file_utils::remove_dir_all(&root);
        }

        /// A link at the copy path refuses the removal before anything is written, naming the
        /// path with a removal's way out.
        /// Revert: skip the up-front judgment of the copy path → the link is unlinked and the
        /// pallet removed → red.
        #[cfg(unix)]
        #[test]
        fn a_link_at_the_copy_path_refuses_the_removal_with_nothing_changed() {
            let (root, _scope, journal, tombstones) = one_removal_recorded("tombstone-copy-link");
            let copy = DurablePath::pallet_copy("gone");
            let target = root.join("elsewhere");
            std::fs::write(&target, "kept\n").unwrap();
            file_utils::remove_file(copy.as_path()).unwrap();
            std::os::unix::fs::symlink(&target, copy.as_path()).unwrap();

            let refused = remove_pallet_head_in(
                PalletNamespace::User,
                "gone",
                &hash('b'),
                &RefPreconditions::NONE,
                Some(&deleting("gone", &hash('b'))),
            );

            assert_eq!(
                refused,
                Err(RefUpdateError::Failed(format!(
                    "Refusing to remove pallet \"gone\" with its ref's copy: a link stands where the copy must go (\"{}\"). Nothing \
                was changed. Move it out of the pallets-copy folder, and run the command again.",
                    std::path::absolute(copy.as_path()).unwrap().to_string_lossy()
                )))
            );
            assert_eq!(get_pallet_head("gone").unwrap(), Some(hash('b')), "nothing was removed");
            assert_eq!(
                crate::util::journal_utils::peek().unwrap(),
                journal,
                "nothing was appended"
            );
            assert_eq!(
                tombstone_utils::read_tombstones().unwrap(),
                tombstones,
                "no tombstone was written"
            );
            assert!(
                std::fs::symlink_metadata(copy.as_path()).unwrap().file_type().is_symlink(),
                "the link stands"
            );
            assert_eq!(std::fs::read(&target).unwrap(), b"kept\n");

            let _ = file_utils::remove_dir_all(&root);
        }

        /// A served root with pallet "gone" deleted at `hash('a')`.
        fn deleted_in_a_served_root(name: &str) -> (PathBuf, StorageRootScope) {
            let (root, scope) = scratch(name);
            update_pallet_head("gone", None, &hash('a'), &RefPreconditions::NONE).unwrap();
            assert!(tombstone_utils::mark_served(false).unwrap());
            remove_pallet_head_in(
                PalletNamespace::User,
                "gone",
                &hash('a'),
                &RefPreconditions::NONE,
                None,
            )
            .unwrap();

            (root, scope)
        }

        #[test]
        fn a_re_creation_whose_write_did_not_land_keeps_the_tombstone() {
            let (root, _scope) = deleted_in_a_served_root("tombstone-unlanded");
            let on_it = child_of(&hash('a'), "on it");
            std::fs::create_dir_all(get_pallet_ref_path(PalletNamespace::User, "gone")).unwrap();

            let refused = recreate_pallet_head("gone", &on_it, &RefPreconditions::NONE, &hash('a'));

            assert!(matches!(&refused, Err(RefUpdateError::Failed(_))), "{:?}", refused);
            assert_eq!(
                tombstone_utils::tombstone_heads().unwrap(),
                vec![hash('a')],
                "the tombstone stands"
            );
            let _ = file_utils::remove_dir_all(&root);
        }

        #[test]
        fn creating_a_tombstoned_name_without_acknowledging_it_is_refused() {
            let (root, _scope) = deleted_in_a_served_root("tombstone-unacknowledged");
            let on_it = child_of(&hash('a'), "on it");

            let refused =
                update_pallet_head("gone", None, &on_it, &RefPreconditions::NONE).unwrap_err();

            assert!(
                matches!(&refused, RefUpdateError::Deleted { acknowledged: false, .. }),
                "{:?}",
                refused
            );
            assert!(refused.to_string().contains("forklift pallet restore gone"), "{}", refused);
            assert_eq!(get_pallet_head("gone").unwrap(), None);
            assert_eq!(
                tombstone_utils::tombstone_heads().unwrap(),
                vec![hash('a')],
                "the tombstone stands"
            );
            let _ = file_utils::remove_dir_all(&root);
        }

        #[test]
        fn an_acknowledged_creation_that_does_not_descend_from_the_tombstone_is_refused() {
            let (root, _scope) = deleted_in_a_served_root("tombstone-unrelated");

            let refused =
                recreate_pallet_head("gone", &hash('z'), &RefPreconditions::NONE, &hash('a'))
                    .unwrap_err();
            assert!(
                matches!(&refused, RefUpdateError::Deleted { acknowledged: true, .. }),
                "{:?}",
                refused
            );

            let refused =
                recreate_pallet_head("gone", &hash('a'), &RefPreconditions::NONE, &hash('z'))
                    .unwrap_err();
            assert!(
                matches!(&refused, RefUpdateError::Deleted { acknowledged: false, .. }),
                "another head acknowledges nothing: {:?}",
                refused
            );

            assert_eq!(get_pallet_head("gone").unwrap(), None);
            let _ = file_utils::remove_dir_all(&root);
        }

        #[test]
        fn an_acknowledged_creation_on_the_tombstone_lands_and_clears_it() {
            let (root, _scope) = deleted_in_a_served_root("tombstone-cleared");
            let on_it = child_of(&hash('a'), "on it");

            recreate_pallet_head("gone", &on_it, &RefPreconditions::NONE, &hash('a')).unwrap();

            assert_eq!(get_pallet_head("gone").unwrap(), Some(on_it));
            assert!(
                tombstone_utils::read_tombstones().unwrap().is_empty(),
                "the re-creation clears the tombstone"
            );
            let _ = file_utils::remove_dir_all(&root);
        }

        #[test]
        fn a_name_with_no_tombstone_is_created_as_ever_in_a_served_root() {
            let (root, _scope) = deleted_in_a_served_root("tombstone-other-name");

            update_pallet_head("fresh", None, &hash('z'), &RefPreconditions::NONE).unwrap();

            assert_eq!(get_pallet_head("fresh").unwrap(), Some(hash('z')));
            assert_eq!(tombstone_utils::tombstone_heads().unwrap(), vec![hash('a')]);
            let _ = file_utils::remove_dir_all(&root);
        }

        #[test]
        fn a_restore_brings_the_pallet_back_at_its_tombstone_and_clears_it() {
            let (root, _scope) = deleted_in_a_served_root("tombstone-restore");
            write_position(&BayPosition::new("gone", Some(hash('z')))).unwrap();

            let refused = tombstone_utils::restore_pallet("gone").unwrap_err();
            assert!(
                refused.contains("out of step")
                    && refused.contains("\"forklift pallet restore gone\" again"),
                "{}",
                refused
            );
            assert_eq!(get_pallet_head("gone").unwrap(), None, "nothing was restored");

            // A bay at exactly the tombstone's head is put back in step by the restore.
            write_position(&BayPosition::new("gone", Some(hash('a')))).unwrap();
            assert_eq!(tombstone_utils::restore_pallet("gone").unwrap(), hash('a'));

            assert_eq!(get_pallet_head("gone").unwrap(), Some(hash('a')));
            assert!(tombstone_utils::read_tombstones().unwrap().is_empty());

            let refused = tombstone_utils::restore_pallet("gone").unwrap_err();
            assert!(refused.contains("No deleted pallet \"gone\""), "{}", refused);
            let _ = file_utils::remove_dir_all(&root);
        }
    }

    /// A served root's user pallets move only forward, and its meta pallets never back to an
    /// ancestor: such a move off a head is refused, since the root's clones may rely on that head.
    mod served_moves {
        use super::*;
        use crate::util::tombstone_utils;

        /// A root with "main" at `next`, a child of `base`; served when `served`.
        fn at_next(name: &str, served: bool) -> (PathBuf, StorageRootScope, String, String) {
            let (root, scope) = scratch(name);
            let base = stub_parcel("base");
            let next = child_of(&base, "next");
            update_pallet_head("main", None, &base, &RefPreconditions::NONE).unwrap();
            update_pallet_head("main", Some(&base), &next, &RefPreconditions::NONE).unwrap();

            if served {
                assert!(tombstone_utils::mark_served(false).unwrap());
            }

            (root, scope, base, next)
        }

        // Revert: drop the refusal → the move back lands.
        #[test]
        fn a_move_back_in_a_served_root_is_refused() {
            let (root, _scope, base, next) = at_next("served-back", true);

            let refused = update_pallet_head("main", Some(&next), &base, &RefPreconditions::NONE);

            assert!(
                matches!(&refused, Err(RefUpdateError::Backward { pallet, head }) if pallet.to_wire() == "main" && *head == next),
                "{:?}",
                refused
            );
            assert_eq!(get_pallet_head("main").unwrap(), Some(next), "nothing was written");
            let _ = file_utils::remove_dir_all(&root);
        }

        // Revert: refuse whatever the mark says → the unserved root's move back is refused.
        #[test]
        fn a_move_back_in_a_root_never_served_lands() {
            let (root, _scope, base, next) = at_next("unserved-back", false);

            update_pallet_head("main", Some(&next), &base, &RefPreconditions::NONE).unwrap();

            assert_eq!(get_pallet_head("main").unwrap(), Some(base));
            let _ = file_utils::remove_dir_all(&root);
        }

        // Revert: refuse every served move → the move forward is refused.
        #[test]
        fn a_move_forward_in_a_served_root_lands() {
            let (root, _scope, _base, next) = at_next("served-forward", true);
            let after = child_of(&next, "after");

            update_pallet_head("main", Some(&next), &after, &RefPreconditions::NONE).unwrap();

            assert_eq!(get_pallet_head("main").unwrap(), Some(after));
            let _ = file_utils::remove_dir_all(&root);
        }

        /// A served root with meta pallet `name` at `next`, a child of `base`.
        fn meta_at_next(
            root_name: &str,
            name: &str,
        ) -> (PathBuf, StorageRootScope, String, String) {
            let (root, scope) = scratch(root_name);
            let base = stub_parcel("meta-base");
            let next = child_of(&base, "meta-next");
            update_meta_pallet_head(name, None, &base, &RefPreconditions::NONE).unwrap();
            update_meta_pallet_head(name, Some(&base), &next, &RefPreconditions::NONE).unwrap();
            assert!(tombstone_utils::mark_served(false).unwrap());

            (root, scope, base, next)
        }

        // Revert: exempt meta pallets again (or judge them as never backward) → the rewind lands.
        #[test]
        fn a_meta_pallet_moved_back_to_an_ancestor_in_a_served_root_is_refused() {
            let (root, _scope, base, next) = meta_at_next("served-meta-back", "kv");

            let refused =
                update_meta_pallet_head("kv", Some(&next), &base, &RefPreconditions::NONE);

            assert!(
                matches!(&refused, Err(RefUpdateError::Backward { pallet, head }) if pallet.to_wire() == "@kv" && *head == next),
                "{:?}",
                refused
            );
            assert!(refused.unwrap_err().to_string().contains("\"@kv\" off"));
            assert_eq!(get_meta_pallet_head("kv").unwrap(), Some(next), "nothing was written");
            let _ = file_utils::remove_dir_all(&root);
        }

        // Revert: hold meta pallets to the user rule (refuse whatever does not descend) → the
        // replay and the re-genesis lift are refused.
        #[test]
        fn a_meta_pallet_moved_off_its_line_in_a_served_root_lands() {
            let (root, _scope, base, next) = meta_at_next("served-meta-replay", "kv");

            // A replay: the local change carried onto a sibling line from the shared base.
            let replayed = child_of(&child_of(&base, "remote"), "replayed");
            update_meta_pallet_head("kv", Some(&next), &replayed, &RefPreconditions::NONE).unwrap();
            assert_eq!(get_meta_pallet_head("kv").unwrap(), Some(replayed));

            // The office lift after a re-genesis: a chain unrelated to the one it leaves.
            update_meta_pallet_head(
                OFFICE,
                None,
                &stub_parcel("old-office"),
                &RefPreconditions::NONE,
            )
            .unwrap();
            let regenesis = stub_parcel("new-genesis");
            update_meta_pallet_head(
                OFFICE,
                get_meta_pallet_head(OFFICE).unwrap().as_deref(),
                &regenesis,
                &RefPreconditions::NONE,
            )
            .unwrap();
            assert_eq!(get_meta_pallet_head(OFFICE).unwrap(), Some(regenesis));

            // And forward, as ever.
            let forward = child_of(&get_meta_pallet_head("kv").unwrap().unwrap(), "forward");
            update_meta_pallet_head(
                "kv",
                get_meta_pallet_head("kv").unwrap().as_deref(),
                &forward,
                &RefPreconditions::NONE,
            )
            .unwrap();
            let _ = file_utils::remove_dir_all(&root);
        }

        // Revert: drop the in-hold re-read of the mark → the move judged unserved before the lock
        // lands after the mark.
        #[test]
        fn a_mark_written_before_the_hold_refuses_the_move() {
            let (root, _scope, base, next) = at_next("served-in-hold", false);

            BEFORE_HOLD.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(|| {
                    assert!(tombstone_utils::mark_served(false).unwrap());
                }))
            });

            let refused = update_pallet_head("main", Some(&next), &base, &RefPreconditions::NONE);

            assert!(matches!(&refused, Err(RefUpdateError::Backward { .. })), "{:?}", refused);
            assert_eq!(get_pallet_head("main").unwrap(), Some(next), "nothing was written");
            let _ = file_utils::remove_dir_all(&root);
        }
    }

    #[test]
    fn removing_a_ref_unlinks_it_and_each_folder_its_nested_name_leaves_empty() {
        let (root, _scope) = scratch("remove-nested");
        update_pallet_head("team/web/x", None, &hash('a'), &RefPreconditions::NONE).unwrap();
        update_pallet_head("team/y", None, &hash('b'), &RefPreconditions::NONE).unwrap();
        let pallets =
            get_pallet_ref_path(PalletNamespace::User, "team").parent().unwrap().to_path_buf();

        remove_pallet_head_in(
            PalletNamespace::User,
            "team/web/x",
            &hash('a'),
            &RefPreconditions::NONE,
            Some(&deleting("team/web/x", &hash('a'))),
        )
        .unwrap();

        assert!(
            !pallets.join("team").join("web").exists(),
            "the emptied folder of a nested name goes with it"
        );
        assert!(pallets.join("team").join("y").is_file(), "a folder still holding a ref stays");
        assert_eq!(get_pallet_head("team/web/x").unwrap(), None);

        // Its copy goes the same way, up to but never including the copy folder.
        // Revert: prune the copy's folders up to the warehouse folder → the copy folder is gone, red.
        let copies = forklift_root().join(FOLDER_NAME_PALLETS_COPY_ROOT);
        assert!(
            !copies.join("team").join("web").exists(),
            "the emptied folder of a nested name's copy goes with it"
        );
        assert!(copies.join("team").join("y").is_file(), "a folder still holding a copy stays");

        remove_pallet_head_in(
            PalletNamespace::User,
            "team/y",
            &hash('b'),
            &RefPreconditions::NONE,
            Some(&deleting("team/y", &hash('b'))),
        )
        .unwrap();
        assert!(!pallets.join("team").exists());
        assert!(pallets.is_dir(), "the pallets folder itself is never removed");
        assert!(all_pallet_refs().unwrap().is_empty());
        assert!(!copies.join("team").exists());
        assert!(copies.is_dir(), "the copy folder itself is never removed");

        let _ = file_utils::remove_dir_all(&root);
    }

    /// A ref with no copy, from before copies or a birth whose copy write failed, is removed, and
    /// the folders of its name's copy path left empty are pruned all the same: here a folder
    /// holding only folders at the copy path, which the removal's judgment removes first.
    /// Revert: count a copy that is not there as a failed unlink → the removal fails, red.
    /// Revert: an absent copy prunes nothing → "team" stays in the copy folder, red.
    #[test]
    fn a_ref_with_no_copy_is_removed_and_its_copy_folders_pruned() {
        let (root, _scope) = scratch("remove-no-copy");
        update_pallet_head("team/x", None, &hash('a'), &RefPreconditions::NONE).unwrap();
        let copy = DurablePath::pallet_copy("team/x");
        file_utils::remove_file(copy.as_path()).unwrap();
        std::fs::create_dir_all(copy.as_path().join("y")).unwrap();

        remove_pallet_head_in(
            PalletNamespace::User,
            "team/x",
            &hash('a'),
            &RefPreconditions::NONE,
            Some(&deleting("team/x", &hash('a'))),
        )
        .unwrap();

        assert_eq!(get_pallet_head("team/x").unwrap(), None);
        let copies = forklift_root().join(FOLDER_NAME_PALLETS_COPY_ROOT);
        assert!(!copies.join("team").exists(), "the copy's emptied folder is pruned");
        assert!(copies.is_dir(), "the copy folder itself is never removed");
        let _ = file_utils::remove_dir_all(&root);
    }

    /// A removal whose folder sync fails records the removed ref's own path in the taint and
    /// nothing else.
    /// Revert: record another final path for the removal's sync → red.
    /// Unix only: a folder sync is a no-op elsewhere, so none can fail.
    #[cfg(unix)]
    #[test]
    fn a_removal_whose_folder_sync_fails_taints_the_removed_ref() {
        let (root, _scope) = scratch("remove-sync-taint");
        update_pallet_head("gone", None, &hash('a'), &RefPreconditions::NONE).unwrap();
        let _serial = crate::util::taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        crate::util::taint_utils::activate();

        let removed = {
            let _fault = file_utils::SyncDirFaultGuard::failing_exactly(&get_namespace_folder(
                PalletNamespace::User,
            ));
            remove_pallet_head_in(
                PalletNamespace::User,
                "gone",
                &hash('a'),
                &RefPreconditions::NONE,
                Some(&deleting("gone", &hash('a'))),
            )
        };

        assert!(removed.is_err(), "{:?}", removed);
        assert_eq!(get_pallet_head("gone").unwrap(), None, "the ref is unlinked before the sync");
        assert_eq!(
            crate::util::taint_utils::read_taints(&forklift_root()).unwrap().recorded,
            [PathBuf::from("pallets/gone")].into_iter().collect(),
            "the removed ref alone is recorded"
        );

        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn a_removal_is_logged_with_no_new_head() {
        let (root, _scope) = scratch("remove-log");
        update_pallet_head("gone", None, &hash('a'), &RefPreconditions::NONE).unwrap();
        start_write_log();

        remove_pallet_head_in(
            PalletNamespace::User,
            "gone",
            &hash('a'),
            &RefPreconditions::NONE,
            Some(&deleting("gone", &hash('a'))),
        )
        .unwrap();

        assert_eq!(take_write_log(), vec![("gone".to_string(), Some(hash('a')), None)]);
        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn a_removal_refuses_a_meta_pallet_a_moved_ref_and_a_missing_one() {
        let (root, _scope) = scratch("remove-refusals");
        update_pallet_head("main", None, &hash('a'), &RefPreconditions::NONE).unwrap();
        update_meta_pallet_head("tags", None, &hash('b'), &RefPreconditions::NONE).unwrap();

        let meta = remove_pallet_head_in(
            PalletNamespace::Meta,
            "tags",
            &hash('b'),
            &RefPreconditions::NONE,
            Some(&deleting("tags", &hash('b'))),
        );
        assert!(
            matches!(&meta, Err(RefUpdateError::Failed(message)) if message.contains("never removed")),
            "{:?}",
            meta
        );
        assert_eq!(get_meta_pallet_head("tags").unwrap(), Some(hash('b')));

        let moved = remove_pallet_head_in(
            PalletNamespace::User,
            "main",
            &hash('c'),
            &RefPreconditions::NONE,
            Some(&deleting("main", &hash('c'))),
        );
        assert!(
            matches!(&moved, Err(RefUpdateError::Moved(m)) if m.found == Some(hash('a'))),
            "{:?}",
            moved
        );
        assert_eq!(get_pallet_head("main").unwrap(), Some(hash('a')));

        let missing = remove_pallet_head_in(
            PalletNamespace::User,
            "absent",
            &hash('a'),
            &RefPreconditions::NONE,
            Some(&deleting("absent", &hash('a'))),
        );
        assert!(
            matches!(&missing, Err(RefUpdateError::Moved(m)) if m.found.is_none()),
            "{:?}",
            missing
        );

        // The entry is what roots the removed head, so one recording another removal is refused.
        for entry in [deleting("other", &hash('a')), deleting("main", &hash('c'))] {
            let unrecorded = remove_pallet_head_in(
                PalletNamespace::User,
                "main",
                &hash('a'),
                &RefPreconditions::NONE,
                Some(&entry),
            );
            assert!(
                matches!(&unrecorded, Err(RefUpdateError::Failed(message)) if message.contains("does not record")),
                "{:?}",
                unrecorded
            );
        }
        assert_eq!(get_pallet_head("main").unwrap(), Some(hash('a')));
        assert_eq!(crate::util::journal_utils::peek().unwrap(), None, "nothing is journaled");

        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn a_witness_precondition_refuses_once_its_pallet_moved_and_lands_while_it_holds() {
        let (root, _scope) = scratch("remove-witness");
        update_pallet_head("victim", None, &hash('a'), &RefPreconditions::NONE).unwrap();
        update_pallet_head("holder", None, &hash('a'), &RefPreconditions::NONE).unwrap();
        update_pallet_head("holder", Some(&hash('a')), &hash('c'), &RefPreconditions::NONE)
            .unwrap();

        let refused = remove_pallet_head_in(
            PalletNamespace::User,
            "victim",
            &hash('a'),
            &witness("holder", &hash('a')),
            Some(&deleting("victim", &hash('a'))),
        );
        assert_eq!(
            refused,
            Err(RefUpdateError::WitnessMoved {
                pallet: "holder".to_string(),
                expected: hash('a'),
                found: Some(hash('c')),
            })
        );
        assert_eq!(
            get_pallet_head("victim").unwrap(),
            Some(hash('a')),
            "a refused removal writes nothing"
        );

        // An absent witness is a moved one too.
        let gone = remove_pallet_head_in(
            PalletNamespace::User,
            "victim",
            &hash('a'),
            &witness("nobody", &hash('a')),
            Some(&deleting("victim", &hash('a'))),
        );
        assert!(matches!(gone, Err(RefUpdateError::WitnessMoved { found: None, .. })));

        // The same precondition guards an ordinary write.
        let write = update_pallet_head(
            "victim",
            Some(&hash('a')),
            &hash('d'),
            &witness("holder", &hash('a')),
        );
        assert!(matches!(write, Err(RefUpdateError::WitnessMoved { .. })));

        remove_pallet_head_in(
            PalletNamespace::User,
            "victim",
            &hash('a'),
            &witness("holder", &hash('c')),
            Some(&deleting("victim", &hash('a'))),
        )
        .unwrap();
        assert_eq!(get_pallet_head("victim").unwrap(), None);
        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn a_sparse_warehouse_records_the_removed_head_in_the_fetched_heads_ledger() {
        let (root, _scope) = scratch("remove-ledger");
        update_pallet_head("full", None, &hash('a'), &RefPreconditions::NONE).unwrap();
        update_pallet_head("sparse", None, &hash('b'), &RefPreconditions::NONE).unwrap();

        remove_pallet_head_in(
            PalletNamespace::User,
            "full",
            &hash('a'),
            &RefPreconditions::NONE,
            Some(&deleting("full", &hash('a'))),
        )
        .unwrap();
        assert!(
            crate::util::fetch_ledger::read_ledger().unwrap().is_empty(),
            "a full warehouse keeps no ledger"
        );

        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Sparse,
        );
        crate::util::scope_utils::set_fetch_scope(
            &crate::util::scope_utils::PathScope::from_prefixes(["src"]),
        )
        .unwrap();
        // A removal refused for want of anything to root its head writes nothing first.
        remove_pallet_head_in(
            PalletNamespace::User,
            "sparse",
            &hash('b'),
            &RefPreconditions::NONE,
            None,
        )
        .unwrap_err();
        assert!(
            crate::util::fetch_ledger::read_ledger().unwrap().is_empty(),
            "a refused removal records nothing"
        );

        remove_pallet_head_in(
            PalletNamespace::User,
            "sparse",
            &hash('b'),
            &RefPreconditions::NONE,
            Some(&deleting("sparse", &hash('b'))),
        )
        .unwrap();

        let ledger = crate::util::fetch_ledger::read_ledger().unwrap();
        assert!(
            ledger.iter().any(|entry| entry.head == hash('b') && entry.pallet == "sparse"),
            "{:?}",
            ledger
        );
        let _ = file_utils::remove_dir_all(&root);
    }

    #[test]
    fn a_folder_where_a_ref_must_go_refuses_the_create_and_never_reads_as_a_pallet() {
        let (root, _scope) = scratch("folder-in-the-way");
        update_pallet_head("team/x", None, &hash('a'), &RefPreconditions::NONE).unwrap();

        // "team" is a folder holding another ref: it reads as no pallet, never as an unborn one
        // that shadows the folder, and creating it refuses naming the folder.
        assert!(!does_pallet_exist("team").unwrap());
        assert_eq!(all_pallet_refs().unwrap(), vec![(PalletRef::user("team/x"), hash('a'))]);

        let folder =
            std::path::absolute(get_pallet_ref_path(PalletNamespace::User, "team")).unwrap();
        let refused = update_pallet_head("team", None, &hash('b'), &RefPreconditions::NONE);
        assert_eq!(
            refused,
            Err(RefUpdateError::Failed(format!(
                "Refusing to write the ref of pallet \"team\": a folder stands where its ref file must go (\"{}\"), and the \
            ref of pallet \"team/x\" stands below it. Nothing was written.",
                folder.to_string_lossy()
            )))
        );
        assert!(
            get_pallet_ref_path(PalletNamespace::User, "team/x").is_file(),
            "the folder's ref is untouched"
        );

        let _ = file_utils::remove_dir_all(&root);
    }

    /// An empty folder where a ref must go, left by a removal that could not take its folder,
    /// refuses the create with the way out: nothing below it is a pallet. It is refused before
    /// the copy path, where a file planted at a removed pallet's copy path stands, is judged.
    /// Revert: judge the ref path only at the write → the copy-side refusal, red.
    #[test]
    fn an_empty_folder_where_a_ref_must_go_refuses_the_create_with_its_way_out() {
        let (root, _scope) = scratch("empty-folder-in-the-way");
        update_pallet_head("team/x", None, &hash('a'), &RefPreconditions::NONE).unwrap();
        let folder =
            std::path::absolute(get_pallet_ref_path(PalletNamespace::User, "team")).unwrap();

        // The removal takes the copy with its ref, and the copy's folder it leaves empty.
        // Revert: skip the copy's unlink → the copy stands, red.
        remove_pallet_head_in(
            PalletNamespace::User,
            "team/x",
            &hash('a'),
            &RefPreconditions::NONE,
            Some(&deleting("team/x", &hash('a'))),
        )
        .unwrap();
        assert!(
            !DurablePath::pallet_copy("team").as_path().exists(),
            "the removed pallet's copy and its emptied folder are gone"
        );

        let planted = DurablePath::pallet_copy("team/x");
        std::fs::create_dir_all(planted.as_path().parent().unwrap()).unwrap();
        std::fs::write(planted.as_path(), format!("{}\n", hash('a'))).unwrap();
        std::fs::create_dir_all(get_pallet_ref_path(PalletNamespace::User, "team")).unwrap();
        assert!(all_pallet_refs().unwrap().is_empty());
        assert_eq!(
            update_pallet_head("team", None, &hash('b'), &RefPreconditions::NONE),
            Err(RefUpdateError::Failed(format!(
                "Refusing to write the ref of pallet \"team\": a folder stands where its ref file must go (\"{}\"). Move that \
            folder out of the pallets folder, and run the command again.",
                folder.to_string_lossy()
            )))
        );

        let _ = file_utils::remove_dir_all(&root);
    }

    /// A ref whose path cannot be read is refused, never read as a pallet never written.
    /// Revert: read a failed stat as nothing standing (`if let Ok(...)`) → `Ok(None)` /
    /// `Ok(false)`, red.
    #[cfg(unix)]
    #[test]
    fn a_ref_whose_path_cannot_be_read_is_refused_not_unborn() {
        use std::os::unix::fs::PermissionsExt;

        let (root, _scope) = scratch("ref-stat-fails");
        update_pallet_head("team/x", None, &hash('a'), &RefPreconditions::NONE).unwrap();
        let folder = get_pallet_ref_path(PalletNamespace::User, "team");

        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o000)).unwrap();
        let head = get_pallet_head_in(PalletNamespace::User, "team/x").map_err(|e| e.to_string());
        let exists = does_pallet_exist("team/x");
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();

        let refused = head.expect_err("an unreadable ref path is no unborn pallet");
        let (_, message, next) = crate::error::deframe(&refused).unwrap();
        assert!(
            message.contains("(\"")
                && message.contains("cannot be read: its file could not be read ("),
            "{}",
            message
        );
        assert_eq!(
            next,
            "Make the ref's file and the folders on the way to it readable, then run the command again."
        );
        let asked =
            exists.expect_err("an unreadable ref path is no answer to whether the pallet exists");
        assert!(asked.contains("cannot be read: its file could not be read ("), "{}", asked);

        // Readable again, the same reads answer: the domain was the stat alone.
        assert_eq!(get_pallet_head_in(PalletNamespace::User, "team/x").unwrap(), Some(hash('a')));
        assert_eq!(does_pallet_exist("team/x"), Ok(true));

        // No ref stands at a name that is not a pallet's, nor at one too long for a file, so
        // asking of either answers no, whatever the stat says; a revision that is no pallet's
        // name then resolves as a hash. Reverts: refuse a failed stat before judging the name →
        // the invalid name is refused, red; read a name too long as unreadable → refused, red.
        let parcel = stub_parcel("by-hash");
        let refs = folder.parent().unwrap().to_path_buf();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o000)).unwrap();
        let invalid = does_pallet_exist("team/X");
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&refs, std::fs::Permissions::from_mode(0o000)).unwrap();
        let resolved = resolve_revision(&parcel[..8].to_ascii_uppercase());
        std::fs::set_permissions(&refs, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(invalid, Ok(false));
        assert_eq!(resolved, Ok(parcel));
        assert_eq!(does_pallet_exist(&"a".repeat(300)), Ok(false));
        let _ = file_utils::remove_dir_all(&root);
    }
}

/// Resolve a revision argument to a parcel hash: the name of an existing pallet (its
/// head), a full parcel hash, or a unique parcel-hash prefix of at least 4 characters.
/// A pallet name always wins over a hash-looking string.
///
/// # Arguments
/// * `arg` - The revision argument.
///
/// # Returns
/// * `Ok(String)`  - The resolved parcel hash.
/// * `Err(String)` - If the argument matches nothing (or matches ambiguously), the
///                   pallet is unborn, or the resolved object is not a parcel.
pub fn resolve_revision(arg: &str) -> Result<String, String> {
    // A `@`-qualified reference names a meta pallet (e.g. `@office`) — never a hash.
    if let Some(name) = arg.strip_prefix(META_QUALIFIER) {
        return get_meta_pallet_head(name)?
            .ok_or(format!("Meta pallet \"{}\" has nothing stacked yet.", arg));
    }

    if does_pallet_exist(arg)? {
        return get_pallet_head(arg)?.ok_or(format!("Pallet \"{}\" has nothing stacked yet.", arg));
    }

    let looks_like_hash = arg.len() >= 4 && arg.bytes().all(|b| b.is_ascii_hexdigit());

    if !looks_like_hash {
        return Err(format!(
            "\"{}\" is neither a pallet nor a parcel hash (hash prefixes need at least \
            4 characters).",
            arg
        ));
    }

    let hash = resolve_object_hash_prefix(arg)?;

    // The resolved object must actually be a parcel; `load_parcel` reports the actual
    // type when it is not.
    crate::util::object_utils::load_parcel(&hash)?;

    Ok(hash)
}

/// Resolve a (possibly partial) object hash to the full hash of a stored object.
///
/// # Arguments
/// * `prefix` - The full hash or a prefix of at least 4 hex characters.
///
/// # Returns
/// * `Ok(String)`  - The full hash of the single matching object.
/// * `Err(String)` - If no object matches, or more than one does.
fn resolve_object_hash_prefix(prefix: &str) -> Result<String, String> {
    // Hashes are stored and compared in lowercase. On a case-insensitive filesystem an uppercase
    // prefix still finds the fan-out folder, and the user's casing would end up in the result.
    let prefix = prefix.to_ascii_lowercase();
    let prefix = prefix.as_str();
    let matches = object_hashes_with_prefix(prefix)?;

    match matches.as_slice() {
        [] => Err(format!("No object with hash \"{}\" exists.", prefix)),
        [hash] => Ok(hash.clone()),
        _ => Err(format!(
            "The hash prefix \"{}\" is ambiguous ({} objects match); use more characters.",
            prefix,
            matches.len()
        )),
    }
}

/// The hashes of every stored object, loose or packed, that start with `prefix`: lowercase hex of
/// at least 2 characters. Sorted, each once.
///
/// An absent fan-out folder holds nothing, and so does a file in its place, which every sweep
/// skips. A folder that is there but cannot be listed is an error, never an empty answer: a
/// caller that enumerates the whole store would otherwise miss what sits in it without being told.
/// So is an entry spelled other than in lowercase whose spellings cannot be read.
pub(crate) fn object_hashes_with_prefix(prefix: &str) -> Result<Vec<String>, String> {
    let mut matches: Vec<String> = Vec::new();

    // Loose objects: scan the fan-out folder for matching file names.
    let folder = Path::new(&file_utils::get_path_objects_root()).join(&prefix[0..2]);
    let rest = &prefix[2..];
    let unlisted = |error: std::io::Error| {
        format!("The object store folder {} could not be listed: {}", folder.display(), error)
    };

    let entries = match std::fs::read_dir(&folder) {
        Ok(entries) => Some(entries),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            None
        }
        Err(error) => return Err(unlisted(error)),
    };

    if let Some(entries) = entries {
        for entry in entries {
            let entry = entry.map_err(unlisted)?;
            let Ok(file_name) = entry.file_name().into_string() else {
                continue;
            };

            // Sidecar files (parcel signatures) carry a dotted suffix and are not objects.
            if file_name.contains('.') {
                continue;
            }

            // Only a name that may spell a match is judged, so one that cannot read beside it
            // never fails this prefix's answer.
            if !file_name.to_ascii_lowercase().starts_with(rest) {
                continue;
            }

            // A name spelled other than in lowercase is matched under the spelling a read opens
            // it by, or not at all, so a match is always a hash the store answers for. One whose
            // spellings cannot be read may be a match, so the answer is an error, not a list
            // without it.
            let Some((folder_name, file_name)) =
                file_utils::judged_loose_entry(&folder, &file_name)?
            else {
                continue;
            };

            if file_name.starts_with(rest) {
                matches.push(format!("{}{}", folder_name, file_name));
            }
        }
    }

    // Packed objects: an object referenced by hash must still resolve after `compact` moved
    // it out of the loose store.
    matches.extend(crate::util::pack_utils::find_hashes_with_prefix(prefix)?);

    // An object can momentarily be both loose and packed; count it once.
    matches.sort();
    matches.dedup();

    Ok(matches)
}

// A link at a folder on the way to a ref or a ref's copy, from the tree folder down, is never
// followed: the read, the head read, the existence check, the write's judgment and the listing
// each refuse it, naming the link, though what it points to holds a file naming a head. Unix
// only: planted symbolic links (Windows is not exercised).
#[cfg(all(test, unix))]
mod links_on_the_way {
    use super::*;
    use crate::globals::StorageRootScope;

    fn link(target: &Path, at: &Path) {
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, at).unwrap();
    }

    fn shown(at: &Path) -> String {
        std::path::absolute(at).unwrap().to_string_lossy().into_owned()
    }

    const STEP: &str = "Put a folder where the link stands, moving the link aside (with what it points to copied into \
        the folder, if it belongs to this warehouse), then run the command again.";

    // pallets/a is a link to a folder holding b, which names a stored head. The listing names
    // only "a" and reads it blocked, as before; every reader of a/b, and the write's judgment of
    // a/c below it, refuses naming the link. Mutations: the read judges no folder on the way →
    // the bytes, red at the read; the head read takes a link on the way for an unborn ref →
    // Ok(None), red at the head read; the write's judgment skips the judgment → its walk's other
    // refusal, red at the judgment's literal.
    #[test]
    fn a_ref_behind_a_link_on_the_way_is_refused_naming_it() {
        let (root, _scope) = tests::scratch("links-ref");
        let head = tests::stub_parcel("head");
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("b"), format!("{}\n", head)).unwrap();
        let at = get_namespace_folder(PalletNamespace::User).join("a");
        link(&outside, &at);
        let path = get_pallet_ref_path(PalletNamespace::User, "a/b");

        assert_eq!(
            list_pallets(),
            Ok(vec!["a".to_string()]),
            "the listing names the link, never a/b"
        );
        assert!(
            get_pallet_head("a")
                .unwrap_err()
                .contains("is blocked: something that is not a file stands at its path")
        );

        let refused =
            get_pallet_head("a/b").expect_err("a ref behind a link is never read, nor unborn");
        let (code, message, next) = crate::error::deframe(&refused).unwrap();
        assert_eq!(code, "ref_damaged");
        assert_eq!(
            message,
            format!(
                "The ref of pallet \"a/b\" (\"{}\") is blocked: a link stands at \"{}\", a folder on the way to it, and no \
            ref or copy is read through a link. Nothing was changed.",
                path.to_string_lossy(),
                shown(&at)
            )
        );
        assert_eq!(next, STEP);
        assert_eq!(
            does_pallet_exist("a/b"),
            Err(refused),
            "the existence check refuses as the head read does"
        );

        assert_eq!(
            read_file_state(&path),
            Err(format!(
                "Error while reading \"{}\": a link stands at \"{}\", a folder on the way to it, and no ref or copy is \
            read through a link",
                path.to_string_lossy(),
                shown(&at)
            )),
            "the read refuses, naming the link"
        );

        assert_eq!(
            judge_ref_path(PalletNamespace::User, "a/c"),
            Err(RefUpdateError::Failed(format!(
                "Refusing to write the ref of pallet \"a/c\": a link stands where a folder its ref needs must be (\"{}\"), \
            and no ref is written through a link. Nothing was written. {}",
                shown(&at),
                STEP
            ))),
            "the write's judgment refuses, naming the link"
        );
        assert!(!outside.join("c").exists(), "nothing is written behind the link");

        // A link to nothing on the way holds no record, so its step only moves it aside. Mutation:
        // give every link the folder step → red at the step.
        let dangling = get_namespace_folder(PalletNamespace::User).join("d");
        link(&root.join("nowhere"), &dangling);
        let refused = get_pallet_head("d/e").expect_err("a ref behind a dangling link is refused");
        let (_, _, next) = crate::error::deframe(&refused).unwrap();
        assert_eq!(
            next, "Move the link aside, then run the command again.",
            "a link to nothing is only moved aside"
        );
        let _ = file_utils::remove_dir_all(&root);
    }

    // A tree folder that is a link is judged too: pallets-copy, for a copy below it, and pallets,
    // which the listing refuses rather than lists through. Mutations: the read judges no folder
    // on the way → the copy's bytes, red at the copy read; the listing follows a linked namespace
    // folder → the names behind it, red at the listing.
    #[test]
    fn a_linked_tree_folder_is_refused_naming_it() {
        let (root, _scope) = tests::scratch("links-tree");
        let bytes = format!("{}\n", tests::stub_parcel("head"));
        let copies = forklift_root().join(FOLDER_NAME_PALLETS_COPY_ROOT);
        let outside_copies = root.join("outside-copies");
        std::fs::create_dir_all(&outside_copies).unwrap();
        std::fs::write(outside_copies.join("x"), &bytes).unwrap();
        link(&outside_copies, &copies);
        let copy = DurablePath::pallet_copy("x");
        assert_eq!(
            read_file_state(copy.as_path()),
            Err(format!(
                "Error while reading \"{}\": a link stands at \"{}\", a folder on the way to it, and no ref or copy is \
            read through a link",
                copy.as_path().to_string_lossy(),
                shown(&copies)
            )),
            "a copy behind a linked copy folder is refused"
        );

        // A meta ref with no file whose copy is behind a linked meta-copy folder: the copy's read
        // fails, and the step is the link's, which keeps what it points to. Mutation: give it the
        // unreadable copy's step → red at the step.
        let meta_copies = forklift_root().join(FOLDER_NAME_META_COPY_ROOT);
        let outside_meta = root.join("outside-meta-copies");
        std::fs::create_dir_all(&outside_meta).unwrap();
        std::fs::write(outside_meta.join("kv"), &bytes).unwrap();
        link(&outside_meta, &meta_copies);
        let refused = get_pallet_head_in(PalletNamespace::Meta, "kv")
            .expect_err("a meta copy behind a link is not read");
        let (code, message, next) = crate::error::deframe(&refused).unwrap();
        assert_eq!(code, "ref_damaged");
        assert!(
            message.contains(&format!(
                "a link stands at \"{}\", a folder on the way to it",
                shown(&meta_copies)
            )),
            "{}",
            message
        );
        assert_eq!(next, STEP, "the meta copy behind a link gets the link's step");

        // A meta copy behind that link, where its target holds nothing, is not known to be absent:
        // the listing names the pallet, so its head read refuses. Mutation: judge the copy path
        // with a stat that follows the folders on the way → NotFound, tags unlisted, red.
        assert!(
            list_pallets_in(PalletNamespace::Meta).unwrap().contains(&"tags".to_string()),
            "a meta copy behind a link is listed"
        );

        let pallets = get_namespace_folder(PalletNamespace::User);
        let outside = root.join("outside-pallets");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("x"), &bytes).unwrap();
        link(&outside, &pallets);
        assert_eq!(
            list_pallets(),
            Err(format!(
                "Refusing to list the pallets: a link stands at \"{}\", the folder that holds their refs, and no ref is \
            listed through a link. Nothing was changed. {}",
                shown(&pallets),
                STEP
            )),
            "a linked pallets folder is refused, not listed through"
        );

        // A pallets folder that cannot be judged is not known to hold no refs: the listing fails,
        // never lists none. Mutation: read a stat error at the folder as nothing there → Ok([]),
        // red. Root reads a folder whatever its mode, so the case runs only as another user.
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(forklift_root(), std::fs::Permissions::from_mode(0o000))
                .unwrap();
            let listed = list_pallets();
            std::fs::set_permissions(forklift_root(), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            assert_eq!(
                listed,
                Err(format!(
                    "Error while reading \"{}\", the folder that holds the pallets' refs: Permission denied (os error 13)",
                    pallets.to_string_lossy()
                ))
            );
        }
        let _ = file_utils::remove_dir_all(&root);
    }

    // The positive half: the warehouse's folder and the folders above it are never judged, so a
    // warehouse reached through a link reads, lists and writes its refs and copies. The link here
    // is the storage root itself, so it separates judging from the warehouse's folder down from
    // judging any folder above it. Mutation: judge every folder from the filesystem's root → the
    // read refuses at the storage root's link, red.
    #[test]
    fn a_warehouse_reached_through_a_link_reads_its_refs() {
        // Resolved, so the planted link is the only one above the warehouse (macOS reaches its
        // temporary folder through /var, a link).
        let base = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("forklift-pallet-utils-links-root-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&base);
        let real = base.join("real");
        std::fs::create_dir_all(real.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let via = base.join("via");
        std::os::unix::fs::symlink(&real, &via).unwrap();
        let scope = StorageRootScope::enter(&via);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let head = tests::stub_parcel("head");
        let bytes = format!("{}\n", head).into_bytes();

        for path in [
            get_pallet_ref_path(PalletNamespace::User, "a/b"),
            DurablePath::pallet_copy("a/b").as_path().to_path_buf(),
        ] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            assert!(
                path.starts_with(&via),
                "{}: the path is reached through the link",
                path.display()
            );
            assert_eq!(
                read_file_state(&path),
                Ok(MetaCopyState::Bytes(bytes.clone())),
                "{}",
                path.display()
            );
        }
        assert_eq!(get_pallet_head("a/b"), Ok(Some(head.clone())));
        assert_eq!(does_pallet_exist("a/b"), Ok(true));
        assert_eq!(list_pallets(), Ok(vec!["a/b".to_string()]));
        assert_eq!(judge_ref_path(PalletNamespace::User, "a/c"), Ok(()));
        drop(scope);
        let _ = file_utils::remove_dir_all(&base);
    }
}

// The re-checks made under the RefLock judge a link on the way too: the damage a rebuild or a
// removal re-checks, and the ref a copy's mend re-reads, are never read through one, though what
// it points to holds exactly what was judged. Unix only: planted symbolic links.
#[cfg(all(test, unix))]
mod re_checks_behind_a_link {
    use super::*;
    use crate::globals::StorageRootScope;

    // pallets/a is a link to an outside folder holding b (bytes that are no head) and m (a head).
    // Resolved, so the planted link is the only one on the way (macOS reaches its temporary
    // folder through /var, a link).
    fn behind_a_link(name: &str) -> (PathBuf, PathBuf, StorageRootScope) {
        let root = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!(
            "forklift-pallet-utils-{}-{}",
            name,
            std::process::id()
        ));
        let _ = file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("b"), b"not a head\n").unwrap();
        std::fs::write(outside.join("m"), format!("{}\n", tests::stub_parcel("head"))).unwrap();
        let at = get_namespace_folder(PalletNamespace::User).join("a");
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &at).unwrap();

        (root, at, scope)
    }

    const STEP: &str = "Put a folder where the link stands, moving the link aside (with what it points to copied into \
        the folder, if it belongs to this warehouse), then run the command again.";

    // Both damage kinds: the bytes behind the link equal the judged damage, and nothing stands
    // behind it at a/c. Mutation: drop the judgment of the way → Ok(()) for both, red.
    #[test]
    fn the_damage_re_check_refuses_a_link_on_the_way() {
        let (root, at, _scope) = behind_a_link("re-check-damage");

        for (name, damage) in
            [("a/b", RefDamage::Unreadable(b"not a head\n".to_vec())), ("a/c", RefDamage::Missing)]
        {
            assert_eq!(
                require_damage(PalletNamespace::User, name, &damage),
                Err(RefUpdateError::Failed(format!(
                    "Refusing to change the damaged ref of pallet \"{}\": a link stands at \"{}\", a folder on the way to \
                it, and no ref or copy is read through a link. Nothing was written. {}",
                    name,
                    at.to_string_lossy(),
                    STEP
                ))),
                "{}",
                name
            );
        }

        // A way that cannot be judged is no move of the ref either. Mutation: file the failed
        // judgment as moved → Moved, red.
        use std::os::unix::fs::PermissionsExt;
        let pallets = get_namespace_folder(PalletNamespace::User);
        std::fs::set_permissions(&pallets, std::fs::Permissions::from_mode(0o000)).unwrap();
        let judged = require_damage(PalletNamespace::User, "a/c", &RefDamage::Missing);
        std::fs::set_permissions(&pallets, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            judged,
            Err(RefUpdateError::Failed(format!(
                "Could not judge whether the ref of pallet \"a/c\" stands: Error while reading \"{}\": Permission \
            denied (os error 13)",
                at.to_string_lossy()
            )))
        );
        let _ = file_utils::remove_dir_all(&root);
    }

    // The ref behind the link holds the judged head and the copy is absent as judged. Mutation:
    // re-read the ref following the folders on the way → Ok(Mended) and a copy written, red.
    #[test]
    fn the_mend_re_read_refuses_a_link_on_the_way() {
        let (root, at, _scope) = behind_a_link("re-check-mend");
        let judged = format!("{}\n", tests::stub_parcel("head")).into_bytes();
        let path = get_pallet_ref_path(PalletNamespace::User, "a/m");

        assert_eq!(
            mend_ref_copy(PalletNamespace::User, "a/m", &judged, &MetaCopyState::Absent),
            Err(CopyMendError::Refused(format!(
                "Could not judge whether the ref of pallet \"a/m\" moved: Error while reading \"{}\": a link stands at \"{}\", a \
            folder on the way to it, and no ref or copy is read through a link",
                path.to_string_lossy(),
                at.to_string_lossy()
            )))
        );
        let copy = copy_durable_path(PalletNamespace::User, "a/m");
        assert!(
            std::fs::symlink_metadata(copy.as_path()).is_err(),
            "nothing is written at the copy's path"
        );
        let _ = file_utils::remove_dir_all(&root);
    }
}
