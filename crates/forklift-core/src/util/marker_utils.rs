//! A durable marker file recording a **set** of normalized warehouse-relative path keys — the
//! generic primitive behind [`crate::util::load_guard_utils`]'s incomplete-load guard. A second,
//! unrelated consumer (a future storage-completeness marker) is expected to reuse this same
//! primitive for its own set of recorded keys; this module knows nothing about what recording a
//! key *means* to either consumer, only how to keep a set of them durable on disk.
//!
//! ## Why a set, not a single path
//!
//! A marker that can only ever name one path cannot describe two unrelated regions at once: if a
//! second, disjoint region needs recording while the first is still outstanding, a single-slot
//! marker is forced to either drop the first (silently losing what it was protecting) or refuse
//! to record the second (silently *not* protecting it). Neither is safe. A set has no such limit.
//!
//! ## Antichain invariant
//!
//! The recorded set never contains two keys where one [`covers`](path_utils::covers) the other —
//! [`add`] enforces this on every write (see its doc comment). This keeps the set an accurate,
//! non-redundant description of "which regions are outstanding": a broader recorded key already
//! implies every narrower one nested inside it, so there is never anything to gain by keeping
//! both.
//!
//! ## On-disk format
//!
//! A [`record_utils`] file of kind `marker`: one normalized path key per line, sorted, escaped so
//! that a key holding a line break is still one line. The warehouse root is the empty key, a
//! blank line, never specially spelled or omitted. A missing file reads as the empty set.
//!
//! ## Malformed content
//!
//! A marker file is malformed when [`record_utils`] refuses it: bytes that are not UTF-8, a
//! missing or unknown format header, a file cut short or a bad escape ([`read`] returns `Err`).
//! Every consumer built on this module is expected to follow one
//! convention for handling that:
//! * **Write side** (recording a new key): malformed existing content may have recorded any key,
//!   so it reads as the warehouse root, which covers every key. [`add`] rewrites it as exactly
//!   that: the file becomes readable again and still records everything it could have. Starting
//!   from an empty set instead would drop whatever the unreadable file recorded.
//! * **Check side** (deciding whether to refuse based on what is recorded): malformed content
//!   must never be silently treated as "nothing recorded" — that defeats whatever the recorded
//!   set exists to guard against. A consumer's check must treat a malformed marker as at least as
//!   restrictive as a non-empty one, and its message should point at a recovery path.
//!
//! ## Durability
//!
//! [`add`] durably records its change before returning, via
//! [`file_utils::write_file_atomically`]. A consumer whose first real durable mutation is a
//! [`file_utils::WriteBatch`] it already pays for can fold the marker's write into that same
//! barrier instead of paying a second one — see [`pending_add`], which computes the bytes to
//! stage without writing them. [`remove_covered_by`] and [`clear`] are best-effort: the safe
//! failure direction for both is "the marker survives" (a caller re-checks and correctly refuses
//! again), never "the marker silently vanishes" (which would defeat the guard).

use crate::util::taint_utils::DurablePath;
use crate::util::{file_utils, path_utils, record_utils};
use std::collections::BTreeSet;
use std::path::Path;

/// Read the set of path keys currently recorded at `path`.
///
/// # Returns
/// * `Ok(set)`     - Possibly empty (a missing file reads as the empty set).
/// * `Err(String)` - The file exists but is malformed (see the module doc comment).
pub fn read(path: &Path) -> Result<BTreeSet<String>, String> {
    if !path.exists() {
        return Ok(BTreeSet::new());
    }

    let bytes = std::fs::read(path)
        .map_err(|e| format!("Error while reading \"{}\": {}", path.to_string_lossy(), e))?;

    let keys = record_utils::from_bytes(&bytes, MARKER_RECORD, MARKER_VERSION)
        .map_err(|e| format!("The marker file \"{}\" {}", path.to_string_lossy(), e.describe()))?;

    Ok(keys.into_iter().collect())
}

/// Serialize `set` to its on-disk form — see the module doc comment's format section.
fn serialize(set: &BTreeSet<String>) -> Vec<u8> {
    record_utils::to_bytes(MARKER_RECORD, MARKER_VERSION, set)
}

/// The [`record_utils`] kind and version of a marker file.
const MARKER_RECORD: &str = "marker";
const MARKER_VERSION: u32 = 2;

/// The antichain-maintaining update [`add`], [`pending_add`] and [`add_deferred`] share: absorb
/// `key` into `existing` (see the module doc comment's antichain-invariant section).
///
/// * Every entry `key` covers is dropped — it is now redundant, since `key` already implies it.
/// * If, after that, some *remaining* entry already covers `key`, `key` itself is not inserted —
///   recording it would be redundant the other way around (that broader entry already implies
///   `key`).
/// * Otherwise `key` is inserted.
fn absorb(existing: BTreeSet<String>, key: &str) -> BTreeSet<String> {
    let mut updated: BTreeSet<String> =
        existing.into_iter().filter(|recorded| !path_utils::covers(key, recorded)).collect();

    if !updated.iter().any(|recorded| path_utils::covers(recorded, key)) {
        updated.insert(key.to_string());
    }

    updated
}

/// Compute the write [`add`] would need to durably perform to record `key`, without performing
/// it — for a caller that wants to fold that write into a batch it already controls (see the
/// module doc comment's durability section) instead of calling [`add`]/[`add_deferred`] directly.
///
/// Malformed existing content reads as the warehouse root (the module doc comment's write-side
/// convention), so this never fails, and always rewrites such a file.
///
/// # Returns
/// * `Some(bytes)` - `key` is not yet covered by what is recorded; this is the new file content.
/// * `None`        - `key` is already covered by what is recorded; nothing needs to change.
pub fn pending_add(path: &Path, key: &str) -> Option<Vec<u8>> {
    let (existing, readable) = match read(path) {
        Ok(existing) => (existing, true),
        Err(_) => (BTreeSet::from([String::new()]), false),
    };
    let updated = absorb(existing.clone(), key);

    if readable && updated == existing { None } else { Some(serialize(&updated)) }
}

/// Add `key` to the set recorded at `path`, durably, maintaining the antichain invariant (see the
/// module doc comment). A no-op (no write at all) when `key` is already covered by what is
/// recorded.
///
/// # Returns
/// * `Ok(())`      - `key` is now covered by the recorded set (freshly added, or already was).
/// * `Err(String)` - The write failed.
pub fn add(path: &DurablePath, key: &str) -> Result<(), String> {
    match pending_add(path.as_path(), key) {
        None => Ok(()),
        Some(bytes) => write_bytes(path, &bytes, false),
    }
}

/// Like [`add`], but stages the write into `batch` instead of fsyncing it on its own — see the
/// module doc comment's durability section. A no-op (nothing staged) when `key` is already
/// covered by what is recorded. Ensures `path`'s parent folder exists first (a fresh warehouse's
/// very first write here may not have created it yet), exactly like [`add`].
///
/// The caller is responsible for calling `batch.finish()`; nothing staged here is durable until
/// that returns `Ok`.
pub fn add_deferred(
    batch: &file_utils::WriteBatch,
    path: &DurablePath,
    key: &str,
) -> Result<(), String> {
    let Some(bytes) = pending_add(path.as_path(), key) else { return Ok(()) };

    ensure_parent_folder(path.as_path())?;
    batch.stage(path, &bytes)
}

/// Remove every recorded entry covered by `by`, durably, best-effort (see the module doc
/// comment's durability section): a marker this cannot make sense of, or a failed write, is left
/// exactly as it was.
///
/// **Governing invariant, load-bearing for every caller of this function (including future
/// consumers of this primitive, not just the incomplete-load guard): a heal may only clear what
/// its own validation actually covered — never a record that reaches *beyond* `by`.** `by` names
/// the exact region the caller has already established is safe to consider resolved (rebuilt
/// from a known-good source, confirmed to hold nothing outstanding, whatever the caller's own
/// proof is); only a recorded entry *at or under* `by` is provably covered by that same proof. A
/// recorded entry `by` does *not* cover may extend into territory the caller never validated at
/// all — clearing it anyway would silently launder an unverified region as resolved. (An earlier
/// version of this primitive also cleared a broader entry that happened to cover `by`, on the
/// theory that `by` alone was cause enough — that direction is unsound in general: `by` having
/// nothing outstanding proves nothing about the *rest* of a broader record's region, which the
/// caller never looked at. Removed; this is the one safe direction.)
///
/// # Returns
/// The entries actually removed (empty if none were, including on a read failure — best-effort,
/// see above) — for a caller that wants to report which record(s) it healed. Computed against
/// whatever was actually read, so it reflects reality even if the eventual write then fails (that
/// failure still leaves the marker exactly as it was) — this return value describes what
/// *should* have changed.
pub fn remove_covered_by(path: &DurablePath, by: &str) -> BTreeSet<String> {
    let Ok(existing) = read(path.as_path()) else { return BTreeSet::new() };

    let (removed, kept): (BTreeSet<String>, BTreeSet<String>) =
        existing.into_iter().partition(|recorded| path_utils::covers(by, recorded));

    if !removed.is_empty() {
        let _ = write_set_or_clear(path, &kept, false);
    }

    removed
}

/// Put the set recorded at `path` back to `set`, best-effort as [`remove_covered_by`] is: for a
/// caller that recorded a key and then established that nothing it covers was touched. `set` must
/// be what [`read`] returned for `path` before the caller's command wrote it, never a set the
/// caller computed.
///
/// A non-empty `set` is written back as a compensating write
/// ([`file_utils::write_file_compensating`]), so a taint standing for the storage root does not
/// refuse it, whoever recorded that taint: those bytes stood on disk before the command. An empty
/// one removes the file, as [`clear`] does.
pub fn restore(path: &DurablePath, set: &BTreeSet<String>) {
    let _ = write_set_or_clear(path, set, true);
}

/// Unconditionally clear the marker, best-effort — see [`remove_covered_by`]'s doc comment on
/// why failures are swallowed here too.
pub fn clear(path: &DurablePath) {
    let _ = file_utils::remove_file(path.as_path());
}

/// Write `set`'s serialized bytes to `path`, or remove `path` entirely when `set` is empty — a
/// marker with nothing recorded is represented by a missing file, never an empty one (see the
/// module doc comment's format section), so [`read`] only ever has to distinguish "missing" from
/// "malformed", never a third "present but empty" case.
///
/// With `compensating`, the write is [`file_utils::write_file_compensating`]; a forward write
/// ([`remove_covered_by`]) passes `false` and keeps the standing-taint re-checks.
fn write_set_or_clear(
    path: &DurablePath,
    set: &BTreeSet<String>,
    compensating: bool,
) -> Result<(), String> {
    if set.is_empty() {
        clear(path);
        return Ok(());
    }

    write_bytes(path, &serialize(set), compensating)
}

/// Write `bytes` to `path`, creating its folder first: with `compensating`, through
/// [`file_utils::write_file_compensating`], else [`file_utils::write_file_atomically`].
fn write_bytes(path: &DurablePath, bytes: &[u8], compensating: bool) -> Result<(), String> {
    ensure_parent_folder(path.as_path())?;
    if compensating {
        file_utils::write_file_compensating(path, bytes)
    } else {
        file_utils::write_file_atomically(path, bytes)
    }
}

fn ensure_parent_folder(path: &Path) -> Result<(), String> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            file_utils::create_folder_if_not_exists(parent).map(|_| ())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A marker file in a scratch folder of its own, which no warehouse holds.
    fn scratch(name: &str) -> DurablePath {
        let dir = std::env::temp_dir().join(format!(
            "forklift-marker-utils-{}-{}",
            name,
            std::process::id()
        ));
        let _ = file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        DurablePath::outside_warehouse(dir.join("marker"))
    }

    #[test]
    fn a_missing_file_reads_as_the_empty_set() {
        let path = scratch("missing");
        assert_eq!(read(path.as_path()).unwrap(), BTreeSet::new());
    }

    #[test]
    fn add_records_a_key_and_read_sees_it() {
        let path = scratch("add-read");
        add(&path, "src").unwrap();
        assert_eq!(read(path.as_path()).unwrap(), BTreeSet::from(["src".to_string()]));
    }

    #[test]
    fn add_absorbs_narrower_keys_it_covers() {
        let path = scratch("absorb-narrower");
        add(&path, "src/api").unwrap();
        add(&path, "src").unwrap(); // covers "src/api" -> replaces it
        assert_eq!(read(path.as_path()).unwrap(), BTreeSet::from(["src".to_string()]));
    }

    #[test]
    fn add_skips_a_key_already_covered_by_a_broader_recorded_entry() {
        let path = scratch("skip-redundant");
        add(&path, "src").unwrap();
        add(&path, "src/api").unwrap(); // already covered by "src" -> no change
        assert_eq!(read(path.as_path()).unwrap(), BTreeSet::from(["src".to_string()]));
    }

    #[test]
    fn add_keeps_disjoint_keys_side_by_side() {
        let path = scratch("disjoint");
        add(&path, "src/a").unwrap();
        add(&path, "src/b").unwrap();
        assert_eq!(
            read(path.as_path()).unwrap(),
            BTreeSet::from(["src/a".to_string(), "src/b".to_string()])
        );
    }

    #[test]
    fn remove_covered_by_only_removes_what_is_covered() {
        let path = scratch("remove-covered");
        add(&path, "src/a").unwrap();
        add(&path, "src/b").unwrap();
        add(&path, "docs").unwrap();

        let removed = remove_covered_by(&path, "src"); // covers "src/a" and "src/b", not "docs"
        assert_eq!(removed, BTreeSet::from(["src/a".to_string(), "src/b".to_string()]));
        assert_eq!(read(path.as_path()).unwrap(), BTreeSet::from(["docs".to_string()]));
    }

    #[test]
    fn remove_covered_by_a_partial_overlap_leaves_the_entry_alone() {
        let path = scratch("partial-overlap");
        add(&path, "src").unwrap();

        let removed = remove_covered_by(&path, "src/sub"); // does not cover "src" (its own ancestor)
        assert!(removed.is_empty());
        assert_eq!(read(path.as_path()).unwrap(), BTreeSet::from(["src".to_string()]));
    }

    /// The regression this fix closes: `by` covering only a narrow slice of a *broader* recorded
    /// entry must never clear that broader entry — `by`'s own validation never looked at the rest
    /// of its region. See [`remove_covered_by`]'s doc comment for the invariant this proves (a
    /// heal clears exactly what it validated, never more).
    #[test]
    fn remove_covered_by_never_clears_a_broader_entry_that_covers_by_instead() {
        let path = scratch("never-broader");
        add(&path, "").unwrap(); // the whole warehouse

        let removed = remove_covered_by(&path, "bigdir"); // "" covers "bigdir", not the reverse
        assert!(removed.is_empty(), "must not clear a broader entry: {:?}", removed);
        assert_eq!(read(path.as_path()).unwrap(), BTreeSet::from(["".to_string()]));
    }

    #[test]
    fn remove_covered_by_emptying_the_set_removes_the_file() {
        let path = scratch("remove-all");
        add(&path, "src").unwrap();

        let removed = remove_covered_by(&path, ""); // the empty key covers everything
        assert_eq!(removed, BTreeSet::from(["src".to_string()]));
        assert!(!path.as_path().exists());
        assert_eq!(read(path.as_path()).unwrap(), BTreeSet::new());
    }

    #[test]
    fn clear_removes_the_file_unconditionally() {
        let path = scratch("clear");
        add(&path, "src").unwrap();
        add(&path, "docs").unwrap();

        clear(&path);
        assert!(!path.as_path().exists());
    }

    #[test]
    fn pending_add_reports_none_when_nothing_would_change() {
        let path = scratch("pending-none");
        add(&path, "src").unwrap();
        assert!(pending_add(path.as_path(), "src/api").is_none());
    }

    #[test]
    fn pending_add_reports_the_bytes_add_would_write() {
        let path = scratch("pending-some");
        let bytes =
            pending_add(path.as_path(), "src").expect("a fresh key must produce bytes to write");
        assert!(!path.as_path().exists(), "pending_add must not perform the write itself");

        // Writing those bytes by hand must produce exactly what `add` itself would have written.
        std::fs::write(path.as_path(), &bytes).unwrap();
        assert_eq!(read(path.as_path()).unwrap(), BTreeSet::from(["src".to_string()]));
    }

    #[test]
    fn add_deferred_stages_into_the_batch_without_writing_immediately() {
        let path = scratch("deferred");
        let batch = file_utils::WriteBatch::new();

        add_deferred(&batch, &path, "src").unwrap();
        assert!(
            !path.as_path().exists(),
            "a deferred add must not be visible before the batch finishes"
        );

        batch.finish().unwrap();
        assert_eq!(read(path.as_path()).unwrap(), BTreeSet::from(["src".to_string()]));
    }

    #[test]
    fn add_deferred_stages_nothing_when_already_covered() {
        let path = scratch("deferred-noop");
        add(&path, "src").unwrap();

        let batch = file_utils::WriteBatch::new();
        add_deferred(&batch, &path, "src/api").unwrap();
        batch.finish().unwrap();

        // Unchanged: the deferred add for the already-covered key never staged anything.
        assert_eq!(read(path.as_path()).unwrap(), BTreeSet::from(["src".to_string()]));
    }

    #[test]
    fn read_reports_malformed_content_as_an_error() {
        let path = scratch("malformed");
        std::fs::write(path.as_path(), [0xFF, 0xFE, 0x00, 0xFF]).unwrap(); // never valid UTF-8
        assert!(read(path.as_path()).is_err());
    }

    #[test]
    fn add_rewrites_malformed_content_as_the_root_it_may_have_recorded() {
        // An unreadable marker may have recorded any key, so adding one must not drop them all:
        // it becomes the root key, which covers every key, readable again.
        for malformed in [&[0xFF, 0xFE, 0x00, 0xFF][..], b"src\n"] {
            let path = scratch("self-heal");
            std::fs::write(path.as_path(), malformed).unwrap();

            add(&path, "other").unwrap();
            assert_eq!(read(path.as_path()).unwrap(), BTreeSet::from(["".to_string()]));
        }
    }

    #[test]
    fn a_lone_blank_line_round_trips_as_the_root_key() {
        let path = scratch("root-key");
        add(&path, "").unwrap();
        assert_eq!(read(path.as_path()).unwrap(), BTreeSet::from(["".to_string()]));
    }

    #[test]
    fn a_key_holding_a_line_break_round_trips_as_one_key() {
        let path = scratch("line-break-key");
        for key in ["a\nb", "c\r", "d\\ne"] {
            add(&path, key).unwrap();
        }

        assert_eq!(
            read(path.as_path()).unwrap(),
            BTreeSet::from(["a\nb".to_string(), "c\r".to_string(), "d\\ne".to_string()])
        );
    }

    #[test]
    fn a_marker_without_its_format_header_is_refused() {
        let path = scratch("headerless");
        std::fs::write(path.as_path(), "src\n").unwrap();

        assert!(read(path.as_path()).is_err());
    }
}
