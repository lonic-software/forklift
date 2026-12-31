//! Cherry-pick (§9.1 #8): apply one parcel's diff onto the current pallet as a new,
//! author-preserving, freshly-signed parcel.
//!
//! Cherry-pick is the sharpest gap left by declining rebase (§9.6), and it fits the
//! philosophy because it only *adds*: no rewrite, no force-push, nothing an audit has to
//! bless twice. The source parcel's change (the diff against its first parent) is three-way
//! merged onto the current head — exactly the merge machinery consolidate uses — and the
//! result is stacked as a **single-parent** parcel that preserves the source's authors and
//! records the picker as the stacker (the same Author/Stack split as git import and export and
//! deliver). A clean pick is stacked immediately; a conflicting one leaves markers and a
//! cherry-pick state, and the next `stack` completes it — still single-parent, still
//! author-preserving.
//!
//! The state lives in the bay (a pick in progress belongs to the bay resolving it),
//! mutually exclusive with a consolidation.

use crate::enums::parcel_action_type::ParcelActionType;
use crate::globals::bay_root;
use crate::model::operator::Operator;
use crate::util::merge_state_heal::{self, MergeRecord};
use crate::util::merge_utils::Unusable;
use crate::util::taint_utils::{Checkout, DurablePath};
use crate::util::{merge_utils, object_utils, record_utils};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// The name of the cherry-pick-state file (inside the bay root). While a pick is in
/// progress (its merge left conflicts), it records the source parcel, the head and pallet the pick
/// was applied to, and the intended description; the next `stack` reads it to complete the pick
/// single-parent and remove it.
pub(crate) const FILE_NAME_CHERRY_PICK: &str = "cherry-pick";

/// The copy beside the cherry-pick-state file: the same bytes, written first and removed last (see
/// [`merge_utils::write_record_and_copy`]), which `heal` restores a damaged state from.
pub(crate) const FILE_NAME_CHERRY_PICK_COPY: &str = "cherry-pick-copy";

/// The state record kind of the cherry-pick-state file. Its entries are the source, the head, the
/// pallet, and then the description when there is one.
pub(crate) const CHERRY_PICK_RECORD: &str = "cherry-pick";

/// The version of the cherry-pick-state record.
pub(crate) const CHERRY_PICK_VERSION: u32 = 2;

/// A cherry-pick in progress: the source parcel being applied, and the description the
/// completing `stack` should default to.
pub struct CherryPickState {
    /// The parcel whose diff is being applied (its authors are preserved on completion).
    pub source: String,

    /// The description the completing parcel should carry when the user gives none.
    pub description: Option<String>,

    /// The current pallet's head the pick was applied to: the completing parcel's parent, and the
    /// head the completing `stack` expects the pallet still to hold.
    pub our_head: String,

    /// The pallet the pick was applied to, and the only one `stack` completes it on.
    pub our_pallet: String,
}

/// Get the path of the cherry-pick-state file (bay-local).
fn state_path() -> PathBuf {
    bay_root().join(FILE_NAME_CHERRY_PICK)
}

/// Whether this bay holds a cherry-pick-state file, readable or not.
pub fn state_present() -> bool {
    std::fs::symlink_metadata(state_path()).is_ok()
}

/// Read the cherry-pick state, if a pick is in progress.
///
/// # Returns
/// * `Ok(Some(CherryPickState))` - The state of the pick in progress.
/// * `Ok(None)`                  - If no pick is in progress.
/// * `Err(String)`               - If the state file exists but is malformed.
pub fn read_state() -> Result<Option<CherryPickState>, String> {
    read_state_in(&bay_root())
}

/// Read the cherry-pick state of the bay whose state lives in `dir`, if a pick is in progress
/// there — see [`read_state`].
///
/// # Arguments
/// * `dir` - The bay's state directory.
pub fn read_state_in(dir: &Path) -> Result<Option<CherryPickState>, String> {
    let path = dir.join(FILE_NAME_CHERRY_PICK);
    let found =
        |reason: &str| format!("The pick state file \"{}\" {}", path.to_string_lossy(), reason);
    let damaged = |reason: String| {
        merge_state_heal::damaged_in(dir, &found(&reason), MergeRecord::Pick, None)
    };

    let Some(bytes) =
        merge_utils::read_record_bytes(&path).map_err(|e| e.map_or_else(|e| e, &damaged))?
    else {
        return Ok(None);
    };

    match parse_state(&bytes) {
        Ok(state) => Ok(Some(state)),
        Err(Unusable::Newer(reason)) => {
            Err(format!("{} Use the Forklift that wrote it.", found(&reason)))
        }
        Err(Unusable::Damaged(reason)) => Err(damaged(reason)),
    }
}

/// Parse the bytes of a cherry-pick-state file, or of its copy.
pub(crate) fn parse_state(bytes: &[u8]) -> Result<CherryPickState, Unusable> {
    let entries = record_utils::from_bytes(bytes, CHERRY_PICK_RECORD, CHERRY_PICK_VERSION)
        .map_err(|e| match e.is_newer(CHERRY_PICK_RECORD, CHERRY_PICK_VERSION) {
            true => Unusable::Newer(e.describe()),
            false => Unusable::Damaged(e.describe()),
        })?;

    let malformed = || Unusable::Damaged("is malformed.".to_string());

    let mut entries = entries.into_iter();
    let (Some(source), Some(our_head), Some(our_pallet)) =
        (entries.next(), entries.next(), entries.next())
    else {
        return Err(malformed());
    };
    let description = entries.next();
    if entries.next().is_some() {
        return Err(malformed());
    }

    let is_valid = object_utils::is_object_hash(&source)
        && object_utils::is_object_hash(&our_head)
        && crate::util::pallet_utils::validate_pallet_name(&our_pallet).is_ok();

    if !is_valid {
        return Err(malformed());
    }

    Ok(CherryPickState { source, description, our_head, our_pallet })
}

/// Write the cherry-pick state (atomically).
///
/// # Arguments
/// * `state` - The state to write.
///
/// # Returns
/// * `Ok(())`      - If the state was written.
/// * `Err(String)` - If the file could not be written.
pub fn write_state(state: &CherryPickState) -> Result<(), String> {
    let checkout = Checkout::active();
    merge_utils::write_record_and_copy(
        &DurablePath::cherry_pick(&checkout),
        &DurablePath::cherry_pick_copy(&checkout),
        &state_bytes(state),
    )
}

/// The bytes [`write_state`] writes for `state`.
pub(crate) fn state_bytes(state: &CherryPickState) -> Vec<u8> {
    let mut entries =
        vec![state.source.as_str(), state.our_head.as_str(), state.our_pallet.as_str()];
    entries.extend(state.description.as_deref());

    record_utils::to_bytes(CHERRY_PICK_RECORD, CHERRY_PICK_VERSION, entries)
}

/// Remove the cherry-pick state file (a no-op when none exists).
///
/// # Returns
/// * `Ok(())`      - If the state file is gone.
/// * `Err(String)` - If the file exists but could not be removed.
pub fn clear_state() -> Result<(), String> {
    merge_utils::remove_record_and_copy(&state_path(), &bay_root().join(FILE_NAME_CHERRY_PICK_COPY))
}

/// The distinct authors of a source parcel, in first-seen order (by identifier) — the
/// authors a cherry-pick preserves. Falls back to the picker when the source records none.
///
/// # Arguments
/// * `source` - The hash of the source parcel.
/// * `picker` - The operator performing the pick (the fallback author).
///
/// # Returns
/// * `Ok(Vec<Operator>)` - The preserved authors.
/// * `Err(String)`       - If the source parcel could not be loaded.
pub fn collect_source_authors(source: &str, picker: &Operator) -> Result<Vec<Operator>, String> {
    let parcel = object_utils::load_parcel(source)?;

    let mut authors: Vec<Operator> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for action in parcel.actions {
        if matches!(action.action, ParcelActionType::Author)
            && seen.insert(action.operator.identifier.clone())
        {
            authors.push(action.operator);
        }
    }

    if authors.is_empty() {
        authors.push(picker.clone());
    }

    Ok(authors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::file_utils;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "forklift-pick-state-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn state(description: Option<&str>) -> CherryPickState {
        CherryPickState {
            source: object_utils::hash_object_bytes(b"source"),
            description: description.map(str::to_string),
            our_head: object_utils::hash_object_bytes(b"head"),
            our_pallet: "main".to_string(),
        }
    }

    fn write(dir: &Path, bytes: &[u8]) {
        std::fs::write(dir.join(FILE_NAME_CHERRY_PICK), bytes).unwrap();
    }

    /// A state reads back field for field, with a description (one holding a line break included)
    /// and without one.
    #[test]
    fn the_pick_state_record_round_trips() {
        let dir = scratch("round-trip");

        for description in [Some("a pick\nover two lines"), None] {
            let written = state(description);
            write(&dir, &state_bytes(&written));
            let read = read_state_in(&dir).unwrap().unwrap();

            assert_eq!(read.source, written.source);
            assert_eq!(read.our_head, written.our_head);
            assert_eq!(read.our_pallet, written.our_pallet);
            assert_eq!(read.description, written.description);
        }
        let _ = file_utils::remove_dir_all(&dir);
    }

    /// A state file without a header, such as the JSON written before it was a record, is refused.
    #[test]
    fn a_pick_state_without_a_header_is_refused() {
        let dir = scratch("unversioned");
        write(&dir, b"{\"source\":\"x\"}\n");

        let error = read_state_in(&dir).err().unwrap();
        assert!(error.contains("has no format header"), "{}", error);
        let _ = file_utils::remove_dir_all(&dir);
    }

    /// A record with fewer than three entries or more than four is refused, as is one whose head is
    /// not a hash.
    #[test]
    fn a_pick_state_with_the_wrong_entries_is_refused() {
        let dir = scratch("entries");
        let good = state(Some("description"));

        let short = [good.source.as_str(), good.our_head.as_str()];
        let long = [good.source.as_str(), good.our_head.as_str(), "main", "description", "extra"];
        let bad_head = [good.source.as_str(), "not-a-hash", "main"];

        for entries in [&short[..], &long[..], &bad_head[..]] {
            write(
                &dir,
                &record_utils::to_bytes(
                    CHERRY_PICK_RECORD,
                    CHERRY_PICK_VERSION,
                    entries.iter().copied(),
                ),
            );
            let error = read_state_in(&dir)
                .err()
                .unwrap_or_else(|| panic!("{:?} must be refused", entries));
            assert!(error.contains("is malformed"), "{}", error);
        }
        let _ = file_utils::remove_dir_all(&dir);
    }
}
