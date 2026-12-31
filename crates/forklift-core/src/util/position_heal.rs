//! `heal`'s repair of the bay's position (which pallet the bay stands on, and the parcel its files
//! stand on), when it is missing or damaged.
//!
//! Only exact evidence rebuilds it. The position's copy, written right after it by every position
//! write ([`pallet_utils::write_position_for`]), is the last position the bay was given. Failing
//! that, a standing operation marker's source is where the bay stood when that operation began,
//! and the recovery that runs later in the same heal moves it on from there. The undo journal is
//! never used: most position writes are not journaled, so its newest entry can name a pallet the
//! bay has left while that pallet's head still equals the base it records. Without exact evidence
//! the operator chooses (`heal --position <pallet>`), taking the files as standing on that
//! pallet's head.
//!
//! A healthy position whose copy does not match it has its copy rewritten. A position a newer
//! version wrote is left alone.

use serde::Serialize;

use crate::error::{CoreError, RefusalCode};
use crate::util::pallet_utils::{self, BayPosition, PositionCopy, PositionUnread};
use crate::util::taint_utils::{Checkout, DurablePath};
use crate::util::{file_utils, journal_utils, operation_utils};

/// Where a rebuilt position came from.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PositionSource {
    /// The position's own copy, the last position written.
    Copy,

    /// The source of the operation left unfinished, which recovery then moves on.
    Operation,

    /// The pallet `--position` named, at its head.
    Chosen,
}

/// A position `heal` wrote.
#[cfg_attr(feature = "docgen", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PositionRebuilt {
    /// The pallet the bay now stands on.
    pub pallet: String,

    /// The parcel its files are taken to stand on; absent for an unborn pallet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,

    /// What it was rebuilt from.
    pub from: PositionSource,
}

impl PositionRebuilt {
    /// The sentence a person is told.
    pub fn sentence(&self) -> String {
        let at = match &self.base {
            Some(base) => format!("parcel {}", base),
            None => "no parcel yet".to_string(),
        };
        let from = match self.from {
            PositionSource::Copy => "from its copy",
            PositionSource::Operation => "from where the operation left unfinished began",
            PositionSource::Chosen => {
                "as --position chose; the files are taken as standing on that head, and \"forklift stocktake\" shows how they differ from it"
            }
        };
        format!("Rebuilt the bay's position on pallet \"{}\" at {}, {}.", self.pallet, at, from)
    }
}

/// Repair the bay's position. `chosen` is the pallet `--position` named, if any.
///
/// # Returns
/// * `Ok(None)`                  - The position reads (its copy rewritten to match, if it did not),
///                                 or a newer version wrote it.
/// * `Ok(Some(PositionRebuilt))` - What was written.
/// * `Err(String)`               - A `bay_position_damaged` refusal when there is no exact evidence
///                                 and nothing was chosen; a refusal of `--position` on a position
///                                 that reads, or of a pallet it cannot stand on; or a failed
///                                 read or write. Nothing was changed but what a write says.
pub fn repair(
    chosen: Option<&str>,
    notes: &mut Vec<String>,
) -> Result<Option<PositionRebuilt>, String> {
    let checkout = Checkout::active();
    let durable = DurablePath::position(&checkout);
    let path = durable.as_path();

    let unread = match std::fs::read(path) {
        Ok(bytes) => match pallet_utils::decode_position(&bytes) {
            Ok(position) => return keep(&checkout, position, chosen, notes),
            Err(PositionUnread::Newer(reason)) => {
                return match chosen {
                    Some(_) => Err(format!(
                        "The bay position file \"{}\" {} This version of Forklift never writes over it, so \
                    --position was not applied.",
                        path.to_string_lossy(),
                        reason
                    )),
                    None => Ok(None),
                };
            }
            Err(PositionUnread::Damaged(reason)) => reason,
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "is missing.".to_string(),
        // A position that is there but cannot be read now (permissions, a busy device) may be
        // sound: nothing is written over it.
        Err(e) => {
            return Err(format!(
                "The bay position file \"{}\" cannot be read: {}. Nothing was changed.",
                path.to_string_lossy(),
                e
            ));
        }
    };

    let copy = pallet_utils::read_position_copy_for(&checkout);
    let copy_path = DurablePath::position_copy(&checkout);

    // A copy that is there but cannot be read now may be sound, like the position itself.
    if let PositionCopy::Unreadable(reason) = &copy {
        return Err(format!(
            "The bay position file \"{}\" {} Its copy \"{}\" cannot be read: {}. Nothing was changed.",
            path.to_string_lossy(),
            unread,
            copy_path.as_path().to_string_lossy(),
            reason
        ));
    }

    // A copy a newer version wrote is that version's record of the position: never written over.
    if let PositionCopy::Newer(reason) = &copy {
        return Err(format!(
            "The bay position file \"{}\" {} Its copy \"{}\" {} This version of Forklift never \
            writes over it, so nothing was changed.",
            path.to_string_lossy(),
            unread,
            copy_path.as_path().to_string_lossy(),
            reason
        ));
    }

    let evidence = match (copy, operation_utils::read()?) {
        // While an operation stands, the copy is its witness only if it is where that operation
        // began or was going: a copy left stale by an earlier crash is not.
        (PositionCopy::Reads(copy), Some(operation))
            if copy != operation.source && copy != operation.target =>
        {
            Some((operation.source, PositionSource::Operation))
        }
        (PositionCopy::Reads(copy), _) => Some((copy, PositionSource::Copy)),
        (_, Some(operation)) => Some((operation.source, PositionSource::Operation)),
        (_, None) => None,
    };

    let (position, from) = match (evidence, chosen) {
        // Exact evidence outranks a guess: recovery of a standing operation needs the bay where
        // that operation left it, and a copy says where it stood.
        (Some((_, from)), Some(_)) => {
            return Err(format!(
                "The bay's position can be rebuilt {}, so --position was not applied and nothing was \
            changed.",
                match from {
                    PositionSource::Operation => "from the operation left unfinished",
                    _ => "from its copy",
                }
            ));
        }
        (Some(evidence), None) => evidence,
        (None, Some(pallet)) => (chosen_position(pallet)?, PositionSource::Chosen),
        (None, None) => return Err(no_evidence(path, &unread)),
    };

    pallet_utils::write_position_for(&checkout, &position)?;

    Ok(Some(PositionRebuilt { pallet: position.pallet, base: position.base, from }))
}

/// Whether [`repair`] would set a `--position` it is given: the position is lost or damaged, and
/// neither a copy nor an operation left unfinished says where it stood. Otherwise it refuses
/// `--position` before writing anything.
pub fn sets_chosen() -> Result<bool, String> {
    let checkout = Checkout::active();

    match std::fs::read(DurablePath::position(&checkout).as_path()) {
        Ok(bytes) => {
            if !matches!(pallet_utils::decode_position(&bytes), Err(PositionUnread::Damaged(_))) {
                return Ok(false);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Ok(false),
    }

    Ok(matches!(pallet_utils::read_position_copy_for(&checkout), PositionCopy::Unusable)
        && operation_utils::read()?.is_none())
}

/// A position that reads: `--position` is refused over it, and its copy is rewritten if it does
/// not match. A copy that holds another position is a false witness, so it is removed when it
/// cannot be rewritten; one that holds nothing usable witnesses nothing, so failing to rewrite it
/// blocks no other repair and is a note. A copy a newer version wrote is kept.
fn keep(
    checkout: &Checkout,
    position: BayPosition,
    chosen: Option<&str>,
    notes: &mut Vec<String>,
) -> Result<Option<PositionRebuilt>, String> {
    if chosen.is_some() {
        return Err(format!(
            "The bay's position reads: it stands on pallet \"{}\". --position sets only a position that \
            is lost or damaged, so nothing was changed; \"forklift shift\" moves a bay to another pallet.",
            position.pallet
        ));
    }

    match pallet_utils::read_position_copy_for(checkout) {
        PositionCopy::Reads(copy) if copy == position => {}
        PositionCopy::Newer(_) => {}
        PositionCopy::Reads(_) => {
            if let Err(written) = pallet_utils::write_position_copy_for(checkout, &position) {
                let path = DurablePath::position_copy(checkout);
                match file_utils::remove_file(path.as_path()) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(removed) => {
                        return Err(format!(
                            "The bay position copy \"{}\" holds another position than the bay's, and could \
                        neither be rewritten ({}) nor removed ({}).",
                            path.as_path().to_string_lossy(),
                            written.trim_end_matches('.'),
                            removed
                        ));
                    }
                }
            }
        }
        PositionCopy::Unusable | PositionCopy::Unreadable(_) => {
            if let Err(error) = pallet_utils::write_position_copy_for(checkout, &position) {
                notes.push(format!(
                    "The bay position's copy could not be rewritten ({}), so a later loss of the position \
                    has no copy to rebuild it from.",
                    error.trim_end_matches('.')
                ));
            }
        }
    }

    Ok(None)
}

/// The position `--position <pallet>` sets: the pallet at its head, or unborn when the warehouse
/// has no user pallet at all.
fn chosen_position(pallet: &str) -> Result<BayPosition, String> {
    pallet_utils::validate_pallet_name(pallet)?;

    // `--ref` writes run before this step, so a damaged ref can be set in the same run: the
    // refusal's next step says so, where a bare heal would refuse the lost position again. Only a
    // refusal whose own way out is heal names `--ref`: the others (a link on the way, something
    // that is not a file at the ref's path, a path that cannot be read) are not damage `--ref`
    // admits, so they keep their own step.
    let head =
        pallet_utils::get_pallet_head(pallet).map_err(|error| match CoreError::from(error) {
            CoreError::Refusal { code: RefusalCode::RefDamaged, message, next_step, details }
                if next_step == pallet_utils::HEAL_STEP =>
            {
                let next = format!("forklift heal --position {} --ref {}=<parcel>", pallet, pallet);
                match details {
                    Some(details) => CoreError::refusal_with_details(
                        RefusalCode::RefDamaged,
                        message,
                        next,
                        details,
                    ),
                    None => CoreError::refusal(RefusalCode::RefDamaged, message, next),
                }
                .into()
            }
            other => String::from(other),
        })?;

    match head {
        Some(head) => Ok(BayPosition::new(pallet, Some(head))),
        None if pallet_utils::list_pallets()?.is_empty() => Ok(BayPosition::new(pallet, None)),
        None => Err(format!(
            "Pallet \"{}\" does not exist, so the bay cannot be put on it; nothing was changed. The \
            pallets are: {}.",
            pallet,
            quoted(&pallet_utils::list_pallets()?)
        )),
    }
}

/// The refusal when nothing says exactly where the bay stood.
fn no_evidence(path: &std::path::Path, reason: &str) -> String {
    let pallets = pallet_utils::list_pallets();

    let hint = journal_utils::peek().ok().flatten()
        .map(|entry| entry.after.current_pallet)
        .map(|pallet| format!(
            " The undo journal last recorded the bay on pallet \"{}\", but other commands move a bay \
            without journaling, so that is only a hint.",
            pallet
        ))
        .unwrap_or_default();

    // A listing that fails says nothing of which pallets there are, so it is never read as none.
    let known = match pallets {
        Ok(pallets) if pallets.is_empty() => " The warehouse has no pallets yet.".to_string(),
        Ok(pallets) => format!(" The pallets are: {}.", quoted(&pallets)),
        Err(error) => format!(" The pallets could not be listed: {}.", error.trim_end_matches('.')),
    };

    CoreError::refusal(
        RefusalCode::BayPositionDamaged,
        format!(
            "The bay position file \"{}\" {} It has no readable copy and no operation was left \
            unfinished, so where the bay stood cannot be told; nothing was changed.{}{}",
            path.to_string_lossy(),
            reason,
            known,
            hint
        ),
        "forklift heal --position <pallet>",
    )
    .into()
}

/// `names`, each quoted, comma-separated.
fn quoted(names: &[String]) -> String {
    names.iter().map(|name| format!("\"{}\"", name)).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::globals::{StorageRootScope, forklift_root};
    use crate::util::taint_utils;

    /// A copy that holds another position and cannot be rewritten is removed, and the position
    /// it stands beside is kept.
    /// Revert: remove the position in place of its copy → the position is gone and the copy
    /// stands → red.
    #[test]
    fn a_false_copy_that_cannot_be_rewritten_is_removed_and_the_position_kept() {
        let root = std::env::temp_dir()
            .join(format!("forklift-position-heal-false-copy-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let position = BayPosition::new("main", None);
        pallet_utils::write_position_for(&Checkout::Main, &position).unwrap();
        pallet_utils::write_position_copy_for(&Checkout::Main, &BayPosition::new("other", None))
            .unwrap();
        let dir = forklift_root();
        assert!(
            matches!(pallet_utils::read_position_copy_for(&Checkout::Main), PositionCopy::Reads(copy) if copy.pallet == "other")
        );

        // A taint standing in this warehouse refuses every write before its rename; a removal
        // still runs.
        let _serial = taint_utils::ACTIVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::fs::create_dir_all(dir.join("taint")).unwrap();
        std::fs::write(
            dir.join("taint").join("taint-99999-0"),
            taint_utils::taint_file_bytes(["objects"]),
        )
        .unwrap();
        taint_utils::activate();

        assert_eq!(repair(None, &mut Vec::new()), Ok(None));

        let copy = std::fs::symlink_metadata(dir.join(pallet_utils::FILE_NAME_POSITION_COPY));
        assert!(
            matches!(copy, Err(ref e) if e.kind() == std::io::ErrorKind::NotFound),
            "the copy stands: {:?}",
            copy
        );
        let kept = std::fs::read(dir.join(pallet_utils::FILE_NAME_POSITION)).unwrap();
        assert_eq!(pallet_utils::decode_position(&kept).ok(), Some(position));

        taint_utils::reset_activation_for_test();
        drop(_serial);
        let _ = file_utils::remove_dir_all(&root);
    }

    /// `--position` is set only over a position that is lost or damaged with no copy and no
    /// operation left unfinished to witness it: a position that reads, that a newer version wrote,
    /// or that cannot be read now is kept, and a copy that reads is the evidence.
    /// Revert: read the copy where the position is read → a sound position with no copy reads
    /// as lost → red.
    #[test]
    fn a_chosen_position_is_set_only_where_nothing_witnesses_the_position() {
        #[derive(Debug)]
        enum File<'a> {
            Absent,
            Bytes(&'a [u8]),
            Folder,
        }

        let root = std::env::temp_dir()
            .join(format!("forklift-position-heal-sets-chosen-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&root);
        let dir = root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        let main = BayPosition::new("main", None);
        pallet_utils::write_position_for(&Checkout::Main, &main).unwrap();
        let sound = std::fs::read(dir.join("position")).unwrap();
        let newer = crate::util::record_utils::to_bytes("position", 99, ["main", ""]);
        let damaged = &b"not a position\n"[..];

        for (position, copy, marker, sets) in [
            (File::Absent, File::Absent, false, true),
            (File::Bytes(damaged), File::Absent, false, true),
            (File::Absent, File::Bytes(damaged), false, true),
            (File::Bytes(&sound), File::Absent, false, false),
            (File::Absent, File::Bytes(&sound), false, false),
            (File::Bytes(damaged), File::Bytes(&sound), false, false),
            (File::Bytes(&newer), File::Absent, false, false),
            (File::Folder, File::Absent, false, false),
            (File::Absent, File::Folder, false, false),
            (File::Absent, File::Bytes(&newer), false, false),
            (File::Absent, File::Absent, true, false),
        ] {
            for (file, state) in [("position", &position), ("position-copy", &copy)] {
                let path = dir.join(file);
                let _ = file_utils::remove_dir_all(&path);
                let _ = file_utils::remove_file(&path);
                match state {
                    File::Absent => {}
                    File::Bytes(bytes) => std::fs::write(&path, bytes).unwrap(),
                    File::Folder => std::fs::create_dir(&path).unwrap(),
                }
            }
            let _ = file_utils::remove_file(dir.join(operation_utils::FILE_NAME_OPERATION));
            if marker {
                let operation = operation_utils::Operation::new(
                    operation_utils::OperationKind::Shift,
                    main.clone(),
                    None,
                    main.clone(),
                );
                operation_utils::raise_in(&dir, &operation).unwrap();
            }
            assert_eq!(
                sets_chosen(),
                Ok(sets),
                "position {:?}, copy {:?}, marker {}",
                position,
                copy,
                marker
            );
        }

        let _ = file_utils::remove_dir_all(&root);
    }
}

// heal --position names `--ref` only for a ref `--ref` admits: a refusal for a link, on the way
// or at the ref's path itself, keeps its own step. Unix only: planted symbolic links. The
// opposite direction, a ref whose bytes are no head naming `--ref`, is the integration test
// position_on_a_pallet_whose_ref_is_damaged_names_ref.
#[cfg(all(test, unix))]
mod ref_step_for_a_link {
    use super::*;
    use crate::globals::StorageRootScope;

    // pallets/a and pallets/b are links to an outside folder: a/b lies behind a link on the way,
    // and b's ref path is itself a link. Mutations: name `--ref` for every refusal → red at a/b;
    // keep only the link-on-the-way step and name `--ref` for the rest → red at b, green at a/b.
    #[test]
    fn a_link_refusal_keeps_its_own_step() {
        // Resolved, so the planted links are the only ones on the way (macOS reaches its
        // temporary folder through /var, a link).
        let root = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("forklift-position-heal-ref-step-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );

        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        for name in ["a", "b"] {
            let at = pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, name);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&outside, &at).unwrap();
        }

        for (pallet, step) in [
            (
                "a/b",
                "Put a folder where the link stands, moving the link aside (with what it points to copied into the \
                folder, if it belongs to this warehouse), then run the command again.",
            ),
            ("b", "Move aside what stands at the ref's path, then run the command again."),
        ] {
            let refused =
                chosen_position(pallet).expect_err("a ref at or behind a link is refused");
            let (code, _, next) = crate::error::deframe(&refused).unwrap();
            assert_eq!(code, "ref_damaged", "{}", pallet);
            assert_eq!(next, step, "{}", pallet);
        }

        // A ref path that cannot be read keeps its own step too. Mutation: keep only the
        // link-on-the-way and blocked steps and name `--ref` for the rest → red here.
        use std::os::unix::fs::PermissionsExt;
        let pallets = pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, "c")
            .parent()
            .unwrap()
            .to_path_buf();
        std::fs::set_permissions(&pallets, std::fs::Permissions::from_mode(0o000)).unwrap();
        let refused = chosen_position("c").expect_err("a ref that cannot be read is refused");
        std::fs::set_permissions(&pallets, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (code, _, next) = crate::error::deframe(&refused).unwrap();
        assert_eq!(code, "ref_damaged");
        assert_eq!(
            next,
            "Make the ref's file and the folders on the way to it readable, then run the command again."
        );
        let _ = file_utils::remove_dir_all(&root);
    }

    // A damaged position with nothing to rebuild it from names the pallets; a listing that
    // fails is said, never read as a warehouse with none. Mutation: read a failed listing as
    // empty → "has no pallets yet", red.
    #[test]
    fn a_listing_that_fails_is_never_read_as_no_pallets() {
        let root = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("forklift-position-heal-no-evidence-{}", std::process::id()));
        let _ = file_utils::remove_dir_all(&root);
        let dir = root.join(crate::globals::FOLDER_NAME_FORKLIFT_ROOT);
        std::fs::create_dir_all(&dir).unwrap();
        let _scope = StorageRootScope::enter(&root);
        crate::util::warehouse_utils::mark_for_test(
            crate::util::warehouse_utils::WarehouseMode::Full,
        );
        std::fs::write(dir.join(pallet_utils::FILE_NAME_POSITION), b"not a position\n").unwrap();
        let main = pallet_utils::get_pallet_ref_path(pallet_utils::PalletNamespace::User, "main");
        std::fs::create_dir_all(main.parent().unwrap()).unwrap();
        std::fs::write(&main, b"garbage\n").unwrap();

        let refusal = |error: String| crate::error::deframe(&error).unwrap().1.into_owned();
        let listed =
            refusal(repair(None, &mut Vec::new()).expect_err("nothing says where the bay stood"));
        assert!(listed.contains(" The pallets are: \"main\"."), "{}", listed);

        // Root reads a folder whatever its mode, so the failing listing runs only as another user.
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let pallets = main.parent().unwrap();
            std::fs::set_permissions(pallets, std::fs::Permissions::from_mode(0o000)).unwrap();
            let unlisted = repair(None, &mut Vec::new());
            std::fs::set_permissions(pallets, std::fs::Permissions::from_mode(0o755)).unwrap();
            let unlisted = refusal(unlisted.expect_err("nothing says where the bay stood"));
            assert!(unlisted.contains(" The pallets could not be listed: "), "{}", unlisted);
            assert!(!unlisted.contains("no pallets yet"), "{}", unlisted);
        }
        let _ = file_utils::remove_dir_all(&root);
    }
}
