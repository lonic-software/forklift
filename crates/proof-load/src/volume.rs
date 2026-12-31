//! Volume faults: a work tree on a volume that folds case, or keeps no executable bit (exFAT, vfat).
//!
//! Only the work tree goes there, and only from the clone on: the history before it is recorded on
//! the scratch volume, since a file first tracked on a volume without the bit is recorded without
//! one, and the readback lays each record out under the scratch root, since a volume without the
//! bit reads every file the same and would lose what is being judged. The clone moves the work tree
//! ([`Scratch::move_work`]); everything after it, the faulted command, retry, remedies and heal,
//! runs there.
//!
//! These are standing conditions, not lifted ones. The other environment faults are lifted before
//! the retry that grades them (see `conditions`), because a user can free space or restore write
//! access; nobody lifts the file system their checkout lives on, so here the retry, every remedy
//! and heal run on the same volume, and what is graded is whether the tool records correctly there
//! at all.
//!
//! What the volume is, is measured, never assumed: a probe writes a file and reads it back under
//! another case, and sets the executable bit both off and on, as Forklift's own probe does, since
//! a volume that reads every file executable would pass a one-way check. A cell runs only where
//! the probe found its property, so a folder lacking it never reports that cell's coverage; one
//! that has it does, whatever volume it is (the default macOS volume folds case, so a folder there
//! answers the case-folding cell and not the no-exec one).

use std::path::Path;
use std::time::Duration;

use crate::corpus::Corpus;
use crate::damage::{self, Kind, Warehouse};
use crate::faulted::{self, Context, Graded, Programs};
use crate::report::Category;
use crate::runner::{self, RunError};
use crate::scenario::{Scenario, Tool};
use crate::scrub::{Environment, Scratch};

/// What the probe found the folding volume to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Probed {
    /// A file written under one case is found under another.
    pub folds_case: bool,
    /// The executable bit reads back off after it is cleared and on after it is set.
    pub keeps_executable_bit: bool,
}

/// Probes the empty folder `folder` for both properties, leaving nothing behind. Fails loudly on
/// anything the probe cannot judge.
pub fn probe(folder: &Path) -> Result<Probed, String> {
    fn io(path: &Path) -> impl FnOnce(std::io::Error) -> String + '_ {
        move |error| format!("probing {}: {}", path.display(), error)
    }
    let upper = folder.join("PROOF-LOAD-PROBE");
    std::fs::OpenOptions::new().write(true).create_new(true).open(&upper).map_err(io(&upper))?;
    let lower = folder.join("proof-load-probe");
    let folds_case = std::fs::symlink_metadata(&lower).is_ok();
    let keeps = keeps_executable_bit(&upper);
    damage::apply(&upper, Kind::Delete, 0)
        .map_err(|error| format!("removing the probe {}: {:?}", upper.display(), error))?;
    Ok(Probed { folds_case, keeps_executable_bit: keeps.map_err(io(&upper))? })
}

/// Whether `file`'s volume keeps the executable bit, measured as [`keeps_bit_when`] says.
fn keeps_executable_bit(file: &Path) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: geteuid takes no arguments, cannot fail and touches no memory of ours.
        let owner = unsafe { libc::geteuid() };
        let owned = std::fs::symlink_metadata(file)?.uid() == owner;
        keeps_bit_when(
            owned,
            |mode| std::fs::set_permissions(file, std::fs::Permissions::from_mode(mode)),
            || {
                std::fs::symlink_metadata(file).map(|metadata| {
                    crate::oracle::executable_when(true, crate::oracle::mode(&metadata))
                })
            },
        )
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "no executable bit is probed on this platform",
        ))
    }
}

/// EPERM, the same number on Linux and macOS.
const EPERM: i32 = 1;

/// Whether `error`, from a change of mode of a file the harness owns, is the volume refusing modes
/// at all: vfat answers EPERM, and a platform without the call answers unsupported. EACCES is not
/// this (a policy or a server refusing the caller), nor is any other error. EPERM says this only
/// of a file the caller owns: it is also what a change of mode of someone else's file answers, as
/// on a mount that gives every new file a fixed other owner, so the probe checks ownership first.
pub fn refuses_modes(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(EPERM) || error.kind() == std::io::ErrorKind::Unsupported
}

/// The two-way bit probe over `set` (change the mode) and `read` (whether the file now reads
/// executable): mode 0644 must read not executable and then 0755 executable. A change of mode the
/// volume refuses ([`refuses_modes`]) on a file the caller `owned` means it keeps no bit; any other
/// error, or that refusal of a file someone else owns, is no answer and fails the probe.
pub fn keeps_bit_when(
    owned: bool,
    mut set: impl FnMut(u32) -> std::io::Result<()>,
    mut read: impl FnMut() -> std::io::Result<bool>,
) -> std::io::Result<bool> {
    for (mode, executable) in [(0o644, false), (0o755, true)] {
        match set(mode) {
            Ok(()) => {}
            Err(error) if owned && refuses_modes(&error) => return Ok(false),
            Err(error) => return Err(error),
        }
        if read()? != executable {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Why the cell of volume fault `category` is not run, given what the probe found; None where it
/// runs.
pub fn not_run_because(probed: &Probed, category: Category) -> Option<&'static str> {
    match category {
        Category::CaseFolding if !probed.folds_case => {
            Some("the folding volume given does not fold case")
        }
        Category::NoExec if probed.keeps_executable_bit => {
            Some("the folding volume given keeps the executable bit")
        }
        Category::CaseFolding | Category::NoExec => None,
        _ => Some("not a volume fault"),
    }
}

/// Builds `scenario` with its clone on the folding volume `scratch` names, and grades its faulted
/// command there: the readback, one plain retry, the remedies, and heal, the volume standing
/// throughout. A history whose clone did not move the work tree graded nothing on the volume, and
/// fails rather than passing as a run.
pub fn folded(
    scenario: &Scenario,
    corpus: &Corpus,
    programs: &Programs,
    scratch: &Scratch,
    environment: &Environment,
    limit: Duration,
) -> Result<Graded, RunError> {
    let built = runner::build(
        scenario,
        corpus,
        Tool::Forklift,
        &programs.forklift,
        programs.server.as_deref(),
        scratch,
        environment,
        limit,
        None,
    )?;
    if !scratch.work_moved() {
        return Err(RunError::Io(format!(
            "scenario {} built without moving its work tree onto the folding volume: no clone moved it",
            scenario.id
        )));
    }
    let corpus = &scenario.corpus(corpus);
    let (expected, index) = faulted::expected(scenario, corpus, &built, Warehouse::Client)?;
    let context = Context {
        tool: Tool::Forklift,
        corpus,
        programs,
        scratch,
        environment,
        limit,
        then: &scenario.then,
        url: built.url(),
        host: built.host.as_ref(),
        scope: scenario.scope(),
        via_host: false,
        history: None,
    };
    faulted::grade_after(&context, &expected, index, |context, steps| {
        context.record(index, steps).map(drop)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn refused(kind: std::io::ErrorKind) -> std::io::Error {
        std::io::Error::new(kind, "refused")
    }

    /// The bit probe reads both directions: a volume reading every file executable keeps no bit,
    /// though setting the bit "works" there; one refusing the change of the caller's own file with
    /// EPERM keeps none; EPERM on a file someone else owns, EACCES and any other error are no
    /// answer.
    ///
    /// Revert: probe only that 0755 reads executable → the always-executable volume (exFAT) is
    /// called one that keeps the bit, and the no-exec cell never runs; count every error as no bit
    /// → a failing disk passes as a no-exec volume; count EACCES → a root-squashed NFS folder
    /// passes as one; skip the ownership check → a mount giving new files another owner passes
    /// as one.
    #[test]
    fn the_bit_probe_reads_both_directions() {
        let modes = |answers: &[bool]| {
            let answers = RefCell::new(answers.to_vec());
            move || Ok(answers.borrow_mut().remove(0))
        };
        assert!(
            keeps_bit_when(true, |_| Ok(()), modes(&[false, true])).unwrap(),
            "an ordinary volume"
        );
        assert!(
            !keeps_bit_when(true, |_| Ok(()), modes(&[true, true])).unwrap(),
            "every file executable: exFAT"
        );
        assert!(
            !keeps_bit_when(true, |_| Ok(()), modes(&[false, false])).unwrap(),
            "no file executable"
        );
        assert!(
            !keeps_bit_when(true, |_| Err(std::io::Error::from_raw_os_error(EPERM)), modes(&[]))
                .unwrap(),
            "vfat answers EPERM"
        );
        assert!(
            keeps_bit_when(true, |_| Err(std::io::Error::from_raw_os_error(13)), modes(&[]))
                .is_err(),
            "EACCES is no answer"
        );
        assert!(
            keeps_bit_when(
                true,
                |_| Err(refused(std::io::ErrorKind::PermissionDenied)),
                modes(&[])
            )
            .is_err(),
            "nor a denial without EPERM"
        );
        assert!(
            !keeps_bit_when(true, |_| Err(refused(std::io::ErrorKind::Unsupported)), modes(&[]))
                .unwrap()
        );
        assert!(
            keeps_bit_when(true, |_| Err(refused(std::io::ErrorKind::Other)), modes(&[])).is_err(),
            "no answer is not an answer"
        );
        assert!(
            keeps_bit_when(false, |_| Err(std::io::Error::from_raw_os_error(EPERM)), modes(&[]))
                .is_err(),
            "EPERM on another's file is no answer"
        );
        assert!(
            !keeps_bit_when(false, |_| Ok(()), modes(&[true, true])).unwrap(),
            "ownership never matters to a mode that reads back"
        );
        assert!(
            keeps_bit_when(true, |_| Ok(()), || Err(refused(std::io::ErrorKind::NotFound)))
                .is_err()
        );
    }

    /// Each cell runs only where its property holds, so an ordinary folder passed by mistake
    /// reports neither.
    ///
    /// Revert: run the case-folding cell whatever the probe said → a case-sensitive folder
    /// reports case-folding coverage it never had.
    #[test]
    fn a_cell_runs_only_where_its_property_holds() {
        let volume = |folds_case, keeps_executable_bit| Probed { folds_case, keeps_executable_bit };
        let (case, exec) = (Category::CaseFolding, Category::NoExec);
        assert_eq!(not_run_because(&volume(true, false), case), None, "exFAT");
        assert_eq!(not_run_because(&volume(true, false), exec), None);
        assert!(not_run_because(&volume(false, true), case).is_some(), "ext4");
        assert!(not_run_because(&volume(false, true), exec).is_some());
        assert_eq!(
            not_run_because(&volume(true, true), case),
            None,
            "APFS folds case and keeps the bit"
        );
        assert!(not_run_because(&volume(true, true), exec).is_some());
        assert!(not_run_because(&volume(true, false), Category::DiskFull).is_some());
    }

    /// The probe on the test's own temp folder answers, leaves the folder empty, and on Unix
    /// finds the bit kept, as every volume the tests run on does.
    #[cfg(unix)]
    #[test]
    fn the_probe_leaves_nothing_behind() {
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let folder =
            std::env::temp_dir().join(format!("proof-load-probe-{}-{}", std::process::id(), nanos));
        std::fs::create_dir_all(&folder).unwrap();
        let probed = probe(&folder).unwrap();
        assert!(probed.keeps_executable_bit);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
    }
}
