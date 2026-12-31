//! How a command puts a tracked file into the working directory: the new content replaces the file
//! in one step, a file already there keeps the permissions the user chose, and a new one gets what
//! the umask allows.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use forklift_core::util::file_utils::{self, CRASH_POINT_EXIT_CODE};

use crate::common::forklift_command;

/// A file large enough to be stored in chunks, which are assembled by a writer of their own.
const CHUNKED_BYTES: usize = 9 * 1024 * 1024;

/// One isolated warehouse, removed when the test ends.
struct Warehouse {
    base: PathBuf,
    root: PathBuf,
}

impl Drop for Warehouse {
    fn drop(&mut self) {
        let _ = file_utils::remove_dir_all(&self.base);
    }
}

impl Warehouse {
    /// A warehouse whose `main` holds each of `files` as `old`, and `feature` as `new`.
    fn with_two_versions(name: &str, files: &[(&str, &[u8], &[u8])]) -> Warehouse {
        let base =
            std::env::temp_dir().join(format!("forklift-writes-{}-{}", name, std::process::id()));
        let root = base.join("warehouse");
        let _ = file_utils::remove_dir_all(&base);
        std::fs::create_dir_all(&root).unwrap();
        let warehouse = Warehouse { base, root };

        warehouse.run_ok(&["prepare"]);
        warehouse.run_ok(&["config", "set", "operator.identifier", "writes@forklift"]);
        warehouse.write_all(files.iter().map(|(file, old, _)| (*file, *old)));
        warehouse.stack("old");
        warehouse.run_ok(&["pallet", "create", "feature"]);
        warehouse.write_all(files.iter().map(|(file, _, new)| (*file, *new)));
        warehouse.stack("new");
        warehouse.run_ok(&["shift", "main"]);

        warehouse
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = forklift_command();
        command
            .args(args)
            .current_dir(&self.root)
            .env("FORKLIFT_GLOBAL_CONFIG", self.base.join("global-config.toml"))
            .env("FORKLIFT_KEYS_DIR", self.base.join("keys"));
        command
    }

    fn run_ok(&self, args: &[&str]) -> Output {
        let output = self.command(args).output().unwrap();
        assert!(output.status.success(), "`{}` failed: {}", args.join(" "), text(&output));
        output
    }

    fn write_all<'a>(&self, files: impl Iterator<Item = (&'a str, &'a [u8])>) {
        for (file, content) in files {
            let path = self.root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
    }

    fn stack(&self, message: &str) {
        self.run_ok(&["load", "."]);
        self.run_ok(&["stack", "-m", message]);
    }

    fn path(&self, file: &str) -> PathBuf {
        self.root.join(file)
    }

    /// Assert that the working directory holds exactly what the current pallet does.
    fn assert_clean(&self, context: &str) {
        let stocktake = text(&self.run_ok(&["stocktake"]));
        for line in ["nothing is staged", "The working directory matches the inventory"] {
            assert!(stocktake.contains(line), "{context}: {stocktake}");
        }
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn set_readonly(path: &Path, readonly: bool) {
    let mut permissions = std::fs::metadata(path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)] // a test's own scratch file
    permissions.set_readonly(readonly);
    std::fs::set_permissions(path, permissions).unwrap();
}

/// A tracked file the user made read-only is replaced like any other, and stays read-only.
#[test]
fn a_read_only_file_is_replaced_and_stays_read_only() {
    let (old, new) = (vec![1u8; CHUNKED_BYTES], vec![2u8; CHUNKED_BYTES]);
    let warehouse = Warehouse::with_two_versions(
        "read-only",
        &[("a.txt", b"old\n", b"new\n"), ("big.bin", &old, &new), ("z.txt", b"old\n", b"new\n")],
    );
    for file in ["a.txt", "big.bin"] {
        set_readonly(&warehouse.path(file), true);
    }

    warehouse.run_ok(&["shift", "feature"]);

    assert_eq!(std::fs::read(warehouse.path("a.txt")).unwrap(), b"new\n");
    assert!(std::fs::read(warehouse.path("big.bin")).unwrap() == new, "the chunked file is whole");
    assert_eq!(std::fs::read(warehouse.path("z.txt")).unwrap(), b"new\n");
    warehouse.assert_clean("after the shift");
    for file in ["a.txt", "big.bin"] {
        let path = warehouse.path(file);
        assert!(std::fs::metadata(&path).unwrap().permissions().readonly(), "{file}");
        set_readonly(&path, false);
    }
}

/// Another name for a tracked file (a hard link) keeps its content when a command replaces the
/// file: the command writes a new file, never into the one the two names share.
#[test]
fn a_hard_link_to_a_replaced_file_keeps_its_content() {
    let warehouse =
        Warehouse::with_two_versions("hard-link", &[("shared.txt", b"old\n", b"new\n")]);
    let outside = warehouse.base.join("outside.txt");
    std::fs::hard_link(warehouse.path("shared.txt"), &outside).unwrap();

    warehouse.run_ok(&["shift", "feature"]);

    assert_eq!(std::fs::read(warehouse.path("shared.txt")).unwrap(), b"new\n");
    assert_eq!(std::fs::read(&outside).unwrap(), b"old\n");
}

/// A replaced file keeps its permission bits but for the executable ones, which follow the tracked
/// type; a file that is new to the working directory gets what the umask allows.
#[cfg(unix)]
#[test]
fn permissions_are_the_users_apart_from_the_executable_bit() {
    use std::os::unix::fs::PermissionsExt;

    let (old, new) = (vec![1u8; CHUNKED_BYTES], vec![2u8; CHUNKED_BYTES]);
    let warehouse = Warehouse::with_two_versions(
        "permissions",
        &[
            ("secret.txt", b"old\n", b"new\n"),
            ("group.txt", b"old\n", b"new\n"),
            ("secret.bin", &old, &new),
            ("becomes-a-tool.sh", b"old\n", b"new\n"),
        ],
    );
    let mode =
        |file: &str| std::fs::metadata(warehouse.path(file)).unwrap().permissions().mode() & 0o777;
    let set_mode = |file: &str, mode: u32| {
        let permissions = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(warehouse.path(file), permissions).unwrap();
    };

    warehouse.run_ok(&["shift", "feature"]);
    set_mode("becomes-a-tool.sh", 0o755);
    warehouse.write_all([("new.txt", &b"new\n"[..]), ("new.sh", &b"new\n"[..])].into_iter());
    set_mode("new.sh", 0o755);
    warehouse.stack("a tool, and two new files");
    warehouse.run_ok(&["shift", "main"]);

    set_mode("secret.txt", 0o600);
    set_mode("group.txt", 0o664);
    set_mode("secret.bin", 0o600);
    set_mode("becomes-a-tool.sh", 0o640);

    let shift_under_umask_027 = |pallet: &str| {
        let forklift = warehouse.command(&[]);
        let mut shell = Command::new("sh");
        shell.args(["-c", "umask 027 && exec \"$0\" shift \"$1\""]);
        shell.arg(forklift.get_program()).arg(pallet).current_dir(&warehouse.root);
        for (name, value) in forklift.get_envs() {
            match value {
                Some(value) => shell.env(name, value),
                None => shell.env_remove(name),
            };
        }
        let output = shell.output().unwrap();
        assert!(output.status.success(), "shift {pallet} failed: {}", text(&output));
    };
    let modes = |files: &[&str]| {
        files.iter().map(|file| format!("{file} {:o}", mode(file))).collect::<Vec<_>>()
    };

    shift_under_umask_027("feature");
    assert_eq!(
        modes(&["secret.txt", "group.txt", "secret.bin", "becomes-a-tool.sh", "new.txt", "new.sh"]),
        [
            "secret.txt 600",
            "group.txt 664",
            "secret.bin 600",
            "becomes-a-tool.sh 750",
            "new.txt 640",
            "new.sh 750"
        ]
    );
    warehouse.assert_clean("on feature");

    shift_under_umask_027("main");
    assert_eq!(
        modes(&["secret.txt", "becomes-a-tool.sh"]),
        ["secret.txt 600", "becomes-a-tool.sh 640"]
    );
    warehouse.assert_clean("back on main");
}

/// A `shift` stopped before any of its renames leaves every working file whole, and `heal` settles
/// the working directory on one pallet or the other with nothing left behind.
#[test]
fn a_shift_stopped_at_any_rename_leaves_whole_files_and_heals() {
    let files: [(&str, &[u8], &[u8]); 2] =
        [("a.txt", b"old\n", b"new\n"), ("b.txt", b"old\n", b"new\n")];
    let warehouse = Warehouse::with_two_versions("stopped", &files);
    let mut stopped_between_files = false;

    for at in 1.. {
        let output = warehouse
            .command(&["shift", "feature"])
            .env("FORKLIFT_DEBUG_CRASH_AT_RENAME", at.to_string())
            .output()
            .unwrap();
        let contents = files.map(|(file, _, _)| std::fs::read(warehouse.path(file)).unwrap());
        assert!(contents.iter().all(|c| c == b"old\n" || c == b"new\n"), "rename {at}");

        if output.status.code() != Some(CRASH_POINT_EXIT_CODE) {
            assert!(output.status.success(), "rename {at}: {}", text(&output));
            break;
        }

        stopped_between_files |= contents[0] != contents[1];
        // `heal` refuses where the stop came before anything it would undo.
        let healed = warehouse.command(&["heal"]).output().unwrap();
        warehouse.assert_clean(&format!("healed after rename {at}: {}", text(&healed)));
        warehouse.run_ok(&["shift", "main"]);
    }

    assert!(stopped_between_files, "no stop came between the two files' writes");
    let assembly = warehouse.path(".forklift").join("assembly");
    assert_eq!(std::fs::read_dir(assembly).unwrap().count(), 0, "a temporary file was left");
}

/// A replaced file keeps its group, so the group bits it keeps go on meaning the same people.
#[cfg(unix)]
#[test]
fn a_replaced_file_keeps_its_group() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};

    let warehouse = Warehouse::with_two_versions("group", &[("app.conf", b"old\n", b"new\n")]);
    let file = warehouse.path("app.conf");
    let stat = || std::fs::metadata(&file).unwrap();
    let first = stat().gid();

    // A user in one group only has no other to give the file to.
    let groups = Command::new("id").arg("-G").output().unwrap();
    let groups = String::from_utf8(groups.stdout).unwrap();
    let Some(group) = groups
        .split_whitespace()
        .map(|group| group.parse::<u32>().unwrap())
        .find(|group| *group != first && chown(&file, None, Some(*group)).is_ok())
    else {
        eprintln!("skipping: this user is in one group only");
        return;
    };
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();

    warehouse.run_ok(&["shift", "feature"]);

    assert_eq!(std::fs::read(&file).unwrap(), b"new\n");
    assert_eq!((stat().gid(), stat().mode() & 0o777), (group, 0o640));
}

/// A folder the user made read-only takes no renamed file, so a command that would change one in
/// it refuses before it changes anything, and works once the folder may be written to.
#[cfg(unix)]
#[test]
fn a_change_in_a_read_only_folder_is_refused_before_anything_changes() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = Warehouse::with_two_versions(
        "read-only-folder",
        &[("a.txt", b"old\n", b"new\n"), ("vendor/lib.c", b"old\n", b"new\n")],
    );
    let set_mode = |mode: u32| {
        let permissions = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(warehouse.path("vendor"), permissions).unwrap();
    };

    set_mode(0o555);
    let is_root = std::fs::write(warehouse.path("vendor/probe"), "").is_ok();
    let refused = warehouse.command(&["shift", "feature"]).output().unwrap();
    set_mode(0o755);
    if is_root {
        return;
    }

    #[cfg_attr(not(target_os = "macos"), expect(unused_mut))]
    let mut refusals = vec![refused];

    // An immutable folder takes no rename either, whatever its permission bits say.
    #[cfg(target_os = "macos")]
    {
        let set_flag = |flag: &str| {
            let status = Command::new("chflags").arg(flag).arg(warehouse.path("vendor")).status();
            assert!(status.unwrap().success());
        };
        set_flag("uchg");
        refusals.push(warehouse.command(&["shift", "feature"]).output().unwrap());
        set_flag("nouchg");
    }

    for refused in refusals {
        let said = text(&refused);
        assert!(!refused.status.success(), "{said}");
        assert!(said.contains("no permission to write to its folder"), "{said}");
    }
    assert_eq!(std::fs::read(warehouse.path("a.txt")).unwrap(), b"old\n");
    warehouse.assert_clean("after the refusals");

    warehouse.run_ok(&["shift", "feature"]);
    assert_eq!(std::fs::read(warehouse.path("vendor/lib.c")).unwrap(), b"new\n");
}

/// A `restore` of a folder refuses before it rewrites any file when one it would rewrite is in a
/// folder that takes no write. A file there that already matches needs none, so it stops nothing.
#[cfg(unix)]
#[test]
fn a_folder_restore_refuses_up_front_for_a_read_only_folder() {
    use std::os::unix::fs::PermissionsExt;

    let files: [(&str, &[u8], &[u8]); 3] = [
        ("a.txt", b"old\n", b"new\n"),
        ("vendor/keep.c", b"old\n", b"new\n"),
        ("vendor/lib.c", b"old\n", b"new\n"),
    ];
    let warehouse = Warehouse::with_two_versions("restore-read-only-folder", &files);
    let set_mode = |mode: u32| {
        let permissions = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(warehouse.path("vendor"), permissions).unwrap();
    };
    std::fs::write(warehouse.path("a.txt"), "edited\n").unwrap();
    std::fs::write(warehouse.path("vendor/lib.c"), "edited\n").unwrap();

    set_mode(0o555);
    let is_root = std::fs::write(warehouse.path("vendor/probe"), "").is_ok();
    let refused = warehouse.command(&["restore", "--confirm", "."]).output().unwrap();
    set_mode(0o755);
    if is_root {
        return;
    }
    assert!(!refused.status.success(), "{}", text(&refused));
    assert!(text(&refused).contains("no permission to write to its folder"), "{}", text(&refused));
    assert_eq!(std::fs::read(warehouse.path("a.txt")).unwrap(), b"edited\n");

    std::fs::write(warehouse.path("vendor/lib.c"), "old\n").unwrap();
    set_mode(0o555);
    let restored = warehouse.command(&["restore", "--confirm", "."]).output().unwrap();
    set_mode(0o755);
    assert!(restored.status.success(), "{}", text(&restored));
    warehouse.assert_clean("after the restore");
}

/// A symlink is replaced in one step like a file: a `shift` stopped before any of its renames
/// leaves the old link or the new one.
#[cfg(unix)]
#[test]
fn a_shift_stopped_at_any_rename_leaves_a_symlink_in_place() {
    use std::os::unix::fs::symlink;

    let warehouse = Warehouse::with_two_versions("link", &[("a.txt", b"old\n", b"new\n")]);
    let link = warehouse.path("link");
    symlink("old-target", &link).unwrap();
    warehouse.stack("a link");
    warehouse.run_ok(&["pallet", "create", "moved"]);
    file_utils::remove_file(&link).unwrap();
    symlink("new-target", &link).unwrap();
    warehouse.stack("the link moved");
    warehouse.run_ok(&["shift", "main"]);

    for at in 1.. {
        let output = warehouse
            .command(&["shift", "moved"])
            .env("FORKLIFT_DEBUG_CRASH_AT_RENAME", at.to_string())
            .output()
            .unwrap();
        let target = std::fs::read_link(&link).unwrap_or_else(|e| panic!("rename {at}: {e}"));
        assert!(target == Path::new("old-target") || target == Path::new("new-target"));

        if output.status.code() != Some(CRASH_POINT_EXIT_CODE) {
            assert!(output.status.success(), "rename {at}: {}", text(&output));
            break;
        }

        let healed = warehouse.command(&["heal"]).output().unwrap();
        warehouse.assert_clean(&format!("healed after rename {at}: {}", text(&healed)));
        warehouse.run_ok(&["shift", "main"]);
    }

    assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("new-target"));
}

/// What a pallet holds in the tests of `heal` below: each file, and whether it is executable.
type Files<'a> = &'a [(&'a str, bool)];

/// Stop a `shift` between two pallets at every rename, each time in a new warehouse, change the
/// working directory with `meddle`, and check what `heal` makes of it.
fn heal_after_every_stop(
    name: &str,
    main: Files,
    feature: Files,
    meddle: impl Fn(&Warehouse),
    check: impl Fn(&Warehouse, &str),
) {
    let lay_out = |warehouse: &Warehouse, files: Files| {
        for entry in std::fs::read_dir(&warehouse.root).unwrap().map(Result::unwrap) {
            let path = entry.path();
            match entry.file_type().unwrap().is_dir() {
                _ if entry.file_name() == ".forklift" => {}
                true => file_utils::remove_dir_all(&path).unwrap(),
                false => file_utils::remove_file(&path).unwrap(),
            }
        }
        for (file, executable) in files {
            warehouse.write_all([(*file, &b"same\n"[..])].into_iter());
            set_executable(&warehouse.path(file), *executable);
        }
    };

    for at in 1.. {
        let warehouse = Warehouse::with_two_versions(name, &[("m", b"1\n", b"2\n")]);
        lay_out(&warehouse, main);
        warehouse.stack("main");
        warehouse.run_ok(&["pallet", "create", "other"]);
        lay_out(&warehouse, feature);
        warehouse.stack("other");
        warehouse.run_ok(&["shift", "main"]);

        let output = warehouse
            .command(&["shift", "other"])
            .env("FORKLIFT_DEBUG_CRASH_AT_RENAME", at.to_string())
            .output()
            .unwrap();
        if output.status.code() != Some(CRASH_POINT_EXIT_CODE) {
            assert!(output.status.success(), "rename {at}: {}", text(&output));
            assert!(at > 2, "no stop came inside the shift");
            return;
        }

        meddle(&warehouse);
        let healed = text(&warehouse.command(&["heal"]).output().unwrap());
        let context = format!("rename {at}: {healed}");
        check(&warehouse, &context);

        // `load` refuses for as long as the stopped shift is not settled.
        let load = warehouse.command(&["load", "."]).output().unwrap();
        assert!(load.status.success(), "{context}{}", text(&load));
    }
}

#[cfg(unix)]
fn set_executable(path: &Path, executable: bool) {
    use std::os::unix::fs::PermissionsExt;
    let mode = if executable { 0o755 } else { 0o644 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
fn set_executable(_: &Path, _: bool) {}

#[cfg(unix)]
fn on_other(warehouse: &Warehouse) -> bool {
    text(&warehouse.run_ok(&["stocktake"])).contains("other")
}

/// `heal` finishes a `shift` that turns a file into a folder or back, and one that only changes
/// the case of a name, wherever it stopped.
#[test]
fn heal_finishes_a_shift_that_swaps_a_file_for_a_folder() {
    let clean = |warehouse: &Warehouse, context: &str| warehouse.assert_clean(context);
    let (file, folder): (Files, Files) =
        (&[("m", false), ("z", false)], &[("m/i", false), ("m/j", false), ("z", false)]);

    heal_after_every_stop("to-folder", file, folder, |_| {}, clean);
    heal_after_every_stop("to-file", folder, file, |_| {}, clean);
    heal_after_every_stop("case", &[("name", false)], &[("NAME", false)], |_| {}, clean);
}

/// A file or a link the user puts where the stopped `shift` was about to make a folder stays, and
/// `heal` finishes around it instead of failing each time it is run.
#[test]
fn heal_leaves_a_file_that_stands_where_a_folder_was_due() {
    // The files before `m` are written while it is gone and its folder is not made yet.
    let (file, folder): (Files, Files) =
        (&[("m", false)], &[("a", false), ("b", false), ("m/i", false), ("m/j", false)]);
    let is_gone = |path: &Path| path.symlink_metadata().is_err();
    let met = std::cell::Cell::new(0);

    heal_after_every_stop(
        "file-in-the-way",
        file,
        folder,
        |warehouse| {
            if is_gone(&warehouse.path("m")) {
                std::fs::write(warehouse.path("m"), "mine\n").unwrap();
                met.set(met.get() + 1);
            }
        },
        |warehouse, context| {
            let path = warehouse.path("m");
            let content = std::fs::read(&path).unwrap_or_default();
            assert!(path.is_dir() || content == b"mine\n" || content == b"same\n", "{context}");
        },
    );

    assert!(met.replace(0) > 0, "no stop came while the name was free");

    #[cfg(unix)]
    heal_after_every_stop(
        "link-in-the-way",
        file,
        folder,
        |warehouse| {
            if is_gone(&warehouse.path("m")) {
                let outside = warehouse.base.join("outside");
                std::fs::create_dir_all(&outside).unwrap();
                std::fs::write(outside.join("j"), "same\n").unwrap();
                std::os::unix::fs::symlink(&outside, warehouse.path("m")).unwrap();
                met.set(met.get() + 1);
            }
        },
        |warehouse, context| {
            if warehouse.path("m").is_symlink() {
                let outside = std::fs::read_dir(warehouse.base.join("outside")).unwrap();
                assert_eq!(outside.count(), 1, "{context}");
            }
        },
    );
    #[cfg(unix)]
    assert!(met.get() > 0, "no stop came while the name was free");
}

/// `heal` finishes a change of the executable bit alone, which no content shows.
#[cfg(unix)]
#[test]
fn heal_finishes_a_change_of_the_executable_bit() {
    use std::os::unix::fs::PermissionsExt;

    heal_after_every_stop(
        "bit",
        &[("a", false), ("b", true), ("c", false)],
        &[("a", true), ("b", false), ("c", true)],
        |_| {},
        |warehouse, context| {
            let bits = ["a", "b", "c"].map(|file| {
                std::fs::metadata(warehouse.path(file)).unwrap().permissions().mode() & 0o100 != 0
            });
            let expected =
                if on_other(warehouse) { [true, false, true] } else { [false, true, false] };
            assert_eq!(bits, expected, "{context}");
            warehouse.assert_clean(context);
        },
    );
}

/// A local change carried through an abort stays where its file was listed in another case on the
/// other side: on a volume that ignores case, both names are the one file.
#[cfg(unix)]
#[test]
fn heal_keeps_a_carried_change_under_a_name_of_another_case() {
    use std::os::unix::fs::PermissionsExt;

    for at in 1.. {
        let warehouse = Warehouse::with_two_versions(
            "carried-case",
            &[("c", b"1\n", b"theirs\n"), ("name", b"same\n", b"same\n")],
        );
        file_utils::rename(warehouse.path("name"), warehouse.path("NAME")).unwrap();
        warehouse.write_all([("c", &b"ours\n"[..])].into_iter());
        warehouse.stack("ours");
        let merge = warehouse.command(&["consolidate", "feature"]).output().unwrap();
        assert!(text(&merge).contains("conflict: c"), "{}", text(&merge));
        set_executable(&warehouse.path("NAME"), true);

        let abort = warehouse
            .command(&["abort"])
            .env("FORKLIFT_DEBUG_CRASH_AT_RENAME", at.to_string())
            .output()
            .unwrap();
        if abort.status.code() != Some(CRASH_POINT_EXIT_CODE) {
            assert!(abort.status.success(), "rename {at}: {}", text(&abort));
            assert!(at > 2, "no stop came inside the abort");
            return;
        }

        let healed = text(&warehouse.command(&["heal"]).output().unwrap());
        let mode = warehouse.path("NAME").metadata().map(|found| found.permissions().mode());
        assert!(mode.is_ok_and(|mode| mode & 0o100 != 0), "rename {at}: {healed}");
    }
}
