//! A file swapped for a folder of the same name, or the other way round, staged and unstaged by
//! name. A parcel holds a name once, so what stages or resets one side settles the other.

use std::path::PathBuf;
use std::process::{Command, Output};

use forklift_core::enums::dir_entry_type::DirEntryType;
use forklift_core::globals::StorageRootScope;
use forklift_core::util::{file_utils, inventory_utils, object_utils};

use crate::common::forklift_command;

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

/// The two forms the name `x` takes, beside a file that never changes.
#[derive(Clone, Copy)]
enum Form {
    File,
    Folder,
}

impl Warehouse {
    /// A warehouse whose first parcel holds `x` as `stacked`, with `x` then swapped on disk for
    /// the other form.
    fn swapped(name: &str, stacked: Form) -> Warehouse {
        let base =
            std::env::temp_dir().join(format!("forklift-swapped-{}-{}", name, std::process::id()));
        let root = base.join("warehouse");
        let _ = file_utils::remove_dir_all(&base);
        std::fs::create_dir_all(&root).unwrap();
        let warehouse = Warehouse { base, root };

        warehouse.run_ok(&["prepare"]);
        warehouse.run_ok(&["config", "set", "operator.identifier", "swapped@forklift"]);
        std::fs::write(warehouse.root.join("keep"), "keep\n").unwrap();
        warehouse.write(stacked);
        warehouse.run_ok(&["load", "."]);
        warehouse.run_ok(&["stack", "-m", "first"]);

        warehouse.write(match stacked {
            Form::File => Form::Folder,
            Form::Folder => Form::File,
        });
        warehouse
    }

    fn write(&self, form: Form) {
        let x = self.root.join("x");
        match form {
            Form::File => {
                let _ = file_utils::remove_dir_all(&x);
                std::fs::write(&x, "file\n").unwrap();
            }
            Form::Folder => {
                let _ = file_utils::remove_file(&x);
                std::fs::create_dir_all(x.join("s")).unwrap();
                std::fs::write(x.join("a"), "a\n").unwrap();
                std::fs::write(x.join("s/b"), "b\n").unwrap();
            }
        }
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

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn run_ok(&self, args: &[&str]) -> Output {
        let output = self.run(args);
        assert!(output.status.success(), "`{}` failed: {}", args.join(" "), stderr(&output));
        output
    }

    /// The changes stocktake lists as staged, each as `kind path`, sorted.
    fn staged(&self) -> Vec<String> {
        let output = self.run_ok(&["--json", "stocktake"]);
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let mut staged: Vec<String> = report["data"]["staged"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|change| {
                format!("{} {}", change["kind"].as_str().unwrap(), change["path"].as_str().unwrap())
            })
            .collect();
        staged.sort();
        staged
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

/// Run `commands` over a swap, then assert what is staged and that it can be stacked.
fn assert_stages(name: &str, stacked: Form, commands: &[&[&str]], expected: &[&str]) {
    let warehouse = Warehouse::swapped(name, stacked);
    for command in commands {
        warehouse.run_ok(command);
    }

    assert_eq!(warehouse.staged(), expected, "{name}");

    if !expected.is_empty() {
        warehouse.run_ok(&["stack", "-m", "swapped"]);
        assert_eq!(warehouse.staged(), Vec::<String>::new(), "{name}, stacked");
    }
}

#[test]
fn loading_a_folder_that_replaced_a_file_stages_the_files_removal() {
    let all: &[&str] = &["added x/a", "added x/s/b", "removed x"];
    assert_stages("folder", Form::File, &[&["load", "x"]], all);
    assert_stages("in-folder", Form::File, &[&["load", "x/a"]], &["added x/a", "removed x"]);
    assert_stages("deeper", Form::File, &[&["load", "x/s/b"]], &["added x/s/b", "removed x"]);
    assert_stages("subfolder", Form::File, &[&["load", "x/s"]], &["added x/s/b", "removed x"]);
}

#[test]
fn loading_a_file_that_replaced_a_folder_stages_the_folders_removal() {
    let all: &[&str] = &["added x", "removed x/a", "removed x/s/b"];
    assert_stages("file", Form::Folder, &[&["load", "x"]], all);
}

/// Unloading what was loaded inside the folder brings the file back once nothing else is staged in
/// its place, and not before.
#[test]
fn unloading_inside_a_swapped_folder_undoes_the_load() {
    let drop_a: &[&str] = &["unload", "x/a"];
    assert_stages("undo-file", Form::File, &[&["load", "x/a"], drop_a], &[]);
    assert_stages("undo-folder", Form::File, &[&["load", "x/s"], &["unload", "x/s"]], &[]);
    assert_stages("undo-deep", Form::File, &[&["load", "x/s/b"], &["unload", "x/s/b"]], &[]);
    assert_stages("undo-all", Form::File, &[&["load", "x"], drop_a, &["unload", "x/s"]], &[]);

    let warehouse = Warehouse::swapped("undo-empty", Form::File);
    std::fs::create_dir(warehouse.root.join("x/empty")).unwrap();
    warehouse.run_ok(&["load", "x/empty"]);
    assert_eq!(warehouse.staged(), ["removed x"]);
    warehouse.run_ok(&["unload", "x/empty"]);
    assert_eq!(warehouse.staged(), Vec::<String>::new());

    let warehouse = Warehouse::swapped("undo-then-stack", Form::File);
    warehouse.run_ok(&["load", "x/a"]);
    warehouse.run_ok(&["unload", "x/a"]);
    std::fs::write(warehouse.root.join("keep"), "changed\n").unwrap();
    warehouse.run_ok(&["load", "keep"]);
    assert_eq!(warehouse.staged(), ["modified keep"]);
    warehouse.run_ok(&["stack", "-m", "keep"]);

    // With no load below it, a removal staged by name stays.
    file_utils::remove_dir_all(warehouse.root.join("x")).unwrap();
    warehouse.run_ok(&["remove", "x"]);
    assert!(!warehouse.run(&["unload", "x/a"]).status.success());
    assert_eq!(warehouse.staged(), ["removed x"]);
}

#[test]
fn unloading_a_swapped_name_resets_both_sides() {
    let load: &[&str] = &["load", "."];
    assert_stages("reset-file", Form::File, &[load, &["unload", "x"]], &[]);
    assert_stages("reset-folder", Form::Folder, &[load, &["unload", "x"]], &[]);
}

/// What the head holds inside the folder comes back, so the file staged in its place goes.
#[test]
fn unloading_a_path_inside_a_replaced_folder_unstages_the_file() {
    let load: &[&str] = &["load", "."];
    assert_stages("back-a", Form::Folder, &[load, &["unload", "x/a"]], &["removed x/s/b"]);
    assert_stages("back-s", Form::Folder, &[load, &["unload", "x/s"]], &["removed x/a"]);
    // The head holds no `x/a` here, so only its addition goes.
    let rest: &[&str] = &["added x/s/b", "removed x"];
    assert_stages("drop-a", Form::File, &[load, &["unload", "x/a"]], rest);
}

/// However the inventory came to hold a name as both, no parcel is made of it, and the refusal
/// names the way out.
#[test]
fn a_name_held_as_a_file_and_a_folder_is_refused_with_a_way_out() {
    let warehouse = Warehouse::swapped("both", Form::Folder);
    {
        let _scope = StorageRootScope::enter(&warehouse.root);
        let hash = object_utils::hash_object_bytes(&object_utils::blob_bytes(b"keep\n"));
        let file = inventory_utils::build_stale_inventory_item("x", hash, DirEntryType::Normal);
        inventory_utils::ShardLedger::read()
            .unwrap()
            .update_shard("", |shard| {
                shard.add_item(file);
                Ok(())
            })
            .unwrap();
    }

    let refused = warehouse.run(&["stack", "-m", "both"]);

    assert!(!refused.status.success());
    let said = stderr(&refused);
    assert!(said.contains("holds \"x\" both as a file and as a folder"), "{said}");
    assert!(said.contains("forklift load x") && said.contains("forklift unload x"), "{said}");

    // With nothing on disk under the name, only the second way is open.
    file_utils::remove_file(warehouse.root.join("x")).unwrap();
    warehouse.run_ok(&["unload", "x"]);
    assert_eq!(warehouse.staged(), Vec::<String>::new());
}

/// A load that stops between the shards it writes never leaves a parcel to stack that holds only
/// the removal: either nothing is staged yet, or `stack` refuses until the load is run again or
/// undone.
#[test]
fn a_load_of_a_swapped_name_stopped_half_way_is_never_stacked() {
    let swaps = [
        ("stop-in", Form::File, "x/a", &["added x/a", "removed x"][..]),
        ("stop-folder", Form::File, "x", &["added x/a", "added x/s/b", "removed x"][..]),
        ("stop-file", Form::Folder, "x", &["added x", "removed x/a", "removed x/s/b"][..]),
    ];

    for ((name, stacked, target, whole), undo_first) in
        swaps.into_iter().flat_map(|swap| [(swap, false), (swap, true)])
    {
        let mut stopped_between = false;

        for at in 1.. {
            assert!(at < 60, "load never got past its renames");
            let warehouse = Warehouse::swapped(name, stacked);
            let load = warehouse
                .command(&["load", target])
                .env("FORKLIFT_DEBUG_CRASH_AT_RENAME", at.to_string())
                .output()
                .unwrap();
            if load.status.success() {
                break;
            }

            let staged = warehouse.staged();
            let stack = warehouse.run(&["stack", "-m", "half"]);
            if !staged.is_empty() && staged != whole {
                stopped_between = true;
                assert!(!stack.status.success(), "{target}, rename {at}: stacked {staged:?}");
            }
            if stack.status.success() || stderr(&stack).contains("Nothing to stack") {
                continue;
            }

            let ways_out = [("load", whole), ("unload", &[]), ("load", whole)];
            for (way_out, expected) in ways_out.into_iter().skip(usize::from(undo_first)) {
                warehouse.run_ok(&[way_out, target]);
                assert_eq!(warehouse.staged(), expected, "{way_out} {target}, rename {at}");

                if way_out == "unload" {
                    let stack = warehouse.run(&["stack", "-m", "nothing"]);
                    assert!(stderr(&stack).contains("Nothing to stack"), "{}", stderr(&stack));
                }
            }
            warehouse.run_ok(&["stack", "-m", "whole"]);
        }

        assert!(stopped_between, "{target}: no stop fell between two shards");
    }
}

/// An unload that stops part way leaves what was staged, the head's form, or a refusal to stack.
#[test]
fn an_unload_of_a_swapped_name_stopped_half_way_is_never_stacked() {
    for (name, stacked, target) in [
        ("unload-in", Form::File, "x/a"),
        ("unload-sub", Form::File, "x/s"),
        ("unload-folder", Form::File, "x"),
        ("unload-file", Form::Folder, "x"),
    ] {
        for at in 1.. {
            assert!(at < 60, "unload never got past its renames");
            let warehouse = Warehouse::swapped(name, stacked);
            warehouse.run_ok(&["load", target]);
            let loaded = warehouse.staged();
            let unload = warehouse
                .command(&["unload", target])
                .env("FORKLIFT_DEBUG_CRASH_AT_RENAME", at.to_string())
                .output()
                .unwrap();
            if unload.status.success() {
                assert!(at > 1, "{name}: no rename to stop at");
                break;
            }

            let staged = warehouse.staged();
            let stacked = warehouse.run(&["stack", "-m", "half"]).status.success();
            assert!(!stacked || staged == loaded, "{name}, rename {at}: stacked {staged:?}");
            if !stacked {
                warehouse.run_ok(&["unload", target]);
                assert_eq!(warehouse.staged(), Vec::<String>::new(), "{name}, rename {at}");
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn a_path_behind_a_link_is_refused_and_the_link_stays() {
    let warehouse = Warehouse::swapped("link", Form::File);
    file_utils::rename(warehouse.root.join("x"), warehouse.root.join("real")).unwrap();
    std::os::unix::fs::symlink("real", warehouse.root.join("x")).unwrap();
    warehouse.run_ok(&["load", "."]);
    warehouse.run_ok(&["stack", "-m", "link"]);

    for behind in ["x/a", "x/s", "x/s/b"] {
        let refused = warehouse.run(&["load", behind]);
        assert!(!refused.status.success(), "{behind}");
        assert!(stderr(&refused).contains("\"x\" is a symbolic link"), "{}", stderr(&refused));
    }
    assert_eq!(warehouse.staged(), Vec::<String>::new());
}
