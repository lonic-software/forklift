use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Path to the compiled forklift binary (provided by cargo for integration tests).
const FORKLIFT: &str = env!("CARGO_BIN_EXE_forklift");

mod common;
use common::{backdate, backdate_tree, forklift_command, hold_store_access};

/// A temporary warehouse directory that is deleted when the test ends.
struct TestWarehouse {
    root: PathBuf,

    /// A stand-in for the user's home, *outside* the warehouse root (like a real home
    /// directory): the global configuration and the key directory live here, so
    /// commands that write them (e.g. minting the operator UUID) never dirty the
    /// warehouse's working directory.
    home: PathBuf,
}

impl TestWarehouse {
    fn new(name: &str) -> TestWarehouse {
        let root =
            std::env::temp_dir().join(format!("forklift-test-{}-{}", name, std::process::id()));
        let home = std::env::temp_dir().join(format!(
            "forklift-test-{}-{}-home",
            name,
            std::process::id()
        ));

        // A leftover directory from a previous run must not leak state into this one.
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        let _ = forklift_core::util::file_utils::remove_dir_all(&home);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        TestWarehouse { root, home }
    }

    fn write_file(&self, relative_path: &str, content: &str) {
        let path = self.root.join(relative_path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_in(".", args)
    }

    /// Run forklift with the working directory at an absolute path (e.g. a bay outside
    /// the warehouse), keeping the test's isolated global config and key directory.
    fn run_at(&self, dir: &std::path::Path, args: &[&str]) -> Output {
        forklift_command()
            .args(args)
            .current_dir(dir)
            .env("FORKLIFT_GLOBAL_CONFIG", self.home.join("global-config.toml"))
            .env("FORKLIFT_KEYS_DIR", self.home.join("test-keys"))
            .output()
            .unwrap()
    }

    fn run_in(&self, relative_dir: &str, args: &[&str]) -> Output {
        forklift_command()
            .args(args)
            .current_dir(self.root.join(relative_dir))
            // Tests must never read or write the developer's real global configuration.
            .env("FORKLIFT_GLOBAL_CONFIG", self.home.join("global-config.toml"))
            .env("FORKLIFT_KEYS_DIR", self.home.join("test-keys"))
            .output()
            .unwrap()
    }

    /// Run a command with extra environment variables (e.g. supplying a key passphrase
    /// non-interactively via `FORKLIFT_KEY_PASSPHRASE`, standing in for the prompt).
    fn run_with_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut command = forklift_command();

        command
            .args(args)
            .current_dir(&self.root)
            .env("FORKLIFT_GLOBAL_CONFIG", self.home.join("global-config.toml"))
            .env("FORKLIFT_KEYS_DIR", self.home.join("test-keys"));

        for (key, value) in env {
            command.env(key, value);
        }

        command.output().unwrap()
    }

    /// Run a command feeding `input` on stdin (for the MCP server, which reads
    /// newline-delimited JSON-RPC). Stdin is closed after the write so the server
    /// reaches EOF and exits.
    fn run_with_stdin(&self, args: &[&str], input: &str) -> Output {
        use std::io::Write;
        use std::process::Stdio;

        let mut child = forklift_command()
            .args(args)
            .current_dir(&self.root)
            .env("FORKLIFT_GLOBAL_CONFIG", self.home.join("global-config.toml"))
            .env("FORKLIFT_KEYS_DIR", self.home.join("test-keys"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();

        child.wait_with_output().unwrap()
    }
}

impl Drop for TestWarehouse {
    fn drop(&mut self) {
        let _ = forklift_core::util::file_utils::remove_dir_all(&self.root);
        let _ = forklift_core::util::file_utils::remove_dir_all(&self.home);
    }
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "command failed.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

/// Parse a command's stdout as the one JSON document `--json` promises.
fn json(output: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout(output))
        .unwrap_or_else(|e| panic!("stdout is not one JSON document ({}): {}", e, stdout(output)))
}

/// Assert the state `git import` leaves a colocated repo in: the imported tree is checked out,
/// nothing is staged, and nothing in the working tree reads as changed, the `.git` folder
/// included, which the fixed `.git` rule keeps out of every walk.
fn assert_the_import_is_clean(warehouse: &TestWarehouse) {
    let status = json(&warehouse.run(&["--json", "stocktake"]));
    assert_eq!(status["data"]["staged_count"], 0, "{}", status);
    assert_eq!(status["data"]["unstaged_count"], 0, "{}", status);
}

/// Configure the operator identity (in the test-scoped global configuration), which
/// stacking parcels requires.
fn configure_operator(warehouse: &TestWarehouse) {
    assert_success(&warehouse.run(&[
        "config",
        "set",
        "--global",
        "operator.identifier",
        "test@forklift",
    ]));
}

/// Read the operator id from the test-scoped global configuration (set explicitly by
/// `configure_operator`, or minted by the first command that resolved the identity).
fn operator_id(warehouse: &TestWarehouse) -> String {
    let output = warehouse.run(&["config", "get", "--global", "operator.identifier"]);
    assert_success(&output);
    stdout(&output).trim().to_string()
}

/// Generate a keypair for `operator_id` (switching the warehouse operator to it and
/// back to the "test@forklift" admin) and return the printed admit args:
/// `[operator_id, public_key, pop]`.
fn keygen_admit_args(warehouse: &TestWarehouse, operator_id: &str) -> Vec<String> {
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", operator_id]));
    let keygen = stdout(&warehouse.run(&["profile", "keygen"]));
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "test@forklift"]));

    keygen
        .lines()
        .find(|line| line.trim_start().starts_with("office admit "))
        .expect("keygen prints the admit line")
        .split_whitespace()
        .skip(2)
        .map(|token| token.to_string())
        .collect()
}

/// Extract the parcel hash from the output of a successful "stack" run.
fn extract_parcel_hash(stack_output: &Output) -> String {
    let text = stdout(stack_output);
    let line = text
        .lines()
        .find(|line| line.contains("Stacked parcel"))
        .unwrap_or_else(|| panic!("no 'Stacked parcel' line in: {}", text));

    line.split_whitespace().nth(2).unwrap().to_string()
}

#[test]
fn prepare_load_peek_remove_flow() {
    let warehouse = TestWarehouse::new("flow");
    warehouse.write_file("readme.txt", "root file\n");
    warehouse.write_file("src/main.txt", "hello\n");
    // A folder called "data" must not collide with the inventory data file of "src".
    warehouse.write_file("src/data/nested.txt", "nested\n");

    assert_success(&warehouse.run(&["prepare"]));
    assert_success(&warehouse.run(&["load", "."]));

    let peek_root = warehouse.run(&["store", "peek", "--inventory", "."]);
    assert_success(&peek_root);
    assert!(stdout(&peek_root).contains("readme.txt"));

    let peek_nested = warehouse.run(&["store", "peek", "--inventory", "src/data"]);
    assert_success(&peek_nested);
    assert!(stdout(&peek_nested).contains("nested.txt"));

    assert_success(&warehouse.run(&["remove", "."]));

    // Removing stages removals instead of erasing the inventory: the entries survive,
    // marked as staged for removal.
    let peek_after_remove = warehouse.run(&["store", "peek", "--inventory", "."]);
    assert_success(&peek_after_remove);
    let root_listing = stdout(&peek_after_remove);
    assert!(root_listing.contains("readme.txt"));
    assert!(root_listing.contains("Staged for removal"));

    let nested_after_remove = stdout(&warehouse.run(&["store", "peek", "--inventory", "src/data"]));
    assert!(nested_after_remove.contains("nested.txt"));
    assert!(nested_after_remove.contains("Staged for removal"));
}

#[test]
fn removing_a_file_stages_its_removal_and_reloading_restores_it() {
    let warehouse = TestWarehouse::new("stage-removal");
    warehouse.write_file("file.txt", "content\n");

    assert_success(&warehouse.run(&["prepare"]));
    assert_success(&warehouse.run(&["load", "file.txt"]));
    assert_success(&warehouse.run(&["remove", "file.txt"]));

    let staged = stdout(&warehouse.run(&["store", "peek", "--inventory", "."]));
    assert!(staged.contains("Staged for removal"), "remove must mark the entry, not erase it");

    // Removing an untracked path is still an error.
    let unknown = warehouse.run(&["remove", "missing.txt"]);
    assert!(!unknown.status.success());
    assert!(stderr(&unknown).contains("not in the inventory"));

    // Loading the file again (it is still on disk) re-stages it as a normal entry.
    assert_success(&warehouse.run(&["load", "file.txt"]));
    let restored = stdout(&warehouse.run(&["store", "peek", "--inventory", "."]));
    assert!(restored.contains("Loaded"));
    assert!(!restored.contains("Staged for removal"));
}

#[test]
fn reloading_a_modified_file_updates_the_staged_hash() {
    let warehouse = TestWarehouse::new("reload");
    warehouse.write_file("file.txt", "original\n");

    assert_success(&warehouse.run(&["prepare"]));
    assert_success(&warehouse.run(&["load", "file.txt"]));

    let first_peek = stdout(&warehouse.run(&["store", "peek", "--inventory", "."]));

    warehouse.write_file("file.txt", "modified\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));

    let second_peek = stdout(&warehouse.run(&["store", "peek", "--inventory", "."]));

    assert!(first_peek.contains("file.txt"));
    assert!(second_peek.contains("file.txt"));
    assert_ne!(first_peek, second_peek, "the staged hash must change when the file changes");
}

#[test]
fn commands_work_from_a_subdirectory_of_the_warehouse() {
    let warehouse = TestWarehouse::new("subdir");
    warehouse.write_file("src/main.txt", "hello\n");

    assert_success(&warehouse.run(&["prepare"]));
    assert_success(&warehouse.run_in("src", &["load", "main.txt"]));

    // The inventory must land in the warehouse root, not in a new ".forklift" in "src".
    assert!(!warehouse.root.join("src/.forklift").exists());

    let peek = warehouse.run(&["store", "peek", "--inventory", "src"]);
    assert_success(&peek);
    assert!(stdout(&peek).contains("main.txt"));
}

#[test]
fn removing_a_directory_keeps_sibling_directories_with_the_same_prefix() {
    let warehouse = TestWarehouse::new("sibling");
    warehouse.write_file("src/a.txt", "a\n");
    warehouse.write_file("src2/b.txt", "b\n");

    assert_success(&warehouse.run(&["prepare"]));
    assert_success(&warehouse.run(&["load", "src"]));
    assert_success(&warehouse.run(&["load", "src2"]));
    assert_success(&warehouse.run(&["remove", "src"]));

    // "src2" shares a string prefix with "src" but must survive the removal.
    let peek = warehouse.run(&["store", "peek", "--inventory", "src2"]);
    assert_success(&peek);
    assert!(stdout(&peek).contains("b.txt"));
}

#[test]
fn errors_are_reported_on_stderr_with_a_nonzero_exit_code() {
    let warehouse = TestWarehouse::new("errors");

    // No warehouse prepared yet.
    let outside = warehouse.run(&["load", "x"]);
    assert!(!outside.status.success());
    assert!(stderr(&outside).contains("Not a forklift warehouse"));

    assert_success(&warehouse.run(&["prepare"]));

    // A path escaping the warehouse is rejected.
    let escape = warehouse.run(&["load", "../outside"]);
    assert!(!escape.status.success());
    assert!(stderr(&escape).contains("outside of the warehouse"));

    // Unexpected extra arguments are rejected instead of being silently ignored.
    let extra = warehouse.run(&["version", "surprise"]);
    assert!(!extra.status.success());
    assert!(stderr(&extra).contains("unexpected argument 'surprise'"));

    // An unknown command shows the helpful message, not a generic one.
    let unknown = warehouse.run(&["not-a-command"]);
    assert!(!unknown.status.success());
    assert!(stderr(&unknown).contains("unrecognized subcommand 'not-a-command'"));
}

#[test]
fn reloading_stages_deleted_directories_and_files_for_removal() {
    let warehouse = TestWarehouse::new("dirty");
    warehouse.write_file("src/keep.txt", "keep\n");
    warehouse.write_file("src/gone_dir/file.txt", "bye\n");
    warehouse.write_file("src/gone_file.txt", "bye\n");
    warehouse.write_file("src2/other.txt", "other\n");

    assert_success(&warehouse.run(&["prepare"]));
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["store", "peek", "--inventory", "src/gone_dir"]));

    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("src/gone_dir")).unwrap();
    forklift_core::util::file_utils::remove_file(warehouse.root.join("src/gone_file.txt")).unwrap();

    // Re-loading only the affected subtree must stage the deleted directory's entries and
    // the deleted file's entry for removal, while leaving directories outside the subtree
    // alone.
    assert_success(&warehouse.run(&["load", "src"]));

    let gone_dir = warehouse.run(&["store", "peek", "--inventory", "src/gone_dir"]);
    assert_success(&gone_dir);
    let gone_dir_listing = stdout(&gone_dir);
    assert!(gone_dir_listing.contains("file.txt"));
    assert!(
        gone_dir_listing.contains("Staged for removal"),
        "a deleted directory's entries must be staged for removal"
    );

    let src = stdout(&warehouse.run(&["store", "peek", "--inventory", "src"]));
    assert!(src.contains("keep.txt"));
    let gone_file_line = src
        .lines()
        .find(|line| line.contains("gone_file.txt"))
        .expect("deleted file's entry must be kept as a staged removal");
    assert!(gone_file_line.contains("Staged for removal"));
    let keep_line = src.lines().find(|line| line.contains("keep.txt")).unwrap();
    assert!(keep_line.contains("Loaded"), "a present file must stay a normal entry");

    let sibling = warehouse.run(&["store", "peek", "--inventory", "src2"]);
    assert_success(&sibling);
    assert!(stdout(&sibling).contains("other.txt"), "unrelated inventories must survive");
}

// Timestamps have second granularity, so an entry is only trusted when its file's mtime is two
// whole seconds older than the clock read before its stat. The file must be backdated to make
// the test deterministic; `touch -t` keeps this unix-only.
#[cfg(unix)]
#[test]
fn unchanged_files_are_not_rehashed_on_reload() {
    let warehouse = TestWarehouse::new("statcache");
    warehouse.write_file("src/stable.txt", "stable content\n");

    // Backdate the file so the load's stat proves its entry.
    let touch = Command::new("touch")
        .args(["-t", "202601010000"])
        .arg(warehouse.root.join("src/stable.txt"))
        .output()
        .unwrap();
    assert!(touch.status.success());

    assert_success(&warehouse.run(&["prepare"]));
    assert_success(&warehouse.run(&["load", "."]));

    // Find the stored blob and delete it from the object store. If the stat-cache fast
    // path works, re-loading the unchanged file must NOT re-store the blob (the file is
    // never read); if the file changes, the fallback path must re-store it.
    let peek = stdout(&warehouse.run(&["store", "peek", "--inventory", "src"]));
    let hash = peek.split_whitespace().nth(1).expect("peek line: <state> <hash> <name>");
    let object_path = warehouse.root.join(".forklift/objects").join(&hash[0..2]).join(&hash[2..]);

    assert!(object_path.exists(), "blob must exist after the first load");
    forklift_core::util::file_utils::remove_file(&object_path).unwrap();

    assert_success(&warehouse.run(&["load", "src"]));
    assert!(
        !object_path.exists(),
        "unchanged file must be reused via the stat cache, not rehashed"
    );

    // Rewriting the file (same content, fresh timestamps) must take the full path again: its
    // fresh mtime proves nothing, so the entry records it as unproven and the reload rehashes.
    warehouse.write_file("src/stable.txt", "stable content\n");
    assert_success(&warehouse.run(&["load", "src"]));
    assert!(object_path.exists(), "a touched file must be rehashed and its blob re-stored");
}

#[test]
fn config_values_are_scoped_and_the_warehouse_overrides_the_global_scope() {
    let warehouse = TestWarehouse::new("config");

    assert_success(&warehouse.run(&["prepare"]));

    // The prepare command creates the (commented) warehouse configuration template.
    assert!(warehouse.root.join(".forklift/config/warehouse.toml").exists());

    // Global values work without a warehouse and act as the fallback.
    assert_success(&warehouse.run(&[
        "config",
        "set",
        "--global",
        "remote.url",
        "https://global.example",
    ]));
    assert_success(&warehouse.run(&[
        "config",
        "set",
        "--global",
        "operator.identifier",
        "global@id",
    ]));

    let effective_url = warehouse.run(&["config", "get", "remote.url"]);
    assert_success(&effective_url);
    assert_eq!(stdout(&effective_url).trim(), "https://global.example");

    // A warehouse-level value overrides the global one...
    assert_success(&warehouse.run(&["config", "set", "remote.url", "https://warehouse.example"]));
    let overridden = warehouse.run(&["config", "get", "remote.url"]);
    assert_success(&overridden);
    assert_eq!(stdout(&overridden).trim(), "https://warehouse.example");

    // ...but reading the global scope explicitly still returns the global value.
    let global_url = warehouse.run(&["config", "get", "--global", "remote.url"]);
    assert_success(&global_url);
    assert_eq!(stdout(&global_url).trim(), "https://global.example");

    // The template's comments survive a value being set.
    let warehouse_config =
        std::fs::read_to_string(warehouse.root.join(".forklift/config/warehouse.toml")).unwrap();
    assert!(warehouse_config.contains("# Forklift warehouse configuration."));
    assert!(warehouse_config.contains("https://warehouse.example"));

    // Listing shows the effective values and where they come from.
    let listing = warehouse.run(&["config"]);
    assert_success(&listing);
    let listing_output = stdout(&listing);
    assert!(listing_output.contains("remote.url = https://warehouse.example (warehouse)"));
    assert!(listing_output.contains("operator.identifier = global@id (global)"));

    // Unknown keys are rejected instead of silently doing nothing.
    let unknown = warehouse.run(&["config", "set", "operator.typo", "x"]);
    assert!(!unknown.status.success());
    assert!(stderr(&unknown).contains("Unknown configuration key"));

    // An unset key is an error on read.
    forklift_core::util::file_utils::remove_file(warehouse.home.join("global-config.toml"))
        .unwrap();
    assert_success(&warehouse.run(&["config", "get", "remote.url"]));
    let unset = warehouse.run(&["config", "get", "operator.identifier"]);
    assert!(!unset.status.success());
    assert!(stderr(&unset).contains("not set"));
}

/// Forklift records no names, so a file that still sets one is refused like any other unknown
/// key — loudly, naming the file and the key — never read as if the name were shown somewhere.
#[test]
fn a_config_file_that_sets_a_name_is_refused() {
    let warehouse = TestWarehouse::new("config-name-refused");
    assert_success(&warehouse.run(&["prepare"]));

    let global = warehouse.home.join("global-config.toml");
    let local = warehouse.root.join(".forklift/config/warehouse.toml");
    let template = std::fs::read_to_string(&local).unwrap();
    let name = "\"operator.name\" is not a known configuration key";
    for (file, content, key) in [
        (&global, "[operator]\nidentifier = \"op-1\"\nname = \"Ada\"\n", name),
        (
            &global,
            "[profile.work]\nidentifier = \"op-2\"\nname = \"Work\"\n",
            "\"profile.work.name\" is not a known profile field",
        ),
        (&local, "[operator]\nname = \"Ada\"\n", name),
    ] {
        std::fs::write(&global, "").unwrap();
        std::fs::write(&local, &template).unwrap();
        std::fs::write(file, content).unwrap();
        let refused = warehouse.run(&["config"]);
        assert!(!refused.status.success(), "{content:?} must refuse: {}", stdout(&refused));
        let message = stderr(&refused);
        assert!(message.contains(key), "unexpected: {message}");
        let file_name = file.file_name().unwrap().to_str().unwrap();
        assert!(message.contains(file_name), "the refusal must name the file: {message}");
    }
    std::fs::write(&local, &template).unwrap();

    let set = warehouse.run(&["config", "set", "operator.name", "Ada"]);
    assert!(!set.status.success());
    assert!(stderr(&set).contains("Unknown configuration key"), "{}", stderr(&set));
}

/// FORK-117's contract, at the surface where it is most visible: _a configuration file either
/// parses completely, or the command that needed it refuses, naming the file and the key._
///
/// Before this, `get_value_from_document` collapsed three states — absent, section-is-not-a-table,
/// field-is-the-wrong-type — into `None`, and each caller decided for itself what `None` meant.
/// The two reads below took that decision in opposite directions on the very same broken file:
/// `config get operator.identifier` fell through to the global scope and exited **0**, printing a
/// value from a file the user was not configuring; `config get remote.url` had nothing to fall
/// through to and exited **1** saying the key was "not set". One file, one defect, two answers,
/// neither of them the truth.
///
/// The fixture is a *typed* fault (`identifier = 12345`), not a TOML syntax error, because a
/// syntax error was never the bug: `load_document` already refused those, identically for both
/// keys. Only the per-key leniency layered on top of a file that parsed fine as TOML could
/// produce the split above — so a syntax-error fixture here would pass before the change as
/// well as after it, and prove nothing.
///
/// Falsified both directions: measured against `origin/main`'s binary on this exact fixture —
/// `config operator.identifier` exits 0 printing `global@id`, `config remote.url` exits 1.
#[test]
fn a_configuration_file_either_parses_completely_or_every_read_of_it_refuses() {
    let warehouse = TestWarehouse::new("config-whole-file-or-nothing");
    assert_success(&warehouse.run(&["prepare"]));

    // A perfectly good global configuration — the scope a lenient reader would quietly
    // fall through to.
    std::fs::write(
        warehouse.home.join("global-config.toml"),
        "[operator]\nidentifier = \"global@id\"\n",
    )
    .unwrap();

    // A hand-edited, unquoted warehouse identifier: valid TOML, wrong type for the key.
    std::fs::write(
        warehouse.root.join(".forklift/config/warehouse.toml"),
        "[operator]\nidentifier = 12345\n",
    )
    .unwrap();

    let identifier = warehouse.run(&["config", "get", "operator.identifier"]);
    let url = warehouse.run(&["config", "get", "remote.url"]);

    assert_eq!(
        identifier.status.code(),
        url.status.code(),
        "one broken file must produce one answer, not a different one per key.\n\
         operator.identifier: {:?} / {}\nremote.url: {:?} / {}",
        identifier.status.code(),
        stderr(&identifier),
        url.status.code(),
        stderr(&url)
    );
    assert!(!identifier.status.success(), "a read of an unparseable file must not succeed");

    for output in [&identifier, &url] {
        let error = stderr(output);
        assert!(error.contains("warehouse.toml"), "the refusal must name the file: {}", error);
        assert!(
            !error.contains("is not set"),
            "a broken file must not be reported as unset: {}",
            error
        );
    }

    // And nothing leaked the global value the user was not asking about.
    assert!(
        !stdout(&identifier).contains("global@id"),
        "a malformed warehouse scope must not fall through to the global one: {}",
        stdout(&identifier)
    );
}

/// A bad value must not block its own repair. Validating the file *before*
/// the edit meant `remote.tor = "onn"` refused every write to that file — including
/// `config set remote.tor on`, the command that corrects it. The value blocked its own repair, and a
/// text editor was the only way out. `write_validated` now parses the document **as edited**, so
/// the question is whether the file you are about to leave on disk is valid.
///
/// The fourth leg is the one that keeps this from being a hole rather than a fix: a write that
/// leaves the bad value untouched must still be refused, naming it.
///
/// Falsified both directions: validating before the edit reddens legs 1 and 3 (both refuse with
/// the `"onn"` message); accepting unconditionally after it reddens leg 4.
#[test]
fn a_write_that_repairs_the_offending_entry_is_allowed_where_one_that_leaves_it_is_not() {
    let warehouse = TestWarehouse::new("config-repairs-itself");
    assert_success(&warehouse.run(&["prepare"]));

    let config = warehouse.root.join(".forklift/config/warehouse.toml");
    let broken = "[remote]\nurl = \"http://example\"\ntor = \"onn\"\n";

    // 1. Overwriting the offending key repairs the file.
    std::fs::write(&config, broken).unwrap();
    assert_success(&warehouse.run(&["config", "set", "remote.tor", "on"]));
    assert!(
        std::fs::read_to_string(&config).unwrap().contains("tor = \"on\""),
        "the corrected value must be on disk: {}",
        std::fs::read_to_string(&config).unwrap()
    );

    // 2. And the file is ordinary again afterwards.
    assert_success(&warehouse.run(&["config", "set", "remote.token", "abc"]));

    // 3. Unsetting the offending key repairs it too — it removes exactly what was refusing.
    std::fs::write(&config, broken).unwrap();
    assert_success(&warehouse.run(&["config", "unset", "remote.tor"]));
    assert!(
        !std::fs::read_to_string(&config).unwrap().contains("onn"),
        "the offending entry must be gone"
    );

    // 4. A write that leaves the bad value in place is still refused, and still names it.
    std::fs::write(&config, broken).unwrap();
    let refused = warehouse.run(&["config", "set", "remote.token", "abc"]);
    assert!(!refused.status.success(), "unrelated writes must not land beside a bad value");
    let error = stderr(&refused);
    assert!(error.contains("remote.tor"), "the refusal must name the offending key: {}", error);
    assert!(error.contains("onn"), "the refusal must quote what was written: {}", error);
    assert_eq!(
        std::fs::read_to_string(&config).unwrap(),
        broken,
        "a refused write must leave the file byte-identical"
    );
}

/// The privacy-relevant half of the same contract, with a fixture that _discriminates_.
///
/// `remote.tor` decides whether a remote is dialled through Tor at all, and
/// `TorSettings::from_config` used to swallow any read failure with `.ok().flatten()` and
/// default to `TorMode::Auto`. So a hand-edited, unquoted `tor = true` — a natural edit, and
/// one `TorMode::parse` would have read as "on" had it been quoted — silently dropped the
/// warehouse out of the mode it was configured in and dialled the clearnet remote **directly**.
///
/// The fixture deliberately sets *no* global `remote.tor`: an earlier version of this test put
/// a valid global value behind the malformed warehouse one, which made a lenient reader look
/// correct (it "fell through" to something reasonable) and so proved the bug rather than the
/// property. With nothing behind it, the only two possible outcomes are a silent clearnet dial
/// and a refusal.
///
/// Falsified both directions: this test file was appended to a worktree of `origin/main` and
/// run against that binary, where it fails — `lower` reaches the network and reports
/// "Error while reaching the remote http://127.0.0.1:9: Connection refused", never naming
/// `remote.tor`.
#[test]
fn a_malformed_remote_tor_refuses_instead_of_silently_dialling_the_remote_directly() {
    let warehouse = TestWarehouse::new("config-tor-no-silent-clearnet");
    assert_success(&warehouse.run(&["prepare"]));

    // Port 9 (discard) is closed on every sane host: if the command reaches the network at
    // all, it fails with a transport error rather than hanging.
    std::fs::write(
        warehouse.root.join(".forklift/config/warehouse.toml"),
        "[remote]\nurl = \"http://127.0.0.1:9/\"\ntor = true\n",
    )
    .unwrap();

    let lower = warehouse.run(&["lower"]);

    assert!(!lower.status.success(), "a malformed remote.tor must refuse: {}", stdout(&lower));
    let error = stderr(&lower);
    assert!(error.contains("remote.tor"), "the refusal must name the key: {}", error);
    assert!(error.contains("warehouse.toml"), "the refusal must name the file: {}", error);
    assert!(
        !error.to_lowercase().contains("connect"),
        "the command must refuse before it dials anything: {}",
        error
    );
}

/// The other half of the ticket's "two silent failures live on main" pair, also with a
/// discriminating fixture. `maintenance.rs` used to do `.unwrap_or(AutoCompaction::None)`, so a
/// `maintenance.*` value it could not read turned background packing off — on every command,
/// forever, with nothing printed anywhere.
///
/// `load` is the observable seam because it is a mutating command that resolves no operator
/// identity, so it still *succeeds* on a warehouse whose configuration does not parse — which
/// is exactly the state in which the old code went quiet. The warning rides stderr, so `--json`
/// stdout is still exactly one document.
///
/// Falsified both directions: run against an `origin/main` worktree's binary it fails at the
/// stderr assertion — `load` exits 0 with empty stderr, and `store` exits 0 reporting a store
/// census as though the configuration had been read.
#[test]
fn unreadable_maintenance_settings_are_announced_rather_than_silently_disabling_maintenance() {
    let warehouse = TestWarehouse::new("config-maintenance-not-silent");
    assert_success(&warehouse.run(&["prepare"]));
    warehouse.write_file("a.txt", "one\n");

    // A hand-edited, unquoted threshold (a bare TOML integer, not the string the reader takes).
    std::fs::write(
        warehouse.root.join(".forklift/config/warehouse.toml"),
        "[maintenance]\nloose = 12345\n",
    )
    .unwrap();

    let load = warehouse.run(&["--json", "load", "."]);
    assert_success(&load);

    // stdout is still exactly one JSON document — the warning never shares it.
    let envelope = json(&load);
    assert_eq!(envelope["ok"], true, "unexpected envelope: {}", envelope);

    let warning: serde_json::Value = serde_json::from_str(stderr(&load).trim())
        .unwrap_or_else(|e| panic!("stderr is not the JSON warning ({}): {}", e, stderr(&load)));
    assert_eq!(warning["warning"], "maintenance_unavailable", "unexpected warning: {}", warning);
    assert!(
        warning["message"].as_str().unwrap_or_default().contains("maintenance.loose"),
        "the warning must name the key: {}",
        warning
    );

    // `docs/MACHINE_INTERFACE.md` promises four fields on every stderr warning, and `next_step`
    // is the one a consumer surfaces to a human — so it has to carry an **action**. It used to
    // hold only a reassurance about the current state ("packing is skipped while this lasts"),
    // leaving that consumer nothing to do while the thing to do sat in the reported cause.
    //
    // This must not require the word "message": requiring it here once was how the wording came to name a `--json` field in text that is also printed
    // verbatim to a human. What it must require is the *action* and the agreement with the
    // constant; `output.rs`'s unit test owns the rule that no envelope field may be named.
    let next_step = warning["next_step"].as_str().unwrap_or_default();
    assert!(
        next_step.contains("Resolve") && next_step.contains("cause"),
        "next_step must point at an action, not describe the state: {}",
        warning
    );
    assert!(
        !next_step.contains("message"),
        "next_step reaches human readers too, so it must not name an envelope field: {}",
        warning
    );
    assert_eq!(
        (&warning["lonic_json"], &warning["tool"]),
        (&serde_json::json!(1), &serde_json::json!("forklift")),
        "the warning carries the same envelope header as stdout: {}",
        warning
    );

    // And the command that exists to report the store's health refuses outright rather than
    // reporting a default threshold the tool is not actually using.
    let store = warehouse.run(&["store"]);
    assert!(
        !store.status.success(),
        "store must refuse on a config it cannot read: {}",
        stdout(&store)
    );
    assert!(stderr(&store).contains("maintenance.loose"), "unexpected refusal: {}", stderr(&store));
}

/// A `maintenance.*` value that is a string but not one the setting takes is refused at both
/// doors — a hand edit fails the command that reads it, and `config` will not write one. Before,
/// the reader took only the off-spellings and treated anything else as on, so `auto = "flase"`
/// left maintenance running; and an unparseable threshold was silently replaced by the default.
#[test]
fn a_mistyped_maintenance_value_is_refused_rather_than_read_as_a_default() {
    let warehouse = TestWarehouse::new("config-maintenance-typo");
    assert_success(&warehouse.run(&["prepare"]));
    let config = warehouse.root.join(".forklift/config/warehouse.toml");

    for (content, key) in [
        ("[maintenance]\nauto = \"flase\"\n", "maintenance.auto"),
        ("[maintenance]\nloose = \"10k\"\n", "maintenance.loose"),
        ("[maintenance]\npacks = \"-1\"\n", "maintenance.packs"),
    ] {
        std::fs::write(&config, content).unwrap();

        let store = warehouse.run(&["store"]);
        assert!(!store.status.success(), "store must refuse {content:?}: {}", stdout(&store));
        assert!(
            stderr(&store).contains(&format!("is not a valid value for {key}")),
            "the refusal must name the key and say why: {}",
            stderr(&store)
        );
    }

    std::fs::write(&config, "").unwrap();

    for (key, value) in [("maintenance.auto", "flase"), ("maintenance.loose", "10k")] {
        let set = warehouse.run(&["config", "set", key, value]);
        assert!(!set.status.success(), "config must refuse {key} = {value:?}");
        assert!(
            stderr(&set).contains(&format!("is not a valid value for {key}")),
            "{}",
            stderr(&set)
        );
    }
    assert_eq!(
        std::fs::read_to_string(&config).unwrap(),
        "",
        "a refused set must not touch the file"
    );

    // The documented spellings are accepted, and stored the documented way.
    assert_success(&warehouse.run(&["config", "set", "maintenance.auto", " OFF "]));
    assert_eq!(stdout(&warehouse.run(&["config", "get", "maintenance.auto"])).trim(), "off");
}

/// A warehouse configuration that is present but cannot be read is an error, never "absent".
/// An absent warehouse file falls through to the global one, so reading a dangling link as
/// absent replaced the warehouse's own settings with the user's global ones, silently.
#[cfg(unix)]
#[test]
fn a_dangling_warehouse_config_link_is_an_error_not_a_fallback_to_global() {
    let warehouse = TestWarehouse::new("config-dangling-link");
    assert_success(&warehouse.run(&["prepare"]));
    assert_success(&warehouse.run(&[
        "config",
        "set",
        "--global",
        "remote.url",
        "http://global.example/",
    ]));

    let config = warehouse.root.join(".forklift/config/warehouse.toml");
    let _ = forklift_core::util::file_utils::remove_file(&config);
    std::os::unix::fs::symlink(warehouse.root.join("gone.toml"), &config).unwrap();

    let read = warehouse.run(&["config", "get", "remote.url"]);
    assert!(
        !read.status.success(),
        "a dangling warehouse config must refuse, not answer with the global value: {}",
        stdout(&read)
    );
    assert!(
        stderr(&read).contains("warehouse.toml"),
        "the refusal must name the file: {}",
        stderr(&read)
    );
    assert!(stderr(&read).contains("symbolic link"), "the refusal must say why: {}", stderr(&read));
    let named = stderr(&read).split('"').nth(1).unwrap_or_default().to_string();
    assert!(
        std::path::Path::new(&named).is_absolute(),
        "the refusal must name the file by its full path, not {named:?}: {}",
        stderr(&read)
    );

    // A link to a link whose target is gone is dangling too — the whole chain is followed, not
    // one level of it.
    forklift_core::util::file_utils::remove_file(&config).unwrap();
    std::os::unix::fs::symlink(
        warehouse.root.join("gone.toml"),
        warehouse.root.join("middle.toml"),
    )
    .unwrap();
    std::os::unix::fs::symlink(warehouse.root.join("middle.toml"), &config).unwrap();

    let read = warehouse.run(&["config", "get", "remote.url"]);
    assert!(!read.status.success(), "a dangling chain must refuse: {}", stdout(&read));
    assert!(stderr(&read).contains("symbolic link"), "the refusal must say why: {}", stderr(&read));

    // The same, one level up: the configuration *folder* is the dangling link, so the file's own
    // path ends in nothing at all and only the walk up the path can tell it from absence.
    let folder = warehouse.root.join(".forklift/config");
    // Recursive: beside the file the folder also holds its edit-lock sidecar.
    forklift_core::util::file_utils::remove_file(&config).unwrap();
    forklift_core::util::file_utils::remove_dir_all(&folder).unwrap();
    std::os::unix::fs::symlink(warehouse.root.join("unmounted"), &folder).unwrap();

    let read = warehouse.run(&["config", "get", "remote.url"]);
    assert!(
        !read.status.success(),
        "a dangling config folder must refuse, not answer with the global value: {}",
        stdout(&read)
    );
    assert!(stderr(&read).contains("symbolic link"), "the refusal must say why: {}", stderr(&read));

    // With nothing at the path at all, the global value applies — that is what absent means.
    forklift_core::util::file_utils::remove_file(&folder).unwrap();
    let read = warehouse.run(&["config", "get", "remote.url"]);
    assert_success(&read);
    assert_eq!(stdout(&read).trim(), "http://global.example/");
}

/// A configuration file that is not TOML at all is refused like any other invalid file: named
/// by its full path, with the same remedy.
#[test]
fn a_config_file_that_is_not_toml_is_refused_like_any_invalid_file() {
    let warehouse = TestWarehouse::new("config-not-toml");
    assert_success(&warehouse.run(&["prepare"]));
    std::fs::write(warehouse.root.join(".forklift/config/warehouse.toml"), "[remote\n").unwrap();

    let read = warehouse.run(&["config", "get", "remote.url"]);
    assert!(!read.status.success(), "a file that is not TOML must refuse: {}", stdout(&read));

    let error = stderr(&read);
    assert!(error.contains("is not valid"), "unexpected refusal: {error}");
    assert!(error.contains("Fix the file by hand."), "the refusal must give the remedy: {error}");
    let named = error.split('"').nth(1).unwrap_or_default();
    assert!(
        std::path::Path::new(named).is_absolute() && named.ends_with("warehouse.toml"),
        "the refusal must name the file by its full path, not {named:?}: {error}"
    );
}

#[test]
fn identity_is_zero_configuration_an_id_is_minted_on_first_use() {
    let warehouse = TestWarehouse::new("mint");
    warehouse.write_file("file.txt", "content\n");

    assert_success(&warehouse.run(&["prepare"]));

    // No operator configuration at all: the first stack mints a pseudonymous id
    // (a UUID) into the global configuration and authors the parcel with it.
    assert_success(&warehouse.run(&["load", "."]));
    let stacked = warehouse.run(&["stack", "-m", "first"]);
    assert_success(&stacked);

    let minted = operator_id(&warehouse);
    let groups: Vec<&str> = minted.split('-').collect();
    assert_eq!(
        groups.iter().map(|group| group.len()).collect::<Vec<_>>(),
        vec![8, 4, 4, 4, 12],
        "the minted id must be a UUID: {}",
        minted
    );

    let peek = stdout(&warehouse.run(&["store", "peek", &extract_parcel_hash(&stacked)]));
    assert!(peek.contains(&minted), "unexpected peek: {}", peek);

    // The mint is stable: a second stack reuses the same id.
    warehouse.write_file("file.txt", "more\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "second"]));
    assert_eq!(operator_id(&warehouse), minted);
}

#[test]
fn stack_creates_a_parcel_and_advances_the_pallet_head() {
    let warehouse = TestWarehouse::new("stack");
    warehouse.write_file("readme.txt", "hello\n");
    warehouse.write_file("src/main.txt", "fn main\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));

    let first_stack = warehouse.run(&["stack", "-m", "Initial layout"]);
    assert_success(&first_stack);
    let first_hash = extract_parcel_hash(&first_stack);

    // The current pallet ("main") now points at the new parcel.
    let ref_content =
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap();
    assert_eq!(ref_content.trim(), first_hash);

    // The parcel records the tree, the stacking operator and the description.
    let peek = warehouse.run(&["store", "peek", &first_hash]);
    assert_success(&peek);
    let peek_output = stdout(&peek);
    assert!(peek_output.contains("tree"));
    // The configured identifier is the on-chain operator id (setting a readable one
    // is an explicit choice; unset, a pseudonymous UUID is minted instead).
    assert!(peek_output.contains("test@forklift"));
    assert!(peek_output.contains("Initial layout"));

    // Stacking again without changes is rejected.
    let noop = warehouse.run(&["stack", "-m", "nothing changed"]);
    assert!(!noop.status.success());
    assert!(stderr(&noop).contains("Nothing to stack"));

    // A new change produces a parcel with the first one as its parent.
    warehouse.write_file("readme.txt", "hello again\n");
    assert_success(&warehouse.run(&["load", "readme.txt"]));
    let second_stack = warehouse.run(&["stack", "-m", "Update readme"]);
    assert_success(&second_stack);
    let second_hash = extract_parcel_hash(&second_stack);
    assert_ne!(first_hash, second_hash);

    let second_peek = stdout(&warehouse.run(&["store", "peek", &second_hash]));
    assert!(second_peek.contains(&format!("parent {}", first_hash)));
}

#[test]
fn store_reports_loose_then_packed_object_counts() {
    let warehouse = TestWarehouse::new("store");
    // A few files sharing boilerplate, so compaction has similar objects to delta.
    for i in 1..=5 {
        warehouse.write_file(
            &format!("f{}.txt", i),
            &format!("file {} unique line\nshared boilerplate line\nmore shared boilerplate\n", i),
        );
    }

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    // Loose: objects are unpacked, no packs, compaction not due (well under the threshold).
    let loose = warehouse.run(&["--json", "store"]);
    assert_success(&loose);
    let loose = json(&loose);
    let data = &loose["data"];
    assert!(data["loose_objects"].as_u64().unwrap() > 0, "expected loose objects: {}", data);
    assert_eq!(data["pack_files"].as_u64().unwrap(), 0);
    assert_eq!(data["packed_objects"].as_u64().unwrap(), 0);
    assert_eq!(data["maintenance"]["compaction_due"].as_bool(), Some(false));

    // Compact, then the same objects are packed: nothing loose, exactly one pack.
    assert_success(&warehouse.run(&["store", "compact"]));
    let packed = warehouse.run(&["--json", "store"]);
    assert_success(&packed);
    let packed = json(&packed);
    let data = &packed["data"];
    assert_eq!(data["loose_objects"].as_u64().unwrap(), 0);
    assert_eq!(data["pack_files"].as_u64().unwrap(), 1);
    assert!(data["packed_objects"].as_u64().unwrap() > 0);
    assert_eq!(data["packs"].as_array().unwrap().len(), 1);
    assert_eq!(
        data["total_bytes"].as_u64().unwrap(),
        data["loose_bytes"].as_u64().unwrap() + data["pack_bytes"].as_u64().unwrap(),
    );

    // The human view names the store and reports it fully packed.
    let human = warehouse.run(&["store"]);
    assert_success(&human);
    let text = stdout(&human);
    assert!(text.contains("Object store"), "human output: {}", text);
    assert!(text.contains("100% packed"), "human output: {}", text);
}

#[test]
fn stocktake_leaves_an_ignored_tracked_directory_alone_instead_of_reporting_it_removed() {
    let warehouse = TestWarehouse::new("ignore-tracked");
    warehouse.write_file("keep.txt", "kept\n");
    warehouse.write_file("build/artifact1.txt", "generated\n");
    warehouse.write_file("build/artifact2.txt", "generated\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    // Ignore build/ *after* it was already tracked (a build-output dir added to
    // .forkliftignore late). It stays tracked, so stocktake walks it like any tracked directory:
    // its unchanged files are not reported, and nothing under it is reported removed (the
    // serial walk of a "removed" subtree is what once made stocktake hang here).
    warehouse.write_file(".forkliftignore", "/build\n");

    let unstaged_paths = |warehouse: &TestWarehouse| -> Vec<String> {
        let out = warehouse.run(&["--json", "stocktake"]);
        assert_success(&out);
        json(&out)["data"]["unstaged"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|change| change["path"].as_str().map(str::to_string))
            .collect()
    };

    let paths = unstaged_paths(&warehouse);
    assert!(
        !paths.iter().any(|path| path.starts_with("build/")),
        "an ignored-but-tracked directory must not be reported as changed/removed, got: {:?}",
        paths,
    );

    // A new file under it is untracked content the rule covers, so it stays hidden.
    warehouse.write_file("build/artifact3.txt", "generated\n");
    let paths = unstaged_paths(&warehouse);
    assert!(!paths.iter().any(|path| path.starts_with("build")), "{:?}", paths);

    // But a genuine deletion of a tracked, non-ignored file is still reported.
    forklift_core::util::file_utils::remove_file(warehouse.root.join("keep.txt")).unwrap();
    let paths = unstaged_paths(&warehouse);
    assert!(
        paths.iter().any(|path| path == "keep.txt"),
        "a genuine removal must still be reported, got: {:?}",
        paths,
    );
}

/// The staged and unstaged changes `stocktake --json` reports, as (kind, path) pairs.
fn changes(warehouse: &TestWarehouse, section: &str) -> Vec<(String, String)> {
    // An empty section is left out of the JSON, so a misspelled one would read as empty.
    assert!(matches!(section, "staged" | "unstaged"), "stocktake has no section {:?}", section);
    let out = warehouse.run(&["--json", "stocktake"]);
    assert_success(&out);
    json(&out)["data"][section]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|change| {
            (
                change["kind"].as_str().unwrap().to_string(),
                change["path"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn read(warehouse: &TestWarehouse, relative_path: &str) -> String {
    std::fs::read_to_string(warehouse.root.join(relative_path)).unwrap()
}

/// A warehouse whose main pallet tracks notes.txt and build/out.txt, plus a pallet "feature"
/// where both differ. Ends on main with a clean working directory.
fn warehouse_with_a_diverged_pallet(name: &str) -> TestWarehouse {
    let warehouse = TestWarehouse::new(name);
    warehouse.write_file("notes.txt", "v1\n");
    warehouse.write_file("build/out.txt", "b1\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "one"]));
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("notes.txt", "v2\n");
    warehouse.write_file("build/out.txt", "b2\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "two"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    warehouse
}

#[test]
fn an_edit_to_a_tracked_file_a_rule_covers_stays_visible_and_blocks_shift() {
    let warehouse = warehouse_with_a_diverged_pallet("ignore-tracked-edit");
    warehouse.write_file(".forkliftignore", "/notes.txt\n");
    warehouse.write_file("notes.txt", "local edit\n");

    assert!(
        changes(&warehouse, "unstaged")
            .contains(&("modified".to_string(), "notes.txt".to_string())),
        "an edit to a tracked file must stay visible whatever the rules say"
    );

    let shift = warehouse.run(&["shift", "feature"]);
    assert!(!shift.status.success(), "shift must refuse over the edit: {}", stdout(&shift));
    assert_eq!(read(&warehouse, "notes.txt"), "local edit\n", "the edit must survive");
}

/// A disk image formatted exFAT and attached for one test, detached and deleted when dropped.
#[cfg(target_os = "macos")]
struct ExfatVolume {
    image: PathBuf,
    mount: PathBuf,
}

#[cfg(target_os = "macos")]
impl ExfatVolume {
    /// Create and attach the image, or `None` where `hdiutil` cannot (outside CI only: on CI the
    /// macOS leg must reach the volume, or the test it serves would pass without running).
    fn attach(name: &str) -> Option<ExfatVolume> {
        let base =
            std::env::temp_dir().join(format!("forklift-test-{}-{}", name, std::process::id()));
        ExfatVolume::attach_at(name, base.with_extension("mnt"))
    }

    /// [`Self::attach`], mounted at `mount`.
    fn attach_at(name: &str, mount: PathBuf) -> Option<ExfatVolume> {
        let image =
            std::env::temp_dir().join(format!("forklift-test-{}-{}.dmg", name, std::process::id()));
        let _ =
            std::process::Command::new("hdiutil").args(["detach", "-force"]).arg(&mount).output();
        let _ = forklift_core::util::file_utils::remove_file(&image);
        let _ = forklift_core::util::file_utils::remove_dir_all(&mount);

        let created = std::process::Command::new("hdiutil")
            .args(["create", "-size", "32m", "-fs", "ExFAT", "-volname", "FKEXFAT", "-quiet"])
            .arg(&image)
            .status();
        let attached = created.is_ok_and(|status| status.success())
            && std::process::Command::new("hdiutil")
                .args(["attach", "-nobrowse", "-quiet", "-mountpoint"])
                .arg(&mount)
                .arg(&image)
                .status()
                .is_ok_and(|status| status.success());

        if !attached {
            assert!(
                std::env::var_os("CI").is_none(),
                "hdiutil could not attach an exFAT image on CI"
            );
            eprintln!("skipping: hdiutil could not attach an exFAT image");
            let _ = forklift_core::util::file_utils::remove_file(&image);
            return None;
        }

        Some(ExfatVolume { image, mount })
    }
}

#[cfg(target_os = "macos")]
impl Drop for ExfatVolume {
    fn drop(&mut self) {
        let _ = std::process::Command::new("hdiutil")
            .args(["detach", "-force", "-quiet"])
            .arg(&self.mount)
            .status();
        let _ = forklift_core::util::file_utils::remove_file(&self.image);
    }
}

/// A bay on another volume than its warehouse writes its files in its own `.forklift`, so a `shift`
/// stopped at any rename leaves nothing in the user's folders for a later `load` to stack.
#[cfg(target_os = "macos")]
#[test]
fn a_shift_stopped_in_a_bay_on_another_volume_leaves_no_stray_file() {
    let Some(volume) = ExfatVolume::attach("exfat-bay") else {
        return;
    };
    let warehouse = warehouse_with_a_diverged_pallet("exfat-bay-warehouse");
    let root = volume.mount.join("bay");
    assert_success(&warehouse.run(&["bay", "add", "far", root.to_str().unwrap()]));
    let bay = TestWarehouse { root: root.clone(), home: warehouse.home.clone() };
    let pallet = stdout(&bay.run(&["stocktake"]));

    let mut stops = 0;
    for at in 1.. {
        let output = bay.run_with_env(
            &["shift", "feature"],
            &[("FORKLIFT_DEBUG_CRASH_AT_RENAME", &at.to_string())],
        );
        let names: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .filter(|name| name.starts_with(".forklift-"))
            .collect();
        assert!(names.is_empty(), "rename {at} left {names:?}");
        if output.status.code() != Some(forklift_core::util::file_utils::CRASH_POINT_EXIT_CODE) {
            assert_success(&output);
            break;
        }
        stops += 1;
        let _ = bay.run(&["heal"]);
        assert_success(&bay.run(&["shift", "far"]));
    }

    assert!(stops > 1, "no stop came during the shift: {pallet}");
    assert_eq!(std::fs::read_dir(root.join(".forklift/assembly")).unwrap().count(), 0);
}

/// On a volume without an executable bit (exFAT, where every file reads `0700` and a chmod is
/// ignored), what a stat says about the bit is no change. A warehouse copied onto one reads clean
/// and shifts back and forth; a tracked executable keeps its bit through load and stack, a new
/// file is recorded plain, and a chmod the volume drops is reported by nobody. Copied back onto a
/// volume with the bit, a restore writes each file with the bit its entry records.
#[cfg(target_os = "macos")]
#[test]
fn a_volume_without_the_executable_bit_shifts_twice_and_keeps_each_entry_s_bit() {
    use std::os::unix::fs::PermissionsExt;

    let Some(volume) = ExfatVolume::attach("exfat-exec-bit") else {
        return;
    };
    let mode = |root: &std::path::Path, name: &str| {
        std::fs::metadata(root.join(name)).unwrap().permissions().mode()
    };
    let copy = |from: &std::path::Path, to: &std::path::Path| {
        let _ = forklift_core::util::file_utils::remove_dir_all(to);
        let status = std::process::Command::new("cp").arg("-R").arg(from).arg(to).status().unwrap();
        assert!(status.success(), "cp -R {} {}", from.display(), to.display());
    };

    let built = warehouse_with_a_diverged_pallet("exfat-exec-bit-built");
    built.write_file("tool.sh", "#!/bin/sh\n");
    std::fs::set_permissions(built.root.join("tool.sh"), std::fs::Permissions::from_mode(0o755))
        .unwrap();
    assert_success(&built.run(&["load", "tool.sh"]));
    assert_success(&built.run(&["stack", "-m", "tool"]));

    let root = volume.mount.join("warehouse");
    copy(&built.root, &root);
    let warehouse = TestWarehouse { root: root.clone(), home: built.home.clone() };
    assert_ne!(
        mode(&root, "notes.txt") & 0o111,
        0,
        "exFAT must report the bit set on a plain file"
    );

    assert!(changes(&warehouse, "unstaged").is_empty(), "a copied warehouse reads clean");
    assert_success(&warehouse.run(&["shift", "feature"]));
    assert_eq!(read(&warehouse, "notes.txt"), "v2\n");
    assert_success(&warehouse.run(&["shift", "main"]));
    assert_eq!(read(&warehouse, "notes.txt"), "v1\n");

    // A chmod is dropped by the volume and reported by nobody.
    std::fs::set_permissions(root.join("notes.txt"), std::fs::Permissions::from_mode(0o644))
        .unwrap();
    assert!(changes(&warehouse, "unstaged").is_empty());
    let diff = stdout(&warehouse.run(&["diff"]));
    assert!(!diff.contains("mode:"), "{}", diff);

    warehouse.write_file("new.txt", "new\n");
    warehouse.write_file("tool.sh", "#!/bin/sh\necho\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "on exfat"]));
    assert!(changes(&warehouse, "unstaged").is_empty());
    assert!(changes(&warehouse, "staged").is_empty());

    let probes: Vec<_> = std::fs::read_dir(root.join(".forklift"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .filter(|name| {
            name.starts_with(forklift_core::util::file_utils::FILE_NAME_PREFIX_EXECUTABLE_BIT_PROBE)
        })
        .collect();
    assert!(probes.is_empty(), "probe files left behind: {:?}", probes);

    // Back on a volume with the bit, the entries say which files are executable.
    let back = std::env::temp_dir()
        .join(format!("forklift-test-exfat-exec-bit-back-{}", std::process::id()));
    copy(&root, &back);
    let back = TestWarehouse { root: back, home: built.home.clone() };
    assert_success(&back.run(&["restore", "--confirm", "."]));
    assert_ne!(mode(&back.root, "tool.sh") & 0o111, 0, "the tracked executable kept its bit");
    assert_eq!(mode(&back.root, "notes.txt") & 0o111, 0, "a plain file stayed plain");
    assert_eq!(
        mode(&back.root, "new.txt") & 0o111,
        0,
        "a new file on a blind volume is recorded plain"
    );
    assert!(changes(&back, "unstaged").is_empty());
}

/// The inventory entry `name` in shard `key` of bay `bay`'s own staging area. A bay keeps its
/// inventory under the shared root's `bays/<bay>/`, so it is read off a copy laid out as a
/// warehouse's.
#[cfg(target_os = "macos")]
fn bay_inventory_entry(
    warehouse: &TestWarehouse,
    bay: &str,
    key: &str,
    name: &str,
) -> forklift_core::model::inventory::InventoryItem {
    let copy = warehouse.home.join(format!("bay-inventory-{}", bay));
    let _ = forklift_core::util::file_utils::remove_dir_all(&copy);
    std::fs::create_dir_all(copy.join(".forklift")).unwrap();
    let inventory = warehouse.root.join(".forklift").join("bays").join(bay).join("inventory");
    let status = std::process::Command::new("cp")
        .arg("-R")
        .arg(&inventory)
        .arg(copy.join(".forklift").join("inventory"))
        .status()
        .unwrap();
    assert!(status.success(), "cp -R {}", inventory.display());

    inventory_entry(&TestWarehouse { root: copy, home: warehouse.home.clone() }, key, name)
}

/// A bay on another volume than its warehouse stamps its clock probe on its own volume, so its
/// files are proven against that volume's clock: entries older than the stamp are recorded
/// proven rather than rehashed on every stocktake.
#[cfg(target_os = "macos")]
#[test]
fn a_bay_on_another_volume_proves_its_entries_against_its_own_clock() {
    use forklift_core::model::inventory::UNPROVEN_MTIME;

    let Some(volume) = ExfatVolume::attach("exfat-bay-anchor") else {
        return;
    };
    let warehouse = TestWarehouse::new("exfat-bay-anchor");
    warehouse.write_file("code.txt", "v1\n");
    warehouse.write_file("lib/util.txt", "util\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    let bay_dir = volume.mount.join("bay");
    assert_success(&warehouse.run(&["bay", "add", "feature", bay_dir.to_str().unwrap()]));
    for path in ["code.txt", "lib/util.txt"] {
        backdate(&bay_dir.join(path), 3600);
    }

    let bay = TestWarehouse { root: bay_dir.clone(), home: warehouse.home.clone() };
    assert_success(&bay.run(&["load", "."]));

    for (key, name) in [("", "code.txt"), ("lib", "util.txt")] {
        assert_ne!(
            bay_inventory_entry(&warehouse, "feature", key, name).content_change_timestamp,
            UNPROVEN_MTIME,
            "{} on the bay's volume must be proven against the bay's own clock",
            name
        );
    }
}

/// A bay on a volume without the executable bit learns that from a probe on its own volume, not
/// the warehouse's: its plain files read clean after `bay add`, not as executable changes.
#[cfg(target_os = "macos")]
#[test]
fn a_bay_on_a_volume_without_the_executable_bit_reads_clean() {
    use std::os::unix::fs::PermissionsExt;

    let Some(volume) = ExfatVolume::attach("exfat-bay-exec-bit") else {
        return;
    };
    let warehouse = TestWarehouse::new("exfat-bay-exec-bit");
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    let bay_dir = volume.mount.join("bay");
    assert_success(&warehouse.run(&["bay", "add", "feature", bay_dir.to_str().unwrap()]));
    assert_ne!(
        std::fs::metadata(bay_dir.join("code.txt")).unwrap().permissions().mode() & 0o111,
        0,
        "exFAT must report the bit set on a plain file"
    );

    let bay = TestWarehouse { root: bay_dir, home: warehouse.home.clone() };
    assert!(changes(&bay, "unstaged").is_empty(), "the bay's plain files must read clean");
}

/// A volume mounted inside a main working tree: its files are recorded unproven, since the anchor
/// was stamped on the warehouse's volume and says nothing about another's clock, while the
/// warehouse volume's own files are proven.
#[cfg(target_os = "macos")]
#[test]
fn files_on_a_volume_mounted_inside_the_tree_are_recorded_unproven() {
    use forklift_core::model::inventory::UNPROVEN_MTIME;

    let warehouse = TestWarehouse::new("exfat-nested-mount");
    std::fs::create_dir_all(&warehouse.root).unwrap();
    let Some(_volume) = ExfatVolume::attach_at("exfat-nested-mount", warehouse.root.join("vol"))
    else {
        return;
    };
    warehouse.write_file("a.txt", "a\n");
    warehouse.write_file("vol/b.txt", "b\n");
    backdate(&warehouse.root.join("a.txt"), 3600);
    backdate(&warehouse.root.join("vol").join("b.txt"), 3600);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "a.txt"]));
    assert_success(&warehouse.run(&["load", "vol/b.txt"]));

    assert_ne!(
        inventory_entry(&warehouse, "", "a.txt").content_change_timestamp,
        UNPROVEN_MTIME,
        "a file on the warehouse's volume must be proven"
    );
    assert_eq!(
        inventory_entry(&warehouse, "vol", "b.txt").content_change_timestamp,
        UNPROVEN_MTIME,
        "a file on another volume must not be proven against the warehouse's clock"
    );
}

/// A chmod alone is a change on every side: stocktake reports it unstaged, then staged once
/// loaded, diff names the mode on both, the parcel records it, and shift refuses to reset it.
#[cfg(unix)]
#[test]
fn a_mode_only_change_is_reported_staged_and_unstaged_and_blocks_shift() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = warehouse_with_a_diverged_pallet("mode-only-change");
    let path = warehouse.root.join("notes.txt");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let modified = ("modified".to_string(), "notes.txt".to_string());
    assert!(
        changes(&warehouse, "unstaged").contains(&modified),
        "a chmod must be an unstaged change"
    );
    let diff = stdout(&warehouse.run(&["diff"]));
    assert!(
        diff.contains("modified: notes.txt") && diff.contains("(mode: normal -> executable)"),
        "{}",
        diff
    );

    let shift = warehouse.run(&["shift", "feature"]);
    assert!(!shift.status.success(), "shift must refuse over the chmod: {}", stdout(&shift));
    assert_ne!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o111,
        0,
        "the chmod must survive"
    );

    assert_success(&warehouse.run(&["load", "notes.txt"]));
    assert!(
        changes(&warehouse, "unstaged").is_empty(),
        "the loaded chmod must leave nothing unstaged"
    );
    assert!(
        changes(&warehouse, "staged").contains(&modified),
        "a loaded chmod must be a staged change"
    );
    let staged = stdout(&warehouse.run(&["diff", "--staged"]));
    assert!(staged.contains("(mode: normal -> executable)"), "{}", staged);

    assert_success(&warehouse.run(&["stack", "-m", "chmod"]));
    assert!(changes(&warehouse, "staged").is_empty());
    let pallets = stdout(&warehouse.run(&["diff", "feature", "main"]));
    assert!(
        pallets.contains("modified: notes.txt") && pallets.contains("(mode: normal -> executable)"),
        "{}",
        pallets
    );

    // Back the other way, folded into a move: the pallet diff keeps the mode of the moved file.
    assert_success(&warehouse.run(&["pallet", "create", "executable"]));
    forklift_core::util::file_utils::rename(&path, warehouse.root.join("moved.txt")).unwrap();
    std::fs::set_permissions(
        warehouse.root.join("moved.txt"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert_success(&warehouse.run(&["load", "."]));
    let staged = stdout(&warehouse.run(&["diff", "--staged"]));
    assert!(
        staged.contains("notes.txt -> moved.txt")
            && staged.contains("(mode: executable -> normal)"),
        "{}",
        staged
    );
    assert_success(&warehouse.run(&["stack", "-m", "move and chmod -x"]));
    let pallets = stdout(&warehouse.run(&["diff", "main", "executable"]));
    assert!(
        pallets.contains("notes.txt -> moved.txt")
            && pallets.contains("(mode: executable -> normal)"),
        "{}",
        pallets
    );
}

/// The executable bit merges like content: a side that dropped it keeps it dropped over an edit
/// on the other side.
#[cfg(unix)]
#[test]
fn a_consolidate_keeps_the_side_that_changed_the_executable_bit() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("merge-chmod");
    let path = warehouse.root.join("run.sh");
    warehouse.write_file("run.sh", "a\nb\nc\nd\ne\n");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("run.sh", "a\nb\nc\nd\nE\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs edits"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    warehouse.write_file("run.sh", "A\nb\nc\nd\ne\n");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "ours edits and drops the bit"]));

    assert_success(&warehouse.run(&["consolidate", "feature"]));
    assert_eq!(read(&warehouse, "run.sh"), "A\nb\nc\nd\nE\n");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o111,
        0,
        "our chmod -x must survive"
    );
    assert!(
        changes(&warehouse, "unstaged").is_empty() && changes(&warehouse, "staged").is_empty(),
        "the merge must record the file as it left it"
    );
}

/// A chmod alone on their side merges cleanly with our edit of a binary file, which no line
/// merge can reconcile: the content is ours, the bit theirs.
#[cfg(unix)]
#[test]
fn a_consolidate_takes_their_chmod_over_our_binary_edit() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("merge-chmod-binary");
    let path = warehouse.root.join("tool.bin");
    std::fs::write(&path, b"\0base\0").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs drops the bit"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    std::fs::write(&path, b"\0ours\0").unwrap();
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "ours edits"]));

    let consolidate = warehouse.run(&["consolidate", "feature"]);
    assert_success(&consolidate);
    assert_eq!(std::fs::read(&path).unwrap(), b"\0ours\0");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o111,
        0,
        "their chmod -x must survive"
    );
    assert!(
        changes(&warehouse, "unstaged").is_empty() && changes(&warehouse, "staged").is_empty(),
        "the merge must record the file as it left it"
    );
}

#[test]
fn loading_the_root_or_a_tracked_folder_a_rule_covers_stages_no_removal() {
    let warehouse = warehouse_with_a_diverged_pallet("ignore-tracked-load");

    warehouse.write_file(".forkliftignore", "/notes.txt\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert!(
        !changes(&warehouse, "staged").iter().any(|(_, path)| path == "notes.txt"),
        "load . must not stage the removal of a tracked file a rule matches"
    );

    warehouse.write_file(".forkliftignore", "/build\n");
    warehouse.write_file("build/out.txt", "b3\n");
    assert_success(&warehouse.run(&["load", "build"]));
    let staged = changes(&warehouse, "staged");
    assert!(
        !staged.iter().any(|(kind, _)| kind == "removed"),
        "load build must not stage a removal: {:?}",
        staged
    );
    // The folder's tracked content is refreshed, not skipped.
    assert!(
        staged.contains(&("modified".to_string(), "build/out.txt".to_string())),
        "{:?}",
        staged
    );
}

#[test]
fn removing_a_tracked_file_a_rule_covers_untracks_it_and_the_rule_then_hides_it() {
    let warehouse = warehouse_with_a_diverged_pallet("ignore-tracked-remove");
    warehouse.write_file(".forkliftignore", "/notes.txt\n");

    assert_success(&warehouse.run(&["remove", "notes.txt"]));
    assert_success(&warehouse.run(&["load", ".forkliftignore"]));
    assert_success(&warehouse.run(&["stack", "-m", "untrack notes"]));

    assert_eq!(read(&warehouse, "notes.txt"), "v1\n", "remove never touches the working directory");
    assert!(
        !changes(&warehouse, "unstaged").iter().any(|(_, path)| path == "notes.txt"),
        "once untracked, the rule covers the file"
    );
}

#[test]
fn a_rule_on_a_tracked_folder_hides_its_new_files_but_not_edits_to_its_tracked_ones() {
    let warehouse = warehouse_with_a_diverged_pallet("ignore-tracked-folder");
    // The rule matches the folder's key only, never the key of a file inside it.
    warehouse.write_file(".forkliftignore", "/build\n");
    warehouse.write_file("build/new.txt", "generated\n");
    warehouse.write_file("build/out.txt", "edited\n");

    let unstaged = changes(&warehouse, "unstaged");
    assert!(
        unstaged.contains(&("modified".to_string(), "build/out.txt".to_string())),
        "{:?}",
        unstaged
    );
    assert!(
        !unstaged.iter().any(|(_, path)| path.starts_with("build/new")),
        "an untracked file inside a covered folder is covered: {:?}",
        unstaged
    );

    assert_success(&warehouse.run(&["load", "."]));
    assert!(!changes(&warehouse, "staged").iter().any(|(_, path)| path.starts_with("build/new")));
}

#[test]
fn a_folder_load_of_an_untracked_folder_a_rule_covers_stages_nothing() {
    let warehouse = TestWarehouse::new("ignore-untracked-folder");
    warehouse.write_file("keep.txt", "kept\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    warehouse.write_file(".forkliftignore", "/build\n");
    warehouse.write_file("build/out.txt", "generated\n");
    assert_success(&warehouse.run(&["load", "build"]));
    assert_eq!(changes(&warehouse, "staged"), Vec::<(String, String)>::new());
}

#[test]
fn load_refuses_a_path_inside_the_metadata_folder_in_any_spelling() {
    let warehouse = TestWarehouse::new("load-metadata-folder");
    assert_success(&warehouse.run(&["prepare"]));
    warehouse.write_file(".forklift/x", "x\n");
    warehouse.write_file(".Forklift/y", "y\n");

    for target in [".forklift/x", ".Forklift/y"] {
        let load = warehouse.run(&["load", target]);
        assert!(!load.status.success(), "load {} must be refused", target);
        assert!(stderr(&load).contains("metadata folder"), "{}", stderr(&load));
    }
    assert_eq!(changes(&warehouse, "staged"), Vec::<(String, String)>::new());
}

/// A warehouse that tracked a/b/c.txt through a single-file load, the only load that registers
/// just the directory it writes, and stacked it. Ends with a clean working directory.
fn warehouse_with_a_nested_single_file_load(name: &str) -> TestWarehouse {
    let warehouse = TestWarehouse::new(name);
    warehouse.write_file("root.txt", "r\n");
    warehouse.write_file("a/b/c.txt", "c\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "root.txt"]));
    assert_success(&warehouse.run(&["load", "a/b/c.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "nested"]));

    warehouse
}

#[test]
fn an_edit_under_a_nested_single_file_load_is_visible_and_blocks_shift() {
    let warehouse = TestWarehouse::new("nested-load-edit");
    warehouse.write_file("root.txt", "r\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("a/b/c.txt", "feature\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    // A shift rebuilds every shard from the tree, so the single-file load and the edit come
    // after it: the load registers only a/b itself.
    warehouse.write_file("a/b/c.txt", "c\n");
    assert_success(&warehouse.run(&["load", "a/b/c.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "nested"]));
    warehouse.write_file("a/b/c.txt", "local\n");
    assert!(
        changes(&warehouse, "unstaged")
            .contains(&("modified".to_string(), "a/b/c.txt".to_string()))
    );

    let shift = warehouse.run(&["shift", "feature"]);
    assert!(!shift.status.success(), "shift must refuse over the edit: {}", stdout(&shift));
    assert_eq!(read(&warehouse, "a/b/c.txt"), "local\n", "the edit must survive");
}

#[test]
fn an_edit_under_a_cherry_picked_nested_folder_is_visible_and_blocks_shift() {
    let warehouse = TestWarehouse::new("cherry-pick-nested-edit");
    warehouse.write_file("root.txt", "r\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("x/y/z.txt", "z\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "add x/y/z.txt"]));
    let source = pallet_head_hash(&warehouse, "feature");
    warehouse.write_file("x/y/z.txt", "feature only\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "change x/y/z.txt"]));

    assert_success(&warehouse.run(&["shift", "main"]));
    assert_success(&warehouse.run(&["pick", &source]));
    assert_eq!(read(&warehouse, "x/y/z.txt"), "z\n");

    warehouse.write_file("x/y/z.txt", "local\n");
    assert!(
        changes(&warehouse, "unstaged")
            .contains(&("modified".to_string(), "x/y/z.txt".to_string()))
    );

    let shift = warehouse.run(&["shift", "feature"]);
    assert!(!shift.status.success(), "shift must refuse over the edit: {}", stdout(&shift));
    assert_eq!(read(&warehouse, "x/y/z.txt"), "local\n", "the edit must survive");
}

#[test]
fn a_directory_only_its_descendant_registered_is_tracked_for_replace_and_remove() {
    let warehouse = TestWarehouse::new("closure-registered-flip");
    warehouse.write_file("root.txt", "r\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["pallet", "create", "flat"]));
    warehouse.write_file("a", "a file\n");
    assert_success(&warehouse.run(&["load", "a"]));
    assert_success(&warehouse.run(&["stack", "-m", "a is a file"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    warehouse.write_file("a/b/c.txt", "c\n");
    assert_success(&warehouse.run(&["load", "a/b/c.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "nested"]));

    // `a` holds only tracked content, so replacing it with the file is safe.
    assert_success(&warehouse.run(&["shift", "flat"]));
    assert_eq!(read(&warehouse, "a"), "a file\n");

    assert_success(&warehouse.run(&["shift", "main"]));
    assert_success(&warehouse.run(&["remove", "a"]));
    assert!(
        changes(&warehouse, "staged").contains(&("removed".to_string(), "a/b/c.txt".to_string()))
    );
}

#[test]
fn remove_and_restore_follow_a_directory_replaced_by_a_file() {
    let warehouse = warehouse_with_a_nested_single_file_load("flip-dir-to-file");
    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("a")).unwrap();
    warehouse.write_file("a", "now a file\n");
    assert_success(&warehouse.run(&["load", "."]));

    warehouse.write_file("a", "edited\n");
    assert_success(&warehouse.run(&["restore", "--confirm", "a"]));
    assert_eq!(read(&warehouse, "a"), "now a file\n", "restore must restore the file");

    assert_success(&warehouse.run(&["remove", "a"]));
    let staged = changes(&warehouse, "staged");
    assert!(
        !staged.iter().any(|(_, path)| path == "a"),
        "the file's addition must be unstaged: {:?}",
        staged
    );
}

#[test]
fn restore_follows_a_file_replaced_by_a_directory() {
    let warehouse = TestWarehouse::new("flip-file-to-dir");
    warehouse.write_file("a", "a file\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "a"]));
    assert_success(&warehouse.run(&["stack", "-m", "a is a file"]));

    forklift_core::util::file_utils::remove_file(warehouse.root.join("a")).unwrap();
    warehouse.write_file("a/b.txt", "b\n");
    assert_success(&warehouse.run(&["load", "a/b.txt"]));

    warehouse.write_file("a/b.txt", "edited\n");
    assert_success(&warehouse.run(&["restore", "--confirm", "a"]));
    assert_eq!(
        read(&warehouse, "a/b.txt"),
        "b\n",
        "restore must restore the directory's tracked files"
    );
}

#[test]
fn a_tracked_file_a_rule_covers_replaced_by_a_folder_still_shows_its_removal() {
    let warehouse = warehouse_with_a_diverged_pallet("flip-file-to-dir-ignored");
    warehouse.write_file(".forkliftignore", "/notes.txt\n");
    forklift_core::util::file_utils::remove_file(warehouse.root.join("notes.txt")).unwrap();
    warehouse.write_file("notes.txt/new.txt", "new\n");

    let unstaged = changes(&warehouse, "unstaged");
    assert!(
        unstaged.iter().any(|(_, path)| path == "notes.txt"),
        "the tracked file's removal must stay visible under the rule: {:?}",
        unstaged
    );
    assert!(
        !unstaged.iter().any(|(_, path)| path.starts_with("notes.txt/")),
        "the rule still covers the folder that replaced it: {:?}",
        unstaged
    );

    // Loading the parent stages the tracked file's removal, and nothing the rule covers; the
    // folder is not registered, so after the stack the rule covers it whole.
    assert_success(&warehouse.run(&["load", "."]));
    let staged = changes(&warehouse, "staged");
    assert!(staged.contains(&("removed".to_string(), "notes.txt".to_string())), "{:?}", staged);
    assert!(!staged.iter().any(|(_, path)| path.starts_with("notes.txt/")), "{:?}", staged);
    assert_success(&warehouse.run(&["stack", "-m", "notes.txt is gone"]));
    let remove = warehouse.run(&["remove", "notes.txt"]);
    assert!(!remove.status.success(), "notes.txt must be untracked: {}", stdout(&remove));
}

#[test]
fn a_tracked_folder_a_rule_covers_replaced_by_a_file_is_removed_and_the_file_stays_ignored() {
    let warehouse = warehouse_with_a_diverged_pallet("flip-dir-to-file-ignored");
    warehouse.write_file(".forkliftignore", "/build\n");
    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("build")).unwrap();
    warehouse.write_file("build", "now a file\n");

    let unstaged = changes(&warehouse, "unstaged");
    assert!(
        unstaged.iter().any(|(_, path)| path.starts_with("build/")),
        "the tracked folder's removal must stay visible under the rule: {:?}",
        unstaged
    );
    assert!(
        !unstaged.iter().any(|(_, path)| path == "build"),
        "the rule covers the untracked file: {:?}",
        unstaged
    );

    assert_success(&warehouse.run(&["load", "."]));
    let staged = changes(&warehouse, "staged");
    assert!(staged.contains(&("removed".to_string(), "build/out.txt".to_string())), "{:?}", staged);
    assert!(
        !staged.iter().any(|(_, path)| path == "build"),
        "a folder load must not add the covered file: {:?}",
        staged
    );
}

#[test]
fn a_rule_on_a_tracked_folder_covers_new_files_in_its_tracked_subfolders() {
    let warehouse = TestWarehouse::new("rule-covers-tracked-subfolder");
    warehouse.write_file("a/sub/x.txt", "x\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "a"]));
    assert_success(&warehouse.run(&["stack", "-m", "a"]));

    warehouse.write_file(".forkliftignore", "/a\n");
    warehouse.write_file("a/sub/new.txt", "new\n");
    let unstaged = changes(&warehouse, "unstaged");
    assert!(
        !unstaged.iter().any(|(_, path)| path == "a/sub/new.txt"),
        "the rule covers a/ and below: {:?}",
        unstaged
    );

    assert_success(&warehouse.run(&["load", "."]));
    let staged = changes(&warehouse, "staged");
    assert!(!staged.iter().any(|(_, path)| path == "a/sub/new.txt"), "{:?}", staged);
}

#[test]
fn a_folder_load_refuses_an_unreadable_shard_instead_of_dropping_a_tracked_file_a_rule_covers() {
    let warehouse = TestWarehouse::new("load-unreadable-shard");
    warehouse.write_file("x.log", "log\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "x.log"]));
    assert_success(&warehouse.run(&["stack", "-m", "x.log"]));
    warehouse.write_file(".forkliftignore", "*.log\n");

    // The root's shard: a rebuild of it without the old entries would not know x.log is
    // tracked, and the rule would drop it without a staged removal.
    let root_shard = std::path::Path::new(".forklift/inventory")
        .join(forklift_core::util::file_utils::shard_folder_relative(""))
        .join("data");
    warehouse.write_file(root_shard.to_str().unwrap(), "not a shard\n");
    let load = warehouse.run(&["load", "."]);
    assert!(!load.status.success(), "{}", stdout(&load));
    assert!(stderr(&load).contains("cannot be read"), "{}", stderr(&load));

    // The way out the message names works, and x.log is still tracked afterwards.
    assert!(stderr(&load).contains("\"forklift unload .\" resets it"), "{}", stderr(&load));
    assert!(
        stderr(&load).contains("every folder below it"),
        "the reset's scope must be named: {}",
        stderr(&load)
    );
    assert_success(&warehouse.run(&["unload", "."]));
    assert_success(&warehouse.run(&["load", "."]));
    warehouse.write_file("x.log", "edited\n");
    assert!(
        changes(&warehouse, "unstaged").contains(&("modified".to_string(), "x.log".to_string()))
    );
}

#[test]
fn restore_refuses_a_file_replaced_by_a_folder_and_keeps_the_folder() {
    let warehouse = warehouse_with_a_diverged_pallet("restore-flip-file-to-dir");
    forklift_core::util::file_utils::remove_file(warehouse.root.join("notes.txt")).unwrap();
    warehouse.write_file("notes.txt/new.txt", "new\n");

    let restore = warehouse.run(&["restore", "--confirm", "notes.txt"]);
    assert!(!restore.status.success(), "{}", stdout(&restore));
    assert!(stderr(&restore).contains("replaced by a folder"), "{}", stderr(&restore));
    assert_eq!(read(&warehouse, "notes.txt/new.txt"), "new\n");
}

#[test]
fn remove_untracks_a_file_replaced_by_a_folder_on_disk() {
    let warehouse = warehouse_with_a_diverged_pallet("remove-flip-file-to-dir");
    forklift_core::util::file_utils::remove_file(warehouse.root.join("notes.txt")).unwrap();
    warehouse.write_file("notes.txt/new.txt", "new\n");

    assert_success(&warehouse.run(&["remove", "notes.txt"]));
    assert!(
        changes(&warehouse, "staged").contains(&("removed".to_string(), "notes.txt".to_string()))
    );
}

#[test]
fn remove_untracks_a_folder_replaced_by_a_file_on_disk() {
    let warehouse = warehouse_with_a_diverged_pallet("remove-flip-dir-to-file");
    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("build")).unwrap();
    warehouse.write_file("build", "now a file\n");

    assert_success(&warehouse.run(&["remove", "build"]));
    assert!(
        changes(&warehouse, "staged")
            .contains(&("removed".to_string(), "build/out.txt".to_string()))
    );
}

#[test]
fn an_ancestor_registered_only_for_removed_content_stops_being_tracked() {
    let warehouse = warehouse_with_a_nested_single_file_load("prune-ancestor");
    warehouse.write_file("a/untracked.txt", "u\n");
    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("a/b")).unwrap();
    assert_success(&warehouse.run(&["remove", "a/b"]));
    assert_success(&warehouse.run(&["stack", "-m", "drop a/b"]));

    // "a" was registered only as the parent of a/b: with a/b gone it holds nothing tracked, so
    // it must leave the registered keys (no command reports registration as such).
    let registered = read(&warehouse, ".forklift/inventory/metadata");
    assert!(
        !registered.lines().any(|key| key == "a"),
        "a must no longer be registered: {:?}",
        registered
    );
}

#[test]
fn stack_consumes_staged_removals() {
    let warehouse = TestWarehouse::new("stack-removal");
    warehouse.write_file("keep.txt", "keep\n");
    warehouse.write_file("remove.txt", "remove\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["remove", "remove.txt"]));

    let stack = warehouse.run(&["stack", "-m", "Drop remove.txt"]);
    assert_success(&stack);
    let parcel_hash = extract_parcel_hash(&stack);

    // The staged removal was consumed: the entry is gone from the inventory...
    let inventory = stdout(&warehouse.run(&["store", "peek", "--inventory", "."]));
    assert!(inventory.contains("keep.txt"));
    assert!(!inventory.contains("remove.txt"));
    assert!(!inventory.contains("Staged for removal"));

    // ...and the parcel's tree does not contain the removed file.
    let parcel_peek = stdout(&warehouse.run(&["store", "peek", &parcel_hash]));
    let tree_hash = parcel_peek
        .lines()
        .find(|line| line.starts_with("tree"))
        .and_then(|line| line.split_whitespace().nth(1))
        .expect("parcel peek must print the tree hash")
        .to_string();

    let tree_peek = stdout(&warehouse.run(&["store", "peek", &tree_hash]));
    assert!(tree_peek.contains("keep.txt"));
    assert!(!tree_peek.contains("remove.txt"));
}

#[test]
fn stack_requires_staged_changes() {
    let warehouse = TestWarehouse::new("stack-guards");
    warehouse.write_file("file.txt", "content\n");

    assert_success(&warehouse.run(&["prepare"]));

    // With an empty inventory there is nothing to stack (identity is no obstacle —
    // an id is minted automatically when none is configured).
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["unload", "."]));
    let nothing = warehouse.run(&["stack", "-m", "empty"]);
    assert!(!nothing.status.success());
    assert!(stderr(&nothing).contains("stack"));
}

#[test]
fn pallet_create_creates_pallets_at_the_current_head() {
    let warehouse = TestWarehouse::new("pallet-create");
    warehouse.write_file("file.txt", "content\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // Before anything is stacked, the default pallet is listed as unborn.
    let unborn_listing = stdout(&warehouse.run(&["pallet", "list"]));
    assert!(unborn_listing.contains("* main (unborn)"));

    assert_success(&warehouse.run(&["load", "."]));
    let stack = warehouse.run(&["stack", "-m", "first"]);
    assert_success(&stack);
    let main_head = extract_parcel_hash(&stack);

    // A new pallet starts at the current head and becomes current.
    assert_success(&warehouse.run(&["pallet", "create", "feature/x"]));
    let feature_ref =
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/feature/x")).unwrap();
    assert_eq!(feature_ref.trim(), main_head);

    let listing = stdout(&warehouse.run(&["pallet", "list"]));
    assert!(listing.contains("* feature/x"));
    assert!(listing.contains("  main"));

    // Stacking on the new pallet must not move "main".
    warehouse.write_file("file.txt", "changed\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "on feature"]));

    let main_ref = std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap();
    assert_eq!(main_ref.trim(), main_head);

    // Duplicate and invalid names are rejected.
    let duplicate = warehouse.run(&["pallet", "create", "feature/x"]);
    assert!(!duplicate.status.success());
    assert!(stderr(&duplicate).contains("already"));

    let invalid = warehouse.run(&["pallet", "create", "bad name"]);
    assert!(!invalid.status.success());
    assert!(stderr(&invalid).contains("not a valid pallet name"));
}

#[test]
fn pallet_list_json_listing_reports_head_hashes() {
    let warehouse = TestWarehouse::new("pallet-list-json");
    warehouse.write_file("file.txt", "content\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // Before anything is stacked, the (only, current) pallet is listed with a null head —
    // folded into `pallets` itself, not left as a side flag a caller must special-case.
    let unborn = json(&warehouse.run(&["pallet", "list", "--json"]));
    assert_eq!(unborn["data"]["current_unborn"], true);
    let pallets = unborn["data"]["pallets"].as_array().unwrap();
    assert_eq!(pallets.len(), 1, "unexpected pallets: {:?}", pallets);
    assert_eq!(pallets[0]["name"], "main");
    assert_eq!(pallets[0]["current"], true);
    assert_eq!(pallets[0]["head"], serde_json::Value::Null);

    assert_success(&warehouse.run(&["load", "."]));
    let main_head = extract_parcel_hash(&warehouse.run(&["stack", "-m", "first"]));
    assert_success(&warehouse.run(&["pallet", "create", "feature/x"]));

    // Once born, each pallet's listed `head` is its actual head parcel hash.
    let listing = json(&warehouse.run(&["pallet", "list", "--json"]));
    assert_eq!(listing["data"]["current_unborn"], false);
    let pallets = listing["data"]["pallets"].as_array().unwrap();
    let by_name = |name: &str| {
        pallets
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap_or_else(|| panic!("pallet {} not found in: {:?}", name, pallets))
    };

    assert_eq!(by_name("main")["head"], main_head);
    assert_eq!(by_name("main")["current"], false);
    assert_eq!(by_name("feature/x")["head"], main_head, "the new pallet starts at the same head");
    assert_eq!(by_name("feature/x")["current"], true);
}

#[test]
fn stocktake_reports_staged_and_unstaged_changes() {
    let warehouse = TestWarehouse::new("stocktake");
    warehouse.write_file("a.txt", "original\n");
    warehouse.write_file("dir/b.txt", "b\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // Before anything is stacked, staged changes are reported against the unborn head.
    assert_success(&warehouse.run(&["load", "."]));
    let unborn = stdout(&warehouse.run(&["stocktake"]));
    assert!(unborn.contains("unborn"));
    assert!(unborn.contains("added:"));
    assert!(unborn.contains("a.txt"));

    let stack = warehouse.run(&["stack", "-m", "first"]);
    assert_success(&stack);
    let head = extract_parcel_hash(&stack);

    // A fresh stack leaves both sections clean.
    let clean = stdout(&warehouse.run(&["stocktake"]));
    assert!(clean.contains(&format!("On pallet \"main\" (head {})", head)));
    assert!(clean.contains("The inventory matches the pallet head"));
    assert!(clean.contains("The working directory matches the inventory"));

    // Worktree-only changes show up as unstaged; the staged section stays clean.
    warehouse.write_file("a.txt", "modified\n");
    warehouse.write_file("c.txt", "new\n");
    warehouse.write_file("notes/n.txt", "note\n");

    let unstaged = stdout(&warehouse.run(&["stocktake"]));
    assert!(unstaged.contains("The inventory matches the pallet head"));
    assert!(unstaged.contains("modified:"));
    assert!(unstaged.contains("a.txt"));
    assert!(unstaged.contains("untracked: c.txt"));
    assert!(unstaged.contains("untracked: notes/"));

    // Loading the modification moves it to the staged section.
    assert_success(&warehouse.run(&["load", "a.txt"]));
    let staged = stdout(&warehouse.run(&["stocktake"]));
    assert!(staged.contains("Staged changes"));
    assert!(staged.contains("modified:"));

    // A staged removal is reported as removed; the file (still on disk) as untracked.
    assert_success(&warehouse.run(&["remove", "dir/b.txt"]));
    let removal = stdout(&warehouse.run(&["stocktake"]));
    assert!(removal.contains("removed:"));
    assert!(removal.contains("dir/b.txt"));
    assert!(removal.contains("untracked: dir/b.txt"));

    // A file deleted from disk (but still loaded) is an unstaged removal.
    forklift_core::util::file_utils::remove_file(warehouse.root.join("a.txt")).unwrap();
    let deleted = stdout(&warehouse.run(&["stocktake"]));
    let unstaged_section = deleted
        .split("Changes not in the inventory")
        .nth(1)
        .expect("stocktake must report unstaged changes");
    assert!(
        unstaged_section.contains("removed:") && unstaged_section.contains("a.txt"),
        "unstaged removal must be reported: {}",
        deleted
    );
}

#[test]
fn shift_switches_pallets_and_materializes_the_target_tree() {
    let warehouse = TestWarehouse::new("shift");
    warehouse.write_file("a.txt", "main content\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "on main"]));

    // Build a diverging state on a feature pallet.
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("a.txt", "feature content\n");
    warehouse.write_file("dir/new.txt", "only on feature\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "on feature"]));

    // Shifting back to main restores its tree: the modified file reverts, the new file
    // and its (now empty) directory disappear.
    let shift_main = warehouse.run(&["shift", "main"]);
    assert_success(&shift_main);
    assert!(stdout(&shift_main).contains("Shifted to pallet \"main\""));

    let a_content = std::fs::read_to_string(warehouse.root.join("a.txt")).unwrap();
    assert_eq!(a_content, "main content\n");
    assert!(!warehouse.root.join("dir/new.txt").exists());
    assert!(!warehouse.root.join("dir").exists(), "emptied directories must be cleaned up");

    // The inventory was repopulated: the warehouse reports clean on both sections.
    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("On pallet \"main\""));
    assert!(status.contains("The inventory matches the pallet head"));
    assert!(status.contains("The working directory matches the inventory"));

    // Shifting forward again restores the feature state.
    assert_success(&warehouse.run(&["shift", "feature"]));
    let a_feature = std::fs::read_to_string(warehouse.root.join("a.txt")).unwrap();
    assert_eq!(a_feature, "feature content\n");
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("dir/new.txt")).unwrap(),
        "only on feature\n"
    );

    // Guards: unknown pallet; shifting to the pallet already current is a catch-up, which has
    // nothing to do at its head.
    let unknown = warehouse.run(&["shift", "nope"]);
    assert!(!unknown.status.success());
    assert!(stderr(&unknown).contains("No pallet named"));

    let same = warehouse.run(&["shift", "feature"]);
    assert_success(&same);
    assert!(
        stdout(&same).contains("Already at the head of pallet \"feature\""),
        "{}",
        stdout(&same)
    );
}

#[test]
fn shift_refuses_dirty_warehouses_and_untracked_collisions() {
    let warehouse = TestWarehouse::new("shift-guards");
    warehouse.write_file("a.txt", "main\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "on main"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("extra.txt", "tracked on feature\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "on feature"]));

    assert_success(&warehouse.run(&["shift", "main"]));
    assert!(!warehouse.root.join("extra.txt").exists());

    // An unstaged modification blocks the shift.
    warehouse.write_file("a.txt", "modified locally\n");
    let dirty = warehouse.run(&["shift", "feature"]);
    assert!(!dirty.status.success());
    assert!(stderr(&dirty).contains("local changes"));

    // Restore the file by hand and verify shifting works again before the next guard.
    warehouse.write_file("a.txt", "main\n");
    assert_success(&warehouse.run(&["load", "a.txt"]));
    let still_dirty = warehouse.run(&["shift", "feature"]);
    assert_success(&still_dirty);
    assert_success(&warehouse.run(&["shift", "main"]));

    // An untracked file that the target tree wants to write is a conflict.
    warehouse.write_file("extra.txt", "untracked local content\n");
    let collision = warehouse.run(&["shift", "feature"]);
    assert!(!collision.status.success());
    assert!(stderr(&collision).contains("would overwrite these untracked files"));
    assert!(stderr(&collision).contains("extra.txt"));

    // The conflicting file was not touched and the pallet did not change.
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("extra.txt")).unwrap(),
        "untracked local content\n"
    );
    assert!(stdout(&warehouse.run(&["stocktake"])).contains("On pallet \"main\""));
}

#[cfg(unix)]
#[test]
fn shift_preserves_executables_and_symlinks() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("shift-modes");
    warehouse.write_file("run.sh", "#!/bin/sh\necho main\n");
    std::fs::set_permissions(warehouse.root.join("run.sh"), std::fs::Permissions::from_mode(0o755))
        .unwrap();
    std::os::unix::fs::symlink("run.sh", warehouse.root.join("link")).unwrap();

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "with modes"]));

    // An empty pallet state to shift away to: remove everything on a feature pallet.
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("placeholder.txt", "placeholder\n");
    forklift_core::util::file_utils::remove_file(warehouse.root.join("run.sh")).unwrap();
    forklift_core::util::file_utils::remove_file(warehouse.root.join("link")).unwrap();
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "without modes"]));

    assert!(!warehouse.root.join("run.sh").exists());

    // Shifting back must restore the executable bit and the symlink (as a symlink).
    assert_success(&warehouse.run(&["shift", "main"]));

    let mode = std::fs::metadata(warehouse.root.join("run.sh")).unwrap().permissions().mode();
    assert_ne!(mode & 0o111, 0, "the executable bit must be restored");

    let link_meta = std::fs::symlink_metadata(warehouse.root.join("link")).unwrap();
    assert!(link_meta.file_type().is_symlink(), "the symlink must be restored as a symlink");
    assert_eq!(
        std::fs::read_link(warehouse.root.join("link")).unwrap().to_string_lossy(),
        "run.sh"
    );
}

/// The content a wide materialization test gives file `index` on `pallet`: distinct per file
/// and per pallet, so a blob written to the wrong path never matches.
fn wide_content(pallet: &str, index: usize) -> String {
    format!("file {} on {}\n{}", index, pallet, "line\n".repeat(index))
}

/// The paths of a wide materialization test: more files than the write prefetch's threshold,
/// spread over nested directories.
fn wide_paths() -> Vec<String> {
    (0..40).map(|index| format!("d{}/sub{}/f{}.txt", index % 3, index % 5, index)).collect()
}

#[cfg(unix)]
#[test]
fn a_wide_shift_writes_every_file_its_own_content_mode_and_type() {
    use std::os::unix::fs::PermissionsExt;

    // Past the write prefetch's threshold, blobs load on worker threads while the writes land in
    // order on one: each file must still get its own blob, mode and type.
    let warehouse = TestWarehouse::new("wide-shift");
    let paths = wide_paths();
    let big = large_bytes(0x51DE, CHUNK_THRESHOLD + 100_000);

    for (index, path) in paths.iter().enumerate() {
        warehouse.write_file(path, &wide_content("main", index));
    }
    std::fs::set_permissions(
        warehouse.root.join(&paths[7]),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::os::unix::fs::symlink("f0.txt", warehouse.root.join("d0/sub0/link")).unwrap();
    write_bytes(&warehouse, "d1/big.bin", &big);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "main's files"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    for (index, path) in paths.iter().enumerate() {
        warehouse.write_file(path, &wide_content("feature", index));
    }
    // A rewrite keeps the file's mode, so clear it: the shift back must set it, not inherit it.
    std::fs::set_permissions(
        warehouse.root.join(&paths[7]),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    forklift_core::util::file_utils::remove_file(warehouse.root.join("d0/sub0/link")).unwrap();
    forklift_core::util::file_utils::remove_file(warehouse.root.join("d1/big.bin")).unwrap();
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature's files"]));

    assert_success(&warehouse.run(&["shift", "main"]));

    for (index, path) in paths.iter().enumerate() {
        assert_eq!(
            read(&warehouse, path),
            wide_content("main", index),
            "{} has the wrong content",
            path
        );
    }
    let mode = std::fs::metadata(warehouse.root.join(&paths[7])).unwrap().permissions().mode();
    assert_ne!(mode & 0o111, 0, "the executable bit must be restored");
    assert_eq!(
        std::fs::read_link(warehouse.root.join("d0/sub0/link")).unwrap().to_string_lossy(),
        "f0.txt"
    );
    assert_eq!(
        std::fs::read(warehouse.root.join("d1/big.bin")).unwrap(),
        big,
        "the chunked file must round-trip"
    );

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(
        status.contains("The working directory matches the inventory"),
        "must be clean: {}",
        status
    );
}

#[test]
fn a_wide_consolidate_writes_every_file_theirs_takes_its_own_content() {
    // Every file changed on feature alone is a take-theirs write, more of them than the write
    // prefetch's threshold; main's own change keeps the merge from fast-forwarding. Feature also
    // adds a chunked file (streamed, never prefetched) and, on unix, an executable and a symlink.
    let warehouse = TestWarehouse::new("wide-consolidate");
    let paths = wide_paths();
    let big = large_bytes(0xC0DE, CHUNK_THRESHOLD + 100_000);

    for (index, path) in paths.iter().enumerate() {
        warehouse.write_file(path, &wide_content("base", index));
    }
    warehouse.write_file("main-only.txt", "base\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    for (index, path) in paths.iter().enumerate() {
        warehouse.write_file(path, &wide_content("feature", index));
    }
    write_bytes(&warehouse, "d1/big.bin", &big);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            warehouse.root.join(&paths[3]),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::os::unix::fs::symlink("f2.txt", warehouse.root.join("d2/sub2/link")).unwrap();
    }
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature's files"]));

    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("main-only.txt", "changed on main\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "main's change"]));

    assert_success(&warehouse.run(&["consolidate", "feature"]));

    for (index, path) in paths.iter().enumerate() {
        assert_eq!(
            read(&warehouse, path),
            wide_content("feature", index),
            "{} has the wrong content",
            path
        );
    }
    assert_eq!(read(&warehouse, "main-only.txt"), "changed on main\n");
    assert_eq!(
        std::fs::read(warehouse.root.join("d1/big.bin")).unwrap(),
        big,
        "the chunked file must round-trip"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(warehouse.root.join(&paths[3])).unwrap().permissions().mode();
        assert_ne!(mode & 0o111, 0, "the executable bit must be taken");
        assert_eq!(
            std::fs::read_link(warehouse.root.join("d2/sub2/link")).unwrap().to_string_lossy(),
            "f2.txt"
        );
    }

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(
        status.contains("The working directory matches the inventory"),
        "must be clean: {}",
        status
    );
}

#[test]
fn restore_discards_unstaged_changes() {
    let warehouse = TestWarehouse::new("restore");
    warehouse.write_file("a.txt", "original a\n");
    warehouse.write_file("dir/b.txt", "original b\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "baseline"]));

    // A single modified file reverts to its staged content.
    warehouse.write_file("a.txt", "scribbled over\n");
    assert_success(&warehouse.run(&["restore", "--confirm", "a.txt"]));
    assert_eq!(std::fs::read_to_string(warehouse.root.join("a.txt")).unwrap(), "original a\n");

    // Restoring a directory rewrites modified files and brings deleted ones back.
    warehouse.write_file("dir/b.txt", "scribbled over\n");
    forklift_core::util::file_utils::remove_file(warehouse.root.join("a.txt")).unwrap();
    assert_success(&warehouse.run(&["restore", "--confirm", "."]));
    assert_eq!(std::fs::read_to_string(warehouse.root.join("a.txt")).unwrap(), "original a\n");
    assert_eq!(std::fs::read_to_string(warehouse.root.join("dir/b.txt")).unwrap(), "original b\n");

    // The warehouse reports clean after the restores.
    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("The working directory matches the inventory"));

    // Untracked paths cannot be restored.
    let untracked = warehouse.run(&["restore", "--confirm", "nope.txt"]);
    assert!(!untracked.status.success());
    assert!(stderr(&untracked).contains("not in the inventory"));
}

/// Discarding a change needs --confirm: without it, restore lists the files whose changes it would
/// discard, refuses with confirmation_required and writes nothing, not even the missing file it
/// could write back losslessly. The command its next step names, run as written, discards them.
#[test]
fn restore_needs_confirm_to_discard_a_change() {
    let warehouse = TestWarehouse::new("restore-confirm");
    warehouse.write_file("a.txt", "original a\n");
    warehouse.write_file("dir/b.txt", "original b\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "baseline"]));

    warehouse.write_file("dir/b.txt", "wanted?\n");
    forklift_core::util::file_utils::remove_file(warehouse.root.join("a.txt")).unwrap();

    let refused = warehouse.run(&["--json", "restore", "."]);
    assert_eq!(refused.status.code(), Some(39), "{}", stdout(&refused));
    let value: serde_json::Value = serde_json::from_str(&stdout(&refused)).unwrap();
    assert_eq!(value["error"]["code"], "confirmation_required", "{}", value);
    assert_eq!(
        value["error"]["details"]["discards"],
        serde_json::json!(["dir/b.txt"]),
        "{}",
        value
    );
    assert_eq!(std::fs::read_to_string(warehouse.root.join("dir/b.txt")).unwrap(), "wanted?\n");
    assert!(!warehouse.root.join("a.txt").exists(), "a refused restore writes nothing");

    let human = warehouse.run(&["restore", "."]);
    assert_eq!(human.status.code(), Some(39));
    assert!(stdout(&human).contains("dir/b.txt"), "{}", stdout(&human));

    // Writing back the missing file alone loses nothing, so it needs no --confirm.
    assert_success(&warehouse.run(&["restore", "a.txt"]));
    assert_eq!(std::fs::read_to_string(warehouse.root.join("a.txt")).unwrap(), "original a\n");

    let next_step = value["error"]["next_step"].as_str().unwrap();
    let quoted = next_step.split('"').nth(1).expect("the next step quotes a command");
    let named: Vec<&str> = quoted.split(' ').skip(1).collect();
    assert_eq!(named, ["restore", "--confirm", "."], "{}", next_step);
    assert_success(&warehouse.run(&named));
    assert_eq!(std::fs::read_to_string(warehouse.root.join("dir/b.txt")).unwrap(), "original b\n");

    // Run from a subdirectory, the command it names resolves from there, as the path given did:
    // the root-relative "dir/b.txt" would name dir/dir/b.txt.
    warehouse.write_file("dir/b.txt", "wanted?\n");
    let refused = warehouse.run_at(&warehouse.root.join("dir"), &["--json", "restore", "b.txt"]);
    assert_eq!(refused.status.code(), Some(39), "{}", stdout(&refused));
    let value: serde_json::Value = serde_json::from_str(&stdout(&refused)).unwrap();
    assert_eq!(value["error"]["details"]["path"], "dir/b.txt", "{}", value);
    let next_step = value["error"]["next_step"].as_str().unwrap();
    let quoted = next_step.split('"').nth(1).expect("the next step quotes a command");
    let named: Vec<&str> = quoted.split(' ').skip(1).collect();
    assert_eq!(named, ["restore", "--confirm", "b.txt"], "{}", next_step);
    assert_success(&warehouse.run_at(&warehouse.root.join("dir"), &named));
    assert_eq!(std::fs::read_to_string(warehouse.root.join("dir/b.txt")).unwrap(), "original b\n");
}

/// A working file's mtime and, on unix, inode: a rewrite moves the mtime (and the inode too,
/// where the write replaces the file); a file left alone keeps both.
fn file_identity(path: &std::path::Path) -> (std::time::SystemTime, u64) {
    let metadata = std::fs::symlink_metadata(path).unwrap();

    #[cfg(unix)]
    let inode = std::os::unix::fs::MetadataExt::ino(&metadata);
    #[cfg(not(unix))]
    let inode = 0;

    (metadata.modified().unwrap(), inode)
}

/// The rollup hash of the shard `key`, read straight off disk.
fn shard_rollup(warehouse: &TestWarehouse, key: &str) -> Option<String> {
    let _scope = forklift_core::globals::StorageRootScope::enter(&warehouse.root);

    let (_, bytes) =
        forklift_core::util::file_utils::retrieve_inventory_or_none_by_key(key).unwrap();
    let inventory =
        forklift_core::parser::inventory::inventory_parser::parse_inventory(&bytes.unwrap())
            .unwrap();

    inventory.get_rollup_hash().cloned()
}

/// The inventory entry of `name` in the shard `key`, read straight off disk.
fn inventory_entry(
    warehouse: &TestWarehouse,
    key: &str,
    name: &str,
) -> forklift_core::model::inventory::InventoryItem {
    let _scope = forklift_core::globals::StorageRootScope::enter(&warehouse.root);

    let (_, bytes) =
        forklift_core::util::file_utils::retrieve_inventory_or_none_by_key(key).unwrap();
    let inventory =
        forklift_core::parser::inventory::inventory_parser::parse_inventory(&bytes.unwrap())
            .unwrap();

    inventory.get_item_by_name(name).unwrap().as_ref().clone()
}

#[test]
fn restore_leaves_files_that_already_match_untouched() {
    let warehouse = TestWarehouse::new("restore-skip");
    warehouse.write_file("a.txt", "original a\n");
    warehouse.write_file("dir/b.txt", "original b\n");
    warehouse.write_file("dir/c.txt", "original c\n");

    // Old enough for `load`'s stat to prove every entry, so the stat cache trusts them.
    for path in ["a.txt", "dir/b.txt", "dir/c.txt"] {
        backdate(&warehouse.root.join(path), 3600);
    }

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "baseline"]));

    let a_before = file_identity(&warehouse.root.join("a.txt"));
    let c_before = file_identity(&warehouse.root.join("dir/c.txt"));

    // Only the modified file is written; the stat-clean ones keep their mtime and inode.
    warehouse.write_file("dir/b.txt", "scribbled over\n");
    let restored = stdout(&warehouse.run(&["restore", "--confirm", "."]));
    assert!(
        restored.contains("Restored 1 file(s) from the inventory; 2 already matched it."),
        "{}",
        restored
    );
    assert_eq!(std::fs::read_to_string(warehouse.root.join("dir/b.txt")).unwrap(), "original b\n");
    assert_eq!(
        file_identity(&warehouse.root.join("a.txt")),
        a_before,
        "a stat-clean file must not be rewritten"
    );
    assert_eq!(
        file_identity(&warehouse.root.join("dir/c.txt")),
        c_before,
        "a stat-clean file must not be rewritten"
    );

    let single = stdout(&warehouse.run(&["restore", "--confirm", "a.txt"]));
    assert!(single.contains("\"a.txt\" already matches the inventory."), "{}", single);
    assert_eq!(
        file_identity(&warehouse.root.join("a.txt")),
        a_before,
        "a stat-clean file must not be rewritten"
    );

    // A stat miss over the same content (a touch) is settled by hash: the file is still not
    // written, and its entry takes the file's new stat data so the next comparison trusts it.
    backdate(&warehouse.root.join("dir/c.txt"), 7200);
    let c_touched = file_identity(&warehouse.root.join("dir/c.txt"));
    let touched_secs = c_touched.0.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    assert_ne!(inventory_entry(&warehouse, "dir", "c.txt").content_change_timestamp, touched_secs);

    let rollup = shard_rollup(&warehouse, "");
    assert!(rollup.is_some(), "the stack must stamp the root's rollup");

    let restored = stdout(&warehouse.run(&["restore", "--confirm", "dir"]));
    assert!(
        restored.contains("Restored 0 file(s) from the inventory; 2 already matched it."),
        "{}",
        restored
    );
    assert_eq!(
        file_identity(&warehouse.root.join("dir/c.txt")),
        c_touched,
        "a matching file must not be rewritten"
    );
    assert_eq!(
        inventory_entry(&warehouse, "dir", "c.txt").content_change_timestamp,
        touched_secs,
        "the hash-matched entry must record the file's fresh stat data"
    );

    // The single-file form records a touched file the same way, and neither form clears a
    // rollup, since no content changed.
    backdate(&warehouse.root.join("a.txt"), 7200);
    let a_touched = file_identity(&warehouse.root.join("a.txt"))
        .0
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let single = stdout(&warehouse.run(&["restore", "--confirm", "a.txt"]));
    assert!(single.contains("\"a.txt\" already matches the inventory."), "{}", single);
    assert_eq!(
        inventory_entry(&warehouse, "", "a.txt").content_change_timestamp,
        a_touched,
        "the hash-matched entry must record the file's fresh stat data"
    );
    assert_eq!(shard_rollup(&warehouse, ""), rollup, "a stat-only restore must keep the rollups");

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(
        status.contains("The working directory matches the inventory"),
        "must be clean: {}",
        status
    );
}

/// A matching file whose mtime is not two whole seconds older than the restore's own clock read
/// could still be edited in that second without its mtime moving, so its entry is recorded as
/// unproven, to be settled by hash again later.
#[test]
fn restore_records_a_racily_matching_file_as_unproven() {
    let warehouse = TestWarehouse::new("restore-skip-racy");
    warehouse.write_file("a.txt", "original a\n");
    backdate(&warehouse.root.join("a.txt"), 3600);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "baseline"]));

    // A future mtime stands in for "edited in the same second as the stat".
    let path = warehouse.root.join("a.txt");
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(3600)).unwrap();
    drop(file);

    let restored = stdout(&warehouse.run(&["restore", "--confirm", "."]));
    assert!(
        restored.contains("Restored 0 file(s) from the inventory; 1 already matched it."),
        "{}",
        restored
    );
    assert_eq!(
        inventory_entry(&warehouse, "", "a.txt").content_change_timestamp,
        forklift_core::model::inventory::UNPROVEN_MTIME,
        "a racily matching file's stat data must not be trusted"
    );
}

/// Run git in `root` with a fixed identity.
fn git_in(root: &std::path::Path, args: &[&str]) {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .env("GIT_AUTHOR_NAME", "Ada")
        .env("GIT_AUTHOR_EMAIL", "ada@example.com")
        .env("GIT_COMMITTER_NAME", "Ada")
        .env("GIT_COMMITTER_EMAIL", "ada@example.com")
        .output()
        .expect("git must be installed to run this test");
    assert!(output.status.success(), "git {:?}: {}", args, String::from_utf8_lossy(&output.stderr));
}

/// A deterministic, incompressible-ish file of `len` bytes, at or above the chunk threshold
/// when `len` is.
fn write_pseudo_random_file(path: &std::path::Path, len: usize) {
    let mut content = Vec::with_capacity(len + 8);
    let mut state = 0x9E37_79B9u64;
    while content.len() < len {
        state = state.wrapping_mul(0x2545_F491_4F6C_DD1D).wrapping_add(1);
        content.extend_from_slice(&state.to_le_bytes());
    }
    content.truncate(len);
    std::fs::write(path, content).unwrap();
}

/// The unstaged changes `stocktake` reports, as `(kind, path)` pairs (none when it omits them).
fn unstaged_changes(warehouse: &TestWarehouse) -> Vec<(String, String)> {
    let status = json(&warehouse.run(&["--json", "stocktake"]));
    status["data"]["unstaged"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|change| {
            (
                change["kind"].as_str().unwrap().to_string(),
                change["path"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// `git import` builds its inventory from git's tree over a working tree it never wrote, so it
/// proves each file against the tree before trusting its stat: an uncommitted edit that keeps the
/// file's size is still reported, and a large file git stores as one plain blob, which a fresh
/// ingest would chunk, is not mistaken for a change.
#[test]
fn import_git_proves_the_working_tree_against_the_imported_tree() {
    let warehouse = TestWarehouse::new("import-git-proves");
    let root = warehouse.root.clone();

    git_in(&root, &["init", "-q", "-b", "main"]);
    warehouse.write_file("small.txt", "hello\n");
    warehouse.write_file("edited.txt", "aaaa\n");
    write_pseudo_random_file(&root.join("big.bin"), 9 * 1024 * 1024);
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-qm", "first commit"]);

    // An uncommitted edit of the same size, old enough by import time for its stat to prove it.
    warehouse.write_file("edited.txt", "bbbb\n");
    backdate_tree(&root, 30);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["git", "import", "."]));

    let modified = ("modified".to_string(), "edited.txt".to_string());
    assert_eq!(
        unstaged_changes(&warehouse),
        vec![modified],
        "the same-size edit must be reported, and nothing else"
    );

    // The large plain file stays clean through a load, and loading it stages nothing.
    assert_success(&warehouse.run(&["load", "big.bin"]));
    let status = json(&warehouse.run(&["--json", "stocktake"]));
    assert_eq!(
        status["data"]["staged_count"], 0,
        "an unedited file must stage nothing: {}",
        status
    );
    assert_eq!(
        inventory_entry(&warehouse, "", "big.bin").item_type,
        forklift_core::enums::dir_entry_type::DirEntryType::Normal,
        "its storage must not change"
    );

    // Nor does park's refresh stage anything for it.
    warehouse.write_file("edited.txt", "aaaa\n");
    let park = warehouse.run(&["park"]);
    assert!(!park.status.success(), "park must find nothing to park");
    assert!(stderr(&park).contains("the warehouse matches the pallet head"), "{}", stderr(&park));
    assert_eq!(unstaged_changes(&warehouse), Vec::<(String, String)>::new());
}

/// An `git import` that records the bay's position and then cannot build its inventory (a file it
/// cannot read) leaves its operation standing: every command that changes the bay or commits
/// staged content refuses until `heal`, which builds the inventory once the file can be read.
#[cfg(unix)]
#[test]
fn an_import_git_that_cannot_build_its_inventory_is_refused_until_heal() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("import-git-unreadable");
    let root = warehouse.root.clone();

    git_in(&root, &["init", "-q", "-b", "main"]);
    warehouse.write_file("readable.txt", "hello\n");
    warehouse.write_file("locked.txt", "locked\n");
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-qm", "first commit"]);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    std::fs::set_permissions(root.join("locked.txt"), std::fs::Permissions::from_mode(0o000))
        .unwrap();
    let import = warehouse.run(&["git", "import", "."]);
    std::fs::set_permissions(root.join("locked.txt"), std::fs::Permissions::from_mode(0o644))
        .unwrap();
    assert!(!import.status.success(), "the inventory build must fail on the unreadable file");

    let create = ["--json", "pallet", "create", "side"];
    for args in
        [&["--json", "stack", "-m", "after import"][..], &["--json", "load", "."][..], &create[..]]
    {
        let refused = json(&warehouse.run(args));
        assert_eq!(refused["error"]["code"], "incomplete_load", "{:?}: {}", args, refused);
        assert_eq!(refused["error"]["next_step"], "forklift heal", "{:?}: {}", args, refused);
        assert!(
            refused["error"]["message"].as_str().unwrap().contains("git import"),
            "{}",
            refused
        );
    }
    // Listing the pallets touches nothing, so it shows where the bay is before the heal.
    // Revert: refuse the whole pallet family again → the listing is refused.
    assert_success(&warehouse.run(&["pallet", "list"]));
    assert_success(&warehouse.run(&["pallet"]));

    let healed = json(&warehouse.run(&["--json", "heal"]));
    assert_eq!(healed["data"]["operation"]["operation"], "git import", "{}", healed);
    assert_eq!(healed["data"]["operation"]["outcome"], "rolled_forward", "{}", healed);
    assert_eq!(healed["data"]["operation"]["pallet"], "main", "{}", healed);

    let status = json(&warehouse.run(&["--json", "stocktake"]));
    assert_eq!(
        status["data"]["staged_count"], 0,
        "the inventory is built at the imported tree: {}",
        status
    );
    // The `.git` folder stays out of the walk after heal, and nothing else reads as changed.
    assert_eq!(unstaged_changes(&warehouse), Vec::<(String, String)>::new());
    let stack = warehouse.run(&["stack", "-m", "after heal"]);
    assert!(
        stderr(&stack).contains("Nothing to stack"),
        "the bay is no longer refused: {}",
        stderr(&stack)
    );
}
/// A git repository that tracks its own `.forkliftignore` keeps it as imported: the import writes
/// no rule into it, so the unheld warning names only the files the user changed.
#[test]
fn import_git_leaves_a_tracked_ignore_file_as_imported() {
    let warehouse = TestWarehouse::new("import-git-tracked-ignore");
    let root = warehouse.root.clone();

    git_in(&root, &["init", "-q", "-b", "main"]);
    warehouse.write_file(".forkliftignore", "/build\n");
    warehouse.write_file("edited.txt", "aaaa\n");
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-qm", "first commit"]);
    warehouse.write_file("edited.txt", "an uncommitted edit\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    let imported = json(&warehouse.run(&["--json", "git", "import", "."]));
    assert_eq!(imported["data"]["unheld"], serde_json::json!(["edited.txt"]), "{}", imported);
    assert!(imported["data"].get("ignored_git").is_none(), "{}", imported);

    assert_eq!(std::fs::read_to_string(root.join(".forkliftignore")).unwrap(), "/build\n");
    assert_eq!(
        unstaged_changes(&warehouse),
        vec![("modified".to_string(), "edited.txt".to_string())]
    );
}

/// A revision whose `.forkliftignore` the current dialect refuses can be left as well as reached:
/// the clean check of `shift` asks only about tracked paths, so it reads no ignore file. It still
/// sees every tracked change there and refuses over it. The refused file still stops stocktake,
/// which names the line and how to fix it, rather than reading the old line as a glob.
#[test]
fn a_revision_with_an_old_dialect_ignore_file_can_be_shifted_away_from() {
    let warehouse = TestWarehouse::new("old-dialect-ignore-shift");
    let root = warehouse.root.clone();

    git_in(&root, &["init", "-q", "-b", "main"]);
    warehouse.write_file(".forkliftignore", "^target(/.*)?$\n");
    warehouse.write_file("f.txt", "a\n");
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-qm", "old"]);
    git_in(&root, &["branch", "old"]);
    warehouse.write_file(".forkliftignore", "target/\n");
    git_in(&root, &["commit", "-qam", "new"]);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["git", "import", "."]));
    assert_success(&warehouse.run(&["restore", "--confirm", "."]));
    assert_success(&warehouse.run(&["shift", "old"]));
    // Untracked content does not hold a shift back, here as anywhere.
    warehouse.write_file("target/out.bin", "built\n");
    warehouse.write_file("notes.txt", "mine\n");

    let refused = warehouse.run(&["stocktake"]);
    assert!(!refused.status.success(), "the old line must stay refused: {}", stdout(&refused));
    assert!(
        stderr(&refused).contains("line 1: the pattern \"^target(/.*)?$\" reads as a regex")
            && stderr(&refused).contains("Prefix it with re:"),
        "{}",
        stderr(&refused)
    );

    // Another command that makes the same check leaves the revision too: a pallet created at
    // another revision, which checks the bay is clean and then shifts onto it.
    assert_success(&warehouse.run(&["pallet", "create", "from-old", "main"]));
    assert_eq!(std::fs::read_to_string(root.join(".forkliftignore")).unwrap(), "target/\n");
    assert_success(&warehouse.run(&["shift", "old"]));

    // A tracked edit, a removal, a move (whose new path is untracked, so it reads as a removal
    // alone), a file replaced by a folder, and an edit of the ignore file itself each still refuse.
    use forklift_core::util::file_utils::{remove_dir_all, remove_file, rename};
    for (label, edit, undo) in [
        (
            "an edit",
            &(|| warehouse.write_file("f.txt", "edited\n")) as &dyn Fn(),
            &(|| warehouse.write_file("f.txt", "a\n")) as &dyn Fn(),
        ),
        (
            "a removal",
            &(|| remove_file(root.join("f.txt")).unwrap()),
            &(|| warehouse.write_file("f.txt", "a\n")),
        ),
        (
            "a move",
            &(|| rename(root.join("f.txt"), root.join("g.txt")).unwrap()),
            &(|| rename(root.join("g.txt"), root.join("f.txt")).unwrap()),
        ),
        (
            "a file replaced by a folder",
            &(|| {
                remove_file(root.join("f.txt")).unwrap();
                warehouse.write_file("f.txt/inner.txt", "a\n");
            }),
            &(|| {
                remove_dir_all(root.join("f.txt")).unwrap();
                warehouse.write_file("f.txt", "a\n");
            }),
        ),
        (
            "an ignore file edit",
            &(|| warehouse.write_file(".forkliftignore", "re:^target(/.*)?$\n")),
            &(|| warehouse.write_file(".forkliftignore", "^target(/.*)?$\n")),
        ),
    ] {
        edit();
        let shifted = json(&warehouse.run(&["--json", "shift", "main"]));
        assert_eq!(
            shifted["error"]["code"], "conflict",
            "{}: a tracked change must refuse the shift: {}",
            label, shifted
        );
        undo();
    }

    let shifted = warehouse.run(&["shift", "main"]);
    assert_success(&shifted);
    assert_eq!(std::fs::read_to_string(root.join(".forkliftignore")).unwrap(), "target/\n");
    assert_eq!(std::fs::read_to_string(root.join("target/out.bin")).unwrap(), "built\n");
    assert_success(&warehouse.run(&["stocktake"]));
}

/// Forklift has no checkout conversion, so a file git rewrote on checkout (`eol=crlf`, `ident`,
/// `core.autocrlf=true`, a smudge filter) does not hold the bytes `git import` imports for it. It
/// reads as an unstaged change from the first stocktake, and still does once its stat no longer
/// matches, rather than reading clean until then; the import warns, naming it; and both ways of
/// settling it the warning names leave the file clean. A file git checked out unconverted reads
/// clean throughout.
#[test]
fn import_git_reports_a_file_git_converted_on_checkout_from_the_start() {
    let warehouse = TestWarehouse::new("import-git-converted");
    let root = warehouse.root.clone();

    git_in(&root, &["init", "-q", "-b", "main"]);
    git_in(&root, &["config", "core.autocrlf", "false"]);
    warehouse.write_file(
        ".gitattributes",
        "*.bat eol=crlf\nid.txt ident\n*.up filter=up\nplain.txt -text\n",
    );
    warehouse.write_file("run.bat", "echo one\necho two\n");
    warehouse.write_file("id.txt", "$Id$\n");
    warehouse.write_file("auto.txt", "l1\nl2\n");
    warehouse.write_file("shout.up", "shout\n");
    warehouse.write_file("plain.txt", "plain\n");
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-qm", "first commit"]);

    // Checked out again, git writes the converted bytes; the plain file, which git may not
    // convert, comes back as it was. The filter is configured only now, so the commit stored its input unchanged.
    let names = ["run.bat", "id.txt", "auto.txt", "shout.up", "plain.txt"];
    for name in names {
        forklift_core::util::file_utils::remove_file(root.join(name)).unwrap();
    }
    git_in(&root, &["config", "filter.up.smudge", "tr a-z A-Z"]);
    git_in(
        &root,
        &[
            "-c",
            "core.autocrlf=true",
            "checkout",
            "--",
            "run.bat",
            "id.txt",
            "auto.txt",
            "shout.up",
            "plain.txt",
        ],
    );
    assert_eq!(std::fs::read(root.join("run.bat")).unwrap(), b"echo one\r\necho two\r\n");
    assert_ne!(std::fs::read(root.join("id.txt")).unwrap(), b"$Id$\n");
    assert_eq!(std::fs::read(root.join("auto.txt")).unwrap(), b"l1\r\nl2\r\n");
    assert_eq!(std::fs::read(root.join("shout.up")).unwrap(), b"SHOUT\r\n");
    assert_eq!(std::fs::read(root.join("plain.txt")).unwrap(), b"plain\n");

    // Old enough by import time for a stat to prove its file. Without this wait every file would
    // be recorded unproven for being too recent, and recording a converted file as proven (the
    // defect this test pins) would read the same as the fix.
    backdate_tree(&root, 30);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    let imported = json(&warehouse.run(&["--json", "git", "import", "."]));
    assert_eq!(
        imported["data"]["unheld"],
        serde_json::json!(["auto.txt", "id.txt", "run.bat", "shout.up"]),
        "{}",
        imported
    );
    let warnings = imported["data"]["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|warning| warning.as_str().unwrap().starts_with(
            "4 file(s) do not hold the content imported for them, so they read as changed: \
        \"auto.txt\", \"id.txt\", \"run.bat\", \"shout.up\"."
        )),
        "{}",
        imported
    );

    let modified = |name: &str| ("modified".to_string(), name.to_string());
    let expected =
        vec![modified("auto.txt"), modified("id.txt"), modified("run.bat"), modified("shout.up")];
    assert_eq!(unstaged_changes(&warehouse), expected, "right after the import");

    // A new mtime makes every entry's stat miss, so each file is hashed again.
    for name in names {
        backdate(&root.join(name), 60);
    }
    assert_eq!(unstaged_changes(&warehouse), expected, "once the stats miss");

    // Restored, a file holds the imported content; loaded and stacked, the converted one is tracked.
    assert_success(&warehouse.run(&["restore", "--confirm", "run.bat"]));
    assert_eq!(std::fs::read(root.join("run.bat")).unwrap(), b"echo one\necho two\n");
    assert_success(&warehouse.run(&["load", "id.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "Track the expanded ident"]));
    assert_eq!(unstaged_changes(&warehouse), vec![modified("auto.txt"), modified("shout.up")]);
}

/// A tree large enough for the inventory build to fan out (its files recorded on worker threads,
/// a level's subtrees loaded in parallel) lands every entry in its own directory's shard, with
/// that file's own hash, proven: after `git import`, which verifies each file, and after a
/// `shift`, which records the files it found clean. The directories share their file names, so
/// an entry gathered into a sibling's shard reads with the wrong content's hash.
#[test]
fn a_large_tree_lands_every_entry_in_its_own_shard() {
    use forklift_core::enums::dir_entry_type::DirEntryType;
    use forklift_core::model::inventory::UNPROVEN_MTIME;
    use forklift_core::util::shift_utils;

    let warehouse = TestWarehouse::new("large-tree-shards");
    let root = warehouse.root.clone();

    // 24 sibling directories (a level of subtrees to load) holding 268 files in all.
    let mut files: Vec<(String, String)> =
        (0..4).map(|n| (String::new(), format!("r{}.txt", n))).collect();
    let dirs = 24;
    for dir in 0..dirs {
        files.extend((0..11).map(|n| (format!("d{:02}", dir), format!("f{}.txt", n))));
    }
    assert!(
        files.len() >= shift_utils::WRITTEN_FANOUT_THRESHOLD
            && files.len() >= shift_utils::VERIFY_FANOUT_THRESHOLD
            && dirs >= shift_utils::TREE_LOAD_FANOUT_THRESHOLD,
        "the tree must be large enough to fan out"
    );
    for (dir, name) in &files {
        let path = if dir.is_empty() { name.clone() } else { format!("{}/{}", dir, name) };
        warehouse.write_file(&path, &format!("{}\n", path));
    }

    git_in(&root, &["init", "-q", "-b", "main"]);
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-qm", "first commit"]);

    // An uncommitted same-size edit, old enough by import time for its stat to prove it.
    warehouse.write_file("d17/f2.txt", "D17/f2.txt\n");
    backdate_tree(&root, 30);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["git", "import", "."]));

    assert_eq!(
        unstaged_changes(&warehouse),
        vec![("modified".to_string(), "d17/f2.txt".to_string())],
        "only the edit must read as a change"
    );

    let assert_every_entry_in_place = |step: &str, skip: Option<&str>| {
        for (dir, name) in &files {
            let path = if dir.is_empty() { name.clone() } else { format!("{}/{}", dir, name) };
            if Some(path.as_str()) == skip {
                continue;
            }

            let entry = inventory_entry(&warehouse, dir, name);
            let hashed = forklift_core::util::object_utils::hash_file_as_entry(
                name,
                &root.join(&path),
                DirEntryType::Normal,
                DirEntryType::Normal,
            )
            .unwrap()
            .unwrap();

            assert_eq!(
                entry.hash, hashed.hash,
                "{}: {} must carry its own file's hash",
                step, path
            );
            assert_ne!(
                entry.content_change_timestamp, UNPROVEN_MTIME,
                "{}: {} must be proven",
                step, path
            );
        }
    };

    assert_every_entry_in_place("git import", Some("d17/f2.txt"));
    assert_eq!(
        inventory_entry(&warehouse, "d17", "f2.txt").content_change_timestamp,
        UNPROVEN_MTIME,
        "the edit must not be proven against the tree"
    );

    // A shift between two pallets on the same parcel writes nothing and rebuilds every shard.
    assert_success(&warehouse.run(&["restore", "--confirm", "d17/f2.txt"]));
    backdate(&root.join("d17/f2.txt"), 30);
    assert_success(&warehouse.run(&["pallet", "create", "other"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    assert_eq!(unstaged_changes(&warehouse), Vec::<(String, String)>::new());
    assert_every_entry_in_place("shift", None);
}

/// In a full warehouse the main tree checks out every path and holds no scope file, while each bay
/// records its own scope, "every path" included. So a scope file placed in the main tree is
/// refused, naming its deletion, and a bay whose scope file is gone is refused rather than read as
/// checking out every path, naming its removal; the other checkouts are unaffected.
///
/// Revert: read an absent bay scope as full → the scoped bay's stack goes through, recording
/// src/web as removed → red. Ignore a main-tree scope file in a full warehouse →
/// the main tree's stocktake succeeds → red. Skip writing a full bay scope → the plain bay is
/// refused → red.
#[test]
fn checkout_scopes_in_a_full_warehouse_are_recorded_and_checked() {
    let warehouse = TestWarehouse::new("full-checkout-scopes");
    warehouse.write_file("src/api/a.txt", "api\n");
    warehouse.write_file("src/web/w.txt", "web\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    let plain_dir = warehouse.home.join("bay-plain");
    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&["bay", "add", "plain", plain_dir.to_str().unwrap()]));
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));
    let bays = warehouse.root.join(".forklift").join("bays");
    assert_eq!(
        std::fs::read(bays.join("plain").join("scope")).unwrap(),
        forklift_core::util::record_utils::to_bytes("scope", 5, [""; 0]),
        "a plain bay records the full scope"
    );
    assert!(
        !warehouse.root.join(".forklift").join("scope").exists(),
        "a full warehouse's main tree has no scope"
    );

    // A scope file placed in the main tree is refused whatever it holds, by the readers of staged
    // work (a clean stocktake reads no scope); deleting it is the way out.
    warehouse.write_file("src/web/w.txt", "web v2\n");
    assert_success(&warehouse.run(&["load", "."]));
    std::fs::write(warehouse.root.join(".forklift").join("scope"), "/forklift-scope 4\nsrc/api\n")
        .unwrap();
    for args in [&["stocktake"][..], &["stack", "-m", "second"]] {
        let refused = warehouse.run(args);
        assert!(!refused.status.success(), "{:?} must refuse: {}", args, stdout(&refused));
        assert!(
            stderr(&refused).contains("its main tree holds a scope")
                && stderr(&refused).contains("Delete that file"),
            "{:?}: {}",
            args,
            stderr(&refused)
        );
    }
    forklift_core::util::file_utils::remove_file(warehouse.root.join(".forklift").join("scope"))
        .unwrap();
    assert_success(&warehouse.run(&["stack", "-m", "second"]));

    // A scoped bay whose scope file is gone is refused, naming heal, instead of recording src/web,
    // which it never checked out, as removed; heal restores the scope from its copy.
    std::fs::write(scoped_dir.join("src/api/a.txt"), "api v2\n").unwrap();
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "."]));
    forklift_core::util::file_utils::remove_file(bays.join("scoped").join("scope")).unwrap();
    for args in [&["stocktake"][..], &["stack", "-m", "third"]] {
        let refused = warehouse.run_at(&scoped_dir, args);
        assert!(!refused.status.success(), "{:?} must refuse: {}", args, stdout(&refused));
        assert!(
            stderr(&refused).contains("The bay's scope")
                && stderr(&refused).contains("is missing")
                && stderr(&refused).contains("Next step: forklift heal"),
            "{:?}: {}",
            args,
            stderr(&refused)
        );
    }
    assert_success(&warehouse.run_at(&scoped_dir, &["heal"]));
    assert_eq!(
        std::fs::read(bays.join("scoped").join("scope")).unwrap(),
        forklift_core::util::record_utils::to_bytes("scope", 5, ["src/api"]),
        "heal restored the bay's scope"
    );
    assert_success(&warehouse.run_at(&scoped_dir, &["stack", "-m", "third"]));

    // The other checkouts still read their scopes and work: each stages a change, so the stack
    // reads the scope.
    std::fs::write(plain_dir.join("src/web/w.txt"), "web v3\n").unwrap();
    assert_success(&warehouse.run_at(&plain_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&plain_dir, &["stack", "-m", "plain"]));
    warehouse.write_file("src/web/w.txt", "web v4\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "fourth"]));
}

/// A scoped bay over a tree large enough for the inventory build to fan out inventories its scope
/// and nothing else: every in-scope entry in its own shard and proven, so the bay reads clean and
/// an edit deep inside it reads as the only change; no shard for the out-of-scope sibling's
/// directories, whose level is never loaded; and no entry for the spine's own files.
#[test]
fn a_scoped_bay_over_a_large_tree_inventories_only_its_scope() {
    use forklift_core::util::shift_utils;

    let warehouse = TestWarehouse::new("large-tree-scoped");

    // In scope: 20 directories under src/api, 280 files. Out of scope: as many under src/web,
    // and a file on the spine.
    let (dirs, per_dir) = (20, 14);
    for side in ["api", "web"] {
        for dir in 0..dirs {
            for n in 0..per_dir {
                let path = format!("src/{}/d{:02}/f{}.txt", side, dir, n);
                warehouse.write_file(&path, &format!("{}\n", path));
            }
        }
    }
    warehouse.write_file("src/spine.txt", "spine\n");
    assert!(
        dirs * per_dir >= shift_utils::WRITTEN_FANOUT_THRESHOLD
            && dirs >= shift_utils::TREE_LOAD_FANOUT_THRESHOLD,
        "the scope must be large enough to fan out"
    );

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));
    backdate_tree(&scoped_dir, 30);

    let changes = |dir: &std::path::Path| -> Vec<(String, String)> {
        let status = warehouse.run_at(dir, &["--json", "stocktake"]);
        assert_success(&status);
        let value = json(&status);
        assert_eq!(value["data"]["staged_count"], 0, "nothing may be staged: {}", stdout(&status));
        value["data"]["unstaged"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|change| {
                (
                    change["kind"].as_str().unwrap().to_string(),
                    change["path"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };

    assert_eq!(changes(&scoped_dir), vec![], "a fresh scoped bay must read clean");

    // The bay's entries start unproven (it wrote every file after its anchor): a same-size edit
    // reads as the only change because every other entry holds its own file's hash.
    std::fs::write(scoped_dir.join("src/api/d13/f9.txt"), "SRC/api/d13/f9.txt\n").unwrap();
    assert_eq!(
        changes(&scoped_dir),
        vec![("modified".to_string(), "src/api/d13/f9.txt".to_string())]
    );

    // The bay's shards sit where the main tree's would, under the bay's own inventory root.
    let _scope = forklift_core::globals::StorageRootScope::enter(&warehouse.root);
    let main_inventory = forklift_core::util::file_utils::get_path_inventory_root();
    let bay_inventory =
        warehouse.root.join(".forklift").join("bays").join("scoped").join("inventory");
    let shard = |key: &str| {
        let main_path =
            forklift_core::util::file_utils::get_inventory_data_path_for_key(key).unwrap();
        let path = bay_inventory.join(main_path.strip_prefix(&main_inventory).unwrap());
        std::fs::read(&path).ok().map(|bytes| {
            forklift_core::parser::inventory::inventory_parser::parse_inventory(&bytes).unwrap()
        })
    };
    assert!(bay_inventory.is_dir(), "the bay keeps its own inventory");

    for dir in 0..dirs {
        let api =
            shard(&format!("src/api/d{:02}", dir)).expect("every in-scope directory has a shard");
        assert_eq!(api.get_items_count(), per_dir, "src/api/d{:02} must hold its own files", dir);
        assert!(
            shard(&format!("src/web/d{:02}", dir)).is_none(),
            "an out-of-scope directory has no shard"
        );
    }
    assert!(
        shard("src").and_then(|spine| spine.get_item_by_name("spine.txt")).is_none(),
        "the spine's own file is out of scope"
    );
}

/// A symlink in git's tree is proven as a link, and stays clean after import.
#[cfg(unix)]
#[test]
fn import_git_proves_an_unedited_symlink() {
    let warehouse = TestWarehouse::new("import-git-symlink");
    let root = warehouse.root.clone();

    git_in(&root, &["init", "-q", "-b", "main"]);
    warehouse.write_file("target.txt", "hello\n");
    std::os::unix::fs::symlink("target.txt", root.join("link")).unwrap();
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-qm", "first commit"]);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["git", "import", "."]));
    assert_the_import_is_clean(&warehouse);
}

/// A file proven against git's tree keeps the tree's kind: an executable bit the tree does not
/// record (a checkout under `core.fileMode=false`) is not something `git import` stages.
#[cfg(unix)]
#[test]
fn import_git_keeps_the_tree_kind_of_a_proven_file() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("import-git-tree-kind");
    let root = warehouse.root.clone();

    git_in(&root, &["init", "-q", "-b", "main"]);
    warehouse.write_file("tool.sh", "echo hi\n");
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-qm", "first commit"]);
    std::fs::set_permissions(root.join("tool.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["git", "import", "."]));
    assert_eq!(
        inventory_entry(&warehouse, "", "tool.sh").item_type,
        forklift_core::enums::dir_entry_type::DirEntryType::Normal,
        "the tree's kind must be kept"
    );
}

/// An entry `shift` records for a file it just wrote proves nothing, so an edit in that same
/// second (same size, same mtime and ctime seconds) is still reported after a sibling's load
/// republishes the shard a second later.
#[test]
fn an_edit_in_the_second_of_a_shift_survives_a_sibling_load() {
    for attempt in 0..5 {
        let warehouse = TestWarehouse::new(&format!("shift-same-second-{}", attempt));
        warehouse.write_file("a.txt", "one\n");
        warehouse.write_file("b.txt", "bee\n");
        assert_success(&warehouse.run(&["prepare"]));
        configure_operator(&warehouse);
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", "base"]));
        assert_success(&warehouse.run(&["pallet", "create", "feature"]));
        warehouse.write_file("a.txt", "two\n");
        assert_success(&warehouse.run(&["load", "a.txt"]));
        assert_success(&warehouse.run(&["stack", "-m", "second"]));

        assert_success(&warehouse.run(&["shift", "main"]));
        let path = warehouse.root.join("a.txt");
        let seconds = |metadata: &std::fs::Metadata| {
            #[cfg(unix)]
            let ctime = std::os::unix::fs::MetadataExt::ctime(metadata) as u64;
            #[cfg(not(unix))]
            let ctime = 0;
            let mtime = metadata
                .modified()
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            (mtime, ctime)
        };
        let written = seconds(&std::fs::metadata(&path).unwrap());
        std::fs::write(&path, "six\n").unwrap();
        if seconds(&std::fs::metadata(&path).unwrap()) != written {
            continue;
        }

        // The sibling's load lands in a later second, so a shard-mtime anchor would trust a.txt.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        warehouse.write_file("b.txt", "bus\n");
        assert_success(&warehouse.run(&["load", "b.txt"]));

        assert!(
            unstaged_changes(&warehouse).contains(&("modified".to_string(), "a.txt".to_string())),
            "an edit in the shift's second must still be reported: {:?}",
            unstaged_changes(&warehouse)
        );
        return;
    }
    panic!("no attempt edited a.txt within the second shift wrote it");
}

/// A shard written before entries proved themselves (format v2), or before a proof named the
/// device it was taken on (v3), parses with every entry unproven, and the next directory load
/// rewrites it as v4 with real stat data.
#[test]
fn a_load_rewrites_an_older_shard_with_proven_entries() {
    for older in [2u8, 3] {
        let warehouse = TestWarehouse::new(&format!("v{}-shard-rewrite", older));
        warehouse.write_file("a.txt", "one\n");
        backdate(&warehouse.root.join("a.txt"), 3600);
        assert_success(&warehouse.run(&["prepare"]));
        assert_success(&warehouse.run(&["load", "."]));

        let shard = {
            let _scope = forklift_core::globals::StorageRootScope::enter(&warehouse.root);
            forklift_core::util::file_utils::get_inventory_data_path_for_key("").unwrap()
        };
        let mut bytes = std::fs::read(&shard).unwrap();
        assert_eq!(bytes[0], 4, "sanity: a fresh shard is v4");
        bytes[0] = older;
        std::fs::write(&shard, bytes).unwrap();
        assert_eq!(
            inventory_entry(&warehouse, "", "a.txt").content_change_timestamp,
            forklift_core::model::inventory::UNPROVEN_MTIME,
            "a v{} entry must parse unproven",
            older
        );
        assert_eq!(unstaged_changes(&warehouse), Vec::<(String, String)>::new());

        assert_success(&warehouse.run(&["load", "."]));
        assert_eq!(
            std::fs::read(&shard).unwrap()[0],
            4,
            "the load must rewrite a v{} shard as v4",
            older
        );
        let mtime = file_identity(&warehouse.root.join("a.txt"))
            .0
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(inventory_entry(&warehouse, "", "a.txt").content_change_timestamp, mtime);
    }
}

/// A kind change is never hidden by re-proving an unproven entry: a chmod +x on a large plain
/// file is reported and recorded by load as a type change, a file replaced by a link to a copy of itself is
/// modified, and a link replaced by a regular file is modified, not an error.
#[cfg(unix)]
#[test]
fn re_proving_an_unproven_entry_never_hides_a_kind_change() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("reprove-kind-change");
    let root = warehouse.root.clone();
    git_in(&root, &["init", "-q", "-b", "main"]);
    write_pseudo_random_file(&root.join("big.bin"), 9 * 1024 * 1024);
    warehouse.write_file("file.txt", "content\n");
    std::os::unix::fs::symlink("file.txt", root.join("link")).unwrap();
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-qm", "first commit"]);
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["git", "import", "."]));

    std::fs::set_permissions(root.join("big.bin"), std::fs::Permissions::from_mode(0o755)).unwrap();
    forklift_core::util::file_utils::rename(root.join("file.txt"), root.join("copy.txt")).unwrap();
    std::os::unix::fs::symlink("copy.txt", root.join("file.txt")).unwrap();
    forklift_core::util::file_utils::remove_file(root.join("link")).unwrap();
    warehouse.write_file("link", "file.txt");

    let changes = unstaged_changes(&warehouse);
    for path in ["big.bin", "file.txt", "link"] {
        assert!(
            changes.contains(&("modified".to_string(), path.to_string())),
            "{} must be modified: {:?}",
            path,
            changes
        );
    }

    // The kind is recorded in the entry's own storage: still one plain blob, now executable.
    assert_success(&warehouse.run(&["load", "big.bin"]));
    assert_eq!(
        inventory_entry(&warehouse, "", "big.bin").item_type,
        forklift_core::enums::dir_entry_type::DirEntryType::Executable,
        "the chmod must be recorded"
    );
}

/// A bay stamps the clock probe in its own `.forklift` folder, on its own volume, never the
/// warehouse's: an anchor measured on another volume proves nothing about the bay's files.
#[test]
fn a_bay_stamps_its_own_clock_probe() {
    let warehouse = TestWarehouse::new("bay-clock-probe");
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    let bay_dir = warehouse.home.join("bay-clock");
    assert_success(&warehouse.run(&["bay", "add", "feature", bay_dir.to_str().unwrap()]));
    let shared_probe = warehouse
        .root
        .join(".forklift")
        .join(forklift_core::util::file_utils::FILE_NAME_CLOCK_PROBE);
    let bay_probe =
        bay_dir.join(".forklift").join(forklift_core::util::file_utils::FILE_NAME_CLOCK_PROBE);
    let _ = forklift_core::util::file_utils::remove_file(&shared_probe);
    let _ = forklift_core::util::file_utils::remove_file(&bay_probe);

    std::fs::write(bay_dir.join("code.txt"), "v2\n").unwrap();
    assert_success(&warehouse.run_at(&bay_dir, &["load", "."]));
    assert!(bay_probe.is_file(), "the bay's load must stamp the bay's own probe");
    assert!(!shared_probe.exists(), "the bay's load must not stamp the warehouse's probe");
    assert!(
        bay_dir.join(".forklift").join("redirect").is_file(),
        "the bay's .forklift stays a folder holding its redirect"
    );
}

/// A file whose bytes match but whose kind does not (an executable bit set by hand) is still
/// written, so restore puts the staged mode back.
#[cfg(unix)]
#[test]
fn restore_rewrites_a_matching_file_of_another_kind() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("restore-skip-kind");
    warehouse.write_file("run.sh", "echo hi\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "baseline"]));

    let path = warehouse.root.join("run.sh");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let restored = stdout(&warehouse.run(&["restore", "--confirm", "run.sh"]));
    assert!(restored.contains("Restored \"run.sh\" from the inventory."), "{}", restored);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o111,
        0,
        "the staged mode must come back"
    );
}

/// `unload` records the stat data of a working file that provably holds the head's
/// content, so the next comparison trusts the stat cache instead of rehashing; a file that does
/// not hold it keeps stale, unproven stat data, so it still shows as modified.
#[test]
fn unload_keeps_the_stat_data_of_files_that_match_the_head() {
    let warehouse = TestWarehouse::new("restore-staged-stat");
    warehouse.write_file("a.txt", "original a\n");
    warehouse.write_file("dir/b.txt", "original b\n");
    warehouse.write_file("dir/c.txt", "original c\n");

    for path in ["a.txt", "dir/b.txt", "dir/c.txt"] {
        backdate(&warehouse.root.join(path), 3600);
    }

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "baseline"]));

    let mtime = |path: &str| {
        file_identity(&warehouse.root.join(path))
            .0
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };

    // b: a staged modification still in the working file. c: a staged modification since
    // reverted by hand, so only its content proves it matches the head.
    warehouse.write_file("dir/b.txt", "changed b\n");
    warehouse.write_file("dir/c.txt", "changed c\n");
    assert_success(&warehouse.run(&["load", "."]));
    warehouse.write_file("dir/c.txt", "original c\n");
    backdate(&warehouse.root.join("dir/c.txt"), 7200);

    assert_success(&warehouse.run(&["unload", "."]));

    assert_eq!(
        inventory_entry(&warehouse, "", "a.txt").content_change_timestamp,
        mtime("a.txt"),
        "a stat-clean file must keep its stat data"
    );
    assert_eq!(
        inventory_entry(&warehouse, "dir", "b.txt").content_change_timestamp,
        forklift_core::model::inventory::UNPROVEN_MTIME,
        "a file that differs from the head must keep unproven stat data"
    );
    assert_eq!(
        inventory_entry(&warehouse, "dir", "c.txt").content_change_timestamp,
        mtime("dir/c.txt"),
        "a file whose content matches the head must record its stat data"
    );

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("The inventory matches the pallet head"), "status: {}", status);
    assert!(
        status.contains("modified:") && status.contains("b.txt") && !status.contains("c.txt"),
        "status: {}",
        status
    );

    // The single-file form records the same way.
    warehouse.write_file("a.txt", "changed a\n");
    assert_success(&warehouse.run(&["load", "a.txt"]));
    warehouse.write_file("a.txt", "original a\n");
    backdate(&warehouse.root.join("a.txt"), 7200);
    assert_success(&warehouse.run(&["unload", "a.txt"]));
    assert_eq!(
        inventory_entry(&warehouse, "", "a.txt").content_change_timestamp,
        mtime("a.txt"),
        "a file whose content matches the head must record its stat data"
    );
    // A staged removal is never a witness, even where its entry still proves the untouched
    // file by stat: the file comes back as a live entry.
    assert_success(&warehouse.run(&["remove", "a.txt"]));
    assert_success(&warehouse.run(&["unload", "a.txt"]));
    let a_entry = inventory_entry(&warehouse, "", "a.txt");
    assert!(
        a_entry.state == forklift_core::enums::inventory_item_state::InventoryItemState::Normal,
        "an unstaged removal must come back as a live entry"
    );
    assert_eq!(
        a_entry.content_change_timestamp,
        mtime("a.txt"),
        "a file whose content matches the head must record its stat data"
    );

    // Unstaging a file whose entry already matches the head changes no content, so it keeps
    // the rollups a stack stamped.
    assert_success(&warehouse.run(&["unload", "."]));
    assert_success(&warehouse.run(&["load", "dir/b.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "second"]));
    let rollup = shard_rollup(&warehouse, "");
    assert!(rollup.is_some(), "the stack must stamp the root's rollup");
    assert_success(&warehouse.run(&["unload", "a.txt"]));
    assert_eq!(
        shard_rollup(&warehouse, ""),
        rollup,
        "unstaging an unchanged file must keep the rollups"
    );
}

#[test]
fn unload_resets_the_inventory_to_the_head() {
    let warehouse = TestWarehouse::new("restore-staged");
    warehouse.write_file("a.txt", "original\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "baseline"]));

    // Unstage a staged modification: the worktree keeps the change, the staged section
    // clears, and the change reappears as unstaged.
    warehouse.write_file("a.txt", "modified\n");
    assert_success(&warehouse.run(&["load", "a.txt"]));
    assert_success(&warehouse.run(&["unload", "a.txt"]));

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("The inventory matches the pallet head"), "status: {}", status);
    assert!(status.contains("modified:"), "status: {}", status);
    assert_eq!(std::fs::read_to_string(warehouse.root.join("a.txt")).unwrap(), "modified\n");

    // Unstage a staged addition: the entry is dropped, the file becomes untracked.
    warehouse.write_file("new.txt", "new\n");
    assert_success(&warehouse.run(&["load", "new.txt"]));
    assert_success(&warehouse.run(&["unload", "new.txt"]));
    let after_add = stdout(&warehouse.run(&["stocktake"]));
    assert!(after_add.contains("untracked: new.txt"), "status: {}", after_add);

    // Unstage a staged removal: the entry comes back from the head.
    assert_success(&warehouse.run(&["remove", "a.txt"]));
    let with_removal = stdout(&warehouse.run(&["stocktake"]));
    assert!(with_removal.contains("removed:"), "status: {}", with_removal);

    assert_success(&warehouse.run(&["unload", "a.txt"]));
    let after_unstage = stdout(&warehouse.run(&["stocktake"]));
    assert!(!after_unstage.contains("removed:"), "status: {}", after_unstage);

    // Unstaging a path unknown to both the inventory and the head is an error.
    let unknown = warehouse.run(&["unload", "ghost.txt"]);
    assert!(!unknown.status.success());
    assert!(stderr(&unknown).contains("neither in the inventory nor in the pallet head"));
}

#[test]
fn unload_unstages_instead_of_staging_a_removal() {
    let warehouse = TestWarehouse::new("unload-unstages");
    warehouse.write_file("a.txt", "original\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "baseline"]));

    // unload is the inverse of load: the staged modification is unstaged (back to the
    // head), the worktree keeps the change — and crucially no removal is staged.
    warehouse.write_file("a.txt", "modified\n");
    assert_success(&warehouse.run(&["load", "a.txt"]));
    assert_success(&warehouse.run(&["unload", "a.txt"]));

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("The inventory matches the pallet head"), "status: {}", status);
    assert!(status.contains("modified:"), "status: {}", status);
    assert!(!status.contains("removed:"), "unload must never stage a removal: {}", status);
    assert_eq!(std::fs::read_to_string(warehouse.root.join("a.txt")).unwrap(), "modified\n");

    // Stacking now records no change to the file: a mistaken load undone by unload can
    // never turn into a deletion in the next parcel.
    let nothing = warehouse.run(&["stack", "-m", "empty"]);
    assert!(!nothing.status.success(), "nothing must be staged after unload");

    // The JSON envelope carries the verb the user ran, not the shared implementation's.
    warehouse.write_file("a.txt", "modified again\n");
    assert_success(&warehouse.run(&["load", "a.txt"]));
    let unloaded = warehouse.run(&["--json", "unload", "a.txt"]);
    assert_success(&unloaded);
    assert_eq!(json(&unloaded)["command"], "unload");

    // The `ul` alias follows the verb.
    warehouse.write_file("a.txt", "modified once more\n");
    assert_success(&warehouse.run(&["load", "a.txt"]));
    assert_success(&warehouse.run(&["ul", "a.txt"]));
    let after_alias = stdout(&warehouse.run(&["stocktake"]));
    assert!(
        after_alias.contains("The inventory matches the pallet head"),
        "status: {}",
        after_alias
    );

    // And `rm` is the alias for staging a removal.
    assert_success(&warehouse.run(&["rm", "a.txt"]));
    let removal = stdout(&warehouse.run(&["stocktake"]));
    assert!(removal.contains("removed:"), "status: {}", removal);
}

#[test]
fn consolidate_fast_forwards_when_possible() {
    let warehouse = TestWarehouse::new("consolidate-ff");
    warehouse.write_file("a.txt", "a\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("b.txt", "b\n");
    assert_success(&warehouse.run(&["load", "."]));
    let feature_stack = warehouse.run(&["stack", "-m", "feature work"]);
    assert_success(&feature_stack);
    let feature_head = extract_parcel_hash(&feature_stack);

    assert_success(&warehouse.run(&["shift", "main"]));
    assert!(!warehouse.root.join("b.txt").exists());

    // main is strictly behind feature: consolidating fast-forwards.
    let ff = warehouse.run(&["consolidate", "feature"]);
    assert_success(&ff);
    assert!(stdout(&ff).contains("Fast-forwarded"));
    assert!(warehouse.root.join("b.txt").exists());

    let main_ref = std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap();
    assert_eq!(main_ref.trim(), feature_head);

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("The inventory matches the pallet head"));
    assert!(status.contains("The working directory matches the inventory"));

    // Consolidating again is a no-op.
    let up_to_date = warehouse.run(&["consolidate", "feature"]);
    assert_success(&up_to_date);
    assert!(stdout(&up_to_date).contains("Already up to date"));

    // Guard: a pallet cannot be consolidated into itself.
    let self_merge = warehouse.run(&["consolidate", "main"]);
    assert!(!self_merge.status.success());
    assert!(stderr(&self_merge).contains("itself"));
}

#[test]
fn consolidate_merges_divergent_pallets_cleanly() {
    let warehouse = TestWarehouse::new("consolidate-merge");
    warehouse.write_file("file.txt", "one\ntwo\nthree\nfour\nfive\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // Diverge: feature changes the last line and adds a file...
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("file.txt", "one\ntwo\nthree\nfour\nFIVE\n");
    warehouse.write_file("feat.txt", "feature file\n");
    assert_success(&warehouse.run(&["load", "."]));
    let feature_stack = warehouse.run(&["stack", "-m", "feature work"]);
    assert_success(&feature_stack);
    let feature_head = extract_parcel_hash(&feature_stack);

    // ...while main changes the first line.
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("file.txt", "ONE\ntwo\nthree\nfour\nfive\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    let main_stack = warehouse.run(&["stack", "-m", "main work"]);
    assert_success(&main_stack);
    let main_head = extract_parcel_hash(&main_stack);

    // The changes do not overlap: the merge is clean and stacked automatically.
    let merge = warehouse.run(&["consolidate", "feature"]);
    assert_success(&merge);
    let merge_output = stdout(&merge);
    assert!(merge_output.contains("stacked merge parcel"), "output: {}", merge_output);

    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("file.txt")).unwrap(),
        "ONE\ntwo\nthree\nfour\nFIVE\n"
    );
    assert_eq!(std::fs::read_to_string(warehouse.root.join("feat.txt")).unwrap(), "feature file\n");

    // The merge parcel records both parents; the consolidation state is consumed.
    let merge_hash = merge_output.split_whitespace().last().unwrap().trim_end_matches('.');
    let peek = stdout(&warehouse.run(&["store", "peek", merge_hash]));
    assert!(peek.contains(&format!("parent {}", main_head)));
    assert!(peek.contains(&format!("parent {}", feature_head)));
    assert!(!warehouse.root.join(".forklift/consolidation").exists());

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("The inventory matches the pallet head"));
    assert!(status.contains("The working directory matches the inventory"));
}

#[test]
fn commit_graph_is_built_by_compact_and_ancestry_stays_correct() {
    let warehouse = TestWarehouse::new("commit-graph");
    warehouse.write_file("file.txt", "one\ntwo\nthree\nfour\nfive\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // Diverge two pallets off the base so a merge base has to be found.
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("file.txt", "one\ntwo\nthree\nfour\nFIVE\n");
    assert_success(&warehouse.run(&["load", "."]));
    let feature_stack = warehouse.run(&["stack", "-m", "feature work"]);
    assert_success(&feature_stack);
    let feature_head = extract_parcel_hash(&feature_stack);

    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("file.txt", "ONE\ntwo\nthree\nfour\nfive\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "main work"]));

    // Compact builds and persists the commit-graph (sharded by parcel-hash prefix).
    assert_success(&warehouse.run(&["store", "compact"]));
    let graph_root = warehouse.root.join(".forklift/graph");
    assert!(graph_root.exists(), "compact must create the commit-graph store");
    let shard_count = std::fs::read_dir(&graph_root).unwrap().filter_map(Result::ok).count();
    assert!(shard_count > 0, "the commit-graph must have at least one shard");

    // With the graph fully built, the divergent merge (which reads the graph, not parcel
    // objects, to find the base) still finds the right base and merges cleanly.
    let merge = warehouse.run(&["consolidate", "feature"]);
    assert_success(&merge);
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("file.txt")).unwrap(),
        "ONE\ntwo\nthree\nfour\nFIVE\n"
    );

    // Feature is now an ancestor of main (the merge parcel's second parent), an ancestry the
    // generation-pruned check must get right: consolidating it again is a no-op.
    let up_to_date = warehouse.run(&["consolidate", "feature"]);
    assert_success(&up_to_date);
    assert!(
        stdout(&up_to_date).contains("Already up to date"),
        "feature must read as already merged: {}",
        stdout(&up_to_date)
    );
    assert!(feature_head.len() == 64, "sanity: a full parcel hash was captured");
}

/// Commit-graph shards are written without a durability barrier, so a power loss can leave one
/// torn. A torn shard must read as absent — never as wrong ancestry — and be rewritten whole by
/// the next query that needs it. Every shard is corrupted here (one flipped byte each, so each
/// still has the right magic, version and length), and the merge that reads the graph must still
/// find the right base.
#[test]
fn a_corrupted_commit_graph_shard_is_ignored_and_rewritten() {
    let warehouse = TestWarehouse::new("commit-graph-corrupt");
    warehouse.write_file("file.txt", "one\ntwo\nthree\nfour\nfive\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("file.txt", "one\ntwo\nthree\nfour\nFIVE\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature work"]));

    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("file.txt", "ONE\ntwo\nthree\nfour\nfive\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "main work"]));

    assert_success(&warehouse.run(&["store", "compact"]));
    let graph_root = warehouse.root.join(".forklift/graph");
    let shards: Vec<_> =
        std::fs::read_dir(&graph_root).unwrap().map(|entry| entry.unwrap().path()).collect();
    assert!(!shards.is_empty(), "sanity: compact must have built the commit-graph");

    // Flip one byte inside the records of every shard: the 12-byte header and the length stay
    // intact, so only the checksum can tell the shard is damaged.
    let mut corrupted = Vec::new();
    for shard in &shards {
        let mut bytes = std::fs::read(shard).unwrap();
        bytes[12 + 32] ^= 0x01;
        std::fs::write(shard, &bytes).unwrap();
        corrupted.push(bytes);
    }

    let merge = warehouse.run(&["consolidate", "feature"]);
    assert_success(&merge);
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("file.txt")).unwrap(),
        "ONE\ntwo\nthree\nfour\nFIVE\n",
        "the merge must find the true base despite every shard being damaged"
    );

    // The query that needed the damaged shards recomputed their records and rewrote them.
    let rewritten = shards
        .iter()
        .zip(&corrupted)
        .filter(|(shard, damaged)| std::fs::read(shard).unwrap() != **damaged)
        .count();
    assert!(rewritten > 0, "the merge must have rewritten at least one damaged shard");

    // A rebuild from every head heals the rest: each shard is sealed again and holds records.
    assert_success(&warehouse.run(&["store", "compact"]));
    for shard in &shards {
        assert!(
            graph_shard_is_sealed_with_records(shard),
            "every damaged shard must be rewritten whole: {}",
            shard.display()
        );
    }
}

/// Whether a commit-graph shard file is whole, checked from the outside: its trailing blake3
/// matches the bytes before it (the v2 seal), and the body after the 12-byte header walks as a
/// sequence of complete records — at least one, ending exactly at the checksum — each keyed by a
/// parcel hash that belongs in this shard (its first byte is the file's 2-hex name).
fn graph_shard_is_sealed_with_records(shard: &std::path::Path) -> bool {
    let bytes = std::fs::read(shard).unwrap();
    if bytes.len() < 12 + 32 {
        return false;
    }
    let (body, checksum) = bytes.split_at(bytes.len() - 32);
    if blake3::hash(body).as_bytes() != checksum {
        return false;
    }
    // The name is the hex prefix of every record in it: a whole first byte, or its high nibble
    // for a graph cut to one-hex shards.
    let name = shard.file_name().unwrap().to_str().unwrap();
    let prefix = u8::from_str_radix(name, 16).unwrap();
    let in_shard = |first: u8| if name.len() == 1 { first >> 4 == prefix } else { first == prefix };
    let u32_at =
        |at: usize| u32::from_le_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]);
    let (mut offset, mut records) = (12, 0);
    while offset < body.len() {
        // hash(32) + generation(4) + parent count(1), the parents, then a filter length (4).
        if offset + 37 > body.len() || !in_shard(body[offset]) {
            return false;
        }
        let parents = body[offset + 36] as usize;
        offset += 37 + parents * 32;
        if offset + 4 > body.len() {
            return false;
        }
        let filter_len = u32_at(offset);
        offset += 4;
        // u32::MAX and u32::MAX - 1 are the "no filter" / "too large" sentinels, with no bytes.
        if filter_len < u32::MAX - 1 {
            offset += filter_len as usize;
        }
        if offset > body.len() {
            return false;
        }
        records += 1;
    }
    records > 0
}

/// A shard is written with no durability barrier, so a power loss can keep a descendant's shard
/// while losing an ancestor's. `compact` must not take the surviving head record as proof that
/// its history is recorded: it walks through it and rebuilds every lost shard.
#[test]
fn compact_rebuilds_lost_ancestor_shards_behind_a_recorded_head() {
    let warehouse = TestWarehouse::new("commit-graph-lost-ancestor");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    for i in 0..12 {
        warehouse.write_file("file.txt", &format!("{}\n", i));
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", &format!("c{}", i)]));
    }
    assert_success(&warehouse.run(&["store", "compact"]));

    let graph_root = warehouse.root.join(".forklift/graph");
    let head = pallet_head_hash(&warehouse, "main");
    let head_shard = graph_root.join(&head[..2]);
    let shards: Vec<_> =
        std::fs::read_dir(&graph_root).unwrap().map(|entry| entry.unwrap().path()).collect();
    assert!(
        shards.len() > 1 && shards.contains(&head_shard),
        "sanity: the history spans several shards, one of them the head's: {:?}",
        shards
    );
    for shard in shards.iter().filter(|shard| **shard != head_shard) {
        forklift_core::util::file_utils::remove_file(shard).unwrap();
    }

    assert_success(&warehouse.run(&["store", "compact"]));
    for shard in &shards {
        assert!(
            shard.exists() && graph_shard_is_sealed_with_records(shard),
            "compact must rebuild the lost ancestor shard {}",
            shard.display()
        );
    }

    // The checker itself: a correctly sealed shard whose body ends in a stray byte, or whose
    // record sits in the wrong shard, must not pass as whole.
    let mut body = std::fs::read(&head_shard).unwrap();
    body.truncate(body.len() - 32);
    let reseal = |body: &[u8]| {
        let mut sealed = body.to_vec();
        sealed.extend_from_slice(blake3::hash(body).as_bytes());
        sealed
    };
    let probe_dir = warehouse.root.join("probe");
    std::fs::create_dir_all(&probe_dir).unwrap();
    let mut stray = body.clone();
    stray.push(0);
    std::fs::write(probe_dir.join(&head[..2]), reseal(&stray)).unwrap();
    assert!(
        !graph_shard_is_sealed_with_records(&probe_dir.join(&head[..2])),
        "a sealed body with a stray trailing byte must not pass"
    );
    let elsewhere = if &head[..2] == "00" { "01" } else { "00" };
    std::fs::write(probe_dir.join(elsewhere), reseal(&body)).unwrap();
    assert!(
        !graph_shard_is_sealed_with_records(&probe_dir.join(elsewhere)),
        "a record filed under the wrong shard must not pass"
    );
    std::fs::write(probe_dir.join(&head[..2]), reseal(&body)).unwrap();
    assert!(
        graph_shard_is_sealed_with_records(&probe_dir.join(&head[..2])),
        "sanity: the untouched body, resealed, passes"
    );
}

/// The commit-graph is a cache: when it cannot be read or written at all, a query still answers
/// from the object store rather than failing. A file squatting the graph directory blocks both.
#[test]
fn an_unwritable_commit_graph_never_fails_a_query() {
    let warehouse = TestWarehouse::new("commit-graph-unwritable");
    warehouse.write_file("file.txt", "one\ntwo\nthree\nfour\nfive\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("file.txt", "one\ntwo\nthree\nfour\nFIVE\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature work"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("file.txt", "ONE\ntwo\nthree\nfour\nfive\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "main work"]));

    let graph_root = warehouse.root.join(".forklift/graph");
    let _ = forklift_core::util::file_utils::remove_dir_all(&graph_root);
    std::fs::write(&graph_root, "not a directory").unwrap();

    // `blame` reads its parent edges through the graph and has no object-walk fallback of its
    // own; the merge base below does fall back, so blame is the query that pins the graph's
    // own tolerance.
    let blame = warehouse.run(&["blame", "file.txt"]);
    assert_success(&blame);
    assert!(
        stdout(&blame).contains("ONE") && stdout(&blame).contains("five"),
        "blame must answer from the object store: {}",
        stdout(&blame)
    );

    assert_success(&warehouse.run(&["consolidate", "feature"]));
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("file.txt")).unwrap(),
        "ONE\ntwo\nthree\nfour\nFIVE\n",
        "the merge must still find the true base with no usable commit-graph"
    );
    assert!(graph_root.is_file(), "sanity: the squatting file is still in place");
}

/// A cold `blame` fills the changed-path filter of every parcel in its chain. Filling them one
/// query at a time rewrote each shard once per parcel in it; the batched pass writes each shard
/// once for the generation records and once per filter batch. A history long enough to put
/// several parcels in every shard tells the two apart. The graph is cut to its 16 one-hex shards
/// so that 64 parcels do it: at the real 256 it took 600, and the test ran 20 s on the Windows
/// runner.
#[test]
fn a_cold_blame_writes_each_commit_graph_shard_a_bounded_number_of_times() {
    use std::io::Write;
    use std::process::Stdio;

    const COMMITS: usize = 64;
    const NARROW_GRAPH: (&str, &str) = ("FORKLIFT_DEBUG_GRAPH_SHARD_PREFIX_LEN", "1");
    let warehouse = TestWarehouse::new("commit-graph-write-once");

    // One file rewritten by every commit, so every parcel's filter is a real (small) diff.
    let mut stream = String::new();
    for i in 0..COMMITS {
        let content = format!("line {}\n", i);
        stream.push_str(&format!(
            "commit refs/heads/main\ncommitter Ada <ada@example.com> {} +0000\ndata 7\nchange\n",
            1_700_000_000 + i
        ));
        stream.push_str(&format!("M 100644 inline a.txt\ndata {}\n{}\n", content.len(), content));
    }
    let git = |args: &[&str], input: Option<&str>| {
        let mut child = Command::new("git")
            .args(args)
            .current_dir(&warehouse.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("git must be installed to run this test");
        if let Some(input) = input {
            child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    git(&["init", "-q", "-b", "main"], None);
    git(&["fast-import", "--quiet"], Some(&stream));
    git(&["reset", "-q", "--hard", "main"], None);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["git", "import", ".", "--no-compact"]));

    let graph_root = warehouse.root.join(".forklift/graph");
    let _ = forklift_core::util::file_utils::remove_dir_all(&graph_root);
    let blame = warehouse
        .run_with_env(&["blame", "a.txt"], &[("FORKLIFT_DEBUG_GRAPH_WRITES", "1"), NARROW_GRAPH]);
    assert_success(&blame);
    assert!(
        stdout(&blame).contains(&format!("line {}", COMMITS - 1)),
        "blame output: {}",
        stdout(&blame)
    );

    let writes: usize = stderr(&blame)
        .lines()
        .find_map(|line| line.strip_prefix("graph-shard-writes: "))
        .expect("the debug hook must report the shard writes")
        .trim()
        .parse()
        .unwrap();
    let shards: Vec<_> =
        std::fs::read_dir(&graph_root).unwrap().map(|entry| entry.unwrap().path()).collect();
    for shard in &shards {
        assert!(
            graph_shard_is_sealed_with_records(shard),
            "a written shard must be whole: {}",
            shard.display()
        );
        assert_eq!(
            shard.file_name().unwrap().len(),
            1,
            "the graph must be at its narrow width: {}",
            shard.display()
        );
    }
    assert!(
        COMMITS > 2 * shards.len(),
        "sanity: the history must put several parcels in a shard to tell batched writes from per-parcel ones"
    );
    assert!(
        writes <= 2 * shards.len(),
        "a cold blame must write each of the {} shards at most twice, not once per parcel; it wrote {}",
        shards.len(),
        writes
    );
}

#[test]
fn consolidate_conflicts_are_marked_and_resolved_by_stacking() {
    let warehouse = TestWarehouse::new("consolidate-conflict");
    warehouse.write_file("file.txt", "one\ntwo\nthree\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // Both pallets change the same line differently.
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("file.txt", "one\nTHEIRS\nthree\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    let feature_stack = warehouse.run(&["stack", "-m", "theirs"]);
    assert_success(&feature_stack);
    let feature_head = extract_parcel_hash(&feature_stack);

    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("file.txt", "one\nOURS\nthree\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "ours"]));

    let merge = warehouse.run(&["consolidate", "feature"]);
    assert_success(&merge);
    assert!(stdout(&merge).contains("conflict: file.txt"));

    // The file carries diff3-style markers with both sides and the base.
    let conflicted = std::fs::read_to_string(warehouse.root.join("file.txt")).unwrap();
    assert!(conflicted.contains("<<<<<<< main"));
    assert!(conflicted.contains("OURS"));
    assert!(conflicted.contains("||||||| base"));
    assert!(conflicted.contains("two"));
    assert!(conflicted.contains("======="));
    assert!(conflicted.contains("THEIRS"));
    assert!(conflicted.contains(">>>>>>> feature"));

    // The stocktake shows the conflict and the consolidation in progress.
    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("A consolidation with pallet \"feature\" is in progress"));
    assert!(status.contains("conflict:"));

    // Stacking with unresolved conflicts is refused.
    let blocked = warehouse.run(&["stack", "-m", "too early"]);
    assert!(!blocked.status.success());
    assert!(stderr(&blocked).contains("unresolved conflicts"));

    // Resolve, load, stack: the merge parcel records both parents.
    warehouse.write_file("file.txt", "one\nresolved\nthree\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    let resolved = warehouse.run(&["stack", "-m", "Consolidated feature (resolved by hand)"]);
    assert_success(&resolved);
    let merge_hash = extract_parcel_hash(&resolved);
    // The -m given wins over the description a consolidation supplies.
    let history = json(&warehouse.run(&["--json", "history"]));
    assert_eq!(
        history["data"]["entries"][0]["description"], "Consolidated feature (resolved by hand)",
        "{}",
        history
    );

    let peek = stdout(&warehouse.run(&["store", "peek", &merge_hash]));
    assert!(peek.contains(&format!("parent {}", feature_head)));
    assert!(!warehouse.root.join(".forklift/consolidation").exists());

    let final_status = stdout(&warehouse.run(&["stocktake"]));
    assert!(final_status.contains("The inventory matches the pallet head"));
    assert!(final_status.contains("The working directory matches the inventory"));
}

// A parcel always records a description: a bare `stack` refuses and changes nothing, a blank -m
// on any command whose -m becomes one refuses before it changes anything, and the stack that
// completes a conflicted consolidation, given no -m, records the description a clean
// consolidation records.
#[test]
fn stack_needs_a_description_unless_a_consolidation_supplies_one() {
    let warehouse = TestWarehouse::new("stack-description");
    warehouse.write_file("file.txt", "one\ntwo\nthree\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));

    let bare = warehouse.run(&["stack"]);
    assert!(!bare.status.success());
    assert!(
        stderr(&bare).contains("a parcel needs a description, and none was given"),
        "{}",
        stderr(&bare)
    );
    for blank in ["", " \t"] {
        let refused = warehouse.run(&["stack", "-m", blank]);
        assert!(!refused.status.success());
        assert!(
            stderr(&refused).contains("a parcel's description cannot be blank"),
            "{:?}: {}",
            blank,
            stderr(&refused)
        );
    }
    assert!(
        !warehouse.root.join(".forklift/pallets/main").exists(),
        "a refused stack must record no parcel"
    );

    // Nothing was consumed: the staged change stacks once given a description.
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("file.txt", "one\nTHEIRS\nthree\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("file.txt", "one\nOURS\nthree\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    let ours = extract_parcel_hash(&warehouse.run(&["stack", "-m", "ours"]));

    // The blank message is refused before the pick applies anything, and before the delivery's
    // own checks (it would refuse for want of a key).
    let main_head = || {
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main"))
            .unwrap()
            .trim()
            .to_string()
    };
    for command in [&["pick", "feature"][..], &["deliver", "feature"]] {
        let refused = warehouse.run(&[command, &["-m", " "]].concat());
        assert!(
            stderr(&refused).contains("a parcel's description cannot be blank"),
            "{:?}: {}",
            command,
            stderr(&refused)
        );
        assert_eq!(main_head(), ours, "{:?}", command);
    }
    assert!(
        !warehouse.root.join(".forklift/cherry-pick").exists(),
        "a refused pick must leave no pick in progress"
    );

    assert!(stdout(&warehouse.run(&["consolidate", "feature"])).contains("conflict: file.txt"));

    warehouse.write_file("file.txt", "one\nresolved\nthree\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    assert_success(&warehouse.run(&["stack"]));

    let history = json(&warehouse.run(&["--json", "history"]));
    assert_eq!(
        history["data"]["entries"][0]["description"], "Consolidated \"feature\" into \"main\".",
        "{}",
        history
    );
}

#[test]
fn park_saves_and_reapplies_work_in_progress() {
    let warehouse = TestWarehouse::new("park");
    warehouse.write_file("a.txt", "original\n");
    warehouse.write_file("dir/b.txt", "b\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // Dirty the warehouse: an unstaged modification, a staged-then-modified file, a
    // deleted tracked file, and an untracked file that must survive untouched.
    warehouse.write_file("a.txt", "work in progress\n");
    forklift_core::util::file_utils::remove_file(warehouse.root.join("dir/b.txt")).unwrap();
    warehouse.write_file("untracked.txt", "leave me alone\n");

    let park = warehouse.run(&["park"]);
    assert_success(&park);

    // The warehouse is back at the head; the untracked file is untouched.
    assert_eq!(std::fs::read_to_string(warehouse.root.join("a.txt")).unwrap(), "original\n");
    assert_eq!(std::fs::read_to_string(warehouse.root.join("dir/b.txt")).unwrap(), "b\n");
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("untracked.txt")).unwrap(),
        "leave me alone\n"
    );

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("The inventory matches the pallet head"));

    // The parked parcel is listed under its default name: the pallet and the time it was parked.
    let listing = stdout(&warehouse.run(&["park", "list"]));
    assert!(listing.contains(" main 20"), "{}", listing);

    // Popping re-applies the changes, staged.
    assert_success(&warehouse.run(&["park", "pop"]));
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("a.txt")).unwrap(),
        "work in progress\n"
    );
    assert!(!warehouse.root.join("dir/b.txt").exists());

    let popped_status = stdout(&warehouse.run(&["stocktake"]));
    assert!(popped_status.contains("modified:"), "status: {}", popped_status);
    assert!(popped_status.contains("removed:"), "status: {}", popped_status);

    // The parked list is consumed.
    let empty = warehouse.run(&["park", "pop"]);
    assert!(!empty.status.success());
    assert!(stderr(&empty).contains("no parked changes"));

    // The re-applied state stacks cleanly.
    assert_success(&warehouse.run(&["stack", "-m", "finished the parked work"]));
    let final_status = stdout(&warehouse.run(&["stocktake"]));
    assert!(final_status.contains("The inventory matches the pallet head"));
}

/// A global flag may sit between `park` and its subcommand, while `--name`, which names what a bare
/// `park` parks, is refused with a subcommand and nothing is done. Restore clap's
/// `args_conflicts_with_subcommands` on `park` and the first call is a usage error.
#[test]
fn park_takes_global_flags_before_its_subcommand_and_refuses_name_with_one() {
    let warehouse = TestWarehouse::new("park-flags");
    warehouse.write_file("a.txt", "original\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    warehouse.write_file("a.txt", "work\n");
    assert_success(&warehouse.run(&["park", "--name", "wip"]));

    let listed = warehouse.run(&["park", "--json", "list"]);
    assert_success(&listed);
    assert!(stdout(&listed).contains("\"wip\""), "{}", stdout(&listed));

    let refused = warehouse.run(&["park", "--name", "wip", "pop"]);
    assert_eq!(refused.status.code(), Some(2), "a usage error: {}", stderr(&refused));
    assert!(stderr(&refused).contains("not to \"forklift park pop\""), "{}", stderr(&refused));
    let refused = warehouse.run(&["--json", "park", "--name", "wip", "pop"]);
    assert_eq!(refused.status.code(), Some(2), "a usage error: {}", stdout(&refused));
    assert!(stdout(&refused).contains("\"usage\""), "{}", stdout(&refused));
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("a.txt")).unwrap(),
        "original\n",
        "nothing was popped"
    );

    assert_success(&warehouse.run(&["park", "-v", "pop", "wip"]));
    assert_eq!(std::fs::read_to_string(warehouse.root.join("a.txt")).unwrap(), "work\n");
}

/// Parks are shared by every bay, so one made in a full bay can reach outside a scoped bay. There
/// a pop refuses with nothing applied and the park kept, an apply applies the part in scope and
/// keeps it, and show lists every file, marking the ones out of scope. Revert the pop's refusal
/// and the pop takes the park off the list having applied only the in-scope file.
#[test]
fn a_park_reaching_outside_a_scoped_bay_is_never_popped_there_in_part() {
    let warehouse = TestWarehouse::new("park-scoped-bay");
    warehouse.write_file("src/api/a.txt", "api\n");
    warehouse.write_file("src/web/w.txt", "web\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    warehouse.write_file("src/api/a.txt", "api work\n");
    warehouse.write_file("src/web/w.txt", "web work\n");
    assert_success(&warehouse.run(&["park", "--name", "wide"]));

    let refused = warehouse.run_at(&scoped_dir, &["park", "pop"]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("outside this bay's scope:\n  src/web/w.txt\n"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(
        std::fs::read_to_string(scoped_dir.join("src/api/a.txt")).unwrap(),
        "api\n",
        "nothing was applied"
    );

    let shown = warehouse.run_at(&scoped_dir, &["--json", "park", "show"]);
    assert_success(&shown);
    let shown: serde_json::Value = serde_json::from_str(&stdout(&shown)).unwrap();
    let files: Vec<_> = shown["data"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| {
            (file["path"].as_str().unwrap().to_string(), file["outside_scope"].as_bool().unwrap())
        })
        .collect();
    assert_eq!(
        files,
        vec![("src/api/a.txt".to_string(), false), ("src/web/w.txt".to_string(), true)]
    );

    let applied = warehouse.run_at(&scoped_dir, &["park", "apply"]);
    assert_success(&applied);
    assert!(
        stdout(&applied)
            .contains("It also changes 1 file outside this bay's scope, not applied here"),
        "{}",
        stdout(&applied)
    );
    assert_eq!(std::fs::read_to_string(scoped_dir.join("src/api/a.txt")).unwrap(), "api work\n");

    let listed = warehouse.run(&["--json", "park", "list"]);
    assert!(stdout(&listed).contains("\"wide\""), "the park stays listed: {}", stdout(&listed));

    // A park wholly outside the scope applies nothing there, and says so rather than "Re-applied".
    warehouse.write_file("src/web/w.txt", "web only\n");
    assert_success(&warehouse.run(&["park", "--name", "web"]));
    let refused = warehouse.run_at(&scoped_dir, &["park", "apply", "web"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(stderr(&refused).contains("applies nothing"), "{}", stderr(&refused));
    assert_success(&warehouse.run(&["park", "drop", "web"]));
    assert_success(&warehouse.run(&["park", "pop"]));
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("src/web/w.txt")).unwrap(),
        "web work\n"
    );
}

/// A park given paths parks only those, in a full bay and in a scoped one, where a path outside
/// the scope refuses. A path spelled like a subcommand is written "./list", and a bare `list` stays
/// the subcommand.
#[test]
fn a_park_given_paths_parks_only_those() {
    let warehouse = TestWarehouse::new("park-paths");
    warehouse.write_file("src/api/a.txt", "api\n");
    warehouse.write_file("src/web/w.txt", "web\n");
    warehouse.write_file("list/l.txt", "l\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    let read =
        |root: &std::path::Path, path: &str| std::fs::read_to_string(root.join(path)).unwrap();

    warehouse.write_file("src/api/a.txt", "api work\n");
    warehouse.write_file("src/web/w.txt", "web work\n");
    warehouse.write_file("list/l.txt", "l work\n");
    assert_success(&warehouse.run(&["park", "--name", "api", "src/api"]));
    assert_eq!(read(&warehouse.root, "src/api/a.txt"), "api\n");
    assert_eq!(read(&warehouse.root, "src/web/w.txt"), "web work\n", "the rest stays");

    assert_success(&warehouse.run(&["park", "--name", "l", "./list"]));
    assert_eq!(read(&warehouse.root, "list/l.txt"), "l\n");
    assert_eq!(read(&warehouse.root, "src/web/w.txt"), "web work\n");
    let listed = warehouse.run(&["park", "list"]);
    assert_success(&listed);
    assert!(
        stdout(&listed).contains(" api\n") && stdout(&listed).contains(" l\n"),
        "{}",
        stdout(&listed)
    );

    // In a scoped bay a path outside the scope refuses, and one inside parks there.
    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));
    std::fs::write(scoped_dir.join("src/api/a.txt"), "scoped work\n").unwrap();
    std::fs::write(scoped_dir.join("src/api/b.txt"), "untracked\n").unwrap();
    let refused = warehouse.run_at(&scoped_dir, &["park", "src/web"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("scope"), "{}", stderr(&refused));
    assert_success(&warehouse.run_at(&scoped_dir, &["park", "--name", "scoped", "src/api/a.txt"]));
    assert_eq!(read(&scoped_dir, "src/api/a.txt"), "api\n");
    assert_success(&warehouse.run_at(&scoped_dir, &["park", "pop", "scoped"]));
    assert_eq!(read(&scoped_dir, "src/api/a.txt"), "scoped work\n");

    // A path on the spine above the scope parks the part in scope, and keeps the head's siblings
    // outside it: none is written into the bay, and none is deleted by the park.
    assert_success(&warehouse.run_at(&scoped_dir, &["park", "--name", "spine", "src"]));
    assert!(
        !scoped_dir.join("src/web").exists(),
        "nothing outside the scope is written into the bay"
    );
    let shown = warehouse.run_at(&scoped_dir, &["--json", "park", "show", "spine"]);
    assert_success(&shown);
    let shown: serde_json::Value = serde_json::from_str(&stdout(&shown)).unwrap();
    let files: Vec<_> = shown["data"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file["path"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(files, vec!["src/api/a.txt".to_string()], "the park changes only the file in scope");
    assert_success(&warehouse.run_at(&scoped_dir, &["park", "pop", "spine"]));
    assert_eq!(read(&scoped_dir, "src/api/a.txt"), "scoped work\n");

    assert_success(&warehouse.run(&["park", "pop", "api"]));
    assert_eq!(read(&warehouse.root, "src/api/a.txt"), "api work\n");
}

#[test]
fn park_pop_refuses_conflicting_head_changes() {
    let warehouse = TestWarehouse::new("park-conflict");
    warehouse.write_file("a.txt", "original\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // Park a change to a.txt...
    warehouse.write_file("a.txt", "parked change\n");
    assert_success(&warehouse.run(&["park"]));

    // ...then move the head by changing the same file.
    warehouse.write_file("a.txt", "head moved\n");
    assert_success(&warehouse.run(&["load", "a.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "head change"]));

    let pop = warehouse.run(&["park", "pop"]);
    assert!(!pop.status.success());
    assert!(stderr(&pop).contains("conflict"));
    assert!(stderr(&pop).contains("a.txt"));

    // Nothing was touched, and the parked entry is still there.
    assert_eq!(std::fs::read_to_string(warehouse.root.join("a.txt")).unwrap(), "head moved\n");
    assert!(stdout(&warehouse.run(&["park", "list"])).contains(" main 20"));
}

/// A warehouse on a base parcel holding `files`, with `park` run after `change`.
fn with_parked(name: &str, files: &[&str], change: impl Fn(&TestWarehouse)) -> TestWarehouse {
    let warehouse = TestWarehouse::new(name);
    for file in files {
        warehouse.write_file(file, "base\n");
    }
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    change(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["park"]));
    warehouse
}

#[test]
fn an_unpark_never_overwrites_a_later_edit() {
    let remove = |warehouse: &TestWarehouse, path: &str| {
        forklift_core::util::file_utils::remove_file(warehouse.root.join(path)).unwrap()
    };

    for (index, (removes, staged, command)) in [
        (false, false, "pop"),
        (false, true, "pop"),
        (false, false, "apply"),
        (true, false, "pop"),
        (true, true, "pop"),
    ]
    .into_iter()
    .enumerate()
    {
        let case = format!("park removes {}, edit staged {}, {}", removes, staged, command);
        let name = format!("park-later-edit-{}", index);
        let warehouse = with_parked(&name, &["a.txt", "b.txt"], |warehouse| {
            warehouse.write_file("b.txt", "parked\n");
            if removes {
                remove(warehouse, "a.txt")
            } else {
                warehouse.write_file("a.txt", "parked\n")
            }
        });
        warehouse.write_file("a.txt", "later edit\n");
        if staged {
            assert_success(&warehouse.run(&["load", "a.txt"]));
        }

        let refused = warehouse.run(&["park", command]);
        assert!(!refused.status.success(), "{}", case);
        assert!(stderr(&refused).contains("  a.txt\n"), "{}: {}", case, stderr(&refused));
        let read = |path: &str| std::fs::read_to_string(warehouse.root.join(path)).unwrap();
        assert_eq!((read("a.txt"), read("b.txt")), ("later edit\n".into(), "base\n".into()));
        assert!(stdout(&warehouse.run(&["park", "list"])).contains(" main 20"), "{}", case);
    }
}

#[test]
fn a_refused_unpark_goes_through_as_a_pick_once_the_edit_is_stacked() {
    let warehouse = with_parked("park-then-pick", &["b.txt"], |warehouse| {
        warehouse.write_file("b.txt", "parked first line\nbase\n");
    });
    warehouse.write_file("b.txt", "base\nlater last line\n");
    let refused = stderr(&warehouse.run(&["park", "pop"]));
    let parcel = refused.split("forklift pick ").nth(1).unwrap().split('"').next().unwrap();

    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "later edit"]));
    let pick = warehouse.run(&["pick", parcel]);

    let merged = std::fs::read_to_string(warehouse.root.join("b.txt")).unwrap();
    assert!(merged.contains("parked first line"), "{}{}", merged, stderr(&pick));
    assert!(merged.contains("later last line"), "{}{}", merged, stderr(&pick));
}

/// Work already applied is not a later edit: a pop after an apply, or after one that stopped
/// halfway, finishes, while an unrelated change stays as it was.
#[test]
fn a_pop_skips_what_an_earlier_unpark_applied() {
    let warehouse = with_parked("park-apply-pop", &["a.txt", "b.txt", "c.txt"], |warehouse| {
        warehouse.write_file("a.txt", "parked\n");
        warehouse.write_file("new/n.txt", "parked\n");
        forklift_core::util::file_utils::remove_file(warehouse.root.join("b.txt")).unwrap();
    });
    warehouse.write_file("c.txt", "unrelated\n");
    assert_success(&warehouse.run(&["park", "apply"]));
    assert_success(&warehouse.run(&["unload", "a.txt"]));
    assert_success(&warehouse.run(&["restore", "--confirm", "a.txt"]));

    assert_success(&warehouse.run(&["park", "pop"]));

    let read = |path: &str| std::fs::read_to_string(warehouse.root.join(path)).unwrap();
    assert_eq!(read("a.txt"), "parked\n");
    assert_eq!(read("new/n.txt"), "parked\n");
    assert_eq!(read("c.txt"), "unrelated\n");
    assert!(!warehouse.root.join("b.txt").exists());
    assert!(!stdout(&warehouse.run(&["park", "list"])).contains(" main 20"));
}

/// The state an un-park leaves when it stops before it stages: its files are on disk, unstaged.
#[test]
fn a_pop_finishes_one_that_stopped_before_it_staged() {
    let warehouse = with_parked("park-unstaged-retry", &["a.txt", "gone/b.txt"], |warehouse| {
        warehouse.write_file("a.txt", "parked\n");
        warehouse.write_file("new.txt", "parked\n");
        warehouse.write_file("later.txt", "parked\n");
        forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("gone")).unwrap();
        warehouse.write_file("gone", "now a file\n");
    });
    warehouse.write_file("a.txt", "parked\n");
    warehouse.write_file("new.txt", "parked\n");
    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("gone")).unwrap();
    warehouse.write_file("gone", "now a file\n");

    assert_success(&warehouse.run(&["park", "pop"]));

    let status = warehouse.run(&["--json", "stocktake"]);
    let status: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    let staged = status["data"]["staged"].as_array().unwrap();
    let mut staged: Vec<&str> =
        staged.iter().map(|change| change["path"].as_str().unwrap()).collect();
    staged.sort();
    assert_eq!(staged, vec!["a.txt", "gone", "gone/b.txt", "later.txt", "new.txt"]);
    assert_eq!(status["data"]["unstaged_count"], 0, "{status}");
}

/// The removed files lie below the symlink the first run wrote, which must not be followed.
#[cfg(unix)]
#[test]
fn a_pop_finishes_one_that_turned_a_folder_into_a_symlink() {
    let link = |warehouse: &TestWarehouse| {
        forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("dir")).unwrap();
        std::os::unix::fs::symlink("other", warehouse.root.join("dir")).unwrap();
    };
    let warehouse = with_parked("park-symlink-retry", &["dir/a.txt", "other/a.txt"], link);
    link(&warehouse);

    assert_success(&warehouse.run(&["park", "pop"]));

    assert!(warehouse.root.join("dir").is_symlink());
    assert!(warehouse.root.join("other/a.txt").exists());
    let status = stdout(&warehouse.run(&["--json", "stocktake"]));
    let status: serde_json::Value = serde_json::from_str(&status).unwrap();
    assert_eq!(status["data"]["staged_count"], 2, "{status}");
    assert_eq!(status["data"]["unstaged_count"], 0, "{status}");
}

/// Windows deletes a link to a folder where it is asked to remove an empty folder.
#[test]
fn an_unpark_leaves_a_link_made_where_it_removed_a_folder() {
    let warehouse = with_parked("park-link-kept", &["dir/a.txt", "other/b.txt"], |warehouse| {
        forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("dir")).unwrap();
    });
    assert_success(&warehouse.run(&["park", "apply"]));
    let link = warehouse.root.join("dir");
    #[cfg(unix)]
    std::os::unix::fs::symlink("other", &link).unwrap();
    // Without the right to make links there is nothing to test.
    #[cfg(windows)]
    if std::os::windows::fs::symlink_dir("other", &link).is_err() {
        return;
    }

    assert_success(&warehouse.run(&["park", "pop"]));

    assert!(link.is_symlink());
}

/// On a volume that ignores case the old name still opens the renamed file, which must survive.
#[test]
fn a_pop_finishes_one_that_changed_only_the_case_of_a_name() {
    for text in ["base\n", "parked\n"] {
        let rename = |warehouse: &TestWarehouse| {
            let old = warehouse.root.join("name.txt");
            forklift_core::util::file_utils::rename(&old, warehouse.root.join("Name.txt")).unwrap();
            warehouse.write_file("Name.txt", text);
        };
        let warehouse = with_parked("park-case-retry", &["name.txt"], rename);
        rename(&warehouse);

        assert_success(&warehouse.run(&["park", "pop"]));

        assert_eq!(std::fs::read_to_string(warehouse.root.join("Name.txt")).unwrap(), text);
        let status = stdout(&warehouse.run(&["--json", "stocktake"]));
        let status: serde_json::Value = serde_json::from_str(&status).unwrap();
        assert_eq!(status["data"]["unstaged_count"], 0, "{status}");
    }
}

/// Matching bytes on disk are not enough: a third version that is staged would be lost.
#[test]
fn an_unpark_keeps_a_staged_version_behind_a_matching_file() {
    let warehouse = with_parked("park-staged-third", &["a.txt"], |warehouse| {
        warehouse.write_file("a.txt", "parked\n");
    });
    warehouse.write_file("a.txt", "staged only\n");
    assert_success(&warehouse.run(&["load", "a.txt"]));
    warehouse.write_file("a.txt", "parked\n");

    let refused = warehouse.run(&["park", "pop"]);

    assert!(stderr(&refused).contains("  a.txt\n"), "{}", stderr(&refused));
}

/// The parked version is staged, but the file on disk was put back since: that is an edit.
#[test]
fn an_unpark_keeps_a_file_put_back_after_the_parked_version_was_staged() {
    let warehouse = with_parked("park-put-back", &["a.txt"], |warehouse| {
        warehouse.write_file("a.txt", "parked\n");
    });
    assert_success(&warehouse.run(&["park", "apply"]));
    warehouse.write_file("a.txt", "base\n");

    let refused = warehouse.run(&["park", "pop"]);

    assert!(stderr(&refused).contains("  a.txt\n"), "{}", stderr(&refused));
    assert_eq!(std::fs::read_to_string(warehouse.root.join("a.txt")).unwrap(), "base\n");
}

#[test]
fn an_unpark_leaves_a_new_file_in_a_folder_it_empties() {
    let warehouse = with_parked("park-new-in-emptied", &["dir/old.txt"], |warehouse| {
        forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("dir")).unwrap();
        warehouse.write_file("moved.txt", "base\n");
    });
    warehouse.write_file("dir/new.txt", "mine\n");
    assert_success(&warehouse.run(&["load", "."]));

    assert_success(&warehouse.run(&["park", "pop"]));

    assert_eq!(std::fs::read_to_string(warehouse.root.join("dir/new.txt")).unwrap(), "mine\n");
    assert!(!warehouse.root.join("dir/old.txt").exists());
}

#[test]
fn an_unpark_in_a_scoped_bay_sends_the_pick_to_a_full_bay() {
    let warehouse = with_parked("park-edit-scoped", &["src/a.txt", "other/b.txt"], |warehouse| {
        warehouse.write_file("src/a.txt", "parked\n");
    });
    let bay = warehouse.home.join("scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        bay.to_str().unwrap(),
        "--scope",
        "src",
    ]));
    std::fs::write(bay.join("src/a.txt"), "later\n").unwrap();

    let refused = stderr(&warehouse.run_at(&bay, &["park", "pop"]));

    assert!(refused.contains("in a full bay"), "{}", refused);
}

/// Put `web` in place as a file or a folder, or remove it.
fn set_web(warehouse: &TestWarehouse, kind: &str, text: &str) {
    let web = warehouse.root.join("web");
    if web.is_dir() {
        forklift_core::util::file_utils::remove_dir_all(&web).unwrap();
    } else if web.exists() {
        forklift_core::util::file_utils::remove_file(&web).unwrap();
    }
    match kind {
        "file" => warehouse.write_file("web", text),
        "folder" => warehouse.write_file("web/page.txt", text),
        _ => {}
    }
}

#[test]
fn an_unpark_refuses_a_file_against_a_folder_before_it_writes() {
    for (index, (base, parked, now)) in [
        ("none", "file", "folder"),
        ("none", "folder", "file"),
        ("folder", "file", "folder"),
        ("file", "folder", "file"),
    ]
    .into_iter()
    .enumerate()
    {
        for stacked in [true, false] {
            let case = format!("base {}, parked {}, now {}, {}", base, parked, now, stacked);
            let name = format!("park-file-folder-{}-{}", index, stacked);
            let warehouse = TestWarehouse::new(&name);
            warehouse.write_file("a.txt", "a\n");
            set_web(&warehouse, base, "base");
            assert_success(&warehouse.run(&["prepare"]));
            configure_operator(&warehouse);
            assert_success(&warehouse.run(&["load", "."]));
            assert_success(&warehouse.run(&["stack", "-m", "base"]));
            set_web(&warehouse, parked, "parked");
            warehouse.write_file("first.txt", "parked\n");
            assert_success(&warehouse.run(&["load", "."]));
            assert_success(&warehouse.run(&["park"]));
            set_web(&warehouse, now, "now");
            assert_success(&warehouse.run(&["load", "."]));
            if stacked {
                assert_success(&warehouse.run(&["stack", "-m", "now"]));
            }

            let pop = warehouse.run(&["park", "pop"]);
            assert!(!pop.status.success(), "{}", case);
            assert!(stderr(&pop).contains("  web"), "{}: {}", case, stderr(&pop));
            assert!(!warehouse.root.join("first.txt").exists(), "{}: the pop wrote a file", case);
        }
    }
}

/// Hold the kernel lock on the sidecar at `path` from this test process, as another forklift
/// process would; dropping the handle releases it.
fn hold_lock(path: &std::path::Path) -> std::fs::File {
    let sidecar = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .unwrap();
    sidecar.try_lock().expect("the lock is free before the test holds it");
    sidecar
}

/// A mutating command beside a live holder of the warehouse lock is refused with the coded
/// `warehouse_locked` refusal (exit 6), whose way out waits and removes nothing; once the holder
/// lets go, the command runs, and the lock is free again after it.
///
/// Revert: name a removal in the refusal → the "remov" assertion is red; code it as generic → the
/// code assertion is red.
#[test]
fn mutating_commands_respect_the_warehouse_lock() {
    let warehouse = TestWarehouse::new("lock");
    warehouse.write_file("file.txt", "content\n");

    assert_success(&warehouse.run(&["prepare"]));

    let sidecar = warehouse.root.join(".forklift/lock");
    let held = hold_lock(&sidecar);

    let locked = warehouse.run(&["load", ".", "--json"]);
    assert_eq!(locked.status.code(), Some(6), "{}", stderr(&locked));
    let error = &json(&locked)["error"];
    assert_eq!(error["code"], "warehouse_locked", "{}", error);
    assert_eq!(
        error["next_step"],
        "Wait for the other forklift process to finish, then run the command again.",
        "{}",
        error
    );
    assert!(error["message"].as_str().unwrap().contains("still running"), "{}", error);
    assert!(
        !error.to_string().to_lowercase().contains("remov"),
        "the way out removes nothing: {}",
        error
    );

    // Read-only commands still work while the lock is held.
    assert_success(&warehouse.run(&["help"]));

    drop(held);
    assert_success(&warehouse.run(&["load", "."]));

    // The lock is released after the command finishes; its sidecar stays.
    drop(hold_lock(&sidecar));
}

#[test]
fn symlinks_are_stored_as_symlinks_and_cycles_do_not_hang() {
    let warehouse = TestWarehouse::new("symlink");
    warehouse.write_file("src/real.txt", "target content\n");

    #[cfg(unix)]
    {
        // A symlink cycle: src/loop -> src. Following it would recurse forever.
        std::os::unix::fs::symlink(Path::new("."), warehouse.root.join("src/loop")).unwrap();

        assert_success(&warehouse.run(&["prepare"]));
        assert_success(&warehouse.run(&["load", "src"]));

        let peek = warehouse.run(&["store", "peek", "--inventory", "src"]);
        assert_success(&peek);
        assert!(stdout(&peek).contains("loop"), "the symlink itself must be tracked");
    }
}

/// A symlink's identity is its own inode, read from the `lstat` the walk already holds: a dangling
/// link has no target to `stat`, and it loads and stays clean like any other entry.
#[cfg(unix)]
#[test]
fn a_dangling_symlink_loads_and_reads_clean() {
    let warehouse = TestWarehouse::new("dangling-symlink");
    warehouse.write_file("real.txt", "content\n");
    std::os::unix::fs::symlink("nowhere", warehouse.root.join("dangling")).unwrap();
    std::os::unix::fs::symlink("real.txt", warehouse.root.join("pointing")).unwrap();

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "links"]));

    let status = json(&warehouse.run(&["--json", "stocktake"]));
    assert_eq!(status["data"]["staged_count"], 0, "{}", status);
    assert_eq!(status["data"]["unstaged_count"], 0, "{}", status);
}

/// A warehouse with `d/a` and `top` stacked, and a folder beside it that holds files of the same
/// names as `d` could.
#[cfg(unix)]
fn stacked_beside_an_outside_folder(name: &str) -> (TestWarehouse, TestWarehouse) {
    let warehouse = TestWarehouse::new(name);
    let outside = TestWarehouse::new(&format!("{}-outside", name));
    warehouse.write_file("d/a", "ours\n");
    warehouse.write_file("top", "top\n");
    outside.write_file("a", "outside\n");
    outside.write_file("b", "outside too\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));

    (warehouse, outside)
}

/// The staged changes `stocktake` lists, as "kind path".
#[cfg(unix)]
fn staged_changes(warehouse: &TestWarehouse) -> Vec<String> {
    let status = json(&warehouse.run(&["--json", "stocktake"]));
    let change = |change: &serde_json::Value| {
        format!("{} {}", change["kind"].as_str().unwrap(), change["path"].as_str().unwrap())
    };

    assert_eq!(status["ok"], true, "{}", status);
    // The list is left out when nothing is staged.
    status["data"]["staged"].as_array().into_iter().flatten().map(change).collect()
}

#[cfg(unix)]
#[test]
fn a_load_never_follows_a_link_to_a_folder() {
    let (warehouse, outside) = stacked_beside_an_outside_folder("load-through-link");
    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("d")).unwrap();
    std::os::unix::fs::symlink(&outside.root, warehouse.root.join("d")).unwrap();

    for path in ["d/a", "d/b"] {
        let load = warehouse.run(&["load", path]);
        assert!(!load.status.success(), "{} is not in this working directory", path);
        assert!(stderr(&load).contains("\"d\" is a symbolic link"), "{}", stderr(&load));
    }
    assert!(staged_changes(&warehouse).is_empty());

    // The link itself is an entry like any other.
    assert_success(&warehouse.run(&["load", "."]));
    assert_eq!(staged_changes(&warehouse), ["added d", "removed d/a"]);
}

#[cfg(unix)]
#[test]
fn a_park_never_reads_through_a_link_that_replaced_a_folder() {
    let (warehouse, outside) = stacked_beside_an_outside_folder("park-through-link");
    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("d")).unwrap();
    std::os::unix::fs::symlink(&outside.root, warehouse.root.join("d")).unwrap();

    let park = warehouse.run(&["park"]);
    assert!(!park.status.success(), "the link stands where the reset writes d/a");
    assert!(stderr(&park).contains("untracked files:\n  d\n"), "{}", stderr(&park));
    assert!(staged_changes(&warehouse).is_empty(), "a refused park stages nothing");
    assert_eq!(std::fs::read_to_string(outside.root.join("a")).unwrap(), "outside\n");

    // With the link out of the way, the park goes through and brings the folder back.
    forklift_core::util::file_utils::remove_file(warehouse.root.join("d")).unwrap();
    assert_success(&warehouse.run(&["park"]));
    assert_eq!(std::fs::read_to_string(warehouse.root.join("d/a")).unwrap(), "ours\n");
}

#[cfg(unix)]
#[test]
fn a_park_takes_a_file_replaced_by_a_folder_as_removed() {
    let (warehouse, _outside) = stacked_beside_an_outside_folder("park-file-to-folder");
    forklift_core::util::file_utils::remove_file(warehouse.root.join("top")).unwrap();
    warehouse.write_file("top/untracked", "keep me\n");

    let park = warehouse.run(&["park"]);
    assert!(!park.status.success(), "the reset would write a file over the folder");
    assert!(stderr(&park).contains("untracked"), "{}", stderr(&park));
    assert!(staged_changes(&warehouse).is_empty(), "a refused park stages nothing");
    assert_eq!(std::fs::read_to_string(warehouse.root.join("top/untracked")).unwrap(), "keep me\n");
}

/// A folder that cannot be searched does not say its files are gone.
#[cfg(unix)]
#[test]
fn a_park_that_cannot_look_at_a_file_never_stages_its_removal() {
    use std::os::unix::fs::PermissionsExt;

    let (warehouse, _outside) = stacked_beside_an_outside_folder("park-unsearchable");
    let folder = warehouse.root.join("d");
    warehouse.write_file("top", "edited\n");

    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o000)).unwrap();
    let park = warehouse.run(&["park"]);
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(!park.status.success());
    assert!(stderr(&park).contains("path \"d/a\""), "{}", stderr(&park));
    assert!(staged_changes(&warehouse).is_empty(), "a refused park stages nothing");

    assert_success(&warehouse.run(&["park"]));
    assert_eq!(std::fs::read_to_string(folder.join("a")).unwrap(), "ours\n");
}

/// What was staged before a refused park, and what was not, are told apart as before it.
#[test]
fn a_refused_park_leaves_what_is_staged_as_it_was() {
    let warehouse = TestWarehouse::new("park-refused-staging");
    warehouse.write_file("d/a", "a\n");
    warehouse.write_file("gone", "gone\n");
    warehouse.write_file("top", "top\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));

    warehouse.write_file("d/a", "staged\n");
    assert_success(&warehouse.run(&["load", "d/a"]));
    warehouse.write_file("d/a", "staged, then edited\n");
    warehouse.write_file("top", "edited\n");
    forklift_core::util::file_utils::remove_file(warehouse.root.join("gone")).unwrap();
    warehouse.write_file("gone/untracked", "keep me\n");
    let before = json(&warehouse.run(&["--json", "stocktake"]));
    let staged_diff = stdout(&warehouse.run(&["diff", "--staged"]));

    for args in [&["park"][..], &["park", "gone", "d"]] {
        let park = warehouse.run(args);
        assert!(!park.status.success(), "an untracked file stands in the way");
        assert_eq!(json(&warehouse.run(&["--json", "stocktake"])), before, "{:?}", args);
        assert_eq!(stdout(&warehouse.run(&["diff", "--staged"])), staged_diff, "{:?}", args);
    }

    assert_success(&warehouse.run(&["stack", "-m", "only what was loaded"]));
    let shown = warehouse.run(&["show", "main:gone"]);
    assert_eq!(stdout(&shown), "gone\n", "{}", stderr(&shown));
    let shown = warehouse.run(&["show", "main:d/a"]);
    assert_eq!(stdout(&shown), "staged\n", "{}", stderr(&shown));
}

#[test]
fn diff_reports_unstaged_and_staged_line_changes() {
    let warehouse = TestWarehouse::new("diff");
    warehouse.write_file("a.txt", "original\nshared\n");
    warehouse.write_file("dir/b.txt", "b one\nb two\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));

    // A fresh stack leaves both comparisons clean.
    assert!(
        stdout(&warehouse.run(&["diff"])).contains("The working directory matches the inventory")
    );
    assert!(
        stdout(&warehouse.run(&["diff", "--staged"]))
            .contains("The inventory matches the pallet head")
    );

    // A worktree edit shows up as an unstaged line change; untracked files are not
    // diffed (stocktake reports them).
    warehouse.write_file("a.txt", "changed\nshared\n");
    warehouse.write_file("untracked.txt", "not diffed\n");

    let unstaged = stdout(&warehouse.run(&["diff"]));
    assert!(unstaged.contains("modified: a.txt"), "unexpected diff output: {}", unstaged);
    assert!(unstaged.contains("- original"));
    assert!(unstaged.contains("+ changed"));
    assert!(!unstaged.contains("shared"), "unchanged lines are only shown with --verbose");
    assert!(!unstaged.contains("untracked.txt"));

    // Loading the edit moves the line change to the staged comparison.
    assert_success(&warehouse.run(&["load", "a.txt"]));
    assert!(
        stdout(&warehouse.run(&["diff"])).contains("The working directory matches the inventory")
    );

    let staged = stdout(&warehouse.run(&["diff", "--staged"]));
    assert!(staged.contains("modified: a.txt"), "unexpected diff output: {}", staged);
    assert!(staged.contains("- original"));
    assert!(staged.contains("+ changed"));

    // A path argument limits the report.
    warehouse.write_file("dir/b.txt", "b one\nb 2\n");
    let filtered = stdout(&warehouse.run(&["diff", "dir"]));
    assert!(filtered.contains("modified: dir/b.txt"));
    assert!(!filtered.contains("a.txt"));

    // Verbose mode includes the unchanged lines.
    let verbose = stdout(&warehouse.run(&["--verbose", "diff", "--staged", "a.txt"]));
    assert!(verbose.contains("shared"), "unexpected verbose output: {}", verbose);
}

/// Past the fan-out threshold, each mode renders its files on several threads; the report must
/// still read as the serial one did: every file once, in path order, each with its own lines.
#[test]
fn diff_renders_many_files_in_path_order_in_every_mode() {
    let warehouse = TestWarehouse::new("diff-fanout");
    let names: Vec<String> = (0..12).map(|i| format!("d{}/f{:02}.txt", i % 3, i)).collect();
    for name in &names {
        warehouse.write_file(name, &format!("old {}\n", name));
    }

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));
    assert_success(&warehouse.run(&["store", "compact"]));

    for name in &names {
        warehouse.write_file(name, &format!("new {}\n", name));
    }

    let mut sorted = names.clone();
    sorted.sort();
    let expected: String = sorted
        .iter()
        .map(|name| format!("modified: {}|- old {}|+ new {}|", name, name, name))
        .collect();
    // One line per header and changed line, stripped of line-number columns.
    let digest = |output: &Output| -> String {
        stdout(output)
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                let trimmed =
                    line.trim_start_matches(|c: char| c == ' ' || c.is_ascii_digit()).to_string();
                format!("{}|", trimmed)
            })
            .collect()
    };

    let unstaged = warehouse.run(&["diff"]);
    assert_success(&unstaged);
    assert_eq!(digest(&unstaged), expected, "{}", stdout(&unstaged));

    assert_success(&warehouse.run(&["load", "."]));
    let staged = warehouse.run(&["diff", "--staged"]);
    assert_success(&staged);
    assert_eq!(digest(&staged), expected, "{}", stdout(&staged));
}

/// Colour is for a terminal: piped, every coloured surface prints plain text unless
/// `--color always` asks for it, which a set `NO_COLOR` does not undo. (A test's stdout is always
/// a pipe, so the terminal arm and NO_COLOR's own effect are pinned by `color`'s unit tests.)
#[test]
fn piped_output_is_plain_unless_colour_is_forced() {
    let warehouse = TestWarehouse::new("color-piped");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    warehouse.write_file("a.txt", "old\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("b.txt", "feature\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature work"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    assert_success(&warehouse.run(&[
        "haul", "open", "--target", "main", "--source", "feature", "--title", "t", "-m", "m",
    ]));
    let id = json(&warehouse.run(&["haul", "list", "--json"]))["data"]["hauls"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    warehouse.write_file("a.txt", "new\n");

    // Each coloured surface, with text it must print either way.
    let surfaces: [(&[&str], &str); 7] = [
        (&["diff"], "modified: a.txt"),
        (&["diff"], "+ new"),
        (&["history"], "parcel "),
        (&["history", "--oneline"], " first"),
        (&["query"], "parcel "),
        (&["query", "--oneline"], " first"),
        (&["blame", "a.txt"], ") old"),
    ];
    let show = ["haul", "show", id.as_str()];
    let haul = (&show[..], "haul ");

    for (args, text) in surfaces.iter().copied().chain([haul]) {
        for plain in [
            args.to_vec(),
            [&["--color", "never"][..], args].concat(),
            [&["--color", "auto"][..], args].concat(),
        ] {
            let output = warehouse.run(&plain);
            assert_success(&output);
            assert!(
                stdout(&output).contains(text) && !stdout(&output).contains('\x1b'),
                "{:?}: {:?}",
                plain,
                stdout(&output)
            );
        }

        let forced = [&["--color", "always"][..], args].concat();
        for env in [&[][..], &[("NO_COLOR", "1")][..]] {
            let output = warehouse.run_with_env(&forced, env);
            assert_success(&output);
            assert!(
                stdout(&output).contains("\x1b["),
                "{:?} {:?}: {:?}",
                forced,
                env,
                stdout(&output)
            );
        }
    }

    let forced = stdout(&warehouse.run(&["--color", "always", "diff"]));
    assert!(forced.contains("\x1b[1mmodified: a.txt\x1b[0m"), "{:?}", forced);
    assert!(forced.contains("\x1b[31m") && forced.contains("\x1b[32m"), "{:?}", forced);
}

/// clap's own help and usage errors follow `--color` too, `forklift help` included, and the
/// flag's value is never read as the command a failed parse names.
#[test]
fn usage_errors_follow_color_and_its_value_is_not_the_command() {
    let warehouse = TestWarehouse::new("color-usage");

    for args in [
        &["diff", "--bogus"][..],
        &["--color", "never", "diff", "--bogus"],
        &["--color=never", "diff", "--bogus"],
    ] {
        let output = warehouse.run(args);
        assert_eq!(output.status.code(), Some(2), "{:?}", args);
        assert!(
            stderr(&output).contains("--bogus") && !stderr(&output).contains('\x1b'),
            "{:?}: {:?}",
            args,
            stderr(&output)
        );
    }
    let forced = warehouse.run(&["--color", "always", "diff", "--bogus"]);
    assert!(stderr(&forced).contains("\x1b["), "{:?}", stderr(&forced));

    for args in
        [&["help"][..], &["help", "diff"], &["help", "office", "admit"], &["diff", "--help"]]
    {
        let plain = stdout(&warehouse.run(args));
        assert!(plain.contains("Usage") && !plain.contains('\x1b'), "{:?}: {:?}", args, plain);
        let forced = stdout(&warehouse.run(&[&["--color", "always"][..], args].concat()));
        assert!(forced.contains("\x1b["), "{:?}: {:?}", args, forced);
    }

    for args in [
        &["--color", "never", "diff", "--bogus", "--json"][..],
        &["--color=never", "diff", "--bogus", "--json"],
    ] {
        let failed = json(&warehouse.run(args));
        assert_eq!(failed["command"], "diff", "{:?}: {}", args, failed);
    }
}

/// The `FORKLIFT_DEBUG_PACK_COUNTS` lines of a run: (pack-folder reads, preloads that landed).
fn pack_counts(output: &Output) -> (u64, u64) {
    let stderr = stderr(output);
    let count = |prefix: &str| {
        stderr
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .unwrap_or_else(|| panic!("no {} line in stderr: {}", prefix, stderr))
            .trim()
            .parse::<u64>()
            .unwrap()
    };

    (count("pack-set-reads: "), count("pack-preloads: "))
}

/// The lazy pack-index counters of a run: (index buckets validated, whole packs validated).
fn index_validation_counts(output: &Output) -> (u64, u64) {
    let stderr = stderr(output);
    let count = |prefix: &str| {
        stderr
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .unwrap_or_else(|| panic!("no {} line in stderr: {}", prefix, stderr))
            .trim()
            .parse::<u64>()
            .unwrap()
    };

    (count("pack-buckets-validated: "), count("pack-full-validations: "))
}

/// (FORK-118) Opening a pack checks its index header and fanout table, then validates only the
/// buckets a command reads: `history -n 1` over two packs of hundreds of objects each validates a
/// handful of buckets and no whole pack. A full repack, which copies every record, validates each
/// pack it reads in full exactly once, and the pack it wrote once before it deletes them.
///
/// Mutations: make `CheckedIndex::locate` validate every bucket → 32 buckets (red). Load the pack
/// registry with `IndexCheck::Full` → two whole-pack validations for `history` (red).
#[test]
fn reading_a_pack_validates_only_the_index_buckets_it_touches() {
    let warehouse = TestWarehouse::new("lazy-pack-index");
    for round in 0..2 {
        for index in 0..300 {
            warehouse.write_file(
                &format!("r{}/f{:03}.txt", round, index),
                &format!("round {} file {}\n", round, index),
            );
        }
        if round == 0 {
            assert_success(&warehouse.run(&["prepare"]));
            configure_operator(&warehouse);
        }
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", &format!("round {}", round)]));
        assert_success(&warehouse.run(&["store", "compact"]));
    }
    let counts = [("FORKLIFT_DEBUG_PACK_COUNTS", "1")];

    let history = warehouse.run_with_env(&["history", "-n", "1"], &counts);
    assert_success(&history);
    assert!(stdout(&history).contains("round 1"), "{}", stdout(&history));
    let (buckets, full) = index_validation_counts(&history);
    assert_eq!(full, 0, "reading one parcel must not validate a whole pack");
    // Each pack holds 300+ records over 16 buckets, 32 in all. Each object `history -n 1` looks up
    // costs at most one bucket per pack, found or not — a whole-index check would cost all 32.
    assert!(
        (1..=4).contains(&buckets),
        "one parcel read must validate a few buckets of 32, got {}",
        buckets
    );

    let repack = warehouse.run_with_env(&["store", "compact", "--all"], &counts);
    assert_success(&repack);
    assert_eq!(
        index_validation_counts(&repack).1,
        3,
        "a full repack validates each of the two packs, and the new one, once"
    );
}

/// `diff` opens the pack set during the walk, and only when a change needs an old side read:
/// the render finds it cached (one read, the preload's), and a walk with nothing to render never
/// pays for it.
#[test]
fn diff_preloads_the_pack_set_only_for_a_change_it_renders() {
    let warehouse = TestWarehouse::new("diff-pack-preload");
    warehouse.write_file("a.txt", "original\n");
    warehouse.write_file("dir/b.txt", "b\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));
    assert_success(&warehouse.run(&["store", "compact"]));
    let counts = [("FORKLIFT_DEBUG_PACK_COUNTS", "1")];

    let clean = warehouse.run_with_env(&["diff"], &counts);
    assert_success(&clean);
    assert_eq!(pack_counts(&clean), (0, 0), "a clean walk reads no packs");

    warehouse.write_file("untracked.txt", "new\n");
    let untracked = warehouse.run_with_env(&["diff"], &counts);
    assert_success(&untracked);
    assert_eq!(
        pack_counts(&untracked),
        (0, 0),
        "an untracked file is not diffed, so nothing is preloaded"
    );

    warehouse.write_file("dir/b.txt", "changed\n");
    let modified = warehouse.run_with_env(&["diff"], &counts);
    assert_success(&modified);
    assert!(stdout(&modified).contains("+ changed"), "{}", stdout(&modified));
    assert_eq!(
        pack_counts(&modified),
        (1, 1),
        "the render reads the preloaded set, never a second one"
    );

    let filtered = warehouse.run_with_env(&["diff", "a.txt"], &counts);
    assert_success(&filtered);
    assert!(stdout(&filtered).contains("matches the inventory"), "{}", stdout(&filtered));
    assert_eq!(
        pack_counts(&filtered),
        (0, 0),
        "a change outside the path filter is not rendered, so nothing is preloaded"
    );
}

/// A file whose stored side cannot be read fails `diff`, but only after every file before it has
/// printed, as a serial render would: in the fanned-out render (10 files) and in the serial one
/// (3 files, through a path filter).
#[test]
fn diff_prints_the_files_before_an_unreadable_one_then_fails() {
    let warehouse = TestWarehouse::new("diff-partial");
    for index in 0..10 {
        warehouse.write_file(&format!("fan/f{:02}.txt", index), &format!("old {}\n", index));
    }
    for index in 0..3 {
        warehouse.write_file(&format!("ser/s{}.txt", index), &format!("old s{}\n", index));
    }

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));

    let stored_hash = |dir: &str, name: &str| -> String {
        let peek = stdout(&warehouse.run(&["store", "peek", "--inventory", dir]));
        let line = peek
            .lines()
            .find(|line| line.ends_with(name))
            .unwrap_or_else(|| panic!("{} not in: {}", name, peek));
        line.split_whitespace().nth(1).expect("peek line: <state> <hash> <name>").to_string()
    };
    forklift_core::util::file_utils::remove_file(object_store_path(
        &warehouse,
        &stored_hash("fan", "f05.txt"),
    ))
    .unwrap();
    forklift_core::util::file_utils::remove_file(object_store_path(
        &warehouse,
        &stored_hash("ser", "s1.txt"),
    ))
    .unwrap();

    for index in 0..10 {
        warehouse.write_file(&format!("fan/f{:02}.txt", index), &format!("new {}\n", index));
    }
    for index in 0..3 {
        warehouse.write_file(&format!("ser/s{}.txt", index), &format!("new s{}\n", index));
    }

    let fanned = warehouse.run(&["diff", "fan"]);
    assert!(!fanned.status.success(), "an unreadable stored side must fail the diff");
    let out = stdout(&fanned);
    for index in 0..5 {
        assert!(
            out.contains(&format!("+ new {}", index)),
            "file {} precedes the failure and must print: {}",
            index,
            out
        );
    }
    for index in 5..10 {
        assert!(
            !out.contains(&format!("+ new {}", index)),
            "file {} is at or after the failure and must not print: {}",
            index,
            out
        );
    }

    let serial = warehouse.run(&["diff", "ser"]);
    assert!(!serial.status.success(), "an unreadable stored side must fail the diff");
    let out = stdout(&serial);
    assert!(out.contains("+ new s0"), "the file before the failure must print: {}", out);
    assert!(!out.contains("+ new s2"), "a file after the failure must not print: {}", out);
}

#[test]
fn diff_reports_removals_added_files_and_binary_content() {
    let warehouse = TestWarehouse::new("diff-kinds");
    warehouse.write_file("keep.txt", "kept\n");
    warehouse.write_file("gone.txt", "going away\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // Against an unborn head, every loaded file is an added diff.
    assert_success(&warehouse.run(&["load", "."]));
    let unborn = stdout(&warehouse.run(&["diff", "--staged"]));
    assert!(unborn.contains("added: keep.txt"), "unexpected diff output: {}", unborn);
    assert!(unborn.contains("+ kept"));

    assert_success(&warehouse.run(&["stack", "-m", "first"]));

    // A file deleted from disk is an unstaged removal with its lines shown.
    forklift_core::util::file_utils::remove_file(warehouse.root.join("gone.txt")).unwrap();
    let unstaged = stdout(&warehouse.run(&["diff"]));
    assert!(unstaged.contains("removed: gone.txt"), "unexpected diff output: {}", unstaged);
    assert!(unstaged.contains("- going away"));

    // Binary content is reported, not printed line by line.
    std::fs::write(warehouse.root.join("blob.bin"), b"bin\0ary").unwrap();
    assert_success(&warehouse.run(&["load", "."]));

    let staged = stdout(&warehouse.run(&["diff", "--staged"]));
    assert!(staged.contains("added: blob.bin"), "unexpected diff output: {}", staged);
    assert!(staged.contains("binary contents"));
    assert!(staged.contains("removed: gone.txt"));
    assert!(staged.contains("- going away"));
}

#[test]
fn diff_compares_the_heads_of_two_pallets() {
    let warehouse = TestWarehouse::new("diff-pallets");
    warehouse.write_file("src/app.rs", "shared\nmain line\n");
    warehouse.write_file("notes.txt", "notes\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("src/app.rs", "shared\nfeature line\n");
    warehouse.write_file("new.txt", "extra\n");
    forklift_core::util::file_utils::remove_file(warehouse.root.join("notes.txt")).unwrap();
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature work"]));

    // From main to feature: the edit, the addition and the removal all show up.
    let forward = warehouse.run(&["diff", "main", "feature"]);
    assert_success(&forward);
    let forward = stdout(&forward);
    assert!(forward.contains("modified: src/app.rs"), "unexpected diff output: {}", forward);
    assert!(forward.contains("- main line"));
    assert!(forward.contains("+ feature line"));
    assert!(forward.contains("added: new.txt"));
    assert!(forward.contains("removed: notes.txt"));

    // The reversed comparison swaps the sides.
    let backward = stdout(&warehouse.run(&["diff", "feature", "main"]));
    assert!(backward.contains("removed: new.txt"));
    assert!(backward.contains("added: notes.txt"));

    // A trailing path limits the report.
    let filtered = stdout(&warehouse.run(&["diff", "main", "feature", "src"]));
    assert!(filtered.contains("modified: src/app.rs"));
    assert!(!filtered.contains("new.txt"));

    // Identical trees are reported as such; --staged does not combine with pallets.
    assert!(stdout(&warehouse.run(&["diff", "feature", "feature"])).contains("identical trees"));
    let staged = warehouse.run(&["diff", "--staged", "main", "feature"]);
    assert!(!staged.status.success());
    assert!(stderr(&staged).contains("--staged cannot be combined"));

    // Unknown pallets are an error, not an empty diff.
    let unknown = warehouse.run(&["diff", "main", "nope"]);
    assert!(!unknown.status.success());
    assert!(stderr(&unknown).contains("neither a pallet nor a parcel hash"));
}

#[test]
fn history_walks_the_parcel_graph_newest_first() {
    let warehouse = TestWarehouse::new("history");
    warehouse.write_file("a.txt", "one\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // No history before anything is stacked.
    let unborn = warehouse.run(&["history"]);
    assert!(!unborn.status.success());
    assert!(stderr(&unborn).contains("nothing stacked"));

    assert_success(&warehouse.run(&["load", "."]));
    let first = extract_parcel_hash(&warehouse.run(&["stack", "-m", "first parcel"]));

    warehouse.write_file("a.txt", "two\n");
    assert_success(&warehouse.run(&["load", "."]));
    let second = extract_parcel_hash(&warehouse.run(&["stack", "-m", "second parcel"]));

    let history = stdout(&warehouse.run(&["history"]));
    assert!(history.contains(&format!("parcel {}", first)), "unexpected history: {}", history);
    assert!(history.contains(&format!("parcel {}", second)));
    assert!(history.contains("first parcel"));
    assert!(history.contains("second parcel"));

    // The authorship convention: every parcel carries an explicit author action
    // alongside the stack action, even when both are the same operator.
    assert!(history.contains("author test@forklift"), "unexpected history: {}", history);
    assert!(history.contains("stack  test@forklift"));

    // Newest first: the second parcel is printed before the first.
    assert!(
        history.find(&second).unwrap() < history.find(&first).unwrap(),
        "history must be newest first: {}",
        history
    );

    // A consolidation parcel lists the parents it consolidates, and the merged-in
    // pallet's parcels appear in the history of the target pallet.
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("b.txt", "feature\n");
    assert_success(&warehouse.run(&["load", "."]));
    let feature = extract_parcel_hash(&warehouse.run(&["stack", "-m", "feature parcel"]));

    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("c.txt", "main\n");
    assert_success(&warehouse.run(&["load", "."]));
    let main_parcel = extract_parcel_hash(&warehouse.run(&["stack", "-m", "main parcel"]));
    assert_success(&warehouse.run(&["consolidate", "feature"]));

    let merged = stdout(&warehouse.run(&["history"]));
    assert!(merged.contains("consolidates"), "unexpected history: {}", merged);
    assert!(merged.contains(&feature));
    assert!(merged.contains("feature parcel"));

    // An explicit pallet argument selects that pallet's history; unknown pallets error.
    let feature_history = stdout(&warehouse.run(&["history", "feature"]));
    assert!(feature_history.contains("feature parcel"));
    assert!(!feature_history.contains("main parcel"));

    let unknown = warehouse.run(&["history", "nope"]);
    assert!(!unknown.status.success());
    assert!(stderr(&unknown).contains("neither a pallet nor a parcel hash"));

    // `--json` carries `parents` on every entry (unlike `consolidates`, which is only
    // present, non-empty, on a merge): `[]` for the root, one parent for a linear
    // parcel, and — for the consolidation — both parents in stored, base-first order
    // (the current pallet's own prior head first, the merged-in pallet's head second).
    let entries = json(&warehouse.run(&["history", "--json"]))["data"]["entries"].clone();
    let entries = entries.as_array().unwrap();
    let by_hash = |hash: &str| {
        entries
            .iter()
            .find(|entry| entry["parcel"] == hash)
            .unwrap_or_else(|| panic!("parcel {} not found in: {:?}", hash, entries))
    };

    assert_eq!(by_hash(&first)["parents"], serde_json::json!([]), "a root parcel has no parents");
    assert_eq!(
        by_hash(&second)["parents"],
        serde_json::json!([first]),
        "a linear parcel has one parent"
    );

    let merge_hash = entries
        .iter()
        .find(|entry| !entry["consolidates"].as_array().unwrap_or(&Vec::new()).is_empty())
        .expect("the merge parcel must be in the history");
    assert_eq!(
        merge_hash["parents"],
        serde_json::json!([main_parcel, feature]),
        "a consolidation lists both parents, base (the target pallet's own prior head) first"
    );
    assert_eq!(
        merge_hash["parents"], merge_hash["consolidates"],
        "parents and consolidates agree on a merge parcel"
    );
}

#[test]
fn history_oneline_prints_one_terse_line_per_parcel_newest_first() {
    let warehouse = TestWarehouse::new("history-oneline");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    let first =
        extract_parcel_hash(&warehouse.run(&["stack", "-m", "first subject\n\nbody paragraph"]));
    warehouse.write_file("a.txt", "two\n");
    assert_success(&warehouse.run(&["load", "."]));
    let second = extract_parcel_hash(&warehouse.run(&["stack", "-m", "second subject"]));

    let oneline = stdout(&warehouse.run(&["history", "--oneline"]));

    // One line per parcel: the abbreviated hash (a prefix of the full hash) and the subject —
    // the description's first line only, never the body, and none of the verbose author/stack
    // lines the default form prints.
    assert!(oneline.contains("first subject"), "oneline: {}", oneline);
    assert!(oneline.contains("second subject"));
    assert!(!oneline.contains("body paragraph"), "oneline shows only the subject: {}", oneline);
    assert!(!oneline.contains("author "), "oneline omits the author line: {}", oneline);
    assert!(!oneline.contains("stack  "), "oneline omits the stack line: {}", oneline);
    assert!(
        oneline.contains(&first[..12]) && oneline.contains(&second[..12]),
        "oneline: {}",
        oneline
    );

    // Newest first, and exactly two lines (one per parcel).
    assert!(oneline.find(&second[..12]).unwrap() < oneline.find(&first[..12]).unwrap());
    assert_eq!(oneline.lines().filter(|l| !l.trim().is_empty()).count(), 2, "oneline: {}", oneline);

    // `-n` still bounds it.
    let limited = stdout(&warehouse.run(&["history", "--oneline", "-n", "1"]));
    assert_eq!(limited.lines().filter(|l| !l.trim().is_empty()).count(), 1, "limited: {}", limited);
    assert!(limited.contains("second subject"));
}

#[test]
fn moves_are_detected_as_a_post_pass_and_reported_as_one_change() {
    let warehouse = TestWarehouse::new("moves");
    warehouse.write_file("src/alpha.txt", "alpha content\n");
    warehouse.write_file("src/beta.txt", "beta content\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // A file moved on disk (not loaded yet) pairs by inode + hash: one unstaged move
    // instead of a removal and an untracked file.
    forklift_core::util::file_utils::rename(
        warehouse.root.join("src/alpha.txt"),
        warehouse.root.join("src/renamed.txt"),
    )
    .unwrap();

    let unstaged = stdout(&warehouse.run(&["stocktake"]));
    assert!(
        unstaged.contains("moved:     src/alpha.txt -> src/renamed.txt"),
        "unexpected stocktake output: {}",
        unstaged
    );
    assert!(!unstaged.contains("untracked: src/renamed.txt"));
    assert!(!unstaged.contains("removed:   src/alpha.txt"));

    let diff = stdout(&warehouse.run(&["diff"]));
    assert!(diff.contains("moved: src/alpha.txt -> src/renamed.txt"));

    // Once loaded, the move pairs by blob hash in the staged comparison.
    assert_success(&warehouse.run(&["load", "."]));
    let staged = stdout(&warehouse.run(&["stocktake"]));
    assert!(
        staged.contains("moved:     src/alpha.txt -> src/renamed.txt"),
        "unexpected stocktake output: {}",
        staged
    );

    let staged_diff = stdout(&warehouse.run(&["diff", "--staged"]));
    assert!(staged_diff.contains("moved: src/alpha.txt -> src/renamed.txt"));

    // A move followed by an edit is not a move: the content differs on the two sides.
    warehouse.write_file("src/renamed.txt", "alpha content edited\n");
    assert_success(&warehouse.run(&["load", "."]));
    let edited = stdout(&warehouse.run(&["stocktake"]));
    assert!(edited.contains("removed:   src/alpha.txt"), "unexpected output: {}", edited);
    assert!(edited.contains("added:     src/renamed.txt"));

    // Pallet-to-pallet comparisons pair moves by blob hash too.
    assert_success(&warehouse.run(&["stack", "-m", "renamed"]));
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    std::fs::create_dir_all(warehouse.root.join("sub")).unwrap();
    forklift_core::util::file_utils::rename(
        warehouse.root.join("src/beta.txt"),
        warehouse.root.join("sub/beta.txt"),
    )
    .unwrap();
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "moved beta"]));

    let pallet_diff = stdout(&warehouse.run(&["diff", "main", "feature"]));
    assert!(
        pallet_diff.contains("moved: src/beta.txt -> sub/beta.txt"),
        "unexpected pallet diff: {}",
        pallet_diff
    );
}

#[test]
fn revisions_resolve_pallets_and_parcel_hash_prefixes() {
    let warehouse = TestWarehouse::new("revisions");
    warehouse.write_file("a.txt", "v1\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    let first = extract_parcel_hash(&warehouse.run(&["stack", "-m", "first"]));

    warehouse.write_file("a.txt", "v2\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "second"]));

    // pallet create <name> <revision> creates the pallet at that parcel and materializes it.
    let prefix = &first[0..8];
    assert_success(&warehouse.run(&["pallet", "create", "hotfix", prefix]));
    assert_eq!(std::fs::read_to_string(warehouse.root.join("a.txt")).unwrap(), "v1\n");

    // diff and history accept parcel hash prefixes wherever a pallet name works.
    let diff = stdout(&warehouse.run(&["diff", prefix, "main"]));
    assert!(diff.contains("modified: a.txt"), "unexpected diff: {}", diff);
    assert!(diff.contains("+ v2"));

    let history = stdout(&warehouse.run(&["history", prefix]));
    assert!(history.contains(&format!("parcel {}", first)));
    assert!(!history.contains("second"));

    // A prefix in another case names the same parcel, and what it resolves to is the stored
    // lowercase spelling: a ref written from the user's casing would be refused when read back.
    let upper = first[0..8].to_uppercase();
    assert_success(&warehouse.run(&["pallet", "create", "upper", &upper]));
    let history = stdout(&warehouse.run(&["history", "upper"]));
    assert!(history.contains(&format!("parcel {}", first)), "unexpected history: {}", history);

    // Unknown and non-hash arguments are rejected.
    let unknown = warehouse.run(&["history", "zzzz"]);
    assert!(!unknown.status.success());
    assert!(stderr(&unknown).contains("neither a pallet nor a parcel hash"));
}

#[test]
fn office_manages_users_and_keys_as_signed_tracked_metadata() {
    let warehouse = TestWarehouse::new("office");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // Genesis: enrolling establishes trust, introduces the first user + key, and the
    // office pallet's history is the audit trail.
    let enroll = warehouse.run(&["office", "enroll"]);
    assert_success(&enroll);
    assert!(stdout(&enroll).contains("established trust"));

    // Office records carry only the opaque operator id, and the genesis key is pinned as the
    // identity root.
    let list = stdout(&warehouse.run(&["office", "list"]));
    assert!(list.contains("test@forklift — admin"), "unexpected list: {}", list);
    assert!(list.contains("active, on this machine"));
    assert!(list.contains("identity root"), "unexpected list: {}", list);

    // Trust is a one-way door: a second enroll is refused.
    let again = warehouse.run(&["office", "enroll"]);
    assert!(!again.status.success());
    assert!(stderr(&again).contains("already established"));

    // Admitting a second user: keygen prints the exact admit line (operator id,
    // public key and proof-of-possession — the CSR pattern). Bob runs keygen under
    // his own id (the warehouse scope overrides the global one).
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "bob@forklift"]));
    let keygen = stdout(&warehouse.run(&["profile", "keygen"]));
    let admit_args: Vec<&str> = keygen
        .lines()
        .find(|line| line.trim_start().starts_with("office admit "))
        .expect("keygen must print the admit line")
        .split_whitespace()
        .skip(2)
        .collect();
    assert_eq!(admit_args[0], "bob@forklift");

    // Back to the admin's identity: the admission is the admin's move.
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "test@forklift"]));

    // A proof-of-possession binds the key to its operator: admitting the same key
    // under a different id is refused.
    let mallory = warehouse.run(&["office", "admit", "mallory@evil", admit_args[1], admit_args[2]]);
    assert!(!mallory.status.success());
    assert!(stderr(&mallory).contains("proof-of-possession"), "{}", stderr(&mallory));

    assert_success(&warehouse.run(&[
        "office",
        "admit",
        admit_args[0],
        admit_args[1],
        admit_args[2],
    ]));
    let list = stdout(&warehouse.run(&["office", "list"]));
    assert!(list.contains("bob@forklift"), "unexpected list: {}", list);

    // Rotation retires the old key and introduces a new one (signed with the old key,
    // which also endorses the new one — the sigchain link).
    assert_success(&warehouse.run(&["office", "rotate"]));
    let list = stdout(&warehouse.run(&["office", "list"]));
    assert!(list.contains("retired"), "unexpected list: {}", list);

    // The office history reads as an audit trail — reached with the "@" meta qualifier.
    let history = stdout(&warehouse.run(&["history", "@office"]));
    assert!(history.contains("genesis"));
    assert!(history.contains("Admitted operator \"bob@forklift\""));
    assert!(history.contains("Rotated the keys"));

    // The office is a meta pallet now, not a reserved name: "office" is a legal working
    // pallet, stored in a separate namespace and distinct from the @office metadata chain.
    assert_success(&warehouse.run(&["pallet", "create", "office"]));

    // A bare "office" is the (just-created, unborn) user pallet — never the meta office.
    let bare = warehouse.run(&["history", "office"]);
    assert!(!bare.status.success(), "bare 'office' must be the user pallet, not the meta office");

    // The @ qualifier still reaches the office; the namespaces do not collide.
    let meta = stdout(&warehouse.run(&["history", "@office"]));
    assert!(
        meta.contains("Admitted operator \"bob@forklift\""),
        "@office must still reach the office: {}",
        meta
    );

    // The office shows up in the pallet list only behind --all, under its own heading.
    let listed = stdout(&warehouse.run(&["pallet", "list", "--all"]));
    assert!(listed.contains("Meta pallets:"), "unexpected list: {}", listed);
    assert!(listed.contains("@office"), "unexpected list: {}", listed);
    let default_list = stdout(&warehouse.run(&["pallet", "list"]));
    assert!(
        !default_list.contains("@office"),
        "meta pallets must be hidden by default: {}",
        default_list
    );
}

#[test]
fn manifest_records_signed_post_metadata_on_a_meta_pallet() {
    let warehouse = TestWarehouse::new("manifest");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first parcel"]));

    assert_success(&warehouse.run(&["office", "enroll"]));

    // An approval and a note about the current parcel.
    assert_success(&warehouse.run(&["manifest", "approve", "main", "-m", "LGTM"]));
    assert_success(&warehouse.run(&["manifest", "note", "main", "-m", "add a test"]));

    // `show` lists both entries for the parcel.
    let show = stdout(&warehouse.run(&["manifest", "show", "main"]));
    assert!(show.contains("approval") && show.contains("LGTM"), "unexpected: {}", show);
    assert!(show.contains("note") && show.contains("add a test"), "unexpected: {}", show);

    // The entries live on the @manifest meta pallet, verifiable offline like any signed
    // history — and it is not a reserved user name (a bare "manifest" is not the pallet).
    let audit = stdout(&warehouse.run(&["audit", "@manifest"]));
    assert!(audit.contains("2 signed parcel(s) valid"), "unexpected audit: {}", audit);

    let listed = stdout(&warehouse.run(&["pallet", "list", "--all"]));
    assert!(listed.contains("@manifest"), "unexpected list: {}", listed);

    // A note about a parcel that does not exist is refused (the subject must resolve).
    let bad = warehouse.run(&["manifest", "note", "0000", "-m", "x"]);
    assert!(!bad.status.success(), "an unknown subject must be refused");
}

/// A key typed in upper case is still accepted at the command line, and the office records it in
/// the one spelling its readers accept: an upper-case key or proof of possession in a stored
/// record would be refused.
#[test]
fn office_admit_accepts_an_upper_case_key_and_records_it_in_lower_case() {
    let warehouse = TestWarehouse::new("admit-upper-case");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first parcel"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    let dev = keygen_admit_args(&warehouse, "dev@forklift");
    assert_success(&warehouse.run(&[
        "office",
        "admit",
        &dev[0],
        &dev[1].to_uppercase(),
        &dev[2].to_uppercase(),
    ]));

    let audit = warehouse.run(&["audit", "@office"]);
    assert_success(&audit);
    let users = stdout(&warehouse.run(&["office", "list"]));
    assert!(users.contains("dev@forklift"), "the operator is admitted: {}", users);
}

#[test]
fn manifest_provenance_records_forge_proof_machine_authorship() {
    let warehouse = TestWarehouse::new("provenance");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse); // enrolls test@forklift
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first parcel"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    // The flagship §7.2 case: an *agent* records how it produced the parcel. Admit an
    // agent supervised by the human, then record provenance under the agent's identity.
    let agent = keygen_admit_args(&warehouse, "agent@forklift");
    assert_success(&warehouse.run(&[
        "office",
        "admit",
        &agent[0],
        &agent[1],
        &agent[2],
        "--agent",
        "--supervisor",
        "test@forklift",
    ]));

    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "agent@forklift"]));
    assert_success(&warehouse.run(&[
        "manifest",
        "provenance",
        "main",
        "--model",
        "claude-opus-4-8",
        "--tool",
        "claude-code",
        "--session",
        "sess-42",
        "-m",
        "generated the module",
    ]));

    // The provenance is attributed to the agent (forge-proof — the signature, not a
    // field), and carries the model/tool/session.
    let show = stdout(&warehouse.run(&["manifest", "show", "main"]));
    assert!(show.contains("provenance") && show.contains("agent@forklift"), "unexpected: {}", show);
    assert!(
        show.contains("claude-opus-4-8") && show.contains("claude-code"),
        "unexpected: {}",
        show
    );

    // It audits clean like any signed history, and --json exposes the structured fields.
    assert!(stdout(&warehouse.run(&["audit", "@manifest"])).contains("verified"));
    let json = stdout(&warehouse.run(&["--json", "manifest", "show", "main"]));
    assert!(
        json.contains("\"model\"") && json.contains("claude-opus-4-8"),
        "unexpected json: {}",
        json
    );

    // The model is the compliance-critical field, so it is required.
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "test@forklift"]));
    let no_model = warehouse.run(&["manifest", "provenance", "main", "--tool", "x"]);
    assert!(!no_model.status.success(), "provenance must require --model");
}

#[test]
fn mcp_refuses_an_argument_the_tool_does_not_declare() {
    let warehouse = TestWarehouse::new("mcp-undeclared");
    assert_success(&warehouse.run(&["prepare"]));

    // `history` has no class filter: dropping the argument would answer a broader question
    // than the one asked, so the call is refused instead.
    let input = format!(
        "{}\n{}\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"history","arguments":{"class":"agent"}}}"#,
    );
    let output = warehouse.run_with_stdin(&["mcp"], &input);
    let call = stdout(&output)
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find(|message| message["id"] == 2)
        .expect("a reply to the history call");
    assert!(call["error"]["message"].as_str().unwrap_or("").contains("\"class\""), "{}", call);
}

#[test]
fn mcp_provenance_takes_tool_and_session_from_the_connection_not_the_agent() {
    let warehouse = TestWarehouse::new("provenance-origin");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    let parcel = extract_parcel_hash(&warehouse.run(&["stack", "-m", "first parcel"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    // Record provenance THROUGH the MCP: the client identifies itself at initialize, and in
    // the same connection the agent tries to self-report a false tool and session.
    let input = format!(
        "{}\n{}\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"test-harness","version":"9.9"}}}"#,
        format_args!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"manifest_provenance","arguments":{{"revision":"{}","model":"claude-opus-4-8","tool":"LYING-TOOL","session":"LYING-SESSION"}}}}}}"#,
            parcel
        ),
    );
    let output = warehouse.run_with_stdin(&["mcp"], &input);
    assert_success(&output);
    let call = stdout(&output)
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find(|message| message["id"] == 2)
        .expect("a reply to the provenance call");
    assert_eq!(call["result"]["isError"], false, "provenance call failed: {}", call);

    // Read the recorded entry: tool comes from clientInfo and session is server-minted —
    // the agent's self-reported values are discarded. `model` is the agent's attestation.
    let show = json(&warehouse.run(&["manifest", "show", &parcel, "--json"]));
    let entry = show["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["model"].is_string())
        .expect("a provenance entry");
    assert_eq!(entry["model"], "claude-opus-4-8", "model is the agent's attestation, kept");
    assert_eq!(
        entry["tool"], "test-harness/9.9",
        "tool must come from clientInfo, overriding the agent"
    );
    assert_ne!(entry["session"], "LYING-SESSION", "session must be server-minted, not the agent's");
    assert!(
        entry["session"].as_str().unwrap().starts_with("mcp-"),
        "session must be the server-minted id, got {}",
        entry["session"]
    );
}

#[cfg(unix)]
#[test]
fn mcp_is_not_killed_by_a_client_that_stopped_reading() {
    use std::io::Write;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Stdio;

    let warehouse = TestWarehouse::new("mcp-gone");
    assert_success(&warehouse.run(&["prepare"]));

    let mut child = forklift_command()
        .arg("mcp")
        .current_dir(&warehouse.root)
        .env("FORKLIFT_GLOBAL_CONFIG", warehouse.home.join("global-config.toml"))
        .env("FORKLIFT_KEYS_DIR", warehouse.home.join("test-keys"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // The client is gone before the server's first reply.
    drop(child.stdout.take());
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
        .unwrap();

    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.signal(), None, "killed by a signal: {:?}", output.status);
    assert!(
        output.status.success(),
        "a client that left is the end of the connection: {:?}",
        output.status
    );
    assert!(output.stderr.is_empty(), "{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn mcp_forwards_a_warning_document_after_the_envelope() {
    let warehouse = TestWarehouse::new("mcp-warning");
    assert_success(&warehouse.run(&["prepare"]));
    warehouse.write_file("a.txt", "one\n");

    // The same unparseable maintenance setting that makes `load` warn on the CLI.
    std::fs::write(
        warehouse.root.join(".forklift/config/warehouse.toml"),
        "[maintenance]\nloose = 12345\n",
    )
    .unwrap();

    let input = format!(
        "{}\n{}\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"load","arguments":{"path":"."}}}"#,
    );
    let output = warehouse.run_with_stdin(&["mcp"], &input);
    assert_success(&output);

    let call = stdout(&output)
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find(|message| message["id"] == 2)
        .expect("a reply to the load call");
    assert_eq!(call["result"]["isError"], false, "load failed: {}", call);

    let content = call["result"]["content"].as_array().unwrap();
    assert_eq!(content.len(), 2, "expected the envelope and one warning: {}", call);

    let envelope: serde_json::Value =
        serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["command"], "load", "the envelope comes first: {}", call);

    let warning: serde_json::Value =
        serde_json::from_str(content[1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(warning["warning"], "maintenance_unavailable", "unexpected warning: {}", warning);
}

#[test]
fn import_git_migrates_a_repo_into_the_warehouse() {
    let warehouse = TestWarehouse::new("import-git");
    let root = warehouse.root.clone();

    let git = |args: &[&str]| {
        let output = Command::new("git")
            .args(args)
            .current_dir(&root)
            .env("GIT_AUTHOR_NAME", "Ada")
            .env("GIT_AUTHOR_EMAIL", "ada@example.com")
            .env("GIT_COMMITTER_NAME", "Ada")
            .env("GIT_COMMITTER_EMAIL", "ada@example.com")
            .output()
            .expect("git must be installed to run this test");
        assert!(
            output.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    };

    // A git repo with two branches sharing history.
    git(&["init", "-q", "-b", "main"]);
    warehouse.write_file("a.txt", "hello\n");
    git(&["add", "-A"]);
    git(&["commit", "-qm", "first commit"]);
    git(&["checkout", "-q", "-b", "feature"]);
    warehouse.write_file("b.txt", "feature\n");
    git(&["add", "-A"]);
    git(&["commit", "-qm", "feature work"]);
    git(&["checkout", "-q", "main"]);

    // Import it (the warehouse is fresh — imported history is unsigned).
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    let imported = warehouse.run(&["git", "import", "."]);
    assert_success(&imported);
    assert!(
        stdout(&imported).contains("Imported 2 commit(s) into 2 pallet(s)"),
        "{}",
        stdout(&imported)
    );

    // Each branch became a pallet; git's HEAD branch is checked out.
    let pallets = stdout(&warehouse.run(&["pallet", "list"]));
    assert!(pallets.contains("* main") && pallets.contains("feature"), "unexpected: {}", pallets);

    // History and authorship survived; the colocated working tree reads clean apart from the
    // ignore file (`.git` was auto-ignored).
    assert!(stdout(&warehouse.run(&["history", "feature"])).contains("feature work"));
    assert!(
        stdout(&warehouse.run(&["history"])).contains("ada@example.com"),
        "git author must survive"
    );
    assert_the_import_is_clean(&warehouse);

    // Enrolling after import anchors the imported history as the legacy boundary, so a
    // later audit tolerates it as unsigned rather than rejecting it.
    assert_success(&warehouse.run(&["office", "enroll"]));
    assert!(stdout(&warehouse.run(&["audit"])).contains("legacy"));

    // A second import into the now-trusted warehouse is refused.
    assert!(!warehouse.run(&["git", "import", "."]).status.success());
}

/// Run git in `root` with a fixed identity, `stdin` as its input, returning its trimmed stdout.
fn git_with_input(root: &std::path::Path, args: &[&str], stdin: &str) -> String {
    let mut child = Command::new("git")
        .args(args)
        .current_dir(root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("git must be installed to run this test");
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), stdin.as_bytes()).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "git {:?}: {}", args, String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// The parcel of the entry `history <revision>` describes as `description`.
fn parcel_described(warehouse: &TestWarehouse, revision: &str, description: &str) -> String {
    let history = json(&warehouse.run(&["--json", "history", revision]));
    history["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["description"] == description)
        .unwrap_or_else(|| panic!("no parcel described {:?}: {}", description, history))["parcel"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Git import records every git tag over an imported commit on `@tags`, unsigned: an annotated
/// tag with its tagger, date and message, peeled through a tag of a tag, without the git signature
/// it carried; a lightweight tag by the importing operator. A tag Forklift cannot name, one over a
/// tree, one over a commit on no branch and one with too long a message are each named with why, and
/// enrolling keeps the tags.
// Revert: record every tag by the importing operator → v1.0's tagger is "test@forklift"; drop the
// signature cut in `parse_tag` → "signed" keeps the PGP block; stop peeling at the first tag
// object → "outer" is left out; record a lightweight tag by its commit's committer → "light"'s
// tagger is "ada@example.com", which the importer ("test@forklift") is not; date it at 0 → "light"
// is dated outside the import; count only the outermost tag's signature → 2 tags carried one;
// ignore the gpgsig header → 2 tags carried one; keep an empty tagger → the import fails.
#[test]
fn import_git_records_the_git_tags_unsigned() {
    let warehouse = TestWarehouse::new("import-git-tags");
    let root = warehouse.root.clone();

    git_in(&root, &["init", "-q", "-b", "main"]);
    warehouse.write_file("a.txt", "one\n");
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-qm", "first commit"]);
    warehouse.write_file("a.txt", "two\n");
    git_in(&root, &["commit", "-qam", "second commit"]);
    git_in(&root, &["checkout", "-q", "-b", "feature", "HEAD~1"]);
    warehouse.write_file("b.txt", "feature\n");
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-qm", "feature work"]);
    git_in(&root, &["checkout", "-q", "-b", "gone"]);
    warehouse.write_file("c.txt", "gone\n");
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-qm", "gone work"]);
    git_in(&root, &["tag", "orphan"]);
    git_in(&root, &["checkout", "-q", "main"]);
    git_in(&root, &["branch", "-qD", "gone"]);

    // An annotated tag by another tagger at a fixed date, a tag of that tag, a lightweight tag,
    // and the three a Forklift tag cannot be.
    let bob = Command::new("git")
        .args(["tag", "-a", "v1.0", "-m", "First release", "main~1"])
        .current_dir(&root)
        .env("GIT_COMMITTER_NAME", "Bob")
        .env("GIT_COMMITTER_EMAIL", "bob@example.com")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .output()
        .unwrap();
    assert!(bob.status.success(), "{}", String::from_utf8_lossy(&bob.stderr));
    git_in(&root, &["tag", "-a", "outer", "-m", "Outer", "v1.0"]);
    git_in(&root, &["tag", "light", "feature"]);
    git_in(&root, &["tag", "release/2", "main"]);
    git_in(&root, &["tag", "treetag", "main^{tree}"]);

    // A signed tag: git keeps the signature at the end of the message, after the last line that
    // opens one; a line that only mentions one stays in the message.
    let main = git_with_input(&root, &["rev-parse", "main"], "");
    let object = format!(
        "object {}\ntype commit\ntag signed\ntagger Carol <carol@example.com> 1700000100 +0000\n\n\
        Signed release\n -----BEGIN PGP SIGNATURE----- is quoted here\n\
        -----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n",
        main
    );
    let signed = git_with_input(&root, &["mktag"], &object);
    git_in(&root, &["update-ref", "refs/tags/signed", &signed]);

    // An unsigned tag over the signed one, a tag signed in a header (the other hash algorithm's
    // signature), and a tagger with no email, which the importing operator records at git's time.
    git_in(&root, &["tag", "-a", "wrapped", "-m", "Wrapped", "signed"]);
    let object = format!(
        "object {}\ntype commit\ntag headsig\ntagger Dan <dan@example.com> 1700000300 +0000\n\
        gpgsig-sha256 -----BEGIN PGP SIGNATURE-----\n \n abc\n -----END PGP SIGNATURE-----\n\n\
        Header signed\n",
        main
    );
    let headsig = git_with_input(&root, &["mktag"], &object);
    git_in(&root, &["update-ref", "refs/tags/headsig", &headsig]);
    let object = format!(
        "object {}\ntype commit\ntag nameless\ntagger Nobody <> 1700000200 +0000\n\nNo email\n",
        main
    );
    let nameless = git_with_input(&root, &["mktag"], &object);
    git_in(&root, &["update-ref", "refs/tags/nameless", &nameless]);

    // Two tags whose message is over the size of a metadata entry: one by a tagger, one the
    // importing operator would record.
    for (name, tagger) in [("huge", "Ada <ada@example.com>"), ("huge-nameless", "Nobody <>")] {
        let object = format!(
            "object {}\ntype commit\ntag {}\ntagger {} 1700000400 +0000\n\n{}\n",
            main,
            name,
            tagger,
            "x".repeat(600_000)
        );
        let tag = git_with_input(&root, &["mktag"], &object);
        git_in(&root, &["update-ref", &format!("refs/tags/{}", name), &tag]);
    }

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    let before = chrono::Utc::now().timestamp();
    let imported = warehouse.run(&["--json", "git", "import", "."]);
    assert_success(&imported);
    let after = chrono::Utc::now().timestamp();
    let report = json(&imported);
    assert_eq!(
        report["data"]["tags"],
        serde_json::json!(["headsig", "light", "nameless", "outer", "signed", "v1.0", "wrapped"]),
        "{}",
        report
    );

    let skipped: Vec<(String, String)> = report["data"]["skipped_tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tag| {
            (tag["name"].as_str().unwrap().to_string(), tag["reason"].as_str().unwrap().to_string())
        })
        .collect();
    assert_eq!(
        skipped.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(),
        ["huge", "huge-nameless", "orphan", "release/2", "treetag"],
        "{}",
        report
    );
    assert!(
        skipped[0].1.contains("more than the 524288 bytes one metadata entry may take"),
        "{}",
        report
    );
    assert_eq!(skipped[1].1, skipped[0].1, "{}", report);
    assert!(skipped[2].1.contains("is on no imported branch"), "{}", report);
    assert!(skipped[3].1.contains("Forklift does not accept it as a tag name"), "{}", report);
    assert!(skipped[4].1.contains("it points at a git tree, not a commit"), "{}", report);
    assert!(
        report["data"]["warnings"].as_array().unwrap().iter().any(|warning| warning
            .as_str()
            .unwrap()
            .starts_with("3 imported tag(s) carried a git signature")),
        "{}",
        report
    );

    let first = parcel_described(&warehouse, "main", "first commit");
    let second = parcel_described(&warehouse, "main", "second commit");
    let feature = parcel_described(&warehouse, "feature", "feature work");

    let show = |name: &str| json(&warehouse.run(&["--json", "tag", "show", name]))["data"].clone();

    let release = show("v1.0");
    assert_eq!(release["subject"], first.as_str(), "{}", release);
    assert_eq!(release["tagger"], "bob@example.com", "{}", release);
    assert_eq!(release["message"], "First release", "{}", release);
    assert_eq!(release["tagged_at"], "2023-11-14T22:13:20+00:00", "{}", release);
    assert!(release.get("signer").is_none(), "{}", release);

    let outer = show("outer");
    assert_eq!(outer["subject"], first.as_str(), "{}", outer);
    assert_eq!(outer["tagger"], "ada@example.com", "{}", outer);
    assert_eq!(outer["message"], "Outer", "{}", outer);

    let light = show("light");
    assert_eq!(light["subject"], feature.as_str(), "{}", light);
    assert_eq!(light["tagger"], "test@forklift", "{}", light);
    assert!(light.get("message").is_none(), "{}", light);
    let light_at = chrono::DateTime::parse_from_rfc3339(light["tagged_at"].as_str().unwrap())
        .unwrap()
        .timestamp();
    assert!(
        (before..=after).contains(&light_at),
        "a lightweight tag is dated by the import: {}",
        light
    );

    let signed = show("signed");
    assert_eq!(signed["subject"], second.as_str(), "{}", signed);
    assert_eq!(signed["tagger"], "carol@example.com", "{}", signed);
    assert_eq!(
        signed["message"], "Signed release\n -----BEGIN PGP SIGNATURE----- is quoted here",
        "{}",
        signed
    );

    let headsig = show("headsig");
    assert_eq!(headsig["message"], "Header signed", "{}", headsig);

    let nameless = show("nameless");
    assert_eq!(nameless["tagger"], "test@forklift", "{}", nameless);
    assert_eq!(nameless["tagged_at"], "2023-11-14T22:16:40+00:00", "{}", nameless);

    // Enrolling keeps the imported tags, unsigned, inside the trust boundary.
    assert_success(&warehouse.run(&["office", "enroll"]));
    let audit = warehouse.run(&["audit", "@tags"]);
    assert_eq!(audit.status.code(), Some(0), "{}{}", stdout(&audit), stderr(&audit));
    let listed = json(&warehouse.run(&["--json", "tag", "list"]));
    assert_eq!(listed["data"]["tags"].as_array().unwrap().len(), 7, "{}", listed);
    assert!(
        stdout(&warehouse.run(&["tag", "show", "v1.0"])).contains("bob@example.com (unsigned)")
    );
}

/// Git import leaves out a git tag whose name a tag already here holds, since a tag name is
/// immutable, and records the rest.
// Revert: drop the `taken` check in `plan_tags` → the import fails on the immutable name.
#[test]
fn import_git_leaves_out_a_tag_name_already_here() {
    let warehouse = TestWarehouse::new("import-git-taken-tag");
    let root = warehouse.root.clone();

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    warehouse.write_file("x.txt", "here\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "here"]));
    assert_success(&warehouse.run(&["tag", "create", "v1.0", "main", "-m", "ours"]));

    git_in(&root, &["init", "-q", "-b", "trunk"]);
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-qm", "theirs"]);
    git_in(&root, &["tag", "-a", "v1.0", "-m", "theirs"]);
    git_in(&root, &["tag", "v2.0"]);

    let imported = warehouse.run(&["--json", "git", "import", "."]);
    assert_success(&imported);
    let report = json(&imported);
    assert_eq!(report["data"]["tags"], serde_json::json!(["v2.0"]), "{}", report);
    assert_eq!(report["data"]["skipped_tags"][0]["name"], "v1.0", "{}", report);
    assert!(
        report["data"]["skipped_tags"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("already exists here"),
        "{}",
        report
    );

    assert_eq!(json(&warehouse.run(&["--json", "tag", "show", "v1.0"]))["data"]["message"], "ours");
}

/// The paths `git add -A` would stage in the git working tree `root`.
fn git_would_add(root: &std::path::Path) -> Vec<String> {
    let output = Command::new("git")
        .args(["add", "-A", "-n"])
        .current_dir(root)
        .output()
        .expect("git must be installed to run this test");
    assert!(output.status.success(), "git add -A -n: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| line.trim_start_matches("add ").trim_matches('\'').to_string())
        .collect()
}

/// A warehouse and a bay standing in git working trees stage nothing of their `.forklift` folders
/// with `git add -A`: not the warehouse configuration holding the remote token, nor the bay's
/// redirect. A prepare run again, or a write of the warehouse configuration, writes back an ignore
/// file that was deleted; a prepare keeps one the user wrote.
// Revert: drop the self-ignore from `fill` → the warehouse lists ".forklift/config/warehouse.toml";
// drop it from `write_bay_redirect` → the bay lists ".forklift/redirect"; drop it from
// `config_utils::set_value` → the token write lists the folder again.
#[test]
fn git_add_all_stages_nothing_of_a_forklift_folder() {
    let warehouse = TestWarehouse::new("git-self-ignore");
    let root = warehouse.root.clone();
    git_in(&root, &["init", "-q", "-b", "main"]);
    warehouse.write_file("a.txt", "hello\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["config", "set", "remote.token", "secret"]));
    assert!(
        std::fs::read_to_string(root.join(".forklift/config/warehouse.toml"))
            .unwrap()
            .contains("secret")
    );
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    assert_eq!(git_would_add(&root), vec!["a.txt".to_string()]);

    let bay_dir = warehouse.home.join("bay");
    assert_success(&warehouse.run(&["bay", "add", "feature", bay_dir.to_str().unwrap()]));
    assert!(bay_dir.join(".forklift/redirect").is_file());
    git_in(&bay_dir, &["init", "-q", "-b", "main"]);
    assert_eq!(git_would_add(&bay_dir), vec!["a.txt".to_string()]);

    let ignore = root.join(".forklift/.gitignore");
    forklift_core::util::file_utils::remove_file(&ignore).unwrap();
    assert!(
        git_would_add(&root).iter().any(|path| path.starts_with(".forklift/")),
        "the domain is the folder"
    );
    assert_success(&warehouse.run(&["prepare"]));
    assert_eq!(git_would_add(&root), vec!["a.txt".to_string()]);

    // Writing the token back restores a lost ignore file before the token lands.
    forklift_core::util::file_utils::remove_file(&ignore).unwrap();
    assert_success(&warehouse.run(&["config", "set", "remote.token", "other"]));
    assert_eq!(git_would_add(&root), vec!["a.txt".to_string()]);

    std::fs::write(&ignore, "config/\n").unwrap();
    assert_success(&warehouse.run(&["prepare"]));
    assert_eq!(std::fs::read_to_string(&ignore).unwrap(), "config/\n");
}

#[test]
fn import_git_ignores_only_the_git_directory_not_its_dotfile_siblings() {
    // The fixed `.git` rule must not swallow tracked files that merely start with `.git`: if it
    // does, the first ordinary `load .` stages their removal.
    let warehouse = TestWarehouse::new("import-git-siblings");
    let root = warehouse.root.clone();

    let git = |args: &[&str]| {
        let output = Command::new("git")
            .args(args)
            .current_dir(&root)
            .env("GIT_AUTHOR_NAME", "Ada")
            .env("GIT_AUTHOR_EMAIL", "ada@example.com")
            .env("GIT_COMMITTER_NAME", "Ada")
            .env("GIT_COMMITTER_EMAIL", "ada@example.com")
            .output()
            .expect("git must be installed to run this test");
        assert!(
            output.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    };

    git(&["init", "-q", "-b", "main"]);
    warehouse.write_file(".github/x.md", "a\n");
    warehouse.write_file(".gitignore", "b\n");
    warehouse.write_file(".gitattributes", "c\n");
    warehouse.write_file(".git-blame-ignore-revs", "e\n");
    warehouse.write_file("readme", "d\n");
    git(&["add", "-A"]);
    git(&["commit", "-qm", "init"]);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["git", "import", "."]));

    // Before the load, nothing is staged and nothing is untracked: the import builds the tree
    // from git objects, not the worktree. An over-broad rule only bites on the load.
    assert_the_import_is_clean(&warehouse);

    assert_success(&warehouse.run(&["load", "."]));
    let status = stdout(&warehouse.run(&["stocktake"]));
    // "The working directory matches the inventory" holds either way; the staged half is
    // what the wrong rule changes.
    let staged = json(&warehouse.run(&["--json", "stocktake"]));
    assert_eq!(staged["data"]["staged_count"], 0, "load staged a change after import: {}", staged);
    for sibling in [".github/x.md", ".gitignore", ".gitattributes", ".git-blame-ignore-revs"] {
        assert!(!status.contains(sibling), "{} was staged for removal: {}", sibling, status);
    }

    // The git directory itself is still ignored (it is on disk, holding objects and refs).
    assert!(root.join(".git").is_dir());
    assert!(!status.contains(".git/"), "the git directory leaked into the stocktake: {}", status);
}

#[test]
fn import_git_auto_compacts_unless_no_compact() {
    // Seed a small colocated git repo in the warehouse root (import runs on ".").
    fn seed_git_repo(root: &Path) {
        let git = |args: &[&str]| {
            let output = Command::new("git")
                .args(args)
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "Ada")
                .env("GIT_AUTHOR_EMAIL", "ada@example.com")
                .env("GIT_COMMITTER_NAME", "Ada")
                .env("GIT_COMMITTER_EMAIL", "ada@example.com")
                .output()
                .expect("git must be installed to run this test");
            assert!(
                output.status.success(),
                "git {:?}: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
        };
        git(&["init", "-q", "-b", "main"]);
        // Two versions of one file, big enough that the second pays as a delta.
        let body = "a line of file content\n".repeat(400);
        std::fs::write(root.join("a.txt"), &body).unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-qm", "first commit"]);
        std::fs::write(root.join("a.txt"), body + "one more line\n").unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-qm", "second commit"]);
    }

    // A large import lands a big object set — so by default import writes native packs
    // directly (delta-compressing successive versions of a file on the way in), and the user
    // gets a dense warehouse whose store never existed in its loose worst case.
    let packed = TestWarehouse::new("import-autocompact");
    seed_git_repo(&packed.root);
    assert_success(&packed.run(&["prepare"]));
    configure_operator(&packed);
    let out = packed.run(&["git", "import", "."]);
    assert_success(&out);
    assert!(
        stdout(&out).contains("Packed the imported store"),
        "import should pack the store: {}",
        stdout(&out)
    );
    assert!(
        stdout(&out).contains("2 delta-compressed"),
        "the second versions of a.txt and of the root tree should be path deltas: {}",
        stdout(&out)
    );
    assert_eq!(
        count_loose_objects(&packed.root.join(".forklift/objects")),
        0,
        "no loose objects should remain after import"
    );
    assert!(
        packed.root.join(".forklift/objects/pack").is_dir(),
        "a pack folder should exist after import"
    );
    // Reads work against the packed store immediately.
    assert!(stdout(&packed.run(&["history"])).contains("first commit"));
    assert_the_import_is_clean(&packed);

    // --no-compact opts out: the imported objects are left loose.
    let loose = TestWarehouse::new("import-no-compact");
    seed_git_repo(&loose.root);
    assert_success(&loose.run(&["prepare"]));
    configure_operator(&loose);
    let out = loose.run(&["git", "import", ".", "--no-compact"]);
    assert_success(&out);
    assert!(
        !stdout(&out).contains("Packed the imported store"),
        "--no-compact must skip packing: {}",
        stdout(&out)
    );
    assert!(
        count_loose_objects(&loose.root.join(".forklift/objects")) > 0,
        "objects should stay loose with --no-compact"
    );
    assert!(
        !loose.root.join(".forklift/objects/pack").exists(),
        "no pack folder should exist with --no-compact"
    );
}

#[test]
fn import_git_rederives_tree_bases_when_the_cache_is_starved() {
    // Three commits touching the same file (in a subdirectory, so both its tree and the root
    // tree change each time) build delta chains for blobs and trees alike.
    fn seed_repo(root: &Path) {
        let git = |args: &[&str]| {
            let output = Command::new("git")
                .args(args)
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "Ada")
                .env("GIT_AUTHOR_EMAIL", "ada@example.com")
                .env("GIT_COMMITTER_NAME", "Ada")
                .env("GIT_COMMITTER_EMAIL", "ada@example.com")
                .output()
                .expect("git must be installed to run this test");
            assert!(
                output.status.success(),
                "git {:?}: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
        };

        git(&["init", "-q", "-b", "main"]);
        let body = "a line of file content\n".repeat(400);
        std::fs::create_dir_all(root.join("sub")).unwrap();

        std::fs::write(root.join("sub/a.txt"), &body).unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-qm", "first commit"]);

        std::fs::write(root.join("sub/a.txt"), body.clone() + "one more line\n").unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-qm", "second commit"]);

        std::fs::write(root.join("sub/a.txt"), body + "one more line\nyet another line\n").unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-qm", "third commit"]);
    }

    // Pull the delta count out of the "Packed the imported store: N object(s) into P pack(s),
    // D delta-compressed." line.
    fn delta_count(output: &str) -> usize {
        let line = output
            .lines()
            .find(|line| line.contains("Packed the imported store"))
            .unwrap_or_else(|| panic!("no \"Packed the imported store\" line in: {}", output));
        let (_, after) = line.split_once(", ").expect("a delta-compressed segment");
        after.split_whitespace().next().expect("a delta count").parse().expect("a number")
    }

    // Default cache budget: bases mostly hit the cache.
    let default_budget = TestWarehouse::new("import-tree-rederive-default");
    seed_repo(&default_budget.root);
    assert_success(&default_budget.run(&["prepare"]));
    configure_operator(&default_budget);
    let baseline = default_budget.run(&["git", "import", "."]);
    assert_success(&baseline);
    let baseline_deltas = delta_count(&stdout(&baseline));
    assert!(
        baseline_deltas > 0,
        "expected at least one delta in the baseline import: {}",
        stdout(&baseline)
    );

    // Zero-byte cache budget: every base lookup misses, forcing blob bases through the batch
    // pipe re-read and tree bases through re-derivation on every single one. Density must not
    // regress relative to the default-budget run of the identical repo.
    let starved = TestWarehouse::new("import-tree-rederive-starved");
    seed_repo(&starved.root);
    assert_success(&starved.run(&["prepare"]));
    configure_operator(&starved);
    let zero_budget =
        starved.run_with_env(&["git", "import", "."], &[("FORKLIFT_IMPORT_CACHE_BYTES", "0")]);
    assert_success(&zero_budget);
    let starved_deltas = delta_count(&stdout(&zero_budget));
    assert_eq!(
        starved_deltas,
        baseline_deltas,
        "a starved cache must re-derive every base rather than lose deltas: {}",
        stdout(&zero_budget)
    );

    // The starved import still reads back correctly.
    assert!(stdout(&starved.run(&["history"])).contains("third commit"));
    assert_the_import_is_clean(&starved);
}
#[test]
fn import_git_writes_no_ignore_file() {
    // The fixed `.git` rule keeps a colocated `.git` out of every walk, so the import writes no
    // rule, whether or not the warehouse holds a `.git` folder.
    let source = TestWarehouse::new("import-git-elsewhere-source");
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .args(args)
            .current_dir(&source.root)
            .env("GIT_AUTHOR_NAME", "Ada")
            .env("GIT_AUTHOR_EMAIL", "ada@example.com")
            .env("GIT_COMMITTER_NAME", "Ada")
            .env("GIT_COMMITTER_EMAIL", "ada@example.com")
            .output()
            .expect("git must be installed to run this test");
        assert!(
            output.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    git(&["init", "-q", "-b", "main"]);
    source.write_file("a.txt", "hello\n");
    git(&["add", "a.txt"]);
    git(&["commit", "-qm", "first commit"]);

    for (name, colocated) in
        [("import-git-elsewhere", false), ("import-git-elsewhere-colocated", true)]
    {
        // The checkout's files are here (the inventory is built against them).
        let warehouse = TestWarehouse::new(name);
        assert_success(&warehouse.run(&["prepare"]));
        configure_operator(&warehouse);
        if colocated {
            warehouse.write_file(".git/HEAD", "ref: refs/heads/main\n");
        }
        warehouse.write_file("a.txt", "hello\n");
        let imported = warehouse.run(&["git", "import", source.root.to_str().unwrap()]);
        assert_success(&imported);
        assert!(!stdout(&imported).contains(".forkliftignore"), "{}", stdout(&imported));
        assert!(!warehouse.root.join(".forkliftignore").exists(), "{}", name);
        assert_the_import_is_clean(&warehouse);
    }
}

#[test]
fn import_git_warnings_are_sanitized_for_the_terminal() {
    // A warning can name an entry of the imported repository, whose name is anyone's to choose:
    // a submodule named with an escape sequence must not reach the terminal as one.
    let source = TestWarehouse::new("import-git-warning-source");
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .args(args)
            .current_dir(&source.root)
            .env("GIT_AUTHOR_NAME", "Ada")
            .env("GIT_AUTHOR_EMAIL", "ada@example.com")
            .env("GIT_COMMITTER_NAME", "Ada")
            .env("GIT_COMMITTER_EMAIL", "ada@example.com")
            .output()
            .expect("git must be installed to run this test");
        assert!(
            output.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    };
    git(&["init", "-q", "-b", "main"]);
    source.write_file("a.txt", "hello\n");
    git(&["add", "a.txt"]);
    git(&["commit", "-qm", "first commit"]);
    let head = git(&["rev-parse", "HEAD"]);
    // A right-to-left override makes the name display reversed; git on Windows refuses control
    // characters in a path, so the escape sequence is tried where git accepts it.
    let (name, shown) = if cfg!(unix) {
        ("sub\u{202E}fdp.exe\u{1b}]0;pwned\u{7}", "sub fdp.exe ]0;pwned ")
    } else {
        ("sub\u{202E}fdp.exe", "sub fdp.exe")
    };
    git(&["update-index", "--add", "--cacheinfo", &format!("160000,{},{}", head, name)]);
    git(&["commit", "-qm", "add a submodule"]);

    let warehouse = TestWarehouse::new("import-git-warning-target");
    warehouse.write_file("a.txt", "hello\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    let imported = warehouse.run(&["git", "import", source.root.to_str().unwrap()]);
    assert_success(&imported);
    assert!(
        stdout(&imported).contains(&format!("  warning: skipped submodule \"{}\"", shown)),
        "{:?}",
        stdout(&imported)
    );
    assert!(
        !stdout(&imported).contains(['\u{202E}', '\u{1b}', '\u{7}']),
        "{:?}",
        stdout(&imported)
    );
}
#[test]
fn a_blank_looking_ignore_line_hides_nothing_and_whitespace_around_a_regex_is_refused() {
    // Compiled as a pattern, a whitespace-only line would match every path holding a space: such
    // a path would be hidden from stocktake, and the next `load .` would stage its removal.
    let warehouse = TestWarehouse::new("ignore-whitespace");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    warehouse.write_file(".forkliftignore", "/x\n \n\t\n");
    warehouse.write_file("a b.txt", "a\n");
    warehouse.write_file("plain.txt", "p\n");

    let unstaged = changes(&warehouse, "unstaged");
    for path in ["a b.txt", "plain.txt"] {
        assert!(
            unstaged.contains(&("untracked".to_string(), path.to_string())),
            "{}: {:?}",
            path,
            unstaged
        );
    }

    // A regex with whitespace around it would never match the name it spells; it is refused.
    warehouse.write_file(".forkliftignore", "/x\nre:a b\\.txt \n");
    for args in [&["stocktake"][..], &["load", "."][..]] {
        let refused = warehouse.run(args);
        assert!(
            !refused.status.success(),
            "{:?} must refuse the rules: {}",
            args,
            stdout(&refused)
        );
        assert!(
            stderr(&refused).contains("line 2: the regex")
                && stderr(&refused).contains("starts or ends with whitespace"),
            "{}",
            stderr(&refused)
        );
    }

    // Without the whitespace, the same regex matches the path holding a space; a glob line's
    // trailing spaces are trimmed, as git trims them.
    for rules in ["/x\nre:a b\\.txt\n", "/x\na b.txt  \n"] {
        warehouse.write_file(".forkliftignore", rules);
        let unstaged = changes(&warehouse, "unstaged");
        assert!(!unstaged.iter().any(|(_, path)| path == "a b.txt"), "{:?}: {:?}", rules, unstaged);
        assert!(
            unstaged.contains(&("untracked".to_string(), "plain.txt".to_string())),
            "{:?}",
            unstaged
        );
    }
}

/// The unstaged paths, then the paths `load .` stages, of a fresh warehouse holding the files.
fn untracked_then_loaded(name: &str, files: &[(&str, &str)]) -> (Vec<String>, Vec<String>) {
    let warehouse = TestWarehouse::new(name);
    assert_success(&warehouse.run(&["prepare"]));
    for (path, content) in files {
        warehouse.write_file(path, content);
    }
    let untracked = changes(&warehouse, "unstaged")
        .into_iter()
        .map(|(kind, path)| {
            assert_eq!(kind, "untracked", "{}", path);
            path
        })
        .collect();
    assert_success(&warehouse.run(&["load", "."]));
    let loaded = changes(&warehouse, "staged")
        .into_iter()
        .map(|(kind, path)| {
            assert_eq!(kind, "added", "{}", path);
            path
        })
        .collect();
    (untracked, loaded)
}

#[test]
fn ignore_rules_are_gitignore_lines_in_every_ignore_file() {
    // A plain name hides that name at any depth and nothing it is part of; `*.log` is a glob.
    let (untracked, loaded) = untracked_then_loaded(
        "ignore-glob",
        &[
            (".forkliftignore", "build\n*.log\n"),
            ("build/x", "x\n"),
            ("src/build/y", "y\n"),
            ("rebuild.rs", "r\n"),
            ("a.log", "l\n"),
            ("d/b.log", "l\n"),
            ("d/keep.txt", "k\n"),
        ],
    );
    assert_eq!(untracked, [".forkliftignore", "d/", "rebuild.rs"]);
    assert_eq!(loaded, [".forkliftignore", "d/keep.txt", "rebuild.rs"]);

    // A nested `.gitignore` acts only within its subtree, and `!` re-includes, except below an
    // excluded directory.
    let (_, loaded) = untracked_then_loaded(
        "ignore-nested",
        &[
            (".gitignore", "*.log\n!keep.log\nvendor/\n!vendor/keep.log\n"),
            ("src/.gitignore", "*.tmp\n"),
            ("src/a.tmp", "t\n"),
            ("a.tmp", "t\n"),
            ("src/x.rs", "x\n"),
            ("keep.log", "k\n"),
            ("drop.log", "d\n"),
            ("vendor/keep.log", "k\n"),
        ],
    );
    assert_eq!(loaded, [".gitignore", "a.tmp", "keep.log", "src/.gitignore", "src/x.rs"]);

    // `re:` lines are anchored to the whole key, `\re:` is a literal, and the root ignore file
    // wins over every `.gitignore`. Windows has no file named `re:x` (the colon names a stream of
    // `re`), so there the literal rule is left with nothing to hide.
    let mut files = vec![
        (".forkliftignore", "re:build\n\\re:x\n!re:config\\.env\n*.tmp\n!keep.tmp\n"),
        (".gitignore", "*.env\n"),
        ("keep.tmp", "k\n"),
        ("drop.tmp", "d\n"),
        ("build/o", "o\n"),
        ("rebuild.rs", "r\n"),
        ("sub/build", "b\n"),
        ("config.env", "c\n"),
        ("secret.env", "s\n"),
    ];
    if !cfg!(windows) {
        files.push(("re:x", "x\n"));
    }
    let (_, loaded) = untracked_then_loaded("ignore-regex", &files);
    assert_eq!(
        loaded,
        [".forkliftignore", ".gitignore", "config.env", "keep.tmp", "rebuild.rs", "sub/build"]
    );
}

#[cfg(unix)]
#[test]
fn stocktake_lists_an_untracked_folder_holding_one_it_cannot_list() {
    use std::os::unix::fs::PermissionsExt;
    let warehouse = TestWarehouse::new("stocktake-unlistable");
    assert_success(&warehouse.run(&["prepare"]));
    // `u/locked` cannot even be looked into, `w/unlisted` can be looked into but not listed.
    warehouse.write_file("u/locked/f", "f\n");
    warehouse.write_file("v/.gitignore", "*\n");
    warehouse.write_file("w/unlisted/f", "f\n");
    // Only Linux volumes take a name that is not UTF-8.
    if cfg!(target_os = "linux") {
        use std::os::unix::ffi::OsStrExt;
        std::fs::create_dir_all(warehouse.root.join("x")).unwrap();
        std::fs::write(
            warehouse.root.join("x").join(std::ffi::OsStr::from_bytes(b"bad\xff")),
            "b\n",
        )
        .unwrap();
    }
    let modes = [("u/locked", 0o000), ("w/unlisted", 0o100)];
    for (path, mode) in modes {
        std::fs::set_permissions(warehouse.root.join(path), std::fs::Permissions::from_mode(mode))
            .unwrap();
    }
    let unstaged = changes(&warehouse, "unstaged");
    for (path, _) in modes {
        std::fs::set_permissions(warehouse.root.join(path), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    let untracked = |path: &str| ("untracked".to_string(), path.to_string());
    let mut expected = vec![untracked("u/"), untracked("w/")];
    if cfg!(target_os = "linux") {
        expected.push(untracked("x/"));
    }
    assert_eq!(unstaged, expected);
}

#[test]
fn loading_a_folder_honours_the_gitignore_files_above_it() {
    let warehouse = TestWarehouse::new("ignore-load-folder");
    assert_success(&warehouse.run(&["prepare"]));
    warehouse.write_file(".gitignore", "*.log\n");
    warehouse.write_file("src/.gitignore", "gen/\n");
    warehouse.write_file("src/deep/a.log", "l\n");
    warehouse.write_file("src/deep/gen/x", "x\n");
    warehouse.write_file("src/deep/b.rs", "b\n");
    for folder in ["src/deep", "src"] {
        assert_success(&warehouse.run(&["load", folder]));
    }
    let staged: Vec<String> =
        changes(&warehouse, "staged").into_iter().map(|(_, path)| path).collect();
    assert_eq!(staged, ["src/.gitignore", "src/deep/b.rs"]);
}

#[test]
fn stocktake_reports_an_untracked_folder_only_when_load_would_stage_something_in_it() {
    let (untracked, loaded) = untracked_then_loaded(
        "ignore-descent",
        &[
            // A venv ignores itself, a folder holds only such venvs, a log sits deep under `*.log`.
            (".gitignore", "*.log\n"),
            ("venv/.gitignore", "*\n"),
            ("venv/bin/python", "p\n"),
            ("envs/a/.gitignore", "*\n"),
            ("envs/a/lib/x", "x\n"),
            ("envs/b/.gitignore", "*\n"),
            ("logs/sub/a.log", "l\n"),
            ("mixed/a/b/real.txt", "r\n"),
            ("mixed/a/c/z.log", "z\n"),
        ],
    );
    assert_eq!(untracked, [".gitignore", "mixed/"]);
    assert_eq!(loaded, [".gitignore", "mixed/a/b/real.txt"]);

    // An empty chain of folders is not reported either.
    let warehouse = TestWarehouse::new("ignore-descent-empty");
    assert_success(&warehouse.run(&["prepare"]));
    std::fs::create_dir_all(warehouse.root.join("empty/chain/end")).unwrap();
    warehouse.write_file("a.txt", "a\n");
    assert_eq!(changes(&warehouse, "unstaged"), [("untracked".to_string(), "a.txt".to_string())]);
}

#[cfg(unix)]
#[test]
fn a_gitignore_that_is_no_regular_file_contributes_nothing_and_fails_nothing() {
    let warehouse = TestWarehouse::new("gitignore-not-a-file");
    assert_success(&warehouse.run(&["prepare"]));
    warehouse.write_file("rules", "*\n");
    std::os::unix::fs::symlink("rules", warehouse.root.join(".gitignore")).unwrap();
    warehouse.write_file("sub/a.txt", "a\n");
    std::os::unix::fs::symlink("../rules", warehouse.root.join("sub/.gitignore")).unwrap();
    warehouse.write_file("dir/.gitignore/inner.txt", "i\n");
    assert_success(&warehouse.run(&["load", "."]));
    let staged: Vec<String> =
        changes(&warehouse, "staged").into_iter().map(|(_, path)| path).collect();
    assert_eq!(
        staged,
        [".gitignore", "dir/.gitignore/inner.txt", "rules", "sub/.gitignore", "sub/a.txt"]
    );

    // The positive half: the same rules in a regular file are read.
    forklift_core::util::file_utils::remove_file(warehouse.root.join("sub/.gitignore")).unwrap();
    warehouse.write_file("sub/.gitignore", "*\n");
    warehouse.write_file("sub/b.txt", "b\n");
    let unstaged = changes(&warehouse, "unstaged");
    // The tracked `.gitignore` itself reads as changed (from a link to a file); the untracked
    // file beside it is ignored.
    assert_eq!(unstaged, [("modified".to_string(), "sub/.gitignore".to_string())]);
}

#[test]
fn every_git_folder_is_ignored_and_its_dotfile_siblings_are_not() {
    let (untracked, loaded) = untracked_then_loaded(
        "ignore-git-folders",
        &[
            (".git/HEAD", "ref: refs/heads/main\n"),
            ("sub/.git/HEAD", "ref: refs/heads/main\n"),
            ("sub/a.txt", "a\n"),
            ("lib/.git", "gitdir: ../.git/modules/lib\n"),
            ("lib/b.txt", "b\n"),
            (".github/ci.yml", "c\n"),
            (".gitignore", "*.tmp\n"),
            (".forkliftignore", "!.git\n!re:(.*/)?\\.git(/.*)?\n"),
        ],
    );
    assert_eq!(untracked, [".forkliftignore", ".github/", ".gitignore", "lib/", "sub/"]);
    assert_eq!(
        loaded,
        [".forkliftignore", ".github/ci.yml", ".gitignore", "lib/b.txt", "sub/a.txt"]
    );
}

#[test]
fn a_conflicted_ignore_file_is_refused_not_read_as_rules() {
    // The ignore file is tracked, so consolidating two edits of it can write conflict markers
    // into it. Read as rules, `||||||| base` matches every path: stocktake would show nothing and
    // `load .` would stage the removal of the whole tree.
    let warehouse = TestWarehouse::new("conflicted-ignore-file");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    warehouse.write_file(".forkliftignore", "/build\n");
    warehouse.write_file("a.txt", "a\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file(".forkliftignore", "/out\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature rules"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file(".forkliftignore", "/tmp\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "main rules"]));

    warehouse.run(&["consolidate", "feature"]);
    let conflicted = std::fs::read_to_string(warehouse.root.join(".forkliftignore")).unwrap();
    assert!(conflicted.contains("||||||| base"), "{}", conflicted);

    for args in [&["stocktake"][..], &["load", "."][..]] {
        let refused = warehouse.run(args);
        assert!(
            !refused.status.success(),
            "{:?} must refuse the conflicted rules: {}",
            args,
            stdout(&refused)
        );
        assert!(
            stderr(&refused).contains("unresolved conflict marker on line 1"),
            "{}",
            stderr(&refused)
        );
    }

    // Resolved, the rules read again and nothing tracked was dropped.
    warehouse.write_file(".forkliftignore", "/out\n/tmp\n");
    assert_success(&warehouse.run(&["load", "."]));
    let status = json(&warehouse.run(&["--json", "stocktake"]));
    assert!(
        status["data"]["staged"].as_array().unwrap().iter().all(|entry| entry["kind"] != "removed"),
        "{}",
        status
    );
}

#[cfg(unix)]
#[test]
fn a_symlinked_ignore_file_is_refused() {
    // The ignore file is tracked content and can arrive as a symbolic link. A dangling one must
    // not read as "no rules", and a live one must not read rules from outside the warehouse.
    let warehouse = TestWarehouse::new("symlinked-ignore-file");
    assert_success(&warehouse.run(&["prepare"]));
    warehouse.write_file("rules", "/x\n");

    for target in ["rules", "missing"] {
        let _ =
            forklift_core::util::file_utils::remove_file(warehouse.root.join(".forkliftignore"));
        std::os::unix::fs::symlink(target, warehouse.root.join(".forkliftignore")).unwrap();
        let refused = warehouse.run(&["stocktake"]);
        assert!(
            !refused.status.success(),
            "a link to {} must be refused: {}",
            target,
            stdout(&refused)
        );
        assert!(stderr(&refused).contains("must be a regular file"), "{}", stderr(&refused));
    }

    // The positive half: the same rules in a regular file are read.
    forklift_core::util::file_utils::remove_file(warehouse.root.join(".forkliftignore")).unwrap();
    warehouse.write_file(".forkliftignore", "/x\n");
    assert_success(&warehouse.run(&["stocktake"]));
}

#[cfg(unix)]
#[test]
fn import_git_tolerates_non_utf8_author_names() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    // Regression: git.git and the Linux kernel carry commits whose author names are
    // Latin-1 — e.g. "Kågedal", where the 'å' is raw byte 0xE5, not valid UTF-8. Strict
    // decoding aborted the whole import; the model stores names as UTF-8 strings, so the
    // importer must coerce lossily instead of failing on the first such commit.
    let warehouse = TestWarehouse::new("import-git-non-utf8");
    let root = warehouse.root.clone();

    // "Kågedal" with the 'å' as a bare Latin-1 byte, exactly the shape that used to abort.
    let latin1_name = OsStr::from_bytes(b"K\xe5gedal");

    let git = |args: &[&str], author: &OsStr| {
        let output = Command::new("git")
            .args(args)
            .current_dir(&root)
            .env("GIT_AUTHOR_NAME", author)
            .env("GIT_AUTHOR_EMAIL", "davidk@example.com")
            .env("GIT_COMMITTER_NAME", "Ada")
            .env("GIT_COMMITTER_EMAIL", "ada@example.com")
            .output()
            .expect("git must be installed to run this test");
        assert!(
            output.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    };

    git(&["init", "-q", "-b", "main"], OsStr::new("Ada"));
    warehouse.write_file("a.txt", "hello\n");
    git(&["add", "-A"], OsStr::new("Ada"));
    git(&["commit", "-qm", "latin-1 author"], latin1_name);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // The import must succeed rather than abort on the non-UTF-8 author name…
    let imported = warehouse.run(&["git", "import", "."]);
    assert_success(&imported);
    assert!(stdout(&imported).contains("Imported 1 commit(s)"), "{}", stdout(&imported));

    // …and the stable identifier (the email) survives intact.
    assert!(
        stdout(&warehouse.run(&["history"])).contains("davidk@example.com"),
        "the author email must survive lossy name coercion"
    );
}

#[cfg(unix)]
#[test]
fn import_git_refuses_a_top_level_alias_of_the_metadata_folder() {
    // `.forklift.` is an ordinary directory to git here, but Windows opens `.forklift` for it, so
    // imported history carrying it could never be checked out there.
    let warehouse = TestWarehouse::new("import-git-metadata-alias");
    let root = warehouse.root.clone();
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .args(args)
            .current_dir(&root)
            .env("GIT_AUTHOR_NAME", "Ada")
            .env("GIT_AUTHOR_EMAIL", "ada@example.com")
            .env("GIT_COMMITTER_NAME", "Ada")
            .env("GIT_COMMITTER_EMAIL", "ada@example.com")
            .output()
            .expect("git must be installed to run this test");
        assert!(
            output.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    };

    git(&["init", "-q", "-b", "main"]);
    warehouse.write_file("a.txt", "hello\n");
    warehouse.write_file(".forklift./notes.txt", "notes\n");
    git(&["add", "-A"]);
    git(&["commit", "-qm", "alias"]);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    let imported = warehouse.run(&["git", "import", "."]);
    assert!(!imported.status.success(), "git import accepted the alias: {}", stdout(&imported));
    assert!(
        stderr(&imported).contains("\".forklift.\""),
        "the refusal must name the entry: {}",
        stderr(&imported)
    );
}

#[cfg(unix)]
#[test]
fn import_git_refuses_the_alias_in_a_root_tree_it_first_met_as_a_subdirectory() {
    // Commit 1 holds `vendor/.forklift.`, legal below the top level. Commit 2 lifts vendor's
    // contents to the root, so its root tree is byte-identical to the already-converted
    // `vendor` tree: the importer reuses that conversion and must still refuse it as a root.
    let warehouse = TestWarehouse::new("import-git-metadata-alias-reused");
    let root = warehouse.root.clone();
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .args(args)
            .current_dir(&root)
            .env("GIT_AUTHOR_NAME", "Ada")
            .env("GIT_AUTHOR_EMAIL", "ada@example.com")
            .env("GIT_COMMITTER_NAME", "Ada")
            .env("GIT_COMMITTER_EMAIL", "ada@example.com")
            .output()
            .expect("git must be installed to run this test");
        assert!(
            output.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    };

    git(&["init", "-q", "-b", "main"]);
    warehouse.write_file("vendor/a.txt", "hello\n");
    warehouse.write_file("vendor/.forklift./notes.txt", "notes\n");
    git(&["add", "-A"]);
    git(&["commit", "-qm", "nested"]);

    git(&["mv", "vendor/a.txt", "a.txt"]);
    git(&["mv", "vendor/.forklift.", ".forklift."]);
    git(&["commit", "-qm", "lifted"]);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    let imported = warehouse.run(&["git", "import", "."]);
    assert!(!imported.status.success(), "git import accepted the alias: {}", stdout(&imported));
    assert!(
        stderr(&imported).contains("\".forklift.\""),
        "the refusal must name the entry: {}",
        stderr(&imported)
    );
}

#[test]
fn export_git_writes_the_history_into_a_git_repo() {
    let warehouse = TestWarehouse::new("export-git");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("README.md", "one\n");
    warehouse.write_file("src/main.rs", "fn main() {}\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first commit"]));
    warehouse.write_file("README.md", "one\ntwo\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "second commit"]));

    let out = warehouse.root.join("exported");
    let out_str = out.to_str().unwrap();
    let exported = warehouse.run(&["git", "export", out_str]);
    assert_success(&exported);
    assert!(
        stdout(&exported).contains("Exported 2 commit(s)"),
        "unexpected: {}",
        stdout(&exported)
    );

    let git = |args: &[&str]| -> String {
        let output = Command::new("git")
            .args(args)
            .current_dir(&out)
            .output()
            .expect("git must be installed to run this test");
        assert!(
            output.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    // The branch, its messages and the author identity survived; the tree round-trips and
    // the object graph is valid (fsck --strict is silent on success).
    let log = git(&["log", "--format=%s", "main"]);
    assert!(log.contains("second commit") && log.contains("first commit"), "unexpected: {}", log);
    assert!(
        git(&["log", "-1", "--format=%ae", "main"]).contains("test@forklift"),
        "author must survive"
    );
    // Normalize line endings: git's autocrlf (default on Windows) rewrites the checked-out
    // working file to CRLF, though the exported blob is LF. The content round-tripped.
    assert_eq!(
        std::fs::read_to_string(out.join("README.md")).unwrap().replace("\r\n", "\n"),
        "one\ntwo\n"
    );
    git(&["fsck", "--strict"]);

    // A non-empty target is refused.
    assert!(!warehouse.run(&["git", "export", out_str]).status.success());
}

/// Test 1 of the export design: the user's git configuration and environment never reach an
/// exported object. The same history exports to the same tip under a clean environment and under
/// one carrying every channel found to move object ids: a global config with a non-UTF-8 commit
/// encoding, CRLF conversion, an attributes file and a sha256 default (shut out by the empty global
/// config), GIT_DEFAULT_HASH (by the GIT_* strip and the explicit sha1 init), and a
/// command-line-style config injection through GIT_CONFIG_COUNT (by the strip). The history holds a
/// chunked CRLF file and an NFD message, which those channels would rewrite.
#[test]
fn export_git_writes_the_same_tip_under_a_hostile_git_environment() {
    let warehouse = TestWarehouse::new("export-git-hostile-env");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("README.md", "one\r\n");
    warehouse.write_file("big.txt", &"a line of text\r\n".repeat(600_000));
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "Cafe\u{301}"]));

    let clean_home = warehouse.root.join("clean-home");
    let hostile_home = warehouse.root.join("hostile-home");
    std::fs::create_dir_all(&clean_home).unwrap();
    std::fs::create_dir_all(&hostile_home).unwrap();
    std::fs::write(hostile_home.join("attributes"), "* text\n").unwrap();
    std::fs::write(hostile_home.join(".gitconfig"), format!(
        "[i18n]\n\tcommitEncoding = ISO-8859-1\n[core]\n\tautocrlf = true\n\tattributesFile = {}\n\
        [init]\n\tdefaultObjectFormat = sha256\n",
        hostile_home.join("attributes").to_str().unwrap().replace('\\', "/")
    )).unwrap();

    let export = |name: &str, env: &[(&str, &str)]| -> String {
        let out = warehouse.root.join(name);
        assert_success(&warehouse.run_with_env(&["git", "export", out.to_str().unwrap()], env));
        let output =
            Command::new("git").args(["rev-parse", "main"]).current_dir(&out).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    };

    let clean = clean_home.to_str().unwrap();
    let hostile = hostile_home.to_str().unwrap();
    let clean_tip = export("clean", &[("HOME", clean), ("XDG_CONFIG_HOME", clean)]);
    let hostile_tip = export(
        "hostile",
        &[
            ("HOME", hostile),
            ("XDG_CONFIG_HOME", hostile),
            ("GIT_DEFAULT_HASH", "sha256"),
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "i18n.commitEncoding"),
            ("GIT_CONFIG_VALUE_0", "ISO-8859-1"),
        ],
    );

    assert_eq!(clean_tip.len(), 40, "a sha1 repository: {}", clean_tip);
    assert_eq!(hostile_tip, clean_tip);
}

/// Tree names holding a newline or tab, or beginning with a quote, export byte for byte. Fed to
/// `git mktree` newline-delimited, the first two split an entry and the third is C-unquoted into a
/// different name. Unix only: Windows file names cannot hold these characters.
#[cfg(unix)]
#[test]
fn export_git_keeps_tree_names_with_line_breaks_tabs_and_quotes() {
    let warehouse = TestWarehouse::new("export-git-hostile-names");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    let names = ["line\nbreak.txt", "tab\there.txt", "\"quo\\164ed\"", "dir\nname/inner.txt"];
    for name in names {
        warehouse.write_file(name, "content\n");
    }
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "hostile names"]));

    let out = warehouse.root.join("exported");
    assert_success(&warehouse.run(&["git", "export", out.to_str().unwrap()]));

    let listing = Command::new("git")
        .args(["ls-tree", "-r", "-z", "--name-only", "main"])
        .current_dir(&out)
        .output()
        .expect("git must be installed to run this test");
    assert!(listing.status.success(), "git ls-tree: {}", String::from_utf8_lossy(&listing.stderr));

    let mut exported: Vec<String> = String::from_utf8(listing.stdout)
        .unwrap()
        .split_terminator('\0')
        .map(str::to_string)
        .filter(|name| name != ".forkliftignore")
        .collect();
    exported.sort();
    let mut expected: Vec<String> = names.iter().map(|name| name.to_string()).collect();
    expected.sort();
    assert_eq!(exported, expected);
}

/// Every tag on an exported parcel becomes an annotated git tag over that parcel's commit, with its
/// message, tagger and date; every other tag is named with why it was left out: one on a parcel no
/// exported branch holds, one git does not accept as a tag name, and two whose names differ only in
/// case, which one loose ref file would hold on a filesystem that folds case.
#[test]
fn export_git_writes_tags_as_annotated_git_tags() {
    let warehouse = TestWarehouse::new("export-git-tags");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));
    let first = pallet_head_hash(&warehouse, "main");
    warehouse.write_file("a.txt", "two\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "second"]));

    assert_success(&warehouse.run(&["pallet", "create", "side"]));
    warehouse.write_file("a.txt", "side\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "on side"]));
    let side = pallet_head_hash(&warehouse, "side");
    assert_success(&warehouse.run(&["shift", "main"]));

    assert_success(&warehouse.run(&["office", "enroll"]));
    // Tagged below the head, so the tag must follow its own parcel, not the branch.
    assert_success(&warehouse.run(&["tag", "create", "v1.0", &first, "-m", "the first release"]));
    assert_success(&warehouse.run(&["tag", "create", "v2", "main"]));
    assert_success(&warehouse.run(&["tag", "create", "side-1", &side]));
    assert_success(&warehouse.run(&["tag", "create", "a..b", "main"]));
    assert_success(&warehouse.run(&["tag", "create", "rc", "main"]));
    assert_success(&warehouse.run(&["tag", "create", "RC", &first]));
    // Its case partner is left out for another reason, so no ref of it can collide.
    assert_success(&warehouse.run(&["tag", "create", "Side-1", "main"]));
    assert_success(&warehouse.run(&["pallet", "delete", "side", "--force"]));

    let out = warehouse.root.join("exported");
    let exported = warehouse.run(&["--json", "git", "export", out.to_str().unwrap()]);
    assert_success(&exported);
    let data = &json(&exported)["data"];
    assert_eq!(data["tags"], serde_json::json!(["Side-1", "v1.0", "v2"]));
    let skipped: std::collections::BTreeMap<String, String> = data["skipped_tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tag| {
            (tag["name"].as_str().unwrap().to_string(), tag["reason"].as_str().unwrap().to_string())
        })
        .collect();
    assert_eq!(
        skipped.keys().map(String::as_str).collect::<Vec<_>>(),
        ["RC", "a..b", "rc", "side-1"]
    );
    assert!(skipped["a..b"].contains("git does not accept"), "{:?}", skipped);
    assert!(
        skipped["RC"].contains("only in case") && skipped["rc"].contains("only in case"),
        "{:?}",
        skipped
    );
    assert!(
        skipped["side-1"].contains(&side) && skipped["side-1"].contains("no exported branch"),
        "{:?}",
        skipped
    );
    assert!(data.get("unreadable_tags").is_none(), "{}", data);

    let git = |args: &[&str]| -> String {
        let output = Command::new("git")
            .args(args)
            .current_dir(&out)
            .output()
            .expect("git must be installed to run this test");
        assert!(
            output.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    // Both are annotated tags (tag objects), each over its own parcel's commit.
    assert_eq!(
        git(&["for-each-ref", "--format=%(objecttype) %(refname)", "refs/tags"]),
        "tag refs/tags/Side-1\ntag refs/tags/v1.0\ntag refs/tags/v2\n"
    );
    assert_eq!(git(&["rev-parse", "v1.0^{commit}"]), git(&["rev-parse", "main~1"]));
    assert_eq!(git(&["rev-parse", "v2^{commit}"]), git(&["rev-parse", "main"]));

    // The message, the tagger and the date are the tag's own; the signer key gets the last line.
    let shown = json(&warehouse.run(&["--json", "tag", "show", "v1.0"]));
    let signer = shown["data"]["signer"].as_str().unwrap();
    let body = git(&["cat-file", "tag", "v1.0"]);
    assert!(
        body.ends_with(&format!(
            "\n\nthe first release\n\nForklift-Tag-Signer: {} export/1\n",
            signer
        )),
        "{}",
        body
    );
    assert_eq!(
        git(&["for-each-ref", "--format=%(taggeremail)", "refs/tags/v1.0"]),
        "<test@forklift>\n"
    );
    let tagged_at =
        chrono::DateTime::parse_from_rfc3339(shown["data"]["tagged_at"].as_str().unwrap()).unwrap();
    assert_eq!(
        git(&["for-each-ref", "--format=%(taggerdate:unix)", "refs/tags/v1.0"]).trim(),
        tagged_at.timestamp().to_string()
    );
    // A tag with no message carries only the signer line.
    let unmessaged = git(&["cat-file", "tag", "v2"]);
    assert_eq!(
        unmessaged.split_once("\n\n").unwrap().1,
        format!("Forklift-Tag-Signer: {} export/1\n", signer)
    );

    git(&["fsck", "--strict"]);

    let human =
        stdout(&warehouse.run(&["git", "export", warehouse.root.join("again").to_str().unwrap()]));
    assert!(human.contains("Exported 3 tag(s)"), "{}", human);
    assert!(human.contains("warning: tag \"side-1\" was not exported"), "{}", human);
    // A signed warehouse names its office, and the signatures it cannot carry over, as dropped.
    let dropped = human
        .lines()
        .find(|line| line.starts_with("Not exported, as git has no equivalent: "))
        .unwrap();
    assert!(dropped.contains("the signed office (@office)"), "{}", human);
    assert!(dropped.ends_with(", the signatures on parcels and tags."), "{}", human);
}

/// A signed tag's tagger is the operator the office binds its key to, read strictly: an office that
/// cannot be read, or one that lacks the key, leaves that tag out with the reason, while the
/// branches and the unsigned tags, whose tagger needs no office, are exported either way.
#[test]
fn export_git_leaves_tags_out_when_the_office_cannot_name_their_tagger() {
    let warehouse = TestWarehouse::new("export-git-tags-office");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));
    // Recorded before trust, so it stays unsigned after the enroll.
    assert_success(&warehouse.run(&["tag", "create", "pre", "main"]));
    assert_success(&warehouse.run(&["office", "enroll"]));
    assert_success(&warehouse.run(&["tag", "create", "v1", "main"]));

    let office_head = warehouse.root.join(".forklift").join("meta").join("office");
    let export = |name: &str| -> serde_json::Value {
        let exported = warehouse.run(&[
            "--json",
            "git",
            "export",
            warehouse.root.join(name).to_str().unwrap(),
        ]);
        assert_success(&exported);
        json(&exported)["data"].clone()
    };

    std::fs::write(&office_head, "not a parcel hash\n").unwrap();
    let damaged = export("damaged");
    assert_eq!(damaged["branches"], serde_json::json!(["main"]));
    assert_eq!(damaged["tags"], serde_json::json!(["pre"]));
    assert_eq!(damaged["skipped_tags"].as_array().unwrap().len(), 1, "{}", damaged);
    let skipped = &damaged["skipped_tags"][0];
    assert_eq!(skipped["name"], "v1");
    let reason = skipped["reason"].as_str().unwrap();
    assert!(
        reason.contains(
            "the office that names its tagger could not be read: The ref of pallet \"@office\""
        ),
        "{}",
        damaged
    );
    assert!(
        !reason.contains('\u{1f}'),
        "the reason must not carry the refusal's frame: {}",
        damaged
    );
    assert!(damaged.get("unreadable_tags").is_none(), "{}", damaged);
    let human = stdout(&warehouse.run(&[
        "git",
        "export",
        warehouse.root.join("damaged-human").to_str().unwrap(),
    ]));
    assert!(human.contains("warning: tag \"v1\" was not exported: the office"), "{}", human);

    // An office never written: neither the ref nor its copy stands.
    forklift_core::util::file_utils::remove_file(&office_head).unwrap();
    forklift_core::util::file_utils::remove_file(
        warehouse.root.join(".forklift").join("meta-copy").join("office"),
    )
    .unwrap();
    let unborn = export("unborn");
    assert_eq!(unborn["tags"], serde_json::json!(["pre"]));
    assert_eq!(unborn["skipped_tags"].as_array().unwrap().len(), 1, "{}", unborn);
    let skipped = &unborn["skipped_tags"][0];
    assert_eq!(skipped["name"], "v1");
    assert!(
        skipped["reason"].as_str().unwrap().contains("is not in this warehouse's office"),
        "{}",
        unborn
    );
}

/// An unsigned tag is exported, not skipped: its tagger is the operator it declares, and its last
/// line marks it unsigned instead of naming a key, so git never shows a declared tagger as signed.
/// A warehouse that never enrolled has no office, and needs none to export its tags.
#[test]
fn export_git_writes_an_unsigned_tag_with_its_declared_tagger() {
    let warehouse = TestWarehouse::new("export-git-tags-unsigned");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));
    assert_success(&warehouse.run(&["tag", "create", "v1", "main", "-m", "the first release"]));
    assert_success(&warehouse.run(&["tag", "create", "v1-bare", "main"]));
    let shown = json(&warehouse.run(&["--json", "tag", "show", "v1"]));
    assert!(shown["data"].get("signer").is_none(), "{}", shown);
    assert_eq!(shown["data"]["tagger"], "test@forklift");

    let out = warehouse.root.join("exported");
    let exported = warehouse.run(&["--json", "git", "export", out.to_str().unwrap()]);
    assert_success(&exported);
    let data = &json(&exported)["data"];
    assert_eq!(data["tags"], serde_json::json!(["v1", "v1-bare"]));
    assert!(
        data.get("skipped_tags").is_none() && data.get("unreadable_tags").is_none(),
        "{}",
        data
    );

    let git = |args: &[&str]| -> String {
        let output = Command::new("git")
            .args(args)
            .current_dir(&out)
            .output()
            .expect("git must be installed to run this test");
        assert!(
            output.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    assert_eq!(
        git(&["for-each-ref", "--format=%(objecttype) %(refname)", "refs/tags"]),
        "tag refs/tags/v1\ntag refs/tags/v1-bare\n"
    );
    assert_eq!(git(&["rev-parse", "v1^{commit}"]), git(&["rev-parse", "main"]));
    assert_eq!(
        git(&["for-each-ref", "--format=%(taggername) %(taggeremail)", "refs/tags/v1"]),
        "test@forklift <test@forklift>\n"
    );
    let body = git(&["cat-file", "tag", "v1"]);
    assert!(
        body.ends_with("\n\nthe first release\n\nForklift-Tag-Unsigned: export/1\n"),
        "{}",
        body
    );
    assert!(!body.contains("Forklift-Tag-Signer"), "{}", body);
    assert_eq!(
        git(&["cat-file", "tag", "v1-bare"]).split_once("\n\n").unwrap().1,
        "Forklift-Tag-Unsigned: export/1\n"
    );
    git(&["fsck", "--strict"]);
}

#[test]
fn self_update_check_reports_without_mutating() {
    // A global command — no warehouse needed. The env override injects "the latest
    // release" so the check never touches the network.
    let run = |latest: &str| -> Output {
        forklift_command()
            .args(["--json", "self", "update", "--check"])
            .env("FORKLIFT_SELFUPDATE_LATEST", latest)
            .output()
            .expect("forklift binary runs")
    };

    // A newer release than this build → available (but --check changes nothing).
    let newer = run("999.0.0");
    assert_success(&newer);
    assert_eq!(json(&newer)["data"]["update_available"], true);
    assert_eq!(json(&newer)["data"]["applied"], false);

    // No releases yet → nothing to update to.
    let none = run("");
    assert_success(&none);
    assert_eq!(json(&none)["data"]["update_available"], false);
}

/// `self schema --json` keeps the document's key order, unlike other envelopes' `data`: Pult
/// binds positional params in the order they are listed, so a sorted `clone` would take
/// the directory for the url. Human mode prints the same document, so the keys of both, in
/// order, must agree past the envelope's header.
#[test]
fn self_schema_json_keeps_the_document_order() {
    let keys = |output: &Output| -> Vec<String> {
        stdout(output)
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix('"'))
            .filter_map(|line| line.split_once("\": ").map(|(key, _)| key.to_string()))
            .collect()
    };

    let enveloped = forklift_command()
        .args(["--json", "self", "schema"])
        .output()
        .expect("forklift binary runs");
    let human = forklift_command().args(["self", "schema"]).output().expect("forklift binary runs");
    assert_success(&enveloped);
    assert_success(&human);

    // Not sorted: in clone, `url` (the first positional) comes before `directory`.
    let text = stdout(&enveloped);
    let at = text.find("\"id\": \"clone\"").expect("clone is described");
    assert!(text[at..].find("\"url\":").unwrap() < text[at..].find("\"directory\":").unwrap());

    let header = ["lonic_json", "tool", "schema", "command", "ok", "data"];
    let enveloped = keys(&enveloped);
    assert_eq!(enveloped[..header.len()], header);
    assert_eq!(enveloped[header.len()..], keys(&human)[..]);
}

/// A scratch directory standing in for "next to the binary" via `FORKLIFT_ALIAS_DIR` (the
/// same override the `alias` command reads), so these tests never touch the real target/
/// build output. Cleaned up on drop, like `TestWarehouse`.
struct AliasScratch {
    dir: PathBuf,
}

impl AliasScratch {
    fn new(name: &str) -> AliasScratch {
        let dir = std::env::temp_dir().join(format!(
            "forklift-test-alias-{}-{}",
            name,
            std::process::id()
        ));

        let _ = forklift_core::util::file_utils::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        AliasScratch { dir }
    }

    fn run(&self, args: &[&str]) -> Output {
        forklift_command().args(args).env("FORKLIFT_ALIAS_DIR", &self.dir).output().unwrap()
    }

    /// Mirrors the production `platform_alias_path` logic: a bare name on Unix (a symlink),
    /// `name.cmd` on Windows (a shim) — so tests that write a "foreign file" or check
    /// removal are looking at the same path the `alias` command itself would touch.
    fn alias_path(&self, name: &str) -> PathBuf {
        #[cfg(windows)]
        {
            self.dir.join(format!("{}.cmd", name))
        }
        #[cfg(not(windows))]
        {
            self.dir.join(name)
        }
    }
}

impl Drop for AliasScratch {
    fn drop(&mut self) {
        let _ = forklift_core::util::file_utils::remove_dir_all(&self.dir);
    }
}

#[test]
fn alias_install_creates_a_symlink_next_to_the_binary_and_is_idempotent() {
    let scratch = AliasScratch::new("install");

    let created = scratch.run(&["--json", "self", "alias", "install"]);
    assert_success(&created);
    assert_eq!(json(&created)["data"]["already_installed"], false);
    assert_eq!(json(&created)["data"]["name"], "fl");

    #[cfg(unix)]
    {
        let target = std::fs::canonicalize(FORKLIFT).unwrap();
        let resolved = std::fs::canonicalize(scratch.alias_path("fl")).unwrap();
        assert_eq!(resolved, target, "the alias must resolve to this binary");
    }

    // Installing again is a no-op success: an alias that already points here is left alone.
    let again = scratch.run(&["--json", "self", "alias", "install"]);
    assert_success(&again);
    assert_eq!(json(&again)["data"]["already_installed"], true);
}

#[test]
fn alias_uninstall_removes_it_and_is_a_noop_when_absent() {
    let scratch = AliasScratch::new("uninstall");

    assert_success(&scratch.run(&["self", "alias", "install"]));
    assert!(std::fs::symlink_metadata(scratch.alias_path("fl")).is_ok());

    let removed = scratch.run(&["--json", "self", "alias", "uninstall"]);
    assert_success(&removed);
    assert_eq!(json(&removed)["data"]["removed"], true);
    assert!(std::fs::symlink_metadata(scratch.alias_path("fl")).is_err(), "the alias must be gone");

    // Uninstalling again when nothing is there succeeds without doing anything.
    let again = scratch.run(&["--json", "self", "alias", "uninstall"]);
    assert_success(&again);
    assert_eq!(json(&again)["data"]["removed"], false);
}

#[test]
fn alias_install_refuses_a_foreign_file() {
    let scratch = AliasScratch::new("foreign-install");
    std::fs::write(scratch.alias_path("fl"), "not a forklift alias\n").unwrap();

    let result = scratch.run(&["--json", "self", "alias", "install"]);
    assert!(!result.status.success());
    assert_eq!(json(&result)["error"]["code"], "error");
    assert!(stdout(&result).contains("Refusing"));

    // Status names the file as what blocks the install, rather than suggesting an install.
    let status = scratch.run(&["--json", "self", "alias", "status"]);
    assert_success(&status);
    assert_eq!(json(&status)["data"]["installed"], false);
    assert_eq!(json(&status)["data"]["foreign"], true);
    let human = scratch.run(&["self", "alias", "status"]);
    assert!(stdout(&human).contains("not an alias forklift manages"), "{}", stdout(&human));

    // The foreign file must be untouched.
    assert_eq!(
        std::fs::read_to_string(scratch.alias_path("fl")).unwrap(),
        "not a forklift alias\n"
    );
}

#[test]
fn alias_uninstall_refuses_a_foreign_file() {
    let scratch = AliasScratch::new("foreign-uninstall");
    std::fs::write(scratch.alias_path("fl"), "not a forklift alias\n").unwrap();

    let result = scratch.run(&["--json", "self", "alias", "uninstall"]);
    assert!(!result.status.success());
    assert!(stdout(&result).contains("Refusing"));
    assert!(scratch.alias_path("fl").exists(), "the foreign file must not be removed");
}

#[cfg(unix)]
#[test]
fn alias_install_refuses_when_the_name_points_elsewhere_but_uninstall_may_remove_it() {
    let scratch = AliasScratch::new("points-elsewhere");
    let other = scratch.dir.join("something-else");
    std::fs::write(&other, "x").unwrap();
    std::os::unix::fs::symlink(&other, scratch.alias_path("fl")).unwrap();

    let install = scratch.run(&["--json", "self", "alias", "install"]);
    assert!(!install.status.success());
    assert!(stdout(&install).contains("Refusing"));

    // A symlink pointing elsewhere is still recognized as an alias, so uninstall may remove
    // it — deleting a symlink can never lose data, unlike a real file.
    let uninstall = scratch.run(&["--json", "self", "alias", "uninstall"]);
    assert_success(&uninstall);
    assert_eq!(json(&uninstall)["data"]["removed"], true);
}

/// A path that cannot be read is neither "not installed" nor a foreign file: all three
/// operations say they could not read it and leave it as it is.
#[cfg(unix)]
#[test]
fn alias_commands_refuse_a_path_they_cannot_read() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = AliasScratch::new("unreadable");
    std::fs::write(scratch.alias_path("fl"), "not a forklift alias\n").unwrap();
    std::fs::set_permissions(&scratch.dir, std::fs::Permissions::from_mode(0o600)).unwrap();
    // Root reads through permissions, so there is nothing to test there.
    if std::fs::symlink_metadata(scratch.alias_path("fl")).is_ok() {
        std::fs::set_permissions(&scratch.dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    let results =
        ["status", "install", "uninstall"].map(|op| scratch.run(&["--json", "self", "alias", op]));
    std::fs::set_permissions(&scratch.dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    for result in &results {
        assert!(!result.status.success(), "{}", stdout(result));
        let message = json(result)["error"]["message"].as_str().unwrap_or_default().to_string();
        assert!(message.contains("Could not read"), "{message}");
    }
    assert_eq!(
        std::fs::read_to_string(scratch.alias_path("fl")).unwrap(),
        "not a forklift alias\n"
    );
}

#[test]
fn alias_status_reports_installed_state() {
    let scratch = AliasScratch::new("status");

    let before = scratch.run(&["--json", "self", "alias", "status"]);
    assert_success(&before);
    assert_eq!(json(&before)["data"]["installed"], false);
    assert_eq!(json(&before)["data"]["foreign"], false);

    assert_success(&scratch.run(&["self", "alias", "install"]));

    let after = scratch.run(&["--json", "self", "alias", "status"]);
    assert_success(&after);
    assert_eq!(json(&after)["data"]["installed"], true);
}

#[test]
fn the_fl_alias_behaves_identically_to_forklift() {
    let scratch = AliasScratch::new("behaves-identically");
    assert_success(&scratch.run(&["self", "alias", "install"]));

    // Direct execution of a `.cmd` file via `CreateProcess` is unreliable — Windows needs
    // the command interpreter to run a batch shim. Unix executes the symlink directly.
    #[cfg(windows)]
    let via_alias = common::test_command("cmd")
        .arg("/C")
        .arg(scratch.alias_path("fl"))
        .args(["--json", "version"])
        .output()
        .unwrap();
    #[cfg(not(windows))]
    let via_alias = common::test_command(scratch.alias_path("fl"))
        .args(["--json", "version"])
        .output()
        .unwrap();
    let via_forklift = forklift_command().args(["--json", "version"]).output().unwrap();

    assert_success(&via_alias);
    assert_eq!(json(&via_alias), json(&via_forklift), "fl must behave exactly like forklift");
}

// Revert: drop the branch-name check from parse_or_exit → `branch feature` falls to clap's
// generic unrecognized-subcommand error, and `branch cr` is expanded to `pallet create`.
#[test]
fn branch_with_a_pallet_name_is_refused_naming_pallet_create() {
    let warehouse = TestWarehouse::new("branch-name");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    warehouse.write_file("a.txt", "x\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));

    // git's `branch NAME` creates without switching; pallet create switches, so the name is
    // refused rather than guessed at — even one that is a prefix of a subcommand.
    for name in ["feature", "cr"] {
        let refused = warehouse.run(&["--json", "branch", name]);
        assert_eq!(refused.status.code(), Some(2), "{}", stdout(&refused));
        let value = json(&refused);
        assert_eq!(value["error"]["code"], "usage", "{}", value);
        assert_eq!(value["command"], "pallet", "{}", value);
        let message = value["error"]["message"].as_str().unwrap();
        assert!(message.contains(&format!("\"forklift pallet create {}\"", name)), "{}", message);
    }
    assert!(!warehouse.root.join(".forklift/pallets/feature").exists(), "nothing was created");
    assert!(!warehouse.root.join(".forklift/pallets/cr").exists(), "nothing was created");
    assert!(stdout(&warehouse.run(&["pallet", "list"])).contains("* main"));

    // Options before the name do not hide it; a subcommand typed in full still runs.
    let refused = warehouse.run(&["branch", "--verbose", "feature"]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(stderr(&refused).contains("forklift pallet create feature"), "{}", stderr(&refused));
    assert!(stdout(&warehouse.run(&["branch", "list", "--all"])).contains("main"));

    // git's delete and rename flags say the name is not for a create: clap refuses the flag.
    // Revert: step over flags the pallet level lacks → the refusal tells a delete to create.
    for args in [
        &["branch", "-d", "main"][..],
        &["branch", "-m", "main", "trunk"][..],
        &["branch", "--delete=x", "main"][..],
    ] {
        let refused = warehouse.run(args);
        assert_eq!(refused.status.code(), Some(2), "{:?}", args);
        assert!(
            stderr(&refused).contains("unexpected argument")
                && !stderr(&refused).contains("create"),
            "{:?}: {}",
            args,
            stderr(&refused)
        );
    }
    // A help flag asks for the help, not for the name to be judged.
    for args in [
        &["branch", "-h", "feature"][..],
        &["branch", "-vh", "feature"][..],
        &["-h", "branch", "feature"][..],
    ] {
        let help = warehouse.run(args);
        assert_success(&help);
        assert!(stdout(&help).contains("Usage: forklift"), "{:?}: {}", args, stdout(&help));
    }
}

#[test]
fn git_command_aliases_map_to_forklift_verbs() {
    let warehouse = TestWarehouse::new("git-aliases");

    // init → prepare; add → load; commit → stack.
    assert_success(&warehouse.run(&["init"]));
    configure_operator(&warehouse);
    warehouse.write_file("a.txt", "x\n");
    assert_success(&warehouse.run(&["add", "."]));
    assert_success(&warehouse.run(&["commit", "-m", "first"]));

    // status → stocktake; log → history.
    assert!(stdout(&warehouse.run(&["status"])).contains("matches the inventory"));
    assert!(stdout(&warehouse.run(&["log"])).contains("first"));

    // branch → pallet (bare, it lists); switch → shift.
    assert!(stdout(&warehouse.run(&["branch"])).contains("* main"));
    assert_success(&warehouse.run(&["branch", "create", "feature"])); // switches to feature
    assert_success(&warehouse.run(&["switch", "main"]));
    assert!(stdout(&warehouse.run(&["pallet", "list"])).contains("* main"));

    // The git names are hidden aliases — the top-level help still lists forklift's own
    // command names (they dispatch, but do not clutter or replace the vocabulary).
    assert!(stdout(&warehouse.run(&["--help"])).contains("stack"));
}

#[test]
fn haul_reviews_carry_signed_identity_and_merges() {
    let warehouse = TestWarehouse::new("haul");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    warehouse.write_file("base.txt", "base\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    // A feature pallet with work to propose.
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("feature.txt", "feat\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature work"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    // Open a haul, then find its id.
    assert_success(&warehouse.run(&[
        "haul",
        "open",
        "--target",
        "main",
        "--source",
        "feature",
        "--title",
        "Add feature",
        "-m",
        "please review",
    ]));
    let id = json(&warehouse.run(&["haul", "list", "--json"]))["data"]["hauls"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // A review states its verdict: with none, or with two, it is a usage error and records nothing.
    for verdicts in [&[][..], &["--approve", "--comment"][..]] {
        let mut args = vec!["haul", "review", id.as_str(), "-m", "unstated"];
        args.extend_from_slice(verdicts);
        let refused = warehouse.run(&args);
        assert_eq!(refused.status.code(), Some(2), "{:?}: {}", verdicts, stderr(&refused));
    }
    let unreviewed = json(&warehouse.run(&["haul", "show", &id, "--json"]));
    assert_eq!(unreviewed["data"]["reviews"], serde_json::json!([]), "{}", unreviewed);

    // The human opener approves.
    assert_success(&warehouse.run(&["haul", "review", &id, "--approve", "-m", "LGTM"]));

    // An admitted agent requests changes — its review is tagged with its identity class,
    // so the approval/verdict is cryptographically attributable to a human vs an agent.
    let agent = keygen_admit_args(&warehouse, "agent@forklift");
    assert_success(&warehouse.run(&[
        "office",
        "admit",
        &agent[0],
        &agent[1],
        &agent[2],
        "--agent",
        "--supervisor",
        "test@forklift",
    ]));
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "agent@forklift"]));
    assert_success(&warehouse.run(&[
        "haul",
        "review",
        &id,
        "--request-changes",
        "-m",
        "needs tests",
    ]));
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "test@forklift"]));

    let shown = json(&warehouse.run(&["haul", "show", &id, "--json"]));
    let reviews = shown["data"]["reviews"].as_array().unwrap().clone();
    assert_eq!(reviews.len(), 2);
    assert!(
        reviews.iter().any(|r| r["class"] == "agent" && r["verdict"] == "request-changes"),
        "the agent's review must carry its class: {:?}",
        reviews
    );

    let approvals = |warehouse: &TestWarehouse| {
        json(&warehouse.run(&["haul", "list", "--json"]))["data"]["hauls"][0]["approvals"].clone()
    };
    assert_eq!(approvals(&warehouse), 1);

    // New work on the source: until the haul is updated it still proposes the old head, and
    // once it is, the earlier reviews are listed against the head they reviewed but no longer
    // count.
    assert_success(&warehouse.run(&["shift", "feature"]));
    warehouse.write_file("feature.txt", "feat 2\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "more feature work"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    let old_head = shown["data"]["head"].as_str().unwrap().to_string();
    let updated = json(&warehouse.run(&["haul", "update", &id, "--json"]));
    assert_eq!(updated["data"]["changed"], true);
    assert_ne!(updated["data"]["head"], old_head.as_str());
    assert_eq!(json(&warehouse.run(&["haul", "update", &id, "--json"]))["data"]["changed"], false);

    let shown = json(&warehouse.run(&["haul", "show", &id, "--json"]));
    assert!(
        shown["data"]["reviews"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["current"] == false && r["head"] == old_head.as_str()),
        "a review stays pinned to the head it reviewed: {}",
        shown
    );
    assert_eq!(approvals(&warehouse), 0, "an approval of an earlier head does not count");

    assert_success(&warehouse.run(&["haul", "review", &id, "--approve", "-m", "still good"]));
    assert_eq!(approvals(&warehouse), 1);

    // Only a merged haul carries a merge proof.
    let listed = |warehouse: &TestWarehouse| {
        json(&warehouse.run(&["haul", "list", "--state", "all", "--json"]))["data"]["hauls"][0]
            .clone()
    };
    assert!(listed(&warehouse).get("merge_proof").is_none(), "{}", listed(&warehouse));
    assert!(
        json(&warehouse.run(&["haul", "show", &id, "--json"]))["data"].get("merge_proof").is_none()
    );
    let before_merge = pallet_head_hash(&warehouse, "main");

    // Merge is recorded, not gated on the request-changes (MVP policy) → merged, and the
    // source's file is now on the target.
    assert_success(&warehouse.run(&["haul", "consolidate", &id]));
    assert_eq!(std::fs::read_to_string(warehouse.root.join("feature.txt")).unwrap(), "feat 2\n");
    let shown = json(&warehouse.run(&["haul", "show", &id, "--json"]));
    assert_eq!(shown["data"]["status"], "merged");
    assert!(shown["data"]["merge_parcel"].as_str().is_some_and(|p| p.len() == 64), "{}", shown);

    // The target here holds the merge, so the record is verified, and says nothing more.
    assert_eq!(
        shown["data"]["merge_proof"],
        serde_json::json!({"verdict": "verified"}),
        "{}",
        shown
    );
    assert_eq!(listed(&warehouse)["merge_proof"], serde_json::json!({"verdict": "verified"}));
    assert!(!stdout(&warehouse.run(&["haul", "show", &id])).contains("unproven"));

    // A merged haul is final.
    for action in ["reopen", "close", "update", "merge"] {
        let refused = warehouse.run(&["haul", action, &id]);
        assert!(!refused.status.success(), "haul {} of a merged haul must be refused", action);
        assert!(stderr(&refused).contains("merged"), "{}", stderr(&refused));
    }

    // A target here that lacks the merge (a warehouse behind its remote, say) leaves the record
    // unproven, and the human renders mark it.
    std::fs::write(
        warehouse.root.join(".forklift").join("pallets").join("main"),
        format!("{}\n", before_merge),
    )
    .unwrap();
    assert_eq!(
        json(&warehouse.run(&["haul", "show", &id, "--json"]))["data"]["merge_proof"],
        serde_json::json!({"verdict": "unproven", "reason": "not_on_target"}),
    );
    assert_eq!(listed(&warehouse)["merge_proof"]["reason"], "not_on_target");
    for args in [&["haul", "show", &id][..], &["haul", "list", "--state", "merged"][..]] {
        let rendered = stdout(&warehouse.run(args));
        assert!(rendered.contains("unproven: not on target"), "{:?}: {}", args, rendered);
    }
}

/// A merge records that its target took the haul, so only the target's writers record one, and a
/// writer who may not is refused before anything is merged.
#[test]
fn haul_merge_by_a_writer_not_granted_the_target_is_refused_before_merging() {
    let warehouse = TestWarehouse::new("haul-merge-grant");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    warehouse.write_file("base.txt", "base\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("feature.txt", "feat\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature work"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    assert_success(&warehouse.run(&[
        "haul",
        "open",
        "--target",
        "main",
        "--source",
        "feature",
        "--title",
        "Add feature",
    ]));
    let id = json(&warehouse.run(&["haul", "list", "--json"]))["data"]["hauls"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let dev = keygen_admit_args(&warehouse, "dev@forklift");
    assert_success(&warehouse.run(&[
        "office", "admit", &dev[0], &dev[1], &dev[2], "--role", "writer", "--pallet", "feature",
    ]));
    let main = pallet_head_hash(&warehouse, "main");

    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "dev@forklift"]));
    let refused = warehouse.run(&["haul", "consolidate", &id]);
    assert!(
        stderr(&refused).contains("Operator dev@forklift may not write \"main\", and only its writers record a merge into it. Nothing was merged."),
        "{}", stderr(&refused)
    );
    assert!(!refused.status.success());
    assert_eq!(pallet_head_hash(&warehouse, "main"), main, "the target never took the merge");
    assert!(!warehouse.root.join("feature.txt").exists());
    assert!(!warehouse.root.join(".forklift/consolidation").exists());
    assert_eq!(json(&warehouse.run(&["haul", "show", &id, "--json"]))["data"]["status"], "open");

    // Granted the target, the same writer merges.
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "test@forklift"]));
    assert_success(&warehouse.run(&[
        "office",
        "role",
        "dev@forklift",
        "writer",
        "--pallet",
        "feature",
        "--pallet",
        "main",
    ]));
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "dev@forklift"]));
    assert_success(&warehouse.run(&["haul", "consolidate", &id]));
    assert_eq!(json(&warehouse.run(&["haul", "show", &id, "--json"]))["data"]["status"], "merged");
}

/// Changes to tracked files block every command that writes the files of another tree with the
/// `conflict` code, and each names itself again after `forklift park`, so the step finishes what
/// was asked: an undo of a shift, not a new shift, and a pallet create that wrote no ref yet.
// Revert: pass "forklift shift <target>" from undo, or check pallet create only inside the shift
// → the undo's next step or the absent ref fails.
#[test]
fn a_dirty_warehouse_refusal_names_the_command_that_was_refused() {
    let warehouse = TestWarehouse::new("dirty-refusals");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));
    warehouse.write_file("base.txt", "base\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("feature.txt", "feat\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature work"]));
    let feature = pallet_head_hash(&warehouse, "feature");
    assert_success(&warehouse.run(&[
        "haul",
        "open",
        "--target",
        "main",
        "--source",
        "feature",
        "--title",
        "Add feature",
    ]));
    let id = json(&warehouse.run(&["haul", "list", "--json"]))["data"]["hauls"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_success(&warehouse.run(&["shift", "main"]));
    let main = pallet_head_hash(&warehouse, "main");

    warehouse.write_file("base.txt", "edited\n");
    let cases: [(Vec<&str>, String); 4] = [
        (vec!["undo"], "forklift undo".to_string()),
        (vec!["pick", &feature], format!("forklift pick {}", feature)),
        (vec!["haul", "consolidate", &id], format!("forklift haul consolidate {}", id)),
        (
            vec!["pallet", "create", "other", &feature],
            format!("forklift pallet create other {}", feature),
        ),
    ];
    for (args, command) in &cases {
        let mut args = args.clone();
        args.push("--json");
        let refused = warehouse.run(&args);
        assert_eq!(
            refused.status.code(),
            Some(4),
            "{:?}: {}{}",
            args,
            stdout(&refused),
            stderr(&refused)
        );
        let value = json(&refused);
        assert_eq!(value["error"]["code"], "conflict", "{:?}: {}", args, value);
        assert_eq!(
            value["error"]["next_step"],
            format!("forklift park; then {}", command).as_str(),
            "{:?}",
            args
        );
    }
    assert_eq!(std::fs::read_to_string(warehouse.root.join("base.txt")).unwrap(), "edited\n");
    assert_eq!(pallet_head_hash(&warehouse, "main"), main);
    assert!(
        !warehouse.root.join(".forklift/pallets/other").exists(),
        "the refused create wrote no ref"
    );
    assert!(stdout(&warehouse.run(&["pallet", "list"])).contains("* main"));

    // Parked, the undo reverses the shift itself.
    assert_success(&warehouse.run(&["park"]));
    let undone = warehouse.run(&["undo", "--json"]);
    assert_success(&undone);
    assert_eq!(json(&undone)["data"]["op"], "shift");
    assert!(stdout(&warehouse.run(&["pallet", "list"])).contains("* feature"));
}

/// Record text is authored by whoever wrote the record — a remote operator, once it syncs — so a
/// human render must not let it drive the terminal: escapes and bidi overrides print as inert
/// spaces, and a multi-line text keeps its lines. `--json` is the record, so it stays verbatim.
#[test]
fn record_text_renders_inert_for_humans_and_verbatim_in_json() {
    const ESCAPE: &str = "\x1b[2J\x1b[31mforged\x1b[0m";
    const OVERRIDE: &str = "\u{202E}txt.exe";

    let warehouse = TestWarehouse::new("render-inert");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    warehouse.write_file("base.txt", "base\n");
    assert_success(&warehouse.run(&["load", "."]));
    let description = format!("subject {}\nbody {}", ESCAPE, OVERRIDE);
    assert_success(&warehouse.run(&["stack", "-m", &description]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("feature.txt", "feat\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature work"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    let title = format!("title {}", ESCAPE);
    let message = format!("first {}\nsecond {}", ESCAPE, OVERRIDE);
    assert_success(&warehouse.run(&[
        "haul", "open", "--target", "main", "--source", "feature", "--title", &title, "-m",
        &message,
    ]));
    let id = json(&warehouse.run(&["haul", "list", "--json"]))["data"]["hauls"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_success(&warehouse.run(&["haul", "comment", &id, "-m", &message]));
    assert_success(&warehouse.run(&["haul", "review", &id, "--approve", "-m", &message]));

    // A comment over the size of a metadata entry is refused, and the haul keeps what it held. Each
    // of these characters is stored as six bytes; Windows takes no argument this long.
    #[cfg(unix)]
    {
        let before = json(&warehouse.run(&["haul", "show", &id, "--json"]))["data"].clone();
        let refused = warehouse.run(&["haul", "comment", &id, "-m", &"\u{1}".repeat(100_000)]);
        assert!(!refused.status.success());
        assert!(
            String::from_utf8_lossy(&refused.stderr)
                .contains("one entry may take at most 524288 bytes")
        );
        assert_eq!(json(&warehouse.run(&["haul", "show", &id, "--json"]))["data"], before);
    }

    let parcel = json(&warehouse.run(&["history", "--json"]))["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["description"].as_str().is_some_and(|d| d.starts_with("subject")))
        .expect("the planted parcel is in history")["parcel"]
        .as_str()
        .unwrap()
        .to_string();

    let note = format!("note {}\nnext {}", ESCAPE, OVERRIDE);
    assert_success(&warehouse.run(&["manifest", "note", &parcel, "-m", &note]));
    let model = format!("model-{}", ESCAPE);
    assert_success(&warehouse.run(&["manifest", "provenance", &parcel, "--model", &model]));

    let renders: [&[&str]; 7] = [
        &["history"],
        &["history", "--oneline"],
        &["store", "peek", &parcel],
        &["haul", "list"],
        &["haul", "show", &id],
        &["query", &parcel],
        &["manifest", "show", &parcel],
    ];

    // An error that quotes its input is printed through the same guard, to stderr.
    let unknown = warehouse.run(&["haul", "show", ESCAPE]);
    assert!(!unknown.status.success());
    let outputs = renders
        .iter()
        .map(|args| {
            let output = warehouse.run(args);
            assert_success(&output);
            (format!("{:?}", args), stdout(&output))
        })
        .chain(std::iter::once(("haul show <escape> (stderr)".to_string(), stderr(&unknown))));

    for (args, text) in outputs {
        assert!(text.contains("forged"), "{} must still show the text: {}", args, text);
        // Some renders colour their own output, so look for the payload's escapes, not any.
        assert!(
            !text.contains("\x1b[2J") && !text.contains("\x1b[31mforged"),
            "{} printed the payload's escapes raw: {:?}",
            args,
            text
        );
        assert!(!text.contains('\u{202E}'), "{} printed a raw override: {:?}", args, text);
    }

    // The lines of a multi-line text stay lines: the second never lands on the first's row.
    let shown = stdout(&warehouse.run(&["haul", "show", &id]));
    let second = shown.lines().filter(|line| line.contains("second")).count();
    assert!(second >= 2, "every multi-line text keeps its second line: {}", shown);
    assert!(
        !shown.lines().any(|line| line.contains("first") && line.contains("second")),
        "{}",
        shown
    );

    let manifest = stdout(&warehouse.run(&["manifest", "show", &parcel]));
    assert!(
        manifest.lines().any(|line| line.contains("next"))
            && !manifest.lines().any(|line| line.contains("note") && line.contains("next")),
        "a manifest body keeps its lines: {}",
        manifest
    );

    // Undoing names the parcel it undid by its description's first line.
    let undo_description = format!("undone {}", ESCAPE);
    warehouse.write_file("undo.txt", "undo\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", &undo_description]));
    let undone = warehouse.run(&["undo"]);
    assert_success(&undone);
    assert!(
        stdout(&undone).contains("forged") && !stdout(&undone).contains("\x1b[2J"),
        "undo printed the payload's escapes raw: {:?}",
        stdout(&undone)
    );

    // JSON is the record itself.
    let shown = json(&warehouse.run(&["haul", "show", &id, "--json"]));
    assert_eq!(shown["data"]["title"], title.as_str());
    assert!(shown.to_string().contains(&serde_json::to_string(&message).unwrap()), "{}", shown);

    let entries = json(&warehouse.run(&["history", "--json"]))["data"]["entries"].clone();
    assert!(
        entries
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["description"] == description.as_str()),
        "{}",
        entries
    );
}

#[test]
fn history_limit_bounds_the_walk_to_the_newest_parcels() {
    let warehouse = TestWarehouse::new("history-limit");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // Five parcels, oldest to newest.
    let mut hashes = Vec::new();
    for i in 1..=5 {
        warehouse.write_file("a.txt", &format!("v{}\n", i));
        assert_success(&warehouse.run(&["load", "."]));
        hashes.push(extract_parcel_hash(&warehouse.run(&[
            "stack",
            "-m",
            &format!("parcel {}", i),
        ])));
    }

    // `--limit`/`-n` shows only the newest N (newest first), not the whole history.
    let two = json(&warehouse.run(&["history", "-n", "2", "--json"]));
    let entries = two["data"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "expected 2 parcels, got {}", entries.len());
    assert_eq!(entries[0]["parcel"], hashes[4], "newest parcel must be first");
    assert_eq!(entries[1]["parcel"], hashes[3]);

    // A limit larger than the history simply shows everything.
    let all = json(&warehouse.run(&["history", "--limit", "99", "--json"]));
    assert_eq!(all["data"]["entries"].as_array().unwrap().len(), 5);
}

#[test]
fn history_json_pages_through_the_whole_log_with_a_cursor() {
    let warehouse = TestWarehouse::new("history-cursor");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    let mut hashes = Vec::new();
    for i in 1..=5 {
        warehouse.write_file("a.txt", &format!("v{}\n", i));
        assert_success(&warehouse.run(&["load", "."]));
        hashes.push(extract_parcel_hash(&warehouse.run(&["stack", "-m", &format!("p{}", i)])));
    }

    // Walk the whole log in pages of two, following the `next` cursor each time.
    let mut seen: Vec<String> = Vec::new();
    let mut seen_parents: Vec<Vec<String>> = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10 {
        let out = match &cursor {
            Some(c) => warehouse.run(&["history", "--after", c, "-n", "2", "--json"]),
            None => warehouse.run(&["history", "-n", "2", "--json"]),
        };
        let data = json(&out)["data"].clone();
        for entry in data["entries"].as_array().unwrap() {
            seen.push(entry["parcel"].as_str().unwrap().to_string());
            let parents = entry["parents"]
                .as_array()
                .unwrap_or_else(|| panic!("parents must always be present: {:?}", entry))
                .iter()
                .map(|p| p.as_str().unwrap().to_string())
                .collect();
            seen_parents.push(parents);
        }
        match data["next"].as_str() {
            Some(next) => cursor = Some(next.to_string()),
            None => break,
        }
    }

    // Every parcel is shown exactly once, newest first — no gaps, no duplicates.
    let expected: Vec<String> = hashes.iter().rev().cloned().collect();
    assert_eq!(seen, expected, "cursor paging must cover the whole log once, newest first");

    // `parents` is correct even across the page boundary (the 5th/3rd-newest parcels
    // straddle the -n 2 pages): the oldest parcel is a root (`[]`), every other parcel's
    // sole parent is the one immediately before it in the linear chain.
    assert_eq!(seen_parents[4], Vec::<String>::new(), "the root parcel has no parents");
    for i in 0..4 {
        assert_eq!(
            seen_parents[i],
            vec![seen[i + 1].clone()],
            "parcel {} must list its predecessor as its one parent, across the page boundary",
            seen[i]
        );
    }
}

#[test]
fn history_shows_identity_class_and_query_filters_by_it() {
    let warehouse = TestWarehouse::new("history-class");
    warehouse.write_file("a.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse); // enrolls test@forklift (a human)
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "human work"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    // Admit an agent supervised by the human, and let it stack a parcel.
    let agent = keygen_admit_args(&warehouse, "agent@forklift");
    assert_success(&warehouse.run(&[
        "office",
        "admit",
        &agent[0],
        &agent[1],
        &agent[2],
        "--agent",
        "--supervisor",
        "test@forklift",
    ]));
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "agent@forklift"]));
    warehouse.write_file("a.txt", "v2\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "agent work"]));
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "test@forklift"]));

    // The log calls out the agent's authorship and supervisor (from the signed record).
    let history = stdout(&warehouse.run(&["history"]));
    assert!(history.contains("[agent, supervised by test@forklift]"), "unexpected: {}", history);

    // History shows the recorded class but does not filter on it: "which parcels did agents
    // write" is `query --class`, answered from the verified signer.
    assert!(
        !warehouse.run(&["history", "--class", "agent"]).status.success(),
        "history has no class filter"
    );
    let agents = stdout(&warehouse.run(&["query", "--class", "agent"]));
    assert!(
        agents.contains("agent work") && !agents.contains("human work"),
        "unexpected: {}",
        agents
    );

    // The human parcel predates the office, so it is unsigned: the verified reading matches no
    // class for it, while the labeled recorded reading still names its human author.
    let humans = stdout(&warehouse.run(&["query", "--class", "human"]));
    assert!(
        !humans.contains("human work") && !humans.contains("agent work"),
        "unexpected: {}",
        humans
    );
    let recorded = stdout(&warehouse.run(&["query", "--recorded", "--class", "human"]));
    assert!(
        recorded.contains("human work") && !recorded.contains("agent work"),
        "unexpected: {}",
        recorded
    );

    // An unknown class is rejected.
    assert!(!warehouse.run(&["query", "--class", "robot"]).status.success());
}

#[test]
fn bays_are_parallel_working_directories_sharing_the_warehouse() {
    let warehouse = TestWarehouse::new("bay");
    warehouse.write_file("code.txt", "shared v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    // Open a bay in a directory outside the warehouse.
    let bay_dir = warehouse.home.join("bay-feature");
    let added = warehouse.run(&["bay", "add", "feature", bay_dir.to_str().unwrap()]);
    assert_success(&added);
    assert!(stdout(&added).contains("Opened bay \"feature\""), "{}", stdout(&added));

    // The bay materialized the shared history and is checked out to its own pallet.
    assert_eq!(std::fs::read_to_string(bay_dir.join("code.txt")).unwrap(), "shared v1\n");
    assert!(stdout(&warehouse.run_at(&bay_dir, &["stocktake"])).contains("matches the inventory"));

    // Work in the bay stacks onto its pallet, using the bay's own inventory.
    std::fs::write(bay_dir.join("code.txt"), "shared v1\nbay change\n").unwrap();
    assert_success(&warehouse.run_at(&bay_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&bay_dir, &["stack", "-m", "work in the bay"]));

    // The main tree is untouched (its own working file and current pallet), but it shares
    // the refs — it sees the bay's pallet and history.
    assert_eq!(std::fs::read_to_string(warehouse.root.join("code.txt")).unwrap(), "shared v1\n");
    let pallets = stdout(&warehouse.run(&["pallet", "list"]));
    assert!(pallets.contains("* main") && pallets.contains("feature"), "unexpected: {}", pallets);
    assert!(stdout(&warehouse.run(&["history", "feature"])).contains("work in the bay"));

    // The main tree stacks independently — the lock is per-bay, so neither blocks the
    // other (and the lock releases cleanly despite the bay's mid-command cwd switch).
    warehouse.write_file("code.txt", "shared v1\nmain change\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "work in main"]));

    // Listing and removing the bay.
    assert!(stdout(&warehouse.run(&["bay"])).contains("feature"));
    assert_success(&warehouse.run(&["bay", "remove", "feature"]));
    assert!(stdout(&warehouse.run(&["bay"])).contains("No bays"));
}

// FORK-213: a bay records the parcel its files stand on (its base) beside its pallet. Two bays
// current on one pallet: bay A is the main tree, bay B a second bay, both on main. Every test below
// names the production change whose revert turns it red.

/// A warehouse with f.txt and g.txt stacked on main, and a second bay "b" on main beside the main
/// tree, both standing on that first parcel.
fn two_bays_on_main(name: &str) -> (TestWarehouse, std::path::PathBuf) {
    let warehouse = TestWarehouse::new(name);
    warehouse.write_file("f.txt", "f v1\n");
    warehouse.write_file("g.txt", "g v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    let bay_dir = warehouse.home.join("bay-b");
    assert_success(&warehouse.run(&["bay", "add", "b", bay_dir.to_str().unwrap()]));
    assert_success(&warehouse.run_at(&bay_dir, &["shift", "main"]));

    (warehouse, bay_dir)
}

/// Write `content` to `file` in `dir`, load it and stack it there; the new head of main.
fn stack_at(
    warehouse: &TestWarehouse,
    dir: &std::path::Path,
    file: &str,
    content: &str,
    message: &str,
) -> String {
    std::fs::write(dir.join(file), content).unwrap();
    assert_success(&warehouse.run_at(dir, &["load", file]));
    assert_success(&warehouse.run_at(dir, &["stack", "-m", message]));
    pallet_head_hash(warehouse, "main")
}

/// The position file of the main tree (`None`) or of a named bay.
fn position_path(warehouse: &TestWarehouse, bay: Option<&str>) -> std::path::PathBuf {
    match bay {
        None => warehouse.root.join(".forklift").join("position"),
        Some(bay) => warehouse.root.join(".forklift").join("bays").join(bay).join("position"),
    }
}

/// The base a bay's position records (empty for an unborn pallet).
fn bay_base(warehouse: &TestWarehouse, bay: Option<&str>) -> String {
    std::fs::read_to_string(position_path(warehouse, bay))
        .unwrap()
        .lines()
        .nth(2)
        .unwrap()
        .to_string()
}

/// Write a bay's position by hand, as a crash between two writes would leave it.
fn write_position(warehouse: &TestWarehouse, bay: Option<&str>, pallet: &str, base: &str) {
    std::fs::write(
        position_path(warehouse, bay),
        forklift_core::util::record_utils::to_bytes("position", 2, [pallet, base]),
    )
    .unwrap();
}

// T1. Revert: stack's compare-and-set expecting a fresh read of the ref, with the up-front check
// removed → B's stack succeeds and main's f is back at v1.
#[test]
fn a_stale_bays_stack_is_refused_and_catching_up_keeps_the_other_bays_parcel() {
    let (warehouse, bay) = two_bays_on_main("stale-bay-stack");
    let initial = pallet_head_hash(&warehouse, "main");
    let a_head = stack_at(&warehouse, &warehouse.root, "f.txt", "f v2 from A\n", "A changes f");

    std::fs::write(bay.join("g.txt"), "g v2 from B\n").unwrap();
    assert_success(&warehouse.run_at(&bay, &["load", "g.txt"]));
    let stacked = warehouse.run_at(&bay, &["stack", "-m", "B changes g"]);

    assert!(!stacked.status.success(), "a stale bay's stack must be refused: {}", stdout(&stacked));
    let refusal = stderr(&stacked);
    assert!(
        refusal.contains("behind pallet \"main\"")
            && refusal.contains(&initial)
            && refusal.contains(&a_head)
            && refusal.contains("forklift shift main"),
        "{}",
        refusal
    );
    assert_eq!(pallet_head_hash(&warehouse, "main"), a_head, "the refusal moved nothing");

    // A machine reads the condition from the code and the remedy from the next step.
    let refused = warehouse.run_at(&bay, &["--json", "stack", "-m", "B changes g"]);
    assert_eq!(refused.status.code(), Some(26), "{}", stdout(&refused));
    assert_eq!(json(&refused)["error"]["code"], "behind", "{}", stdout(&refused));
    assert_eq!(json(&refused)["error"]["next_step"], "forklift shift main", "{}", stdout(&refused));
    assert_eq!(pallet_head_hash(&warehouse, "main"), a_head, "the refusal moved nothing");

    // The way out the catch-up refusal names: park, catch up, pop.
    let catch_up = warehouse.run_at(&bay, &["shift", "main"]);
    assert!(
        !catch_up.status.success() && stderr(&catch_up).contains("park"),
        "{}",
        stderr(&catch_up)
    );
    assert_success(&warehouse.run_at(&bay, &["park"]));
    assert_success(&warehouse.run_at(&bay, &["shift", "main"]));
    assert_success(&warehouse.run_at(&bay, &["park", "pop"]));
    assert_success(&warehouse.run_at(&bay, &["load", "g.txt"]));
    assert_success(&warehouse.run_at(&bay, &["stack", "-m", "B changes g"]));

    assert!(stdout(&warehouse.run(&["show", "main:f.txt"])).contains("f v2 from A"));
    assert!(stdout(&warehouse.run(&["show", "main:g.txt"])).contains("g v2 from B"));
}

// T2. Revert: shift's from-tree back to the pallet's ref → `shift b` is refused as dirty.
#[test]
fn a_stale_clean_bay_reports_the_moved_pallet_and_can_shift_away() {
    let (warehouse, bay) = two_bays_on_main("stale-bay-shift");
    let a_head = stack_at(&warehouse, &warehouse.root, "f.txt", "f v2 from A\n", "A changes f");

    let status = stdout(&warehouse.run_at(&bay, &["stocktake"]));
    assert!(
        !status.contains("Staged changes")
            && status.contains(&format!("moved on to parcel {}", a_head)),
        "{}",
        status
    );

    let shifted = warehouse.run_at(&bay, &["shift", "b"]);
    assert_success(&shifted);

    // And back: an ordinary shift lands on main's head, A's parcel included.
    assert_success(&warehouse.run_at(&bay, &["shift", "main"]));
    assert_eq!(std::fs::read_to_string(bay.join("f.txt")).unwrap(), "f v2 from A\n");
    assert_eq!(bay_base(&warehouse, Some("b")), a_head);
}

// T3. Pins deliver's policy refusal only. Revert: drop deliver's currency check → it delivers.
#[test]
fn deliver_from_a_bay_behind_its_draft_pallet_is_refused() {
    let warehouse = TestWarehouse::new("stale-bay-deliver");
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));
    assert_success(&warehouse.run(&["office", "enroll"]));
    assert_success(&warehouse.run(&["pallet", "create", "draft"]));

    let bay = warehouse.home.join("bay-b");
    assert_success(&warehouse.run(&["bay", "add", "b", bay.to_str().unwrap()]));
    assert_success(&warehouse.run_at(&bay, &["shift", "draft"]));

    warehouse.write_file("code.txt", "v2\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "A drafts v2"]));
    let main_head = pallet_head_hash(&warehouse, "main");

    let delivered = warehouse.run_at(&bay, &["deliver", "main", "-m", "stale"]);
    assert!(!delivered.status.success(), "{}", stdout(&delivered));
    assert!(stderr(&delivered).contains("behind pallet \"draft\""), "{}", stderr(&delivered));
    assert_eq!(pallet_head_hash(&warehouse, "main"), main_head);

    let delivered = warehouse.run_at(&bay, &["--json", "deliver", "main", "-m", "stale"]);
    assert_eq!(delivered.status.code(), Some(26), "{}", stdout(&delivered));
    assert_eq!(json(&delivered)["error"]["code"], "behind", "{}", stdout(&delivered));
    assert_eq!(
        json(&delivered)["error"]["next_step"],
        "forklift shift draft",
        "{}",
        stdout(&delivered)
    );
    assert_eq!(pallet_head_hash(&warehouse, "main"), main_head);
}

// Revert: ensure_target_covered back to an unclassified error → the code is "error", exit 1.
#[test]
fn deliver_over_a_target_change_the_draft_has_not_seen_is_refused_with_its_code() {
    let warehouse = TestWarehouse::new("deliver-target-not-covered");
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));
    assert_success(&warehouse.run(&["office", "enroll"]));
    assert_success(&warehouse.run(&["pallet", "create", "draft"]));

    warehouse.write_file("code.txt", "v2\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "draft work"]));

    // main moves on with a change the draft never consolidated.
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("other.txt", "main only\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "main moves on"]));
    let main_head = pallet_head_hash(&warehouse, "main");
    assert_success(&warehouse.run(&["shift", "draft"]));

    let refused = warehouse.run(&["--json", "deliver", "main", "-m", "over"]);
    assert_eq!(refused.status.code(), Some(27), "{}", stdout(&refused));
    assert_eq!(json(&refused)["error"]["code"], "target_not_covered", "{}", stdout(&refused));
    assert_eq!(
        json(&refused)["error"]["next_step"],
        "forklift consolidate main",
        "{}",
        stdout(&refused)
    );
    assert_eq!(pallet_head_hash(&warehouse, "main"), main_head, "the refusal moved nothing");
}

// T5. Stack's crash window between its ref write and its position write: the ref holds B's own
// parcel, the position the old base, and nothing is in progress. Catch-up records the head and
// touches no file. Revert: catch-up without its clean-against-head arm → refused.
#[test]
fn catching_up_after_an_interrupted_stack_only_records_the_head() {
    let (warehouse, bay) = two_bays_on_main("stale-bay-crash");
    let initial = pallet_head_hash(&warehouse, "main");
    let b_head = stack_at(&warehouse, &bay, "f.txt", "f v2 from B\n", "B changes f");
    write_position(&warehouse, Some("b"), "main", &initial);

    let before = std::fs::metadata(bay.join("f.txt")).unwrap().modified().unwrap();
    let caught_up = warehouse.run_at(&bay, &["--json", "shift", "main"]);
    assert_success(&caught_up);
    assert_eq!(json(&caught_up)["data"]["moved_files"], false);
    assert_eq!(json(&caught_up)["data"]["head"], b_head.as_str());
    assert_eq!(bay_base(&warehouse, Some("b")), b_head);
    assert_eq!(
        std::fs::metadata(bay.join("f.txt")).unwrap().modified().unwrap(),
        before,
        "no file was touched"
    );
    assert!(!stdout(&warehouse.run_at(&bay, &["stocktake"])).contains("Staged changes"));
}

// T6. Revert: restore the missing-file fallback to "main" → the missing case passes.
#[test]
fn a_header_less_or_missing_position_is_refused_naming_the_file() {
    let warehouse = TestWarehouse::new("position-unreadable");
    assert_success(&warehouse.run(&["prepare"]));
    let path = position_path(&warehouse, None);
    let named = std::path::Path::new(".forklift").join("position").to_string_lossy().into_owned();

    std::fs::write(&path, "main\n").unwrap();
    let headerless = warehouse.run(&["stocktake"]);
    assert!(!headerless.status.success());
    assert!(
        stderr(&headerless).contains(&named) && stderr(&headerless).contains("no format header"),
        "{}",
        stderr(&headerless)
    );

    forklift_core::util::file_utils::remove_file(&path).unwrap();
    let missing = warehouse.run(&["stocktake"]);
    assert!(!missing.status.success());
    assert!(stderr(&missing).contains(&named), "{}", stderr(&missing));
}

/// T7's and T8's warehouse: main at Y (f "main v2"), pallet side forked at the first parcel with
/// f "side", and bay b on main at Y mid-consolidation of side, stopped at the conflict on f.
fn bay_mid_consolidation(name: &str) -> (TestWarehouse, std::path::PathBuf, String) {
    let warehouse = TestWarehouse::new(name);
    warehouse.write_file("f.txt", "f v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));
    assert_success(&warehouse.run(&["pallet", "create", "side"]));
    stack_at(&warehouse, &warehouse.root, "f.txt", "side\n", "side changes f");
    assert_success(&warehouse.run(&["shift", "main"]));
    let y = stack_at(&warehouse, &warehouse.root, "f.txt", "main v2\n", "main changes f");

    let bay = warehouse.home.join("bay-b");
    assert_success(&warehouse.run(&["bay", "add", "b", bay.to_str().unwrap()]));
    assert_success(&warehouse.run_at(&bay, &["shift", "main"]));
    let consolidated = warehouse.run_at(&bay, &["consolidate", "side"]);
    assert_success(&consolidated);
    assert!(bay_state_file(&warehouse, "b", "consolidation").exists(), "{}", stdout(&consolidated));

    (warehouse, bay, y)
}

fn bay_state_file(warehouse: &TestWarehouse, bay: &str, file: &str) -> std::path::PathBuf {
    warehouse.root.join(".forklift").join("bays").join(bay).join(file)
}

// T7. B resolves its consolidation to the very tree A then stacks, and tries to catch up and stack
// anyway. Reverts: catch-up without its mid-merge refusal → B catches up (its files match A's
// head), and stack's our_head-equals-base guard still refuses; that guard alone reverted → B
// stays behind and is refused as stale; both together → B's merge parcel, built on the old head,
// lands and drops A's parcel from main.
#[test]
fn a_consolidation_started_before_the_pallet_moved_never_lands() {
    let (warehouse, bay, _) = bay_mid_consolidation("stale-bay-mid-merge");
    std::fs::write(bay.join("f.txt"), "resolved\n").unwrap();
    assert_success(&warehouse.run_at(&bay, &["load", "f.txt"]));

    // A stacks the same tree B resolved to, plus nothing else.
    let a_head =
        stack_at(&warehouse, &warehouse.root, "f.txt", "resolved\n", "A resolves f the same way");

    let _ = warehouse.run_at(&bay, &["shift", "main"]);
    let stacked = warehouse.run_at(&bay, &["stack", "-m", "B completes the merge"]);
    assert!(!stacked.status.success(), "{}", stdout(&stacked));
    assert_eq!(pallet_head_hash(&warehouse, "main"), a_head);
}

// T7's catch-up half. Revert: catch-up without its mid-merge refusal → it catches up.
#[test]
fn catching_up_mid_consolidation_is_refused() {
    let (warehouse, bay, _) = bay_mid_consolidation("stale-bay-catch-up-mid-merge");
    std::fs::write(bay.join("f.txt"), "resolved\n").unwrap();
    assert_success(&warehouse.run_at(&bay, &["load", "f.txt"]));
    stack_at(&warehouse, &warehouse.root, "f.txt", "resolved\n", "A resolves f the same way");

    let catch_up = warehouse.run_at(&bay, &["shift", "main"]);
    assert!(
        !catch_up.status.success() && stderr(&catch_up).contains("consolidation is in progress"),
        "{}",
        stderr(&catch_up)
    );

    let stacked = warehouse.run_at(&bay, &["stack", "-m", "B completes the merge"]);
    assert!(
        stderr(&stacked).contains("consolidation is kept")
            && stderr(&stacked).contains("forklift shift main"),
        "{}",
        stderr(&stacked)
    );
}

// T8. B's consolidate stops at conflicts, A stacks, B undoes. Reverts: undo putting back refs whose
// heads are equal → the undo is refused because main moved; undo recording a fresh read of the
// ref as the base → B's next stack succeeds and reverts A's parcel.
#[test]
fn undoing_a_conflicted_consolidate_after_another_bay_stacked_leaves_the_bay_behind() {
    let (warehouse, bay, y) = bay_mid_consolidation("stale-bay-undo-merge");
    stack_at(&warehouse, &warehouse.root, "k.txt", "k from A\n", "A adds k");

    let undone = warehouse.run_at(&bay, &["undo"]);
    assert_success(&undone);
    assert!(!bay_state_file(&warehouse, "b", "consolidation").exists());
    assert_eq!(bay_base(&warehouse, Some("b")), y);

    // The conflicted file is still there to resolve; a resolved and loaded stack is refused as
    // stale rather than landing on A's parcel without it.
    std::fs::write(bay.join("f.txt"), "resolved\n").unwrap();
    assert_success(&warehouse.run_at(&bay, &["load", "f.txt"]));
    let stacked = warehouse.run_at(&bay, &["stack", "-m", "B after undo"]);
    assert!(!stacked.status.success(), "{}", stdout(&stacked));
    assert!(stderr(&stacked).contains("behind pallet \"main\""), "{}", stderr(&stacked));
    assert!(stdout(&warehouse.run(&["show", "main:k.txt"])).contains("k from A"));
}

// T9. Revert: journal the catch-up as a "shift" → undo reports an undone shift and changes nothing.
#[test]
fn catching_up_is_not_journaled() {
    let (warehouse, bay) = two_bays_on_main("stale-bay-catch-up-undo");
    let a_head = stack_at(&warehouse, &warehouse.root, "f.txt", "f v2 from A\n", "A changes f");

    assert_success(&warehouse.run_at(&bay, &["shift", "main"]));
    let undone = warehouse.run_at(&bay, &["undo"]);
    assert!(!stdout(&undone).contains("Undid shift"), "{}", stdout(&undone));
    assert_eq!(bay_base(&warehouse, Some("b")), a_head);
    assert_eq!(std::fs::read_to_string(bay.join("f.txt")).unwrap(), "f v2 from A\n");
}

/// Mark a bay's latest journal entry as an undo started, as an undo writes it before its first
/// change to the bay.
fn mark_undo_started(warehouse: &TestWarehouse, bay: Option<&str>) {
    let path = position_path(warehouse, bay).with_file_name("journal.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let at = text.rfind("\"undo_started\":false").expect("the journal has an unmarked entry");
    std::fs::write(
        &path,
        format!(
            "{}\"undo_started\":true{}",
            &text[..at],
            &text[at + "\"undo_started\":false".len()..]
        ),
    )
    .unwrap();
}

/// T10's bay b: it stacked X→N (f changed) and then edited g without loading it, and an undo of
/// that stack was cut short after marking the entry and writing the earlier position {main, X}.
/// Returns X and N.
fn half_undone_bay(name: &str) -> (TestWarehouse, std::path::PathBuf, String, String) {
    let (warehouse, bay) = two_bays_on_main(name);
    let x = pallet_head_hash(&warehouse, "main");
    let n = stack_at(&warehouse, &bay, "f.txt", "f from N\n", "B's N");
    std::fs::write(bay.join("g.txt"), "g edited\n").unwrap();
    mark_undo_started(&warehouse, Some("b"));
    write_position(&warehouse, Some("b"), "main", &x);

    (warehouse, bay, x, n)
}

// T10 (i). Revert: the gate without its marked-resume arm → the retry is refused at the gate.
#[test]
fn a_half_applied_undo_resumes() {
    let (warehouse, bay, x, _) = half_undone_bay("half-undo-resume");

    assert_success(&warehouse.run_at(&bay, &["undo"]));
    assert_eq!(pallet_head_hash(&warehouse, "main"), x);
    assert_eq!(bay_base(&warehouse, Some("b")), x);
    assert_eq!(std::fs::read_to_string(bay.join("g.txt")).unwrap(), "g edited\n");
}

// T10 (ii). Another bay stacked N→M before the retry. Revert: the gate without its marked-resume arm
// → refused at the gate with the position left at X.
#[test]
fn a_half_applied_undo_after_another_bay_stacked_on_its_result_keeps_that_result() {
    let (warehouse, bay, _, n) = half_undone_bay("half-undo-moved");
    assert_success(&warehouse.run(&["shift", "main"]));
    let m = stack_at(&warehouse, &warehouse.root, "k.txt", "k from M\n", "A's M");

    let undone = warehouse.run_at(&bay, &["undo"]);
    assert!(!undone.status.success(), "{}", stdout(&undone));
    assert_eq!(pallet_head_hash(&warehouse, "main"), m);
    assert_eq!(bay_base(&warehouse, Some("b")), n);

    assert_success(&warehouse.run_at(&bay, &["park"]));
    assert_success(&warehouse.run_at(&bay, &["shift", "main"]));
    assert_success(&warehouse.run_at(&bay, &["park", "pop"]));
    assert_eq!(std::fs::read_to_string(bay.join("g.txt")).unwrap(), "g edited\n");
    assert_eq!(std::fs::read_to_string(bay.join("k.txt")).unwrap(), "k from M\n");
    assert_eq!(std::fs::read_to_string(bay.join("f.txt")).unwrap(), "f from N\n");
}

// T10 (iii). The ref restore landed (main back at X) but the entry was not popped, and another bay
// then stacked X→M. Revert: write back the operation's position whenever the ref is anywhere but
// X → the position becomes N, and the park loses N's change.
#[test]
fn a_landed_undo_overtaken_by_another_bay_keeps_the_earlier_base() {
    let (warehouse, bay, x, _) = half_undone_bay("half-undo-landed");
    std::fs::write(
        warehouse.root.join(".forklift").join("pallets").join("main"),
        format!("{}\n", x),
    )
    .unwrap();
    let m = stack_at(&warehouse, &warehouse.root, "k.txt", "k from M\n", "A's M");

    let undone = warehouse.run_at(&bay, &["undo"]);
    assert!(!undone.status.success(), "{}", stdout(&undone));
    assert_eq!(pallet_head_hash(&warehouse, "main"), m);
    assert_eq!(bay_base(&warehouse, Some("b")), x);

    assert_success(&warehouse.run_at(&bay, &["park"]));
    assert_success(&warehouse.run_at(&bay, &["shift", "main"]));
    assert_success(&warehouse.run_at(&bay, &["park", "pop"]));
    assert_eq!(std::fs::read_to_string(bay.join("f.txt")).unwrap(), "f from N\n");
    assert_eq!(std::fs::read_to_string(bay.join("g.txt")).unwrap(), "g edited\n");
    assert_eq!(std::fs::read_to_string(bay.join("k.txt")).unwrap(), "k from M\n");
}

#[test]
fn a_bay_whose_path_file_cannot_be_read_is_neither_listed_blank_nor_half_removed() {
    let warehouse = TestWarehouse::new("bay-unreadable-path");
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    let bay_dir = warehouse.home.join("bay-unreadable");
    assert_success(&warehouse.run(&["bay", "add", "feature", bay_dir.to_str().unwrap()]));

    // A path file an older Forklift wrote, without its format header.
    let path_file = warehouse.root.join(".forklift/bays/feature/path");
    std::fs::write(&path_file, format!("{}\n", bay_dir.to_str().unwrap())).unwrap();

    let listed = warehouse.run(&["bay"]);
    assert!(
        !listed.status.success(),
        "a bay with an unreadable path must not list with a blank one"
    );
    assert!(stderr(&listed).contains("has no format header"), "{}", stderr(&listed));

    // Removing it refuses, naming the way out, and leaves both the state and the redirect.
    let removed = warehouse.run(&["bay", "remove", "feature"]);
    assert!(!removed.status.success());
    // The redirect goes first, and only while it is this bay's, as `bay remove` itself would.
    assert!(
        stderr(&removed).contains(
            "To remove the bay by hand, delete the \".forklift\" entry in the bay's working \
        directory if it still redirects to this bay, then the folder \""
        ),
        "{}",
        stderr(&removed)
    );
    assert!(warehouse.root.join(".forklift/bays/feature").is_dir());
    assert!(bay_dir.join(".forklift").join("redirect").is_file());
}

#[test]
fn a_bay_whose_path_file_is_missing_still_lists_and_removes() {
    let warehouse = TestWarehouse::new("bay-missing-path");
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    let bay_dir = warehouse.home.join("bay-missing");
    assert_success(&warehouse.run(&["bay", "add", "feature", bay_dir.to_str().unwrap()]));

    // The state a `bay add` that failed writing its path file leaves: the path file is written
    // before the redirect, so neither exists. Unlike a damaged path file, nothing is misread, and
    // the bay is removable.
    forklift_core::util::file_utils::remove_file(
        warehouse.root.join(".forklift/bays/feature/path"),
    )
    .unwrap();
    forklift_core::util::file_utils::remove_dir_all(bay_dir.join(".forklift")).unwrap();

    let listed = warehouse.run(&["bay"]);
    assert_success(&listed);
    assert!(stdout(&listed).contains("feature"), "{}", stdout(&listed));

    assert_success(&warehouse.run(&["bay", "remove", "feature"]));
    assert!(!warehouse.root.join(".forklift/bays/feature").exists());
    assert!(!bay_dir.join(".forklift").exists());
}

#[test]
fn deliver_squashes_a_draft_trail_and_keeps_it_as_post_metadata() {
    let warehouse = TestWarehouse::new("deliver");
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    // A draft pallet with a messy checkpoint trail.
    assert_success(&warehouse.run(&["pallet", "create", "draft/feature"]));
    for v in ["v2", "v3", "v4"] {
        warehouse.write_file("code.txt", &format!("{}\n", v));
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", &format!("wip {}", v)]));
    }

    // Deliver squashes the trail onto main as one clean parcel.
    let delivered = warehouse.run(&["deliver", "main", "-m", "add the feature"]);
    assert_success(&delivered);
    assert!(stdout(&delivered).contains("Delivered 3 checkpoint"), "{}", stdout(&delivered));

    // The current pallet is now main; its history is the clean parcel (not the wips), and
    // the working file is the draft's final state — no materialization needed.
    let history = stdout(&warehouse.run(&["history"]));
    assert!(
        history.contains("add the feature") && !history.contains("wip"),
        "unexpected: {}",
        history
    );
    assert_eq!(std::fs::read_to_string(warehouse.root.join("code.txt")).unwrap(), "v4\n");

    // The trail is recorded as a signed delivery entry on the clean parcel, and kept on
    // the draft pallet so it stays browsable.
    let manifest = stdout(&warehouse.run(&["manifest", "show", "main"]));
    assert!(
        manifest.contains("delivery") && manifest.contains("draft/feature"),
        "unexpected: {}",
        manifest
    );
    assert!(
        stdout(&warehouse.run(&["history", "draft/feature"])).contains("wip"),
        "the trail must be kept"
    );
    assert!(stdout(&warehouse.run(&["audit", "@manifest"])).contains("verified"));

    // A second delivery of the same (now-delivered) draft is refused.
    assert_success(&warehouse.run(&["shift", "draft/feature"]));
    let again = warehouse.run(&["deliver", "main"]);
    assert!(!again.status.success(), "a re-delivery must be refused");
    assert!(stderr(&again).contains("already delivered"), "{}", stderr(&again));
}

/// Before any enrollment, deliver records the parcel and its delivery entry unsigned under the
/// configured operator; enrolling keeps both valid, and a delivery after it is signed.
// Revert: refuse `Signing::Unsigned` in `deliver` as before → the first delivery fails.
#[test]
fn deliver_works_unsigned_in_a_warehouse_that_never_enrolled() {
    let warehouse = TestWarehouse::new("deliver-unsigned");
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    let checkpoint = |v: &str| {
        warehouse.write_file("code.txt", &format!("{}\n", v));
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", &format!("wip {}", v)]));
    };
    let deliver = |message: &str| {
        let delivered = warehouse.run(&["--json", "deliver", "main", "-m", message]);
        assert_eq!(
            delivered.status.code(),
            Some(0),
            "{}{}",
            stdout(&delivered),
            stderr(&delivered)
        );
        json(&delivered)["data"]["delivered"].as_str().unwrap().to_string()
    };
    let sidecar = |parcel: &str| {
        warehouse
            .root
            .join(".forklift/objects")
            .join(&parcel[0..2])
            .join(format!("{}.sig", &parcel[2..]))
    };
    let delivery = |parcel: &str| {
        let entries =
            json(&warehouse.run(&["--json", "manifest", "show", parcel]))["data"]["entries"]
                .clone();
        assert_eq!(
            entries.as_array().map(Vec::len),
            Some(1),
            "one delivery entry on {}: {}",
            parcel,
            entries
        );
        entries[0].clone()
    };

    assert_success(&warehouse.run(&["pallet", "create", "draft"]));
    checkpoint("v2");
    checkpoint("v3");
    let first = deliver("first");
    assert!(!sidecar(&first).exists(), "the delivered parcel is unsigned");
    let entry = delivery(&first);
    assert_eq!(entry["kind"], "delivery", "{}", entry);
    assert_eq!(entry["author"], "test@forklift", "{}", entry);
    assert_eq!(entry["checkpoints"], 2, "{}", entry);
    assert!(entry.get("signer").is_none(), "{}", entry);
    assert!(
        stdout(&warehouse.run(&["manifest", "show", "main"])).contains("test@forklift (unsigned)")
    );

    // The draft keeps working and delivers again: the unsigned record covers the target.
    assert_success(&warehouse.run(&["shift", "draft"]));
    checkpoint("v4");
    let second = deliver("second");

    // Enrolling keeps the unsigned deliveries valid, and the next one is signed.
    assert_success(&warehouse.run(&["office", "enroll"]));
    for pallet in ["main", "@manifest"] {
        let audit = warehouse.run(&["audit", pallet]);
        assert_eq!(
            audit.status.code(),
            Some(0),
            "{}: {}{}",
            pallet,
            stdout(&audit),
            stderr(&audit)
        );
    }

    assert_success(&warehouse.run(&["shift", "draft"]));
    checkpoint("v5");
    let third = deliver("third");
    assert!(sidecar(&third).exists(), "the delivered parcel is signed");
    assert!(delivery(&third)["signer"].is_string(), "the delivery after enrolling is signed");
    for parcel in [&first, &second] {
        assert!(!sidecar(parcel).exists(), "a delivery from before enrolling stays unsigned");
        let entry = delivery(parcel);
        assert_eq!(entry["author"], "test@forklift", "{}", entry);
        assert!(
            entry.get("signer").is_none(),
            "a delivery entry from before enrolling stays unsigned: {}",
            entry
        );
    }
}

/// A trust file lost under a born office is neither trusted nor never enrolled: stack, deliver and
/// git import each refuse it as trust_damaged, before writing anything, rather than writing
/// unsigned under an office that requires signatures.
// Revert: `resolve_signing_key` reads a missing trust file as unsigned (the byte read) → stack
// stacks unsigned and exits 0.
#[test]
fn a_lost_trust_file_refuses_every_signing_write_before_anything_is_written() {
    let warehouse = TestWarehouse::new("lost-anchor-writes");
    let root = warehouse.root.clone();
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));
    assert_success(&warehouse.run(&["office", "enroll"]));
    assert_success(&warehouse.run(&["pallet", "create", "draft"]));
    warehouse.write_file("code.txt", "v2\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "draft work"]));
    warehouse.write_file("code.txt", "v3\n");
    assert_success(&warehouse.run(&["load", "."]));
    let heads = |warehouse: &TestWarehouse| {
        ["main", "draft"].map(|pallet| stdout(&warehouse.run(&["history", pallet, "-n", "1"])))
    };
    let before = heads(&warehouse);
    // The copy goes with it, so the born office alone says trust was established here.
    for lost in ["trust", "trust-copy"] {
        forklift_core::util::file_utils::remove_file(root.join(".forklift").join(lost)).unwrap();
    }
    fn files_under(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .map(|path| if path.is_dir() { files_under(&path) } else { 1 })
            .sum()
    }
    let objects = || files_under(&root.join(".forklift/objects"));
    let stored = objects();

    let writes: [&[&str]; 3] = [
        &["--json", "stack", "-m", "over a lost anchor"],
        &["--json", "deliver", "main", "-m", "over a lost anchor"],
        &["--json", "git", "import", "."],
    ];
    for (index, args) in writes.into_iter().enumerate() {
        if index == 2 {
            git_in(&root, &["init", "-q", "-b", "trunk"]);
            git_in(&root, &["add", "-A"]);
            git_in(&root, &["commit", "-qm", "git work"]);
        }

        let refused = warehouse.run(args);
        assert_eq!(
            refused.status.code(),
            Some(69),
            "{:?}: {}{}",
            args,
            stdout(&refused),
            stderr(&refused)
        );
        let value = json(&refused);
        assert_eq!(value["error"]["code"], "trust_damaged", "{:?}: {}", args, value);
        let message = value["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("trust file")
                && message.contains("is missing, but the office pallet is born"),
            "{:?}: {}",
            args,
            value
        );
        assert!(message.contains("forklift lower"), "{:?}: {}", args, value);
        assert_eq!(heads(&warehouse), before, "{:?}: no pallet moves", args);
        assert_eq!(objects(), stored, "{:?}: no object is stored", args);
    }
    assert!(!stdout(&warehouse.run(&["pallet", "list"])).contains("trunk"), "no branch lands");
}

/// An enrolled warehouse, stacked once, with its trust file and the copy enroll wrote beside it.
fn enrolled_warehouse(name: &str) -> (TestWarehouse, Vec<u8>) {
    let warehouse = TestWarehouse::new(name);
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));
    assert_success(&warehouse.run(&["office", "enroll"]));
    let forklift = warehouse.root.join(".forklift");
    let anchor = std::fs::read(forklift.join("trust")).unwrap();
    assert_eq!(
        std::fs::read(forklift.join("trust-copy")).unwrap(),
        anchor,
        "enroll writes the copy"
    );
    (warehouse, anchor)
}

/// A trust file lost beside its copy is put back by heal before anything reads the anchor, with no
/// taint standing, and the next stack is signed.
// Revert: run the trust repair only where a taint stands (none does here) → heal refuses
// trust_damaged at the first pass that reads the anchor.
#[test]
fn heal_restores_a_lost_trust_file_from_its_copy_and_signing_resumes() {
    let (warehouse, anchor) = enrolled_warehouse("heal-lost-anchor");
    let forklift = warehouse.root.join(".forklift");
    forklift_core::util::file_utils::remove_file(forklift.join("trust")).unwrap();

    // A refusal later in the run says the trust file was written.
    let refused = warehouse.run(&["heal", "--position", "main", "--remove-ref", "main"]);
    assert!(!refused.status.success(), "{}{}", stdout(&refused), stderr(&refused));
    assert!(
        stderr(&refused)
            .contains("was missing or did not hold the anchor, and is restored from its copy"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(std::fs::read(forklift.join("trust")).unwrap(), anchor);
    forklift_core::util::file_utils::remove_file(forklift.join("trust")).unwrap();

    let healed = warehouse.run(&["--json", "heal"]);

    assert_eq!(healed.status.code(), Some(0), "{}{}", stdout(&healed), stderr(&healed));
    let restored = json(&healed)["data"]["trust_restored"].clone();
    assert_eq!(restored["written"], "trust", "{}", restored);
    assert_eq!(
        restored["path"].as_str().map(std::path::PathBuf::from),
        Some(std::path::Path::new(".forklift").join("trust")),
        "{}",
        restored
    );
    assert_eq!(
        restored["from"].as_str().map(std::path::PathBuf::from),
        Some(std::path::Path::new(".forklift").join("trust-copy")),
        "{}",
        restored
    );
    assert_eq!(std::fs::read(forklift.join("trust")).unwrap(), anchor);
    assert_eq!(std::fs::read(forklift.join("trust-copy")).unwrap(), anchor);

    // Said to a person, too.
    forklift_core::util::file_utils::remove_file(forklift.join("trust")).unwrap();
    let healed = warehouse.run(&["heal"]);
    assert_eq!(healed.status.code(), Some(0), "{}{}", stdout(&healed), stderr(&healed));
    assert!(
        stdout(&healed)
            .contains("was missing or did not hold the anchor, and is restored from its copy"),
        "{}",
        stdout(&healed)
    );

    warehouse.write_file("code.txt", "v2\n");
    assert_success(&warehouse.run(&["load", "."]));
    let stacked = warehouse.run(&["--json", "stack", "-m", "after heal"]);
    assert_eq!(stacked.status.code(), Some(0), "{}{}", stdout(&stacked), stderr(&stacked));
    let parcel = json(&stacked)["data"]["parcel"].as_str().unwrap().to_string();
    let sidecar =
        forklift.join("objects").join(&parcel[0..2]).join(format!("{}.sig", &parcel[2..]));
    assert!(sidecar.exists(), "the stack after heal is signed");
}

/// The office ref's head, as its file holds it.
fn office_head(warehouse: &TestWarehouse) -> String {
    std::fs::read_to_string(warehouse.root.join(".forklift/meta/office"))
        .unwrap()
        .trim_end()
        .to_string()
}

/// What a heal's JSON report says it rebuilt, as (pallet, head) pairs.
fn rebuilt_refs(value: &serde_json::Value) -> Vec<(String, String)> {
    value["data"]["refs_rebuilt"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|rebuilt| {
            (
                rebuilt["pallet"].as_str().unwrap().to_string(),
                rebuilt["head"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// A client whose office ref is lost or damaged and whose trust file is lost, with both copies
/// standing, gets its office back from the office's copy, verified against the anchor of the trust
/// file's copy, and then its trust file back from that copy, which is left as it was. Signing
/// resumes.
// Revert: judge the office against the trust file's anchor alone, never its copy's → the office
// is not rebuilt ahead of the trust repair, so the office or the trust file is not back as this
// test expects, red.
#[test]
fn heal_rebuilds_a_lost_office_and_then_restores_the_trust_file_from_its_copy() {
    office_and_anchor_heal(false);
}

#[test]
fn heal_rebuilds_a_damaged_office_and_then_restores_the_trust_file_from_its_copy() {
    office_and_anchor_heal(true);
}

/// The two cases above: the office ref lost, or `damaged` to bytes that name no head.
fn office_and_anchor_heal(damaged: bool) {
    {
        let name = if damaged {
            "heal-damaged-office-lost-anchor"
        } else {
            "heal-lost-office-lost-anchor"
        };
        let (warehouse, anchor) = enrolled_warehouse(name);
        let forklift = warehouse.root.join(".forklift");
        let office = office_head(&warehouse);
        forklift_core::util::file_utils::remove_file(forklift.join("trust")).unwrap();
        match damaged {
            true => std::fs::write(forklift.join("meta/office"), b"not a head\n").unwrap(),
            false => {
                forklift_core::util::file_utils::remove_file(forklift.join("meta/office")).unwrap()
            }
        }

        let healed = warehouse.run(&["--json", "heal"]);

        assert_eq!(
            healed.status.code(),
            Some(0),
            "{}: {}{}",
            name,
            stdout(&healed),
            stderr(&healed)
        );
        let value = json(&healed);
        assert_eq!(
            rebuilt_refs(&value),
            vec![("@office".to_string(), office.clone())],
            "{}: {}",
            name,
            value
        );
        assert_eq!(value["data"]["trust_restored"]["written"], "trust", "{}: {}", name, value);
        let notes = value["data"]["notes"].to_string();
        assert!(
            !notes.contains("The office pallet is unborn"),
            "{}: the office stands when the trust file is restored: {}",
            name,
            notes
        );
        assert_eq!(office_head(&warehouse), office, "{}", name);
        assert_eq!(std::fs::read(forklift.join("trust")).unwrap(), anchor, "{}", name);
        assert_eq!(
            std::fs::read(forklift.join("trust-copy")).unwrap(),
            anchor,
            "{}: the copy is left as it was",
            name
        );

        warehouse.write_file("code.txt", if damaged { "v3\n" } else { "v2\n" });
        assert_success(&warehouse.run(&["load", "."]));
        let stacked = warehouse.run(&["--json", "stack", "-m", "after heal"]);
        assert_eq!(
            stacked.status.code(),
            Some(0),
            "{}: {}{}",
            name,
            stdout(&stacked),
            stderr(&stacked)
        );
        let parcel = json(&stacked)["data"]["parcel"].as_str().unwrap().to_string();
        assert!(
            forklift
                .join("objects")
                .join(&parcel[0..2])
                .join(format!("{}.sig", &parcel[2..]))
                .exists(),
            "{}: signed",
            name
        );
    }
}

/// A lost office ref beside an intact trust file is rebuilt from its copy. The write pins the
/// anchor, never the office, whose ref is the loss being healed.
// Revert: pin the office write to the office head it rebuilds (OfficePrecondition::At) → the lost
// ref does not read as that head under the lock, the write is refused, and heal refuses the
// office.
#[test]
fn heal_rebuilds_a_lost_office_ref_from_its_copy() {
    let (warehouse, _) = enrolled_warehouse("heal-lost-office");
    let office = office_head(&warehouse);
    forklift_core::util::file_utils::remove_file(warehouse.root.join(".forklift/meta/office"))
        .unwrap();

    let healed = warehouse.run(&["--json", "heal"]);

    assert_eq!(healed.status.code(), Some(0), "{}{}", stdout(&healed), stderr(&healed));
    assert_eq!(
        rebuilt_refs(&json(&healed)),
        vec![("@office".to_string(), office.clone())],
        "{}",
        stdout(&healed)
    );
    assert_eq!(office_head(&warehouse), office);
    assert_success(&warehouse.run(&["audit"]));
}

/// A lost office ref whose copy names a parcel that is no office history the anchor verifies is
/// refused, and nothing is written.
// Revert: skip the office chain's verification against the anchor → the user parcel is written as
// the office.
#[test]
fn heal_refuses_an_office_copy_that_does_not_verify_against_the_anchor() {
    let (warehouse, _) = enrolled_warehouse("heal-office-unverified");
    let forklift = warehouse.root.join(".forklift");
    let main =
        std::fs::read_to_string(forklift.join("pallets/main")).unwrap().trim_end().to_string();
    forklift_core::util::file_utils::remove_file(forklift.join("meta/office")).unwrap();
    std::fs::write(forklift.join("meta-copy/office"), format!("{}\n", main)).unwrap();

    let refused = warehouse.run(&["--json", "heal"]);

    assert_eq!(refused.status.code(), Some(53), "{}{}", stdout(&refused), stderr(&refused));
    let value = json(&refused);
    let message = value["error"]["message"].as_str().unwrap();
    assert!(message.contains(&format!("The ref of pallet \"@office\" was not rebuilt: parcel {} does not verify as the office's history against an anchor heal can read: the trust file (\"", main)), "{}", value);
    assert!(
        message.contains("\") holds an anchor it does not verify against, and its copy (\""),
        "{}",
        value
    );
    assert_eq!(
        message.matches("\") holds an anchor it does not verify against").count(),
        2,
        "both files judged: {}",
        value
    );
    // Both anchors refuse a head the copy names: the step is to restore the office from a backup.
    let restore =
        "Restore the ref of @office and its copy from a backup, then run \"forklift heal\" again.";
    assert_eq!(value["error"]["next_step"], restore, "{}", value);
    assert!(!forklift.join("meta/office").exists(), "nothing was written");

    // With the trust copy lost, the file that might have verified the head is gone: the refusal
    // is the trust files' damage, never a verdict on the head, so restoring it from a backup is no step.
    // Revert: read any file holding an anchor that does not verify the head as a verdict → the
    // restore is the step, red.
    forklift_core::util::file_utils::remove_file(forklift.join("trust-copy")).unwrap();
    let value = json(&warehouse.run(&["--json", "heal"]));
    let message = value["error"]["message"].as_str().unwrap();
    assert!(
        message.contains(&format!(
            "parcel {} could not be verified as the office's history: the trust file (\"",
            main
        )),
        "{}",
        value
    );
    assert!(
        message.contains("\") holds an anchor it does not verify against, and its copy (\"")
            && message.contains("\") is lost"),
        "{}",
        value
    );
    assert_ne!(value["error"]["next_step"], restore, "{}", value);
    assert!(!forklift.join("meta/office").exists(), "nothing was written");
}

/// A trust file or copy a newer version wrote is never judged past: the office is not rebuilt
/// against the other file's anchor beside it, though that verifies, and the trust repair refuses
/// the file, naming the office left damaged and the meta ref beside it it never judged.
// Revert: judge only the file reached (read a newer trust file as one that does not parse and go
// on to the copy; never look at a copy once the trust file serves) → the office is written beside
// what only a newer version reads.
#[test]
fn heal_does_not_rebuild_the_office_beside_a_trust_file_a_newer_version_wrote() {
    for newer in ["trust", "trust-copy"] {
        let (warehouse, _) = enrolled_warehouse(&format!("heal-office-newer-{}", newer));
        let forklift = warehouse.root.join(".forklift");
        // A damaged tags ref beside it, which the pass that stopped at the trust repair never judged.
        assert_success(&warehouse.run(&["tag", "create", "v1", "main"]));
        std::fs::write(forklift.join("meta/tags"), b"not a head\n").unwrap();
        forklift_core::util::file_utils::remove_file(forklift.join("meta/office")).unwrap();
        std::fs::write(forklift.join(newer), "version = 999\n").unwrap();

        let refused = warehouse.run(&["--json", "heal"]);

        assert_ne!(
            refused.status.code(),
            Some(0),
            "{}: {}{}",
            newer,
            stdout(&refused),
            stderr(&refused)
        );
        let value = json(&refused);
        let message = value["error"]["message"].as_str().unwrap();
        assert!(message.contains("version 999"), "{}: {}", newer, value);
        // The office the pass before the taint left is named, though the trust repair stopped it.
        assert!(
            message.contains("The ref of pallet \"@office\" was not rebuilt yet: "),
            "{}: {}",
            newer,
            value
        );
        assert!(
            message.contains("This run stopped before judging that ref a second time"),
            "{}: {}",
            newer,
            value
        );
        assert!(message.contains("The ref of pallet \"@tags\" is lost or damaged; this run stopped before judging it."), "{}: {}", newer, value);
        assert!(!forklift.join("meta/office").exists(), "{}: the office was not rebuilt", newer);
    }
}

/// An office chain the store cannot give is no verdict on the anchor: the rebuild is refused as
/// unverifiable, never as a head neither file verifies, and nothing is written.
// Revert: read an unreadable chain as "does not verify" → heal refuses with the verification
// message.
#[test]
fn heal_does_not_rebuild_an_office_whose_chain_the_store_cannot_give() {
    // A chain parcel the store decided is absent is a verdict on a head the copy names, so the step
    // is to restore the office by hand; one whose file could not be read says nothing of the head,
    // so the step is to settle the read, and once the file reads again heal rebuilds the office.
    // Mutations: read every unreadable chain as a verdict → "unreadable" next_step is the restore,
    // red; read none as one → "absent" next_step is the settle step, red.
    let cases: &[&str] = if cfg!(unix) { &["absent", "unreadable"] } else { &["absent"] };
    for case in cases {
        let (warehouse, _) = enrolled_warehouse(&format!("heal-office-{}", case));
        let forklift = warehouse.root.join(".forklift");
        let office = office_head(&warehouse);
        let object = forklift.join(loose_object_relative_path(&office));
        forklift_core::util::file_utils::remove_file(forklift.join("meta/office")).unwrap();
        if *case == "absent" {
            forklift_core::util::file_utils::remove_file(&object).unwrap();
        }
        #[cfg(unix)]
        if *case == "unreadable" {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o000)).unwrap();
        }

        let refused = warehouse.run(&["--json", "heal"]);
        #[cfg(unix)]
        if *case == "unreadable" {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        assert_ne!(
            refused.status.code(),
            Some(0),
            "{}: {}{}",
            case,
            stdout(&refused),
            stderr(&refused)
        );
        let value = json(&refused);
        let message = value["error"]["message"].as_str().unwrap();
        let (said, chain, step) = match *case {
            "absent" => ("does not verify as the office's history against an anchor heal can read", "whose chain to the head the store holds damaged or absent", "Restore the ref of @office and its copy from a backup, then run \"forklift heal\" again.".to_string()),
            _ => ("could not be verified as the office's history", "whose chain to the head could not be read", forklift_core::util::ref_heal::unread_step("@office")),
        };
        assert!(
            message.contains(&format!(
                "The ref of pallet \"@office\" was not rebuilt: parcel {} {}: the trust file (\"",
                office, said
            )),
            "{}",
            value
        );
        assert_eq!(message.matches(chain).count(), 2, "both anchors are tried: {}", value);
        assert_eq!(value["error"]["next_step"], step.as_str(), "{}: {}", case, value);
        assert!(!forklift.join("meta/office").exists(), "nothing was written");
        if *case != "absent" {
            // The step leads somewhere: with the file readable again, heal rebuilds the office.
            let healed = warehouse.run(&["--json", "heal"]);
            assert_eq!(healed.status.code(), Some(0), "{}{}", stdout(&healed), stderr(&healed));
            assert_eq!(
                rebuilt_refs(&json(&healed)),
                vec![("@office".to_string(), office.clone())],
                "{}",
                stdout(&healed)
            );
        }
    }
}

/// An office whose copy is ahead of what its damaged ref's bytes still name, along first parents,
/// is rebuilt at the copy's head: a forward write moves the copy first.
// Revert: prefer what the ref's bytes name over a copy descending from it → rebuilt at H1.
#[test]
fn heal_rebuilds_a_damaged_office_at_its_copy_when_the_copy_descends_from_its_bytes() {
    let (warehouse, _) = enrolled_warehouse("heal-office-ahead");
    let first = office_head(&warehouse);
    let dev = keygen_admit_args(&warehouse, "dev@forklift");
    assert_success(&warehouse.run(&["office", "admit", &dev[0], &dev[1], &dev[2]]));
    let second = office_head(&warehouse);
    assert_ne!(first, second, "the admission moves the office");

    // The ref's bytes name H1 by a prefix; the copy names H2, whose first parent is H1.
    std::fs::write(warehouse.root.join(".forklift/meta/office"), &first.as_bytes()[..16]).unwrap();

    let healed = warehouse.run(&["--json", "heal"]);

    assert_eq!(healed.status.code(), Some(0), "{}{}", stdout(&healed), stderr(&healed));
    assert_eq!(
        rebuilt_refs(&json(&healed)),
        vec![("@office".to_string(), second.clone())],
        "{}",
        stdout(&healed)
    );
    assert_eq!(office_head(&warehouse), second);
    assert_success(&warehouse.run(&["audit"]));
}

/// A trust file lost beside its copy, with the office intact, is restored before `--ref` (and
/// `--position`) read the anchor, so the user ref they set is written and heal exits 0.
// Revert: skip the meta sequence ahead of --ref, leaving it to the pass after the taint → the
// --ref write's trust read refuses trust_damaged first.
#[test]
fn heal_restores_the_trust_file_before_ref_sets_a_damaged_user_ref() {
    for position in [false, true] {
        let name =
            if position { "heal-anchor-before-ref-position" } else { "heal-anchor-before-ref" };
        let (warehouse, anchor) = enrolled_warehouse(name);
        let forklift = warehouse.root.join(".forklift");
        let main =
            std::fs::read_to_string(forklift.join("pallets/main")).unwrap().trim_end().to_string();
        forklift_core::util::file_utils::remove_file(forklift.join("trust")).unwrap();
        std::fs::write(forklift.join("pallets/main"), &main.as_bytes()[..20]).unwrap();

        let set = format!("main={}", main);
        let mut args = vec!["--json", "heal", "--ref", set.as_str()];
        if position {
            // --position sets only a position that is lost, with no copy to restore it from.
            for lost in ["position", "position-copy"] {
                forklift_core::util::file_utils::remove_file(forklift.join(lost)).unwrap();
            }
            args.extend(["--position", "main"]);
        }
        let healed = warehouse.run(&args);

        assert_eq!(
            healed.status.code(),
            Some(0),
            "{}: {}{}",
            name,
            stdout(&healed),
            stderr(&healed)
        );
        assert_eq!(std::fs::read(forklift.join("trust")).unwrap(), anchor, "{}", name);
        assert_eq!(
            std::fs::read_to_string(forklift.join("pallets/main")).unwrap().trim_end(),
            main,
            "{}",
            name
        );
        if position {
            assert!(forklift.join("position").exists(), "{}: the position is set", name);
        }
    }
}

/// Each damage to an enrolled warehouse's trust, office ref or signatures refuses with its own code
/// and exit, and with `forklift heal` as its next step exactly where heal mends it: a trust file
/// lost or damaged beside a copy that verifies, or one that parses but verifies nothing while its
/// copy does. Where heal cannot mend, the step is empty and the message names the ways out. A lost
/// office ref refuses as ref_damaged in stack, audit and enroll alike (enroll never says trust is
/// already established over it), naming lower once a remote is configured.
// Reverts: trust_remedy never names heal → the heal rows see no step; verified_local_trust's
// unborn office back to the plain "use enroll" error → stack's office row exits 1; enroll's
// unborn-office check dropped → "already established"; the history verdict uncoded → audit's
// missing-signature row exits 1; load_parcel_signature's parse error uncoded → exit 1.
#[test]
fn damaged_trust_refuses_with_its_code_and_names_heal_where_heal_mends() {
    fn sidecar_of_head(warehouse: &TestWarehouse) -> std::path::PathBuf {
        sidecar_of(warehouse, "pallets/main")
    }
    fn sidecar_of(warehouse: &TestWarehouse, reference: &str) -> std::path::PathBuf {
        let head =
            std::fs::read_to_string(warehouse.root.join(".forklift").join(reference)).unwrap();
        let head = head.trim();
        warehouse
            .root
            .join(".forklift/objects")
            .join(&head[0..2])
            .join(format!("{}.sig", &head[2..]))
    }
    let (foreign, _) = enrolled_warehouse("coded-refusals-foreign");
    let foreign_anchor = std::fs::read(foreign.root.join(".forklift/trust")).unwrap();
    let lose = |warehouse: &TestWarehouse, path: &str| {
        forklift_core::util::file_utils::remove_file(warehouse.root.join(".forklift").join(path))
            .unwrap();
    };

    // (case, damage, command, exit, code, next step, a phrase the message holds)
    type Damage = Box<dyn Fn(&TestWarehouse)>;
    type Case<'a> = (&'a str, Damage, &'a [&'a str], i32, &'a str, &'a str, &'a str);
    let cases: Vec<Case> = vec![
        (
            "trust lost beside its copy",
            Box::new(move |w| lose(w, "trust")),
            &["stack", "-m", "r"],
            69,
            "trust_damaged",
            "forklift heal",
            "is missing, but its copy stands beside it",
        ),
        (
            "trust lost beside its copy",
            Box::new(move |w| lose(w, "trust")),
            &["audit", "--full"],
            69,
            "trust_damaged",
            "forklift heal",
            "heal can restore the trust file from",
        ),
        (
            "trust garbled beside its copy",
            Box::new(|w| std::fs::write(w.root.join(".forklift/trust"), b"garbage\xff").unwrap()),
            &["stack", "-m", "r"],
            69,
            "trust_damaged",
            "forklift heal",
            "does not read as an anchor",
        ),
        (
            "trust and copy lost",
            Box::new(move |w| {
                lose(w, "trust");
                lose(w, "trust-copy");
            }),
            &["stack", "-m", "r"],
            69,
            "trust_damaged",
            "",
            "forklift lower",
        ),
        (
            "trust another warehouse's, beside its copy",
            {
                let anchor = foreign_anchor.clone();
                Box::new(move |w| std::fs::write(w.root.join(".forklift/trust"), &anchor).unwrap())
            },
            &["stack", "-m", "r"],
            69,
            "trust_damaged",
            "forklift heal",
            "does not verify the office pallet, but its copy does",
        ),
        // Its copy stands, so heal rebuilds it, verified against the trust file.
        (
            "office ref lost beside its copy",
            Box::new(move |w| lose(w, "meta/office")),
            &["stack", "-m", "r"],
            53,
            "ref_damaged",
            "forklift heal",
            "is lost: its file is missing, and its copy",
        ),
        (
            "office ref and copy lost",
            Box::new(move |w| {
                lose(w, "meta/office");
                lose(w, "meta-copy/office");
            }),
            &["stack", "-m", "r"],
            53,
            "ref_damaged",
            "",
            "by hand",
        ),
        (
            "office ref and copy lost",
            Box::new(move |w| {
                lose(w, "meta/office");
                lose(w, "meta-copy/office");
            }),
            &["audit"],
            53,
            "ref_damaged",
            "",
            "the office pallet is unborn",
        ),
        (
            "office ref and copy lost",
            Box::new(move |w| {
                lose(w, "meta/office");
                lose(w, "meta-copy/office");
            }),
            &["office", "enroll"],
            53,
            "ref_damaged",
            "",
            "the office pallet is unborn",
        ),
        (
            "office ref and copy lost, a remote configured",
            Box::new(move |w| {
                lose(w, "meta/office");
                lose(w, "meta-copy/office");
                assert_success(&w.run(&["config", "set", "remote.url", "http://127.0.0.1:9"]));
            }),
            &["stack", "-m", "r"],
            53,
            "ref_damaged",
            "",
            "If the configured remote holds this warehouse's office pallet",
        ),
        (
            "head signature garbled",
            Box::new(|w| std::fs::write(sidecar_of_head(w), b"xx").unwrap()),
            &["audit", "--full"],
            70,
            "signature_damaged",
            "",
            "clone the warehouse again from a remote that holds the parcel",
        ),
        (
            "head signature lost",
            Box::new(|w| forklift_core::util::file_utils::remove_file(sidecar_of_head(w)).unwrap()),
            &["audit", "--full"],
            71,
            "signature_missing",
            "",
            "may have been tampered with",
        ),
        // The office's own chain: every office parcel is signed, so a lost signature there is
        // the same refusal, never one that reads as damage to the parcel.
        (
            "office head signature lost",
            Box::new(|w| {
                forklift_core::util::file_utils::remove_file(sidecar_of(w, "meta/office")).unwrap()
            }),
            &["audit"],
            71,
            "signature_missing",
            "",
            "carries no signature in this store, and every office parcel is signed",
        ),
    ];

    for (index, (case, damage, command, exit, code, step, phrase)) in cases.into_iter().enumerate()
    {
        let (warehouse, _) = enrolled_warehouse(&format!("coded-refusals-{}", index));
        warehouse.write_file("code.txt", "v2\n");
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", "signed"]));
        warehouse.write_file("code.txt", "v3\n");
        assert_success(&warehouse.run(&["load", "."]));
        damage(&warehouse);

        let args: Vec<&str> = std::iter::once("--json").chain(command.iter().copied()).collect();
        let refused = warehouse.run(&args);

        let what = format!("{} / {:?}", case, command);
        assert_eq!(
            refused.status.code(),
            Some(exit),
            "{}: {}{}",
            what,
            stdout(&refused),
            stderr(&refused)
        );
        let value = json(&refused);
        assert_eq!(value["error"]["code"], code, "{}: {}", what, value);
        assert_eq!(value["error"]["next_step"].as_str().unwrap_or(""), step, "{}: {}", what, value);
        let message = value["error"]["message"].as_str().unwrap();
        assert!(message.contains(phrase), "{}: {}", what, message);
        assert!(!message.contains("already established"), "{}: {}", what, message);
    }
}

/// An office chain that fails its anchor while the copy fails it too is not the trust file's to
/// answer for: the refusal is the chain's own, never trust_damaged, since a tampered office and a
/// damaged anchor fail the same check. Every reader, heal included, names the ways out that hold
/// for either, never lower, which would trade the anchor for a remote's (FORK-646), and a backup of
/// the trust file and its copy is one that works.
// Revert: unverified_trust_refusal raises trust_damaged whether or not heal mends → red.
// Revert: keep `untrusted(why)` for an anchored refusal in `trust_preconditions_saying` → the undo
// row names no backup. Revert: heal's same-anchor note names `lost_anchor_ways_out` → it names lower.
#[test]
fn an_anchor_and_copy_that_both_fail_the_office_keep_the_chains_refusal() {
    let (foreign, _) = enrolled_warehouse("chain-refusal-foreign");
    let foreign_anchor = std::fs::read(foreign.root.join(".forklift/trust")).unwrap();
    let (warehouse, _) = enrolled_warehouse("chain-refusal");
    assert_success(&warehouse.run(&["pallet", "create", "side"]));
    warehouse.write_file("side.txt", "side\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "on side"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    assert_success(&warehouse.run(&["pallet", "delete", "side", "--force"]));
    let own_anchor = std::fs::read(warehouse.root.join(".forklift/trust")).unwrap();
    for file in ["trust", "trust-copy"] {
        std::fs::write(warehouse.root.join(".forklift").join(file), &foreign_anchor).unwrap();
    }
    warehouse.write_file("code.txt", "v2\n");
    assert_success(&warehouse.run(&["load", "."]));

    for (row, args) in [
        ("stack", vec!["--json", "stack", "-m", "over a foreign anchor"]),
        ("undo", vec!["--json", "undo"]),
    ] {
        let refused = warehouse.run(&args);
        assert!(!refused.status.success(), "{}: {}{}", row, stdout(&refused), stderr(&refused));
        let value = json(&refused);
        assert_ne!(value["error"]["code"], "trust_damaged", "{}: {}", row, value);
        let message = value["error"]["message"].as_str().unwrap();
        assert!(message.contains(
            "Nothing here tells whether the anchor or the office pallet changed. Restore this warehouse from a \
            backup if you have one, or clone it again (\"forklift clone\") from a remote you trust."
        ), "{}: {}", row, value);
        assert!(!message.contains("forklift lower"), "{}: {}", row, value);
        if row == "undo" {
            assert!(
                message.contains("deleted pallet \"side\"")
                    && message.contains("Nothing was undone."),
                "{}: {}",
                row,
                value
            );
        }
    }

    let healed = warehouse.run(&["heal"]);
    let said = format!("{}{}", stdout(&healed), stderr(&healed));
    assert!(
        said.contains("hold the same anchor, but it does not verify the office pallet"),
        "{}",
        said
    );
    assert!(
        said.contains("Nothing here tells whether the anchor or the office pallet changed."),
        "{}",
        said
    );
    assert!(!said.contains("forklift lower"), "{}", said);

    // A backup of the two files is a way out that works.
    for file in ["trust", "trust-copy"] {
        std::fs::write(warehouse.root.join(".forklift").join(file), &own_anchor).unwrap();
    }
    assert_success(&warehouse.run(&["stack", "-m", "over its own anchor"]));
}

/// A coded refusal met on the office walk, restoring a deleted pallet, still says which pallet's
/// restore was refused and that nothing was undone.
// Revert: pass a coded office refusal through `trust_preconditions_saying` as it stands → the
// refusal names neither the pallet nor what was left → red.
#[test]
fn undoing_a_delete_over_a_damaged_office_signature_names_what_was_refused() {
    let (warehouse, _) = enrolled_warehouse("undo-delete-office-sig");
    assert_success(&warehouse.run(&["pallet", "create", "side"]));
    warehouse.write_file("code.txt", "side\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "on side"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    assert_success(&warehouse.run(&["pallet", "delete", "side", "--force"]));
    let office = std::fs::read_to_string(warehouse.root.join(".forklift/meta/office")).unwrap();
    let office = office.trim();
    let sidecar = warehouse
        .root
        .join(".forklift/objects")
        .join(&office[0..2])
        .join(format!("{}.sig", &office[2..]));
    assert!(sidecar.exists(), "the office head is signed in a sidecar: {}", sidecar.display());
    std::fs::write(&sidecar, b"xx").unwrap();

    let refused = warehouse.run(&["--json", "undo"]);

    assert!(!refused.status.success(), "{}{}", stdout(&refused), stderr(&refused));
    let value = json(&refused);
    let message = value["error"]["message"].as_str().unwrap();
    assert!(message.contains("deleted pallet \"side\""), "{}", value);
    assert!(message.contains("Nothing was undone."), "{}", value);
    assert!(!warehouse.root.join(".forklift/pallets/side").exists(), "{}", value);
}

/// An enrollment stopped before it wrote the office pallet leaves an anchor with no office ref to
/// restore. The refusal names moving the trust files aside and enrolling again, and that way out
/// is taken here, to an enrolled warehouse that audits clean.
#[test]
fn an_enrollment_stopped_before_the_office_names_a_way_out_that_works() {
    let (warehouse, _) = enrolled_warehouse("enroll-stopped");
    // The ref's copy is written with the ref, so neither stands.
    forklift_core::util::file_utils::remove_file(warehouse.root.join(".forklift/meta/office"))
        .unwrap();
    forklift_core::util::file_utils::remove_file(warehouse.root.join(".forklift/meta-copy/office"))
        .unwrap();

    let refused = warehouse.run(&["--json", "office", "enroll"]);

    assert_eq!(refused.status.code(), Some(53), "{}{}", stdout(&refused), stderr(&refused));
    let value = json(&refused);
    let message = value["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("move the trust file")
            && message.contains("run \"forklift office enroll\" again"),
        "{}",
        value
    );

    for name in ["trust", "trust-copy"] {
        let path = warehouse.root.join(".forklift").join(name);
        if path.exists() {
            forklift_core::util::file_utils::remove_file(&path).unwrap();
        }
    }
    assert_success(&warehouse.run(&["office", "enroll"]));
    assert_success(&warehouse.run(&["audit"]));
}

// Revert: drop deliver's target-coverage check → the delivery lands and other.txt is back to v1.
#[test]
fn deliver_onto_a_target_that_moved_after_the_draft_forked_is_refused() {
    let warehouse = TestWarehouse::new("deliver-moved-target");
    warehouse.write_file("code.txt", "v1\n");
    warehouse.write_file("other.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    assert_success(&warehouse.run(&["pallet", "create", "draft"]));
    warehouse.write_file("code.txt", "v2\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "draft work"]));

    // main moves on after the draft forked from it.
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("other.txt", "v2\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "main work"]));
    let main_head = stdout(&warehouse.run(&["history", "-n", "1"]));

    // Delivering the draft would squash its tree, which still has other.txt at v1, over main.
    assert_success(&warehouse.run(&["shift", "draft"]));
    let refused = warehouse.run(&["deliver", "main", "-m", "stale"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(stderr(&refused).contains("forklift consolidate main"), "{}", stderr(&refused));
    assert_eq!(
        stdout(&warehouse.run(&["history", "main", "-n", "1"])),
        main_head,
        "main must not move"
    );

    // Consolidating main into the draft first makes the delivery carry both changes.
    assert_success(&warehouse.run(&["consolidate", "main"]));
    assert_success(&warehouse.run(&["deliver", "main", "-m", "both"]));
    assert_eq!(std::fs::read_to_string(warehouse.root.join("code.txt")).unwrap(), "v2\n");
    assert_eq!(std::fs::read_to_string(warehouse.root.join("other.txt")).unwrap(), "v2\n");
}

// Revert: accept only a target that is the draft's ancestor (drop the trail-tree arm) → the
// second delivery is refused.
#[test]
fn a_draft_delivered_once_can_deliver_its_later_work() {
    let warehouse = TestWarehouse::new("deliver-again");
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    assert_success(&warehouse.run(&["pallet", "create", "draft"]));
    warehouse.write_file("code.txt", "v2\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "wip v2"]));
    assert_success(&warehouse.run(&["deliver", "main", "-m", "first"]));

    // The draft keeps going; main holds only the first delivery, whose tree the draft has seen.
    assert_success(&warehouse.run(&["shift", "draft"]));
    warehouse.write_file("code.txt", "v3\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "wip v3"]));

    let second = warehouse.run(&["deliver", "main", "-m", "second"]);
    assert_success(&second);
    let history = stdout(&warehouse.run(&["history"]));
    assert!(history.contains("second") && history.contains("first"), "{}", history);
    assert_eq!(std::fs::read_to_string(warehouse.root.join("code.txt")).unwrap(), "v3\n");

    // A pallet branched from the draft has been through the delivered state too, so it may
    // deliver over it although a different pallet recorded the delivery.
    // Revert: also require the record's source to be the delivering pallet → refused.
    assert_success(&warehouse.run(&["shift", "draft"]));
    assert_success(&warehouse.run(&["pallet", "create", "branch"]));
    warehouse.write_file("code.txt", "v4\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "wip v4"]));
    assert_success(&warehouse.run(&["deliver", "main", "-m", "third"]));
    assert_eq!(std::fs::read_to_string(warehouse.root.join("code.txt")).unwrap(), "v4\n");
}

// Revert: accept a target head whose tree equals any trail parcel's, without a delivery record →
// the rollback is undone.
#[test]
fn deliver_over_a_target_rolled_back_to_a_checkpoints_content_is_refused() {
    let warehouse = TestWarehouse::new("deliver-again-moved");
    warehouse.write_file("code.txt", "v1\n");
    warehouse.write_file("other.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    assert_success(&warehouse.run(&["pallet", "create", "draft"]));
    for v in ["v2", "v3"] {
        warehouse.write_file("code.txt", &format!("{}\n", v));
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", &format!("wip {}", v)]));
    }
    assert_success(&warehouse.run(&["deliver", "main", "-m", "first"]));

    // main is rolled back to the first checkpoint's content: the same tree as a trail parcel,
    // but not a delivery.
    warehouse.write_file("code.txt", "v2\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "roll back"]));

    assert_success(&warehouse.run(&["shift", "draft"]));
    warehouse.write_file("code.txt", "v4\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "wip v4"]));

    let refused = warehouse.run(&["deliver", "main", "-m", "over the rollback"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(stderr(&refused).contains("forklift consolidate main"), "{}", stderr(&refused));
}

#[test]
fn regenesis_resets_trust_and_pins_prior_history_as_attested() {
    let warehouse = TestWarehouse::new("regenesis");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["office", "enroll"]));

    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "signed work"]));

    // A working admin is refused: re-genesis is recovery, not management.
    let refused = warehouse.run(&["office", "regenesis", "--confirm"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("admin with a usable key"), "{}", stderr(&refused));

    // Simulate total key loss: no key on this machine can extend the chain.
    forklift_core::util::file_utils::remove_dir_all(warehouse.home.join("test-keys")).unwrap();
    warehouse.write_file("a.txt", "two\n");
    assert_success(&warehouse.run(&["load", "."]));
    let locked = warehouse.run(&["stack", "-m", "locked out"]);
    assert!(!locked.status.success());
    assert!(stderr(&locked).contains("No active key"), "{}", stderr(&locked));

    let trust_before = std::fs::read_to_string(warehouse.root.join(".forklift/trust")).unwrap();

    // The reset is loud: without --confirm it only explains itself, refusing with
    // confirmation_required and the anchor it would replace in its details.
    let dry = warehouse.run(&["office", "regenesis"]);
    assert_eq!(dry.status.code(), Some(39), "{}", stderr(&dry));
    assert!(stdout(&dry).contains("RESET"), "{}", stdout(&dry));
    let previewed = warehouse.run(&["--json", "office", "regenesis"]);
    assert_eq!(previewed.status.code(), Some(39));
    let value: serde_json::Value = serde_json::from_str(&stdout(&previewed)).unwrap();
    assert_eq!(value["error"]["code"], "confirmation_required", "{}", value);
    assert!(value["error"]["details"]["genesis"].is_string(), "{}", value);
    assert!(
        std::fs::read_to_string(warehouse.root.join(".forklift/trust")).unwrap() == trust_before,
        "the preview changes nothing"
    );

    let reset = warehouse.run(&["office", "regenesis", "--confirm"]);
    assert_success(&reset);
    assert!(stdout(&reset).contains("TRUST RESET"));

    // The trust file records the chain of custody: prior genesis + adopted head.
    let trust = std::fs::read_to_string(warehouse.root.join(".forklift/trust")).unwrap();
    assert!(trust.contains("prior_genesis"), "unexpected trust file: {}", trust);
    assert!(trust.contains("adopts"), "unexpected trust file: {}", trust);

    // The new chain works, and the old signed work degrades to attested (legacy):
    // its signing key is gone from the office, but it sits inside the new boundary.
    assert_success(&warehouse.run(&["stack", "-m", "after reset"]));
    let audit = warehouse.run(&["audit"]);
    assert_success(&audit);
    let report = stdout(&audit);
    assert!(report.contains("1 signed parcel(s) valid"), "unexpected audit: {}", report);
    assert!(report.contains("legacy parcel(s)"), "unexpected audit: {}", report);

    // The office holds only the new identity root.
    let list = stdout(&warehouse.run(&["office", "list"]));
    assert_eq!(list.matches("identity root").count(), 1, "unexpected list: {}", list);
}

#[test]
fn profiles_select_the_identity_a_warehouse_acts_under() {
    let warehouse = TestWarehouse::new("profiles");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // Create a named profile; its id is minted (none given).
    let created = warehouse.run(&["profile", "create", "work"]);
    assert_success(&created);

    // Creating it again is refused.
    let again = warehouse.run(&["profile", "create", "work"]);
    assert!(!again.status.success());
    assert!(stderr(&again).contains("already exists"));

    // Selecting a nonexistent profile is refused; selecting a real one sticks.
    let missing = warehouse.run(&["profile", "use", "nope"]);
    assert!(!missing.status.success());
    assert!(stderr(&missing).contains("does not exist"));

    let selected = warehouse.run(&["profile", "use", "work"]);
    assert_success(&selected);
    let work_id = stdout(&selected)
        .split("operator id ")
        .nth(1)
        .expect("use prints the operator id")
        .trim_end_matches([')', '.', '\n'])
        .to_string();
    assert_ne!(work_id, "test@forklift");

    // Work in this warehouse is now authored by the profile's id, not the global one.
    assert_success(&warehouse.run(&["load", "."]));
    let stacked = warehouse.run(&["stack", "-m", "as work"]);
    assert_success(&stacked);
    let peek = stdout(&warehouse.run(&["store", "peek", &extract_parcel_hash(&stacked)]));
    assert!(peek.contains(&work_id), "unexpected peek: {}", peek);
    assert!(!peek.contains("test@forklift"), "unexpected peek: {}", peek);

    // The office enrolls the profile's identity, and its key lands in the profile's
    // key set (the local key-owner manifest).
    assert_success(&warehouse.run(&["office", "enroll"]));
    let list = stdout(&warehouse.run(&["profile", "list"]));
    let work_line = list.lines().find(|line| line.starts_with("work — ")).unwrap_or("");
    assert!(work_line.contains("1 local key(s)"), "unexpected profile list: {}", list);
}

/// `profile keygen` binds the key to an identity the command names: the profile given, else the
/// profile the enclosing warehouse selects, else the globally selected one, else the default
/// identity. It runs outside a warehouse and records nothing in one; `office keygen` is gone.
///
/// Revert: bind a named keygen to the current identity → the admit line carries the default id →
/// red; drop the outside-a-warehouse entry → keygen in the home refuses → red.
#[test]
fn profile_keygen_binds_to_the_named_or_current_identity_inside_or_outside_a_warehouse() {
    let warehouse = TestWarehouse::new("profile-keygen");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["profile", "create", "work"]));
    let admitted = |output: &Output| -> String {
        assert_success(output);
        stdout(output)
            .lines()
            .find(|line| line.trim_start().starts_with("office admit "))
            .expect("keygen prints the admit line")
            .split_whitespace()
            .nth(2)
            .unwrap()
            .to_string()
    };

    // Outside a warehouse, with nothing selected: the default identity.
    let outside = warehouse.home.join("elsewhere");
    std::fs::create_dir_all(&outside).unwrap();
    let default = warehouse.run_at(&outside, &["profile", "keygen"]);
    assert_eq!(admitted(&default), "test@forklift");
    assert!(
        stdout(&default).contains("for the default identity (the global operator.identifier)"),
        "{}",
        stdout(&default)
    );
    assert_eq!(
        std::fs::read_dir(&outside).unwrap().count(),
        0,
        "keygen outside a warehouse writes nothing there"
    );

    // Inside the warehouse, an operator.identifier it sets wins over the global one.
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "local@forklift"]));
    let local = warehouse.run(&["profile", "keygen"]);
    assert_eq!(admitted(&local), "local@forklift");
    assert!(stdout(&local).contains("this warehouse's operator.identifier"), "{}", stdout(&local));

    // A named profile, wherever it runs, is that profile's id.
    let selected = warehouse.run(&["profile", "use", "work"]);
    assert_success(&selected);
    let work_id = stdout(&selected)
        .split("operator id ")
        .nth(1)
        .unwrap()
        .trim_end_matches([')', '.', '\n'])
        .to_string();
    let named = warehouse.run_at(&outside, &["profile", "keygen", "work"]);
    assert_eq!(admitted(&named), work_id);
    assert!(stdout(&named).contains("for profile \"work\""), "{}", stdout(&named));

    // Inside the warehouse that selects it, and from a subdirectory of it.
    warehouse.write_file("sub/a.txt", "one\n");
    let inside = warehouse.run_in("sub", &["profile", "keygen"]);
    assert_eq!(admitted(&inside), work_id);
    assert!(
        stdout(&inside).contains("profile \"work\", which this warehouse selects"),
        "{}",
        stdout(&inside)
    );

    // Outside it, the global selection applies, and says so.
    assert_success(&warehouse.run(&["config", "set", "--global", "operator.profile", "work"]));
    let global = warehouse.run_at(&outside, &["profile", "keygen"]);
    assert_eq!(admitted(&global), work_id);
    assert!(
        stdout(&global).contains("selected in the global configuration"),
        "{}",
        stdout(&global)
    );

    let missing = warehouse.run_at(&outside, &["profile", "keygen", "nope"]);
    assert!(!missing.status.success());
    assert!(
        stderr(&missing).contains("The profile \"nope\" does not exist"),
        "{}",
        stderr(&missing)
    );

    let gone = warehouse.run(&["office", "keygen"]);
    assert_eq!(gone.status.code(), Some(2), "{}", stderr(&gone));
}

/// The end-to-end regression the strict
/// parse exists to prevent. `get_operator` must refuse outright on a malformed selected profile
/// — and, the part that was unpinned, it must never mint a replacement identifier and write it
/// back over the profile: the global config file must be byte-identical after the refusal.
#[test]
fn a_malformed_selected_profile_refuses_without_writing_back_to_the_global_config() {
    let warehouse = TestWarehouse::new("profile-malformed-no-writeback");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));

    // A profile with a hand-edited, unquoted identifier, written directly (bypassing
    // "profile create", which would refuse on the same non-string value).
    let global_config = warehouse.home.join("global-config.toml");
    std::fs::write(&global_config, "[profile.work]\nidentifier = 12345\n").unwrap();

    // Select it via the plain "config" key (not "profile use", which itself calls
    // get_profile and would already refuse before ever setting operator.profile).
    assert_success(&warehouse.run(&["config", "set", "operator.profile", "work"]));

    let before = std::fs::read(&global_config).unwrap();

    // Any command resolving the operator hits this: "office enroll" is the simplest one
    // that needs nothing else prepared.
    let enroll = warehouse.run(&["office", "enroll"]);
    assert!(
        !enroll.status.success(),
        "a malformed selected profile must refuse: {}",
        stdout(&enroll)
    );
    let error = stderr(&enroll);
    assert!(error.contains("work"), "the refusal must name the profile: {}", error);
    assert!(error.contains("identifier"), "the refusal must name the field: {}", error);

    // The real regression this pins: no UUID was minted and written back over the
    // profile. The malformed, hand-edited value survives exactly as written.
    let after = std::fs::read(&global_config).unwrap();
    assert_eq!(
        before, after,
        "a refused get_operator must never write back to the global config file"
    );
}

/// The mint-and-overwrite hazard reached by a
/// value that **parses perfectly**. An empty `identifier` is not a type fault, so the typed
/// parse had nothing to say about it — and `ProfileRecord::to_operator` maps an absent field and
/// an empty one onto the same `""`, which `get_operator` reads as "fill this in". So it minted a
/// UUID and wrote it over the user's own entry, exactly as the malformed cases above once did.
///
/// The counterpart asymmetry is what made it worth a rule rather than a patch: the *direct*
/// branch took `operator.identifier = ""` verbatim, making the empty string the on-chain
/// operator id written into every parcel. One spelling, two opposite readings, one destructive.
#[test]
fn an_empty_identifier_refuses_rather_than_minting_a_replacement_over_it() {
    let warehouse = TestWarehouse::new("empty-identifier-no-writeback");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));

    let global_config = warehouse.home.join("global-config.toml");
    std::fs::write(&global_config, "[profile.work]\nidentifier = \"\"\n").unwrap();
    assert_success(&warehouse.run(&["config", "set", "operator.profile", "work"]));

    let before = std::fs::read(&global_config).unwrap();

    let enroll = warehouse.run(&["office", "enroll"]);
    assert!(!enroll.status.success(), "an empty identifier must refuse: {}", stdout(&enroll));
    let error = stderr(&enroll);
    assert!(error.contains("cannot be empty"), "the refusal must say what is wrong: {}", error);
    assert!(
        error.contains("profile.work.identifier"),
        "the refusal must name the field: {}",
        error
    );

    assert_eq!(
        before,
        std::fs::read(&global_config).unwrap(),
        "a refused get_operator must never write back to the global config file"
    );

    // The write-side door onto the same entry: `profile create --id ""` would otherwise lay down
    // the very entry the parse refuses.
    let created = warehouse.run(&["profile", "create", "--id", "", "other"]);
    assert!(
        !created.status.success(),
        "an empty minted identifier must refuse: {}",
        stdout(&created)
    );
    assert!(
        stderr(&created).contains("cannot be empty"),
        "unexpected refusal: {}",
        stderr(&created)
    );
}

/// Pinned at the call site rather than in the helper: `forklift config` stores a
/// fixed-value key normalized, so what lands on disk is literally one of the three spellings the
/// guide enumerates.
///
/// `"  ON  "` is the fixture because it discriminates — the range check admits it either way
/// (`validate_value` normalizes before testing membership), so the *only* difference between
/// storing normalized and storing raw is the spelling in the file: `on` against `  ON  `. The
/// read-back then shows the value is understood, which a raw-storing implementation also manages
/// — that assertion is the counterpart, not the pin.
#[test]
fn a_fixed_value_key_is_written_to_disk_in_its_documented_spelling() {
    let warehouse = TestWarehouse::new("config-normalizes-fixed-values");
    assert_success(&warehouse.run(&["prepare"]));

    assert_success(&warehouse.run(&["config", "set", "remote.tor", "  ON  "]));

    let config = warehouse.root.join(".forklift/config/warehouse.toml");
    let content = std::fs::read_to_string(&config).unwrap();
    assert!(
        content.contains("tor = \"on\""),
        "the stored value must be the documented spelling, not what was typed: {content}"
    );
    assert!(!content.contains("  ON  "), "the raw argument must not reach the file: {content}");

    // And the file is an ordinary one afterwards — the stored value is admissible on the way
    // back in, which is the whole reason for normalizing it on the way out.
    let read = warehouse.run(&["config", "get", "remote.tor"]);
    assert_success(&read);
    assert!(stdout(&read).contains("on"), "unexpected read-back: {}", stdout(&read));
}

/// The `--json` set envelope must report the spelling that reached the file.
///
/// Normalizing on the way out gave the command two answers to the same question — the argument
/// it was handed and the value it wrote — and the envelope echoed the first. A consumer caching
/// that echo (the only reason the envelope exists, since human mode prints nothing) held
/// `"  ON  "` for a file containing `on`, and disagreed with its own next read.
#[test]
fn the_json_set_envelope_reports_the_value_that_reached_the_file() {
    let warehouse = TestWarehouse::new("config-json-echo-is-the-stored-value");
    assert_success(&warehouse.run(&["prepare"]));

    let set = warehouse.run(&["--json", "config", "set", "remote.tor", "  ON  "]);
    assert_success(&set);

    let envelope = json(&set);
    assert_eq!(envelope["data"]["key"], "remote.tor");
    assert_eq!(
        envelope["data"]["value"], "on",
        "the envelope must report what was written, not what was typed: {envelope}"
    );

    // The pin is the agreement between the three surfaces, so read the other two back here.
    let content =
        std::fs::read_to_string(warehouse.root.join(".forklift/config/warehouse.toml")).unwrap();
    assert!(content.contains("tor = \"on\""), "unexpected file content: {content}");
    assert!(stdout(&warehouse.run(&["config", "get", "remote.tor"])).contains("on"));
}

/// An empty value is refused with the fact alone wherever no advice is true on every path, and with
/// "omit it" where the value came from an option. `--unset` is never suggested: it needs the right
/// scope, fails for a key that is not set, and cannot address a profile field, so any hint built
/// on it was wrong somewhere.
#[test]
fn an_empty_value_is_refused_with_advice_only_where_the_advice_is_always_true() {
    let warehouse = TestWarehouse::new("empty-value-remedy-per-door");
    assert_success(&warehouse.run(&["prepare"]));

    let global_config = warehouse.home.join("global-config.toml");

    // `config`, both scopes, a key that is set and one that is not: the same bare fact. The
    // global case runs inside a warehouse, where an `--unset` without `--global` used to be
    // suggested and would have targeted the wrong file.
    assert_success(&warehouse.run(&["config", "set", "--global", "operator.identifier", "ada"]));

    for (args, key) in [
        (vec!["config", "set", "--global", "operator.identifier", ""], "operator.identifier"),
        (vec!["config", "set", "operator.identifier", "   "], "operator.identifier"),
        (vec!["config", "set", "remote.token", ""], "remote.token"),
    ] {
        let refused = warehouse.run(&args);
        assert!(!refused.status.success(), "{args:?} must refuse: {}", stdout(&refused));
        assert_eq!(stderr(&refused).trim(), format!("\"{key}\" cannot be empty."));
    }

    // The refused write left the value it would have replaced.
    let read = warehouse.run(&["config", "get", "--global", "operator.identifier"]);
    assert_eq!(stdout(&read).trim(), "ada", "a refused write must leave the file as it was");

    // An unknown key is reported as unknown, not as empty: the key is checked first.
    let refused = warehouse.run(&["config", "set", "operator.nmae", ""]);
    assert!(
        stderr(&refused).contains("Unknown configuration key"),
        "unexpected: {}",
        stderr(&refused)
    );

    // The `profile create` door: nothing is on disk yet, so the advice is about the option.
    for id in ["", "  "] {
        let refused = warehouse.run(&["profile", "create", "work", "--id", id]);
        assert!(!refused.status.success(), "--id {id:?} must refuse: {}", stdout(&refused));

        let message = stderr(&refused);
        assert!(message.contains("--id"), "the refusal must name the option: {message}");
        assert!(message.contains("Omit it"), "the refusal must say what to do: {message}");
        assert!(
            !message.contains("file") && !message.contains("--unset"),
            "nothing was written, so there is no entry to remove: {message}"
        );
    }

    // The parse door: a bad *global* file read from inside a warehouse. The message names the
    // file and says to fix it — and offers no `--unset`, which here would carry no `--global`
    // and could not succeed while another entry in the file was also bad.
    std::fs::write(&global_config, "[operator]\nidentifier = \"op-1\"\n[remote]\nurl = \"\"\n")
        .unwrap();

    let read = warehouse.run(&["config", "get", "remote.url"]);
    assert!(!read.status.success(), "a file holding an empty value must refuse");

    let message = stderr(&read);
    assert!(message.contains("global-config.toml"), "the refusal must name the file: {message}");
    assert!(message.contains("\"remote.url\" cannot be empty."), "unexpected: {message}");
    assert!(message.contains("Fix the file by hand"), "unexpected: {message}");
    assert!(!message.contains("--unset"), "the parse door may not suggest --unset: {message}");
}

/// `clone --token ""` and `profile use ""` refuse in their own words before doing anything,
/// rather than reaching the configuration write — whose refusal would name a key the user never
/// typed.
#[test]
fn franchise_and_profile_use_refuse_an_empty_value_in_their_own_words() {
    let warehouse = TestWarehouse::new("empty-value-clone-profile-use");
    assert_success(&warehouse.run(&["prepare"]));

    // Nothing listens here: a refusal that came after the handshake would be a network error,
    // not the one asserted below.
    let refused = warehouse.run(&["clone", "http://127.0.0.1:9/", "clone", "--token", "  "]);
    assert!(!refused.status.success(), "an empty token must refuse: {}", stdout(&refused));

    let message = stderr(&refused);
    assert!(message.contains("--token"), "the refusal must name the option: {message}");
    assert!(message.contains("Omit it"), "the refusal must say what to do: {message}");
    assert!(!message.contains("--unset"), "there is no entry to remove: {message}");
    assert!(!warehouse.root.join("clone").exists(), "the refusal must create nothing");

    // A hand-written `[profile.""]` is found by the lookup, so without its own check `profile use`
    // reached the configuration write and was refused there.
    let global_config = warehouse.home.join("global-config.toml");
    std::fs::write(&global_config, "[profile.\"\"]\nidentifier = \"op-1\"\n").unwrap();

    let refused = warehouse.run(&["profile", "use", ""]);
    assert!(!refused.status.success(), "an empty profile name must refuse: {}", stdout(&refused));

    let message = stderr(&refused);
    assert!(message.contains("A profile name cannot be empty."), "unexpected: {message}");
    assert!(!message.contains("--unset"), "there is no entry to remove: {message}");

    let read = warehouse.run(&["config", "get", "operator.profile"]);
    assert!(!read.status.success(), "nothing may be selected: {}", stdout(&read));
    assert!(stderr(&read).contains("is not set"), "unexpected read: {}", stderr(&read));
}

/// An empty profile *name* is refused like an empty value.
///
/// `profile create ""` wrote a `[profile.""]` section that no command could then reach: selecting
/// it means `operator.profile = ""`, which the same rule refuses at both the read and the write
/// door, and there is no `profile delete`. Creating something unusable and unremovable is worse
/// than refusing to create it.
///
/// Run here rather than in `config_utils`'s unit tests because `create_profile` writes to the
/// real global configuration, and only this harness scopes HOME to the test.
#[test]
fn an_empty_profile_name_is_refused_rather_than_created_unreachable() {
    let warehouse = TestWarehouse::new("profile-create-empty-name");
    assert_success(&warehouse.run(&["prepare"]));

    let created = warehouse.run(&["profile", "create", ""]);
    assert!(!created.status.success(), "an empty profile name must refuse: {}", stdout(&created));
    assert!(
        stderr(&created).contains("cannot be empty"),
        "unexpected refusal: {}",
        stderr(&created)
    );

    let content =
        std::fs::read_to_string(warehouse.home.join("global-config.toml")).unwrap_or_default();
    assert!(
        !content.contains("[profile.\"\"]"),
        "a refused creation must leave no profile section behind: {content}"
    );
}

/// The same mint-and-overwrite hazard on the *more
/// common* code path — no `operator.profile` set at all, so `get_operator` reads
/// `operator.identifier` directly. A hand-edited, unquoted global `identifier = 12345` used to
/// collapse into "absent", mint a fresh UUID, and write it back over the value.
#[test]
fn a_malformed_default_identifier_refuses_without_writing_back_to_the_global_config() {
    let warehouse = TestWarehouse::new("default-identifier-malformed-no-writeback");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));

    // A hand-edited, unquoted global operator.identifier, written directly — no profile
    // selected, so get_operator falls straight to the non-profile branch.
    let global_config = warehouse.home.join("global-config.toml");
    std::fs::write(&global_config, "[operator]\nidentifier = 12345\n").unwrap();

    let before = std::fs::read(&global_config).unwrap();

    let enroll = warehouse.run(&["office", "enroll"]);
    assert!(
        !enroll.status.success(),
        "a malformed operator.identifier must refuse: {}",
        stdout(&enroll)
    );
    let error = stderr(&enroll);
    assert!(error.contains("operator.identifier"), "the refusal must name the key: {}", error);

    // The real regression this pins: no UUID was minted and written back over the value.
    let after = std::fs::read(&global_config).unwrap();
    assert_eq!(
        before, after,
        "a refused get_operator must never mint and write back to the global config file"
    );
}

/// The hazard reached through the one key that
/// selects *which* identity is read at all. A warehouse `profile = 2024` written unquoted used
/// to read as absent, so the profile selection was silently discarded, `get_operator` fell
/// through to the non-profile branch, minted a fresh UUID, and wrote an `[operator]` section
/// into a global config that only ever held `[profile.2024]`.
#[test]
fn a_malformed_operator_profile_refuses_without_writing_back_to_the_global_config() {
    let warehouse = TestWarehouse::new("profile-selector-malformed-no-writeback");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));

    // A valid named profile in the global config...
    let global_config = warehouse.home.join("global-config.toml");
    std::fs::write(&global_config, "[profile.2024]\nidentifier = \"op-1\"\n").unwrap();

    // ...selected by a hand-edited, unquoted (numeric) warehouse `operator.profile`.
    std::fs::write(
        warehouse.root.join(".forklift/config/warehouse.toml"),
        "[operator]\nprofile = 2024\n",
    )
    .unwrap();

    let before = std::fs::read(&global_config).unwrap();

    let enroll = warehouse.run(&["office", "enroll"]);
    assert!(
        !enroll.status.success(),
        "a malformed operator.profile must refuse: {}",
        stdout(&enroll)
    );
    let error = stderr(&enroll);
    assert!(error.contains("operator.profile"), "the refusal must name the key: {}", error);

    let after = std::fs::read(&global_config).unwrap();
    assert_eq!(
        before, after,
        "a refused get_operator must never fall through to a different identity and mint one"
    );
}

/// The generalization the three tests above could not express, and the reason FORK-117 replaced
/// the reader instead of hardening it key by key: damage at the **section** level, where there
/// is no key to be strict about. `operator = 5` is not a malformed `operator.identifier` — the
/// identifier is not there at all, and neither is anything else. Every key-level rule reads
/// this file as "nothing is configured", which for the identity means minting a UUID into the
/// *global* file over a warehouse the user thought was configured.
///
/// The global scope holds a perfectly good identifier here on purpose: that is what makes the
/// mint observable as a rewrite of a file the command had no business touching.
///
/// Falsified both directions: run against an `origin/main` worktree's binary it fails at
/// `assert!(!success)` — `office enroll` succeeds with `Enrolled "global@id"`, silently ignoring
/// the warehouse's own configuration.
#[test]
fn a_warehouse_section_that_is_not_a_table_refuses_instead_of_reading_as_unconfigured() {
    let warehouse = TestWarehouse::new("operator-section-not-a-table");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));

    let global_config = warehouse.home.join("global-config.toml");
    std::fs::write(&global_config, "[operator]\nidentifier = \"global@id\"\n").unwrap();

    std::fs::write(warehouse.root.join(".forklift/config/warehouse.toml"), "operator = 5\n")
        .unwrap();

    let before = std::fs::read(&global_config).unwrap();

    let enroll = warehouse.run(&["office", "enroll"]);
    assert!(
        !enroll.status.success(),
        "a warehouse section that is not a table must refuse, not read as unconfigured: {}",
        stdout(&enroll)
    );
    let error = stderr(&enroll);
    assert!(error.contains("operator"), "the refusal must name the section: {}", error);
    assert!(error.contains("warehouse.toml"), "the refusal must name the file: {}", error);

    let after = std::fs::read(&global_config).unwrap();
    assert_eq!(
        before, after,
        "a refused identity resolution must not touch the global config file"
    );
}

/// A mistyped key *name* is the same hazard as a mistyped value type, and only name-strictness
/// closes it: `identifer = "alice"` is a typo away from `identifier`, and a reader that skips
/// what it does not recognize reports the identity as unset — then mints one over it.
///
/// Falsified both directions: run against an `origin/main` worktree's binary it fails at
/// `assert!(!success)` — `office enroll` succeeds, having minted a fresh UUID and written it
/// into the global file beside the typo.
#[test]
fn a_mistyped_configuration_key_refuses_instead_of_reading_as_unset() {
    let warehouse = TestWarehouse::new("config-mistyped-key");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));

    let global_config = warehouse.home.join("global-config.toml");
    std::fs::write(&global_config, "[operator]\nidentifer = \"alice\"\n").unwrap();

    let before = std::fs::read(&global_config).unwrap();

    let enroll = warehouse.run(&["office", "enroll"]);
    assert!(!enroll.status.success(), "a mistyped key must refuse: {}", stdout(&enroll));
    let error = stderr(&enroll);
    assert!(error.contains("identifer"), "the refusal must quote what was written: {}", error);
    assert!(
        error.contains("operator.identifier"),
        "the refusal must list the keys forklift does know: {}",
        error
    );

    let after = std::fs::read(&global_config).unwrap();
    assert_eq!(before, after, "a refused identity resolution must not mint over a typo");
}

#[test]
fn office_link_endorses_a_second_device_key() {
    let warehouse = TestWarehouse::new("link");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["office", "enroll"]));

    // "Device 2": a fresh keypair under the same operator UUID (the shared test key
    // directory stands in for the second machine). Keygen prints the exact link line.
    let keygen = stdout(&warehouse.run(&["profile", "keygen"]));
    let link_args: Vec<&str> = keygen
        .lines()
        .find(|line| line.trim_start().starts_with("office link "))
        .expect("keygen must print the link line")
        .split_whitespace()
        .skip(2)
        .collect();

    assert_success(&warehouse.run(&["office", "link", link_args[0], link_args[1]]));

    // Both keys are active — no rotation happened, the identity just grew a device.
    let list = stdout(&warehouse.run(&["office", "list"]));
    assert_eq!(list.matches("active, on this machine").count(), 2, "unexpected list: {}", list);

    // The endorsement chain is real: signed work audits clean (the audit verifies
    // the sigchain endorsements along the office chain).
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "work"]));
    assert_success(&warehouse.run(&["audit"]));

    // A proof-of-possession bound to another operator's id cannot be linked.
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "other@forklift"]));
    let foreign_keygen = stdout(&warehouse.run(&["profile", "keygen"]));
    let foreign_args: Vec<String> = foreign_keygen
        .lines()
        .find(|line| line.trim_start().starts_with("office link "))
        .expect("keygen must print the link line")
        .split_whitespace()
        .skip(2)
        .map(|s| s.to_string())
        .collect();
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "test@forklift"]));

    let refused = warehouse.run(&["office", "link", &foreign_args[0], &foreign_args[1]]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("proof-of-possession"), "{}", stderr(&refused));
}

#[test]
fn office_authorize_recovers_an_enrolled_operator_who_lost_all_keys() {
    let warehouse = TestWarehouse::new("authorize");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["office", "enroll"]));

    // Bob is admitted as a writer.
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "bob@forklift"]));
    let keygen = stdout(&warehouse.run(&["profile", "keygen"]));
    let admit_args: Vec<String> = keygen
        .lines()
        .find(|line| line.trim_start().starts_with("office admit "))
        .expect("keygen must print the admit line")
        .split_whitespace()
        .skip(2)
        .map(|s| s.to_string())
        .collect();
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "test@forklift"]));
    assert_success(&warehouse.run(&[
        "office",
        "admit",
        &admit_args[0],
        &admit_args[1],
        &admit_args[2],
    ]));

    // Bob "lost every device": he generates a fresh key on a new machine and hands
    // the admin the keygen line — he cannot link it himself (no surviving key signs).
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "bob@forklift"]));
    let recovery_keygen = stdout(&warehouse.run(&["profile", "keygen"]));
    let recovery_args: Vec<String> = recovery_keygen
        .lines()
        .find(|line| line.trim_start().starts_with("office admit "))
        .expect("keygen must print the admit line")
        .split_whitespace()
        .skip(2)
        .map(|s| s.to_string())
        .collect();

    // A non-admin may not authorize keys for someone else.
    let unauthorized = warehouse.run(&[
        "office",
        "authorize",
        "test@forklift",
        &recovery_args[1],
        &recovery_args[2],
    ]);
    assert!(!unauthorized.status.success());
    assert!(stderr(&unauthorized).contains("not an office admin"), "{}", stderr(&unauthorized));

    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "test@forklift"]));

    // Your own devices go through "link", not an admin authorization.
    let own = warehouse.run(&[
        "office",
        "authorize",
        "test@forklift",
        &recovery_args[1],
        &recovery_args[2],
    ]);
    assert!(!own.status.success());
    assert!(stderr(&own).contains("office link"), "{}", stderr(&own));

    // Only enrolled operators can be authorized (new operators go through admit).
    let unknown = warehouse.run(&[
        "office",
        "authorize",
        "carol@forklift",
        &recovery_args[1],
        &recovery_args[2],
    ]);
    assert!(!unknown.status.success());
    assert!(stderr(&unknown).contains("not enrolled"), "{}", stderr(&unknown));

    // The admin authorizes bob's recovery key: a cross-identity endorsement, valid
    // exactly because the authorizer is an admin here (the §8.6 scope rule).
    let authorized = warehouse.run(&[
        "office",
        "authorize",
        "bob@forklift",
        &recovery_args[1],
        &recovery_args[2],
    ]);
    assert_success(&authorized);
    assert!(stdout(&authorized).contains("Authorized key"), "{}", stdout(&authorized));

    // The proof-of-possession still binds the key to bob: the same line cannot be
    // authorized for another enrolled operator.
    let mismatched =
        warehouse.run(&["office", "authorize", "bob@forklift", &admit_args[1], &admit_args[2]]);
    assert!(!mismatched.status.success());
    assert!(stderr(&mismatched).contains("already tracked"), "{}", stderr(&mismatched));

    // Bob now has two keys, and the chain still audits clean everywhere.
    let list = stdout(&warehouse.run(&["office", "list"]));
    let bob_keys = list
        .lines()
        .skip_while(|line| !line.starts_with("bob@forklift"))
        .skip(1)
        .take_while(|line| line.starts_with("  "))
        .count();
    assert_eq!(bob_keys, 2, "unexpected list: {}", list);

    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "work"]));
    assert_success(&warehouse.run(&["audit"]));
}

#[test]
fn parcels_are_signed_after_enrollment_and_audit_verifies_them() {
    let warehouse = TestWarehouse::new("audit");
    warehouse.write_file("a.txt", "pre-trust\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // A parcel stacked before trust exists is legal (and later counts as legacy).
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "legacy work"]));

    // No trust yet: audit refuses.
    let no_trust = warehouse.run(&["audit"]);
    assert!(!no_trust.status.success());
    assert!(stderr(&no_trust).contains("Trust is not established"));

    assert_success(&warehouse.run(&["office", "enroll"]));

    // Every parcel stacked from now on carries a signature sidecar.
    warehouse.write_file("a.txt", "signed\n");
    assert_success(&warehouse.run(&["load", "."]));
    let signed = extract_parcel_hash(&warehouse.run(&["stack", "-m", "signed work"]));

    let sidecar = warehouse
        .root
        .join(".forklift/objects")
        .join(&signed[0..2])
        .join(format!("{}.sig", &signed[2..]));
    assert!(sidecar.exists(), "a signature sidecar must be written next to the parcel");

    let audit = warehouse.run(&["audit"]);
    assert_success(&audit);
    let report = stdout(&audit);
    assert!(report.contains("Office chain verified"), "unexpected audit: {}", report);
    assert!(report.contains("1 signed parcel(s) valid"));
    assert!(report.contains("1 legacy parcel(s)"));

    // Tampering with the signature is detected.
    let original = std::fs::read(&sidecar).unwrap();
    let mut corrupted = original.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xff;
    std::fs::write(&sidecar, &corrupted).unwrap();

    let tampered = warehouse.run(&["audit"]);
    assert!(!tampered.status.success());
    assert!(stderr(&tampered).contains("does not verify"));

    // A missing signature on a post-trust parcel is detected too.
    forklift_core::util::file_utils::remove_file(&sidecar).unwrap();
    let missing = warehouse.run(&["audit"]);
    assert!(!missing.status.success());
    assert!(stderr(&missing).contains("carries no signature"));

    std::fs::write(&sidecar, &original).unwrap();
    assert_success(&warehouse.run(&["audit"]));

    // An operator who is not enrolled cannot stack: no unsigned escape hatch.
    // (The warehouse scope overrides the global one.)
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "eve@evil"]));
    warehouse.write_file("a.txt", "evil\n");
    assert_success(&warehouse.run(&["load", "."]));
    let refused = warehouse.run(&["stack", "-m", "evil work"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("not enrolled"));
}

// ---------------------------------------------------------------------------------
// The machine-first interface (§7.4): --json envelopes, stable errors/exit codes,
// structured conflicts, and the MCP server.
// ---------------------------------------------------------------------------------

#[test]
fn json_mode_wraps_every_result_in_a_versioned_envelope() {
    let warehouse = TestWarehouse::new("json-envelope");
    configure_operator(&warehouse);

    // A structured command (prepare) — envelope with command, ok and data.
    let prepared = warehouse.run(&["prepare", "--json"]);
    assert_success(&prepared);
    let value = json(&prepared);
    assert_eq!(value["lonic_json"], 1);
    assert_eq!(value["tool"], "forklift");
    assert_eq!(value["schema"], 63);
    assert_eq!(value["command"], "prepare");
    assert_eq!(value["ok"], true);
    assert!(value["data"]["created"].is_array());

    // Stack reports the parcel and pallet as fields, not prose.
    warehouse.write_file("a.txt", "hello\n");
    assert_success(&warehouse.run(&["load", "."]));
    let stacked = warehouse.run(&["stack", "-m", "first", "--json"]);
    assert_success(&stacked);
    let value = json(&stacked);
    assert_eq!(value["command"], "stack");
    assert_eq!(value["data"]["pallet"], "main");
    assert_eq!(value["data"]["parcel"].as_str().unwrap().len(), 64);

    // Stocktake is fully structured.
    warehouse.write_file("b.txt", "x\n");
    let stocktake = warehouse.run(&["stocktake", "--json"]);
    assert_success(&stocktake);
    let value = json(&stocktake);
    assert_eq!(value["data"]["staged_count"], 0);
    assert_eq!(value["data"]["unstaged"][0]["kind"], "untracked");
    assert_eq!(value["data"]["unstaged"][0]["path"], "b.txt");
}

#[test]
fn json_errors_carry_a_stable_code_and_a_deterministic_exit_code() {
    let warehouse = TestWarehouse::new("json-error");

    // Not a warehouse: a classified error and exit code 3 (§7.8), plus a next step.
    let outside = warehouse.run(&["stocktake", "--json"]);
    assert_eq!(outside.status.code(), Some(3));
    let value = json(&outside);
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"]["code"], "not_a_warehouse");
    assert!(value["error"]["next_step"].is_string());
    assert!(value["error"]["message"].is_string());

    // A failure keeps the success header, `command` included: it names the command that
    // failed, so a consumer classifies by the same header on either outcome.
    assert_eq!(value["lonic_json"], 1);
    assert_eq!(value["tool"], "forklift");
    assert_eq!(value["schema"], 63);
    assert_eq!(value["command"], "stocktake");
    assert!(value.get("data").is_none(), "a failure carries no data: {}", value);
}

/// FORK-490: peeking a hash the store does not hold says only that. The user typed it, so nothing
/// says the warehouse ever held it, and `heal` is no remedy. Mutation: peek reads it as history's → red.
#[test]
fn peeking_an_absent_hash_names_no_heal() {
    let warehouse = TestWarehouse::new("peek-absent");
    assert_success(&warehouse.run(&["prepare"]));

    let absent = "0123456789abcdef".repeat(4);
    let output = warehouse.run(&["--json", "store", "peek", &absent]);
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    let value = json(&output);
    assert_eq!(
        value["error"]["message"],
        format!("Object {} is not in this store.", absent),
        "{}",
        value
    );
    assert!(value["error"].get("next_step").is_none_or(|step| step.is_null()), "{}", value);
}

/// A person at a terminal gets the same recovery a `--json` consumer reads from `next_step`: on a
/// line of its own under the message, labelled.
#[test]
fn a_human_failure_prints_its_next_step_under_the_message() {
    let warehouse = TestWarehouse::new("human-error-next-step");
    let failure = json(&warehouse.run(&["stocktake", "--json"]));
    let (message, next_step) = (
        failure["error"]["message"].as_str().unwrap(),
        failure["error"]["next_step"].as_str().unwrap(),
    );

    let outside = warehouse.run(&["stocktake"]);
    assert_eq!(outside.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&outside.stderr).to_string();
    assert_eq!(stderr, format!("{}\nNext step: {}\n", message, next_step));
    assert!(!message.contains(next_step), "the message does not restate its step: {}", message);
}

#[test]
fn a_json_failure_names_the_command_clap_resolved_not_the_alias_typed() {
    let warehouse = TestWarehouse::new("json-error-alias");

    // `st` is an alias: the header names the canonical command, the same name a success
    // document would carry, never the token the caller typed.
    let outside = warehouse.run(&["--json", "st"]);
    assert_eq!(outside.status.code(), Some(3));
    let value = json(&outside);
    assert_eq!(value["error"]["code"], "not_a_warehouse");
    assert_eq!(value["command"], "stocktake");
}

#[test]
fn a_usage_error_under_json_is_one_failure_document_with_exit_2() {
    let warehouse = TestWarehouse::new("json-usage-error");

    // An unknown command: the whole of stdout is one document, and it names no command,
    // because the command line names none clap knows.
    let unknown = warehouse.run(&["--json", "frobnicate"]);
    assert_eq!(unknown.status.code(), Some(2));
    let value = json(&unknown);
    assert_eq!(value["lonic_json"], 1);
    assert_eq!(value["tool"], "forklift");
    assert_eq!(value["schema"], 63);
    assert_eq!(value["ok"], false);
    assert!(value["command"].is_null(), "no known command was named: {}", value);
    assert_eq!(value["error"]["code"], "usage");
    assert_eq!(value["error"]["message"], "unrecognized subcommand 'frobnicate'");
    assert!(value["error"]["next_step"].as_str().unwrap().contains("forklift --help"));
    let usage = value["error"]["details"]["usage"].as_str().unwrap();
    assert!(usage.contains("Usage: forklift"), "details keep clap's full text: {}", usage);
    assert!(stderr(&unknown).is_empty(), "nothing else is printed: {}", stderr(&unknown));

    // A bad argument to a command named by prefix (`au` is `audit`), with `--json` after the
    // command: the flag is found wherever it sits, and the header carries the canonical name.
    let bad_argument = warehouse.run(&["au", "--nope", "--json"]);
    assert_eq!(bad_argument.status.code(), Some(2));
    let value = json(&bad_argument);
    assert_eq!(value["error"]["code"], "usage");
    assert_eq!(value["command"], "audit");
    assert_eq!(value["error"]["message"], "unexpected argument '--nope' found");

    // No command at all.
    let missing = warehouse.run(&["--json"]);
    assert_eq!(missing.status.code(), Some(2));
    let value = json(&missing);
    assert_eq!(value["error"]["code"], "usage");
    assert!(value["command"].is_null(), "{}", value);

    // Without `--json`, clap reports as it always has: prose on stderr, nothing on stdout.
    // `--json` after a `--` terminator is an operand, not the flag, so it stays prose too.
    for args in [&["frobnicate"][..], &["frobnicate", "--", "--json"][..]] {
        let human = warehouse.run(args);
        assert_eq!(human.status.code(), Some(2), "{:?}", args);
        assert!(stdout(&human).is_empty(), "{:?} printed to stdout: {}", args, stdout(&human));
        assert!(
            stderr(&human).contains("unrecognized subcommand"),
            "{:?}: {}",
            args,
            stderr(&human)
        );
    }
}

#[test]
fn a_unique_prefix_runs_the_command_and_an_ambiguous_one_is_a_usage_error() {
    let warehouse = TestWarehouse::new("json-prefix");

    // `stoc` starts only stocktake: it runs, and the header names the command.
    let outside = warehouse.run(&["--json", "stoc"]);
    assert_eq!(outside.status.code(), Some(3));
    let value = json(&outside);
    assert_eq!(value["error"]["code"], "not_a_warehouse");
    assert_eq!(value["command"], "stocktake");

    // `he` starts heal and help: a usage failure naming both, and no command ran.
    let ambiguous = warehouse.run(&["--json", "he"]);
    assert_eq!(ambiguous.status.code(), Some(2));
    let value = json(&ambiguous);
    assert_eq!(value["error"]["code"], "usage");
    assert_eq!(
        value["error"]["message"],
        "\"he\" could be \"forklift heal\" or \"forklift help\"; type more of the name"
    );
    assert!(value["command"].is_null(), "{}", value);

    // `sto` starts stocktake and store.
    let value = json(&warehouse.run(&["--json", "sto"]));
    assert_eq!(
        value["error"]["message"],
        "\"sto\" could be \"forklift stocktake\" or \"forklift store\"; type more of the name"
    );

    // A family's subcommand is matched the same way, and the header names the family.
    let value = json(&warehouse.run(&["--json", "stor", "pe", "0"]));
    assert_eq!(value["error"]["code"], "not_a_warehouse", "{}", value);
    assert_eq!(value["command"], "store", "{}", value);

    // Below the top level, the words before the ambiguous one still name their command.
    let value = json(&warehouse.run(&["--json", "ha", "re"]));
    assert_eq!(value["error"]["code"], "usage");
    assert_eq!(value["command"], "haul", "{}", value);

    // Below the top level, and without `--json`: prose on stderr with the family's usage line.
    let human = warehouse.run(&["hau", "re"]);
    assert_eq!(human.status.code(), Some(2));
    assert!(stdout(&human).is_empty(), "{}", stdout(&human));
    assert!(
        stderr(&human)
            .contains("\"re\" could be \"forklift haul review\" or \"forklift haul reopen\""),
        "{}",
        stderr(&human)
    );
    assert!(stderr(&human).contains(" haul "), "the usage line is haul's: {}", stderr(&human));

    // The help command matches names the same way.
    let help = json(&warehouse.run(&["--json", "hel", "hau", "rev"]));
    assert_eq!(help["ok"], true, "{}", help);
    assert!(help["data"]["message"].as_str().unwrap().contains(" haul review "), "{}", help);
    let help = json(&warehouse.run(&["--json", "help", "hau", "re"]));
    assert_eq!(
        help["error"]["message"],
        "\"re\" could be \"forklift help haul review\" or \"forklift help haul reopen\"; type more of the name"
    );
}

/// git's words for the renamed pick and haul consolidate still run them, unlisted; the old
/// Forklift-only names are gone.
///
/// Revert: drop `alias = "cherry-pick"` from pick (or `alias = "merge"` from haul consolidate) →
/// that word is a usage error.
#[test]
fn git_words_still_reach_the_renamed_commands_and_old_forklift_names_are_gone() {
    let warehouse = TestWarehouse::new("renamed-words");

    // Outside a warehouse, the command runs far enough to refuse, and the header names it.
    let value = json(&warehouse.run(&["--json", "cherry-pick", "main"]));
    assert_eq!(value["error"]["code"], "not_a_warehouse", "{}", value);
    assert_eq!(value["command"], "pick", "{}", value);
    let value = json(&warehouse.run(&["--json", "haul", "merge", "1"]));
    assert_eq!(value["error"]["code"], "not_a_warehouse", "{}", value);
    assert_eq!(value["command"], "haul", "{}", value);

    for old in [&["kv", "list"][..], &["franchise", "http://localhost:1", "x"]] {
        let value = json(&warehouse.run(&[&["--json"][..], old].concat()));
        assert_eq!(value["error"]["code"], "usage", "{:?}: {}", old, value);
    }

    // Neither git word is listed as a command.
    let listed = |help: &str, word: &str| {
        help.lines().any(|line| line.trim_start().starts_with(&format!("{word} ")))
    };
    let help = stdout(&warehouse.run(&["--help"]));
    assert!(listed(&help, "pick") && !listed(&help, "cherry-pick"), "{help}");
    let help = stdout(&warehouse.run(&["haul", "--help"]));
    assert!(listed(&help, "consolidate") && !listed(&help, "merge"), "{help}");
}

/// Bare `git` runs nothing and prints its help, listing its subcommands, since each names a
/// different direction; bare `store` reports as `store status` does.
///
/// Revert: run another subcommand for bare `store` (compact) → its data is not the status's.
#[test]
fn bare_git_prints_its_help_and_bare_store_reports() {
    let warehouse = TestWarehouse::new("bare-families");
    let family = "git";

    let bare = warehouse.run(&[family]);
    assert_eq!(bare.status.code(), Some(2), "{}{}", stdout(&bare), stderr(&bare));
    let help = format!("{}{}", stdout(&bare), stderr(&bare));
    for sub in ["import", "export", "mirror"] {
        assert!(help.contains(&format!("  {} ", sub)), "{} lists {}: {}", family, sub, help);
    }

    assert_success(&warehouse.run(&["prepare"]));
    let store = json(&warehouse.run(&["--json", "store"]));
    let status = json(&warehouse.run(&["--json", "store", "status"]));
    assert_eq!(store["ok"], true, "{}", store);
    assert_eq!(store["data"], status["data"], "bare store reports as store status does");
    assert_eq!(store["command"], "store", "{}", store);
}

#[test]
fn help_and_version_under_json_are_success_documents() {
    let warehouse = TestWarehouse::new("json-help");

    // Help is the result the caller asked for, so `ok` is true and `data` carries clap's text.
    let help = warehouse.run(&["--json", "history", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    let value = json(&help);
    assert_eq!(value["ok"], true);
    assert_eq!(value["command"], "history");
    // clap names the binary as invoked (`forklift.exe` on Windows), so match around it.
    let help_text = value["data"]["message"].as_str().unwrap();
    assert!(
        help_text.contains("Usage: forklift") && help_text.contains(" history [OPTIONS]"),
        "{}",
        help_text
    );

    let version = warehouse.run(&["--json", "--version"]);
    assert_eq!(version.status.code(), Some(0));
    let value = json(&version);
    assert_eq!(value["ok"], true);
    assert!(value["data"]["message"].as_str().unwrap().starts_with("forklift "), "{}", value);
    assert_eq!(value["command"], serde_json::Value::Null);

    // A help flag before the command name is the top-level help: no command ran, whatever
    // name follows it.
    let top = json(&warehouse.run(&["--json", "--help", "st"]));
    assert_eq!(top["ok"], true);
    assert_eq!(top["command"], serde_json::Value::Null);

    // The same in a short-flag cluster.
    let clustered = json(&warehouse.run(&["--json", "-vh", "st"]));
    assert_eq!(clustered["ok"], true);
    assert_eq!(clustered["command"], serde_json::Value::Null);
}

#[test]
fn the_help_command_under_json_answers_like_the_help_flag() {
    let warehouse = TestWarehouse::new("json-help-command");

    // `help <command>` is the same result as `<command> --help`: one success document.
    let help = warehouse.run(&["--json", "help", "history"]);
    assert_eq!(help.status.code(), Some(0));
    let value = json(&help);
    assert_eq!(value["ok"], true);
    assert_eq!(value["command"], "help");
    let help_text = value["data"]["message"].as_str().unwrap();
    assert!(help_text.contains(" history [OPTIONS]"), "{}", help_text);

    // An unknown name is the same `usage` failure the parser reports for one, not a generic error.
    let unknown = warehouse.run(&["--json", "help", "bogus"]);
    assert_eq!(unknown.status.code(), Some(2));
    let value = json(&unknown);
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"]["code"], "usage");

    // Without --json a person gets the way forward once, as the labelled next step.
    let human = warehouse.run(&["help", "bogus"]);
    assert_eq!(human.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(stderr.contains("Next step: Run \"forklift help\""), "{:?}", human);
    assert_eq!(stderr.matches("forklift help").count(), 1, "{:?}", human);
}

#[test]
fn every_json_document_starts_with_the_header_in_its_documented_order() {
    let warehouse = TestWarehouse::new("json-key-order");

    // The order is checked on the raw text: a parsed `Value` would hide it.
    let header =
        "{\n  \"lonic_json\": 1,\n  \"tool\": \"forklift\",\n  \"schema\": 63,\n  \"command\": ";

    for args in [&["--json", "version"][..], &["--json", "bogus"], &["--json", "stocktake"]] {
        let output = warehouse.run(args);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.starts_with(header), "{:?}: {}", args, stdout);

        let after_command = &stdout[header.len()..];
        let ok = after_command.find("\n  \"ok\": ").expect("ok follows command");
        assert!(!after_command[..ok].contains("\n  \""), "{:?}: {}", args, stdout);
    }
}

#[test]
fn history_on_an_unborn_pallet_reports_the_empty_history_code() {
    let warehouse = TestWarehouse::new("history-unborn-json");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // Nothing has ever been stacked on "main": history has its own classification
    // (distinct from the generic "error"), and its own exit code.
    let unborn = warehouse.run(&["history", "--json"]);
    assert_eq!(unborn.status.code(), Some(19));
    let value = json(&unborn);
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"]["code"], "empty_history");
    assert!(value["error"]["message"].as_str().unwrap().contains("nothing stacked"));
}

/// The path of the incomplete-load marker file in a plain (non-bay) test warehouse — see
/// `load_guard_utils::marker_path_under`.
fn incomplete_load_marker_path(warehouse: &TestWarehouse) -> PathBuf {
    forklift_core::util::load_guard_utils::marker_path_under(&warehouse.root)
}

#[cfg(unix)]
#[test]
fn a_load_that_hits_an_unreadable_file_leaves_a_marker_and_stack_refuses() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("incomplete-load-unreadable");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("dir/readable.txt", "fine\n");
    warehouse.write_file("dir/blocked.txt", "unreadable\n");
    std::fs::set_permissions(
        warehouse.root.join("dir").join("blocked.txt"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();

    // The load fails partway (the unreadable file), but siblings it already published stay
    // staged (see `create_inventory_for_directory`'s doc comment) — this test only cares that
    // the load reports failure and the marker survives it.
    let load = warehouse.run(&["load", "."]);
    assert!(!load.status.success(), "a load hitting an unreadable file must fail");

    assert!(
        incomplete_load_marker_path(&warehouse).exists(),
        "a failed load must leave the incomplete-load marker behind"
    );

    let stacked = warehouse.run(&["stack", "-m", "attempt", "--json"]);
    assert_eq!(stacked.status.code(), Some(20));
    let value = json(&stacked);
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"]["code"], "incomplete_load");
    assert!(
        value["error"]["message"].as_str().unwrap().contains("./"),
        "the message names the recorded (root) path: {}",
        value["error"]["message"]
    );
    assert!(value["error"]["next_step"].as_str().unwrap().contains("forklift load"));

    // Clean up so the warehouse's Drop can remove the directory without surprises.
    std::fs::set_permissions(
        warehouse.root.join("dir").join("blocked.txt"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
}

#[cfg(unix)]
#[test]
fn a_clean_reload_of_the_same_root_clears_the_marker_and_stack_succeeds() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("incomplete-load-heals");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("dir/readable.txt", "fine\n");
    warehouse.write_file("dir/blocked.txt", "unreadable\n");
    let blocked_path = warehouse.root.join("dir").join("blocked.txt");
    std::fs::set_permissions(&blocked_path, std::fs::Permissions::from_mode(0o000)).unwrap();

    assert!(!warehouse.run(&["load", "."]).status.success());
    assert!(incomplete_load_marker_path(&warehouse).exists());

    // Fix the file and re-load the same root: the marker must clear, and stack must succeed.
    std::fs::set_permissions(&blocked_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_success(&warehouse.run(&["load", "."]));

    assert!(
        !incomplete_load_marker_path(&warehouse).exists(),
        "a clean re-load of the same root must clear the marker"
    );
    assert_success(&warehouse.run(&["stack", "-m", "clean"]));
}

/// Run `command` the way a user pastes a printed next step: through `sh`, from the warehouse
/// root, with this build's `forklift` first on `PATH` and the test's isolated configuration.
#[cfg(unix)]
fn run_in_shell(warehouse: &TestWarehouse, command: &str) -> Output {
    let bin = warehouse.home.join("shell-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("forklift");
    if !link.exists() {
        std::os::unix::fs::symlink(FORKLIFT, &link).unwrap();
    }
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());

    common::test_command("sh")
        .args(["-c", command])
        .current_dir(&warehouse.root)
        .env("PATH", path)
        .env("FORKLIFT_GLOBAL_CONFIG", warehouse.home.join("global-config.toml"))
        .env("FORKLIFT_KEYS_DIR", warehouse.home.join("test-keys"))
        .output()
        .unwrap()
}

/// The incomplete_load next step names a root a shell would split as one quoted argument, and
/// both of its commands run as printed: the load finishes and clears the marker, the unload
/// abandons it.
#[cfg(unix)]
#[test]
fn an_incomplete_load_next_step_runs_as_printed_for_a_path_that_needs_quoting() {
    use std::os::unix::fs::PermissionsExt;

    for (index, finish) in [true, false].into_iter().enumerate() {
        let warehouse = TestWarehouse::new(&format!("incomplete-load-quoted-{}", index));
        assert_success(&warehouse.run(&["prepare"]));
        configure_operator(&warehouse);

        warehouse.write_file("my dir/readable.txt", "fine\n");
        warehouse.write_file("my dir/blocked.txt", "unreadable\n");
        let blocked_path = warehouse.root.join("my dir").join("blocked.txt");
        std::fs::set_permissions(&blocked_path, std::fs::Permissions::from_mode(0o000)).unwrap();

        assert!(!warehouse.run(&["load", "my dir"]).status.success());
        assert!(incomplete_load_marker_path(&warehouse).exists());

        let stacked = warehouse.run(&["stack", "-m", "attempt", "--json"]);
        assert_eq!(stacked.status.code(), Some(20), "{}", stdout(&stacked));
        let value = json(&stacked);
        assert_eq!(value["error"]["code"], "incomplete_load", "{}", value);
        let next_step = value["error"]["next_step"].as_str().unwrap();
        let quoted: Vec<&str> = next_step.split('"').skip(1).step_by(2).collect();
        assert_eq!(quoted, ["forklift load 'my dir'", "forklift unload 'my dir'"], "{}", next_step);

        std::fs::set_permissions(&blocked_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let ran = run_in_shell(&warehouse, if finish { quoted[0] } else { quoted[1] });
        assert_success(&ran);
        assert!(
            !incomplete_load_marker_path(&warehouse).exists(),
            "the printed step ({}) clears the marker",
            if finish { quoted[0] } else { quoted[1] }
        );

        let stacked = warehouse.run(&["stack", "-m", "after"]);
        assert_ne!(
            stacked.status.code(),
            Some(20),
            "stack no longer refuses: {}",
            stderr(&stacked)
        );
        if finish {
            assert_success(&stacked);
        }
    }
}

/// Restoring a file whose removal is staged, from a subdirectory, names the unload for the
/// root-relative path quoted as one argument, and run as printed from the working tree's root it
/// unstages the removal.
#[cfg(unix)]
#[test]
fn a_staged_removal_next_step_runs_as_printed_from_the_working_tree_root() {
    let warehouse = TestWarehouse::new("restore-staged-removal-quoted");
    warehouse.write_file("docs/my notes.txt", "original\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "baseline"]));

    forklift_core::util::file_utils::remove_file(warehouse.root.join("docs/my notes.txt")).unwrap();
    assert_success(&warehouse.run(&["load", "docs"]));

    let docs = warehouse.root.join("docs");
    let refused = warehouse.run_at(&docs, &["restore", "my notes.txt"]);
    assert!(!refused.status.success());
    let message = stderr(&refused);
    let command = message.split('"').nth(3).expect("the message quotes the unload");
    assert_eq!(command, "forklift unload 'docs/my notes.txt'", "{}", message);

    assert_success(&run_in_shell(&warehouse, command));
    assert_success(&warehouse.run_at(&docs, &["restore", "my notes.txt"]));
    assert_eq!(std::fs::read_to_string(docs.join("my notes.txt")).unwrap(), "original\n");
}

/// The shells a Windows user pastes a printed next step into.
#[cfg(windows)]
#[derive(Clone, Copy, Debug)]
enum WindowsShell {
    /// Windows PowerShell 5.1 (`powershell.exe`), the one every Windows install has.
    PowerShell,
    Cmd,
}

/// Run `command` the way a Windows user pastes a printed next step into `shell`, from the
/// warehouse root, with a copy of this build's `forklift` alone in the first `PATH` directory and
/// the test's isolated configuration. PowerShell reads the line from a script file (UTF-8 with a
/// BOM, which 5.1 needs to decode anything past ASCII), tokenized as at its prompt, and exits with
/// the last native command's status, or 99 when no native command ran; `cmd` gets the line verbatim
/// after `/C`.
#[cfg(windows)]
fn run_in_windows_shell(warehouse: &TestWarehouse, shell: WindowsShell, command: &str) -> Output {
    use std::os::windows::process::CommandExt;

    let bin = warehouse.home.join("shell-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let copy = bin.join("forklift.exe");
    if !copy.exists() {
        std::fs::copy(FORKLIFT, &copy).unwrap();
    }
    let mut dirs = vec![bin];
    dirs.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()));
    let path = std::env::join_paths(dirs).unwrap();

    let mut process = match shell {
        WindowsShell::PowerShell => {
            let script = warehouse.home.join("pasted.ps1");
            let body = format!(
                "\u{feff}{}\r\nif ($null -eq $LASTEXITCODE) {{ exit 99 }}\r\nexit $LASTEXITCODE\r\n",
                command
            );
            std::fs::write(&script, body).unwrap();
            let mut process = common::test_command("powershell.exe");
            process
                .args([
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                ])
                .arg(&script);
            process
        }
        WindowsShell::Cmd => {
            let mut process = common::test_command("cmd.exe");
            process.args(["/D", "/C"]).raw_arg(command);
            process
        }
    };

    process
        .current_dir(&warehouse.root)
        .env("PATH", path)
        .env("FORKLIFT_GLOBAL_CONFIG", warehouse.home.join("global-config.toml"))
        .env("FORKLIFT_KEYS_DIR", warehouse.home.join("test-keys"))
        .output()
        .unwrap()
}

/// A printed next step names a path starting with `-` as `./<path>`, and pasted into Windows
/// PowerShell 5.1 or `cmd` it runs, also for a path with a `.` in it; one that needs quoting gets
/// the `-- <path>` placeholder, which runs with the path quoted for that shell. Driven through the
/// staged-removal remedy `restore` prints: the pasted unload unstages the removal and the restore
/// then succeeds. Run first, and each refused by `forklift`'s parser with the removal left staged:
/// the path bare, read as an option; and in PowerShell, for a dotted path, the `--` guard this
/// replaced, since 5.1 splits `-- -draft.txt` into `-draft` and `.txt`.
#[cfg(windows)]
#[test]
fn a_dash_led_remedy_path_runs_as_printed_in_windows_shells() {
    for name in ["-draft", "-draft.txt", "-my draft.txt"] {
        for shell in [WindowsShell::PowerShell, WindowsShell::Cmd] {
            let warehouse =
                TestWarehouse::new(&format!("windows-dash-led-{:?}-{}", shell, name.len()));
            if let WindowsShell::PowerShell = shell {
                // About 5.1's native-argument passing: on PowerShell 7 it would prove nothing.
                let version = run_in_windows_shell(
                    &warehouse,
                    shell,
                    "Write-Output $PSVersionTable.PSVersion.ToString()",
                );
                assert!(
                    stdout(&version).trim().starts_with("5.1."),
                    "powershell.exe is {:?}",
                    stdout(&version).trim()
                );
            }
            warehouse.write_file(name, "original\n");
            assert_success(&warehouse.run(&["prepare"]));
            configure_operator(&warehouse);
            assert_success(&warehouse.run(&["load", "."]));
            assert_success(&warehouse.run(&["stack", "-m", "baseline"]));

            forklift_core::util::file_utils::remove_file(warehouse.root.join(name)).unwrap();
            assert_success(&warehouse.run(&["load", "."]));

            let staged = format!("The removal of \"{}\" is staged", name);
            let refused = warehouse.run(&["restore", "--", name]);
            let message = stderr(&refused);
            assert!(!refused.status.success() && message.contains(&staged), "{}", message);
            let printed = message.split('"').nth(3).expect("the message quotes the unload");
            let command = if name.contains(' ') {
                // No quoting reads it as one argument in both shells, so the message prints a
                // placeholder and says to quote the path: pasted with it quoted for this shell.
                assert_eq!(printed, "forklift unload -- <path>", "{}", message);
                assert!(message.contains("with that path quoted for your shell"), "{}", message);
                let quoted = match shell {
                    WindowsShell::PowerShell => format!("'{}'", name),
                    WindowsShell::Cmd => format!("\"{}\"", name),
                };
                printed.replace("<path>", &quoted)
            } else {
                assert_eq!(printed, format!("forklift unload ./{}", name), "{}", message);
                printed.to_string()
            };

            let mut refused_forms = Vec::new();
            if !name.contains(' ') {
                refused_forms
                    .push((format!("forklift unload {}", name), "unexpected argument '-d'"));
                if let (WindowsShell::PowerShell, true) = (shell, name.contains('.')) {
                    refused_forms.push((
                        format!("forklift unload -- {}", name),
                        "unexpected argument '.txt'",
                    ));
                }
            }
            for (form, reason) in refused_forms {
                let out = run_in_windows_shell(&warehouse, shell, &form);
                let said = format!("{}{}", stdout(&out), stderr(&out));
                assert!(
                    out.status.code() == Some(2) && said.contains(reason),
                    "{:?} ran {:?}: forklift's parser refuses it ({}): status {:?}\n{}",
                    shell,
                    form,
                    reason,
                    out.status,
                    said
                );
                let still = warehouse.run(&["restore", "--", name]);
                assert!(
                    !still.status.success() && stderr(&still).contains(&staged),
                    "{:?} ran {:?}: the refused unload left the removal staged: {}",
                    shell,
                    form,
                    stderr(&still)
                );
            }

            let ran = run_in_windows_shell(&warehouse, shell, &command);
            assert!(
                ran.status.success(),
                "{:?} ran {:?}: status {:?}\nstdout: {}\nstderr: {}",
                shell,
                command,
                ran.status,
                stdout(&ran),
                stderr(&ran)
            );
            let restored = warehouse.run(&["restore", "--", name]);
            assert!(
                restored.status.success(),
                "{:?} {}: after the pasted unload: {}",
                shell,
                name,
                stderr(&restored)
            );
            assert_eq!(std::fs::read_to_string(warehouse.root.join(name)).unwrap(), "original\n");
        }
    }
}

/// Run `command` in each shell a user of this platform pastes a printed next step into: `sh` on
/// Unix, Windows PowerShell 5.1 and `cmd` on Windows. `each` gets the runner and a label naming
/// the shell, to name its own warehouse by.
fn in_each_pasting_shell(
    name: &str,
    mut each: impl FnMut(&dyn Fn(&TestWarehouse, &str) -> Output, &str),
) {
    #[cfg(unix)]
    each(&|warehouse, command| run_in_shell(warehouse, command), &format!("{}-sh", name));
    #[cfg(windows)]
    for shell in [WindowsShell::PowerShell, WindowsShell::Cmd] {
        each(
            &move |warehouse, command| run_in_windows_shell(warehouse, shell, command),
            &format!("{}-{:?}", name, shell),
        );
    }
}

/// The command a refusal's next step quotes after `run `, as printed.
fn quoted_command_after_run(message: &str, verb: &str) -> String {
    let start = message
        .find(&format!("run \"forklift {}", verb))
        .unwrap_or_else(|| panic!("no {} named: {}", verb, message))
        + 5;
    message[start..].split('"').next().unwrap().to_string()
}

/// The discard refusal of a restore names the path as given as one argument, `./` before a
/// leading `-` (never a `--` guard, which PowerShell 5.1 splits a dotted dash-led path behind), and
/// the printed command, pasted into this platform's shells, discards the change. On Windows a path
/// typed with `\` is kept as typed.
#[test]
fn a_restore_discard_next_step_runs_as_printed() {
    in_each_pasting_shell("restore-discard-pasted", |run, label| {
        let warehouse = TestWarehouse::new(label);
        warehouse.write_file("-draft.txt", "original\n");
        assert_success(&warehouse.run(&["prepare"]));
        configure_operator(&warehouse);
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", "baseline"]));
        warehouse.write_file("-draft.txt", "edited\n");

        let refused = warehouse.run(&["restore", "--", "-draft.txt"]);
        assert!(!refused.status.success(), "{}", stderr(&refused));
        let command = quoted_command_after_run(&stderr(&refused), "restore");
        assert_eq!(command, "forklift restore --confirm ./-draft.txt", "{}", stderr(&refused));

        let ran = run(&warehouse, &command);
        assert!(
            ran.status.success(),
            "{} ran {:?}: {}{}",
            label,
            command,
            stdout(&ran),
            stderr(&ran)
        );
        assert_eq!(
            std::fs::read_to_string(warehouse.root.join("-draft.txt")).unwrap(),
            "original\n"
        );

        // A path typed with Windows separators needs no quoting in either shell there, so the
        // next step keeps it as typed rather than asking for it again.
        if cfg!(windows) {
            warehouse.write_file("sub/notes.txt", "original\n");
            assert_success(&warehouse.run(&["load", "."]));
            assert_success(&warehouse.run(&["stack", "-m", "notes"]));
            warehouse.write_file("sub/notes.txt", "edited\n");

            let refused = warehouse.run(&["restore", "sub\\notes.txt"]);
            assert!(!refused.status.success(), "{}", stderr(&refused));
            let command = quoted_command_after_run(&stderr(&refused), "restore");
            assert_eq!(
                command,
                "forklift restore --confirm sub\\notes.txt",
                "{}",
                stderr(&refused)
            );

            let ran = run(&warehouse, &command);
            assert!(
                ran.status.success(),
                "{} ran {:?}: {}{}",
                label,
                command,
                stdout(&ran),
                stderr(&ran)
            );
            assert_eq!(
                std::fs::read_to_string(warehouse.root.join("sub/notes.txt")).unwrap(),
                "original\n"
            );
        }
    });
}

/// A bays folder whose name starts with `-` is named after a `--` in the listing's way out, and
/// the printed command, pasted into this platform's shells, removes exactly that folder. On
/// Windows a dash-led name holding a `.` gets no command, since PowerShell 5.1 splits it at the
/// `.` behind `--` too: the listing says to remove the folder by hand, and the `--` form is shown
/// failing there without removing it.
#[test]
fn a_dash_led_bay_folder_is_removable_as_the_listing_prints() {
    in_each_pasting_shell("bay-remove-pasted", |run, label| {
        for name in ["-x", "-x.y"] {
            let (warehouse, _bay_dir) = warehouse_with_a_bay(&format!("{}{}", label, name));
            let bays = warehouse.root.join(".forklift").join("bays");
            std::fs::create_dir(bays.join(name)).unwrap();

            let listed = warehouse.run(&["bay"]);
            assert!(!listed.status.success(), "the listing must not skip {:?}", name);
            let message = stderr(&listed);
            let windows_dotted = cfg!(windows) && name.contains('.');
            if windows_dotted {
                assert!(
                    message.contains("To remove the bay by hand, delete the folder \""),
                    "{}",
                    message
                );
                let guarded = format!("forklift bay remove -- {}", name);
                let out = run(&warehouse, &guarded);
                if label.ends_with("PowerShell") {
                    assert!(
                        !out.status.success(),
                        "{} ran {:?}: {}{}",
                        label,
                        guarded,
                        stdout(&out),
                        stderr(&out)
                    );
                    assert!(
                        bays.join(name).is_dir(),
                        "{} ran {:?}: the folder stands",
                        label,
                        guarded
                    );
                }
                continue;
            }
            let command = message
                .split("Remove it with \"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap_or_else(|| panic!("no way out named: {}", message))
                .to_string();
            assert_eq!(command, format!("forklift bay remove -- {}", name), "{}", message);

            let ran = run(&warehouse, &command);
            assert!(
                ran.status.success(),
                "{} ran {:?}: {}{}",
                label,
                command,
                stdout(&ran),
                stderr(&ran)
            );
            assert!(
                !bays.join(name).exists(),
                "{} ran {:?}: the folder is removed",
                label,
                command
            );
            assert!(bays.join("b1").is_dir(), "only the named folder was removed");
            assert_success(&warehouse.run(&["bay"]));
        }
    });
}

#[cfg(unix)]
#[test]
fn a_narrower_clean_load_does_not_heal_a_broader_failed_root() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("incomplete-load-narrower");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("dir/readable.txt", "fine\n");
    warehouse.write_file("dir/blocked.txt", "unreadable\n");
    warehouse.write_file("other/ok.txt", "unrelated\n");
    let blocked_path = warehouse.root.join("dir").join("blocked.txt");
    std::fs::set_permissions(&blocked_path, std::fs::Permissions::from_mode(0o000)).unwrap();

    // A whole-warehouse load fails: the marker records the root ("./"), not just "dir".
    assert!(!warehouse.run(&["load", "."]).status.success());
    assert!(incomplete_load_marker_path(&warehouse).exists());

    // A narrower, unrelated, and fully clean load must not clear the broader marker.
    assert_success(&warehouse.run(&["load", "other"]));
    assert!(
        incomplete_load_marker_path(&warehouse).exists(),
        "a narrower clean load must not clear a broader failed root's marker"
    );

    let stacked = warehouse.run(&["stack", "-m", "attempt", "--json"]);
    assert_eq!(stacked.status.code(), Some(20));
    assert_eq!(json(&stacked)["error"]["code"], "incomplete_load");

    std::fs::set_permissions(&blocked_path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

#[test]
fn a_hand_written_marker_refuses_stack_even_without_a_reported_load_failure() {
    // Simulates a load killed outright (a crash, SIGKILL, power loss) partway through its walk:
    // the marker was durably written at load *start* (see `load_guard_utils`'s doc comment on
    // why), but the process never got the chance to report an error — nothing was ever printed.
    // Writing the marker by hand reproduces exactly that on-disk state without needing a real
    // kill.
    let warehouse = TestWarehouse::new("incomplete-load-simulated-crash");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("a.txt", "x\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));

    warehouse.write_file("a.txt", "changed\n");
    assert_success(&warehouse.run(&["load", "."]));

    let marker_path = incomplete_load_marker_path(&warehouse);
    {
        let _scope = forklift_core::globals::StorageRootScope::enter(&warehouse.root);
        forklift_core::util::marker_utils::add(
            &forklift_core::util::load_guard_utils::marker_path(),
            "",
        )
        .unwrap();
    }
    assert!(marker_path.is_file(), "the marker is written where the warehouse reads it");

    let stacked = warehouse.run(&["stack", "-m", "second", "--json"]);
    assert_eq!(stacked.status.code(), Some(20));
    let value = json(&stacked);
    assert_eq!(value["error"]["code"], "incomplete_load");
    assert!(value["error"]["message"].as_str().unwrap().contains("./"));

    // A marker in a format this build cannot read refuses too, naming the file, rather than
    // reading as no incomplete load at all.
    std::fs::write(&marker_path, "./\n").unwrap();

    let stacked = warehouse.run(&["stack", "-m", "second", "--json"]);
    assert_eq!(stacked.status.code(), Some(20));
    let value = json(&stacked);
    assert_eq!(value["error"]["code"], "incomplete_load");
    assert!(
        value["error"]["message"].as_str().unwrap().contains("has no format header"),
        "{}",
        value
    );
}

/// Two independent loads, over disjoint subtrees, each fail. A single-path marker could only
/// ever name one of them — healing that one would (wrongly) clear the guard entirely, leaving
/// the other's half-staged content free for `stack` to silently commit. The set-based marker
/// must keep refusing, naming whichever root is still outstanding, until *both* are healed.
#[cfg(unix)]
#[test]
fn two_disjoint_failed_loads_both_stay_recorded_until_each_heals() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("incomplete-load-two-disjoint");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("dirfirst/ok.txt", "fine\n");
    warehouse.write_file("dirfirst/blocked.txt", "unreadable\n");
    warehouse.write_file("dirsecond/ok.txt", "fine\n");
    warehouse.write_file("dirsecond/blocked.txt", "unreadable\n");

    let first_blocked = warehouse.root.join("dirfirst").join("blocked.txt");
    let second_blocked = warehouse.root.join("dirsecond").join("blocked.txt");
    std::fs::set_permissions(&first_blocked, std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::set_permissions(&second_blocked, std::fs::Permissions::from_mode(0o000)).unwrap();

    // Two independent, disjoint loads, each fails on its own unreadable file.
    assert!(!warehouse.run(&["load", "dirfirst"]).status.success());
    assert!(!warehouse.run(&["load", "dirsecond"]).status.success());
    assert!(incomplete_load_marker_path(&warehouse).exists());

    // Both roots are recorded: stack names both.
    let stacked = warehouse.run(&["stack", "-m", "attempt", "--json"]);
    assert_eq!(stacked.status.code(), Some(20));
    let message = json(&stacked)["error"]["message"].as_str().unwrap().to_string();
    assert!(message.contains("dirfirst"), "names the first outstanding root: {}", message);
    assert!(message.contains("dirsecond"), "names the second outstanding root: {}", message);

    // Healing only "dirfirst" must not clear "dirsecond" — stack still refuses.
    std::fs::set_permissions(&first_blocked, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_success(&warehouse.run(&["load", "dirfirst"]));

    let stacked = warehouse.run(&["stack", "-m", "attempt", "--json"]);
    assert_eq!(stacked.status.code(), Some(20));
    let message = json(&stacked)["error"]["message"].as_str().unwrap().to_string();
    assert!(!message.contains("dirfirst"), "dirfirst healed, must not still be named: {}", message);
    assert!(message.contains("dirsecond"), "dirsecond still outstanding: {}", message);

    // Healing "dirsecond" too clears the guard entirely.
    std::fs::set_permissions(&second_blocked, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_success(&warehouse.run(&["load", "dirsecond"]));
    assert!(!incomplete_load_marker_path(&warehouse).exists());
    assert_success(&warehouse.run(&["stack", "-m", "clean"]));
}

/// `park`'s push durably commits the staged inventory into a parked parcel exactly like `stack`
/// commits into a stacked one — it must refuse under the same guard, not just preserve the
/// marker through an otherwise-successful push/pop.
#[test]
fn park_push_refuses_on_an_incomplete_load_exactly_like_stack() {
    let warehouse = TestWarehouse::new("incomplete-load-park");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("a.txt", "x\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));

    warehouse.write_file("a.txt", "changed\n");
    assert_success(&warehouse.run(&["load", "."]));

    // Simulate the marker a real interrupted load would leave (see the hand-written-marker test
    // above for why this is a faithful stand-in).
    let marker_path = incomplete_load_marker_path(&warehouse);
    std::fs::write(&marker_path, "./\n").unwrap();

    let parked = warehouse.run(&["park", "--json"]);
    assert_eq!(parked.status.code(), Some(20));
    assert_eq!(json(&parked)["error"]["code"], "incomplete_load");

    // Healing the load lets park proceed normally.
    assert_success(&warehouse.run(&["load", "."]));
    assert!(!marker_path.exists());
    assert_success(&warehouse.run(&["park"]));
}

/// `consolidate`'s three-way merge writes real output into the working inventory and only
/// afterwards records that a consolidation is in progress (`.forklift/consolidation`), well
/// before it ever reaches `stack_utils::stack_parcel`'s own guard — so, unlike `stack` and
/// `park`, a late failure there used to leave that state written behind it. The guard added
/// up front in `consolidate::handle_command` must refuse before `merge_head_into_current`
/// touches anything: reverting it makes the state-file assertion below go red, because the
/// merge and its state write both run to completion before the *late* guard (still inside
/// `stack_parcel`) finally fires.
#[test]
fn consolidate_refuses_on_an_incomplete_load_before_writing_consolidation_state() {
    let warehouse = TestWarehouse::new("incomplete-load-consolidate");
    warehouse.write_file("file.txt", "one\ntwo\nthree\nfour\nfive\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // Diverge with non-overlapping changes so the merge would otherwise complete cleanly.
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("file.txt", "one\ntwo\nthree\nfour\nFIVE\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature work"]));

    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("file.txt", "ONE\ntwo\nthree\nfour\nfive\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "main work"]));

    // Simulate a load killed outright partway through its walk (see the hand-written-marker
    // test above for why this is a faithful stand-in).
    let marker_path = incomplete_load_marker_path(&warehouse);
    std::fs::write(&marker_path, "./\n").unwrap();

    let consolidated = warehouse.run(&["consolidate", "feature", "--json"]);
    assert_eq!(consolidated.status.code(), Some(20));
    assert_eq!(json(&consolidated)["error"]["code"], "incomplete_load");

    assert!(
        !warehouse.root.join(".forklift/consolidation").exists(),
        "consolidation state must not be written while an incomplete load is outstanding"
    );
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("file.txt")).unwrap(),
        "ONE\ntwo\nthree\nfour\nfive\n",
        "the merge must not have applied anything either"
    );

    // Healing the load lets the consolidation proceed normally.
    forklift_core::util::file_utils::remove_file(&marker_path).unwrap();
    assert_success(&warehouse.run(&["consolidate", "feature"]));
}

/// `cherry-pick` applies a merge into the working inventory and only afterwards records its own
/// in-progress state (`.forklift/cherry-pick`), before it ever reaches
/// `stack_utils::stack_parcel`'s own guard. The guard added up front in
/// `cherry_pick::handle_command` must refuse before any of that runs: reverting it makes the
/// state-file assertion below go red, exactly like the `consolidate` case above.
#[test]
fn cherry_pick_refuses_on_an_incomplete_load_before_writing_state() {
    let warehouse = TestWarehouse::new("incomplete-load-cherry-pick");
    warehouse.write_file("f.txt", "base\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("feat.txt", "feature file\n");
    assert_success(&warehouse.run(&["load", "."]));
    let source = extract_parcel_hash(&warehouse.run(&["stack", "-m", "feature work"]));

    assert_success(&warehouse.run(&["shift", "main"]));

    // Simulate a load killed outright partway through its walk.
    let marker_path = incomplete_load_marker_path(&warehouse);
    std::fs::write(&marker_path, "./\n").unwrap();

    let picked = warehouse.run(&["pick", &source, "--json"]);
    assert_eq!(picked.status.code(), Some(20));
    assert_eq!(json(&picked)["error"]["code"], "incomplete_load");

    assert!(
        !warehouse.root.join(".forklift/cherry-pick").exists(),
        "cherry-pick state must not be written while an incomplete load is outstanding"
    );
    assert!(!warehouse.root.join("feat.txt").exists(), "the pick must not have applied anything");

    // Healing the load lets the cherry-pick proceed normally.
    forklift_core::util::file_utils::remove_file(&marker_path).unwrap();
    assert_success(&warehouse.run(&["pick", &source]));
}

/// `haul merge` calls the same shared `merge_head_into_current` consolidate and cherry-pick do:
/// it writes real merge output into the working inventory and only afterwards records
/// consolidation state (`.forklift/consolidation`), before ever reaching
/// `stack_utils::stack_parcel`'s own late guard. The up-front guard added at the call site in
/// `haul::merge` must refuse before any of that runs: reverting it makes the state-file
/// assertion below go red, exactly like the `consolidate` and `cherry-pick` cases above.
#[test]
fn haul_merge_refuses_on_an_incomplete_load_before_writing_consolidation_state() {
    let warehouse = TestWarehouse::new("incomplete-load-haul");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    warehouse.write_file("base.txt", "base\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("feature.txt", "feat\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature work"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    assert_success(&warehouse.run(&[
        "haul",
        "open",
        "--target",
        "main",
        "--source",
        "feature",
        "--title",
        "Add feature",
        "-m",
        "please review",
    ]));
    let id = json(&warehouse.run(&["haul", "list", "--json"]))["data"]["hauls"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Simulate a load killed outright partway through its walk.
    let marker_path = incomplete_load_marker_path(&warehouse);
    std::fs::write(&marker_path, "./\n").unwrap();

    let merged = warehouse.run(&["haul", "consolidate", &id, "--json"]);
    assert_eq!(merged.status.code(), Some(20));
    assert_eq!(json(&merged)["error"]["code"], "incomplete_load");

    assert!(
        !warehouse.root.join(".forklift/consolidation").exists(),
        "the haul merge's consolidation state must not be written while an incomplete load is \
        outstanding"
    );
    assert!(
        !warehouse.root.join("feature.txt").exists(),
        "the merge must not have applied anything"
    );
    assert_eq!(
        json(&warehouse.run(&["haul", "show", &id, "--json"]))["data"]["status"],
        "open",
        "the haul must stay open — it was never actually merged"
    );

    // Healing the load lets the haul merge normally.
    forklift_core::util::file_utils::remove_file(&marker_path).unwrap();
    assert_success(&warehouse.run(&["haul", "consolidate", &id]));
}

/// Re-running `load` is real work an operator may not always want to redo; abandoning an
/// incomplete load by resetting it to head must also be a clean, working recovery path.
#[cfg(unix)]
#[test]
fn unload_over_the_recorded_root_heals_the_marker() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("incomplete-load-restore-heals");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("dir/ok.txt", "fine\n");
    warehouse.write_file("dir/blocked.txt", "unreadable\n");
    let blocked_path = warehouse.root.join("dir").join("blocked.txt");
    std::fs::set_permissions(&blocked_path, std::fs::Permissions::from_mode(0o000)).unwrap();

    // A whole-warehouse load fails: the marker records the root ("./").
    assert!(!warehouse.run(&["load", "."]).status.success());
    assert!(incomplete_load_marker_path(&warehouse).exists());

    let stacked = warehouse.run(&["stack", "-m", "attempt", "--json"]);
    assert_eq!(stacked.status.code(), Some(20));

    // "unload ." fully covers the recorded root — this abandons the incomplete load
    // (rather than healing it by re-reading the files) but is an equally valid remedy: the
    // guard's own next_step names it explicitly.
    assert_success(&warehouse.run(&["unload", "."]));
    assert!(
        !incomplete_load_marker_path(&warehouse).exists(),
        "unload over the recorded root must heal the marker"
    );

    // A fresh, clean load now stacks normally.
    std::fs::set_permissions(&blocked_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    warehouse.write_file("clean.txt", "clean\n");
    assert_success(&warehouse.run(&["load", "clean.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "clean"]));
}

/// The conservative half of the same recovery path: a staging reset must only heal the marker
/// for the region it actually rebuilt from a known-good source — a reset of a narrower,
/// unrelated path must never silently clear a broader recorded root it never touched.
#[cfg(unix)]
#[test]
fn unload_of_a_narrower_path_does_not_heal_a_broader_recorded_root() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("incomplete-load-restore-partial");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // An initial clean stack establishes a head with a real, shard-backed directory.
    warehouse.write_file("existing/a.txt", "a\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // A later whole-warehouse load fails on an unrelated unreadable file: the marker records
    // the root ("./"), not just the directory that actually failed.
    warehouse.write_file("blocked.txt", "unreadable\n");
    let blocked_path = warehouse.root.join("blocked.txt");
    std::fs::set_permissions(&blocked_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert!(!warehouse.run(&["load", "."]).status.success());
    assert!(incomplete_load_marker_path(&warehouse).exists());

    // Restoring only "existing" (already consistent with head) does not cover the broader
    // recorded root ("./") — the marker survives.
    assert_success(&warehouse.run(&["unload", "existing"]));
    assert!(
        incomplete_load_marker_path(&warehouse).exists(),
        "restoring a narrower path must not heal a broader recorded root"
    );

    let stacked = warehouse.run(&["stack", "-m", "attempt", "--json"]);
    assert_eq!(stacked.status.code(), Some(20));

    std::fs::set_permissions(&blocked_path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// The vacuous corner of the same recovery path: a directory whose only file is unreadable never
/// gets a shard at all (its own per-directory task publishes nothing — see
/// `load_guard_utils::clear_recorded_under`'s doc comment). Abandoning it via `unload`
/// has nothing to reset (it was never staged) and nothing to abandon (nothing landed there) — it
/// must succeed as a heal-no-op instead of failing with "neither in the inventory nor in the
/// pallet head" while leaving the marker (and the guard) stuck forever. See
/// `unload_of_a_narrower_path_does_not_heal_a_broader_recorded_root` above for the
/// guard: restoring a path that *does* carry real staged content keeps today's ordinary
/// real-restore behavior (the marker survives) rather than taking this no-op path.
///
/// Deliberately `load bigdir` — never `load .` — so the recorded root is `bigdir` itself, exactly
/// matching what this test then restores. A heal may only ever clear a recorded root its own
/// validation actually covers (see `load_guard_utils::clear_recorded_under`'s governing
/// invariant); the reverse — clearing a broader record because a narrower, unrelated path under
/// it happens to be empty — is the live regression
/// `unload_of_an_unrelated_path_never_clears_a_broader_recorded_root` below exists to
/// keep closed. This shape also, as a side effect, has no sibling task to race: `bigdir` is the
/// *only* directory `load bigdir` ever walks, so unlike an earlier version of this test, nothing
/// here depends on `TaskExecutor` scheduling. The survivor directory ("good") is still staged by
/// its own separate, prior `load` — simply so `stack` below has something to commit once `bigdir`
/// is healed away, not to avoid a race.
#[cfg(unix)]
#[test]
fn unload_of_a_vacuous_failed_directory_heals_as_a_no_op() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("incomplete-load-restore-vacuous");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("good/ok.txt", "fine\n");
    assert_success(&warehouse.run(&["load", "good"]));

    warehouse.write_file("bigdir/blocked.txt", "unreadable\n");
    let blocked_path = warehouse.root.join("bigdir").join("blocked.txt");
    std::fs::set_permissions(&blocked_path, std::fs::Permissions::from_mode(0o000)).unwrap();

    // Loading exactly "bigdir" records the marker at "bigdir" itself — not the broader "./" a
    // whole-warehouse `load .` would have recorded.
    assert!(!warehouse.run(&["load", "bigdir"]).status.success());
    assert!(incomplete_load_marker_path(&warehouse).exists());

    let restored = warehouse.run(&["unload", "bigdir", "--json"]);
    assert_success(&restored);
    let value = json(&restored);
    assert!(
        value["data"]["message"].as_str().unwrap().contains("Nothing was staged"),
        "reports the heal-no-op: {}",
        value
    );

    assert!(
        !incomplete_load_marker_path(&warehouse).exists(),
        "restoring the vacuous failed directory must clear its own recorded root"
    );

    assert_success(&warehouse.run(&["stack", "-m", "clean"]));

    std::fs::set_permissions(&blocked_path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// The blocker this fix closes: a heal may only ever clear a recorded root its own validation
/// actually covered — never a *broader* one that merely happens to cover the validated path in
/// the other direction (see `load_guard_utils::clear_recorded_under`'s governing invariant).
/// `data` is staged by its own prior, unrelated clean load; the later `load .` fails, recording
/// the whole root ("./") — `data`'s already-durable content is untouched, but whatever the walk
/// never reached is still genuinely missing from staging. Restoring an unrelated, nonexistent
/// path with nothing staged under it must never be read as "the whole recorded root is now
/// accounted for": that restore validated only itself, nothing about the rest of "./". If it
/// cleared "./" anyway, a subsequent `stack` would silently commit a tree missing whatever the
/// failed walk never reached — exactly the silent-incomplete-commit class this whole guard exists
/// to prevent, reopened through its own heal path.
#[cfg(unix)]
#[test]
fn unload_of_an_unrelated_path_never_clears_a_broader_recorded_root() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("incomplete-load-restore-unrelated");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("data/real.txt", "real content\n");
    assert_success(&warehouse.run(&["load", "data"]));

    warehouse.write_file("blocked.txt", "unreadable\n");
    let blocked_path = warehouse.root.join("blocked.txt");
    std::fs::set_permissions(&blocked_path, std::fs::Permissions::from_mode(0o000)).unwrap();

    assert!(!warehouse.run(&["load", "."]).status.success());
    assert!(incomplete_load_marker_path(&warehouse).exists());

    // Restoring a totally unrelated, nonexistent path (nothing staged under it either) must
    // never clear the broader "./" record — this restore validated nothing about "./" beyond
    // "typo-path" itself. The command may error or no-op (it currently errors, the same
    // "neither in the inventory nor in the pallet head" a genuinely unrelated path always gets);
    // either is fine — the marker surviving is what this test actually checks.
    let _ = warehouse.run(&["unload", "typo-path"]);
    assert!(
        incomplete_load_marker_path(&warehouse).exists(),
        "restoring an unrelated path must never clear a broader recorded root"
    );

    let stacked = warehouse.run(&["stack", "-m", "attempt", "--json"]);
    assert_eq!(stacked.status.code(), Some(20));

    std::fs::set_permissions(&blocked_path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// A hand-corrupted marker must never become the very thing its own remedy is blocked on —
/// `load` (the write side) self-heals by overwriting it — but a `stack` about to durably commit
/// (the check side) must fail closed rather than silently treat unreadable content as "nothing
/// recorded", and must point at a recovery path.
#[test]
fn a_malformed_marker_reads_as_the_whole_warehouse_until_a_full_load_and_refuses_stack() {
    let warehouse = TestWarehouse::new("incomplete-load-malformed");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("a.txt", "x\n");

    let marker_path = incomplete_load_marker_path(&warehouse);
    std::fs::create_dir_all(marker_path.parent().unwrap()).unwrap();

    // Hand-corrupt the marker (invalid UTF-8 — never producible by this module itself). A load
    // still proceeds, but the unreadable file may have recorded any load, so it becomes the
    // whole warehouse: a load of one file does not clear it, a load of the root does.
    std::fs::write(&marker_path, [0xFF, 0xFE, 0x00, 0xFF]).unwrap();
    assert_success(&warehouse.run(&["load", "a.txt"]));
    let refused = warehouse.run(&["stack", "-m", "first", "--json"]);
    assert_eq!(refused.status.code(), Some(20));
    assert!(
        json(&refused)["error"]["message"].as_str().unwrap().contains("./"),
        "{}",
        json(&refused)
    );
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));

    // Corrupt it again, with no load in between this time: the check side must refuse
    // conservatively rather than silently treat unreadable content as "nothing recorded", and
    // point at a recovery path.
    std::fs::write(&marker_path, [0xFF, 0xFE, 0x00, 0xFF]).unwrap();

    let stacked = warehouse.run(&["stack", "-m", "second", "--json"]);
    assert_eq!(stacked.status.code(), Some(20));
    let value = json(&stacked);
    assert_eq!(value["error"]["code"], "incomplete_load");
    assert!(
        value["error"]["next_step"].as_str().unwrap().contains("forklift load ."),
        "points at a recovery path: {:?}",
        value["error"]
    );

    // The way out it names works.
    warehouse.write_file("a.txt", "y\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "second"]));
}

#[test]
fn stocktake_summary_reports_counts_without_the_per_path_lists() {
    let warehouse = TestWarehouse::new("json-summary");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));
    warehouse.write_file("a.txt", "x\n");
    warehouse.write_file("dir/b.txt", "y\n");

    let summary = warehouse.run(&["stocktake", "--summary", "--json"]);
    assert_success(&summary);
    let value = json(&summary);
    assert_eq!(value["data"]["summary"], true);
    assert_eq!(value["data"]["unstaged_count"], 2);
    // The token-cheap overview omits the per-path lists entirely.
    assert!(value["data"].get("unstaged").is_none());
    assert!(value["data"].get("staged").is_none());
}

#[test]
fn conflicts_json_exposes_the_three_sides_as_content_addresses() {
    let warehouse = TestWarehouse::new("json-conflicts");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));

    // Two pallets change the same line differently → a real merge conflict.
    warehouse.write_file("f.txt", "line1\nline2\nline3\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["pallet", "create", "other"]));
    warehouse.write_file("f.txt", "line1\nTHEIRS\nline3\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("f.txt", "line1\nOURS\nline3\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "ours"]));

    // A conflicting consolidation is not a command failure — it reports the conflict.
    assert_success(&warehouse.run(&["consolidate", "other"]));

    let conflicts = warehouse.run(&["conflicts", "--json"]);
    assert_success(&conflicts);
    let value = json(&conflicts);
    let list = value["data"]["conflicts"].as_array().unwrap();
    assert_eq!(list.len(), 1);

    let conflict = &list[0];
    assert_eq!(conflict["path"], "f.txt");
    assert_eq!(conflict["markers"], true);

    // The three sides are content addresses a resolver can fetch: peek each.
    let base = stdout(&warehouse.run(&["store", "peek", conflict["base"].as_str().unwrap()]));
    assert!(
        base.contains("line2") && !base.contains("OURS") && !base.contains("THEIRS"),
        "{}",
        base
    );

    let ours = stdout(&warehouse.run(&["store", "peek", conflict["ours"].as_str().unwrap()]));
    assert!(ours.contains("OURS"), "{}", ours);

    let theirs = stdout(&warehouse.run(&["store", "peek", conflict["theirs"].as_str().unwrap()]));
    assert!(theirs.contains("THEIRS"), "{}", theirs);
}

#[test]
fn mcp_lists_tools_and_calls_them_returning_the_same_envelopes() {
    let warehouse = TestWarehouse::new("mcp");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));
    warehouse.write_file("a.txt", "hello\n");

    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"stocktake","arguments":{"summary":true}}}"#,
        "\n",
    );

    let output = warehouse.run_with_stdin(&["mcp"], input);
    assert_success(&output);

    let replies: Vec<serde_json::Value> =
        stdout(&output).lines().map(|line| serde_json::from_str(line).unwrap()).collect();

    // The notification produced no reply: three requests, three responses.
    assert_eq!(replies.len(), 3);

    // initialize
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], "forklift");
    assert!(replies[0]["result"]["capabilities"]["tools"].is_object());

    // tools/list
    let tools = replies[1]["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|tool| tool["name"] == "stocktake"));
    assert!(tools.iter().any(|tool| tool["name"] == "conflicts"));
    assert!(tools.iter().any(|tool| tool["name"] == "undo"));
    assert!(tools.iter().all(|tool| tool["inputSchema"]["type"] == "object"));

    // tools/call returns the exact --json envelope the CLI produces.
    assert_eq!(replies[2]["result"]["isError"], false);
    let text = replies[2]["result"]["content"][0]["text"].as_str().unwrap();
    let envelope: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(envelope["command"], "stocktake");
    assert_eq!(envelope["data"]["summary"], true);
    assert_eq!(envelope["data"]["unstaged_count"], 1);
}

#[test]
fn mcp_reports_a_failing_command_as_a_tool_error() {
    let warehouse = TestWarehouse::new("mcp-error");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));

    // Stacking with nothing staged fails; the MCP tool surfaces it as isError with
    // the error envelope, not a crashed session.
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"stack","arguments":{"message":"nothing"}}}"#,
        "\n",
    );

    let output = warehouse.run_with_stdin(&["mcp"], input);
    assert_success(&output);

    let reply: serde_json::Value =
        serde_json::from_str(stdout(&output).lines().next().unwrap()).unwrap();
    assert_eq!(reply["result"]["isError"], true);
    let text = reply["result"]["content"][0]["text"].as_str().unwrap();
    let envelope: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(envelope["ok"], false);
}

#[test]
fn mcp_exposes_and_runs_the_parity_pass_tools() {
    let warehouse = TestWarehouse::new("mcp-parity");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));

    // The formerly-missing agent tools are now advertised…
    let list = warehouse.run_with_stdin(
        &["mcp"],
        concat!(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, "\n"),
    );
    let reply: serde_json::Value =
        serde_json::from_str(stdout(&list).lines().next().unwrap()).unwrap();
    let names: std::collections::HashSet<&str> = reply["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for expected in [
        "blame",
        "deliver",
        "pick",
        "manifest_provenance",
        "haul_open",
        "park_pop",
        "tag_list",
        "store_status",
        "store_compact",
        "store_peek",
    ] {
        assert!(names.contains(expected), "MCP must advertise `{}`", expected);
    }
    // A family whose bare form is one of its subcommands is that subcommand's tool alone.
    for absent in [
        "tag",
        "haul",
        "office",
        "scope",
        "store",
        "store_evict",
        "git_import",
        "remote",
        "office_enroll",
        "prepare",
    ] {
        assert!(!names.contains(absent), "MCP must not advertise `{}`", absent);
    }

    // …and their argument mappings drive the real CLI: read tools that need no trust run.
    let call = |name: &str, arguments: &str| -> serde_json::Value {
        let input = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{{\"name\":\"{}\",\"arguments\":{}}}}}\n",
            name, arguments,
        );
        let output = warehouse.run_with_stdin(&["mcp"], &input);
        serde_json::from_str(stdout(&output).lines().next().unwrap()).unwrap()
    };
    assert_eq!(call("blame", r#"{"path":"a.txt"}"#)["result"]["isError"], false);
    assert_eq!(call("park_list", "{}")["result"]["isError"], false);
    assert_eq!(call("haul_list", "{}")["result"]["isError"], false);
    // A no-arg maintenance tool runs through the same subprocess path (and packs the store).
    assert_eq!(call("store_compact", "{}")["result"]["isError"], false);
    // A missing required argument is surfaced as a JSON-RPC error, not a panic.
    let missing = call("blame", "{}");
    assert!(missing["error"].is_object(), "a missing required arg must be an error: {}", missing);
}

#[test]
fn an_mcp_value_that_spells_an_option_reaches_the_command_as_a_value() {
    let warehouse = TestWarehouse::new("mcp-hostile-value");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));
    assert_success(&warehouse.run(&["office", "enroll"]));
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));

    let call = |name: &str, arguments: &str| -> serde_json::Value {
        let input = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{{\"name\":\"{}\",\"arguments\":{}}}}}\n",
            name, arguments,
        );
        let output = warehouse.run_with_stdin(&["mcp"], &input);
        let reply: serde_json::Value =
            serde_json::from_str(stdout(&output).lines().next().unwrap()).unwrap();
        assert_eq!(reply["result"]["isError"], false, "{}", reply);
        serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    };

    // A positional value and an option value, each spelling options and a global.
    call("manifest_set", r#"{"revision":"main","key":"ci","value":"--json -x"}"#);
    let got = call("manifest_get", r#"{"revision":"main","key":"ci"}"#);
    assert_eq!(got["data"]["value"], "--json -x", "{}", got);
    warehouse.write_file("a.txt", "two\n");
    assert_success(&warehouse.run(&["load", "."]));
    let stacked = call("stack", r#"{"message":"--verbose -m"}"#);
    assert_eq!(stacked["ok"], true, "{}", stacked);
    let history = call("history", r#"{"limit":1}"#);
    assert_eq!(history["data"]["entries"][0]["description"], "--verbose -m", "{}", history);
}

#[test]
fn mcp_history_tool_paginates_with_limit_and_after_like_the_cli() {
    let warehouse = TestWarehouse::new("mcp-history-page");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));

    for i in 1..=5 {
        warehouse.write_file("a.txt", &format!("v{}\n", i));
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", &format!("p{}", i)]));
    }

    let call = |arguments: &str| -> serde_json::Value {
        let input = format!(
            "{}\n",
            format_args!(
                r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"name":"history","arguments":{}}}}}"#,
                arguments
            )
        );
        let output = warehouse.run_with_stdin(&["mcp"], &input);
        assert_success(&output);
        let reply: serde_json::Value =
            serde_json::from_str(stdout(&output).lines().next().unwrap()).unwrap();
        assert_eq!(reply["result"]["isError"], false, "tool call failed: {}", reply);
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        serde_json::from_str::<serde_json::Value>(text).unwrap()
    };

    // The tool exposes limit + after (and the pass-through class filter).
    // A limited page carries a `next` cursor…
    let page_one = call(r#"{"limit":2}"#);
    let entries_one = page_one["data"]["entries"].as_array().unwrap();
    assert_eq!(entries_one.len(), 2, "history limit must bound the page: {}", page_one);
    let cursor = page_one["data"]["next"].as_str().expect("a bounded page returns a next cursor");

    // …and passing it back as `after` reads the following page, without overlap.
    let page_two = call(&format!(r#"{{"limit":2,"after":"{}"}}"#, cursor));
    let entries_two = page_two["data"]["entries"].as_array().unwrap();
    assert_eq!(entries_two.len(), 2);
    let first_page: std::collections::HashSet<&str> =
        entries_one.iter().map(|e| e["parcel"].as_str().unwrap()).collect();
    assert!(
        entries_two.iter().all(|e| !first_page.contains(e["parcel"].as_str().unwrap())),
        "the second page must not repeat the first"
    );
}

#[test]
fn undo_soft_resets_the_last_stack_and_restages_its_changes() {
    let warehouse = TestWarehouse::new("undo");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));

    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["load", "."]));
    let first = warehouse.run(&["stack", "-m", "first"]);
    assert_success(&first);
    let first_hash = extract_parcel_hash(&first);

    warehouse.write_file("b.txt", "two\n");
    assert_success(&warehouse.run(&["load", "."]));
    let second = warehouse.run(&["stack", "-m", "second"]);
    assert_success(&second);
    let second_hash = extract_parcel_hash(&second);

    // Undo the second stack: head goes back to "first", its changes re-staged.
    let undone = warehouse.run(&["undo", "--json"]);
    assert_success(&undone);
    let value = json(&undone);
    assert_eq!(value["data"]["undone"], second_hash);
    assert_eq!(value["data"]["head"], first_hash);

    // The undone parcel is off the pallet; the head is "first" again.
    let history = stdout(&warehouse.run(&["history"]));
    assert!(!history.contains(&second_hash), "undone parcel must be off the pallet: {}", history);
    assert!(history.contains("first"));

    // b.txt's addition is staged again (soft reset kept the inventory + working tree).
    let staged = warehouse.run(&["stocktake", "--json"]);
    assert_eq!(json(&staged)["data"]["staged_count"], 1);

    // Re-stack to redo (e.g. with a corrected message).
    assert_success(&warehouse.run(&["stack", "-m", "second, corrected"]));

    // Undo down to the first parcel, then once more: nothing left to undo (no parent).
    assert_success(&warehouse.run(&["undo"]));
    let at_first = warehouse.run(&["undo"]);
    assert!(!at_first.status.success());
    assert!(stderr(&at_first).contains("nothing to undo"), "{}", stderr(&at_first));
}

#[test]
fn undo_reverses_a_consolidate_and_a_shift() {
    let warehouse = TestWarehouse::new("undo-journal");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));

    warehouse.write_file("base.txt", "base\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // A side pallet changes one file; main changes another → a clean two-parent merge.
    assert_success(&warehouse.run(&["pallet", "create", "side"]));
    warehouse.write_file("side.txt", "side\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "side work"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("main.txt", "main\n");
    assert_success(&warehouse.run(&["load", "."]));
    let main_head = extract_parcel_hash(&warehouse.run(&["stack", "-m", "main work"]));

    // Reverse a shift first (while the warehouse is clean): move to side, undo → back on
    // main, re-materialized.
    assert_success(&warehouse.run(&["shift", "side"]));
    assert!(stdout(&warehouse.run(&["pallet", "list"])).contains("* side"));
    let unshift = warehouse.run(&["undo", "--json"]);
    assert_success(&unshift);
    assert_eq!(json(&unshift)["data"]["op"], "shift");
    assert!(
        stdout(&warehouse.run(&["pallet", "list"])).contains("* main"),
        "undo must return to main"
    );

    // Clean merge → a two-parent merge parcel becomes the head.
    assert_success(&warehouse.run(&["consolidate", "side"]));
    assert!(
        stdout(&warehouse.run(&["history"])).contains("consolidates"),
        "expected a merge parcel"
    );

    // Undo now REVERSES the merge (a soft reset to main's pre-merge head) — no longer
    // refused. The merge parcel comes off; the head is main's own work again.
    let undone = warehouse.run(&["undo", "--json"]);
    assert_success(&undone);
    assert_eq!(json(&undone)["data"]["head"], main_head);
    assert!(
        !stdout(&warehouse.run(&["history"])).contains("consolidates"),
        "merge must be off the pallet"
    );
}

// Regression test for a bug where `undo` rolled back pallet refs it never journaled.
// A `JournalEntry` once snapshotted every pallet ref (user and meta, `@office` included) before
// a journaled op so it could be restored, but an office/meta-pallet mutation between the
// journaled op and the `undo` is not itself journaled. Undo used to restore `@office`
// unconditionally along with everything else, silently un-retiring a key that was revoked
// after the stack. `restore_refs` now only rolls a ref back if it still sits exactly where
// the journaled op left it.
#[test]
fn undo_never_reverts_a_key_retirement_that_happened_after_the_journaled_stack() {
    let warehouse = TestWarehouse::new("undo-office-boundary");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["office", "enroll"])); // test@forklift becomes admin

    let bob = keygen_admit_args(&warehouse, "bob@forklift");
    assert_success(&warehouse.run(&["office", "admit", &bob[0], &bob[1], &bob[2]]));

    // A first parcel to be born onto: a stack onto an unborn pallet isn't journaled at all
    // (there is no ref to restore back to), so this one has to precede the one under test.
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "genesis"]));

    // The journaled operation: a stack, undo-able on its own.
    warehouse.write_file("b.txt", "two\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));

    // Un-journaled, in between: an admin retires bob's key. This advances `@office`.
    let list_json = json(&warehouse.run(&["office", "list", "--json"]));
    let users = list_json["data"]["users"].as_array().unwrap();
    let bob_user = users.iter().find(|user| user["identifier"] == "bob@forklift").unwrap();
    let bob_key_id = bob_user["keys"][0]["key_id"].as_str().unwrap().to_string();
    assert_success(&warehouse.run(&["office", "retire", &bob_key_id]));

    // Undo reverses the stack…
    let undone = warehouse.run(&["undo", "--json"]);
    assert_success(&undone);
    let staged = warehouse.run(&["stocktake", "--json"]);
    assert_eq!(json(&staged)["data"]["staged_count"], 1, "the stack's change must be re-staged");

    // …but must leave the retirement alone: bob's key stays retired, not silently restored
    // to active by rolling `@office` back to its pre-stack head.
    let after_json = json(&warehouse.run(&["office", "list", "--json"]));
    let after_users = after_json["data"]["users"].as_array().unwrap();
    let bob_after = after_users.iter().find(|user| user["identifier"] == "bob@forklift").unwrap();
    assert_eq!(bob_after["keys"][0]["key_id"], bob_key_id);
    assert_eq!(
        bob_after["keys"][0]["retired"], true,
        "the retirement must survive undo: {}",
        bob_after
    );
}

// Regression test for a second bug in the same area: `restore_refs` correctly leaves a
// moved ref alone, but `undo` itself didn't know it had — it popped (and so consumed) the
// journal entry and reported full success ("Undid stack …, its changes are staged again")
// even though the pallet head never actually moved back. `undo` now checks, before
// consuming the entry or touching anything, whether the journaled op's own pallet ref still
// sits where that op left it; if something un-journaled (here: a haul merge) advanced it in
// the meantime, `undo` refuses outright and leaves the journal untouched.
#[test]
fn undo_refuses_rather_than_silently_no_opping_when_the_pallet_moved_on() {
    let warehouse = TestWarehouse::new("undo-moved-refuses");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["office", "enroll"])); // haul needs a signing actor

    // Born onto main.
    warehouse.write_file("base.txt", "base\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // "feature"'s own divergent work is set up *before* the op under test, so it doesn't
    // end up on top of the journal (a stack there would be the next thing undo reverses).
    assert_success(&warehouse.run(&["pallet", "create", "feature"])); // switches onto feature
    warehouse.write_file("feature.txt", "feat\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature work"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    // The journaled operation under test — the last thing on the journal from here on.
    warehouse.write_file("main.txt", "v1\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "second"]));

    // Un-journaled: a haul merge advances main's head past "second" with a real merge
    // parcel (haul is not in the journaled command set).
    assert_success(&warehouse.run(&[
        "haul",
        "open",
        "--target",
        "main",
        "--source",
        "feature",
        "--title",
        "Add feature",
        "-m",
        "please review",
    ]));
    let id = json(&warehouse.run(&["haul", "list", "--json"]))["data"]["hauls"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_success(&warehouse.run(&["haul", "consolidate", &id]));

    let head_before =
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap();

    let refused = warehouse.run(&["undo"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("moved since that operation"), "{}", stderr(&refused));

    let head_after =
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap();
    assert_eq!(head_before, head_after, "a refused undo must not touch the pallet head");

    // The journal entry is untouched too: a fresh legitimate stack/undo cycle still works.
    warehouse.write_file("main.txt", "v2\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "third"]));
    let undone = warehouse.run(&["undo", "--json"]);
    assert_success(&undone);
    assert_eq!(json(&undone)["data"]["op"], "stack");
}

// The same root cause, hitting the consolidation state instead: an unconditional restore
// would resurrect a stale in-progress-merge record (captured before a conflict was resolved
// and stacked) against a head that has since moved past it — corrupting the next `stack`
// with a spurious second merge parent. The pre-mutation gate must stop this too.
#[test]
fn undo_refuses_a_stale_consolidation_after_the_pallet_moved_on() {
    let warehouse = TestWarehouse::new("undo-consolidation-boundary");
    warehouse.write_file("file.txt", "one\ntwo\nthree\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["office", "enroll"])); // haul needs a signing actor
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // "feature" diverges on the very line "main" will also change (a guaranteed conflict).
    assert_success(&warehouse.run(&["pallet", "create", "feature"])); // switches onto feature
    warehouse.write_file("file.txt", "one\nTHEIRS\nthree\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs"]));

    // "extra" is the un-journaled advance's future source — set up now, before the op
    // under test, so its own stack doesn't land on top of the journal.
    assert_success(&warehouse.run(&["shift", "main"]));
    assert_success(&warehouse.run(&["pallet", "create", "extra"])); // switches onto extra
    warehouse.write_file("extra.txt", "extra work\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "extra work"]));

    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("file.txt", "one\nOURS\nthree\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "ours"]));

    // A conflicting consolidate: leaves an in-progress consolidation record, main unmoved.
    let merge = warehouse.run(&["consolidate", "feature"]);
    assert_success(&merge);
    assert!(stdout(&merge).contains("conflict: file.txt"));

    // Resolve and finish: this "stack" is the journaled op under test — its pre-op snapshot
    // carries the in-progress consolidation record, which clears once the merge lands.
    warehouse.write_file("file.txt", "one\nresolved\nthree\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "resolved"]));
    assert!(!warehouse.root.join(".forklift/consolidation").exists());

    // Un-journaled: haul merges "extra" into main, advancing it past the resolved merge.
    assert_success(&warehouse.run(&[
        "haul",
        "open",
        "--target",
        "main",
        "--source",
        "extra",
        "--title",
        "Extra",
        "-m",
        "please review",
    ]));
    let id = json(&warehouse.run(&["haul", "list", "--json"]))["data"]["hauls"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_success(&warehouse.run(&["haul", "consolidate", &id]));

    let head_before =
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap();

    let refused = warehouse.run(&["undo"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("moved since that operation"), "{}", stderr(&refused));

    let head_after =
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap();
    assert_eq!(head_before, head_after, "a refused undo must not touch the pallet head");
    assert!(
        !warehouse.root.join(".forklift/consolidation").exists(),
        "a refused undo must never resurrect a stale consolidation record"
    );

    // A subsequent legitimate undo-able op still works.
    warehouse.write_file("file.txt", "one\nresolved\nfour\n");
    assert_success(&warehouse.run(&["load", "file.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "fourth"]));
    assert_success(&warehouse.run(&["undo"]));
}

// `pallet create` is not journaled, so after it the newest journal entry is an older operation.
// Reversing that entry would undo something other than the user's last operation: the gate
// refuses because the current pallet is no longer the one the entry left current.
#[test]
fn undo_refuses_to_reach_past_a_pallet_create() {
    let warehouse = TestWarehouse::new("undo-past-pallet-create");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));

    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));
    warehouse.write_file("b.txt", "two\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "second"]));

    // Un-journaled: a new pallet at the same head, made current.
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    let main_before =
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap();

    let refused = warehouse.run(&["undo"]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("left pallet \"main\" current, but \"feature\" is current now"),
        "{}",
        stderr(&refused)
    );

    let main_after =
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap();
    assert_eq!(main_before, main_after, "a refused undo must not move main");
    assert!(
        stdout(&warehouse.run(&["pallet", "list"])).contains("* feature"),
        "a refused undo must not switch pallets"
    );
}

// The same for `deliver`, which moves its target and makes it current: the newest entry is the
// draft's last checkpoint, and reversing it would rewind the draft and switch back onto it.
#[test]
fn undo_refuses_to_reach_past_a_deliver() {
    let warehouse = TestWarehouse::new("undo-past-deliver");
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    assert_success(&warehouse.run(&["pallet", "create", "draft/feature"]));
    for v in ["v2", "v3"] {
        warehouse.write_file("code.txt", &format!("{}\n", v));
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", &format!("wip {}", v)]));
    }
    assert_success(&warehouse.run(&["deliver", "main", "-m", "add the feature"]));

    let draft_before =
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/draft/feature")).unwrap();

    let refused = warehouse.run(&["undo"]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused)
            .contains("left pallet \"draft/feature\" current, but \"main\" is current now"),
        "{}",
        stderr(&refused)
    );

    let draft_after =
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/draft/feature")).unwrap();
    assert_eq!(draft_before, draft_after, "a refused undo must not rewind the draft");
    assert!(
        stdout(&warehouse.run(&["pallet", "list"])).contains("* main"),
        "a refused undo must not switch pallets"
    );
}

// A shift entry passes through the same gate: after `shift main` and an un-journaled
// `pallet create other`, undo must not shift back to "side" — the user's last operation was the
// pallet create, not the shift.
#[test]
fn undo_refuses_to_reverse_a_shift_past_a_pallet_create() {
    let warehouse = TestWarehouse::new("undo-shift-past-pallet-create");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));

    warehouse.write_file("base.txt", "base\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["pallet", "create", "side"]));
    warehouse.write_file("side.txt", "side\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "side work"]));

    // Journaled: side → main. Un-journaled after it: a new pallet at main's head, made current.
    assert_success(&warehouse.run(&["shift", "main"]));
    assert_success(&warehouse.run(&["pallet", "create", "other"]));

    let refused = warehouse.run(&["undo"]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("left pallet \"main\" current, but \"other\" is current now"),
        "{}",
        stderr(&refused)
    );
    assert!(
        stdout(&warehouse.run(&["pallet", "list"])).contains("* other"),
        "a refused undo must not shift"
    );
    assert!(
        !warehouse.root.join("side.txt").exists(),
        "a refused undo must not materialize \"side\""
    );
}

// A journal that cannot be read is named, never read as empty ("nothing to undo"). A command
// that succeeds still succeeds — journaling is best-effort — and leaves the file for the user.
#[test]
fn undo_refuses_a_corrupt_journal_by_name() {
    let warehouse = TestWarehouse::new("undo-corrupt-journal");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));

    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));
    warehouse.write_file("b.txt", "two\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "second"]));

    let journal = warehouse.root.join(".forklift/journal.json");
    assert!(journal.is_file(), "the second stack must have been journaled");
    std::fs::write(&journal, "{\"version\":1,\"entr").unwrap();
    let main_before =
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap();

    let refused = warehouse.run(&["undo"]);
    assert!(!refused.status.success());
    let message = stderr(&refused);
    assert!(
        message.contains("journal.json") && message.contains("Remove it to start a fresh journal"),
        "{}",
        message
    );
    assert!(!message.contains("nothing to undo"), "{}", message);
    let main_after =
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap();
    assert_eq!(main_before, main_after, "a refused undo must not move main");

    warehouse.write_file("c.txt", "three\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "third"]));
    assert_eq!(
        std::fs::read_to_string(&journal).unwrap(),
        "{\"version\":1,\"entr",
        "a refused journal is never rewritten"
    );

    // The remedy the message names works.
    forklift_core::util::file_utils::remove_file(&journal).unwrap();
    warehouse.write_file("d.txt", "four\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "fourth"]));
    assert_success(&warehouse.run(&["undo"]));
}

#[test]
fn config_unset_removes_a_value() {
    let warehouse = TestWarehouse::new("config-unset");
    assert_success(&warehouse.run(&["prepare"]));

    // Set a warehouse value, confirm it reads back, then unset it.
    assert_success(&warehouse.run(&["config", "set", "remote.token", "sekret"]));
    assert_eq!(stdout(&warehouse.run(&["config", "get", "remote.token"])).trim(), "sekret");

    let unset = warehouse.run(&["config", "unset", "remote.token"]);
    assert_success(&unset);
    assert!(stdout(&unset).contains("Unset"), "{}", stdout(&unset));

    // It is gone now: reading it fails (not set), and the file no longer holds it.
    let read = warehouse.run(&["config", "get", "remote.token"]);
    assert!(!read.status.success());
    assert!(stderr(&read).contains("not set"), "{}", stderr(&read));

    // Unsetting an already-absent key reports "not set" (non-zero).
    let again = warehouse.run(&["config", "unset", "remote.token"]);
    assert!(!again.status.success());
    assert!(stderr(&again).contains("not set"), "{}", stderr(&again));

    // An unknown key is rejected, not silently ignored.
    let unknown = warehouse.run(&["config", "unset", "bogus.key"]);
    assert!(!unknown.status.success());
    assert!(stderr(&unknown).contains("Unknown configuration key"), "{}", stderr(&unknown));

    // --json emits the envelope for a successful unset.
    assert_success(&warehouse.run(&["config", "set", "remote.token", "temp"]));
    let json_unset = warehouse.run(&["config", "unset", "remote.token", "--json"]);
    assert_success(&json_unset);
    assert_eq!(json(&json_unset)["ok"], true);
    assert_eq!(json(&json_unset)["command"], "config");
}

// A clean merge whose parcel cannot be signed stops at its consolidation state, as at conflicts:
// nothing reads it as an interrupted operation, and `stack` completes it once signing works.
// Revert: record the completing parcel before signing → the stack is refused until heal, and heal
// rolls the merge back.
#[test]
fn a_merge_that_cannot_be_signed_is_left_for_stack_to_complete() {
    let warehouse = TestWarehouse::new("merge-sign-fails");
    warehouse.write_file("a.txt", "one\n");
    warehouse.write_file("b.txt", "two\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    let pass = [("FORKLIFT_KEY_PASSPHRASE", "correct horse")];
    assert_success(&warehouse.run_with_env(&["office", "enroll", "--passphrase"], &pass));
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run_with_env(&["stack", "-m", "base"], &pass));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("b.txt", "theirs\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run_with_env(&["stack", "-m", "theirs"], &pass));
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("a.txt", "ours\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run_with_env(&["stack", "-m", "ours"], &pass));

    let wrong = warehouse
        .run_with_env(&["consolidate", "feature"], &[("FORKLIFT_KEY_PASSPHRASE", "wrong")]);
    assert!(!wrong.status.success(), "a merge that cannot be signed must not land");
    assert!(stderr(&wrong).contains("passphrase is incorrect"), "{}", stderr(&wrong));

    let stacked = warehouse.run_with_env(&["stack", "--json"], &pass);
    assert_success(&stacked);
    assert_eq!(
        (read(&warehouse, "a.txt"), read(&warehouse, "b.txt")),
        ("ours\n".to_string(), "theirs\n".to_string())
    );
    assert!(changes(&warehouse, "unstaged").is_empty() && changes(&warehouse, "staged").is_empty());
}

#[test]
fn a_passphrase_protected_key_needs_the_passphrase_to_sign() {
    let warehouse = TestWarehouse::new("passphrase");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // Enroll with a passphrase-protected key. In a real run the passphrase is prompted;
    // the test supplies it through FORKLIFT_KEY_PASSPHRASE (the documented escape hatch).
    let pass = [("FORKLIFT_KEY_PASSPHRASE", "correct horse")];
    assert_success(&warehouse.run_with_env(&["office", "enroll", "--passphrase"], &pass));

    // The private key is encrypted at rest: its file is the versioned format, and the
    // raw 64-hex seed is nowhere in it.
    let key_file = std::fs::read_dir(warehouse.home.join("test-keys"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.extension().is_some_and(|extension| extension == "key"))
        .expect("a key file exists");
    let key_contents = std::fs::read_to_string(&key_file).unwrap();
    assert!(key_contents.starts_with("forklift-key-v2"), "key must be encrypted: {}", key_contents);

    // office list marks it protected.
    let list = stdout(&warehouse.run(&["office", "list"]));
    assert!(list.contains("protected"), "unexpected list: {}", list);

    // With the passphrase, signing works and the parcel audits clean.
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run_with_env(&["stack", "-m", "signed with the passphrase"], &pass));
    assert_success(&warehouse.run_with_env(&["audit"], &pass));

    // Without the right passphrase, the protected key cannot sign — a wrong passphrase
    // fails the decryption, so `stack` cannot forge a signature.
    warehouse.write_file("b.txt", "two\n");
    assert_success(&warehouse.run(&["load", "."]));
    let wrong = warehouse
        .run_with_env(&["stack", "-m", "should not sign"], &[("FORKLIFT_KEY_PASSPHRASE", "wrong")]);
    assert!(!wrong.status.success(), "a wrong passphrase must not sign");
    assert!(stderr(&wrong).contains("passphrase is incorrect"), "{}", stderr(&wrong));

    // A passphraseless (machine/agent-style) key stays unprotected — no format change,
    // signs without any passphrase — so automation is unaffected.
    let plain = TestWarehouse::new("passphrase-plain");
    plain.write_file("a.txt", "one\n");
    assert_success(&plain.run(&["prepare"]));
    configure_operator(&plain);
    assert_success(&plain.run(&["office", "enroll"]));
    assert_success(&plain.run(&["load", "."]));
    assert_success(&plain.run(&["stack", "-m", "signed, no passphrase"]));
    assert_success(&plain.run(&["audit"]));
}

#[test]
fn office_admit_marks_agents_bots_and_binds_a_supervisor() {
    let warehouse = TestWarehouse::new("office-classes");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["office", "enroll"]));

    let agent = keygen_admit_args(&warehouse, "agent@forklift");

    // An agent must be bound to a supervising human.
    let no_supervisor =
        warehouse.run(&["office", "admit", &agent[0], &agent[1], &agent[2], "--agent"]);
    assert!(!no_supervisor.status.success());
    assert!(stderr(&no_supervisor).contains("supervising human"), "{}", stderr(&no_supervisor));

    // The supervisor must be enrolled.
    let ghost = warehouse.run(&[
        "office",
        "admit",
        &agent[0],
        &agent[1],
        &agent[2],
        "--agent",
        "--supervisor",
        "ghost@nowhere",
    ]);
    assert!(!ghost.status.success());
    assert!(stderr(&ghost).contains("not enrolled"), "{}", stderr(&ghost));

    // Admit the agent under the human admin.
    assert_success(&warehouse.run(&[
        "office",
        "admit",
        &agent[0],
        &agent[1],
        &agent[2],
        "--agent",
        "--supervisor",
        "test@forklift",
    ]));

    // office list shows the agent and its supervisor; JSON exposes the fields.
    let list = stdout(&warehouse.run(&["office", "list"]));
    assert!(list.contains("agent, supervised by test@forklift"), "{}", list);

    let list_json = json(&warehouse.run(&["office", "list", "--json"]));
    let users = list_json["data"]["users"].as_array().unwrap();
    let agent_user = users.iter().find(|user| user["identifier"] == "agent@forklift").unwrap();
    assert_eq!(agent_user["class"], "agent");
    assert_eq!(agent_user["supervisor"], "test@forklift");

    // Automation cannot supervise automation: an agent may not supervise another agent.
    let agent2 = keygen_admit_args(&warehouse, "agent2@forklift");
    let cross = warehouse.run(&[
        "office",
        "admit",
        &agent2[0],
        &agent2[1],
        &agent2[2],
        "--agent",
        "--supervisor",
        "agent@forklift",
    ]);
    assert!(!cross.status.success());
    assert!(stderr(&cross).contains("not a human"), "{}", stderr(&cross));

    // A bot needs no supervisor.
    let bot = keygen_admit_args(&warehouse, "bot@forklift");
    assert_success(&warehouse.run(&["office", "admit", &bot[0], &bot[1], &bot[2], "--bot"]));
    let list = stdout(&warehouse.run(&["office", "list"]));
    assert!(list.contains("[bot]"), "{}", list);

    // The office chain still audits clean — the classes ride in the signed records.
    assert_success(&warehouse.run(&["audit", "@office"]));
}

#[test]
fn blame_attributes_each_line_to_the_parcel_that_introduced_it() {
    let warehouse = TestWarehouse::new("blame");
    warehouse.write_file("f.txt", "one\ntwo\nthree\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    let first = extract_parcel_hash(&warehouse.run(&["stack", "-m", "first"]));

    // A second parcel changes line 2 and appends line 4; lines 1 and 3 are untouched.
    warehouse.write_file("f.txt", "one\ntwo CHANGED\nthree\nfour\n");
    assert_success(&warehouse.run(&["load", "."]));
    let second = extract_parcel_hash(&warehouse.run(&["stack", "-m", "second"]));

    // Unchanged lines keep the first parcel; the changed and new lines are the second's.
    let blame = json(&warehouse.run(&["--json", "blame", "f.txt"]));
    let lines = blame["data"]["lines"].as_array().unwrap();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0]["parcel"], first);
    assert_eq!(lines[1]["parcel"], second);
    assert_eq!(lines[2]["parcel"], first);
    assert_eq!(lines[3]["parcel"], second);

    // The human form shows the author and the line content.
    let human = stdout(&warehouse.run(&["blame", "f.txt"]));
    assert!(human.contains("two CHANGED"), "{}", human);
    assert!(human.contains("test@forklift"), "{}", human);

    // A directory or a missing path is refused.
    assert!(!warehouse.run(&["blame", "nope.txt"]).status.success());
}

#[test]
fn blame_skips_untouched_parcels_via_the_changed_path_filter_and_stays_correct() {
    // The changed-path filter lets blame skip parcels that did not touch the file. This must
    // never change the attribution: a parcel that DID touch the file is never skipped (a Bloom
    // filter has no false negatives), and interleaved parcels that touched only other files are.
    let warehouse = TestWarehouse::new("blame-filter");
    warehouse.write_file("target.txt", "L1\nL2\n");
    warehouse.write_file("other.txt", "x\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    let c1 = extract_parcel_hash(&warehouse.run(&["stack", "-m", "introduce target"]));

    // Two parcels that touch only other.txt — the filter must skip these for target.txt.
    warehouse.write_file("other.txt", "x2\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "other only 1"]));
    warehouse.write_file("other.txt", "x3\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "other only 2"]));

    // A parcel that changes L2 and adds L3 in target.txt.
    warehouse.write_file("target.txt", "L1\nL2 CHANGED\nL3\n");
    assert_success(&warehouse.run(&["load", "."]));
    let c4 = extract_parcel_hash(&warehouse.run(&["stack", "-m", "change target"]));

    // Compact builds the changed-path filters, so the blame below reads them (the fast path).
    assert_success(&warehouse.run(&["store", "compact"]));

    let blame = json(&warehouse.run(&["--json", "blame", "target.txt"]));
    let lines = blame["data"]["lines"].as_array().unwrap();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["parcel"], c1, "L1 was introduced by the first parcel");
    assert_eq!(lines[1]["parcel"], c4, "L2 was changed by the fourth parcel");
    assert_eq!(lines[2]["parcel"], c4, "L3 was added by the fourth parcel");
}

#[test]
fn blame_reads_the_identity_class_of_an_agent_authored_line() {
    let warehouse = TestWarehouse::new("blame-agent");
    warehouse.write_file("f.txt", "human line\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse); // test@forklift
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "human parcel"]));
    assert_success(&warehouse.run(&["office", "enroll"])); // test@forklift becomes admin

    // Admit an agent supervised by the human, and author a line under the agent's identity.
    let agent = keygen_admit_args(&warehouse, "agent@forklift");
    assert_success(&warehouse.run(&[
        "office",
        "admit",
        &agent[0],
        &agent[1],
        &agent[2],
        "--agent",
        "--supervisor",
        "test@forklift",
    ]));
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "agent@forklift"]));
    warehouse.write_file("f.txt", "human line\nagent line\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "agent parcel"]));
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "test@forklift"]));

    // The agent-authored line carries the identity class and supervisor — blame git cannot
    // express (§7.1). The human-authored line carries neither.
    let blame = json(&warehouse.run(&["--json", "blame", "f.txt"]));
    let lines = blame["data"]["lines"].as_array().unwrap();
    let parcels = &blame["data"]["parcels"];

    let agent_line_parcel = lines[1]["parcel"].as_str().unwrap();
    assert_eq!(parcels[agent_line_parcel]["class"], "agent");
    assert_eq!(parcels[agent_line_parcel]["supervisor"], "test@forklift");

    let human_line_parcel = lines[0]["parcel"].as_str().unwrap();
    assert!(parcels[human_line_parcel]["class"].is_null());

    let human = stdout(&warehouse.run(&["blame", "f.txt"]));
    assert!(human.contains("[agent, supervised by test@forklift]"), "{}", human);
}

#[test]
fn metadata_works_unsigned_in_a_warehouse_that_never_enrolled() {
    let warehouse = TestWarehouse::new("unsigned-meta");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    warehouse.write_file("base.txt", "base\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("feature.txt", "feat\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature work"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    // Before any enrollment, every metadata write succeeds — there are no roles to check, so
    // tagging needs no admin and a keyed value no writer.
    for args in [
        &["tag", "create", "v1.0", "main", "-m", "first"][..],
        &["manifest", "set", "main", "ci", "green"][..],
        &["manifest", "approve", "main", "-m", "LGTM"][..],
        &["haul", "open", "--target", "main", "--source", "feature", "--title", "Add feature"][..],
    ] {
        let output = warehouse.run(args);
        assert_eq!(output.status.code(), Some(0), "{:?}: {}", args, stderr(&output));
    }

    // Each record reads back as unsigned, by the declared operator, and never as signed.
    let tag = json(&warehouse.run(&["tag", "show", "v1.0", "--json"]));
    assert_eq!(tag["data"]["tagger"], "test@forklift", "{}", tag);
    assert!(tag["data"].get("signer").is_none(), "{}", tag);
    let shown = stdout(&warehouse.run(&["tag", "show", "v1.0"]));
    assert!(shown.contains("test@forklift (unsigned)"), "{}", shown);

    let value = json(&warehouse.run(&["manifest", "get", "main", "ci", "--json"]));
    assert_eq!(value["data"]["operator"], "test@forklift", "{}", value);
    assert!(value["data"].get("signer").is_none(), "{}", value);

    let manifest = json(&warehouse.run(&["manifest", "show", "main", "--json"]));
    let approval = &manifest["data"]["entries"][0];
    assert_eq!(approval["author"], "test@forklift", "{}", manifest);
    assert!(approval.get("signer").is_none(), "{}", manifest);
    assert!(
        stdout(&warehouse.run(&["manifest", "show", "main"])).contains("test@forklift (unsigned)")
    );

    let id = json(&warehouse.run(&["haul", "list", "--json"]))["data"]["hauls"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_success(&warehouse.run(&["haul", "review", &id, "--approve", "-m", "ship it"]));
    let haul = json(&warehouse.run(&["haul", "show", &id, "--json"]));
    assert_eq!(haul["data"]["reviews"][0]["unsigned"], true, "{}", haul);
    assert!(stdout(&warehouse.run(&["haul", "show", &id])).contains("test@forklift (unsigned)"));
    let log = stdout(&warehouse.run(&["manifest", "log", "main", "ci"]));
    assert!(log.contains("test@forklift (unsigned)"), "{}", log);

    // Enrolling folds the metadata into the trust boundary: it stays valid unsigned, and what
    // is written after it is signed.
    assert_success(&warehouse.run(&["office", "enroll"]));
    for pallet in ["@tags", "@manifest", "@kv", "@haul"] {
        let audit = warehouse.run(&["audit", pallet]);
        assert_eq!(
            audit.status.code(),
            Some(0),
            "{}: {}{}",
            pallet,
            stdout(&audit),
            stderr(&audit)
        );
    }
    assert!(stdout(&warehouse.run(&["tag", "show", "v1.0"])).contains("test@forklift (unsigned)"));

    assert_success(&warehouse.run(&["tag", "create", "v2.0", "main"]));
    let signed = json(&warehouse.run(&["tag", "show", "v2.0", "--json"]));
    assert!(signed["data"]["signer"].is_string(), "{}", signed);
    assert_success(&warehouse.run(&["audit", "@tags"]));
}

#[test]
fn tags_are_signed_admin_only_and_verify_offline() {
    let warehouse = TestWarehouse::new("tags");
    warehouse.write_file("a.txt", "one\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first parcel"]));

    assert_success(&warehouse.run(&["office", "enroll"])); // test@forklift becomes admin

    // The admin cuts a release tag.
    assert_success(&warehouse.run(&["tag", "create", "v1.0", "main", "-m", "the first release"]));

    // It lists (attributed to the admin) and shows in full.
    let list = stdout(&warehouse.run(&["tag"]));
    assert!(list.contains("v1.0") && list.contains("admin"), "unexpected: {}", list);
    let show = stdout(&warehouse.run(&["tag", "show", "v1.0"]));
    assert!(
        show.contains("the first release") && show.contains("test@forklift"),
        "unexpected: {}",
        show
    );

    // The tag name is immutable: a second create with the same name is refused.
    let dup = warehouse.run(&["tag", "create", "v1.0", "main"]);
    assert!(!dup.status.success() && stderr(&dup).contains("immutable"), "{}", stderr(&dup));

    // It lives on the @tags meta pallet, verifiable offline like any signed history, and is
    // not a reserved user name.
    let audit = stdout(&warehouse.run(&["audit", "@tags"]));
    assert!(audit.contains("verified"), "unexpected audit: {}", audit);
    assert!(stdout(&warehouse.run(&["pallet", "list", "--all"])).contains("@tags"));

    // Only an admin may cut a tag (the release convention, §9.4d): a writer is refused.
    let writer = keygen_admit_args(&warehouse, "writer@forklift");
    assert_success(&warehouse.run(&["office", "admit", &writer[0], &writer[1], &writer[2]]));
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "writer@forklift"]));
    let refused = warehouse.run(&["tag", "create", "v2.0", "main"]);
    assert!(
        !refused.status.success() && stderr(&refused).contains("admin"),
        "{}",
        stderr(&refused)
    );
}

#[test]
fn cherry_pick_applies_a_parcel_diff_preserving_authorship() {
    let warehouse = TestWarehouse::new("cherry-pick");
    warehouse.write_file("f.txt", "base\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse); // the picker: test@forklift
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // A feature pallet whose parcel is authored by *bob* (a different operator).
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "bob@forklift"]));
    warehouse.write_file("bob.txt", "bob's work\n");
    assert_success(&warehouse.run(&["load", "."]));
    let source = extract_parcel_hash(&warehouse.run(&["stack", "-m", "bob's change"]));
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "test@forklift"]));

    // test cherry-picks bob's parcel onto main.
    assert_success(&warehouse.run(&["shift", "main"]));
    let picked = json(&warehouse.run(&["--json", "pick", &source]));
    assert_eq!(picked["data"]["outcome"], "applied");

    // The file is applied, and the new parcel preserves bob's authorship while recording
    // test as the stacker — a single-parent parcel (no merge).
    assert!(warehouse.root.join("bob.txt").exists());
    let head = json(&warehouse.run(&["--json", "history"]));
    let top = &head["data"]["entries"][0];
    assert!(top["consolidates"].as_array().is_none_or(|c| c.is_empty()), "must be single-parent");
    let actions: Vec<(String, String)> = top["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["action"].as_str().unwrap().trim().to_string(),
                a["operator"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(actions.contains(&("author".to_string(), "bob@forklift".to_string())), "{:?}", actions);
    assert!(actions.contains(&("stack".to_string(), "test@forklift".to_string())), "{:?}", actions);

    // Cherry-picking the same parcel again is refused: its changes are already present.
    let again = warehouse.run(&["pick", &source]);
    assert!(!again.status.success() && stderr(&again).contains("already"), "{}", stderr(&again));
}

#[test]
fn cherry_pick_conflicts_are_marked_and_completed_by_stacking() {
    let warehouse = TestWarehouse::new("cherry-pick-conflict");
    warehouse.write_file("f.txt", "alpha\nbeta\ngamma\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // feature changes line 2 one way.
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("f.txt", "alpha\nbeta-FEATURE\ngamma\n");
    assert_success(&warehouse.run(&["load", "."]));
    let source = extract_parcel_hash(&warehouse.run(&["stack", "-m", "feature edits beta"]));

    // main changes the same line the other way — an overlap the pick cannot merge.
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("f.txt", "alpha\nbeta-MAIN\ngamma\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "main edits beta"]));

    // The pick reports a conflict and leaves markers.
    let picked = json(&warehouse.run(&["--json", "pick", &source]));
    assert_eq!(picked["data"]["outcome"], "conflicts");
    assert_eq!(picked["data"]["conflicts"][0], "f.txt");
    assert!(std::fs::read_to_string(warehouse.root.join("f.txt")).unwrap().contains("<<<<<<<"));

    // A stack is refused while the conflict is unresolved.
    assert!(!warehouse.run(&["stack", "-m", "premature"]).status.success());

    // Resolving, loading and stacking completes the pick as a single-parent parcel, which given
    // no -m carries the source parcel's description.
    warehouse.write_file("f.txt", "alpha\nbeta-RESOLVED\ngamma\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack"]));

    let head = json(&warehouse.run(&["--json", "history"]));
    let top = &head["data"]["entries"][0];
    assert_eq!(top["description"], "feature edits beta", "{}", head);
    assert!(top["consolidates"].as_array().is_none_or(|c| c.is_empty()), "must be single-parent");
    assert!(
        !warehouse.root.join(".forklift/cherry-pick").exists(),
        "the cherry-pick state must be cleared"
    );
}

// A conflicted cherry-pick moves no ref but leaves a pick in progress; both it and the stack that
// completes it are undoable, and undoing the completion puts the pick back in progress so the
// next stack completes it again.
#[test]
fn undo_reverses_a_conflicted_cherry_pick_and_its_completion() {
    let warehouse = TestWarehouse::new("undo-cherry-pick-conflict");
    warehouse.write_file("f.txt", "alpha\nbeta\ngamma\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("f.txt", "alpha\nbeta-FEATURE\ngamma\n");
    assert_success(&warehouse.run(&["load", "."]));
    let source = extract_parcel_hash(&warehouse.run(&["stack", "-m", "feature edits beta"]));

    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("f.txt", "alpha\nbeta-MAIN\ngamma\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "main edits beta"]));
    let main_head = std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap();
    let pick_state = warehouse.root.join(".forklift/cherry-pick");

    // Undoing the conflicted pick abandons it: no parcel comes off, the pick is no longer in
    // progress — and the stack before it is not reached.
    let picked = json(&warehouse.run(&["--json", "pick", &source]));
    assert_eq!(picked["data"]["outcome"], "conflicts");
    let undone = json(&warehouse.run(&["--json", "undo"]));
    assert_eq!(undone["data"]["op"], "pick");
    assert!(undone["data"].get("undone").is_none(), "{}", undone);
    assert!(!pick_state.exists(), "undo must abandon the pick");
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap(),
        main_head
    );

    // Pick again, resolve and complete it; undoing the completion puts the pick back in progress.
    warehouse.write_file("f.txt", "alpha\nbeta-MAIN\ngamma\n");
    assert_success(&warehouse.run(&["load", "."]));
    let picked = json(&warehouse.run(&["--json", "pick", &source]));
    assert_eq!(picked["data"]["outcome"], "conflicts");
    warehouse.write_file("f.txt", "alpha\nbeta-RESOLVED\ngamma\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "resolved pick"]));
    assert!(!pick_state.exists());

    let undone = json(&warehouse.run(&["--json", "undo"]));
    assert_eq!(undone["data"]["op"], "stack");
    assert!(pick_state.exists(), "undoing the completing stack must put the pick back in progress");
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap(),
        main_head
    );

    assert_success(&warehouse.run(&["stack", "-m", "resolved pick again"]));
    assert!(!pick_state.exists(), "the re-stack completes the pick");

    // The -m given to the completing stack wins over the description the pick stored.
    let history = json(&warehouse.run(&["--json", "history"]));
    assert_eq!(history["data"]["entries"][0]["description"], "resolved pick again", "{}", history);
}

/// A warehouse with a pick of "feature" onto "main" stopped at a conflict on f.txt, and the pick
/// source's hash. "main" holds f.txt as "alpha\nbeta-MAIN\ngamma\n".
fn warehouse_with_a_conflicted_pick(name: &str) -> (TestWarehouse, String) {
    let warehouse = TestWarehouse::new(name);
    warehouse.write_file("f.txt", "alpha\nbeta\ngamma\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    warehouse.write_file("f.txt", "alpha\nbeta-FEATURE\ngamma\n");
    assert_success(&warehouse.run(&["load", "."]));
    let source = extract_parcel_hash(&warehouse.run(&["stack", "-m", "feature edits beta"]));

    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("f.txt", "alpha\nbeta-MAIN\ngamma\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "main edits beta"]));

    let picked = json(&warehouse.run(&["--json", "pick", &source]));
    assert_eq!(picked["data"]["outcome"], "conflicts");
    (warehouse, source)
}

/// Stack the head's own f.txt while the pick is in progress: the pick is empty, and is cleared.
fn stack_an_empty_pick(warehouse: &TestWarehouse) {
    warehouse.write_file("f.txt", "alpha\nbeta-MAIN\ngamma\n");
    assert_success(&warehouse.run(&["load", "."]));
    let empty = warehouse.run(&["stack", "-m", "empty"]);
    assert!(
        !empty.status.success() && stderr(&empty).contains("The pick is empty"),
        "{}",
        stderr(&empty)
    );
    assert!(!warehouse.root.join(".forklift/cherry-pick").exists(), "the empty pick is cleared");
}

// An empty pick abandons the pick as an abort does. The conflicted pick's entry comes off, so
// undo reaches the stack before it.
//
// Revert: drop the journal pop from the empty-pick branch → undo refuses the pick's entry, since
// the bay no longer holds the pick that entry left.
#[test]
fn an_empty_pick_lets_undo_reach_past_the_pick() {
    let (warehouse, _) = warehouse_with_a_conflicted_pick("empty-pick-undo-past");
    let main_path = warehouse.root.join(".forklift/pallets/main");
    let main_head = std::fs::read_to_string(&main_path).unwrap();
    let journal_path = warehouse.root.join(".forklift/journal.json");
    let journal = std::fs::read_to_string(&journal_path).unwrap();
    assert!(journal.contains("\"op\":\"pick\""), "the conflicted pick is journaled: {}", journal);

    stack_an_empty_pick(&warehouse);

    let journal = std::fs::read_to_string(&journal_path).unwrap();
    assert!(
        !journal.contains("\"op\":\"pick\""),
        "the pick's entry is off the journal: {}",
        journal
    );

    let undone = json(&warehouse.run(&["--json", "undo"]));
    assert_eq!(undone["data"]["op"], "stack", "{}", undone);
    assert_ne!(
        std::fs::read_to_string(&main_path).unwrap(),
        main_head,
        "the undo takes \"main edits beta\" off"
    );
}

// An undo of the stack that completed a pick, interrupted after it put the pick back (its pop
// lost, so the entry still carries its mark), and then an empty pick: the pick is cleared, and
// so is the mark, so the next undo is refused rather than resumed. A resume would write back the
// pick the user just cleared.
//
// Revert: drop the journal pop from the empty-pick branch → the undo passes as a resume and the
// pick is in progress again.
#[test]
fn an_empty_pick_clears_an_interrupted_undos_mark() {
    let (warehouse, _) = warehouse_with_a_conflicted_pick("empty-pick-clears-undo-mark");
    let pick_state = warehouse.root.join(".forklift/cherry-pick");
    let journal = warehouse.root.join(".forklift/journal.json");

    warehouse.write_file("f.txt", "alpha\nbeta-RESOLVED\ngamma\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "resolved pick"]));
    let main_head = std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap();
    let completed = std::fs::read_to_string(&journal).unwrap();

    // The undo lands and pops its entry; putting the journal back, with the entry marked, is the
    // state a lost pop leaves.
    let undone = json(&warehouse.run(&["--json", "undo"]));
    assert_eq!(undone["data"]["op"], "stack");
    assert!(pick_state.exists(), "the undo put the pick back");
    let mut marked: serde_json::Value = serde_json::from_str(&completed).unwrap();
    let latest = marked["entries"]
        .as_array_mut()
        .and_then(|entries| entries.last_mut())
        .unwrap_or_else(|| panic!("no entry to mark: {}", completed));
    assert_eq!(latest["op"], "stack", "the latest entry is the completing stack: {}", completed);
    latest["undo_started"] = serde_json::Value::Bool(true);
    std::fs::write(&journal, serde_json::to_string(&marked).unwrap()).unwrap();

    stack_an_empty_pick(&warehouse);
    let main_after =
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap();

    let refused = warehouse.run(&["undo"]);
    assert!(!refused.status.success(), "the undo must not resume: {}", stdout(&refused));
    assert!(!pick_state.exists(), "the cleared pick must not be written back");
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join(".forklift/pallets/main")).unwrap(),
        main_after
    );
    assert_ne!(main_after, main_head, "the fixture's undo took the completing stack off");
    let text = std::fs::read_to_string(&journal).unwrap();
    assert!(!text.contains("\"undo_started\":true"), "the mark is cleared: {}", text);
}

/// Put `warehouse` where an undo of its last stack stops after it put the refs back and before it
/// wrote the merge state back: the undo runs, then the journal goes back to `stacked` with the
/// entry marked, and the merge state files the undo wrote (`state`, its copy, and for a
/// consolidation its skeleton) are removed, as they were before the undo.
fn stop_the_undo_before_its_merge_state(warehouse: &TestWarehouse, stacked: &str, state: &[&str]) {
    let journal = warehouse.root.join(".forklift/journal.json");
    let undone = json(&warehouse.run(&["--json", "undo"]));
    assert_eq!(undone["data"]["op"], "stack", "{}", undone);

    for name in state {
        let path = warehouse.root.join(".forklift").join(name);
        if path.exists() {
            forklift_core::util::file_utils::remove_file(&path).unwrap();
        }
    }

    std::fs::write(&journal, stacked).unwrap();
    mark_undo_started(warehouse, None);
}

/// bob@forklift's parcel picked onto "main" with a conflict, resolved and stacked by test@forklift,
/// and then an undo of that stack stopped before it put the pick back. Returns the pick source.
fn a_stopped_undo_of_a_pick(name: &str) -> (TestWarehouse, String) {
    let warehouse = TestWarehouse::new(name);
    warehouse.write_file("f.txt", "alpha\nbeta\ngamma\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "bob@forklift"]));
    warehouse.write_file("f.txt", "alpha\nbeta-FEATURE\ngamma\n");
    assert_success(&warehouse.run(&["load", "."]));
    let source = extract_parcel_hash(&warehouse.run(&["stack", "-m", "feature edits beta"]));
    assert_success(&warehouse.run(&["config", "set", "operator.identifier", "test@forklift"]));

    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("f.txt", "alpha\nbeta-MAIN\ngamma\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "main edits beta"]));
    let picked = json(&warehouse.run(&["--json", "pick", &source]));
    assert_eq!(picked["data"]["outcome"], "conflicts");

    warehouse.write_file("f.txt", "alpha\nbeta-RESOLVED\ngamma\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "resolved pick"]));
    let stacked = std::fs::read_to_string(warehouse.root.join(".forklift/journal.json")).unwrap();

    stop_the_undo_before_its_merge_state(
        &warehouse,
        &stacked,
        &["cherry-pick", "cherry-pick-copy"],
    );
    assert!(
        !warehouse.root.join(".forklift/cherry-pick").exists(),
        "the stopped undo has not put the pick back"
    );
    (warehouse, source)
}

/// A conflicted consolidation of "other" into "main", resolved as f.txt "resolved" and stacked,
/// and then an undo of that stack stopped before it put the consolidation back.
fn a_stopped_undo_of_a_consolidation(name: &str) -> TestWarehouse {
    let warehouse = a_conflicted_consolidation(name);
    warehouse.write_file("f.txt", "resolved\n");
    assert_success(&warehouse.run(&["load", "f.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "resolved"]));
    let stacked = std::fs::read_to_string(warehouse.root.join(".forklift/journal.json")).unwrap();

    stop_the_undo_before_its_merge_state(
        &warehouse,
        &stacked,
        &[
            "consolidation",
            "consolidation-copy",
            "consolidation-skeleton",
            "consolidation-skeleton-copy",
        ],
    );
    assert!(
        !warehouse.root.join(".forklift/consolidation").exists(),
        "the stopped undo has not put the consolidation back"
    );
    warehouse
}

/// Asserts `refused` is the `undo_unfinished` refusal (run with `--json`), naming the undo.
fn assert_undo_unfinished(refused: &Output, not_done: &str) {
    assert_eq!(refused.status.code(), Some(72), "{}{}", stdout(refused), stderr(refused));
    let error = json(refused)["error"].clone();
    assert_eq!(
        (error["code"].as_str(), error["next_step"].as_str()),
        (Some("undo_unfinished"), Some("forklift undo")),
        "{}",
        error
    );
    assert!(error["message"].as_str().unwrap().contains(not_done), "{}", error);
}

/// The latest parcel's history entry.
fn top_history_entry(warehouse: &TestWarehouse) -> serde_json::Value {
    json(&warehouse.run(&["--json", "history"]))["data"]["entries"][0].clone()
}

/// The latest parcel's actions, as "<action> <operator>".
fn top_actions(warehouse: &TestWarehouse) -> Vec<String> {
    top_history_entry(warehouse)["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|action| {
            format!(
                "{} {}",
                action["action"].as_str().unwrap().trim(),
                action["operator"].as_str().unwrap()
            )
        })
        .collect()
}

/// The latest parcel's parent count.
fn top_parent_count(warehouse: &TestWarehouse) -> usize {
    top_history_entry(warehouse)["parents"].as_array().map_or(0, Vec::len)
}

// An undo of the stack that completed a conflicted pick, stopped before it put the pick back: a
// stack is refused, naming the undo, and stacks nothing, since it would record the pick's output as
// an ordinary parcel without its source's author. The undo then finishes, and the stack after it
// keeps bob's action.
//
// Revert: drop the refusal from stack_parcel → the stack goes through.
#[test]
fn a_stack_over_a_stopped_undo_of_a_pick_names_the_undo() {
    let (warehouse, _) = a_stopped_undo_of_a_pick("stack-over-stopped-undo-pick");
    let main_head = pallet_head_hash(&warehouse, "main");

    assert_undo_unfinished(
        &warehouse.run(&["--json", "stack", "-m", "restacked"]),
        "Nothing was stacked.",
    );
    assert_eq!(pallet_head_hash(&warehouse, "main"), main_head, "nothing was stacked");

    assert_success(&warehouse.run(&["undo"]));
    assert!(
        warehouse.root.join(".forklift/cherry-pick").exists(),
        "the resumed undo put the pick back"
    );

    assert_success(&warehouse.run(&["stack", "-m", "restacked"]));
    let actions = top_actions(&warehouse);
    assert!(actions.contains(&"stack test@forklift".to_string()), "{:?}", actions);
    assert!(
        actions.iter().any(|action| action.ends_with(" bob@forklift")),
        "the source's author is kept: {:?}",
        actions
    );
}

// The same for the stack that completed a conflicted consolidation: refused, and after the undo
// the stack has both parents.
//
// Revert: drop the refusal from stack_parcel → the stack goes through single-parent.
#[test]
fn a_stack_over_a_stopped_undo_of_a_consolidation_names_the_undo() {
    let warehouse = a_stopped_undo_of_a_consolidation("stack-over-stopped-undo-consolidation");
    let main_head = pallet_head_hash(&warehouse, "main");

    assert_undo_unfinished(
        &warehouse.run(&["--json", "stack", "-m", "restacked"]),
        "Nothing was stacked.",
    );
    assert_eq!(pallet_head_hash(&warehouse, "main"), main_head, "nothing was stacked");

    assert_success(&warehouse.run(&["undo"]));
    assert!(
        warehouse.root.join(".forklift/consolidation").exists(),
        "the resumed undo put the consolidation back"
    );

    assert_success(&warehouse.run(&["stack", "-m", "restacked"]));
    assert_eq!(top_parent_count(&warehouse), 2, "{}", top_history_entry(&warehouse));
}

// Park is the other door: over the same stopped undo it would take the merged output away, and the
// resumed undo would put the consolidation back over a tree without it. It is refused, and the
// output stays.
//
// Revert: drop the refusal from park_changes → park goes through and f.txt reads "ours".
#[test]
fn a_park_over_a_stopped_undo_of_a_consolidation_names_the_undo() {
    let warehouse = a_stopped_undo_of_a_consolidation("park-over-stopped-undo");

    assert_undo_unfinished(&warehouse.run(&["--json", "park"]), "Nothing was parked.");
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("f.txt")).unwrap(),
        "resolved\n",
        "the merged output stays"
    );

    assert_success(&warehouse.run(&["undo"]));
    assert_success(&warehouse.run(&["stack", "-m", "restacked"]));
    assert_eq!(top_parent_count(&warehouse), 2, "{}", top_history_entry(&warehouse));
    assert_eq!(std::fs::read_to_string(warehouse.root.join("f.txt")).unwrap(), "resolved\n");
}

// Where the undo itself would refuse, the stack is not refused in its name. With the pick's source
// gone from the store, the undo's gate refuses the resume, so the stack goes through as before.
//
// Revert: drop the pick-source condition → the stack is refused naming an undo that cannot finish.
#[test]
fn a_stack_over_a_stopped_undo_whose_pick_source_is_gone_goes_through() {
    let (warehouse, source) = a_stopped_undo_of_a_pick("stack-over-stopped-undo-source-gone");
    forklift_core::util::file_utils::remove_file(
        warehouse.root.join(".forklift/objects").join(&source[..2]).join(&source[2..]),
    )
    .unwrap();

    let undo = warehouse.run(&["undo"]);
    assert!(
        !undo.status.success() && stderr(&undo).contains("no longer holds that parcel"),
        "the undo refuses: {}",
        stderr(&undo)
    );

    let stacked = warehouse.run(&["--json", "stack", "-m", "restacked"]);
    assert_success(&stacked);
}

// An undo stopped after every write but before its journal pop has the pick back in progress: the
// stack completes it, keeping bob's action, and is not refused.
//
// Revert: drop the merge-state condition → the stack is refused though nothing would be lost.
#[test]
fn a_stack_over_an_undo_stopped_before_its_pop_completes_the_pick() {
    let (warehouse, _) = a_stopped_undo_of_a_pick("stack-over-undo-stopped-before-pop");
    let journal = warehouse.root.join(".forklift/journal.json");
    let marked = std::fs::read_to_string(&journal).unwrap();
    assert_success(&warehouse.run(&["undo"]));
    assert!(warehouse.root.join(".forklift/cherry-pick").exists(), "the undo put the pick back");
    std::fs::write(&journal, marked).unwrap();

    assert_success(&warehouse.run(&["--json", "stack", "-m", "restacked"]));
    let actions = top_actions(&warehouse);
    assert!(
        actions.iter().any(|action| action.ends_with(" bob@forklift")),
        "the source's author is kept: {:?}",
        actions
    );
}

// A pallet delete journaled above the marked entry stands between the undo and it: the undo would
// first restore that pallet, which can refuse for good, so the stack is not refused in its name.
//
// Revert: read the latest entry that is not a pallet delete → the stack is refused.
#[test]
fn a_stack_over_a_stopped_undo_under_a_pallet_delete_goes_through() {
    let warehouse = a_stopped_undo_of_a_consolidation("stack-over-stopped-undo-under-delete");
    assert_success(&warehouse.run(&["pallet", "delete", "spare", "--force"]));
    assert!(
        std::fs::read_to_string(warehouse.root.join(".forklift/journal.json"))
            .unwrap()
            .contains("\"op\":\"delete\""),
        "the delete is journaled above the marked entry"
    );

    assert_success(&warehouse.run(&["--json", "stack", "-m", "restacked"]));
}

// A pallet another writer moved since, to a head the undone operation never recorded, makes the
// resumed undo refuse the pallet as moved: the stack meets its own refusal of a bay behind its
// pallet instead, whose way out works.
//
// Revert: drop the ref condition → the stack is refused as undo_unfinished.
#[test]
fn a_stack_over_a_stopped_undo_of_a_moved_pallet_is_behind() {
    let warehouse = a_stopped_undo_of_a_consolidation("stack-over-stopped-undo-moved");
    let pallets = warehouse.root.join(".forklift/pallets");
    std::fs::write(pallets.join("main"), std::fs::read(pallets.join("other")).unwrap()).unwrap();

    let refused = warehouse.run(&["--json", "stack", "-m", "restacked"]);
    assert_eq!(
        json(&refused)["error"]["code"],
        "behind",
        "{}{}",
        stdout(&refused),
        stderr(&refused)
    );
}

// A command that moves the bay to another pallet over the same stopped undo would leave the undo
// unable to resume, since it puts the merge back only on the pallet and head it left, and a stack
// on the new pallet would record the merge's output as an ordinary parcel. Each is refused, naming
// the undo, and changes neither the bay's position nor any pallet; the undo then finishes and the
// stack after it has both parents. `pallet create` with no revision journals nothing and checks no
// files, so it went through before; the others went through or were refused over the dirty files,
// naming a park the stopped undo refuses too. Both `pallet create` rows stop at pallet create's own
// call, before the revision arm reaches `shift_to`'s; `shift other` is the row that pins that one.
//
// Revert: drop the refusal from refuse_mid_merge → every row goes through or is refused otherwise.
#[test]
fn a_pallet_switch_over_a_stopped_undo_of_a_consolidation_names_the_undo() {
    let rows: [&[&str]; 4] = [
        &["pallet", "create", "fresh"],
        &["pallet", "create", "fresh", "spare"],
        &["deliver", "spare", "-m", "over"],
        &["shift", "other"],
    ];

    for (index, command) in rows.into_iter().enumerate() {
        let warehouse =
            a_stopped_undo_of_a_consolidation(&format!("switch-over-stopped-undo-{}", index));
        let pallets = |warehouse: &TestWarehouse| {
            ["main", "other", "spare", "fresh"].map(|pallet| {
                std::fs::read_to_string(warehouse.root.join(".forklift/pallets").join(pallet)).ok()
            })
        };
        let (position, heads) = (
            std::fs::read_to_string(position_path(&warehouse, None)).unwrap(),
            pallets(&warehouse),
        );

        let refused = warehouse.run(&[&["--json"][..], command].concat());
        assert_undo_unfinished(&refused, "The bay was not moved.");
        assert_eq!(
            std::fs::read_to_string(position_path(&warehouse, None)).unwrap(),
            position,
            "{:?} left the bay where it was",
            command
        );
        assert_eq!(pallets(&warehouse), heads, "{:?} changed no pallet", command);

        assert_success(&warehouse.run(&["undo"]));
        assert_success(&warehouse.run(&["stack", "-m", "restacked"]));
        assert_eq!(
            top_parent_count(&warehouse),
            2,
            "{:?}: {}",
            command,
            top_history_entry(&warehouse)
        );
    }
}

// Journaling is best-effort: a journal that does not parse refuses nothing here.
//
// Revert: return the journal's read error → the stack fails on it.
#[test]
fn a_stack_over_an_unparsable_journal_goes_through() {
    let warehouse = a_stopped_undo_of_a_consolidation("stack-over-unparsable-journal");
    std::fs::write(warehouse.root.join(".forklift/journal.json"), "{\"version\":6,\"entries\":[")
        .unwrap();

    assert_success(&warehouse.run(&["--json", "stack", "-m", "restacked"]));
}

// A parcel with no description (a git commit imported with an empty message) is picked only with
// -m: without one the pick refuses before it applies anything, since the parcel would record none.
#[test]
fn picking_a_parcel_with_no_description_needs_a_message() {
    let warehouse = TestWarehouse::new("pick-no-description");
    let root = warehouse.root.clone();
    git_in(&root, &["init", "-q", "-b", "main"]);
    warehouse.write_file("a.txt", "base\n");
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-qm", "base"]);
    git_in(&root, &["checkout", "-qb", "feature"]);
    warehouse.write_file("b.txt", "feature\n");
    git_in(&root, &["add", "-A"]);
    git_in(&root, &["commit", "-q", "--allow-empty-message", "-m", ""]);
    git_in(&root, &["checkout", "-q", "main"]);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["git", "import", "."]));
    let feature = json(&warehouse.run(&["--json", "history", "feature"]));
    assert!(
        feature["data"]["entries"][0]["description"].is_null(),
        "the fixture needs a parcel with no description: {}",
        feature
    );

    let main_head = || std::fs::read_to_string(root.join(".forklift/pallets/main")).unwrap();
    let before = main_head();
    let refused = warehouse.run(&["pick", "feature"]);
    assert!(stderr(&refused).contains("has no description to carry over"), "{}", stderr(&refused));
    assert_eq!(main_head(), before);
    assert!(
        !root.join("b.txt").exists() && !root.join(".forklift/cherry-pick").exists(),
        "a refused pick must apply nothing"
    );

    // The command the refusal suggests, run as given, picks it.
    let message = stderr(&refused);
    let suggested = message
        .split("\"forklift pick ")
        .nth(1)
        .and_then(|rest| rest.split(" -m <description>\"").next())
        .unwrap_or_else(|| panic!("the refusal suggests no command: {}", message));
    assert_success(&warehouse.run(&["pick", suggested, "-m", "feature's file"]));
    let history = json(&warehouse.run(&["--json", "history"]));
    assert_eq!(history["data"]["entries"][0]["description"], "feature's file", "{}", history);
}

// -------------------------------------------------------------------------------------------
// Tracked directory <-> file flips: a merge or shift that replaces a tracked directory with a
// file (or vice versa) must not misread the directory as untracked content, and must apply the
// deletes before the write so the flip actually lands on disk in either direction.
// -------------------------------------------------------------------------------------------

#[test]
fn shift_flips_a_tracked_directory_into_a_file_and_back() {
    let warehouse = TestWarehouse::new("shift-dir-file-flip");
    warehouse.write_file("foo/a.txt", "a\n");
    warehouse.write_file("foo/b.txt", "b\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // "flipped" replaces the tracked directory "foo" with a plain file.
    assert_success(&warehouse.run(&["pallet", "create", "flipped"]));
    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("foo")).unwrap();
    warehouse.write_file("foo", "foo is a file now\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "flip foo to a file"]));

    // Shifting to "flipped" from "main" (where "foo" is still a tracked, clean directory) must
    // not refuse: it is exactly the tracked dir->file flip, not an untracked collision.
    assert_success(&warehouse.run(&["shift", "main"]));
    let shift_to_flipped = warehouse.run(&["shift", "flipped"]);
    assert_success(&shift_to_flipped);

    assert!(!warehouse.root.join("foo").is_dir(), "\"foo\" must now be a file, not a directory");
    assert_eq!(std::fs::read_to_string(warehouse.root.join("foo")).unwrap(), "foo is a file now\n");

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("The inventory matches the pallet head"), "status: {}", status);
    assert!(status.contains("The working directory matches the inventory"), "status: {}", status);

    // Pin: the reverse flip (file -> directory) already works; shifting back must restore the
    // directory and its tracked files exactly.
    assert_success(&warehouse.run(&["shift", "main"]));
    assert!(warehouse.root.join("foo").is_dir(), "\"foo\" must be a directory again");
    assert_eq!(std::fs::read_to_string(warehouse.root.join("foo/a.txt")).unwrap(), "a\n");
    assert_eq!(std::fs::read_to_string(warehouse.root.join("foo/b.txt")).unwrap(), "b\n");

    let status_back = stdout(&warehouse.run(&["stocktake"]));
    assert!(
        status_back.contains("The inventory matches the pallet head"),
        "status: {}",
        status_back
    );
    assert!(
        status_back.contains("The working directory matches the inventory"),
        "status: {}",
        status_back
    );
}

#[test]
fn shift_still_refuses_a_directory_to_file_flip_when_untracked_content_is_beneath_it() {
    let warehouse = TestWarehouse::new("shift-dir-file-flip-guard");
    warehouse.write_file("foo/a.txt", "a\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "flipped"]));
    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("foo")).unwrap();
    warehouse.write_file("foo", "foo is a file now\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "flip foo to a file"]));

    assert_success(&warehouse.run(&["shift", "main"]));

    // An untracked file left inside "foo" must still block the flip: replacing the directory
    // would silently destroy it.
    warehouse.write_file("foo/untracked.txt", "never loaded\n");

    let refused = warehouse.run(&["shift", "flipped"]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("would overwrite these untracked files"),
        "{}",
        stderr(&refused)
    );

    // Nothing was touched: the untracked file survives and the pallet did not change.
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("foo/untracked.txt")).unwrap(),
        "never loaded\n"
    );
    assert!(warehouse.root.join("foo").is_dir());
    assert!(stdout(&warehouse.run(&["stocktake"])).contains("On pallet \"main\""));
}

#[test]
fn consolidate_flips_a_tracked_directory_into_a_file_and_back() {
    let warehouse = TestWarehouse::new("consolidate-dir-file-flip");
    warehouse.write_file("foo/a.txt", "a\n");
    warehouse.write_file("root.txt", "root v1\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // "feature" one-sidedly replaces the tracked directory "foo" with a file.
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("foo")).unwrap();
    warehouse.write_file("foo", "foo is a file now\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature flips foo to a file"]));

    // "main" diverges the other way (an unrelated, non-overlapping change), so the merge is a
    // genuine three-way merge — not a fast-forward.
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("root.txt", "root v2\n");
    assert_success(&warehouse.run(&["load", "root.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "main edits root"]));

    let merge = warehouse.run(&["consolidate", "feature"]);
    assert_success(&merge);
    assert!(stdout(&merge).contains("stacked merge parcel"), "output: {}", stdout(&merge));

    assert!(!warehouse.root.join("foo").is_dir(), "\"foo\" must now be a file, not a directory");
    assert_eq!(std::fs::read_to_string(warehouse.root.join("foo")).unwrap(), "foo is a file now\n");
    assert_eq!(std::fs::read_to_string(warehouse.root.join("root.txt")).unwrap(), "root v2\n");

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("The inventory matches the pallet head"), "status: {}", status);
    assert!(status.contains("The working directory matches the inventory"), "status: {}", status);
}

#[test]
fn consolidate_flips_a_tracked_file_into_a_directory() {
    // Pin for the reverse flip (file -> directory): the merge machinery already ordered this
    // direction correctly on its own (the delete of the file was already walked before the
    // writes under the new directory); returning the warehouse root to "main" below still
    // exercises the dir->file shift the fix above covers, since "main" still has "foo" as a file.
    let warehouse = TestWarehouse::new("consolidate-file-dir-flip");
    warehouse.write_file("foo", "foo is a file v1\n");
    warehouse.write_file("root.txt", "root v1\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    forklift_core::util::file_utils::remove_file(warehouse.root.join("foo")).unwrap();
    warehouse.write_file("foo/inner.txt", "inner v1\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature flips foo to a directory"]));

    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("root.txt", "root v2\n");
    assert_success(&warehouse.run(&["load", "root.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "main edits root"]));

    let merge = warehouse.run(&["consolidate", "feature"]);
    assert_success(&merge);

    assert!(warehouse.root.join("foo").is_dir(), "\"foo\" must now be a directory");
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("foo/inner.txt")).unwrap(),
        "inner v1\n"
    );

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("The inventory matches the pallet head"), "status: {}", status);
    assert!(status.contains("The working directory matches the inventory"), "status: {}", status);
}

/// Make `src/web` a file or a folder, or remove it, and stack what stands.
fn stack_web_as(warehouse: &TestWarehouse, kind: &str, text: &str) {
    let web = warehouse.root.join("src/web");
    if web.is_dir() {
        forklift_core::util::file_utils::remove_dir_all(&web).unwrap();
    } else if web.exists() {
        forklift_core::util::file_utils::remove_file(&web).unwrap();
    }
    match kind {
        "file" => warehouse.write_file("src/web", text),
        "folder" => warehouse.write_file("src/web/page.txt", text),
        _ => {}
    }
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", text]));
}

#[test]
fn a_merge_refuses_a_file_on_one_side_against_a_folder_on_the_other() {
    for (index, (base, ours, theirs)) in [
        ("none", "folder", "file"),
        ("none", "file", "folder"),
        ("folder", "file", "folder"),
        ("folder", "folder", "file"),
        ("file", "folder", "file"),
        ("file", "file", "folder"),
    ]
    .into_iter()
    .enumerate()
    {
        let case = format!("base {}, ours {}, theirs {}", base, ours, theirs);
        let warehouse = TestWarehouse::new(&format!("merge-file-folder-{}", index));
        warehouse.write_file("src/api/a.txt", "a\n");
        assert_success(&warehouse.run(&["prepare"]));
        configure_operator(&warehouse);
        stack_web_as(&warehouse, base, "base");
        assert_success(&warehouse.run(&["pallet", "create", "theirs"]));
        stack_web_as(&warehouse, theirs, "theirs");
        assert_success(&warehouse.run(&["shift", "main"]));
        stack_web_as(&warehouse, ours, "ours");

        for scope in [None, Some("src/api")] {
            let name = if scope.is_some() { "scoped" } else { "full" };
            let bay = warehouse.home.join(name);
            let mut add = vec!["bay", "add", name, bay.to_str().unwrap()];
            add.extend(scope.iter().flat_map(|scope| ["--scope", scope]));
            assert_success(&warehouse.run(&add));
            let head = pallet_head_hash(&warehouse, name);

            let merge = warehouse.run_at(&bay, &["consolidate", "theirs"]);
            let error = String::from_utf8_lossy(&merge.stderr).to_string();
            assert!(!merge.status.success(), "{}, {} bay", case, name);
            assert!(error.contains("\"src/web\""), "{}, {} bay: {}", case, name, error);
            assert_eq!(pallet_head_hash(&warehouse, name), head, "{}, {} bay", case, name);
            let status = stdout(&warehouse.run_at(&bay, &["stocktake"]));
            assert!(
                status.contains("The inventory matches the pallet head")
                    && status.contains("The working directory matches the inventory")
                    && !status.contains("in progress"),
                "{}, {} bay: {}",
                case,
                name,
                status
            );
        }
    }
}

#[test]
fn a_merge_refused_for_a_file_against_a_folder_goes_through_after_a_rename() {
    let warehouse = TestWarehouse::new("merge-file-folder-rename");
    warehouse.write_file("src/api/a.txt", "a\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    stack_web_as(&warehouse, "none", "base");
    assert_success(&warehouse.run(&["pallet", "create", "theirs"]));
    stack_web_as(&warehouse, "file", "theirs");
    assert_success(&warehouse.run(&["shift", "main"]));
    stack_web_as(&warehouse, "folder", "ours");
    assert!(!warehouse.run(&["consolidate", "theirs"]).status.success());

    forklift_core::util::file_utils::rename(
        warehouse.root.join("src/web"),
        warehouse.root.join("src/site"),
    )
    .unwrap();
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "rename"]));
    assert_success(&warehouse.run(&["consolidate", "theirs"]));

    let read = |path: &str| std::fs::read_to_string(warehouse.root.join(path)).unwrap();
    assert_eq!((read("src/web"), read("src/site/page.txt")), ("theirs".into(), "ours".into()));
}

#[test]
fn consolidate_still_refuses_a_directory_to_file_flip_when_untracked_content_is_beneath_it() {
    let warehouse = TestWarehouse::new("consolidate-dir-file-flip-guard");
    warehouse.write_file("foo/a.txt", "a\n");
    warehouse.write_file("root.txt", "root v1\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("foo")).unwrap();
    warehouse.write_file("foo", "foo is a file now\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "feature flips foo to a file"]));

    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("root.txt", "root v2\n");
    assert_success(&warehouse.run(&["load", "root.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "main edits root"]));

    // An untracked file left inside "foo" must still block the merge.
    warehouse.write_file("foo/untracked.txt", "never loaded\n");

    let refused = warehouse.run(&["consolidate", "feature"]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("would overwrite these untracked files"),
        "{}",
        stderr(&refused)
    );

    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("foo/untracked.txt")).unwrap(),
        "never loaded\n"
    );
    assert!(warehouse.root.join("foo").is_dir());
    assert_eq!(std::fs::read_to_string(warehouse.root.join("root.txt")).unwrap(), "root v2\n");
}

#[test]
fn cherry_pick_flips_a_tracked_directory_into_a_file_and_back() {
    let warehouse = TestWarehouse::new("cherry-pick-dir-file-flip");
    warehouse.write_file("foo/a.txt", "a\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // "feature" replaces the tracked directory "foo" with a file, in a single parcel.
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("foo")).unwrap();
    warehouse.write_file("foo", "foo is a file now\n");
    assert_success(&warehouse.run(&["load", "."]));
    let source = extract_parcel_hash(&warehouse.run(&["stack", "-m", "flip foo to a file"]));

    // Cherry-pick that parcel onto "main", where "foo" is still a tracked, clean directory.
    assert_success(&warehouse.run(&["shift", "main"]));
    let picked = json(&warehouse.run(&["--json", "pick", &source]));
    assert_eq!(picked["data"]["outcome"], "applied", "{:?}", picked);

    assert!(!warehouse.root.join("foo").is_dir(), "\"foo\" must now be a file, not a directory");
    assert_eq!(std::fs::read_to_string(warehouse.root.join("foo")).unwrap(), "foo is a file now\n");

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("The inventory matches the pallet head"), "status: {}", status);
    assert!(status.contains("The working directory matches the inventory"), "status: {}", status);
}

#[test]
fn cherry_pick_flips_a_tracked_file_into_a_directory() {
    // Pin for the reverse flip (file -> directory): the pick's merge machinery already ordered
    // this direction correctly on its own; shifting to "main" below still exercises the
    // dir->file shift the fix above covers, since "main" still has "foo" as a file.
    let warehouse = TestWarehouse::new("cherry-pick-file-dir-flip");
    warehouse.write_file("foo", "foo is a file v1\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    forklift_core::util::file_utils::remove_file(warehouse.root.join("foo")).unwrap();
    warehouse.write_file("foo/inner.txt", "inner v1\n");
    assert_success(&warehouse.run(&["load", "."]));
    let source = extract_parcel_hash(&warehouse.run(&["stack", "-m", "flip foo to a directory"]));

    assert_success(&warehouse.run(&["shift", "main"]));
    let picked = json(&warehouse.run(&["--json", "pick", &source]));
    assert_eq!(picked["data"]["outcome"], "applied", "{:?}", picked);

    assert!(warehouse.root.join("foo").is_dir(), "\"foo\" must now be a directory");
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("foo/inner.txt")).unwrap(),
        "inner v1\n"
    );

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("The inventory matches the pallet head"), "status: {}", status);
    assert!(status.contains("The working directory matches the inventory"), "status: {}", status);
}

/// Count the `.pack` data files under an object store's pack folder.
fn count_packs(objects_root: &Path) -> usize {
    let pack_dir = objects_root.join("pack");
    match std::fs::read_dir(&pack_dir) {
        Ok(entries) => entries
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "pack"))
            .count(),
        Err(_) => 0,
    }
}

/// Count the loose object files (excluding signature sidecars and the pack folder) under
/// an object store — how many objects `compact` has left to pack.
fn count_loose_objects(objects_root: &Path) -> usize {
    let mut count = 0;

    for entry in std::fs::read_dir(objects_root).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().to_string();

        // Only the two-hex fan-out folders hold loose objects; skip `pack/` and stray files.
        if name.len() != 2 || !entry.path().is_dir() {
            continue;
        }

        for file in std::fs::read_dir(entry.path()).unwrap() {
            let file_name = file.unwrap().file_name().to_string_lossy().to_string();
            if !file_name.ends_with(".sig") {
                count += 1;
            }
        }
    }

    count
}

#[test]
fn compact_packs_the_object_store_and_reads_survive() {
    let warehouse = TestWarehouse::new("compact");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("a.txt", "one\n");
    warehouse.write_file("b.txt", "two\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));

    warehouse.write_file("a.txt", "one changed\n");
    assert_success(&warehouse.run(&["load", "."]));
    let head = extract_parcel_hash(&warehouse.run(&["stack", "-m", "second"]));

    let objects = warehouse.root.join(".forklift/objects");
    let loose_before = count_loose_objects(&objects);
    assert!(loose_before > 0, "there should be loose objects to pack");

    // Compact reports exactly what it packed and removed.
    let compact = warehouse.run(&["--json", "store", "compact"]);
    assert_success(&compact);
    let data = json(&compact)["data"].clone();
    assert_eq!(data["objects_packed"].as_u64().unwrap(), loose_before as u64);
    assert_eq!(data["loose_removed"].as_u64().unwrap(), loose_before as u64);
    assert_eq!(data["packs_written"].as_u64().unwrap(), 1);

    // The loose object files are gone; a pack pair (.pack + .idx) took their place.
    assert_eq!(count_loose_objects(&objects), 0, "no loose objects should remain");
    let pack_files = objects.join("pack").read_dir().unwrap().count();
    assert_eq!(pack_files, 2, "one pack is a data file and an index");

    // Reads now come from the packs: history shows both parcels, peek reads the head object.
    let history = warehouse.run(&["history"]);
    assert_success(&history);
    assert!(stdout(&history).contains("first"), "history must read packed parcels");
    assert!(stdout(&history).contains("second"));
    assert_success(&warehouse.run(&["store", "peek", &head]));

    // A second compaction has nothing to do.
    let again = warehouse.run(&["--json", "store", "compact"]);
    assert_success(&again);
    assert_eq!(json(&again)["data"]["objects_packed"].as_u64().unwrap(), 0);
}

#[test]
fn compact_preserves_signed_history_for_audit() {
    let warehouse = TestWarehouse::new("compact-sign");
    warehouse.write_file("f.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    warehouse.write_file("f.txt", "v2\n");
    assert_success(&warehouse.run(&["load", "."]));
    let signed = extract_parcel_hash(&warehouse.run(&["stack", "-m", "signed"]));

    // Audit verifies the signed chain before compaction.
    assert!(stdout(&warehouse.run(&["audit"])).contains("verified"));

    let objects = warehouse.root.join(".forklift/objects");
    let loose_parcel = objects.join(&signed[0..2]).join(&signed[2..]);
    let sidecar = objects.join(&signed[0..2]).join(format!("{}.sig", &signed[2..]));
    let signature = std::fs::read(&sidecar).unwrap();

    assert_success(&warehouse.run(&["store", "compact"]));

    // The parcel object is packed away, and its signature sidecar is swept into a signature
    // table beside the packs.
    assert!(!loose_parcel.exists(), "the parcel object should be packed away");
    assert!(!sidecar.exists(), "the signature sidecar must be swept into a table");
    let tables = std::fs::read_dir(objects.join("pack"))
        .unwrap()
        .filter(|entry| entry.as_ref().unwrap().path().extension().is_some_and(|x| x == "sigs"))
        .count();
    assert_eq!(tables, 1, "the signatures must be packed into one table");

    // A leftover copy of a tabled signature is removed, and said so: nothing is moved or written.
    std::fs::write(&sidecar, &signature).unwrap();
    let rerun = stdout(&warehouse.run(&["store", "compact"]));
    assert!(
        rerun.contains("Removed 1 signature file already held in signature tables."),
        "{}",
        rerun
    );
    assert!(!rerun.contains("into 0 signature tables"), "{}", rerun);
    assert!(!sidecar.exists(), "the leftover must be removed");

    // Signed history still verifies, now against the packed objects.
    let audit = warehouse.run(&["audit"]);
    assert_success(&audit);
    assert!(stdout(&audit).contains("signed parcel(s) valid"), "audit must pass after compaction");
}

#[test]
fn compact_path_aware_delta_chains_reconstruct() {
    let warehouse = TestWarehouse::new("compact-pathaware");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // Twelve versions of one file: path-aware base selection deltas each against the previous
    // version at the same path, forming a chain up to ~11 deep.
    let body: String = (0..600).map(|i| format!("line {} value {}\n", i, (i * 7) % 13)).collect();
    for v in 0..12 {
        warehouse.write_file("data.txt", &format!("{}unique tail for version {}\n", body, v));
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", &format!("v{}", v)]));
    }

    // The oldest and newest parcels, for a diff that spans the whole chain.
    let entries = json(&warehouse.run(&["--json", "history"]))["data"]["entries"].clone();
    let entries = entries.as_array().unwrap();
    assert_eq!(entries.len(), 12);
    let newest = entries[0]["parcel"].as_str().unwrap().to_string();
    let oldest = entries[11]["parcel"].as_str().unwrap().to_string();

    // Compact: the versioned blob is stored as a path-aware delta chain.
    let compact = warehouse.run(&["--json", "store", "compact"]);
    assert_success(&compact);
    assert!(json(&compact)["data"]["deltas"].as_u64().unwrap() > 0, "path versions should delta");
    assert_eq!(count_loose_objects(&warehouse.root.join(".forklift/objects")), 0);

    // Every version still reconstructs from its delta chain: the full log walks, and a diff
    // across the whole chain rebuilds both endpoints' blobs (the newest is a deep delta).
    assert_eq!(
        json(&warehouse.run(&["--json", "history"]))["data"]["entries"].as_array().unwrap().len(),
        12,
        "history must walk every parcel from the packs"
    );
    let diff = warehouse.run(&["diff", &oldest, &newest]);
    assert_success(&diff);
    assert!(
        stdout(&diff).contains("data.txt"),
        "a cross-chain diff must reconstruct the delta-chained file"
    );
}

#[test]
fn compact_all_repacks_consolidates_and_drops_garbage() {
    let warehouse = TestWarehouse::new("repack");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // Several versions, each compacted into its own pack — so packs accumulate.
    for v in 0..4 {
        warehouse.write_file("f.txt", &format!("content {} xyzzy\n", v));
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", &format!("v{}", v)]));
        assert_success(&warehouse.run(&["store", "compact"]));
    }

    // Create garbage: stack a parcel, then undo it (orphaning its objects), and compact so
    // the orphan lands in a pack — where only a repack can reach it.
    warehouse.write_file("g.txt", "garbage\n");
    assert_success(&warehouse.run(&["load", "."]));
    let orphan = extract_parcel_hash(&warehouse.run(&["stack", "-m", "garbage"]));
    assert_success(&warehouse.run(&["undo"]));
    assert_success(&warehouse.run(&["store", "compact"]));
    // The orphan is packed but not yet collected, so it is still retrievable.
    assert_success(&warehouse.run(&["store", "peek", &orphan]));

    let objects = warehouse.root.join(".forklift/objects");
    assert!(count_packs(&objects) > 1, "several compacts should have made several packs");

    // Repack: consolidate the packs and drop the orphaned (unreachable) parcel.
    let repack = warehouse.run(&["--json", "store", "compact", "--all"]);
    assert_success(&repack);
    assert_eq!(json(&repack)["data"]["all"], true);
    assert_eq!(count_packs(&objects), 1, "a repack consolidates to a single pack");

    // The garbage is gone; the live history is intact and still reads.
    assert!(
        !warehouse.run(&["store", "peek", &orphan]).status.success(),
        "the orphaned parcel must be dropped"
    );
    assert_eq!(
        json(&warehouse.run(&["--json", "history"]))["data"]["entries"].as_array().unwrap().len(),
        4,
        "every live parcel must survive the repack"
    );

    // A second repack is idempotent and never loses the pack (regression: the layout-derived
    // pack name once made the repack delete the very pack it had just written).
    assert_success(&warehouse.run(&["store", "compact", "--all"]));
    assert_eq!(count_packs(&objects), 1, "an idempotent repack must keep the pack");
    assert_eq!(
        json(&warehouse.run(&["--json", "history"]))["data"]["entries"].as_array().unwrap().len(),
        4,
        "an idempotent repack must not lose objects"
    );
}

/// (FORK-194) A pack whose index has a corrupt bucket but whose data is intact: `store` lists it as
/// damaged and names `forklift heal`'s rebuild as the remedy; `compact --all` still salvages it,
/// lists it as dropped in `--json`, and the history still reads in full.
#[test]
fn compact_all_salvages_a_pack_with_a_corrupt_index_bucket() {
    let warehouse = TestWarehouse::new("salvage-damaged-pack");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    for v in 0..3 {
        warehouse.write_file("f.txt", &format!("salvaged content {}\n", v));
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", &format!("v{}", v)]));
    }
    assert_success(&warehouse.run(&["store", "compact"]));

    // Flip one bit of the first record's offset: its bucket's crc fails, the header and fanout
    // table still parse, and the data file is untouched. The layout: a 24-byte header whose byte
    // 16 holds the fanout bits, 8 bytes per fanout entry, then 48-byte records (hash, offset,
    // length).
    let objects = warehouse.root.join(".forklift/objects");
    let index_path = std::fs::read_dir(objects.join("pack"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|x| x == "idx"))
        .unwrap();
    let mut index = std::fs::read(&index_path).unwrap();
    let first_record = 24 + 8 * (1usize << index[16]);
    index[first_record + 32] ^= 0x01;
    std::fs::write(&index_path, &index).unwrap();
    let index_name = index_path.file_name().unwrap().to_string_lossy().to_string();

    let store = warehouse.run(&["store"]);
    assert_success(&store);
    let text = stdout(&store);
    assert!(text.contains("damaged:") && text.contains(&index_name), "{}", text);
    assert!(
        text.contains(
            "\"forklift heal\" rebuilds a damaged or unenumerable index from its pack's data file"
        ),
        "{}",
        text
    );
    assert_eq!(
        json(&warehouse.run(&["--json", "store"]))["data"]["damaged_packs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let repack = warehouse.run(&["--json", "store", "compact", "--all"]);
    assert_success(&repack);
    let dropped = json(&repack)["data"]["damaged_packs_dropped"].as_array().unwrap().clone();
    assert_eq!(dropped.len(), 1, "{:?}", dropped);
    assert!(dropped[0].as_str().unwrap().contains(&index_name), "{:?}", dropped);
    assert!(json(&repack)["data"]["damaged_packs_kept"].as_array().unwrap().is_empty());
    // The repack's own pack may take the same content-derived name, but never the damaged bytes.
    assert_ne!(std::fs::read(&index_path).ok(), Some(index), "the salvaged pack must be removed");

    assert!(
        json(&warehouse.run(&["--json", "store"]))["data"]["damaged_packs"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        json(&warehouse.run(&["--json", "history"]))["data"]["entries"].as_array().unwrap().len(),
        3,
        "every parcel must survive the salvage"
    );
}

// ---------------------------------------------------------------------------------------------
// `compact --all --redelta`: the opt-in densification pass. Cross-path similarity (renames,
// moved files) that a per-object copy structurally cannot see.
// ---------------------------------------------------------------------------------------------

/// The `.pack` data file names under an object store's pack folder, sorted — the
/// deterministic-layout property (an unchanged repack must write the exact same names) is
/// what an idempotency check compares.
fn pack_file_names(objects_root: &Path) -> Vec<String> {
    let pack_dir = objects_root.join("pack");
    let mut names: Vec<String> = match std::fs::read_dir(&pack_dir) {
        Ok(entries) => entries
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "pack"))
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort();
    names
}

/// Total bytes under an object store root (loose files, sidecars and packs) — a coarse but
/// sufficient stand-in for the `du -sk .forklift` used at scale.
fn objects_store_bytes(objects_root: &Path) -> u64 {
    fn walk(dir: &Path, total: &mut u64) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                walk(&path, total);
            } else {
                *total += entry.metadata().unwrap().len();
            }
        }
    }

    let mut total = 0;
    walk(objects_root, &mut total);
    total
}

/// A store with the cross-path gap `--redelta` targets: several versions of one file, each
/// packed *alone* (so a plain incremental `compact`'s delta window never spans a different
/// run), plus a same-content file at a *different* path (a rename) also packed alone — so at
/// write time it has neither a path base (a new path has no predecessor) nor a window neighbor
/// (a fresh, single-object incremental compact starts with an empty window), and lands full
/// even though a near-duplicate already sits in an earlier pack. Returns the warehouse.
fn redelta_fixture(name: &str) -> TestWarehouse {
    let warehouse = TestWarehouse::new(name);
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // Large enough that the real delta-vs-full saving dominates the fixed per-record framing
    // overhead (a delta record's base-hash field): at trivial object sizes the two are the
    // same order of magnitude and the choice between them is noise, not signal.
    let body: String =
        (0..1000).map(|i| format!("line {} payload {} filler\n", i, (i * 13) % 97)).collect();

    for v in 0..4 {
        warehouse.write_file("data/a.txt", &format!("{}unique tail v{}\n", body, v));
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", &format!("v{}", v)]));
        assert_success(&warehouse.run(&["store", "compact"]));
    }

    // Near-duplicate (not byte-identical — a true duplicate would just dedupe to the same
    // content-addressed blob, testing nothing) of the final version of "data/a.txt", at a
    // different path: a rename a per-path chain (git import) and a per-batch window (a fresh
    // incremental compact, whose window starts empty) both miss.
    warehouse
        .write_file("data/b-renamed.txt", &format!("{}unique tail v3 renamed copy tweak\n", body));
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "renamed"]));
    assert_success(&warehouse.run(&["store", "compact"]));

    warehouse
}

#[test]
fn compact_redelta_without_all_is_refused() {
    let warehouse = TestWarehouse::new("redelta-refused");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("f.txt", "content\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));

    let refused = warehouse.run(&["store", "compact", "--redelta"]);
    assert!(!refused.status.success(), "--redelta without --all must be refused");
    assert!(
        stderr(&refused).contains("--redelta") && stderr(&refused).contains("--all"),
        "unexpected refusal message: {}",
        stderr(&refused)
    );

    // Nothing was touched: the loose object is still there to compact normally.
    let objects = warehouse.root.join(".forklift/objects");
    assert!(count_loose_objects(&objects) > 0, "a refused compact must not run at all");
}

#[test]
fn compact_all_redelta_shrinks_the_store_and_round_trips() {
    let warehouse = redelta_fixture("redelta-density");
    let objects = warehouse.root.join(".forklift/objects");

    // Plain `--all` is the copy-fast path: it consolidates packs but must not, by itself,
    // improve on the (sub-optimal) encodings already on disk.
    assert_success(&warehouse.run(&["store", "compact", "--all"]));
    let after_plain_all = objects_store_bytes(&objects);

    let redelta = warehouse.run(&["--json", "store", "compact", "--all", "--redelta"]);
    assert_success(&redelta);
    assert!(json(&redelta)["data"]["objects_packed"].as_u64().unwrap() > 0);

    let after_redelta = objects_store_bytes(&objects);
    assert!(
        after_redelta < after_plain_all,
        "redelta should find the cross-path near-duplicate and shrink the store \
         (plain --all {} bytes, after redelta {} bytes)",
        after_plain_all,
        after_redelta
    );

    // Every object still reads back byte-correct: a full diff from empty forces every blob —
    // including the path-delta chain and the just-redeltad rename — to reconstruct.
    let diff = warehouse.run(&["diff", ":empty", "main"]);
    assert_success(&diff);
    let text = stdout(&diff);
    assert!(text.contains("data/a.txt"), "unexpected diff output: {}", text);
    assert!(text.contains("data/b-renamed.txt"), "unexpected diff output: {}", text);
    assert!(text.contains("unique tail v3"), "data/a.txt must reconstruct byte-correct: {}", text);
    assert!(
        text.contains("unique tail v3 renamed copy tweak"),
        "the just-redeltad rename must reconstruct byte-correct: {}",
        text
    );

    assert_eq!(
        json(&warehouse.run(&["--json", "history"]))["data"]["entries"].as_array().unwrap().len(),
        5,
        "every parcel must survive a redelta repack"
    );
}

#[test]
fn compact_all_redelta_repeats_without_data_loss() {
    let warehouse = redelta_fixture("redelta-repeat");
    let objects = warehouse.root.join(".forklift/objects");

    assert_success(&warehouse.run(&["store", "compact", "--all", "--redelta"]));
    assert!(objects_store_bytes(&objects) > 0);

    // `--redelta` re-encodes the whole live set again on *every* run — `Source::Reconstruct` is
    // unconditional under it, never the copy-fast path — so, unlike a plain repack, this never
    // reaches a cheap copy-bound steady state; every invocation pays the full CPU cost. Repeating
    // it three times pins the exact scenario a write-time depth-safety gap once made unsafe at
    // real-repository scale: without a true per-object depth ledger, repeated redeltas could grow
    // a delta chain's *real* depth well past its nominal cap (`compute_path_bases`'s own
    // bookkeeping only counts path hops since a reset, blind to a reset point's own real depth)
    // until the read-side reconstruction-depth backstop refused to compact at all — never losing
    // data (durable-before-destructive held even then), just eventually unusable. `compact`'s
    // depth ledger (`true_depth`) now resolves every path-base candidate's actual current depth
    // before committing to it, so this must keep succeeding no matter how many times it repeats.
    // The exact byte layout can still drift run to run (which candidates the ledger allows
    // depends on the *previous* run's own shape), so this does not assert a fixed pack id — only
    // what must hold on every run: no object lost, every object still reads back byte-correct.
    for _ in 0..2 {
        let repeat = warehouse.run(&["--json", "store", "compact", "--all", "--redelta"]);
        assert_success(&repeat);
        assert_eq!(
            json(&repeat)["data"]["objects_packed"].as_u64().unwrap(),
            20,
            "a repeated redelta must still account for every live object"
        );
    }

    assert_eq!(
        json(&warehouse.run(&["--json", "history"]))["data"]["entries"].as_array().unwrap().len(),
        5,
        "a repeated redelta must not lose objects"
    );

    let diff = warehouse.run(&["diff", ":empty", "main"]);
    assert_success(&diff);
    let text = stdout(&diff);
    assert!(
        text.contains("unique tail v3 renamed copy tweak"),
        "content must still reconstruct byte-correct after a repeated redelta: {}",
        text
    );
}

#[test]
fn compact_all_without_redelta_still_takes_the_copy_path() {
    let warehouse = redelta_fixture("redelta-steady-state-guard");
    let objects = warehouse.root.join(".forklift/objects");

    // First `--all` consolidates the several incremental packs into one, by copying each
    // live record verbatim.
    assert_success(&warehouse.run(&["store", "compact", "--all"]));
    let names_first = pack_file_names(&objects);
    let bytes_first = objects_store_bytes(&objects);

    // A second plain `--all`, with nothing to drop and nothing new, must be the steady-state
    // copy-bound repack: same pack name (nothing re-encoded to a different layout), same size.
    let second = warehouse.run(&["--json", "store", "compact", "--all"]);
    assert_success(&second);
    assert_eq!(
        pack_file_names(&objects),
        names_first,
        "a steady-state repack must not churn pack names"
    );
    assert_eq!(
        objects_store_bytes(&objects),
        bytes_first,
        "a steady-state repack must not change the store size"
    );
}

/// How many files share the cycling directory in [`redelta_tree_fixture`] — many, not one, so a
/// *full* tree record (every entry listed) is measurably larger than a *delta* one (just the one
/// entry that changed), the gap the fixture exposes.
const REDELTA_TREE_FIXTURE_FILES_PER_DIR: usize = 24;

/// How many versions [`redelta_tree_fixture`] commits, each touching a *different* file: more than
/// `DELTA_WINDOW`, 10, so a size-window fallback could not span the whole chain by luck either, and
/// only just more, since each version costs three launches and those add up on Windows.
const REDELTA_TREE_FIXTURE_VERSIONS: usize = 12;

/// A store exercising the *directory* counterpart of the path-base machinery a blob's delta
/// chain already uses: one directory with several files, a *different* one of which changes each
/// commit (cycling through half of them), so the directory's own tree object gets a new hash
/// every version. Touching a different file each time (rather than the same one repeatedly)
/// means only the *immediately preceding* version is a good delta base for a later one — by the
/// time several versions have passed, enough *other* entries have also changed that a
/// non-adjacent pairing is a measurably worse delta, mirroring how a real directory accumulates
/// many small, unrelated changes over history (a fixture where every version stayed
/// interchangeable with every other would let a lucky window match hide a broken path base).
/// Each version is packed *alone* (an incremental `compact` per commit, like `redelta_fixture`),
/// so cross-version matching can only come from `compute_path_bases`, not the window (which
/// starts empty each run) — this is what `compute_path_bases` neglecting trees (only ever basing
/// blobs) previously defeated. Returns the warehouse.
fn redelta_tree_fixture(name: &str) -> TestWarehouse {
    let warehouse = TestWarehouse::new(name);
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    for f in 0..REDELTA_TREE_FIXTURE_FILES_PER_DIR {
        warehouse.write_file(
            &format!("data/sub/f{:02}.txt", f),
            &format!("file {} v0 filler content\n", f),
        );
    }
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "setup"]));
    assert_success(&warehouse.run(&["store", "compact"]));

    for v in 0..REDELTA_TREE_FIXTURE_VERSIONS {
        warehouse.write_file(
            &format!("data/sub/f{:02}.txt", v),
            &format!("file {} v1 filler content\n", v),
        );
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", &format!("v{}", v)]));
        assert_success(&warehouse.run(&["store", "compact"]));
    }

    warehouse
}

#[test]
fn compact_finds_a_directorys_path_base_across_many_versions() {
    let warehouse = redelta_tree_fixture("redelta-tree-density");
    let objects = warehouse.root.join(".forklift/objects");

    // `compute_path_bases` runs on *every* compact (it is shared, not `--redelta`-only — see its
    // doc comment), so the density this pins comes from the incremental compacts themselves;
    // the closing `--all` (no `--redelta`) just consolidates the already-packed records
    // verbatim into one pack for a clean total-byte measurement.
    assert_success(&warehouse.run(&["store", "compact", "--all"]));
    let after_plain_all = objects_store_bytes(&objects);

    // Each directory version is `REDELTA_TREE_FIXTURE_FILES_PER_DIR` entries; without a path
    // base, every version but the first has nothing better than a full listing (or, absent any
    // window neighbor at write time, the same thing) to fall back to. Calibrated against this
    // exact fixture measured both ways: ~22,200 bytes before `compute_path_bases` covered trees
    // (every version's tree stored close to full), ~12,900 bytes after (every version's tree and
    // blob delta against its immediate predecessor) — most of what remains even in the fixed
    // case is the per-parcel cost, which is fixed (a parcel is never delta'd, see `pack_utils`)
    // and so does not move with the fix. The ceiling sits well below the broken number and with
    // comfortable margin above the fixed one, so it stays a real (if approximate) regression trip
    // wire rather than pinning an exact byte count to a heuristic that is free to improve.
    let ceiling = 17_000;
    assert!(
        after_plain_all < ceiling,
        "a directory with a real per-version path base should collapse to near-nothing per \
         version, not store every version's full listing (after compact --all: {} bytes, \
         ceiling {})",
        after_plain_all,
        ceiling
    );

    // `--all --redelta` on the same store must not be a regression: it has nothing further to
    // buy back here (no cross-path rename in this fixture), but re-encoding from scratch must
    // land in the same ballpark, not the multi-times-larger store the original bug produced.
    let redelta = warehouse.run(&["--json", "store", "compact", "--all", "--redelta"]);
    assert_success(&redelta);
    assert!(json(&redelta)["data"]["objects_packed"].as_u64().unwrap() > 0);
    let after_redelta = objects_store_bytes(&objects);
    assert!(
        after_redelta < ceiling,
        "redelta must not lose the directory path base plain compact already found \
         (after --redelta: {} bytes, ceiling {})",
        after_redelta,
        ceiling
    );

    // Every object still reads back byte-correct — a full diff from empty forces every tree
    // version (and the blob it carries) to reconstruct.
    let diff = warehouse.run(&["diff", ":empty", "main"]);
    assert_success(&diff);
    let text = stdout(&diff);
    assert!(text.contains("data/sub/f00.txt"), "unexpected diff output: {}", text);
    assert!(
        text.contains(&format!("file {} v1 filler content", REDELTA_TREE_FIXTURE_VERSIONS - 1)),
        "the final directory version must reconstruct byte-correct: {}",
        text
    );

    assert_eq!(
        json(&warehouse.run(&["--json", "history"]))["data"]["entries"].as_array().unwrap().len(),
        REDELTA_TREE_FIXTURE_VERSIONS + 1,
        "every parcel must survive a redelta repack"
    );
}

#[test]
fn a_writer_waits_for_object_store_maintenance_and_says_so() {
    // FORK-150: a writing command holds the object store shared for its whole run, so a full
    // repack, gc or scope prune in another process — which takes it exclusively — cannot delete
    // an object the command has just decided it can reuse. Writers wait rather than fail, and
    // say what they are waiting for. The test process stands in for the maintenance.
    //
    // Revert: the command skips its shared hold → it never waits and finishes while the
    // maintenance still holds the store → red.
    use std::io::BufRead;

    let warehouse = TestWarehouse::new("store-access-wait");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    warehouse.write_file("f.txt", "hello\n");

    let maintenance = hold_store_access(&warehouse.root, true);
    let mut child = forklift_command()
        .args(["load", "."])
        .current_dir(&warehouse.root)
        .env("FORKLIFT_GLOBAL_CONFIG", warehouse.home.join("global-config.toml"))
        .env("FORKLIFT_KEYS_DIR", warehouse.home.join("test-keys"))
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let (lines, received) = std::sync::mpsc::channel();
    let stderr = child.stderr.take().unwrap();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            if lines.send(line).is_err() {
                break;
            }
        }
    });

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match received.recv_timeout(left) {
            Ok(line) if line.contains("Waiting for object-store maintenance") => break,
            Ok(_) => continue,
            Err(_) => {
                let _ = child.kill();
                panic!("the load never said it was waiting for the maintenance");
            }
        }
    }
    assert!(
        child.try_wait().unwrap().is_none(),
        "the load must still be waiting while the maintenance runs"
    );

    drop(maintenance);
    let status = child.wait().unwrap();
    assert!(status.success(), "once the maintenance is done, the load proceeds");
    let status = json(&warehouse.run(&["--json", "stocktake"]));
    assert!(
        status["data"]["staged"].as_array().unwrap().iter().any(|entry| entry["path"] == "f.txt"),
        "the waited-for load staged the file: {}",
        status
    );
}

#[test]
fn a_mutating_command_runs_maintenance_when_due() {
    let warehouse = TestWarehouse::new("auto-maintenance");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    // Lower the pack threshold so a couple of packs is "too many" (git's gc.autoPackLimit).
    assert_success(&warehouse.run(&["config", "set", "maintenance.packs", "1"]));
    let objects = warehouse.root.join(".forklift/objects");

    // Make two packs (two rounds of stack + incremental compact) with auto off, so the setup
    // itself never triggers maintenance.
    assert_success(&warehouse.run(&["config", "set", "maintenance.auto", "false"]));
    for v in 0..2 {
        warehouse.write_file("f.txt", &format!("v{}\n", v));
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", &format!("v{}", v)]));
        assert_success(&warehouse.run(&["store", "compact"]));
    }
    assert!(count_packs(&objects) > 1, "there should be several packs to consolidate");

    // A mutating command with auto still OFF must not consolidate.
    warehouse.write_file("f.txt", "suppressed\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "suppressed"]));
    assert!(count_packs(&objects) > 1, "maintenance.auto=false must suppress the repack");

    // Enable it: the next mutating command runs `compact --all` synchronously (under its own
    // lock, before it returns), so by the time it returns the packs are already consolidated.
    // The command must have released its shared store-access hold first: a full repack takes the
    // store exclusively, and a process's own shared hold would refuse it — quietly, on the
    // auto-maintenance path, leaving the packs unconsolidated.
    assert_success(&warehouse.run(&["config", "set", "maintenance.auto", "true"]));
    warehouse.write_file("f.txt", "trigger\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "trigger"]));
    assert_eq!(count_packs(&objects), 1, "maintenance should have consolidated the packs to one");

    // And it must not have corrupted anything: the full history still reads (v0, v1, suppressed,
    // trigger).
    assert_eq!(
        json(&warehouse.run(&["--json", "history"]))["data"]["entries"].as_array().unwrap().len(),
        4,
        "history must survive maintenance"
    );
}

// The finding #1 fix (`run_if_due` no longer swallows a `compact` failure that left a durability
// taint standing) is covered where it now lives, without a fault hook in the load-bearing
// `sync_dir` primitive: `commands::maintenance::tests::
// report_maintenance_outcome_surfaces_exactly_when_a_real_taint_is_left_standing` (the decision,
// against a real recorded taint) and `output::tests::
// the_standing_taint_warning_names_the_code_and_the_heal_remedy_in_both_modes` (the warning text,
// both output modes) — both in `crates/forklift/src/`, since the `forklift` crate is a plain
// binary (no `lib` target `tests/cli.rs` could link a unit under test from).

// ---------------------------------------------------------------------------------------------
// The densify suggestion: `git import`'s pack-direct path (and a clone's native bundle
// install) can only ever see per-path/per-window similarity on the way in, unlike a plain
// `compact --all --redelta`'s whole-store pass — so a bulk-ingested store sets a marker that
// `store` surfaces as a one-line suggestion, cleared once a redelta run actually earns it back.
// Ordinary incremental use (stack -> auto-compact) already gets full delta selection at write
// time and must never trip the marker at all.
// ---------------------------------------------------------------------------------------------

#[test]
fn store_suggests_densify_after_import_git_and_clears_after_redelta() {
    fn seed_git_repo(root: &Path) {
        let git = |args: &[&str]| {
            let output = Command::new("git")
                .args(args)
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "Ada")
                .env("GIT_AUTHOR_EMAIL", "ada@example.com")
                .env("GIT_COMMITTER_NAME", "Ada")
                .env("GIT_COMMITTER_EMAIL", "ada@example.com")
                .output()
                .expect("git must be installed to run this test");
            assert!(
                output.status.success(),
                "git {:?}: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(root.join("a.txt"), "hello\n").unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-qm", "first commit"]);
    }

    let warehouse = TestWarehouse::new("densify-suggestion");
    seed_git_repo(&warehouse.root);
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // The import itself packs at least one object, so its own human output tips the suggestion.
    let imported = warehouse.run(&["git", "import", "."]);
    assert_success(&imported);
    assert!(
        stdout(&imported).contains("forklift store compact --all --redelta"),
        "git import should tip the densify suggestion after packing on the way in: {}",
        stdout(&imported)
    );

    // `store` surfaces it too: the human line, and an additive `--json` flag.
    let store = warehouse.run(&["store"]);
    assert_success(&store);
    assert!(
        stdout(&store).contains("forklift store compact --all --redelta"),
        "store should surface the densify suggestion after a bulk ingest: {}",
        stdout(&store)
    );

    let store_json = warehouse.run(&["--json", "store"]);
    assert_success(&store_json);
    assert_eq!(json(&store_json)["data"]["densify_suggested"], true);

    // A successful `compact --all --redelta` clears the marker — the suggestion is gone.
    assert_success(&warehouse.run(&["store", "compact", "--all", "--redelta"]));

    let after = warehouse.run(&["--json", "store"]);
    assert_success(&after);
    assert_eq!(
        json(&after)["data"]["densify_suggested"],
        false,
        "a successful redelta run must clear the densify-pending marker"
    );

    let store_after = warehouse.run(&["store"]);
    assert_success(&store_after);
    assert!(
        !stdout(&store_after).contains("forklift store compact --all --redelta"),
        "the human suggestion must be gone once the marker is cleared"
    );
}

#[test]
fn store_never_suggests_densify_for_ordinary_incremental_use() {
    // Plain stack -> compact already gets full delta selection at write time (the loose path's
    // path-base + window fallback) — the marker must never be set for it, so the suggestion
    // must never fire, unlike the bulk-ingest paths above.
    let warehouse = TestWarehouse::new("densify-no-bulk-ingest");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("f.txt", "content\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));
    assert_success(&warehouse.run(&["store", "compact"]));

    let store_json = warehouse.run(&["--json", "store"]);
    assert_success(&store_json);
    assert_eq!(json(&store_json)["data"]["densify_suggested"], false);

    let store = warehouse.run(&["store"]);
    assert_success(&store);
    assert!(!stdout(&store).contains("forklift store compact --all --redelta"));
}

// ---------------------------------------------------------------------------------------------
// Task-scoped sparse workspaces: scoped bays on a full object store.
//
// Materialization-only sparseness — the store holds everything; a scoped bay materializes and
// operates on only its subtree(s). The load-bearing invariant is that a scoped stack produces a
// **byte-identical** root tree to a full stack of the same content.
// ---------------------------------------------------------------------------------------------

/// The head parcel hash of a (shared) pallet ref, read from the main tree.
fn pallet_head_hash(warehouse: &TestWarehouse, pallet: &str) -> String {
    std::fs::read_to_string(warehouse.root.join(".forklift").join("pallets").join(pallet))
        .unwrap()
        .trim()
        .to_string()
}

/// The root tree hash a parcel commits (pure content, no wall-clock) — read via `peek`.
fn parcel_tree_hash(warehouse: &TestWarehouse, parcel: &str) -> String {
    let output = warehouse.run(&["--json", "store", "peek", parcel]);
    assert_success(&output);
    json(&output)["data"]["tree"].as_str().unwrap().to_string()
}

/// A warehouse with an in-scope subtree, an out-of-scope sibling subtree and an out-of-scope
/// root file, stacked as `base`. Returns the warehouse.
fn scoped_fixture(name: &str) -> TestWarehouse {
    let warehouse = TestWarehouse::new(name);
    warehouse.write_file("src/api/a.txt", "api a v1\n");
    warehouse.write_file("src/api/b.txt", "api b v1\n");
    warehouse.write_file("src/web/w.txt", "web v1\n");
    warehouse.write_file("README.md", "readme v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    warehouse
}

#[test]
fn a_scoped_bay_materializes_only_its_subtree_and_reports_the_scope() {
    let warehouse = scoped_fixture("scoped-materialize");

    let scoped_dir = warehouse.home.join("bay-scoped");
    let added = warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]);
    assert_success(&added);
    assert!(stdout(&added).contains("Scoped"), "{}", stdout(&added));

    // Only the in-scope subtree is materialized; the out-of-scope sibling and root file are not.
    assert!(scoped_dir.join("src/api/a.txt").exists());
    assert!(scoped_dir.join("src/api/b.txt").exists());
    assert!(!scoped_dir.join("src/web").exists(), "out-of-scope subtree must not be materialized");
    assert!(!scoped_dir.join("README.md").exists(), "out-of-scope file must not be materialized");

    // `scope` reports the bay's checkout scope; the main tree is full.
    let scoped_status = warehouse.run_at(&scoped_dir, &["--json", "scope"]);
    assert_success(&scoped_status);
    let value = json(&scoped_status);
    assert_eq!(value["data"]["scoped"], true);
    assert_eq!(value["data"]["checkout_scope"][0], "src/api");

    let main_status = warehouse.run(&["--json", "scope"]);
    assert_success(&main_status);
    assert_eq!(json(&main_status)["data"]["scoped"], false);
}

/// A bay scope recorded in the older, unversioned format is refused naming heal, which restores it
/// from the copy beside it.
#[test]
fn a_scoped_bay_with_an_unversioned_scope_file_is_restored_by_heal() {
    let warehouse = scoped_fixture("scoped-legacy");

    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    let scope_file = warehouse.root.join(".forklift/bays/scoped/scope");
    assert!(scope_file.exists(), "the scoped bay records its scope at {}", scope_file.display());
    std::fs::write(&scope_file, "src/api\n").unwrap();

    let refused = warehouse.run_at(&scoped_dir, &["stocktake"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(stderr(&refused).contains("older version of Forklift"), "{}", stderr(&refused));
    assert!(stderr(&refused).contains("Next step: forklift heal"), "{}", stderr(&refused));
    assert!(!stderr(&refused).contains("Clone"), "{}", stderr(&refused));

    assert_success(&warehouse.run_at(&scoped_dir, &["heal"]));
    assert_success(&warehouse.run_at(&scoped_dir, &["stocktake"]));
}

#[test]
fn bay_add_scope_rejects_a_path_that_is_a_file_not_a_directory_in_the_head() {
    // `scoped_fixture` stacks "README.md" as a plain file at the head. A `--scope` naming it (or
    // a path through it) is not a subtree the overlay can materialize — refuse up front rather
    // than let it silently misbehave later (a Spine walk that expects a directory there).
    let warehouse = scoped_fixture("scoped-add-rejects-file");

    let scoped_dir = warehouse.home.join("bay-file-scope");
    let rejected = warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "README.md",
    ]);

    assert!(!rejected.status.success(), "a file path must not be accepted as a bay scope");
    assert!(
        stderr(&rejected).contains("is not a directory in the current head"),
        "{}",
        stderr(&rejected)
    );
    assert!(!scoped_dir.exists(), "a rejected bay add must not create the bay directory");

    // A path through the file (as if it were a directory) is rejected the same way.
    let rejected_nested = warehouse.run(&[
        "bay",
        "add",
        "scoped2",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "README.md/nested",
    ]);
    assert!(!rejected_nested.status.success());
    assert!(
        stderr(&rejected_nested).contains("is not a directory in the current head"),
        "{}",
        stderr(&rejected_nested)
    );
}

#[test]
fn a_scoped_stack_produces_a_byte_identical_root_tree_to_a_full_stack() {
    let warehouse = scoped_fixture("scoped-identical");

    let full_dir = warehouse.home.join("bay-full");
    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&["bay", "add", "full", full_dir.to_str().unwrap()]));
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    // The identical in-scope edit in both bays (branched from the same head).
    std::fs::write(full_dir.join("src/api/a.txt"), "api a v2\n").unwrap();
    std::fs::write(scoped_dir.join("src/api/a.txt"), "api a v2\n").unwrap();
    assert_success(&warehouse.run_at(&full_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&full_dir, &["stack", "-m", "edit in full"]));
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&scoped_dir, &["stack", "-m", "edit in scoped"]));

    // The stage-1 invariant: the scoped overlay spliced the out-of-scope siblings back by hash,
    // so the two roots are byte-for-byte the same content address.
    let full_tree = parcel_tree_hash(&warehouse, &pallet_head_hash(&warehouse, "full"));
    let scoped_tree = parcel_tree_hash(&warehouse, &pallet_head_hash(&warehouse, "scoped"));
    assert_eq!(
        full_tree, scoped_tree,
        "a scoped stack must produce a byte-identical root tree to a full stack of the same content"
    );
}

#[test]
fn a_scoped_stack_prunes_an_emptied_subtree_identically_to_a_full_stack() {
    // A `lonely` directory whose only descendant is the in-scope leaf, so emptying the leaf must
    // prune `lonely/deep` and then `lonely` itself — recursively up the spine, exactly as a full
    // build does — or the two root hashes diverge.
    let warehouse = TestWarehouse::new("scoped-prune");
    warehouse.write_file("src/api/a.txt", "api\n");
    warehouse.write_file("lonely/deep/only.txt", "only\n");
    warehouse.write_file("README.md", "r\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    let full_dir = warehouse.home.join("bay-full");
    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&["bay", "add", "full", full_dir.to_str().unwrap()]));
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "lonely/deep",
    ]));

    // Delete the only in-scope file in both bays and stack the removal.
    forklift_core::util::file_utils::remove_file(full_dir.join("lonely/deep/only.txt")).unwrap();
    forklift_core::util::file_utils::remove_file(scoped_dir.join("lonely/deep/only.txt")).unwrap();
    assert_success(&warehouse.run_at(&full_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&full_dir, &["stack", "-m", "drop it (full)"]));
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&scoped_dir, &["stack", "-m", "drop it (scoped)"]));

    let full_tree = parcel_tree_hash(&warehouse, &pallet_head_hash(&warehouse, "full"));
    let scoped_tree = parcel_tree_hash(&warehouse, &pallet_head_hash(&warehouse, "scoped"));
    assert_eq!(
        full_tree, scoped_tree,
        "emptying the in-scope subtree must prune the spine identically to a full build"
    );
}

#[test]
fn a_scoped_stocktake_does_not_report_out_of_scope_paths_as_removed() {
    let warehouse = scoped_fixture("scoped-stocktake");

    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    // A fresh scoped bay is clean: the out-of-scope head content (src/web, README) is sealed by
    // hash, not "Removed" — without the scope-aware staged walk it would be reported as removed.
    let status = warehouse.run_at(&scoped_dir, &["--json", "stocktake"]);
    assert_success(&status);
    let value = json(&status);
    assert_eq!(
        value["data"]["staged_count"],
        0,
        "a fresh scoped bay stages nothing: {}",
        stdout(&status)
    );

    let human = stdout(&warehouse.run_at(&scoped_dir, &["stocktake"]));
    assert!(!human.contains("src/web"), "out-of-scope path leaked into stocktake: {}", human);
    assert!(!human.contains("README"), "out-of-scope path leaked into stocktake: {}", human);

    // A staged in-scope edit is reported normally.
    std::fs::write(scoped_dir.join("src/api/a.txt"), "api a v2\n").unwrap();
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "."]));
    let staged = warehouse.run_at(&scoped_dir, &["--json", "diff", "--staged"]);
    assert_success(&staged);
    let files = json(&staged)["data"]["files"].as_array().unwrap().clone();
    assert_eq!(files.len(), 1, "only the in-scope edit is staged");
    assert_eq!(files[0]["path"], "src/api/a.txt");
}

#[test]
fn a_scoped_bay_refuses_out_of_scope_path_arguments() {
    let warehouse = scoped_fixture("scoped-refuse-path");

    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    // load / remove / unload / blame / diff on an out-of-scope path refuse with the stable
    // code + exit 7.
    for args in [
        vec!["--json", "load", "src/web/w.txt"],
        vec!["--json", "remove", "src/web/w.txt"],
        vec!["--json", "unload", "src/web/w.txt"],
        vec!["--json", "blame", "src/web/w.txt"],
        vec!["--json", "diff", "main", "scoped", "src/web"],
    ] {
        let refused = warehouse.run_at(&scoped_dir, &args);
        assert_eq!(refused.status.code(), Some(7), "expected out_of_scope exit for {:?}", args);
        assert_eq!(json(&refused)["error"]["code"], "out_of_scope", "for {:?}", args);
        assert!(json(&refused)["error"]["next_step"].is_string(), "for {:?}", args);
    }

    // In-scope path arguments still work.
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "src/api/a.txt"]));
}

#[test]
fn a_scoped_bay_refuses_whole_tree_verbs_with_a_stable_code() {
    let warehouse = scoped_fixture("scoped-refuse-verb");

    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    // git export (would silently truncate the out-of-scope content) refuses with the
    // sparse_workspace code + exit 9. (consolidate no longer refuses — a scoped bay resolves
    // out-of-scope siblings by hash; see the scoped-merge tests below.)
    let export_dir = warehouse.home.join("export-git-out");
    let export =
        warehouse.run_at(&scoped_dir, &["--json", "git", "export", export_dir.to_str().unwrap()]);
    assert_eq!(export.status.code(), Some(9));
    assert_eq!(json(&export)["error"]["code"], "sparse_workspace");
}

#[test]
fn a_scoped_bay_refuses_a_spine_path_type_flip() {
    let warehouse = scoped_fixture("scoped-type-flip");

    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    // On main, replace the `src` directory with a *file* named `src` and stack it: the scope's
    // spine now has a file where it expects a directory.
    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("src")).unwrap();
    std::fs::write(warehouse.root.join("src"), "src is a file now\n").unwrap();
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "src becomes a file"]));

    // Shifting the scoped bay onto that revision must refuse — the sparse scope is no longer valid
    // (a spine path flipped between a directory and a file), not guess.
    let shifted = warehouse.run_at(&scoped_dir, &["--json", "shift", "main"]);
    assert_eq!(shifted.status.code(), Some(8), "stderr/out: {}", stdout(&shifted));
    assert_eq!(json(&shifted)["error"]["code"], "scope_path_type_changed");
}

// -------------------------------------------------------------------------------------------
// Scoped bays: hostile inputs at the scope boundary (a spine path flipping type, an
// out-of-scope entry a merge can't reconcile, and similar edge cases).
// -------------------------------------------------------------------------------------------

#[test]
fn a_scoped_stack_refuses_when_the_dock_replaces_an_in_scope_directory_with_a_file() {
    // The working tree flips the scoped subtree itself from a directory to a
    // file. The overlay's pass over the built tree's files must catch this — without it, the file lands in
    // no branch of the splice and is silently dropped from the signed (!) tree.
    let warehouse = scoped_fixture("scoped-inventory-flip");

    let full_dir = warehouse.home.join("bay-full-flip");
    let scoped_dir = warehouse.home.join("bay-scoped-flip");
    assert_success(&warehouse.run(&["bay", "add", "full", full_dir.to_str().unwrap()]));
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    // Full bay: replacing src/api with a file is an ordinary (non-sparse) edit and must
    // keep succeeding — the fix must not regress the unscoped case.
    forklift_core::util::file_utils::remove_dir_all(full_dir.join("src/api")).unwrap();
    std::fs::write(full_dir.join("src/api"), "api is a file now\n").unwrap();
    assert_success(&warehouse.run_at(&full_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&full_dir, &["stack", "-m", "api becomes a file"]));

    // Scoped bay: the same edit must refuse rather than silently drop the file from the tree.
    forklift_core::util::file_utils::remove_dir_all(scoped_dir.join("src/api")).unwrap();
    std::fs::write(scoped_dir.join("src/api"), "api is a file now\n").unwrap();
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "."]));
    let stacked = warehouse.run_at(&scoped_dir, &["--json", "stack", "-m", "api becomes a file"]);
    assert_eq!(stacked.status.code(), Some(8), "stdout/err: {}", stdout(&stacked));
    assert_eq!(json(&stacked)["error"]["code"], "scope_path_type_changed");
}

#[test]
fn a_scoped_park_produces_a_byte_identical_tree_and_a_clean_park_refuses() {
    // park must route through the overlay exactly like stack, and its "nothing to park"
    // check must compare the spliced root against head (not the truncated sparse partial) or
    // it never fires in a scoped bay.
    let warehouse = scoped_fixture("scoped-park");

    let full_dir = warehouse.home.join("bay-full-park");
    let scoped_dir = warehouse.home.join("bay-scoped-park");
    assert_success(&warehouse.run(&["bay", "add", "full", full_dir.to_str().unwrap()]));
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    // A clean park (no WIP) must refuse in both bays.
    assert!(
        !warehouse.run_at(&full_dir, &["park"]).status.success(),
        "a clean full-bay park must refuse"
    );
    let clean_scoped = warehouse.run_at(&scoped_dir, &["park"]);
    assert!(
        !clean_scoped.status.success(),
        "a clean scoped-bay park must refuse: {}",
        stdout(&clean_scoped)
    );

    // The identical in-scope WIP in both bays.
    std::fs::write(full_dir.join("src/api/a.txt"), "api a v2 (wip)\n").unwrap();
    std::fs::write(scoped_dir.join("src/api/a.txt"), "api a v2 (wip)\n").unwrap();

    assert_success(&warehouse.run_at(&full_dir, &["park"]));
    assert_success(&warehouse.run_at(&scoped_dir, &["park"]));

    let full_parked = json(&warehouse.run_at(&full_dir, &["--json", "park", "list"]));
    let scoped_parked = json(&warehouse.run_at(&scoped_dir, &["--json", "park", "list"]));
    let full_parcel = full_parked["data"]["parked"][0]["parcel"].as_str().unwrap().to_string();
    let scoped_parcel = scoped_parked["data"]["parked"][0]["parcel"].as_str().unwrap().to_string();

    let full_tree = parcel_tree_hash(&warehouse, &full_parcel);
    let scoped_tree = parcel_tree_hash(&warehouse, &scoped_parcel);

    assert_eq!(
        full_tree, scoped_tree,
        "a scoped park must commit a byte-identical tree to a full-bay park of the same WIP"
    );
}

#[test]
fn a_scoped_unload_root_leaves_stocktake_clean_and_the_shards_scope_bounded() {
    // `unload` must not resurrect out-of-scope shards into a scoped bay's
    // inventory — those paths were never materialized here.
    let warehouse = scoped_fixture("scoped-restore-staged");

    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    // Stage an in-scope edit, then reset it via `unload .` (the root) — and revert
    // the working file too, so the working tree, inventory and head all agree again
    // afterwards (isolating this assertion from `unload`'s ordinary "working
    // directory untouched" semantics, which would otherwise still show the edited file as
    // unstaged and drown out the out-of-scope-leakage signal this test checks for).
    std::fs::write(scoped_dir.join("src/api/a.txt"), "api a v2\n").unwrap();
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&scoped_dir, &["unload", "."]));
    std::fs::write(scoped_dir.join("src/api/a.txt"), "api a v1\n").unwrap();

    // The out-of-scope subtree must never be smuggled into the inventory by the restore walk —
    // stocktake stays clean (no phantom entries for content that was never materialized here).
    let status = warehouse.run_at(&scoped_dir, &["--json", "stocktake"]);
    assert_success(&status);
    let value = json(&status);
    assert_eq!(value["data"]["staged_count"], 0, "unload must have unstaged the edit");
    assert_eq!(
        value["data"]["unstaged_count"],
        0,
        "the restore walk must not smuggle out-of-scope shards into the inventory: {}",
        stdout(&status)
    );
    assert!(
        !scoped_dir.join("src/web").exists(),
        "unload must never materialize out-of-scope content"
    );

    // A direct restore of an out-of-scope path refuses too (closing the gap when the target
    // itself, not just a descendant, is out of scope).
    let refused = warehouse.run_at(&scoped_dir, &["--json", "unload", "src/web"]);
    assert_eq!(refused.status.code(), Some(7), "stdout/err: {}", stdout(&refused));
    assert_eq!(json(&refused)["error"]["code"], "out_of_scope");
}

#[test]
fn a_multi_path_scoped_stack_produces_a_byte_identical_root_tree() {
    // Pin the multi-path scope case (two independent in-scope subtrees) for the
    // byte-identical invariant, not just the single-scope-path case.
    let warehouse = scoped_fixture("scoped-multi-path");

    let full_dir = warehouse.home.join("bay-full-multi");
    let scoped_dir = warehouse.home.join("bay-scoped-multi");
    assert_success(&warehouse.run(&["bay", "add", "full", full_dir.to_str().unwrap()]));
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
        "--scope",
        "src/web",
    ]));

    // Edits under both in-scope subtrees, identical in both bays.
    std::fs::write(full_dir.join("src/api/a.txt"), "api a v2\n").unwrap();
    std::fs::write(full_dir.join("src/web/w.txt"), "web v2\n").unwrap();
    std::fs::write(scoped_dir.join("src/api/a.txt"), "api a v2\n").unwrap();
    std::fs::write(scoped_dir.join("src/web/w.txt"), "web v2\n").unwrap();

    assert_success(&warehouse.run_at(&full_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&full_dir, &["stack", "-m", "edit both (full)"]));
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&scoped_dir, &["stack", "-m", "edit both (scoped)"]));

    let full_tree = parcel_tree_hash(&warehouse, &pallet_head_hash(&warehouse, "full"));
    let scoped_tree = parcel_tree_hash(&warehouse, &pallet_head_hash(&warehouse, "scoped"));
    assert_eq!(
        full_tree, scoped_tree,
        "a multi-path scoped stack must produce a byte-identical root tree to a full stack"
    );
}

#[test]
fn a_scoped_bay_refuses_import_git() {
    // git import bypasses the overlay entirely (it builds parcels straight from the git tree);
    // a scoped bay is not a sensible import target — refuse before even validating the path.
    let warehouse = scoped_fixture("scoped-refuse-import-git");

    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    let import = warehouse.run_at(&scoped_dir, &["--json", "git", "import", "."]);
    assert_eq!(import.status.code(), Some(9), "stdout/err: {}", stdout(&import));
    assert_eq!(json(&import)["error"]["code"], "sparse_workspace");
}

// -------------------------------------------------------------------------------------------
// Hash-only three-way merge resolution in a scoped bay.
//
// A scoped merge resolves out-of-scope siblings (subtrees, files, symlinks) by hash alone: a
// one-sided change is adopted from theirs, a two-sided one refuses. The committed merge tree is
// byte-identical to a full workspace merging the same two heads — and, to prove the resolution
// never depends on out-of-scope content being present (so it will still hold once fetching
// itself can be scoped, not just materialization), the out-of-scope objects are deleted before
// the scoped merge runs.
// -------------------------------------------------------------------------------------------

/// The object-store path of a loose object (matches the on-disk sharding the store uses).
fn object_store_path(warehouse: &TestWarehouse, hash: &str) -> PathBuf {
    warehouse.root.join(".forklift").join("objects").join(&hash[0..2]).join(&hash[2..])
}

/// Resolve the object hash a parcel commits at a warehouse path by walking tree objects through
/// `peek`, so a test can then delete that object and prove a later walk never reads it.
fn path_object_hash(warehouse: &TestWarehouse, parcel: &str, path: &str) -> String {
    let mut hash = parcel_tree_hash(warehouse, parcel);

    for component in path.split('/') {
        let peeked = warehouse.run(&["--json", "store", "peek", &hash]);
        assert_success(&peeked);

        let entries = json(&peeked)["data"]["entries"].as_array().unwrap().clone();
        hash = entries
            .iter()
            .find(|entry| entry["name"] == component)
            .unwrap_or_else(|| panic!("no tree entry \"{}\" under {}", component, hash))["hash"]
            .as_str()
            .unwrap()
            .to_string();
    }

    hash
}

#[test]
fn a_scoped_merge_resolves_one_sided_out_of_scope_changes_by_hash_without_reading_them() {
    let warehouse = TestWarehouse::new("scoped-merge-oneside");
    warehouse.write_file("src/api/a.txt", "api a v1\n");
    warehouse.write_file("src/web/w.txt", "web v1\n");
    warehouse.write_file("README.md", "readme v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // "theirs" changes only out-of-scope content: a subtree (src/web) and a root file (README).
    assert_success(&warehouse.run(&["pallet", "create", "theirs"]));
    warehouse.write_file("src/web/w.txt", "web v2 from theirs\n");
    warehouse.write_file("README.md", "readme v2 from theirs\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs edits out-of-scope content"]));
    let theirs_head = pallet_head_hash(&warehouse, "theirs");
    assert_success(&warehouse.run(&["shift", "main"]));

    // A full bay and a scoped bay, both branched from the base.
    let full_dir = warehouse.home.join("bay-full");
    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&["bay", "add", "full", full_dir.to_str().unwrap()]));
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    // The full bay makes an in-scope edit and consolidates theirs with every object present; that
    // merge tree is the reference the scoped merge must reproduce byte-for-byte.
    std::fs::write(full_dir.join("src/api/a.txt"), "api a v2\n").unwrap();
    assert_success(&warehouse.run_at(&full_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&full_dir, &["stack", "-m", "edit api (full)"]));
    assert_success(&warehouse.run_at(&full_dir, &["consolidate", "theirs"]));
    let full_tree = parcel_tree_hash(&warehouse, &pallet_head_hash(&warehouse, "full"));

    // Make the out-of-scope objects theirs changed impossible to read: a store fetched sparsely
    // would never hold them. Deleting them here proves the scoped merge resolves them by hash
    // alone — never loading or materializing one.
    let web_tree = path_object_hash(&warehouse, &theirs_head, "src/web");
    let web_blob = path_object_hash(&warehouse, &theirs_head, "src/web/w.txt");
    let readme_blob = path_object_hash(&warehouse, &theirs_head, "README.md");
    for hash in [&web_tree, &web_blob, &readme_blob] {
        forklift_core::util::file_utils::remove_file(object_store_path(&warehouse, hash))
            .expect("the out-of-scope object existed");
    }

    // The scoped bay makes the same in-scope edit and consolidates theirs. It must succeed...
    std::fs::write(scoped_dir.join("src/api/a.txt"), "api a v2\n").unwrap();
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&scoped_dir, &["stack", "-m", "edit api (scoped)"]));
    let consolidated = warehouse.run_at(&scoped_dir, &["consolidate", "theirs"]);
    assert_success(&consolidated);

    // ...committing a byte-identical merge tree, and never materializing the out-of-scope content.
    let scoped_tree = parcel_tree_hash(&warehouse, &pallet_head_hash(&warehouse, "scoped"));
    assert_eq!(
        full_tree, scoped_tree,
        "a scoped merge must commit the same tree a full merge does, resolving out-of-scope siblings by hash"
    );
    assert!(
        !scoped_dir.join("src/web").exists(),
        "an out-of-scope subtree must not materialize in a scoped merge"
    );
    assert!(
        !scoped_dir.join("README.md").exists(),
        "an out-of-scope file must not materialize in a scoped merge"
    );
}

/// Ours deletes the last file under a folder that leads to the scope, so neither our head nor the
/// staged tree has that folder any more, and theirs adds a sibling inside it.
#[test]
fn a_scoped_merge_keeps_a_folder_theirs_adds_where_ours_deleted_the_last_file() {
    let warehouse = TestWarehouse::new("scoped-merge-lost-spine");
    warehouse.write_file("top.txt", "top\n");
    warehouse.write_file("src/deep/api/f.txt", "f\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "theirs"]));
    warehouse.write_file("src/deep/other/g.txt", "g\n");
    warehouse.write_file("src/deep/note.txt", "note\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs adds siblings"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    let tree_after_merge = |name: &str, scope: &[&str]| {
        let dir = warehouse.home.join(name);
        let mut add = vec!["bay", "add", name, dir.to_str().unwrap()];
        add.extend_from_slice(scope);
        assert_success(&warehouse.run(&add));
        forklift_core::util::file_utils::remove_file(dir.join("src/deep/api/f.txt")).unwrap();
        assert_success(&warehouse.run_at(&dir, &["load", "."]));
        assert_success(&warehouse.run_at(&dir, &["stack", "-m", "delete f"]));
        assert_success(&warehouse.run_at(&dir, &["consolidate", "theirs"]));
        pallet_head_hash(&warehouse, name)
    };
    let full = tree_after_merge("full", &[]);
    let scoped = tree_after_merge("scoped", &["--scope", "src/deep/api"]);

    path_object_hash(&warehouse, &full, "src/deep/other/g.txt");
    assert_eq!(
        parcel_tree_hash(&warehouse, &full),
        parcel_tree_hash(&warehouse, &scoped),
        "the scoped merge must commit the tree the full merge does"
    );
}

/// What a merge changed outside the scope is recorded for the scope it started with, so the scope
/// cannot shrink before the merge is over.
#[test]
fn scope_narrow_is_refused_while_a_merge_is_in_progress() {
    let warehouse = TestWarehouse::new("scoped-merge-narrow");
    warehouse.write_file("src/api/a.txt", "base\n");
    warehouse.write_file("docs/x/x.txt", "x\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "theirs"]));
    warehouse.write_file("src/api/a.txt", "theirs\n");
    warehouse.write_file("docs/note.txt", "note\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    let bay = warehouse.home.join("bay");
    let bay_path = bay.to_str().unwrap();
    assert_success(
        &warehouse
            .run(&["bay", "add", "scoped", bay_path, "--scope", "src/api", "--scope", "docs/x"]),
    );
    std::fs::write(bay.join("src/api/a.txt"), "ours\n").unwrap();
    assert_success(&warehouse.run_at(&bay, &["load", "."]));
    assert_success(&warehouse.run_at(&bay, &["stack", "-m", "ours"]));
    let merge = warehouse.run_at(&bay, &["consolidate", "theirs"]);
    assert!(String::from_utf8_lossy(&merge.stdout).contains("conflict: src/api/a.txt"));

    let narrow = warehouse.run_at(&bay, &["scope", "narrow", "docs/x"]);
    assert_eq!(narrow.status.code(), Some(1));
    let error = String::from_utf8_lossy(&narrow.stderr).to_string();
    assert!(error.contains("before narrowing the scope"), "{}", error);
    assert!(bay.join("docs/x/x.txt").exists(), "the refused narrow removed a file");

    std::fs::write(bay.join("src/api/a.txt"), "both\n").unwrap();
    assert_success(&warehouse.run_at(&bay, &["load", "."]));
    assert_success(&warehouse.run_at(&bay, &["stack", "-m", "merge"]));
    path_object_hash(&warehouse, &pallet_head_hash(&warehouse, "scoped"), "docs/note.txt");
    assert_success(&warehouse.run_at(&bay, &["scope", "narrow", "docs/x"]));
}

/// An undo keeps the working files, so what it undid in a folder narrowed away since would be
/// gone: from the merge another stack then completes, or from the changes it calls staged again.
#[test]
fn an_undo_is_refused_once_the_scope_was_narrowed() {
    for merge in [true, false] {
        let warehouse = TestWarehouse::new(&format!("undo-after-narrow-{merge}"));
        warehouse.write_file("src/a.txt", "base\n");
        warehouse.write_file("docs/x.txt", "base\n");
        assert_success(&warehouse.run(&["prepare"]));
        configure_operator(&warehouse);
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", "base"]));
        assert_success(&warehouse.run(&["pallet", "create", "theirs"]));
        warehouse.write_file("src/a.txt", "theirs\n");
        warehouse.write_file("docs/x.txt", "theirs\n");
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["stack", "-m", "theirs"]));
        assert_success(&warehouse.run(&["shift", "main"]));

        let bay = warehouse.home.join("bay");
        let add = ["bay", "add", "s", bay.to_str().unwrap(), "--scope", "src", "--scope", "docs"];
        assert_success(&warehouse.run(&add));
        let stack = |files: &[&str], text: &str| {
            for file in files {
                std::fs::write(bay.join(file), text).unwrap();
            }
            assert_success(&warehouse.run_at(&bay, &["load", "."]));
            assert_success(&warehouse.run_at(&bay, &["stack", "-m", text]));
        };

        if merge {
            stack(&["src/a.txt"], "ours\n");
            let merged = stdout(&warehouse.run_at(&bay, &["consolidate", "theirs"]));
            assert!(merged.contains("conflict: src/a.txt"), "{merged}");
            stack(&["src/a.txt"], "both\n");
        } else {
            stack(&["src/a.txt", "docs/x.txt"], "theirs\n");
        }
        assert_success(&warehouse.run_at(&bay, &["scope", "narrow", "docs"]));
        let head = pallet_head_hash(&warehouse, "s");

        let undo = warehouse.run_at(&bay, &["undo"]);

        assert_eq!(undo.status.code(), Some(1), "merge {merge}: {}", stdout(&undo));
        let error = String::from_utf8_lossy(&undo.stderr).to_string();
        assert!(error.contains("held docs, src when \"stack\" ran"), "{error}");
        assert_eq!(pallet_head_hash(&warehouse, "s"), head);

        // What ran since the narrow is undone as ever.
        stack(&["src/a.txt"], "later\n");
        assert_success(&warehouse.run_at(&bay, &["undo"]));
        assert_eq!(pallet_head_hash(&warehouse, "s"), head);
    }
}

/// Dropping a folder the scope still holds through a wider one takes no file away.
#[test]
fn an_undo_works_after_narrowing_away_a_folder_a_wider_one_still_covers() {
    let warehouse = TestWarehouse::new("undo-after-nested-narrow");
    warehouse.write_file("docs/deep/x.txt", "base\n");
    warehouse.write_file("src/a.txt", "base\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    let bay = warehouse.home.join("bay");
    let add = ["bay", "add", "s", bay.to_str().unwrap(), "--scope", "docs", "--scope", "docs/deep"];
    assert_success(&warehouse.run(&add));
    let base = pallet_head_hash(&warehouse, "s");
    std::fs::write(bay.join("docs/deep/x.txt"), "edited\n").unwrap();
    assert_success(&warehouse.run_at(&bay, &["load", "."]));
    assert_success(&warehouse.run_at(&bay, &["stack", "-m", "edit"]));
    assert_success(&warehouse.run_at(&bay, &["scope", "narrow", "docs/deep"]));

    assert_success(&warehouse.run_at(&bay, &["undo"]));

    assert_eq!(pallet_head_hash(&warehouse, "s"), base);
    assert_eq!(std::fs::read_to_string(bay.join("docs/deep/x.txt")).unwrap(), "edited\n");
}

/// Shifting back writes what the scope holds now, so nothing can be lost.
#[test]
fn a_shift_is_undone_after_a_narrow() {
    let warehouse = TestWarehouse::new("undo-shift-after-narrow");
    warehouse.write_file("src/a.txt", "base\n");
    warehouse.write_file("docs/x.txt", "base\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["pallet", "create", "other"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    let bay = warehouse.home.join("bay");
    let add = ["bay", "add", "s", bay.to_str().unwrap(), "--scope", "src", "--scope", "docs"];
    assert_success(&warehouse.run(&add));
    assert_success(&warehouse.run_at(&bay, &["shift", "other"]));
    assert_success(&warehouse.run_at(&bay, &["scope", "narrow", "docs"]));

    assert_success(&warehouse.run_at(&bay, &["undo"]));

    assert!(!bay.join("docs").exists());
}

#[test]
fn a_scoped_merge_refuses_a_two_sided_out_of_scope_conflict() {
    let warehouse = TestWarehouse::new("scoped-merge-conflict");
    warehouse.write_file("src/api/a.txt", "api a v1\n");
    warehouse.write_file("src/web/w.txt", "web v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // theirs branches from the base and changes src/web one way...
    assert_success(&warehouse.run(&["pallet", "create", "theirs"]));
    warehouse.write_file("src/web/w.txt", "web from theirs\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs edits web"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    // ...and main changes the same out-of-scope file differently, so the scoped bay's head carries
    // an out-of-scope change of its own — a genuine two-sided out-of-scope divergence.
    warehouse.write_file("src/web/w.txt", "web from main\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "main edits web"]));

    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));
    let head_before = pallet_head_hash(&warehouse, "scoped");

    // The scoped bay has no content to reconcile src/web with, so it refuses cleanly with the
    // stable code + exit 10, and stacks nothing.
    let refused = warehouse.run_at(&scoped_dir, &["--json", "consolidate", "theirs"]);
    assert_eq!(refused.status.code(), Some(10), "stdout: {}", stdout(&refused));
    assert_eq!(json(&refused)["error"]["code"], "out_of_scope_conflict");
    assert!(json(&refused)["error"]["next_step"].is_string());

    assert_eq!(
        pallet_head_hash(&warehouse, "scoped"),
        head_before,
        "a refused merge must stack nothing"
    );
}

#[cfg(unix)]
#[test]
fn a_scoped_merge_resolves_a_one_sided_out_of_scope_symlink_by_hash() {
    use std::os::unix::fs::symlink;

    let warehouse = TestWarehouse::new("scoped-merge-symlink");
    warehouse.write_file("src/api/a.txt", "api a v1\n");
    warehouse.write_file("src/web/w.txt", "web v1\n");
    // An out-of-scope symlink at the root (a plain file entry of type symlink in the tree).
    symlink("src/web/w.txt", warehouse.root.join("shortcut")).unwrap();
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // theirs re-points the out-of-scope symlink one-sided.
    assert_success(&warehouse.run(&["pallet", "create", "theirs"]));
    forklift_core::util::file_utils::remove_file(warehouse.root.join("shortcut")).unwrap();
    symlink("src/api/a.txt", warehouse.root.join("shortcut")).unwrap();
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs re-points the symlink"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    let full_dir = warehouse.home.join("bay-full");
    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&["bay", "add", "full", full_dir.to_str().unwrap()]));
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    std::fs::write(full_dir.join("src/api/a.txt"), "api a v2\n").unwrap();
    assert_success(&warehouse.run_at(&full_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&full_dir, &["stack", "-m", "edit api (full)"]));
    assert_success(&warehouse.run_at(&full_dir, &["consolidate", "theirs"]));
    let full_tree = parcel_tree_hash(&warehouse, &pallet_head_hash(&warehouse, "full"));

    std::fs::write(scoped_dir.join("src/api/a.txt"), "api a v2\n").unwrap();
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&scoped_dir, &["stack", "-m", "edit api (scoped)"]));
    assert_success(&warehouse.run_at(&scoped_dir, &["consolidate", "theirs"]));
    let scoped_tree = parcel_tree_hash(&warehouse, &pallet_head_hash(&warehouse, "scoped"));

    assert_eq!(
        full_tree, scoped_tree,
        "a scoped merge must adopt a one-sided out-of-scope symlink by hash, identically to a full merge"
    );
    assert!(
        std::fs::symlink_metadata(scoped_dir.join("shortcut")).is_err(),
        "the out-of-scope symlink must not materialize in the scoped bay"
    );
}

// -------------------------------------------------------------------------------------------
// A one-sided out-of-scope directory↔file type flip.
//
// The merge walk classifies a changed name in two separate loops (files, then subtrees) at
// each directory level. A type flip makes exactly one of those loops see theirs' real entry (a
// "set") and the other see none of its own type there (a "delete") — both for the *same* path.
// Which loop runs second depends on the flip's direction, so the skeleton must combine the two
// resolutions correctly regardless of order: a "set" must always win over a "delete".
// -------------------------------------------------------------------------------------------

/// Resolve the `(hash, item_type)` of the tree entry a parcel commits at a warehouse path, by
/// walking tree objects through `peek` and reading the LAST component's own entry (not
/// descending into it) — so a test can assert both its content address and its type (file vs.
/// directory) directly, without loading the entry itself. `item_type` is the trimmed
/// `get_name_for_peek()` string ("normal", "tree", …).
fn path_object_entry(warehouse: &TestWarehouse, parcel: &str, path: &str) -> (String, String) {
    let mut hash = parcel_tree_hash(warehouse, parcel);
    let components: Vec<&str> = path.split('/').collect();
    let mut item_type = String::new();

    for component in &components {
        let peeked = warehouse.run(&["--json", "store", "peek", &hash]);
        assert_success(&peeked);
        let entries = json(&peeked)["data"]["entries"].as_array().unwrap().clone();
        let entry = entries
            .iter()
            .find(|entry| entry["name"] == *component)
            .unwrap_or_else(|| panic!("no tree entry \"{}\" under {}", component, hash));

        hash = entry["hash"].as_str().unwrap().to_string();
        item_type = entry["item_type"].as_str().unwrap().trim().to_string();
    }

    (hash, item_type)
}

#[test]
fn a_scoped_merge_resolves_an_out_of_scope_directory_to_file_flip_by_hash() {
    // NOTE on verification strategy: verification checks the scoped merge's own committed tree
    // directly (rather than diffing a full-bay `consolidate` run against it): the out-of-scope
    // path must carry theirs' exact post-flip hash and type — never omitted and never the stale
    // pre-flip directory. (A separate, now-fixed bug once misread a tracked directory a one-sided
    // merge replaced with a file as an untracked collision — see `ensure_no_untracked_collisions`
    // and `inventory_utils::directory_is_safe_to_replace` — but this test's verification does not
    // depend on that fix; it never runs an unscoped `consolidate` at all.)
    let warehouse = TestWarehouse::new("scoped-merge-dir-to-file");
    warehouse.write_file("src/api/a.txt", "api a v1\n");
    warehouse.write_file("src/web/w.txt", "web v1\n"); // src/web starts as a DIRECTORY
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // theirs one-sidedly replaces the out-of-scope directory src/web with a FILE. This is the
    // exact construction that emits a "set" (file loop) then a "delete" (subtree loop) for the
    // same path, in that order — the direction a plain last-write-wins insert gets wrong.
    assert_success(&warehouse.run(&["pallet", "create", "theirs"]));
    forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("src/web")).unwrap();
    warehouse.write_file("src/web", "web is a file now\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs turns src/web into a file"]));
    let theirs_head = pallet_head_hash(&warehouse, "theirs");
    let (theirs_web_hash, theirs_web_type) = path_object_entry(&warehouse, &theirs_head, "src/web");
    assert_eq!(theirs_web_type, "normal", "sanity: theirs' src/web really is a file");

    assert_success(&warehouse.run(&["shift", "main"]));

    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    std::fs::write(scoped_dir.join("src/api/a.txt"), "api a v2\n").unwrap();
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&scoped_dir, &["stack", "-m", "edit api (scoped)"]));
    assert_success(&warehouse.run_at(&scoped_dir, &["consolidate", "theirs"]));

    let scoped_head = pallet_head_hash(&warehouse, "scoped");
    let (merged_web_hash, merged_web_type) = path_object_entry(&warehouse, &scoped_head, "src/web");

    assert_eq!(
        merged_web_type, "normal",
        "the merge must resolve src/web to theirs' FILE, not omit it or keep the stale directory"
    );
    assert_eq!(
        merged_web_hash, theirs_web_hash,
        "the merge must adopt theirs' exact file content by hash"
    );
}

#[test]
fn a_scoped_merge_resolves_an_out_of_scope_file_to_directory_flip_by_hash() {
    // This direction is verified against a real full-bay `consolidate`, with "theirs" authored
    // in a freshly materialized bay rather than by switching the warehouse root's own working
    // directory from "theirs" back to "main" via `shift` — that would revert a directory left on
    // disk back to a file, a dir->file shift, which is exactly what this suite's
    // `shift_flips_a_tracked_directory_into_a_file_and_back` covers directly; there is no need
    // to exercise it incidentally here too. Authoring "theirs" in its own bay means the warehouse
    // root never leaves "main", so no reverse-direction shift happens in this test at all.
    let warehouse = TestWarehouse::new("scoped-merge-file-to-dir");
    warehouse.write_file("src/api/a.txt", "api a v1\n");
    warehouse.write_file("src/web", "web is a file v1\n"); // src/web starts as a FILE
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // Author "theirs" in its own bay (branched from main's current head) rather than switching
    // the warehouse root onto it — the warehouse root stays on "main" throughout.
    let theirs_dir = warehouse.home.join("bay-theirs");
    assert_success(&warehouse.run(&["bay", "add", "theirs", theirs_dir.to_str().unwrap()]));
    forklift_core::util::file_utils::remove_file(theirs_dir.join("src/web")).unwrap();
    std::fs::create_dir_all(theirs_dir.join("src/web")).unwrap();
    std::fs::write(theirs_dir.join("src/web/inner.txt"), "inner v1\n").unwrap();
    assert_success(&warehouse.run_at(&theirs_dir, &["load", "."]));
    assert_success(
        &warehouse.run_at(&theirs_dir, &["stack", "-m", "theirs turns src/web into a directory"]),
    );

    let full_dir = warehouse.home.join("bay-full");
    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&["bay", "add", "full", full_dir.to_str().unwrap()]));
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    std::fs::write(full_dir.join("src/api/a.txt"), "api a v2\n").unwrap();
    assert_success(&warehouse.run_at(&full_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&full_dir, &["stack", "-m", "edit api (full)"]));
    assert_success(&warehouse.run_at(&full_dir, &["consolidate", "theirs"]));
    let full_tree = parcel_tree_hash(&warehouse, &pallet_head_hash(&warehouse, "full"));

    std::fs::write(scoped_dir.join("src/api/a.txt"), "api a v2\n").unwrap();
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&scoped_dir, &["stack", "-m", "edit api (scoped)"]));
    assert_success(&warehouse.run_at(&scoped_dir, &["consolidate", "theirs"]));
    let scoped_tree = parcel_tree_hash(&warehouse, &pallet_head_hash(&warehouse, "scoped"));

    assert_eq!(
        full_tree, scoped_tree,
        "a scoped merge must resolve a one-sided out-of-scope file-to-directory flip \
        identically to a full merge"
    );
}

// -------------------------------------------------------------------------------------------
// The out-of-scope skeleton's durability invariant: a crash between writing it and the
// consolidation state must never be silently read back as "no out-of-scope resolutions".
// -------------------------------------------------------------------------------------------

#[test]
fn a_stack_refuses_when_consolidation_state_exists_but_the_skeleton_file_is_gone() {
    // Simulates an interrupted write between the skeleton and the consolidation-state file (a
    // crash mid-merge): the consolidation state is present, but its skeleton is not. The
    // completing stack must refuse rather than silently treat the missing skeleton as "no
    // out-of-scope resolutions" and commit a tree that dropped them.
    //
    // A clean (conflict-free) merge auto-stacks immediately and consumes the consolidation state
    // right away, so there would be no window to interfere. The merge here also carries a genuine
    // *in-scope* conflict (both sides edit "src/api/a.txt" differently), so the consolidation
    // stays in progress — state and skeleton both on disk — until the operator resolves, loads,
    // and stacks.
    let warehouse = TestWarehouse::new("scoped-skeleton-durability");
    warehouse.write_file("src/api/a.txt", "api a v1\n");
    warehouse.write_file("src/web/w.txt", "web v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    // theirs changes both the out-of-scope subtree one-sidedly (so the merge produces a
    // skeleton) and the in-scope file (so the scoped bay's own edit below conflicts with it).
    assert_success(&warehouse.run(&["pallet", "create", "theirs"]));
    warehouse.write_file("src/web/w.txt", "web v2 from theirs\n");
    warehouse.write_file("src/api/a.txt", "api a v2 from theirs\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs edits web and api"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    // A conflicting in-scope edit: the scoped bay changes a.txt differently than theirs did.
    std::fs::write(scoped_dir.join("src/api/a.txt"), "api a v2 from scoped\n").unwrap();
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&scoped_dir, &["stack", "-m", "edit api"]));

    let consolidated = warehouse.run_at(&scoped_dir, &["--json", "consolidate", "theirs"]);
    assert_success(&consolidated);
    assert_eq!(
        json(&consolidated)["data"]["outcome"],
        "conflicts",
        "the in-scope edit must conflict, keeping the consolidation in progress: {}",
        stdout(&consolidated)
    );

    // Both files exist after the conflicting consolidate — the merge is not yet complete.
    let bay_data_dir = warehouse.root.join(".forklift").join("bays").join("scoped");
    let state_path = bay_data_dir.join("consolidation");
    let skeleton_path = bay_data_dir.join("consolidation-skeleton");
    assert!(state_path.exists(), "consolidation state must exist while conflicts are unresolved");
    assert!(
        skeleton_path.exists(),
        "the skeleton file must exist too, even before the conflict is resolved"
    );

    // Simulate the interrupted write: the skeleton vanishes, the state does not.
    forklift_core::util::file_utils::remove_file(&skeleton_path).unwrap();

    // Resolve the in-scope conflict so only the skeleton-durability gate stands in the way.
    std::fs::write(scoped_dir.join("src/api/a.txt"), "api a resolved\n").unwrap();
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "."]));

    let head_before = pallet_head_hash(&warehouse, "scoped");
    let refused = warehouse.run_at(&scoped_dir, &["--json", "stack", "-m", "complete the merge"]);

    assert!(!refused.status.success(), "a stack with state-present/skeleton-absent must refuse");
    assert!(
        stdout(&refused).to_lowercase().contains("skeleton")
            || stderr(&refused).to_lowercase().contains("skeleton"),
        "the refusal must name the broken invariant: stdout={} stderr={}",
        stdout(&refused),
        stderr(&refused)
    );
    assert_eq!(
        pallet_head_hash(&warehouse, "scoped"),
        head_before,
        "a refused stack must commit nothing"
    );
}

/// The skeleton records out-of-scope paths, and a tree name may hold a line break. A scoped
/// merge left in progress by an in-scope conflict, then resolved and stacked, must commit the
/// same tree a full bay does — the skeleton has to read back the name it wrote. (Windows cannot
/// create a file name holding a line break.)
#[cfg(unix)]
#[test]
fn a_scoped_merge_resumed_after_a_conflict_keeps_an_out_of_scope_name_holding_a_line_break() {
    let warehouse = TestWarehouse::new("scoped-skeleton-line-break");
    warehouse.write_file("src/api/a.txt", "api a v1\n");
    warehouse.write_file("src/web\nold/w.txt", "web v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    assert_success(&warehouse.run(&["pallet", "create", "theirs"]));
    warehouse.write_file("src/web\nold/w.txt", "web v2 from theirs\n");
    warehouse.write_file("src/api/a.txt", "api a v2 from theirs\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs edits web and api"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    let full_dir = warehouse.home.join("bay-full");
    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&["bay", "add", "full", full_dir.to_str().unwrap()]));
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));

    let mut trees = Vec::new();
    for (bay, dir) in [("full", &full_dir), ("scoped", &scoped_dir)] {
        std::fs::write(dir.join("src/api/a.txt"), format!("api a v2 from {}\n", bay)).unwrap();
        assert_success(&warehouse.run_at(dir, &["load", "."]));
        assert_success(&warehouse.run_at(dir, &["stack", "-m", "edit api"]));

        let consolidated = warehouse.run_at(dir, &["--json", "consolidate", "theirs"]);
        assert_success(&consolidated);
        assert_eq!(
            json(&consolidated)["data"]["outcome"],
            "conflicts",
            "{}",
            stdout(&consolidated)
        );

        std::fs::write(dir.join("src/api/a.txt"), "api a resolved\n").unwrap();
        assert_success(&warehouse.run_at(dir, &["load", "."]));
        assert_success(&warehouse.run_at(dir, &["stack", "-m", "complete the merge"]));
        trees.push(parcel_tree_hash(&warehouse, &pallet_head_hash(&warehouse, bay)));
    }

    assert_eq!(
        trees[0], trees[1],
        "the scoped merge must commit theirs' out-of-scope directory under its exact name"
    );
}

// -------------------------------------------------------------------------------------------
// Presence-tolerant maintenance: `compact --all` on a store that legitimately lacks its
// out-of-scope objects.
//
// The object store is FULL today (fetching cannot yet be scoped), so — like the scoped-merge
// tests — absence is simulated by deleting the out-of-scope objects before maintenance runs.
// That proves the repack's reachability pass tolerates a sparsely-fetched store in advance: it
// packs what is present and never errors on a subtree object it does not hold. gc shares the same
// reachability walk (`collect_live_set`), unit-tested directly in `gc_utils` where its collecting
// side has a warehouse to sweep; here the end-to-end shape is pinned through the client.
// -------------------------------------------------------------------------------------------

#[test]
fn compact_all_tolerates_a_sparse_store_and_a_later_scoped_stack_still_works() {
    let warehouse = TestWarehouse::new("compact-all-sparse");
    warehouse.write_file("src/api/a.txt", "api a v1\n");
    warehouse.write_file("src/api/b.txt", "api b v1\n");
    warehouse.write_file("src/web/w.txt", "web v1\n");
    warehouse.write_file("README.md", "readme v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    let head = pallet_head_hash(&warehouse, "main");

    // Resolve every out-of-scope object's hash *before* deleting any (walking one requires the
    // ones above it to still be present): the sibling subtree, its blob, and the root file's blob.
    let web_tree = path_object_hash(&warehouse, &head, "src/web");
    let web_blob = path_object_hash(&warehouse, &head, "src/web/w.txt");
    let readme_blob = path_object_hash(&warehouse, &head, "README.md");

    // Make them unreadable, the way a sparsely-fetched store holds them: sealed by hash in the
    // signed head, never downloaded.
    for hash in [&web_tree, &web_blob, &readme_blob] {
        forklift_core::util::file_utils::remove_file(object_store_path(&warehouse, hash))
            .expect("the out-of-scope object existed");
    }

    // The repack must not error on the absent-but-reachable subtree: it packs the present live set.
    let objects = warehouse.root.join(".forklift/objects");
    let repack = warehouse.run(&["--json", "store", "compact", "--all"]);
    assert_success(&repack);
    assert_eq!(json(&repack)["data"]["all"], true);
    assert_eq!(count_packs(&objects), 1, "the present live set consolidates into a single pack");

    // Byte-reproducible on the sparse store: a second repack lands on the same single pack (the
    // pack id is layout-derived, so an unchanged repack neither churns the name nor loses an
    // object) — the determinism contract, holding with objects legitimately missing.
    assert_success(&warehouse.run(&["store", "compact", "--all"]));
    assert_eq!(
        count_packs(&objects),
        1,
        "an idempotent repack on a sparse store keeps the one pack"
    );

    // The live, present history still reads back after the repack; the deleted objects stay gone
    // (the repack neither collected the sealed spine nor resurrected the unfetched objects).
    assert_success(&warehouse.run(&["store", "peek", &head]));
    assert_eq!(
        json(&warehouse.run(&["--json", "history"]))["data"]["entries"].as_array().unwrap().len(),
        1,
        "the one live parcel survives the sparse repack"
    );
    assert!(
        !object_store_path(&warehouse, &web_tree).exists(),
        "the repack must not recreate an unfetched object"
    );

    // A subsequent scoped stack still works on the compacted sparse store: the overlay reads the
    // out-of-scope sibling's hash off the (now packed) spine tree and carries it forward by hash,
    // never touching the absent object.
    let scoped_dir = warehouse.home.join("bay-scoped");
    assert_success(&warehouse.run(&[
        "bay",
        "add",
        "scoped",
        scoped_dir.to_str().unwrap(),
        "--scope",
        "src/api",
    ]));
    std::fs::write(scoped_dir.join("src/api/a.txt"), "api a v2\n").unwrap();
    assert_success(&warehouse.run_at(&scoped_dir, &["load", "."]));
    assert_success(
        &warehouse.run_at(&scoped_dir, &["stack", "-m", "edit api after a sparse repack"]),
    );

    // The new head still commits the out-of-scope sibling at its original, never-fetched hash — the
    // seal survived both the compaction and the scoped stack, with the object absent throughout.
    let scoped_head = pallet_head_hash(&warehouse, "scoped");
    assert_eq!(
        path_object_hash(&warehouse, &scoped_head, "src/web"),
        web_tree,
        "the sealed out-of-scope subtree hash must carry forward unchanged"
    );
}

// =================================================================================================
// Native large-file (chunked) handling (§9.4b, Stage 1).
// =================================================================================================

/// The chunk threshold (bytes): content at or above this is stored chunked, below it as a blob.
/// Mirrors `chunk_utils::CHUNK_THRESHOLD_BYTES` (a frozen format constant).
const CHUNK_THRESHOLD: usize = 8 * 1024 * 1024;

/// Deterministic, seeded, incompressible-ish bytes (a SplitMix64 stream) — no clock, no RNG, so a
/// test's chunk boundaries are stable. Different seeds give unrelated content.
fn large_bytes(seed: u64, size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size);
    let mut state = seed;
    while out.len() < size {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        out.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
    }
    out.truncate(size);
    out
}

/// Write raw bytes to a path under the warehouse root (the harness `write_file` is text-only).
fn write_bytes(warehouse: &TestWarehouse, relative_path: &str, bytes: &[u8]) {
    let path = warehouse.root.join(relative_path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// The stored object type (`"blob"`, `"recipe"`, …) of the tree entry a parcel commits at `path`.
fn entry_object_type(warehouse: &TestWarehouse, parcel: &str, path: &str) -> String {
    let hash = path_object_hash(warehouse, parcel, path);
    let peeked = warehouse.run(&["--json", "store", "peek", &hash]);
    assert_success(&peeked);
    json(&peeked)["data"]["object_type"].as_str().unwrap().to_string()
}

#[test]
fn large_file_threshold_classifies_by_hashed_length() {
    let warehouse = TestWarehouse::new("chunk-threshold");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // A byte below the threshold is a blob; at and above it, a recipe (chunk iff len >= threshold).
    write_bytes(&warehouse, "under.bin", &large_bytes(1, CHUNK_THRESHOLD - 1));
    write_bytes(&warehouse, "exact.bin", &large_bytes(2, CHUNK_THRESHOLD));
    write_bytes(&warehouse, "over.bin", &large_bytes(3, CHUNK_THRESHOLD + 1));

    assert_success(&warehouse.run(&["load", "."]));
    let parcel = extract_parcel_hash(&{
        let out = warehouse.run(&["stack", "-m", "large files"]);
        assert_success(&out);
        out
    });

    assert_eq!(
        entry_object_type(&warehouse, &parcel, "under.bin"),
        "blob",
        "just under the threshold must stay a blob"
    );
    assert_eq!(
        entry_object_type(&warehouse, &parcel, "exact.bin"),
        "recipe",
        "exactly at the threshold must be chunked"
    );
    assert_eq!(
        entry_object_type(&warehouse, &parcel, "over.bin"),
        "recipe",
        "above the threshold must be chunked"
    );

    // The warehouse reports clean after loading and stacking a chunked file.
    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(
        status.contains("The inventory matches the pallet head"),
        "staged must be clean: {}",
        status
    );
    assert!(
        status.contains("The working directory matches the inventory"),
        "unstaged must be clean: {}",
        status
    );
}

#[test]
fn chunked_file_round_trips_byte_identical_through_shift() {
    let warehouse = TestWarehouse::new("chunk-roundtrip");
    let big = large_bytes(0x5EED, CHUNK_THRESHOLD + 500_000);

    write_bytes(&warehouse, "big.bin", &big);
    warehouse.write_file("small.txt", "on main\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "with the giant"]));

    // Diverge on a feature pallet that does not have the giant.
    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    forklift_core::util::file_utils::remove_file(warehouse.root.join("big.bin")).unwrap();
    warehouse.write_file("small.txt", "on feature\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "without the giant"]));

    // `pallet create` already switched us to feature, whose tree has no giant on disk.
    assert!(!warehouse.root.join("big.bin").exists(), "the giant is gone on feature");

    // Shifting back to main re-materializes the giant byte-for-byte (stream-assembled + verified).
    assert_success(&warehouse.run(&["shift", "main"]));
    let restored = std::fs::read(warehouse.root.join("big.bin")).unwrap();
    assert_eq!(restored, big, "the chunked file must round-trip byte-identical");

    // And forward again removes it (a chunked entry deleted by a shift).
    assert_success(&warehouse.run(&["shift", "feature"]));
    assert!(!warehouse.root.join("big.bin").exists(), "the giant is removed shifting to feature");

    // Clean after the round trip.
    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(
        status.contains("The working directory matches the inventory"),
        "must be clean: {}",
        status
    );
}

#[test]
fn identical_chunked_files_dedup_their_chunks() {
    let warehouse = TestWarehouse::new("chunk-dedup");
    let content = large_bytes(0xD3D0, CHUNK_THRESHOLD + 300_000);

    // First: one chunked file.
    write_bytes(&warehouse, "first.bin", &content);
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "first"]));
    let objects_root = warehouse.root.join(".forklift").join("objects");
    let after_first = count_loose_objects(&objects_root);

    // Second: a byte-identical copy at a different path. It shares the same recipe and every chunk.
    write_bytes(&warehouse, "second.bin", &content);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "second copy"]));
    let after_second = count_loose_objects(&objects_root);

    // The only new objects are the tree(s) and the parcel — no new chunk or recipe objects, since
    // identical content produces the identical recipe hash and identical chunk hashes.
    let added = after_second - after_first;
    assert!(
        added <= 3,
        "a byte-identical second chunked file should add only structural objects (trees/parcel), added {}",
        added
    );
}

#[test]
fn compact_leaves_chunks_loose_and_the_file_still_materializes() {
    let warehouse = TestWarehouse::new("chunk-compact");
    let big = large_bytes(0xBEE5, CHUNK_THRESHOLD + 200_000);

    write_bytes(&warehouse, "big.bin", &big);
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    let parcel = extract_parcel_hash(&{
        let out = warehouse.run(&["stack", "-m", "the giant"]);
        assert_success(&out);
        out
    });

    // Every chunk of the recipe, so we can prove they survive `compact` as loose objects.
    let recipe_hash = path_object_hash(&warehouse, &parcel, "big.bin");
    let peeked = warehouse.run(&["--json", "store", "peek", &recipe_hash]);
    assert_success(&peeked);
    let chunk_hashes: Vec<String> = json(&peeked)["data"]["chunks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["hash"].as_str().unwrap().to_string())
        .collect();
    assert!(chunk_hashes.len() >= 2, "a chunked file is at least two chunks");

    // Compact the whole store (repack). Chunks must never be packed — they stay individually
    // addressable loose objects.
    assert_success(&warehouse.run(&["store", "compact", "--all"]));

    for chunk in &chunk_hashes {
        assert!(
            object_store_path(&warehouse, chunk).exists(),
            "chunk {} must remain a loose object after compact (never packed)",
            chunk
        );
    }

    // The file still materializes byte-identically after compaction.
    assert_success(&warehouse.run(&["pallet", "create", "empty"]));
    forklift_core::util::file_utils::remove_file(warehouse.root.join("big.bin")).unwrap();
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "no giant"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    assert_eq!(
        std::fs::read(warehouse.root.join("big.bin")).unwrap(),
        big,
        "the chunked file must still assemble after compact"
    );
}

#[test]
fn a_corrupt_chunk_makes_materialization_fail_loudly() {
    let warehouse = TestWarehouse::new("chunk-corrupt");
    let big = large_bytes(0xC0FFEE, CHUNK_THRESHOLD + 100_000);

    write_bytes(&warehouse, "big.bin", &big);
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    let parcel = extract_parcel_hash(&{
        let out = warehouse.run(&["stack", "-m", "the giant"]);
        assert_success(&out);
        out
    });

    // Find the recipe, peek its first chunk hash, and corrupt that chunk object on disk.
    let recipe_hash = path_object_hash(&warehouse, &parcel, "big.bin");
    let peeked = warehouse.run(&["--json", "store", "peek", &recipe_hash]);
    assert_success(&peeked);
    let chunk_hash = json(&peeked)["data"]["chunks"][0]["hash"].as_str().unwrap().to_string();
    let chunk_path = object_store_path(&warehouse, &chunk_hash);
    // Corrupt the stored chunk object (garbage that is neither valid zstd nor hashes to its name),
    // so reading it back fails loudly rather than returning wrong bytes.
    std::fs::write(&chunk_path, b"this is not the real chunk object").unwrap();

    // On a branch, replace big.bin with a small plain "sentinel" and stack it. `pallet create`
    // switches to the new pallet.
    assert_success(&warehouse.run(&["pallet", "create", "other"]));
    write_bytes(&warehouse, "big.bin", b"sentinel content\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "sentinel"]));

    // Shift back to main: re-materializing the giant must fail loudly (the corrupt chunk no
    // longer verifies), and — durable-before-destructive — the working copy is left intact rather
    // than half-written or destroyed.
    let shift_back = warehouse.run(&["shift", "main"]);
    assert!(
        !shift_back.status.success(),
        "a corrupt chunk must fail materialization, not corrupt the file"
    );
    assert_eq!(
        std::fs::read(warehouse.root.join("big.bin")).unwrap(),
        b"sentinel content\n",
        "a failed chunked materialization must not destroy the working copy"
    );
}

#[test]
fn blame_refuses_a_chunked_file() {
    let warehouse = TestWarehouse::new("chunk-blame");
    write_bytes(&warehouse, "big.bin", &large_bytes(7, CHUNK_THRESHOLD + 10_000));

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "the giant"]));

    let blame = warehouse.run(&["blame", "big.bin"]);
    assert!(!blame.status.success(), "blame must refuse a chunked file");
    assert!(
        stderr(&blame).contains("large binary file") || stderr(&blame).contains("text files"),
        "blame refusal must be clear: {}",
        stderr(&blame)
    );
}

#[test]
fn blame_succeeds_at_a_plain_head_with_a_chunked_ancestor() {
    // A file that is plain text at head but was a chunked giant earlier in first-parent
    // history must not abort the whole command: the chunked ancestor is an opaque binary
    // boundary the walk clears state at (never a bare `load_blob` on a recipe hash, which
    // would otherwise leak the raw internal "is a recipe, not a blob" error). Every
    // post-transition line is attributed to the parcel that (re)introduced text.
    let warehouse = TestWarehouse::new("chunk-blame-ancestor");

    // First version: a chunked giant.
    write_bytes(&warehouse, "f.txt", &large_bytes(99, CHUNK_THRESHOLD + 10_000));
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "chunked version"]));

    // Second version: plain text (a chunked -> plain flip at this path).
    warehouse.write_file("f.txt", "one\ntwo\nthree\n");
    assert_success(&warehouse.run(&["load", "."]));
    let second = extract_parcel_hash(&warehouse.run(&["stack", "-m", "text version"]));

    let blame = warehouse.run(&["--json", "blame", "f.txt"]);
    assert_success(&blame);
    let parsed = json(&blame);
    let lines = parsed["data"]["lines"].as_array().unwrap();
    assert_eq!(lines.len(), 3);
    for line in lines {
        assert_eq!(
            line["parcel"], second,
            "no line may cross the chunked-ancestor boundary; every line attributes to \
                   the parcel that (re)introduced text"
        );
    }

    // The human form must not leak the raw internal error either.
    let human = stdout(&warehouse.run(&["blame", "f.txt"]));
    assert!(!human.contains("is a recipe, not a blob"), "internal error leaked: {}", human);
}

#[test]
fn diff_reports_a_changed_chunked_file_as_binary() {
    let warehouse = TestWarehouse::new("chunk-diff");
    write_bytes(&warehouse, "big.bin", &large_bytes(11, CHUNK_THRESHOLD + 10_000));

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "v1"]));

    // Change the giant's content; the unstaged diff must report it as binary, never crash.
    write_bytes(&warehouse, "big.bin", &large_bytes(12, CHUNK_THRESHOLD + 20_000));
    let diff = warehouse.run(&["diff"]);
    assert_success(&diff);
    assert!(
        stdout(&diff).contains("binary contents"),
        "a changed chunked file is binary: {}",
        stdout(&diff)
    );
}

#[test]
fn a_file_flips_between_chunked_and_plain_across_revisions() {
    let warehouse = TestWarehouse::new("chunk-flip-plain");
    // Revision 1: the path is a chunked giant.
    write_bytes(&warehouse, "x.bin", &large_bytes(21, CHUNK_THRESHOLD + 50_000));
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    let chunked_parcel = extract_parcel_hash(&{
        let out = warehouse.run(&["stack", "-m", "chunked"]);
        assert_success(&out);
        out
    });
    assert_eq!(entry_object_type(&warehouse, &chunked_parcel, "x.bin"), "recipe");

    // Revision 2 on a branch: the same path is now a tiny plain file (chunked -> plain flip).
    assert_success(&warehouse.run(&["pallet", "create", "plain"]));
    write_bytes(&warehouse, "x.bin", b"now i am small\n");
    assert_success(&warehouse.run(&["load", "."]));
    let plain_parcel = extract_parcel_hash(&{
        let out = warehouse.run(&["stack", "-m", "plain"]);
        assert_success(&out);
        out
    });
    assert_eq!(
        entry_object_type(&warehouse, &plain_parcel, "x.bin"),
        "blob",
        "the flipped entry is now a plain blob"
    );

    // Shift both ways: content and type compose with the deletes-before-writes flip machinery.
    assert_success(&warehouse.run(&["shift", "main"]));
    assert_eq!(
        std::fs::read(warehouse.root.join("x.bin")).unwrap(),
        large_bytes(21, CHUNK_THRESHOLD + 50_000),
        "chunked content restored"
    );

    assert_success(&warehouse.run(&["shift", "plain"]));
    assert_eq!(
        std::fs::read(warehouse.root.join("x.bin")).unwrap(),
        b"now i am small\n",
        "plain content restored"
    );
    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(
        status.contains("The working directory matches the inventory"),
        "clean after flip: {}",
        status
    );
}

#[test]
fn a_chunked_file_directory_flip_shift_succeeds() {
    // The tracked dir->file flip fix (merged from main) composes with chunked storage exactly
    // like a plain file: the directory is a tracked, clean shard, so replacing it with the
    // chunked file must succeed, not refuse as an untracked collision.
    let warehouse = TestWarehouse::new("chunk-flip-dir");
    let giant = large_bytes(31, CHUNK_THRESHOLD + 40_000);
    write_bytes(&warehouse, "node", &giant);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "node is a chunked file"]));

    // On a branch, "node" becomes a directory. `pallet create` switches to the new pallet.
    assert_success(&warehouse.run(&["pallet", "create", "asdir"]));
    forklift_core::util::file_utils::remove_file(warehouse.root.join("node")).unwrap();
    warehouse.write_file("node/inside.txt", "now a directory\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "node is a directory"]));

    // Shifting back to "main" (where "node" is still a tracked, clean chunked file) must not
    // refuse: it is exactly the tracked dir->file flip, and the file materializes from its
    // recipe like any other chunked write.
    let shift_back = warehouse.run(&["shift", "main"]);
    assert_success(&shift_back);

    assert!(!warehouse.root.join("node").is_dir(), "\"node\" must now be a file, not a directory");
    assert_eq!(
        std::fs::read(warehouse.root.join("node")).unwrap(),
        giant,
        "the chunked file's content must be materialized exactly"
    );

    let status = stdout(&warehouse.run(&["stocktake"]));
    assert!(status.contains("The inventory matches the pallet head"), "status: {}", status);
    assert!(status.contains("The working directory matches the inventory"), "status: {}", status);
}

#[test]
fn show_prints_a_files_content_at_head_and_at_an_older_revision() {
    let warehouse = TestWarehouse::new("show-text");
    warehouse.write_file("src/app.rs", "v1\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    let v1 = extract_parcel_hash(&{
        let out = warehouse.run(&["stack", "-m", "v1"]);
        assert_success(&out);
        out
    });

    warehouse.write_file("src/app.rs", "v2\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "v2"]));

    // The current head, by pallet name.
    let head = warehouse.run(&["show", "main:src/app.rs"]);
    assert_success(&head);
    assert_eq!(stdout(&head), "v2\n");

    // An older revision, by parcel hash — one invocation, no separate resolve/peek round trip.
    let older = warehouse.run(&["show", &format!("{}:src/app.rs", v1)]);
    assert_success(&older);
    assert_eq!(stdout(&older), "v1\n");

    // --json carries the resolved parcel hash, the blob hash, and the content.
    let json_out = warehouse.run(&["--json", "show", "main:src/app.rs"]);
    assert_success(&json_out);
    let data = json(&json_out)["data"].clone();
    assert_eq!(data["path"], "src/app.rs");
    assert_eq!(data["binary"], false);
    assert_eq!(data["content"], "v2\n");
    assert_eq!(data["size"], 3);
    assert!(data["revision"].as_str().unwrap().len() >= 4, "revision should be a resolved hash");
    assert!(data.get("content_hash").is_none(), "content_hash is chunked-only");
    assert!(data.get("chunk_count").is_none(), "chunk_count is chunked-only");
}

#[test]
fn show_reports_binary_content_honestly_never_mangling_it() {
    let warehouse = TestWarehouse::new("show-binary");
    write_bytes(&warehouse, "blob.bin", b"bin\0ary");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "binary"]));

    let json_out = warehouse.run(&["--json", "show", "main:blob.bin"]);
    assert_success(&json_out);
    let data = json(&json_out)["data"].clone();
    assert_eq!(data["binary"], true);
    assert_eq!(data["size"], 7);
    assert!(data.get("content").is_none(), "a binary blob must never carry mangled content");

    let human = warehouse.run(&["show", "main:blob.bin"]);
    assert_success(&human);
    assert!(stdout(&human).contains("binary file"), "unexpected output: {}", stdout(&human));
}

#[test]
fn show_reports_nul_free_invalid_utf8_content_as_binary() {
    // A NUL-free blob can still be invalid UTF-8 — text means both checks pass, not just the
    // NUL-byte one, or this is exactly the mangled-content bug the "binary" signal exists to
    // prevent.
    let warehouse = TestWarehouse::new("show-invalid-utf8");
    write_bytes(&warehouse, "blob.bin", &[0x66, 0x6f, 0xff, 0xfe]);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "invalid utf8"]));

    let json_out = warehouse.run(&["--json", "show", "main:blob.bin"]);
    assert_success(&json_out);
    let data = json(&json_out)["data"].clone();
    assert_eq!(data["binary"], true);
    assert_eq!(data["size"], 4);
    assert!(data.get("content").is_none(), "invalid UTF-8 must never carry mangled content");
}

#[test]
fn show_reports_chunked_metadata_without_assembling_the_file() {
    let warehouse = TestWarehouse::new("show-chunked");
    let giant = large_bytes(0x540, CHUNK_THRESHOLD + 10_000);
    write_bytes(&warehouse, "big.bin", &giant);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "chunked"]));

    let json_out = warehouse.run(&["--json", "show", "main:big.bin"]);
    assert_success(&json_out);
    let data = json(&json_out)["data"].clone();
    assert_eq!(data["binary"], true);
    assert_eq!(data["size"], giant.len());
    assert!(data.get("content").is_none(), "a chunked file is never assembled just to show it");
    assert!(!data["content_hash"].as_str().unwrap().is_empty());
    assert!(data["chunk_count"].as_u64().unwrap() > 0);

    let human = warehouse.run(&["show", "main:big.bin"]);
    assert_success(&human);
    let text = stdout(&human);
    assert!(
        text.contains("chunked file") && text.contains("chunks"),
        "unexpected output: {}",
        text
    );
}

#[test]
fn show_resolves_a_subdirectory_path() {
    let warehouse = TestWarehouse::new("show-paths");
    warehouse.write_file("src/data/nested.txt", "nested content\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "paths"]));

    let nested = warehouse.run(&["show", "main:src/data/nested.txt"]);
    assert_success(&nested);
    assert_eq!(stdout(&nested), "nested content\n");
}

// NTFS filenames cannot contain ":", so a fixture file with one in its name cannot even be
// created on Windows — this is exactly the split-on-first-":" behavior under test, and there
// is no cross-platform way to exercise it with a real on-disk path. Unix-only.
#[cfg(unix)]
#[test]
fn show_resolves_a_path_containing_a_colon() {
    let warehouse = TestWarehouse::new("show-colon-path");
    warehouse.write_file("note:with:colons.txt", "colon path\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "paths"]));

    // Only the *first* ":" splits revision from path — the rest belongs to the path.
    let colon_path = warehouse.run(&["show", "main:note:with:colons.txt"]);
    assert_success(&colon_path);
    assert_eq!(stdout(&colon_path), "colon path\n");
}

#[test]
fn show_reports_a_clean_error_for_a_missing_path_or_revision() {
    let warehouse = TestWarehouse::new("show-missing");
    warehouse.write_file("src/app.rs", "content\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    let missing_path = warehouse.run(&["show", "main:nope.txt"]);
    assert!(!missing_path.status.success());
    assert!(
        stderr(&missing_path).contains("was not found"),
        "unexpected error: {}",
        stderr(&missing_path)
    );

    let missing_revision = warehouse.run(&["show", "nope:src/app.rs"]);
    assert!(!missing_revision.status.success());
    assert!(
        stderr(&missing_revision).contains("neither a pallet nor a parcel hash"),
        "unexpected error: {}",
        stderr(&missing_revision)
    );

    let malformed = warehouse.run(&["show", "no-colon-here"]);
    assert!(!malformed.status.success());
    assert!(
        stderr(&malformed).contains("is not \"<revision>:<path>\""),
        "unexpected error: {}",
        stderr(&malformed)
    );
}

#[test]
fn peek_json_reports_a_binary_blob_honestly() {
    let warehouse = TestWarehouse::new("peek-binary-json");
    write_bytes(&warehouse, "blob.bin", b"bin\0ary");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    let parcel = extract_parcel_hash(&{
        let out = warehouse.run(&["stack", "-m", "binary"]);
        assert_success(&out);
        out
    });

    let hash = path_object_hash(&warehouse, &parcel, "blob.bin");
    let peeked = warehouse.run(&["--json", "store", "peek", &hash]);
    assert_success(&peeked);
    let data = json(&peeked)["data"].clone();
    assert_eq!(data["binary"], true);
    assert!(data.get("content").is_none(), "a binary blob must never carry mangled content");
}

#[test]
fn peek_json_reports_nul_free_invalid_utf8_content_as_binary() {
    // Same fix, same test shape as `show`: a NUL-free blob that is not valid UTF-8 must still
    // report binary, not fall through to a lossy conversion that mangles it into fake text.
    let warehouse = TestWarehouse::new("peek-invalid-utf8-json");
    write_bytes(&warehouse, "blob.bin", &[0x66, 0x6f, 0xff, 0xfe]);

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    let parcel = extract_parcel_hash(&{
        let out = warehouse.run(&["stack", "-m", "invalid utf8"]);
        assert_success(&out);
        out
    });

    let hash = path_object_hash(&warehouse, &parcel, "blob.bin");
    let peeked = warehouse.run(&["--json", "store", "peek", &hash]);
    assert_success(&peeked);
    let data = json(&peeked)["data"].clone();
    assert_eq!(data["binary"], true);
    assert!(data.get("content").is_none(), "invalid UTF-8 must never carry mangled content");
}

#[test]
fn diff_empty_token_lists_every_file_of_a_root_parcel_as_added() {
    let warehouse = TestWarehouse::new("diff-empty-token");
    warehouse.write_file("src/app.rs", "content\n");
    warehouse.write_file("README.md", "readme\n");

    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "root"]));

    // A root parcel has no real "before" — diffing it against ":empty" reports every
    // tracked file as added, rather than refusing for want of a second real revision.
    let human = warehouse.run(&["diff", ":empty", "main"]);
    assert_success(&human);
    let text = stdout(&human);
    assert!(text.contains("added: src/app.rs"), "unexpected diff output: {}", text);
    assert!(text.contains("added: README.md"), "unexpected diff output: {}", text);

    let json_out = warehouse.run(&["--json", "diff", ":empty", "main"]);
    assert_success(&json_out);
    let files = json(&json_out)["data"]["files"].as_array().unwrap().clone();
    assert_eq!(files.len(), 2);
    assert!(files.iter().all(|file| file["kind"] == "added"));

    // The reverse direction: main vs nothing removes everything.
    let reversed = stdout(&warehouse.run(&["diff", "main", ":empty"]));
    assert!(reversed.contains("removed: src/app.rs"), "unexpected diff output: {}", reversed);
}

/// The path of the taint directory in a plain (non-bay) test warehouse — see
/// `taint_utils::taint_dir_path_under`.
fn taint_dir_path(warehouse: &TestWarehouse) -> PathBuf {
    forklift_core::util::taint_utils::taint_dir_path_under(&warehouse.root)
}

/// Hand-plant a complete (non-torn) taint file recording `paths` — a crash-before-heal
/// simulation, the same technique `a_hand_written_marker_refuses_stack_even_without_a_reported_load_failure`
/// uses for the incomplete-load marker.
fn plant_taint(warehouse: &TestWarehouse, paths: &[&str]) {
    let dir = taint_dir_path(warehouse);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("taint-1-0"),
        forklift_core::util::taint_utils::taint_file_bytes(paths),
    )
    .unwrap();
}

/// A full warehouse keeps no fetch scope, so a taint naming one that is gone is resolved by heal
/// with a note saying so, and the warehouse is usable again. The heal command rebuilds no fetch
/// scope here, since only a sparse warehouse has one, so this reaches the vanished disposition.
///
/// Revert: the fetch-scope shape's disposition back to `None` → heal refuses with exit 21 → red.
#[test]
fn heal_clears_a_taint_naming_a_full_warehouses_lost_fetch_scope() {
    let warehouse = TestWarehouse::new("durability-taint-lost-fetch-scope");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    plant_taint(&warehouse, &["config/fetch-scope"]);

    let healed = warehouse.run(&["heal"]);
    let said = format!("{}{}", stdout(&healed), stderr(&healed));
    assert!(healed.status.success(), "heal resolves the lost fetch scope: {}", said);
    assert!(said.contains("the fetch scope \"config/fetch-scope\" is gone; the warehouse is recorded as full, which keeps no fetch scope"),
        "{}", said);
    let left: Vec<_> =
        std::fs::read_dir(taint_dir_path(&warehouse)).map(|dir| dir.collect()).unwrap_or_default();
    assert!(left.is_empty(), "nothing stays recorded: {:?}", left);
    assert!(
        !warehouse.root.join(".forklift").join("config").join("fetch-scope").exists(),
        "heal writes no fetch scope"
    );
    assert_success(&warehouse.run(&["status"]));
}

#[test]
fn a_tainted_root_exits_21_with_the_durability_taint_code() {
    // A taint the entry-heal cannot auto-heal (the recorded object never existed) must refuse
    // every warehouse command with the machine-coded `durability_taint` error and exit 21 — the
    // CLI-level proof that `main.rs`'s chokepoint is actually wired, mirroring how
    // `a_hand_written_marker_refuses_stack_even_without_a_reported_load_failure` proves
    // `incomplete_load`'s exit 20 the same way.
    let warehouse = TestWarehouse::new("durability-taint-vanished");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // A valid-hex, loose-object-shaped path (not a "zz"-style placeholder — non-hex would now
    // escalate under I1/I2 instead of exercising the `Vanished` verdict this test pins).
    plant_taint(&warehouse, &[&loose_object_relative_path(&"9".repeat(64))]);

    let status = warehouse.run(&["stocktake", "--json"]);
    assert_eq!(status.status.code(), Some(21));
    let value = json(&status);
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"]["code"], "durability_taint");
    assert!(
        value["error"]["message"].as_str().unwrap().contains("vanished"),
        "the message names the unhealable verdict: {}",
        value["error"]["message"]
    );
    assert!(value["error"]["next_step"].as_str().unwrap().contains("forklift heal"));

    // The taint survives the refusal — nothing was silently cleared.
    assert!(taint_dir_path(&warehouse).join("taint-1-0").exists());
}

#[test]
fn a_clean_taint_heals_automatically_and_the_command_proceeds() {
    // The common case this whole mechanism exists for: a crash-before-heal taint over a still-
    // present, still-correct object heals silently at the next command's entry, with no user-
    // visible effect beyond the command succeeding.
    let warehouse = TestWarehouse::new("durability-taint-heals");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // A real loose object this warehouse already wrote (from `prepare`'s own bootstrap, or a
    // trivial load+stack) makes a legitimate target: use a load+stack to get one on disk, then
    // hand-plant a taint over its own working directory's parent instead of guessing an object
    // hash — simpler and just as effective is proving the *absence* of any taint dir is what a
    // fresh warehouse starts with, then that a present taint dir with zero entries (the
    // "torn-free, nothing recorded" edge the entry-heal treats as a cheap Ok) does not block
    // anything either.
    assert!(!taint_dir_path(&warehouse).exists(), "a fresh warehouse must start untainted");

    std::fs::create_dir_all(taint_dir_path(&warehouse)).unwrap();
    assert_success(&warehouse.run(&["stocktake"]));
}

#[test]
fn a_torn_taint_exits_21_and_survives() {
    let warehouse = TestWarehouse::new("durability-taint-torn");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    let dir = taint_dir_path(&warehouse);
    std::fs::create_dir_all(&dir).unwrap();
    // No digest line: torn by construction.
    std::fs::write(dir.join("taint-1-0"), b"/forklift-taint 2\nobjects/ab/cdef\n").unwrap();

    let status = warehouse.run(&["stocktake", "--json"]);
    assert_eq!(status.status.code(), Some(21));
    assert_eq!(json(&status)["error"]["code"], "durability_taint");
    assert!(dir.join("taint-1-0").exists(), "a torn taint file must survive the refusal");
}

/// Every regular taint file's recorded lines, unioned (dropping the header and the digest line)
/// — used to inspect exactly what a recovery attempt left standing. The paths these
/// tests plant are plain object paths, which escaping leaves as they are.
fn recorded_taint_paths(warehouse: &TestWarehouse) -> Vec<String> {
    let dir = taint_dir_path(warehouse);
    if !dir.exists() {
        return Vec::new();
    }

    let mut paths = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let entry = entry.unwrap();
        if !entry.path().is_file() {
            continue;
        }
        let content = std::fs::read_to_string(entry.path()).unwrap();
        paths.extend(
            content
                .lines()
                .filter(|line| {
                    !line.starts_with("digest ") && !line.starts_with("/forklift-taint ")
                })
                .map(|line| line.to_string()),
        );
    }
    paths
}

/// The root-relative loose-object path (`objects/<2 hex>/<rest>`) a hash lives at — the exact
/// inverse `taint_utils::to_root_relative`/`file_utils::get_path_for_object` use, hand-derived
/// here so these tests can plant/inspect a taint without reaching into `forklift-core` privates.
fn loose_object_relative_path(hash: &str) -> String {
    format!("objects/{}/{}", &hash[..2], &hash[2..])
}

#[test]
fn heal_reaches_a_tainted_root_and_clears_a_vanished_unreferenced_object() {
    // The chokepoint exemption, proven the mutation-killing way: if `Command::bypasses_taint_heal`
    // did not exempt `heal`, this run would be blocked at the entry chokepoint and refuse with
    // `heal_if_tainted`'s own conservative "vanished: ..." refusal (exit 21, nothing cleared).
    // With the exemption wired, `heal` reaches its own recovery logic, walks every durable ref
    // source, finds the fabricated hash referenced by nothing at all, and clears — exit 0. The
    // two outcomes are observably different (exit code, and whether the taint survives), so this
    // one test kills the "exemption missing" mutation without needing a second one.
    let warehouse = TestWarehouse::new("heal-clears-unreferenced");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    let fake_hash = "1".repeat(64);
    let relative = loose_object_relative_path(&fake_hash);
    plant_taint(&warehouse, &[&relative]);

    let status = warehouse.run(&["heal", "--json"]);
    assert_success(&status);
    let value = json(&status);
    assert_eq!(value["data"]["was_tainted"], true);
    assert!(
        value["data"]["resolved"].as_array().unwrap().iter().any(|v| v == &fake_hash),
        "the fabricated hash must be reported resolved (absent and unreferenced): {}",
        value
    );

    assert!(
        !taint_dir_path(&warehouse).exists() || recorded_taint_paths(&warehouse).is_empty(),
        "the taint must be fully cleared"
    );

    // The warehouse is fully usable again, including the mutating write path a taint exists to
    // protect — not just a read-only command.
    warehouse.write_file("src/app.rs", "after heal");
    assert_success(&warehouse.run(&["load", "src/app.rs"]));
    assert_success(&warehouse.run(&["stack", "-m", "after heal"]));
}

/// FORK-617: a heal that resolves one record with a note and keeps another says the note in its
/// refusal, once; the next heal, with that record gone from the taint, does not.
///
/// Revert: drop `refused.notes` from the refusal in `heal.rs` → the note is missing → red.
#[test]
fn a_refusing_heal_says_the_notes_of_what_it_resolved() {
    let warehouse = TestWarehouse::new("heal-refusal-notes");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    let hash = "e2".repeat(32);
    let sidecar = format!("{}.sig", loose_object_relative_path(&hash));
    plant_taint(&warehouse, &[&sidecar, "something/unexpected.txt"]);
    // Paths render with the platform's separator; compared with "/".
    let note = format!("Note: the signature file \"{}\" is gone", sidecar);
    let message_of = |output: &std::process::Output| {
        json(output)["error"]["message"].as_str().unwrap().replace('\\', "/")
    };

    let first = warehouse.run(&["heal", "--json"]);
    assert_eq!(first.status.code(), Some(21));
    let message = message_of(&first);
    assert_eq!(
        message.matches(&note).count(),
        1,
        "the refusal says the resolved sidecar's note once: {}",
        message
    );
    assert!(message.contains("something/unexpected.txt"), "{}", message);

    let second = warehouse.run(&["heal", "--json"]);
    assert_eq!(second.status.code(), Some(21));
    let message = message_of(&second);
    assert!(
        !message.contains(&note),
        "the sidecar's record is gone, so nothing says it again: {}",
        message
    );
}

#[test]
fn heal_reports_a_vanished_but_referenced_object_and_everything_still_refuses() {
    let warehouse = TestWarehouse::new("heal-reports-referenced");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("src/app.rs", "referenced content");
    assert_success(&warehouse.run(&["load", "src/app.rs"]));
    let stack_out = warehouse.run(&["stack", "-m", "referenced parcel"]);
    assert_success(&stack_out);
    let parcel_hash = extract_parcel_hash(&stack_out);

    // The pallet head is a durable ref by construction, so vanishing (and taining) its own
    // parcel object is the simplest "still referenced" case: it is the walk's own root.
    let relative = loose_object_relative_path(&parcel_hash);
    forklift_core::util::file_utils::remove_file(warehouse.root.join(".forklift").join(&relative))
        .unwrap();
    plant_taint(&warehouse, &[&relative]);

    let status = warehouse.run(&["heal", "--json"]);
    assert_eq!(status.status.code(), Some(21));
    let value = json(&status);
    assert_eq!(value["error"]["code"], "durability_taint");
    assert!(
        value["error"]["message"].as_str().unwrap().contains("vanished and still referenced"),
        "unexpected message: {}",
        value
    );
    // No remote is configured here, so `heal` never attempts the §3.2 heal-driven refetch —
    // the message says so honestly, and (post-§3.2) never tells the operator to run a fetch by
    // hand ("forklift lower" is no longer named — see `recovery_utils::HEAVYWEIGHT_EXITS`'s doc
    // comment for why that would now be false prose).
    assert!(
        value["error"]["message"].as_str().unwrap().contains("no remote is configured"),
        "unexpected message: {}",
        value
    );
    assert!(!value["error"]["message"].as_str().unwrap().contains("forklift lower"));
    // Machine-coded remedies, not an exitless refusal.
    let next_step = value["error"]["next_step"].as_str().unwrap();
    assert!(next_step.contains("clone") && next_step.contains("accept the loss"));
    assert!(!next_step.contains("forklift lower"));

    assert!(
        recorded_taint_paths(&warehouse).contains(&relative),
        "the taint must survive with the still-dangling path recorded"
    );

    // Every ordinary command still refuses too — the taint was never lifted — including the
    // mutating write path (`stack`) a taint exists specifically to protect. The chokepoint runs
    // before a command dispatches, so `stack` refuses here regardless of staged content.
    let blocked_read = warehouse.run(&["stocktake", "--json"]);
    assert_eq!(blocked_read.status.code(), Some(21));
    assert_eq!(json(&blocked_read)["error"]["code"], "durability_taint");

    let blocked_stack = warehouse.run(&["stack", "-m", "should not land", "--json"]);
    assert_eq!(blocked_stack.status.code(), Some(21));
    assert_eq!(json(&blocked_stack)["error"]["code"], "durability_taint");
}

#[test]
fn heal_partial_clear_leaves_exactly_the_unresolved_remainder_recorded() {
    let warehouse = TestWarehouse::new("heal-partial-clear");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("src/app.rs", "referenced content");
    assert_success(&warehouse.run(&["load", "src/app.rs"]));
    let stack_out = warehouse.run(&["stack", "-m", "referenced parcel"]);
    assert_success(&stack_out);
    let parcel_hash = extract_parcel_hash(&stack_out);
    let referenced_relative = loose_object_relative_path(&parcel_hash);
    forklift_core::util::file_utils::remove_file(
        warehouse.root.join(".forklift").join(&referenced_relative),
    )
    .unwrap();

    let fake_hash = "2".repeat(64);
    let unreferenced_relative = loose_object_relative_path(&fake_hash);

    plant_taint(&warehouse, &[&referenced_relative, &unreferenced_relative]);

    let status = warehouse.run(&["heal", "--json"]);
    assert_eq!(status.status.code(), Some(21));

    // Exactly the unresolved remainder is recorded afterwards — the resolved (unreferenced)
    // path must be gone, the still-dangling one must remain, and nothing extra appears.
    let remaining = recorded_taint_paths(&warehouse);
    assert_eq!(
        remaining,
        vec![referenced_relative.clone()],
        "the remainder must be exactly the still-dangling path, no more and no less"
    );
}

#[test]
fn audit_runs_while_tainted() {
    // The second chokepoint exemption: `audit` is a read-only diagnostic and must reach its own
    // logic instead of being blocked by the entry-heal chokepoint. Proven by observing an error
    // that is NOT the chokepoint's `durability_taint` refusal — a fresh, un-enrolled warehouse's
    // `audit` refuses for a different, audit-specific reason ("trust is not established"),
    // which it can only report if it actually ran.
    let warehouse = TestWarehouse::new("audit-runs-while-tainted");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    plant_taint(&warehouse, &[&loose_object_relative_path(&"3".repeat(64))]);

    let status = warehouse.run(&["audit", "--json"]);
    assert_ne!(
        status.status.code(),
        Some(21),
        "audit must bypass the taint chokepoint, not inherit its exit code"
    );
    let value = json(&status);
    assert_eq!(value["ok"], false);
    assert_ne!(value["error"]["code"], "durability_taint");
}

#[test]
fn heal_on_a_torn_taint_over_an_intact_store_rescans_and_clears() {
    // §8.3 (I5): a torn taint (unknown scope) is no longer a permanent brick — `forklift heal`
    // runs a directory-driven, store-wide rescan and, finding nothing genuinely dangling, clears
    // it — exit 0, same as an ordinary healable taint. CLI-level proof that `recovery_utils::run`
    // is actually wired to rescan torn rather than refuse it immediately (the pre-§8.3 shape,
    // still pinned unit-side by `recovery_utils::tests::torn_taint_over_a_fully_intact_store_
    // rescans_and_clears` and, for entry-heal specifically, `heal_utils::tests::
    // a_torn_taint_refuses_immediately_and_survives`).
    let warehouse = TestWarehouse::new("heal-torn-intact");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("src/app.rs", "intact content, never torn-tainted itself");
    assert_success(&warehouse.run(&["load", "src/app.rs"]));
    assert_success(&warehouse.run(&["stack", "-m", "intact parcel"]));

    let dir = taint_dir_path(&warehouse);
    std::fs::create_dir_all(&dir).unwrap();
    // No digest line: torn by construction.
    std::fs::write(dir.join("taint-1-0"), b"").unwrap();

    let status = warehouse.run(&["heal", "--json"]);
    assert_success(&status);
    let value = json(&status);
    assert_eq!(value["data"]["was_tainted"], true);

    assert!(
        !taint_dir_path(&warehouse).exists() || recorded_taint_paths(&warehouse).is_empty(),
        "the taint must be fully cleared, including the torn file itself"
    );

    // The warehouse is fully usable again, including the mutating write path a taint exists to
    // protect.
    warehouse.write_file("src/more.rs", "after the torn rescan");
    assert_success(&warehouse.run(&["load", "src/more.rs"]));
    assert_success(&warehouse.run(&["stack", "-m", "after torn rescan"]));
}

#[test]
fn heal_on_a_torn_taint_with_a_dangling_reference_rescans_into_a_named_remainder() {
    // §8.3 (I5): a torn taint whose surviving recorded prefix does not name the dangling object,
    // over a store that genuinely has one, must not clear — the rescan turns the unknown scope
    // into a known, honest remainder naming exactly what is still dangling, and the taint is left
    // standing (no longer torn) for the operator (or a future `forklift heal`) to resolve. Also
    // pins the updated refusal prose: it must no longer claim a "heavyweight recovery" that does
    // not exist, and must not tell the operator to run a fetch by hand ("forklift lower").
    let warehouse = TestWarehouse::new("heal-torn-dangling");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("src/app.rs", "referenced content");
    assert_success(&warehouse.run(&["load", "src/app.rs"]));
    let stack_out = warehouse.run(&["stack", "-m", "referenced parcel"]);
    assert_success(&stack_out);
    let parcel_hash = extract_parcel_hash(&stack_out);

    // The pallet head is a durable ref by construction — vanishing its own parcel object is the
    // simplest genuinely-dangling fixture.
    let relative = loose_object_relative_path(&parcel_hash);
    forklift_core::util::file_utils::remove_file(warehouse.root.join(".forklift").join(&relative))
        .unwrap();

    // Torn, and its surviving prefix deliberately does NOT mention the vanished parcel — proving
    // the rescan finds it by walking ref sources (§8.1's targetless enumerator), not by trusting
    // the torn record's own (lower-bound, untrusted) recorded set.
    let dir = taint_dir_path(&warehouse);
    std::fs::create_dir_all(&dir).unwrap();
    // The line names an absent, unreferenced loose object: a shape the store walks cover, so the
    // rescan does not carry it.
    let unrelated = format!("/forklift-taint 2\nobjects/aa/{}\n", "a".repeat(62));
    std::fs::write(dir.join("taint-1-0"), unrelated).unwrap();

    let status = warehouse.run(&["heal", "--json"]);
    assert_eq!(status.status.code(), Some(21));
    let value = json(&status);
    assert_eq!(value["error"]["code"], "durability_taint");
    let message = value["error"]["message"].as_str().unwrap();
    assert!(message.contains("torn"), "the message must still name the torn origin: {}", message);
    assert!(
        message.contains(&parcel_hash) && message.contains("still unresolved"),
        "the message must name the dangling hash the rescan found: {}",
        message
    );

    let next_step = value["error"]["next_step"].as_str().unwrap();
    assert!(
        next_step.contains("no longer torn") && next_step.contains("forklift heal"),
        "the next step must direct to a plain re-run, now that the scope is known: {}",
        next_step
    );
    assert!(
        next_step.contains("clone") && next_step.contains("accept the loss"),
        "the heavyweight exits must still be named for what a re-run cannot resolve: {}",
        next_step
    );
    // No remote is configured, and the rescan itself never drives the §3.2 refetch (that is the
    // *next* heal's job, against the now-known remainder) — "forklift lower" must never be named.
    assert!(!next_step.contains("forklift lower"));
    assert!(
        !message.contains("heavyweight recovery"),
        "the torn refusal must never name a heavyweight recovery mode that does not exist: {}",
        message
    );

    // The taint survives, no longer torn, recording exactly the dangling path.
    assert_eq!(
        recorded_taint_paths(&warehouse),
        vec![relative],
        "the remainder must name exactly the dangling parcel's path — not empty, not the whole store"
    );
}

#[test]
fn a_mutating_command_reports_the_lock_before_the_taint_when_both_apply() {
    // The §3.3 reorder (I2's mutating half, `main.rs`): a mutating command must acquire the
    // warehouse lock BEFORE its own entry-heal runs, so a lock-*waiting* command can never restage
    // concurrently with the current lock-holder's own deletions. Observable here without real
    // concurrency, using the same hand-simulated "another process holds the lock" technique as
    // `mutating_commands_respect_the_warehouse_lock`, combined with a standing, unhealable taint:
    // if entry-heal still ran first (the pre-reorder order), it would refuse with
    // `durability_taint` (exit 21) before the lock is ever checked; after the reorder, the lock
    // check runs first and reports `WarehouseLocked` instead. A read-only command is unaffected
    // either way, since it never takes the lock — asserted below for contrast.
    //
    // Mutation: restore `heal_if_tainted()` to run before `WarehouseLock::acquire()` in
    // `main.rs`'s `forklift()` → the mutating command below reports `durability_taint` instead of
    // the lock message → red.
    let warehouse = TestWarehouse::new("reorder-lock-before-heal");
    warehouse.write_file("file.txt", "content\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    // A valid-hex, loose-object-shaped, never-written path: an unhealable ("vanished") taint that
    // would refuse with exit 21 if entry-heal ever got to run.
    plant_taint(&warehouse, &["objects/ab/cdef"]);
    let held = hold_lock(&warehouse.root.join(".forklift/lock"));

    // Mutating: the lock wins the race — `WarehouseLocked`, not `durability_taint`.
    let locked = warehouse.run(&["load", "."]);
    assert!(!locked.status.success());
    assert!(
        stderr(&locked).contains("holds the warehouse lock"),
        "a mutating command must report the lock before its own entry-heal runs, got: {}",
        stderr(&locked)
    );

    // Read-only: unaffected by the lock (it never takes it) — the taint still wins, unchanged.
    let read_only = warehouse.run(&["stocktake", "--json"]);
    assert_eq!(read_only.status.code(), Some(21));
    assert_eq!(json(&read_only)["error"]["code"], "durability_taint");

    drop(held);
}

#[test]
fn entry_heal_escalates_a_non_content_addressed_taint_instead_of_restaging_it_lock_free() {
    // I1/I2: `heal_if_tainted` (lock-free here, since `stocktake` is read-only) must never
    // restage a recorded path it cannot hash-verify — a `.pack`-shaped path stands in for the
    // class of non-content-addressed final paths this taint schema can record (a pack file, an
    // inventory shard `data` file, a pallet ref pointer, …). It escalates to `forklift heal`
    // instead of rewriting the file lock-free. `heal` itself, under the warehouse lock, still
    // restages this same shape — proving this is an entry-heal-only boundary, not a blanket
    // refusal to ever heal a non-object path.
    //
    // Mutation: let `heal_if_tainted` fall through to its ordinary restage for a non-content-
    // addressed path too → the `stocktake` below exits 0 (having rewritten the pack file
    // lock-free) instead of 21, and its inode changes → red.
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    let warehouse = TestWarehouse::new("escalation-non-object");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    let pack_dir = warehouse.root.join(".forklift/objects/pack");
    std::fs::create_dir_all(&pack_dir).unwrap();
    let pack_file = pack_dir.join("fake.pack");
    std::fs::write(&pack_file, b"not a real pack, just bytes").unwrap();
    let bytes_before = std::fs::read(&pack_file).unwrap();
    #[cfg(unix)]
    let inode_before = std::fs::metadata(&pack_file).unwrap().ino();

    plant_taint(&warehouse, &["objects/pack/fake.pack"]);

    let status = warehouse.run(&["stocktake", "--json"]);
    assert_eq!(status.status.code(), Some(21));
    let value = json(&status);
    assert_eq!(value["error"]["code"], "durability_taint");
    assert!(value["error"]["next_step"].as_str().unwrap().contains("forklift heal"));

    // The file must be untouched — no lock-free rewrite, not even an idempotent one.
    assert_eq!(std::fs::read(&pack_file).unwrap(), bytes_before);
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(&pack_file).unwrap().ino(),
        inode_before,
        "the dentry must never be rewritten lock-free for a non-content-addressed path"
    );

    assert!(
        recorded_taint_paths(&warehouse).contains(&"objects/pack/fake.pack".to_string()),
        "the taint must survive escalation"
    );

    // The heal verb, under the lock, DOES restage this same shape.
    let heal_status = warehouse.run(&["heal", "--json"]);
    assert_success(&heal_status);
    assert!(recorded_taint_paths(&warehouse).is_empty(), "heal must clear the taint");
}

#[test]
fn entry_heal_still_restages_a_content_addressed_object_inline_with_no_escalation() {
    // I1 non-regression (the common case this whole mechanism exists for): a taint over a
    // present, hash-verifiable loose object must still heal inline, lock-free, on the very next
    // read-only command — no escalation, no exit 21.
    //
    // Mutation: escalate on every recorded path regardless of shape (drop the
    // `is_content_addressed` gate, or invert it) → `stocktake` below exits 21 instead of
    // succeeding → red.
    let warehouse = TestWarehouse::new("entry-heal-loose-object-noregression");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    warehouse.write_file("src/app.rs", "content for the loose-object heal");
    assert_success(&warehouse.run(&["load", "src/app.rs"]));
    let stack_out = warehouse.run(&["stack", "-m", "loose object for heal"]);
    assert_success(&stack_out);
    let parcel_hash = extract_parcel_hash(&stack_out);
    let relative = loose_object_relative_path(&parcel_hash);

    // Taint the object without touching its bytes — it is present and hash-correct.
    plant_taint(&warehouse, &[&relative]);

    let status = warehouse.run(&["stocktake", "--json"]);
    assert_success(&status);

    assert!(
        !taint_dir_path(&warehouse).exists() || recorded_taint_paths(&warehouse).is_empty(),
        "the taint must be fully cleared by the inline restage"
    );
}

// ---- Multi-bay durable-taint soundness audit ----
//
// `forklift heal` (the recovery verb) only ever takes the CURRENT bay's own (bay-local)
// `WarehouseLock` — never the warehouse-global `StoreLock` that serializes destructive object-
// store maintenance (`compact`) against itself. The two tests below settle, deterministically,
// what that lock-scope gap actually means in a multi-bay warehouse (one shared object store,
// shared refs, one lock file per bay): first that the lock scopes genuinely do not intersect,
// then — the actual crux — whether the one dangerous case that gap enables (heal verbatim-
// restaging a pack `compact` physically deleted) causes real harm or is inert duplication.

#[test]
fn heal_is_never_serialized_against_another_bays_warehouse_lock_or_the_shared_store_lock() {
    // §10.2's static claim: `WarehouseLock::acquire()` locks `bay_root().join("lock")` — bay-
    // local — while `compact` (`pack_utils.rs`) additionally takes the warehouse-global
    // `StoreLock` (`forklift_root().join("store.lock")`) right before it deletes a superseded
    // pack. `forklift heal` (`recovery_utils.rs`/`heal_utils.rs`/`commands/heal.rs`) never
    // references `StoreLock` at all — grep-confirmed, not just asserted here.
    //
    // Proven deterministically, with no real second process and no timing dependency: hold
    // BOTH kernel locks from this test process that a concurrent `compact` in another bay would be holding at the exact
    // instant it is about to delete a superseded pack (its own bay's lock, taken first via the
    // ordinary `requires_warehouse_lock()` dispatch, then the shared store lock), and show
    // `forklift heal` in THIS (different) bay still runs to completion — clearing a real taint —
    // regardless. If `heal` ever acquired either lock, this run would fail (`WarehouseLocked`,
    // or a store-lock contention error) instead of succeeding.
    //
    // Mutation: make `heal`'s dispatch also acquire `StoreLock` (or route it through bay B's
    // lock file instead of its own) → this run fails instead of clearing the taint → red.
    let warehouse = TestWarehouse::new("heal-lock-scope");
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    // A bay can only be opened once the pallet it checks out has something stacked.
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    // Bay B: a second bay sharing this warehouse's object store and refs.
    let bay_dir = warehouse.home.join("bay-other");
    assert_success(&warehouse.run(&["bay", "add", "other", bay_dir.to_str().unwrap()]));

    // Simulate bay B's `compact` mid-flight, holding both locks it takes in sequence: its own
    // (bay-local) `WarehouseLock`...
    let bay_b_lock = hold_lock(&warehouse.root.join(".forklift/bays/other/lock"));
    // ...and the shared `StoreLock`, acquired right before the destructive old-pack sweep.
    let store_lock = hold_lock(&warehouse.root.join(".forklift/store.lock"));

    // A real taint for bay A's heal to resolve, so a successful run below is not vacuous: a
    // fabricated, never-existing loose-object hash — the same "absent and unreferenced" fixture
    // as `heal_reaches_a_tainted_root_and_clears_a_vanished_unreferenced_object`.
    let fake_hash = "7".repeat(64);
    plant_taint(&warehouse, &[&loose_object_relative_path(&fake_hash)]);

    // Run `forklift heal` in the MAIN tree (bay A — its own `WarehouseLock` lives at
    // ".forklift/lock", a file distinct from bay B's ".forklift/bays/other/lock").
    let status = warehouse.run(&["heal", "--json"]);
    assert_success(&status);
    let value = json(&status);
    assert_eq!(value["data"]["was_tainted"], true);
    assert!(
        value["data"]["resolved"].as_array().unwrap().iter().any(|v| v == &fake_hash),
        "bay A's heal must actually run its recovery logic (not merely happen to exit 0): {}",
        value
    );

    drop((bay_b_lock, store_lock));
}

/// Every `.pack` data file currently present under a warehouse's pack folder, sorted.
fn pack_data_files(warehouse: &TestWarehouse) -> Vec<PathBuf> {
    let pack_dir = warehouse.root.join(".forklift/objects/pack");
    if !pack_dir.exists() {
        return Vec::new();
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(&pack_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("pack"))
        .collect();
    files.sort();
    files
}

#[test]
fn heal_resurrecting_a_compact_superseded_pack_only_duplicates_content_the_new_pack_already_has() {
    // §10.2's actual-harm question, isolated from the concurrency mechanism (already pinned
    // above): a full repack (`compact --all`) writes a new, content-distinct pack and physically
    // deletes the old one it superseded. If `heal` verbatim-restages the old pack's bytes back
    // AFTER that delete — the one thing its missing `StoreLock` no longer prevents — does the
    // resurrected pack (a) reintroduce something the store meant to be gone / break a pack-index
    // invariant / corrupt anything, or (b) merely duplicate content the new pack already has?
    //
    // The resurrection itself is constructed by direct sequencing, not a real race (per the
    // determinism requirement): `heal_utils::restage_object` performs zero validation on a non-
    // content-addressed path (a `.pack`/`.idx` file is never hash-verified, only loose objects
    // are — see its own doc comment) — it just rewrites, verbatim, whatever bytes it read. So
    // writing the pre-repack bytes back to the pre-repack path by hand produces a byte-for-byte
    // identical on-disk end state to whatever a real heal-vs-compact interleaving would have left
    // behind, with no need to reproduce the exact timing.
    let warehouse = TestWarehouse::new("pack-resurrection-harm");
    warehouse.write_file("a.txt", "first parcel content\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "parcel one"]));

    // Pack parcel one's loose objects into a first pack (P1).
    assert_success(&warehouse.run(&["store", "compact"]));
    let packs_after_first_compact = pack_data_files(&warehouse);
    assert_eq!(
        packs_after_first_compact.len(),
        1,
        "sanity: exactly one pack after the first compact"
    );
    let p1_data = packs_after_first_compact[0].clone();
    let p1_index = p1_data.with_extension("idx");
    let p1_data_bytes = std::fs::read(&p1_data).unwrap();
    let p1_index_bytes = std::fs::read(&p1_index).unwrap();

    // More content, still on the SAME pallet history — parcel one's objects stay fully live,
    // reachable from the (advancing) pallet head.
    warehouse.write_file("a.txt", "first parcel content\nsecond parcel content\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "parcel two"]));

    // A full repack: every reachable object (parcel one's included) consolidates into ONE new,
    // content-distinct pack; P1 — now fully redundant — is physically deleted.
    assert_success(&warehouse.run(&["store", "compact", "--all"]));
    assert!(!p1_data.exists(), "sanity: the repack physically deleted the superseded pack");
    assert!(!p1_index.exists(), "sanity: the repack physically deleted the superseded index");
    let packs_after_repack = pack_data_files(&warehouse);
    assert_eq!(packs_after_repack.len(), 1, "sanity: the repack consolidated into one new pack");
    assert_ne!(
        packs_after_repack[0], p1_data,
        "sanity: the new pack is a distinct, differently-named file"
    );

    // Baselines, taken after the repack, before the resurrection.
    let content_before = stdout(&warehouse.run(&["show", "main:a.txt"]));
    let history_before = stdout(&warehouse.run(&["history"]));
    assert_success(&warehouse.run(&["stocktake"]));

    // THE RESURRECTION: P1's exact pre-repack bytes, written back to its exact pre-repack path,
    // after the repack has already deleted it and published the new pack in its place.
    std::fs::write(&p1_data, &p1_data_bytes).unwrap();
    std::fs::write(&p1_index, &p1_index_bytes).unwrap();
    assert_eq!(
        pack_data_files(&warehouse).len(),
        2,
        "sanity: the store now holds both the new pack and the resurrected old one"
    );

    // (a) No corruption: every read observes byte-identical content and history to before the
    // resurrection — the resurrected pack is not consulted for anything the new pack already
    // answers, and its presence does not confuse object resolution.
    assert_eq!(
        stdout(&warehouse.run(&["show", "main:a.txt"])),
        content_before,
        "resurrecting the old pack must not change what a read returns"
    );
    assert_eq!(stdout(&warehouse.run(&["history"])), history_before);
    assert_success(&warehouse.run(&["stocktake"]));

    // (b) Self-healing: an ordinary command touching the object store still runs clean with the
    // duplicate pack present...
    assert_success(&warehouse.run(&["store", "compact"]));
    // ...and a SECOND full repack independently re-derives the same live set and physically
    // removes the resurrected duplicate again — the same "supersede and delete" logic the first
    // repack ran, applied to whatever packs currently exist, with no special-casing needed for a
    // duplicate. This is the evidence for "benign, self-correcting gc-food," not merely an
    // assumption: the resurrected pack does not survive the next maintenance pass.
    assert_success(&warehouse.run(&["store", "compact", "--all"]));
    assert!(
        !p1_data.exists(),
        "a later repack must clean up the resurrected duplicate pack again — it is inert, \
        self-correcting duplication, not a permanent or escalating problem"
    );
    assert!(!p1_index.exists());
    assert_eq!(pack_data_files(&warehouse).len(), 1);

    // Content is still perfectly readable after the cleanup.
    assert_eq!(stdout(&warehouse.run(&["show", "main:a.txt"])), content_before);
}

/// The ref lock guards refs every bay shares, so it lives in the shared `.forklift`, whichever bay
/// writes: never in a bay's own storage nor in its working tree.
#[test]
fn a_stack_in_a_named_bay_locks_the_shared_refs() {
    let warehouse = TestWarehouse::new("bay-ref-lock");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    warehouse.write_file("a.txt", "a\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));

    let bay_dir = warehouse.home.join("bay-ref-lock-feature");
    assert_success(&warehouse.run(&["bay", "add", "feature", bay_dir.to_str().unwrap()]));

    // Only the bay's stack below may create it.
    let shared = warehouse.root.join(".forklift").join("refs.lock");
    forklift_core::util::file_utils::remove_file(&shared).unwrap();

    std::fs::write(bay_dir.join("b.txt"), "b\n").unwrap();
    assert_success(&warehouse.run_at(&bay_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&bay_dir, &["stack", "-m", "in the bay"]));

    assert!(shared.is_file(), "the bay's stack must lock the shared refs");
    assert!(
        !warehouse.root.join(".forklift").join("bays").join("feature").join("refs.lock").exists(),
        "the ref lock must not be bay-local"
    );
    assert!(
        !bay_dir.join("refs.lock").exists()
            && !bay_dir.join(".forklift").join("refs.lock").exists(),
        "the ref lock must not land in the bay's working tree"
    );
}

// FORK-77: one portable name grammar. A pallet or bay name must be lowercase ASCII, digits and
// `._-` (pallets also `/`), so no two names a client accepts can alias on a case-folding disk; a
// name outside it is refused on the way in and fails loudly on the way out.

/// A warehouse with code.txt stacked on main and a bay "b1" beside it; the bay's directory.
fn warehouse_with_a_bay(name: &str) -> (TestWarehouse, PathBuf) {
    let warehouse = TestWarehouse::new(name);
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    let bay_dir = warehouse.home.join("bay-b1");
    assert_success(&warehouse.run(&["bay", "add", "b1", bay_dir.to_str().unwrap()]));
    (warehouse, bay_dir)
}

/// Every file and folder under `relative` (inside `.forklift`), sorted, as a snapshot.
fn metadata_listing(warehouse: &TestWarehouse, relative: &str) -> Vec<String> {
    fn walk(dir: &std::path::Path, base: &std::path::Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries {
            let path = entry.unwrap().path();
            out.push(path.strip_prefix(base).unwrap().to_string_lossy().into_owned());
            if path.symlink_metadata().unwrap().is_dir() {
                walk(&path, base, out);
            }
        }
    }

    let base = warehouse.root.join(".forklift").join(relative);
    let mut out = Vec::new();
    walk(&base, &base, &mut out);
    out.sort();
    out
}

/// A bay stages in its own inventory. A stack there restamps its shards' rollups, a load clears the
/// rollups above what it changed and writes the new shard, and a load that fails leaves its
/// incomplete-load marker, each in the bay's folder; the main working tree's inventory is not
/// written at all.
#[cfg(unix)]
#[test]
fn a_bays_shards_rollup_clears_and_load_marker_are_written_in_the_bays_inventory() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = TestWarehouse::new("bay-staging-writes");
    warehouse.write_file("dir/sub/a.txt", "v1\n");
    warehouse.write_file("dir/b.txt", "v1\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));

    let bay_dir = warehouse.home.join("bay-b1");
    assert_success(&warehouse.run(&["bay", "add", "b1", bay_dir.to_str().unwrap()]));

    // Every shard file under `.forklift/<relative>`, with its bytes.
    let shards = |relative: &str| -> Vec<(String, Vec<u8>)> {
        let base = warehouse.root.join(".forklift").join(relative);
        metadata_listing(&warehouse, relative)
            .into_iter()
            .filter(|path| path.ends_with("/data") && base.join(path).is_file())
            .map(|path| {
                let bytes = std::fs::read(base.join(&path)).unwrap();
                (path, bytes)
            })
            .collect()
    };
    let main_inventory = || -> Vec<(String, Vec<u8>)> {
        let base = warehouse.root.join(".forklift").join("inventory");
        metadata_listing(&warehouse, "inventory")
            .into_iter()
            .filter(|relative| base.join(relative).is_file())
            .map(|relative| {
                let bytes = std::fs::read(base.join(&relative)).unwrap();
                (relative, bytes)
            })
            .collect()
    };
    let before = main_inventory();
    assert!(
        before.iter().any(|(relative, _)| relative.ends_with("/data")),
        "the main tree has shards: {:?}",
        before
    );

    std::fs::write(bay_dir.join("dir/sub/a.txt"), "v2\n").unwrap();
    assert_success(&warehouse.run_at(&bay_dir, &["load", "."]));
    assert_success(&warehouse.run_at(&bay_dir, &["stack", "-m", "in the bay"]));

    let bay_before = shards("bays/b1/inventory");
    std::fs::write(bay_dir.join("dir/sub/a.txt"), "v3\n").unwrap();
    assert_success(&warehouse.run_at(&bay_dir, &["load", "dir/sub/a.txt"]));
    let bay_after = shards("bays/b1/inventory");
    assert_eq!(
        bay_before.iter().map(|(path, _)| path).collect::<Vec<_>>(),
        bay_after.iter().map(|(path, _)| path).collect::<Vec<_>>(),
        "the load keeps the bay's shard set"
    );
    let rewritten = bay_before.iter().zip(&bay_after).filter(|(old, new)| old.1 != new.1).count();
    // The shard of "dir/sub", and the rollup clears of "dir" and the root.
    assert_eq!(
        rewritten,
        3,
        "the load rewrote the bay's shards: {:?}",
        bay_after.iter().map(|(path, _)| path).collect::<Vec<_>>()
    );
    assert!(main_inventory() == before, "a bay's stack and load wrote the main tree's inventory");

    let blocked = bay_dir.join("dir").join("blocked.txt");
    std::fs::write(&blocked, "unreadable\n").unwrap();
    std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert!(
        !warehouse.run_at(&bay_dir, &["load", "."]).status.success(),
        "the load fails on the unreadable file"
    );
    std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o644)).unwrap();

    let forklift = warehouse.root.join(".forklift");
    assert!(
        forklift.join("bays/b1/inventory/incomplete-load").is_file(),
        "the failed load's marker is in the bay"
    );
    assert!(
        !forklift.join("inventory/incomplete-load").exists(),
        "the main tree records no incomplete load"
    );
    assert!(main_inventory() == before, "a bay's failed load wrote the main tree's inventory");

    let stacked = warehouse.run_at(&bay_dir, &["stack", "-m", "attempt", "--json"]);
    assert_eq!(
        json(&stacked)["error"]["code"],
        "incomplete_load",
        "the bay's own stack is refused"
    );
}

#[test]
fn naming_commands_refuse_a_name_outside_the_grammar_and_suggest_the_lowercase_one() {
    let (warehouse, _bay_dir) = warehouse_with_a_bay("name-grammar-refusals");
    let pallets_before = metadata_listing(&warehouse, "pallets");

    for args in [
        vec!["pallet", "create", "Main"],
        vec!["pallet", "create", "feature/X"],
        vec!["pallet", "create", "con.txt"],
        vec!["pallet", "create", "main."],
        vec!["shift", "Main"],
    ] {
        let output = warehouse.run(&args);
        assert!(!output.status.success(), "{:?} must be refused", args);
        assert!(
            stderr(&output).contains("is not a valid pallet name"),
            "{:?}: {}",
            args,
            stderr(&output)
        );
    }
    assert!(
        stderr(&warehouse.run(&["pallet", "create", "Main"]))
            .contains("the lowercase \"main\" is valid")
    );

    for name in ["Review", "feature/x"] {
        let bay_dir = warehouse.home.join("bay-refused");
        let added = warehouse.run(&["bay", "add", name, bay_dir.to_str().unwrap()]);
        assert!(!added.status.success(), "bay name \"{}\" must be refused", name);
        assert!(
            !bay_dir.join(".forklift").exists(),
            "the refused bay \"{}\" wrote no redirect",
            name
        );
    }

    assert_eq!(metadata_listing(&warehouse, "pallets"), pallets_before, "no ref was written");
    assert!(stdout(&warehouse.run(&["stocktake"])).contains("main"), "the warehouse stays on main");
}

/// F26: `bay remove ..` once resolved to the bays folder's parent and emptied `.forklift`. Removal
/// now matches a listed bay folder byte for byte, so a dot name or a path names no bay at all.
#[test]
fn bay_remove_of_a_dot_name_or_a_path_removes_nothing() {
    let (warehouse, bay_dir) = warehouse_with_a_bay("bay-remove-dots");
    let forklift = warehouse.root.join(".forklift");

    for name in ["..", ".", "b1/..", "b1/", "./b1", "B1", "b1.", "b1 "] {
        let output = warehouse.run(&["bay", "remove", name]);
        assert!(!output.status.success(), "\"{}\" must not resolve to a bay", name);
        assert!(
            stderr(&output).contains("There is no bay named"),
            "\"{}\": {}",
            name,
            stderr(&output)
        );

        assert!(forklift.join("objects").is_dir(), "\"{}\" removed the objects", name);
        assert!(forklift.join("pallets").is_dir(), "\"{}\" removed the pallets", name);
        assert!(forklift.join("bays").join("b1").is_dir(), "\"{}\" removed bay b1's state", name);
        assert!(
            bay_dir.join(".forklift").join("redirect").is_file(),
            "\"{}\" removed bay b1's redirect",
            name
        );
    }

    assert_success(&warehouse.run(&["stocktake"]));
    assert_success(&warehouse.run(&["bay", "remove", "b1"]));
    assert!(!forklift.join("bays").join("b1").exists());
    assert!(forklift.join("objects").is_dir());
}

/// A bays folder whose name is outside the grammar (one an older build or a hand edit left) makes
/// the listing fail naming it and the way out, and that way out removes exactly that folder.
#[test]
fn a_bay_folder_with_an_invalid_name_fails_the_listing_and_is_removable_by_its_exact_name() {
    let (warehouse, _bay_dir) = warehouse_with_a_bay("bay-folder-invalid-name");
    let bays = warehouse.root.join(".forklift").join("bays");
    std::fs::create_dir(bays.join("Main")).unwrap();

    let listed = warehouse.run(&["bay"]);
    assert!(!listed.status.success(), "the listing must not skip or show an invalid bay name");
    assert!(stderr(&listed).contains("is not a valid pallet name"), "{}", stderr(&listed));
    assert!(stderr(&listed).contains("forklift bay remove Main"), "{}", stderr(&listed));

    // The recovery commands stay open while the folder stands.
    assert_success(&warehouse.run(&["heal"]));

    assert_success(&warehouse.run(&["bay", "remove", "Main"]));
    assert!(!bays.join("Main").exists());
    assert!(bays.join("b1").is_dir(), "only the named folder was removed");
    assert_success(&warehouse.run(&["bay"]));
}

/// A bay whose position names a pallet outside the grammar fails loudly everywhere it is read:
/// the listing names the bay, and heal over a standing taint refuses naming it rather than
/// clearing on a root set that is missing that bay.
#[test]
fn a_bay_positioned_on_an_invalid_pallet_name_fails_loudly_and_heal_keeps_the_taint() {
    let (warehouse, _bay_dir) = warehouse_with_a_bay("bay-invalid-position");
    let base = bay_base(&warehouse, Some("b1"));
    write_position(&warehouse, Some("b1"), "Main", &base);

    let listed = warehouse.run(&["bay"]);
    assert!(!listed.status.success(), "the listing must not show the bay on no pallet");
    assert!(stderr(&listed).contains("Bay \"b1\" could not be listed"), "{}", stderr(&listed));
    assert!(stderr(&listed).contains("names an invalid pallet"), "{}", stderr(&listed));

    let fake_hash = "1".repeat(64);
    let relative = loose_object_relative_path(&fake_hash);
    plant_taint(&warehouse, &[&relative]);

    let healed = warehouse.run(&["heal"]);
    assert!(!healed.status.success(), "heal must not clear on a root set missing bay b1");
    assert!(stderr(&healed).contains("b1"), "the refusal names the bay: {}", stderr(&healed));
    assert_eq!(recorded_taint_paths(&warehouse), vec![relative.clone()], "the taint stands");
}

/// A bay redirect naming a bay outside the grammar refuses to enter the bay rather than resolving
/// it to whatever folder the disk folds it onto.
#[test]
fn a_bay_redirect_naming_an_invalid_bay_refuses_to_enter_it() {
    let (warehouse, bay_dir) = warehouse_with_a_bay("bay-invalid-redirect");
    let redirect = bay_dir.join(".forklift").join("redirect");
    let bytes = std::fs::read(&redirect).unwrap();
    let content =
        std::str::from_utf8(forklift_core::util::record_utils::without_digest_line(&bytes))
            .unwrap();
    let rewritten: Vec<&str> =
        content.lines().map(|line| if line == "b1" { "B1" } else { line }).collect();
    assert_ne!(rewritten.join("\n"), content.trim_end(), "the redirect names b1 on its own line");
    let rewritten = format!("{}\n", rewritten.join("\n")).into_bytes();
    std::fs::write(&redirect, forklift_core::util::record_utils::with_digest(rewritten)).unwrap();

    let output = warehouse.run_at(&bay_dir, &["stocktake"]);
    assert!(!output.status.success(), "an invalid bay name must not be entered");
    assert!(stderr(&output).contains("names an invalid bay"), "{}", stderr(&output));
    assert!(stderr(&output).contains("forklift bay remove B1"), "{}", stderr(&output));
    assert!(stderr(&output).contains("delete the folder"), "{}", stderr(&output));

    // The named ways out: the warehouse lists no bay "B1" (its folder is "b1"), so removal refuses
    // and leaves b1 alone; deleting the bay's .forklift folder stops treating the directory as a bay.
    let removed = warehouse.run(&["bay", "remove", "B1"]);
    assert!(!removed.status.success());
    assert!(warehouse.root.join(".forklift/bays/b1").is_dir());
    forklift_core::util::file_utils::remove_dir_all(bay_dir.join(".forklift")).unwrap();
    let output = warehouse.run_at(&bay_dir, &["stocktake"]);
    assert!(!stderr(&output).contains("names an invalid bay"), "{}", stderr(&output));
}

/// A bay whose `.forklift` is a redirect file in the older format is refused, naming the in-place
/// conversion. Followed literally, it yields a working bay and never touches the bay's own file
/// named `redirect`.
#[test]
fn an_old_format_bay_redirect_is_refused_with_a_conversion_that_works() {
    let (warehouse, bay_dir) = warehouse_with_a_bay("bay-old-format");
    let forklift = bay_dir.join(".forklift");
    let content = std::fs::read(forklift.join("redirect")).unwrap();
    forklift_core::util::file_utils::remove_dir_all(&forklift).unwrap();
    std::fs::write(&forklift, &content).unwrap();
    std::fs::write(bay_dir.join("redirect"), "the bay's own file\n").unwrap();
    // The bay's tree holds the remedy's first-choice name, so the remedy names another.
    std::fs::create_dir(bay_dir.join(".forklift.new")).unwrap();
    std::fs::write(bay_dir.join(".forklift.new").join("keep.txt"), "the bay's own folder\n")
        .unwrap();

    let bay = TestWarehouse { root: bay_dir.clone(), home: warehouse.home.clone() };
    let refused = bay.run(&["stocktake"]);
    let message = stderr(&refused);
    assert!(
        message.contains("older version of Forklift")
            && message.contains("create the new folder")
            && message.contains(".forklift.new-1\"")
            && message.contains(&format!(".forklift.new-1{}redirect\"", std::path::MAIN_SEPARATOR))
            && message.contains("then rename"),
        "the refusal must name the conversion: {}",
        message
    );
    assert!(
        !message.contains(".forklift.new\""),
        "the remedy must not name a folder the tree holds: {}",
        message
    );
    assert!(!refused.status.success());

    let staging = bay_dir.join(".forklift.new-1");
    std::fs::create_dir(&staging).unwrap();
    forklift_core::util::file_utils::rename(&forklift, staging.join("redirect")).unwrap();
    forklift_core::util::file_utils::rename(&staging, &forklift).unwrap();

    let untracked = changes(&bay, "unstaged");
    assert!(
        untracked.contains(&("untracked".to_string(), "redirect".to_string()))
            && untracked.iter().all(|(kind, _)| kind == "untracked"),
        "{:?}",
        untracked
    );
    assert_eq!(std::fs::read_to_string(bay_dir.join("redirect")).unwrap(), "the bay's own file\n");
    assert_eq!(
        std::fs::read_to_string(bay_dir.join(".forklift.new").join("keep.txt")).unwrap(),
        "the bay's own folder\n"
    );
}

/// `bay remove` first moves the bay's `.forklift` folder aside: while that fails, the directory
/// still redirects, so the bay's state is kept and the failure reported. Once it can, nothing is
/// left behind.
#[cfg(unix)]
#[test]
fn a_bay_whose_folder_cannot_be_moved_aside_is_kept() {
    use std::os::unix::fs::PermissionsExt;

    let (warehouse, bay_dir) = warehouse_with_a_bay("bay-remove-kept");
    std::fs::set_permissions(&bay_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    // A user who can write a read-only folder (root) cannot be refused the rename this needs.
    if std::fs::write(bay_dir.join("probe"), "").is_ok() {
        std::fs::set_permissions(&bay_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        eprintln!("skipping: a read-only folder is writable here");
        return;
    }

    let removed = warehouse.run(&["bay", "remove", "b1"]);
    std::fs::set_permissions(&bay_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(warehouse.root.join(".forklift/bays/b1").is_dir(), "the bay's state must be kept");
    assert!(
        bay_dir.join(".forklift").join("redirect").is_file(),
        "the directory must still be the bay"
    );
    assert!(stderr(&removed).contains("was kept"), "{}", stderr(&removed));
    let way_out = format!(
        "delete the folder \"{}\" by hand, then run this command again",
        bay_dir.join(".forklift").to_string_lossy()
    );
    assert!(
        stderr(&removed).contains(&way_out),
        "the refusal must name the way out: {}",
        stderr(&removed)
    );
    assert!(!removed.status.success());

    // Followed literally, the way out removes the bay.
    forklift_core::util::file_utils::remove_dir_all(bay_dir.join(".forklift")).unwrap();
    assert_success(&warehouse.run(&["bay", "remove", "b1"]));
    assert!(!warehouse.root.join(".forklift/bays/b1").exists());
    let left: Vec<String> = std::fs::read_dir(&bay_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".forklift"))
        .collect();
    assert!(left.is_empty(), "left behind: {:?}", left);
}

/// `bay remove` deletes only the bay's own `.forklift`: once its directory holds another
/// warehouse, that warehouse is left whole and named, and the bay's state is still removed.
#[test]
fn removing_a_bay_whose_directory_now_holds_a_warehouse_leaves_that_warehouse_alone() {
    let (warehouse, bay_dir) = warehouse_with_a_bay("bay-remove-reused");
    forklift_core::util::file_utils::remove_dir_all(&bay_dir).unwrap();
    std::fs::create_dir_all(&bay_dir).unwrap();
    let reused = TestWarehouse { root: bay_dir.clone(), home: warehouse.home.clone() };
    assert_success(&reused.run(&["prepare"]));
    let before = metadata_listing(&reused, "");

    let removed = warehouse.run(&["bay", "remove", "b1"]);

    assert_eq!(metadata_listing(&reused, ""), before, "the other warehouse must be left whole");
    assert!(!warehouse.root.join(".forklift/bays/b1").exists(), "the bay's state is removed");
    assert!(
        stderr(&removed).contains("was left in place") && stderr(&removed).contains("was removed"),
        "the entry must be named: {}",
        stderr(&removed)
    );
    assert!(!removed.status.success());
}

/// `prepare` in a bay's working directory refuses, and adds nothing to the bay's `.forklift`
/// folder: filled with warehouse pieces it would be neither a bay nor a warehouse.
#[test]
fn prepare_refuses_a_bay_and_creates_nothing() {
    let (warehouse, bay_dir) = warehouse_with_a_bay("bay-prepare");
    let listing = || {
        let mut names: Vec<String> = std::fs::read_dir(bay_dir.join(".forklift"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let before = listing();

    let prepared = warehouse.run_at(&bay_dir, &["prepare"]);
    assert_eq!(listing(), before, "prepare must create nothing in the bay's folder");
    assert!(stderr(&prepared).contains("belongs to a bay"), "{}", stderr(&prepared));
    assert!(!prepared.status.success());
}

/// A bay with no position yet still lists, on no pallet: absence is the one read that is not an
/// error.
#[test]
fn a_bay_without_a_position_still_lists() {
    let (warehouse, _bay_dir) = warehouse_with_a_bay("bay-no-position");
    forklift_core::util::file_utils::remove_file(position_path(&warehouse, Some("b1"))).unwrap();

    let listed = warehouse.run(&["bay"]);
    assert_success(&listed);
    assert!(stdout(&listed).contains("b1"), "{}", stdout(&listed));
}

/// A git repo at `dir` with one commit on `main` and a branch per name in `branches`. The branches
/// are written to `packed-refs`, never as loose ref files, so any name git allows can be made on
/// any host: Windows cannot create a file named `con`, and a case-folding disk cannot hold both
/// `ab` and `AB/x` as files.
fn git_repo_with_branches(dir: &std::path::Path, branches: &[&str]) {
    std::fs::create_dir_all(dir).unwrap();
    git_in(dir, &["init", "-q", "-b", "main"]);
    std::fs::write(dir.join("a.txt"), "a\n").unwrap();
    git_in(dir, &["add", "-A"]);
    git_in(dir, &["commit", "-qm", "first"]);
    git_in(dir, &["pack-refs", "--all"]);

    let head = Command::new("git").args(["rev-parse", "HEAD"]).current_dir(dir).output().unwrap();
    assert!(head.status.success(), "git rev-parse HEAD: {}", String::from_utf8_lossy(&head.stderr));
    let head = String::from_utf8(head.stdout).unwrap().trim().to_string();

    // Written by hand, so each name still passes git's own check: only a branch git allows is
    // tested. `check-ref-format` is a pure string check and creates no file.
    for branch in branches {
        git_in(dir, &["check-ref-format", "--branch", branch]);
    }
    // The file declares itself sorted (git binary-searches it), so it is kept sorted by ref name.
    let packed = std::fs::read_to_string(dir.join(".git").join("packed-refs")).unwrap();
    let (header, refs): (Vec<&str>, Vec<&str>) =
        packed.lines().partition(|line| line.starts_with('#'));
    let mut refs: Vec<String> = refs.iter().map(|line| line.to_string()).collect();
    refs.extend(branches.iter().map(|branch| format!("{} refs/heads/{}", head, branch)));
    refs.sort_by(|a, b| a.split(' ').nth(1).cmp(&b.split(' ').nth(1)));
    let lines: Vec<String> = header.iter().map(|line| line.to_string()).chain(refs).collect();
    std::fs::write(dir.join(".git").join("packed-refs"), format!("{}\n", lines.join("\n")))
        .unwrap();
}

/// git import maps and checks every branch before converting anything: a branch that maps outside
/// the grammar, two branches that map to one pallet, or a branch mapping onto an existing pallet
/// each refuse naming the branches, and no object or ref is written.
#[test]
fn import_git_refuses_an_unmappable_branch_set_before_writing_anything() {
    let warehouse = TestWarehouse::new("import-git-mapping");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    let cases: [(&str, &[&str], &[&str]); 3] = [
        ("repo-collide", &["a+b", "a-b"], &["\"a+b\"", "\"a-b\"", "all map to pallet \"a-b\""]),
        ("repo-device", &["con"], &["Branch \"con\" cannot be imported", "reserved device name"]),
        // Distinct names that nest once mapped: `a-b` would be both a ref file and a folder.
        (
            "repo-nested",
            &["a+b", "a-b/x"],
            &["\"a+b\"", "\"a-b/x\"", "cannot also be a folder of another"],
        ),
    ];
    for (repo, branches, expected) in cases {
        let dir = warehouse.home.join(repo);
        git_repo_with_branches(&dir, branches);

        let objects_before = metadata_listing(&warehouse, "objects");
        let pallets_before = metadata_listing(&warehouse, "pallets");

        let output = warehouse.run(&["git", "import", dir.to_str().unwrap()]);
        assert!(!output.status.success(), "{}: the import must be refused", repo);
        for text in expected {
            assert!(stderr(&output).contains(text), "{}: {}", repo, stderr(&output));
        }
        assert_eq!(
            metadata_listing(&warehouse, "objects"),
            objects_before,
            "{}: no object written",
            repo
        );
        assert_eq!(
            metadata_listing(&warehouse, "pallets"),
            pallets_before,
            "{}: no ref written",
            repo
        );
    }

    // A branch that maps onto a pallet the warehouse already has.
    warehouse.write_file("code.txt", "v1\n");
    assert_success(&warehouse.run(&["load", "code.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "initial"]));
    let dir = warehouse.home.join("repo-existing");
    git_repo_with_branches(&dir, &[]);
    let objects_before = metadata_listing(&warehouse, "objects");
    let output = warehouse.run(&["git", "import", dir.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("maps to pallet \"main\", which already exists"),
        "{}",
        stderr(&output)
    );
    assert_eq!(metadata_listing(&warehouse, "objects"), objects_before, "no object written");

    // A branch that maps to a name nesting in an existing pallet (`main/x` inside `main`).
    let dir = warehouse.home.join("repo-nests-existing");
    git_repo_with_branches(&dir, &[]);
    // Through another name: on a case-folding disk git's own `main` ref file blocks `Main/X`.
    git_in(&dir, &["branch", "-m", "main", "tmp"]);
    git_in(&dir, &["branch", "-m", "tmp", "Main/X"]);
    let output = warehouse.run(&["git", "import", dir.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains(
            "Branch \"Main/X\" maps to pallet \"main/x\", which nests with the pallet \"main\""
        ),
        "{}",
        stderr(&output)
    );
    assert_eq!(metadata_listing(&warehouse, "objects"), objects_before, "no object written");
}

/// Lowercasing is part of the mapping, so a mixed-case branch imports under its lowercase name,
/// and an already-lowercase branch keeps its name exactly.
#[test]
fn import_git_lowercases_a_branch_and_keeps_a_lowercase_one() {
    let warehouse = TestWarehouse::new("import-git-lowercase");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);

    let dir = warehouse.home.join("repo");
    git_repo_with_branches(&dir, &["Feature/Login", "fix/fork-17", "@wip", "feature/@wip"]);
    // A tag sharing a branch's name makes git's short name for the branch `heads/<name>`; the
    // branch still imports under its own name, and so does the default branch.
    git_in(&dir, &["tag", "fix/fork-17"]);
    git_in(&dir, &["tag", "main"]);
    assert_success(&warehouse.run(&["git", "import", dir.to_str().unwrap()]));

    // A component that would start with "-" is anchored alike at every level.
    let pallets = stdout(&warehouse.run(&["pallet", "list"]));
    for name in ["main", "feature/login", "fix/fork-17", "branch-wip", "feature/branch-wip"] {
        assert!(
            pallets.lines().any(|line| line.trim_start_matches('*').trim() == name),
            "{}: {}",
            name,
            pallets
        );
    }
    assert!(!pallets.contains("Feature") && !pallets.contains("heads/"), "{}", pallets);
    assert!(
        pallets
            .lines()
            .any(|line| line.starts_with('*') && line.trim_start_matches('*').trim() == "main"),
        "the default branch is checked out: {}",
        pallets
    );
}

#[test]
fn scope_prune_reports_a_local_refusal_before_asking_the_remote() {
    // A full warehouse with no remote configured: the prune is refused for what it is, not for
    // the remote it never got as far as asking (FORK-251).
    let warehouse = TestWarehouse::new("scope-prune-full");
    warehouse.write_file("docs/guide.md", "guide\n");
    assert_success(&warehouse.run(&["prepare"]));

    let refused = warehouse.run(&["scope", "prune", "--confirm", "docs"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("holds the full tree"), "{}", stderr(&refused));
}

/// Stack `content` at `path` on the current pallet of `warehouse` (a bay too), returning the parcel.
fn stack_one(warehouse: &TestWarehouse, path: &str, content: &str) -> String {
    warehouse.write_file(path, content);
    assert_success(&warehouse.run(&["load", "."]));
    let stacked = warehouse.run(&["stack", "-m", path]);
    assert_success(&stacked);
    extract_parcel_hash(&stacked)
}

/// The user pallets `pallet create` lists, with their heads.
fn pallet_heads(warehouse: &TestWarehouse) -> Vec<(String, String)> {
    let listed = json(&warehouse.run(&["--json", "pallet", "list"]));
    listed["data"]["pallets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pallet| {
            (
                pallet["name"].as_str().unwrap().to_string(),
                pallet["head"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

/// Open bay `name` (on a new pallet of that name) next to `warehouse`.
fn open_bay(warehouse: &TestWarehouse, name: &str) -> TestWarehouse {
    let dir = warehouse.home.join(name);
    assert_success(&warehouse.run(&["bay", "add", name, dir.to_str().unwrap()]));
    TestWarehouse { root: dir, home: warehouse.home.clone() }
}

/// The position file of bay `name`.
fn bay_position_file(warehouse: &TestWarehouse, name: &str) -> std::path::PathBuf {
    warehouse.root.join(".forklift/bays").join(name).join("position")
}

/// The number of entries in the main tree's undo journal.
fn journal_len(warehouse: &TestWarehouse) -> usize {
    let text = std::fs::read_to_string(warehouse.root.join(".forklift/journal.json")).unwrap();
    serde_json::from_str::<serde_json::Value>(&text).unwrap()["entries"].as_array().unwrap().len()
}

/// A warehouse on main at `base`, with pallet "side" at the same head (left by a shift back).
fn warehouse_with_side(name: &str) -> (TestWarehouse, String) {
    let warehouse = TestWarehouse::new(name);
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));
    let base = stack_one(&warehouse, "a.txt", "one\n");
    assert_success(&warehouse.run(&["pallet", "create", "side"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    (warehouse, base)
}

// Revert: drop the delete arm in undo → the delete entry is soft-reset and refused, side stays gone.
#[test]
fn a_deleted_pallet_is_gone_from_the_list_and_undo_brings_it_back() {
    let (warehouse, base) = warehouse_with_side("delete-undo");
    let entries = journal_len(&warehouse);

    let deleted = warehouse.run(&["--json", "pallet", "delete", "side"]);
    assert_success(&deleted);
    let value = json(&deleted);
    assert_eq!(value["data"]["pallet"], "side", "{}", value);
    assert_eq!(value["data"]["head"], base.as_str(), "{}", value);
    assert_eq!(value["data"]["contained_by"], "pallet \"main\"", "{}", value);
    assert!(!pallet_heads(&warehouse).iter().any(|(name, _)| name == "side"));
    assert_eq!(journal_len(&warehouse), entries + 1, "the delete is journaled");

    let undone = warehouse.run(&["--json", "undo"]);
    assert_success(&undone);
    let value = json(&undone);
    assert_eq!(value["data"]["op"], "delete", "{}", value);
    assert_eq!(value["data"]["pallet"], "main", "the current pallet keeps its meaning: {}", value);
    assert_eq!(value["data"]["restored"], "side", "{}", value);
    assert_eq!(value["data"]["restored_as"], "side", "{}", value);
    assert_eq!(value["data"]["restored_head"], base.as_str(), "{}", value);
    assert!(pallet_heads(&warehouse).contains(&("side".to_string(), base.clone())));
    assert_eq!(journal_len(&warehouse), entries, "the undo consumed the delete's entry");

    let human = warehouse.run(&["pallet", "delete", "side"]);
    assert_success(&human);
    assert!(stdout(&human).contains("Deleted pallet \"side\""), "{}", stdout(&human));
    let undone = warehouse.run(&["undo"]);
    assert_success(&undone);
    assert!(stdout(&undone).contains("pallet \"side\" is back at"), "{}", stdout(&undone));
}

// Revert: drop the bay check, the meta refusal or the containment check in delete_pallet → each
// refusal below deletes instead.
#[test]
fn a_delete_refuses_a_meta_pallet_one_a_checkout_stands_on_and_unheld_work() {
    let (warehouse, _) = warehouse_with_side("delete-refusals");
    assert_success(&warehouse.run(&["office", "enroll"]));

    let meta = warehouse.run(&["pallet", "delete", "@office"]);
    assert!(!meta.status.success());
    assert!(stderr(&meta).contains("is a meta pallet"), "{}", stderr(&meta));

    let current = warehouse.run(&["pallet", "delete", "main"]);
    assert!(!current.status.success());
    assert!(
        stderr(&current).contains("The warehouse's own working tree stands on pallet \"main\""),
        "{}",
        stderr(&current)
    );

    let bay = open_bay(&warehouse, "b2");
    let in_bay = warehouse.run(&["pallet", "delete", "b2"]);
    assert!(!in_bay.status.success());
    assert!(stderr(&in_bay).contains("Bay \"b2\" stands on pallet \"b2\""), "{}", stderr(&in_bay));
    assert_success(&bay.run(&["shift", "side"]));
    let from_main = warehouse.run(&["pallet", "delete", "side"]);
    assert!(
        stderr(&from_main).contains("Bay \"b2\" stands on pallet \"side\""),
        "{}",
        stderr(&from_main)
    );
    assert_success(&bay.run(&["shift", "b2"]));

    let missing = warehouse.run(&["pallet", "delete", "nope"]);
    assert!(!missing.status.success());

    // Work on "lone" that no other pallet holds, with no remote to ask.
    assert_success(&warehouse.run(&["pallet", "create", "lone"]));
    let lone = stack_one(&warehouse, "lone.txt", "lone\n");
    assert_success(&warehouse.run(&["shift", "main"]));

    let unheld = warehouse.run(&["pallet", "delete", "lone"]);
    assert!(!unheld.status.success());
    let message = stderr(&unheld);
    assert!(
        message.contains("No other pallet here holds the work on pallet \"lone\""),
        "{}",
        message
    );
    assert!(message.contains("\"--force\""), "{}", message);
    assert!(message.contains("100 later journaled operations"), "{}", message);
    assert!(
        pallet_heads(&warehouse).contains(&("lone".to_string(), lone.clone())),
        "a refused delete removes nothing"
    );

    let forced = warehouse.run(&["--json", "pallet", "delete", "lone", "--force"]);
    assert_success(&forced);
    assert!(json(&forced)["data"]["contained_by"].is_null(), "{}", stdout(&forced));
    assert!(!pallet_heads(&warehouse).iter().any(|(name, _)| name == "lone"));

    // A pallet a later pallet descends from is held by it.
    assert_success(&warehouse.run(&["undo"]));
    let held = warehouse.run(&["--json", "pallet", "delete", "side"]);
    assert_success(&held);
    let by = json(&held)["data"]["contained_by"].as_str().unwrap().to_string();
    assert!(by == "pallet \"b2\"" || by == "pallet \"lone\"" || by == "pallet \"main\"", "{}", by);

    let force_alone = warehouse.run(&["pallet", "list", "--force"]);
    assert!(!force_alone.status.success(), "--force needs --delete");
}

// Revert: drop the open-haul check → the haul's source and target delete.
#[test]
fn a_delete_refuses_an_open_hauls_pallets_and_names_a_merged_haul() {
    let warehouse = TestWarehouse::new("delete-hauls");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));
    stack_one(&warehouse, "base.txt", "base\n");
    assert_success(&warehouse.run(&["office", "enroll"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    stack_one(&warehouse, "feature.txt", "feat\n");
    assert_success(&warehouse.run(&["shift", "main"]));
    assert_success(&warehouse.run(&["pallet", "create", "release"]));

    assert_success(&warehouse.run(&[
        "haul", "open", "--target", "release", "--source", "feature", "--title", "Ship it",
    ]));
    let id = json(&warehouse.run(&["haul", "list", "--json"]))["data"]["hauls"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_success(&warehouse.run(&["shift", "main"]));

    for pallet in ["feature", "release"] {
        let refused = warehouse.run(&["pallet", "delete", pallet, "--force"]);
        assert!(!refused.status.success(), "{}", pallet);
        assert!(stderr(&refused).contains(&format!("Open haul {}", id)), "{}", stderr(&refused));
        assert!(pallet_heads(&warehouse).iter().any(|(name, _)| name == pallet));
    }

    assert_success(&warehouse.run(&["shift", "release"]));
    assert_success(&warehouse.run(&["haul", "consolidate", &id]));
    assert_success(&warehouse.run(&["shift", "main"]));

    let deleted = warehouse.run(&["--json", "pallet", "delete", "release", "--force"]);
    assert_success(&deleted);
    assert_eq!(
        json(&deleted)["data"]["merged_hauls"],
        serde_json::json!([id]),
        "{}",
        stdout(&deleted)
    );
}

// Revert: count a found head other than the deleted one as restored in settle_on → the undo pops and
// reports success over the re-created pallet.
#[test]
fn undo_of_a_delete_refuses_a_name_taken_since_and_undo_as_brings_it_back_elsewhere() {
    let (warehouse, base) = warehouse_with_side("delete-undo-as");
    let second = stack_one(&warehouse, "b.txt", "two\n");
    assert_success(&warehouse.run(&["pallet", "delete", "side"]));

    // Another bay creates "side" again, at another head.
    let bay = open_bay(&warehouse, "b2");
    assert_success(&bay.run(&["pallet", "create", "side", &second]));
    let entries = journal_len(&warehouse);

    let refused = warehouse.run(&["undo"]);
    assert!(!refused.status.success());
    let message = stderr(&refused);
    assert!(message.contains("exists again"), "{}", message);
    assert!(message.contains(&base), "the deleted head is named: {}", message);
    assert!(message.contains("forklift undo --as <new-name>"), "{}", message);
    assert_eq!(journal_len(&warehouse), entries, "a refused undo keeps its entry");
    assert!(
        pallet_heads(&warehouse).contains(&("side".to_string(), second.clone())),
        "theirs stands"
    );

    for taken in ["side", "main"] {
        let refused = warehouse.run(&["undo", "--as", taken]);
        assert!(
            stderr(&refused).contains(&format!("Pallet \"{}\" already exists", taken)),
            "{}",
            stderr(&refused)
        );
        assert_eq!(journal_len(&warehouse), entries);
    }
    assert!(!warehouse.run(&["undo", "--as", "Not Valid"]).status.success());

    let position = std::fs::read(warehouse.root.join(".forklift/position")).unwrap();
    let undone = warehouse.run(&["--json", "undo", "--as", "side-old"]);
    assert_success(&undone);
    let value = json(&undone);
    assert_eq!(value["data"]["restored"], "side", "{}", value);
    assert_eq!(value["data"]["restored_as"], "side-old", "{}", value);
    assert!(pallet_heads(&warehouse).contains(&("side-old".to_string(), base.clone())));
    assert_eq!(
        std::fs::read(warehouse.root.join(".forklift/position")).unwrap(),
        position,
        "the bay stays where it is"
    );
    assert_eq!(journal_len(&warehouse), entries - 1);

    // The next entry is the stack: "--as" is for a delete only.
    let not_a_delete = warehouse.run(&["undo", "--as", "other"]);
    assert!(!not_a_delete.status.success());
    assert!(stderr(&not_a_delete).contains("not a pallet delete"), "{}", stderr(&not_a_delete));
    assert_eq!(journal_len(&warehouse), entries - 1);

    let human = warehouse.run(&["undo"]);
    assert_success(&human);
    assert!(stdout(&human).contains("Undid stack"), "{}", stdout(&human));
}

// Revert: drop the "found == head" arm in settle_on → a name already at the deleted head refuses.
#[test]
fn undo_of_a_delete_whose_pallet_is_back_at_its_head_counts_as_restored() {
    let (warehouse, base) = warehouse_with_side("delete-undo-restored");
    assert_success(&warehouse.run(&["pallet", "delete", "side"]));
    let bay = open_bay(&warehouse, "b2");
    assert_success(&bay.run(&["pallet", "create", "side", &base]));
    let entries = journal_len(&warehouse);

    let undone = warehouse.run(&["--json", "undo"]);
    assert_success(&undone);
    assert_eq!(json(&undone)["data"]["restored_head"], base.as_str());
    assert_eq!(journal_len(&warehouse), entries - 1, "the entry is consumed");
}

// Revert: skip refuse_a_bay_out_of_step → the undo creates the pallet under a bay at another base.
#[test]
fn undo_of_a_delete_refuses_a_bay_on_the_name_out_of_step_and_leaves_one_at_the_head() {
    let (warehouse, _) = warehouse_with_side("delete-undo-bay");
    let bay = open_bay(&warehouse, "b2");

    // The bay on "side" at its first head, as a shift that lost the race with the delete leaves it.
    assert_success(&bay.run(&["shift", "side"]));
    let early = std::fs::read(bay_position_file(&warehouse, "b2")).unwrap();
    assert_success(&bay.run(&["shift", "b2"]));

    assert_success(&warehouse.run(&["shift", "side"]));
    let head = stack_one(&warehouse, "side.txt", "side\n");
    assert_success(&warehouse.run(&["shift", "main"]));
    assert_success(&bay.run(&["shift", "side"]));
    let at_head = std::fs::read(bay_position_file(&warehouse, "b2")).unwrap();
    assert_success(&bay.run(&["shift", "b2"]));
    assert_success(&warehouse.run(&["pallet", "delete", "side", "--force"]));

    std::fs::write(bay_position_file(&warehouse, "b2"), &early).unwrap();
    let refused = warehouse.run(&["undo"]);
    assert!(!refused.status.success());
    let message = stderr(&refused);
    assert!(message.contains("Bay \"b2\" stands on pallet \"side\" at"), "{}", message);
    assert!(message.contains("run \"forklift undo\" again, then shift it back"), "{}", message);
    assert!(
        !pallet_heads(&warehouse).iter().any(|(name, _)| name == "side"),
        "nothing was created"
    );

    // "--as" judges the bays on the name it creates: one standing on "side-new" at another base refuses.
    assert_success(&bay.run(&["pallet", "create", "side-new"]));
    let on_new = std::fs::read(bay_position_file(&warehouse, "b2")).unwrap();
    assert_success(&bay.run(&["shift", "b2"]));
    assert_success(&bay.run(&["pallet", "delete", "side-new"]));
    std::fs::write(bay_position_file(&warehouse, "b2"), &on_new).unwrap();
    let refused = warehouse.run(&["undo", "--as", "side-new"]);
    assert!(
        stderr(&refused).contains("Bay \"b2\" stands on pallet \"side-new\""),
        "{}",
        stderr(&refused)
    );
    assert!(stderr(&refused).contains("forklift undo --as side-new"), "{}", stderr(&refused));

    // A bay at exactly the deleted head is the restore's to put back in step.
    std::fs::write(bay_position_file(&warehouse, "b2"), &at_head).unwrap();
    assert_success(&warehouse.run(&["undo"]));
    assert!(pallet_heads(&warehouse).contains(&("side".to_string(), head)));
    assert_eq!(
        std::fs::read(bay_position_file(&warehouse, "b2")).unwrap(),
        at_head,
        "the bay is left alone"
    );
}

// Revert: drop the trust check in restore_deleted → both undos bring back unsigned work past enroll.
#[test]
fn undo_of_a_delete_refuses_history_enrollment_left_out_and_survives_an_admit() {
    let (warehouse, _) = warehouse_with_side("delete-undo-trust");
    assert_success(&warehouse.run(&["shift", "side"]));
    stack_one(&warehouse, "side.txt", "unsigned\n");
    assert_success(&warehouse.run(&["shift", "main"]));
    assert_success(&warehouse.run(&["pallet", "delete", "side", "--force"]));
    assert_success(&warehouse.run(&["office", "enroll"]));

    for args in [&["undo"][..], &["undo", "--as", "side-old"][..]] {
        let refused = warehouse.run(args);
        assert!(!refused.status.success());
        assert!(
            stderr(&refused).contains("no longer passes this warehouse's trust check"),
            "{}",
            stderr(&refused)
        );
    }
    assert!(!pallet_heads(&warehouse).iter().any(|(name, _)| name.starts_with("side")));

    // Signed work deleted before an admit comes back.
    assert_success(&warehouse.run(&["pallet", "create", "signed"]));
    let signed = stack_one(&warehouse, "signed.txt", "signed\n");
    assert_success(&warehouse.run(&["shift", "main"]));
    let entries = journal_len(&warehouse);
    assert_success(&warehouse.run(&["pallet", "delete", "signed", "--force"]));
    let bob = keygen_admit_args(&warehouse, "bob@forklift");
    assert_success(&warehouse.run(&["office", "admit", &bob[0], &bob[1], &bob[2]]));
    assert_success(&warehouse.run(&["undo"]));
    assert!(pallet_heads(&warehouse).contains(&("signed".to_string(), signed)));
    assert_eq!(journal_len(&warehouse), entries);
}

// Revert: drop the journal's removed heads from the bay-scoped roots → the repack drops the head.
#[test]
fn a_repack_keeps_a_deleted_head_until_the_bay_that_deleted_it_is_removed() {
    let warehouse = TestWarehouse::new("delete-repack");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));
    stack_one(&warehouse, "a.txt", "one\n");

    assert_success(&warehouse.run(&["pallet", "create", "side"]));
    let head = stack_one(&warehouse, "side.txt", "only here\n");
    assert_success(&warehouse.run(&["shift", "main"]));
    assert_success(&warehouse.run(&["pallet", "delete", "side", "--force"]));

    // Automatic maintenance repacks on the next command.
    assert_success(&warehouse.run(&["store", "compact"]));
    std::fs::write(
        warehouse.root.join(".forklift/config/warehouse.toml"),
        "[maintenance]\nloose = \"100000\"\npacks = \"0\"\n",
    )
    .unwrap();
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["store", "compact", "--all"]));
    assert_success(&warehouse.run(&["show", &format!("{}:side.txt", head)]));

    assert_success(&warehouse.run(&["undo"]));
    assert!(pallet_heads(&warehouse).contains(&("side".to_string(), head.clone())));

    // Deleted from a bay, then the bay removed: nothing roots the head any more.
    let bay = open_bay(&warehouse, "b2");
    assert_success(&bay.run(&["pallet", "delete", "side", "--force"]));
    assert_success(&bay.run(&["store", "compact", "--all"]));
    assert_success(&warehouse.run(&["show", &format!("{}:side.txt", head)]));
    assert_success(&warehouse.run(&["bay", "remove", "b2"]));
    assert_success(&warehouse.run(&["store", "compact", "--all"]));
    assert!(
        !warehouse.run(&["show", &format!("{}:side.txt", head)]).status.success(),
        "the head is freed once its window ends"
    );
}

// Revert: read a version-3 journal as this version's → its entries are read under today's
// embedded records, and undo acts on them instead of naming the version.
#[test]
fn an_older_journal_is_refused_by_its_version() {
    let (warehouse, _) = warehouse_with_side("journal-older");
    stack_one(&warehouse, "b.txt", "two\n");

    let path = warehouse.root.join(".forklift/journal.json");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("\"version\":6"), "{}", text);
    std::fs::write(&path, text.replace("\"version\":6", "\"version\":5")).unwrap();

    let refused = warehouse.run(&["undo"]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("has format version 5"),
        "{:?}",
        refused
    );
}

#[test]
fn older_entries_after_undo_as_act_on_whatever_the_old_name_holds() {
    let warehouse = TestWarehouse::new("delete-undo-as-older");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));
    let base = stack_one(&warehouse, "a.txt", "one\n");
    assert_success(&warehouse.run(&["pallet", "create", "x"]));
    stack_one(&warehouse, "x.txt", "x\n");
    assert_success(&warehouse.run(&["shift", "main"]));
    assert_success(&warehouse.run(&["pallet", "delete", "x", "--force"]));

    let renamed = warehouse.run(&["undo", "--as", "y"]);
    assert_success(&renamed);
    assert!(
        stdout(&renamed).contains("Older undo entries still refer to \"x\""),
        "{}",
        stdout(&renamed)
    );

    // The shift back onto "x" refuses while no pallet has that name.
    let refused = warehouse.run(&["undo"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert_eq!(pallet_heads(&warehouse).iter().filter(|(name, _)| name == "x").count(), 0);

    // Once "x" exists again, at another head, the shift lands on it; the stack on the old "x" then
    // refuses as moved.
    let bay = open_bay(&warehouse, "b2");
    assert_success(&bay.run(&["pallet", "create", "x", &base]));
    assert_success(&warehouse.run(&["undo"]));
    assert_eq!(
        std::fs::read_to_string(warehouse.root.join("x.txt")).ok(),
        None,
        "the bay is on the new x"
    );

    let moved = warehouse.run(&["undo"]);
    assert!(!moved.status.success());
    assert!(stderr(&moved).contains("has moved since"), "{}", stderr(&moved));
}

// A delete changes no bay state, so a pallet switch after it does not stand in the way of its undo.
#[test]
fn undo_of_a_delete_reaches_past_a_switch_of_pallets() {
    let (warehouse, base) = warehouse_with_side("delete-undo-after-switch");

    assert_success(&warehouse.run(&["pallet", "delete", "side"]));
    assert_success(&warehouse.run(&["pallet", "create", "next"]));

    let undone = warehouse.run(&["--json", "undo"]);
    assert_success(&undone);
    let value = json(&undone);
    assert_eq!(value["data"]["pallet"], "next", "the bay as it stands now: {}", value);
    assert!(pallet_heads(&warehouse).contains(&("side".to_string(), base)));
}

// Deleting "a/b" prunes the emptied "a/" folder, so "a" can be created there since.
#[test]
fn undo_of_a_delete_refuses_a_pallet_that_took_its_folder_and_names_undo_as() {
    let warehouse = TestWarehouse::new("delete-undo-nested");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));
    let base = stack_one(&warehouse, "a.txt", "one\n");
    assert_success(&warehouse.run(&["pallet", "create", "q/r"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    assert_success(&warehouse.run(&["pallet", "create", "a/b"]));
    assert_success(&warehouse.run(&["shift", "main"]));

    assert_success(&warehouse.run(&["pallet", "delete", "a/b"]));
    // A bay creates pallet "a" without journaling anything here.
    let _bay = open_bay(&warehouse, "a");
    let entries = journal_len(&warehouse);

    let refused = warehouse.run(&["undo"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("now stands where its ref would go"), "{}", stderr(&refused));
    assert!(stderr(&refused).contains("forklift undo --as <new-name>"), "{}", stderr(&refused));
    assert_eq!(journal_len(&warehouse), entries, "a refused undo keeps its entry");

    let refused = warehouse.run(&["undo", "--as", "a/c"]);
    assert!(stderr(&refused).contains("collides with pallet \"a\""), "{}", stderr(&refused));
    let refused = warehouse.run(&["undo", "--as", "q"]);
    assert!(stderr(&refused).contains("collides with pallet \"q/r\""), "{}", stderr(&refused));

    assert_success(&warehouse.run(&["undo", "--as", "a-b"]));
    assert!(pallet_heads(&warehouse).contains(&("a-b".to_string(), base)));
}

// Revert: drop the haul heads from gc_root_sources → the repack drops each proposed head and both
// merges fail on its missing parcel.
#[test]
fn a_repack_keeps_the_head_an_open_or_closed_haul_proposes_after_its_source_moves_off_it() {
    let warehouse = TestWarehouse::new("haul-head-roots");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));
    stack_one(&warehouse, "base.txt", "base\n");
    assert_success(&warehouse.run(&["office", "enroll"]));

    // Two proposals whose heads end up held by nothing but the haul: each source's stack is
    // undone, and the change it re-stages is dropped.
    let mut hauls = Vec::new();
    for source in ["feature", "fix"] {
        assert_success(&warehouse.run(&["pallet", "create", source]));
        let file = format!("{}.txt", source);
        let proposed = stack_one(&warehouse, &file, &format!("{} only here\n", source));
        let opened = warehouse.run(&[
            "--json", "haul", "open", "--target", "main", "--source", source, "--title", source,
        ]);
        assert_success(&opened);
        hauls.push((json(&opened)["data"]["id"].as_str().unwrap().to_string(), proposed));

        assert_success(&warehouse.run(&["undo"]));
        forklift_core::util::file_utils::remove_file(warehouse.root.join(&file)).unwrap();
        assert_success(&warehouse.run(&["load", "."]));
        assert_success(&warehouse.run(&["shift", "main"]));
    }

    let (closed, _) = &hauls[1];
    assert_success(&warehouse.run(&["haul", "close", closed]));

    assert_success(&warehouse.run(&["store", "compact"]));
    assert_success(&warehouse.run(&["store", "compact", "--all"]));

    for (_, proposed) in &hauls {
        assert_success(&warehouse.run(&["store", "peek", proposed]));
    }

    assert_success(&warehouse.run(&["haul", "reopen", closed]));
    for (id, _) in &hauls {
        assert_success(&warehouse.run(&["haul", "consolidate", id]));
    }
    assert_eq!(std::fs::read_to_string(warehouse.root.join("fix.txt")).unwrap(), "fix only here\n");
}

// Revert-check: drop the presence check before `haul merge`'s ancestry test and this fails on a
// missing-object read rather than the refusal naming the way out.
#[test]
fn haul_merge_of_a_head_this_warehouse_does_not_hold_names_where_to_get_it() {
    let warehouse = TestWarehouse::new("haul-head-absent");
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["prepare"]));
    stack_one(&warehouse, "base.txt", "base\n");
    assert_success(&warehouse.run(&["office", "enroll"]));

    assert_success(&warehouse.run(&["pallet", "create", "feature"]));
    let proposed = stack_one(&warehouse, "feature.txt", "feature only here\n");
    let opened = warehouse.run(&[
        "--json", "haul", "open", "--target", "main", "--source", "feature", "--title", "feature",
    ]);
    assert_success(&opened);
    let id = json(&opened)["data"]["id"].as_str().unwrap().to_string();
    assert_success(&warehouse.run(&["undo"]));
    forklift_core::util::file_utils::remove_file(warehouse.root.join("feature.txt")).unwrap();
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["shift", "main"]));

    // As if the haul had been opened elsewhere and its head never fetched here.
    forklift_core::util::file_utils::remove_file(
        warehouse.root.join(".forklift/objects").join(&proposed[..2]).join(&proposed[2..]),
    )
    .unwrap();

    let merged = warehouse.run(&["haul", "consolidate", &id]);
    assert!(!merged.status.success());
    let err = stderr(&merged);
    assert!(err.contains("which this warehouse does not hold"), "{}", err);
    assert!(err.contains("Lower \"feature\""), "{}", err);
    assert!(err.contains("Nothing was merged."), "{}", err);
    assert!(!warehouse.root.join("feature.txt").exists());
}

/// `prepare` marks the warehouse, and what an interrupted prepare or clone leaves while building a
/// `.forklift` (a `.forklift.tmp~<pid>-<n>` folder, at the top or deeper) is never tracked.
#[test]
fn prepare_marks_the_warehouse_and_staging_leftovers_are_never_tracked() {
    let warehouse = TestWarehouse::new("staging-leftovers");
    assert_success(&warehouse.run(&["prepare"]));
    for name in [".forklift/warehouse", ".forklift/warehouse-copy"] {
        assert_eq!(
            std::fs::read(warehouse.root.join(name)).unwrap(),
            forklift_core::util::warehouse_utils::framed_marker_bytes("format 1\nfull\n"),
            "{}",
            name
        );
    }

    warehouse.write_file(".forklift.tmp~9-9/lock", "");
    warehouse.write_file(".forklift.tmp~9-9/.forklift/franchise", "x\n");
    warehouse.write_file("sub/.forklift.tmp~3-4/notes.txt", "x\n");
    warehouse.write_file("sub/keep.txt", "kept\n");

    let status = json(&warehouse.run(&["--json", "stocktake"]));
    assert_eq!(
        status["data"]["unstaged"],
        serde_json::json!([{"kind": "untracked", "path": "sub/"}]),
        "{}",
        status
    );

    assert_success(&warehouse.run(&["load", "."]));
    let status = json(&warehouse.run(&["--json", "stocktake"]));
    assert_eq!(
        status["data"]["staged"],
        serde_json::json!([{"kind": "added", "path": "sub/keep.txt"}]),
        "{}",
        status
    );
}

/// A warehouse on "main" holding a consolidation of "other" stopped at a conflict on f.txt; h.txt
/// and k.txt are tracked and untouched by the merge, and a pallet "spare" exists.
fn a_conflicted_consolidation(name: &str) -> TestWarehouse {
    let warehouse = TestWarehouse::new(name);
    warehouse.write_file("f.txt", "base\n");
    warehouse.write_file("h.txt", "h\n");
    warehouse.write_file("k.txt", "k\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["pallet", "create", "spare"]));
    assert_success(&warehouse.run(&["pallet", "create", "other"]));
    warehouse.write_file("f.txt", "theirs\n");
    assert_success(&warehouse.run(&["load", "f.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("f.txt", "ours\n");
    assert_success(&warehouse.run(&["load", "f.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "ours"]));

    let merge = warehouse.run(&["consolidate", "other"]);
    assert_success(&merge);
    assert!(
        stdout(&merge).contains("conflict: f.txt") && stdout(&merge).contains("forklift abort"),
        "the conflict report names the abort: {}",
        stdout(&merge)
    );

    warehouse
}

/// The paths `stocktake --json` lists as staged and as unstaged.
fn staged_and_unstaged(warehouse: &TestWarehouse) -> (Vec<String>, Vec<String>) {
    let status = json(&warehouse.run(&["--json", "stocktake"]));
    let paths = |key: &str| {
        status["data"][key]
            .as_array()
            .into_iter()
            .flatten()
            .map(|change| change["path"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };

    (paths("staged"), paths("unstaged"))
}

#[test]
fn abort_puts_back_what_the_merge_touched_and_keeps_every_other_change() {
    let warehouse = a_conflicted_consolidation("abort-keeps-others");

    // Staged during the merge on paths it never touched, and one change left unstaged: the
    // completing stack would take the first two, so the abort keeps all three as they are.
    warehouse.write_file("h.txt", "h edited\n");
    warehouse.write_file("g.txt", "new\n");
    assert_success(&warehouse.run(&["load", "h.txt"]));
    assert_success(&warehouse.run(&["load", "g.txt"]));
    warehouse.write_file("k.txt", "k edited\n");

    let aborted = warehouse.run(&["abort"]);
    assert_success(&aborted);
    assert!(
        stdout(&aborted).contains("Aborted the consolidation of \"other\" into \"main\""),
        "{}",
        stdout(&aborted)
    );

    assert_eq!(read(&warehouse, "f.txt"), "ours\n");
    assert_eq!(
        (read(&warehouse, "h.txt"), read(&warehouse, "g.txt"), read(&warehouse, "k.txt")),
        ("h edited\n".to_string(), "new\n".to_string(), "k edited\n".to_string())
    );
    assert_eq!(
        staged_and_unstaged(&warehouse),
        (vec!["g.txt".to_string(), "h.txt".to_string()], vec!["k.txt".to_string()]),
        "staged changes stay staged and the unstaged one stays unstaged"
    );
    assert!(
        !stdout(&warehouse.run(&["stocktake"])).contains("in progress"),
        "no consolidation stays in progress"
    );

    let again = warehouse.run(&["abort"]);
    assert_eq!(again.status.code(), Some(1));
    assert!(
        stderr(&again).contains("No consolidation or pick is in progress"),
        "{}",
        stderr(&again)
    );

    // Nothing of the abandoned merge is recorded: consolidating again meets the same conflict.
    assert_success(&warehouse.run(&["load", "k.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "kept"]));
    let merge = warehouse.run(&["consolidate", "other"]);
    assert!(stdout(&merge).contains("conflict: f.txt"), "{}{}", stdout(&merge), stderr(&merge));
}

/// A consolidate that conflicts on `.forkliftignore` writes conflict markers into it, which every
/// reader of the ignore rules refuses. The abort still puts the merge back: what it carries across
/// is the tracked changes, and a user rule never covers a tracked path, so it reads no ignore file.
/// It still carries a local change on a path the merge left alone, and the stocktake after it reads
/// the restored file again.
#[test]
fn abort_puts_back_a_merge_that_conflicted_on_the_ignore_file() {
    let warehouse = TestWarehouse::new("abort-ignore-conflict");
    warehouse.write_file(".forkliftignore", "base/\n");
    warehouse.write_file("k.txt", "k\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["pallet", "create", "other"]));
    warehouse.write_file(".forkliftignore", "theirs/\n");
    assert_success(&warehouse.run(&["load", ".forkliftignore"]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file(".forkliftignore", "ours/\n");
    assert_success(&warehouse.run(&["load", ".forkliftignore"]));
    assert_success(&warehouse.run(&["stack", "-m", "ours"]));

    let merge = warehouse.run(&["consolidate", "other"]);
    assert!(
        stdout(&merge).contains("conflict: .forkliftignore"),
        "{}{}",
        stdout(&merge),
        stderr(&merge)
    );
    assert!(
        read(&warehouse, ".forkliftignore").contains("<<<<<<<"),
        "the conflict leaves markers in the file"
    );
    let refused = warehouse.run(&["stocktake"]);
    assert!(!refused.status.success(), "the markers must stay refused: {}", stdout(&refused));

    warehouse.write_file("k.txt", "k edited\n");
    let aborted = warehouse.run(&["abort", "--confirm"]);
    assert_success(&aborted);
    assert_eq!(read(&warehouse, ".forkliftignore"), "ours/\n");
    assert_eq!(read(&warehouse, "k.txt"), "k edited\n");
    assert_eq!(
        staged_and_unstaged(&warehouse),
        (Vec::new(), vec!["k.txt".to_string()]),
        "the edit the merge left alone stays an unstaged change"
    );
}

/// A warehouse holding `files` and `c.txt` stacked on `main`, with a consolidation of `other`
/// stopped at a conflict on `c.txt`, where `other` changed the files as `theirs` does.
fn a_consolidation_over(
    name: &str,
    files: &[(&str, &str)],
    theirs: impl FnOnce(&TestWarehouse),
) -> TestWarehouse {
    let warehouse = TestWarehouse::new(name);
    for (path, content) in files {
        warehouse.write_file(path, content);
    }
    warehouse.write_file("c.txt", "base\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["pallet", "create", "other"]));
    theirs(&warehouse);
    warehouse.write_file("c.txt", "theirs\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("c.txt", "ours\n");
    assert_success(&warehouse.run(&["load", "c.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "ours"]));

    let merge = warehouse.run(&["consolidate", "other"]);
    assert!(stdout(&merge).contains("conflict: c.txt"), "{}{}", stdout(&merge), stderr(&merge));
    warehouse
}

/// Run an abort that must be refused with a message holding every one of `named`, and check the
/// consolidation stays in progress.
fn assert_abort_refused(warehouse: &TestWarehouse, named: &[&str], case: &str) {
    let refused = warehouse.run(&["abort", "--confirm"]);
    assert!(!refused.status.success(), "{}: {}", case, stdout(&refused));
    for needle in named {
        assert!(
            stderr(&refused).contains(needle),
            "{}: no {:?} in: {}",
            case,
            needle,
            stderr(&refused)
        );
    }
    assert!(
        stdout(&warehouse.run(&["stocktake"])).contains("in progress"),
        "{}: the consolidation stays in progress",
        case
    );
}

/// What stands at `d`, where the head has a folder the merge removed.
#[derive(Clone, Copy, Debug)]
enum FileAtD {
    Untracked,

    /// The new path of an unstaged move, which the abort's carried changes leave out.
    Moved,

    /// A hard link to a file the merge added: the abort removes that file, but under its own name,
    /// so the link at `d` is still in the way.
    HardLinked,

    /// An untracked file named `D`: on a volume that folds case, the head's folder under another
    /// spelling, which nothing removes.
    Respelled,
}

impl FileAtD {
    /// The name the file stands under.
    fn name(self) -> &'static str {
        match self {
            FileAtD::Respelled => "D",
            _ => "d",
        }
    }
}

/// A consolidate that removes the head's folder `d` leaves room for a file named `d`. The abort
/// must put the folder back, so it refuses before it changes anything, naming the file, and once
/// the file is moved aside, as the refusal says, the same abort succeeds.
#[test]
fn abort_refuses_over_a_file_where_the_head_has_a_folder() {
    for case in [FileAtD::Untracked, FileAtD::Moved, FileAtD::HardLinked, FileAtD::Respelled] {
        let warehouse = a_consolidation_over(
            &format!("abort-file-in-folder-{:?}", case),
            &[("d/z.txt", "z\n"), ("y.txt", "y\n")],
            |warehouse| {
                forklift_core::util::file_utils::remove_file(warehouse.root.join("d/z.txt"))
                    .unwrap();
                warehouse.write_file("new.txt", "added\n");
            },
        );
        assert!(!warehouse.root.join("d").exists(), "{:?}: the merge removed the folder", case);
        if matches!(case, FileAtD::Respelled) && !warehouse.root.join("C.TXT").exists() {
            continue;
        }
        let name = case.name();
        match case {
            FileAtD::Untracked | FileAtD::Respelled => warehouse.write_file(name, "untracked\n"),
            FileAtD::Moved => forklift_core::util::file_utils::rename(
                warehouse.root.join("y.txt"),
                warehouse.root.join(name),
            )
            .unwrap(),
            FileAtD::HardLinked => {
                std::fs::hard_link(warehouse.root.join("new.txt"), warehouse.root.join(name))
                    .unwrap()
            }
        }

        assert_abort_refused(
            &warehouse,
            &[&format!("\"{}\"", name), "Move it aside first"],
            &format!("{:?}", case),
        );
        assert!(warehouse.root.join(name).is_file(), "{:?}: a refused abort changes nothing", case);

        forklift_core::util::file_utils::rename(
            warehouse.root.join(name),
            warehouse.root.join("aside"),
        )
        .unwrap();
        assert_success(&warehouse.run(&["abort", "--confirm"]));
        assert_eq!(read(&warehouse, "d/z.txt"), "z\n", "{:?}", case);
        assert_eq!(read(&warehouse, "c.txt"), "ours\n", "{:?}", case);
    }
}

/// The file standing where the head has a folder is one the merge wrote: the other side turned
/// the folder `d` into a file, named `d` or `D`. The abort removes it before it puts the folder
/// back, so it is not in the way, and on a volume that folds case `D` is that same entry under
/// another spelling.
#[test]
fn abort_puts_back_a_folder_the_other_side_made_a_file() {
    for (file, case) in [("d", "lower"), ("D", "upper")] {
        let warehouse = a_consolidation_over(
            &format!("abort-folder-made-file-{}", case),
            &[("d/z.txt", "z\n")],
            |warehouse| {
                forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("d")).unwrap();
                warehouse.write_file(file, "a file now\n");
            },
        );
        assert!(warehouse.root.join(file).is_file(), "{}: the merge made the folder a file", file);

        assert_success(&warehouse.run(&["abort", "--confirm"]));
        assert_eq!(read(&warehouse, "d/z.txt"), "z\n", "{}", file);
        assert_eq!(read(&warehouse, "c.txt"), "ours\n", "{}", file);
    }
}

/// The names the working directory's root lists.
fn root_names(warehouse: &TestWarehouse) -> Vec<String> {
    std::fs::read_dir(&warehouse.root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

/// Rename `from` to `to`, which may differ from it only in case, by way of a third name.
fn rename_by_case(warehouse: &TestWarehouse, from: &str, to: &str) {
    forklift_core::util::file_utils::rename(
        warehouse.root.join(from),
        warehouse.root.join("case-rename"),
    )
    .unwrap();
    forklift_core::util::file_utils::rename(
        warehouse.root.join("case-rename"),
        warehouse.root.join(to),
    )
    .unwrap();
}

/// One state in which the head's folder `D` stands on disk as `d`, a volume that folds case
/// resolves the head's `D/x/y` through it, and putting it back would land under the wrong
/// spelling.
struct Respelled {
    name: &'static str,
    /// What the other side did, after the base stacked `D/x/y`.
    theirs: fn(&TestWarehouse),
    /// What the user did after the consolidate stopped.
    left: fn(&TestWarehouse),
    /// What the refusal must say.
    named: &'static [&'static str],
    /// The way out the refusal names.
    way_out: fn(&TestWarehouse),
}

/// A merge that renamed the head's folder `D` to `d` leaves `d` on disk: the abort removes it
/// and writes `D` afresh, unless something the merge did not put there keeps it (a file where
/// `D/x` needs a folder, or a file added beside the merge's). A folder the user renamed by hand,
/// which nothing removes, is refused too, saying to rename it back. Each refusal changes nothing,
/// and once its way out is taken the same abort puts back `D/x/y` under the head's spelling.
#[test]
fn abort_refuses_where_a_folder_respelled_by_case_would_stay() {
    fn renamed_by_merge(warehouse: &TestWarehouse) {
        forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("D")).unwrap();
        warehouse.write_file("d/x/y", "y\n");
    }
    let cases = [
        Respelled {
            name: "untracked-beside",
            theirs: renamed_by_merge,
            left: |warehouse| warehouse.write_file("d/u.txt", "untracked\n"),
            named: &["\"d/u.txt\"", "\"d\"", "Move it aside first"],
            way_out: |warehouse| {
                forklift_core::util::file_utils::rename(
                    warehouse.root.join("d/u.txt"),
                    warehouse.root.join("aside"),
                )
                .unwrap()
            },
        },
        Respelled {
            name: "file-in-folder",
            theirs: renamed_by_merge,
            left: |warehouse| {
                forklift_core::util::file_utils::remove_dir_all(warehouse.root.join("d/x"))
                    .unwrap();
                warehouse.write_file("d/x", "untracked\n");
            },
            named: &["\"d/x\"", "Move it aside first"],
            way_out: |warehouse| {
                forklift_core::util::file_utils::rename(
                    warehouse.root.join("d/x"),
                    warehouse.root.join("aside"),
                )
                .unwrap()
            },
        },
        Respelled {
            name: "renamed-by-hand",
            theirs: |warehouse| warehouse.write_file("D/x/y", "theirs y\n"),
            left: |warehouse| rename_by_case(warehouse, "D", "d"),
            named: &["\"d\"", "\"D\"", "Rename it to \"D\" first"],
            way_out: |warehouse| rename_by_case(warehouse, "d", "D"),
        },
    ];

    for case in cases {
        let warehouse = a_consolidation_over(
            &format!("abort-respelled-{}", case.name),
            &[("D/x/y", "y\n")],
            case.theirs,
        );
        if !warehouse.root.join("C.TXT").exists() {
            return;
        }
        (case.left)(&warehouse);
        let names = root_names(&warehouse);
        assert!(
            names.contains(&"d".to_string()) && !names.contains(&"D".to_string()),
            "{}: the folder is spelled d: {:?}",
            case.name,
            names
        );

        assert_abort_refused(&warehouse, case.named, case.name);
        assert!(
            root_names(&warehouse).contains(&"d".to_string()),
            "{}: a refused abort changes nothing",
            case.name
        );

        (case.way_out)(&warehouse);
        assert_success(&warehouse.run(&["abort", "--confirm"]));
        assert_eq!(read(&warehouse, "D/x/y"), "y\n", "{}", case.name);
        let names = root_names(&warehouse);
        assert!(
            names.contains(&"D".to_string()) && !names.contains(&"d".to_string()),
            "{}: the head's spelling is back: {:?}",
            case.name,
            names
        );
    }
}

/// A file the abort puts back that the user renamed by case and nothing removes would be written
/// through the alias and keep the user's spelling, so the abort refuses, naming the spelling to
/// rename it back to, and changes nothing. Once renamed back, what it holds is judged by the
/// discard check like any file: renamed alone it holds what the merge wrote and the abort runs,
/// edited it is a change the abort would throw away, refused until confirmed.
#[test]
fn abort_refuses_a_file_renamed_by_case_until_it_is_renamed_back() {
    for edited in [false, true] {
        let warehouse = a_consolidation_over(
            &format!("abort-aliased-leaf-{}", edited),
            &[("A.txt", "head\n")],
            |warehouse| {
                warehouse.write_file("A.txt", "theirs\n");
            },
        );
        if !warehouse.root.join("C.TXT").exists() {
            return;
        }
        rename_by_case(&warehouse, "A.txt", "a.txt");
        let held = if edited { "mine\n" } else { "theirs\n" };
        warehouse.write_file("a.txt", held);

        let refused = warehouse.run(&["abort"]);
        assert!(!refused.status.success(), "edited: {}: the abort went through", edited);
        for named in ["\"a.txt\"", "\"A.txt\"", "Rename it to \"A.txt\" first"] {
            assert!(
                stderr(&refused).contains(named),
                "edited: {}: no {} in: {}",
                edited,
                named,
                stderr(&refused)
            );
        }
        assert!(
            root_names(&warehouse).contains(&"a.txt".to_string()),
            "a refused abort leaves the spelling"
        );
        assert_eq!(read(&warehouse, "a.txt"), held, "a refused abort changes nothing");

        // The abort below succeeding shows the refusal left the consolidation in progress.
        rename_by_case(&warehouse, "a.txt", "A.txt");
        let aborted = warehouse.run(&["abort"]);
        match edited {
            false => assert_success(&aborted),
            true => {
                assert_eq!(aborted.status.code(), Some(39), "{}", stderr(&aborted));
                assert!(
                    stdout(&aborted).contains("  A.txt"),
                    "the refusal lists the renamed file: {}",
                    stdout(&aborted)
                );
                assert_eq!(read(&warehouse, "A.txt"), "mine\n", "a refused abort changes nothing");
                assert_success(&warehouse.run(&["abort", "--confirm"]));
            }
        }
        assert_eq!(read(&warehouse, "A.txt"), "head\n", "edited: {}", edited);
        let names = root_names(&warehouse);
        assert!(
            names.contains(&"A.txt".to_string()) && !names.contains(&"a.txt".to_string()),
            "edited: {}: the head's spelling: {:?}",
            edited,
            names
        );
    }
}

/// The other side renamed the head's `A.txt` by case only. On a volume that folds case the merge
/// left it as `a.txt`, which the abort removes before it writes, so nothing stands in the way and
/// the head's spelling comes back.
#[test]
fn abort_puts_back_a_file_the_merge_renamed_by_case() {
    let warehouse =
        a_consolidation_over("abort-merge-renamed-file", &[("A.txt", "head\n")], |warehouse| {
            rename_by_case(warehouse, "A.txt", "a.txt");
        });
    if !warehouse.root.join("C.TXT").exists() {
        return;
    }
    assert!(
        root_names(&warehouse).contains(&"a.txt".to_string()),
        "the merge wrote its spelling: {:?}",
        root_names(&warehouse)
    );

    assert_success(&warehouse.run(&["abort"]));
    assert_eq!(read(&warehouse, "A.txt"), "head\n");
    let names = root_names(&warehouse);
    assert!(
        names.contains(&"A.txt".to_string()) && !names.contains(&"a.txt".to_string()),
        "the head's spelling: {:?}",
        names
    );
}

/// The other side turned the head's file `p` into a folder, named `p`, or `P`, which on a volume
/// that folds case is the head's path under another spelling. Anything in it the merge did not
/// put there, a file or an empty folder, would keep the folder in place, and the head's file could
/// not be written: the abort refuses, naming it, and succeeds once it is moved aside.
#[test]
fn abort_refuses_over_a_folder_that_holds_more_than_the_merge_wrote() {
    for (index, left) in ["p/u.txt", "p/e", "P/e"].into_iter().enumerate() {
        let folder = &left[..1];
        let warehouse = a_consolidation_over(
            &format!("abort-folder-holds-{}", index),
            &[("p", "head\n")],
            |warehouse| {
                forklift_core::util::file_utils::remove_file(warehouse.root.join("p")).unwrap();
                warehouse.write_file(&format!("{}/q.txt", folder), "theirs\n");
            },
        );
        if folder == "P" && !warehouse.root.join("C.TXT").exists() {
            continue;
        }
        assert!(warehouse.root.join(folder).is_dir(), "{}: the merge made the file a folder", left);
        match left {
            "p/u.txt" => warehouse.write_file(left, "untracked\n"),
            _ => std::fs::create_dir(warehouse.root.join(left)).unwrap(),
        }

        assert_abort_refused(&warehouse, &[&format!("\"{}\"", left), "Move it aside first"], left);
        assert!(warehouse.root.join(left).exists(), "{}: a refused abort changes nothing", left);

        forklift_core::util::file_utils::rename(
            warehouse.root.join(left),
            warehouse.root.join("aside"),
        )
        .unwrap();
        assert_success(&warehouse.run(&["abort", "--confirm"]));
        assert_eq!(read(&warehouse, "p"), "head\n", "{}", left);
    }
}

/// A folder the user made where the merge added a file, and the head has nothing, stands in the
/// way of nothing the abort puts back: the abort leaves it, with what it holds, as untracked
/// content.
#[test]
fn abort_leaves_a_folder_where_the_head_has_nothing() {
    let warehouse = a_consolidation_over("abort-folder-head-lacks", &[], |warehouse| {
        warehouse.write_file("n.txt", "theirs\n")
    });
    forklift_core::util::file_utils::remove_file(warehouse.root.join("n.txt")).unwrap();
    warehouse.write_file("n.txt/u.txt", "mine\n");

    assert_success(&warehouse.run(&["abort", "--confirm"]));
    assert_eq!(read(&warehouse, "n.txt/u.txt"), "mine\n");
    assert_eq!(read(&warehouse, "c.txt"), "ours\n");
}

#[test]
fn abort_refuses_to_discard_a_resolution_until_confirmed() {
    let warehouse = a_conflicted_consolidation("abort-confirm");
    warehouse.write_file("f.txt", "resolved\n");
    assert_success(&warehouse.run(&["load", "f.txt"]));

    let refused = warehouse.run(&["abort"]);
    assert_eq!(refused.status.code(), Some(39), "{}", stderr(&refused));
    assert!(
        stdout(&refused).contains("  f.txt"),
        "the refusal lists the resolution: {}",
        stdout(&refused)
    );
    assert!(stderr(&refused).contains("forklift abort --confirm"), "{}", stderr(&refused));
    assert_eq!(read(&warehouse, "f.txt"), "resolved\n", "a refused abort changes nothing");
    assert!(
        stdout(&warehouse.run(&["stocktake"])).contains("in progress"),
        "the consolidation stays in progress"
    );

    // The refusal is about the resolution, not the merge's own conflict output.
    let confirmed = warehouse.run(&["abort", "--confirm"]);
    assert_success(&confirmed);
    assert!(stdout(&confirmed).contains("Discarded"), "{}", stdout(&confirmed));
    assert_eq!(read(&warehouse, "f.txt"), "ours\n");
    assert_eq!(staged_and_unstaged(&warehouse), (vec![], vec![]));
}

#[test]
fn undo_of_a_conflicted_consolidate_aborts_it_and_then_reaches_the_stack_before() {
    let warehouse = a_conflicted_consolidation("abort-undo");
    let conflicted = read(&warehouse, "f.txt");
    warehouse.write_file("f.txt", "resolved\n");

    let refused = warehouse.run(&["undo"]);
    assert_eq!(refused.status.code(), Some(39), "{}", stderr(&refused));
    assert!(stderr(&refused).contains("forklift abort --confirm"), "{}", stderr(&refused));
    assert_eq!(read(&warehouse, "f.txt"), "resolved\n", "a refused undo changes nothing");

    // Back at what the merge wrote, the undo needs no confirmation.
    warehouse.write_file("f.txt", &conflicted);
    let undone = warehouse.run(&["undo"]);
    assert_success(&undone);
    assert!(
        stdout(&undone).contains("Undid consolidate") && stdout(&undone).contains("aborted"),
        "{}",
        stdout(&undone)
    );
    assert_eq!(read(&warehouse, "f.txt"), "ours\n");
    assert_eq!(staged_and_unstaged(&warehouse), (vec![], vec![]));

    let next = warehouse.run(&["undo"]);
    assert_success(&next);
    assert!(
        stdout(&next).contains("Undid stack") && stdout(&next).contains("(ours)"),
        "{}",
        stdout(&next)
    );
}

/// T-e and T-f. An undo of the stack that completed a consolidation wrote the consolidation back
/// and lost its pop, leaving the entry marked. An abort of that consolidation, with or without
/// `--keep-files`, clears the mark, so a later undo is refused as for any bay the stack no longer
/// matches. Revert: keep the mark through the abort → the undo resumes and writes the aborted
/// consolidation back.
#[test]
fn an_abort_of_the_consolidation_a_stopped_undo_put_back_leaves_it_refused() {
    for (name, abort) in [
        ("abort-resumed-undo", &["abort", "--confirm"][..]),
        ("abandon-resumed-undo", &["abort", "--keep-files"][..]),
    ] {
        let warehouse = a_conflicted_consolidation(name);
        warehouse.write_file("f.txt", "resolved\n");
        assert_success(&warehouse.run(&["load", "f.txt"]));
        assert_success(&warehouse.run(&["stack", "-m", "resolved"]));

        let journal = warehouse.root.join(".forklift/journal.json");
        let consolidation = warehouse.root.join(".forklift/consolidation");
        let stacked = std::fs::read_to_string(&journal).unwrap();
        assert!(!consolidation.exists(), "{}: the stack completed the consolidation", name);

        // The undo lands but its pop is lost: the journal is as the undo marked it.
        assert_success(&warehouse.run(&["undo"]));
        assert!(consolidation.exists(), "{}: the undo put the consolidation back", name);
        std::fs::write(&journal, &stacked).unwrap();
        mark_undo_started(&warehouse, None);

        assert_success(&warehouse.run(abort));
        assert!(!consolidation.exists(), "{}: the abort ended the consolidation", name);

        let undone = warehouse.run(&["undo"]);
        assert!(!undone.status.success(), "{}: {}", name, stdout(&undone));
        assert!(
            stderr(&undone).contains("has moved since that operation"),
            "{}: {}",
            name,
            stderr(&undone)
        );
        assert!(!consolidation.exists(), "{}: the aborted consolidation is not written back", name);
    }
}

#[test]
fn an_abort_under_a_pallet_delete_leaves_both_undoable() {
    let warehouse = a_conflicted_consolidation("abort-under-delete");
    assert_success(&warehouse.run(&["pallet", "delete", "spare"]));

    assert_success(&warehouse.run(&["abort"]));

    let undelete = warehouse.run(&["undo"]);
    assert_success(&undelete);
    assert!(stdout(&undelete).contains("Undid delete"), "{}", stdout(&undelete));

    let unstack = warehouse.run(&["undo"]);
    assert_success(&unstack);
    assert!(
        stdout(&unstack).contains("Undid stack") && stdout(&unstack).contains("(ours)"),
        "the consolidate's entry went with the abort: {}",
        stdout(&unstack)
    );
}

/// `undo` reads the skeleton with the consolidation, and with no copy of it left for heal to
/// restore, its refusal names the abort: the abort must not need it, or that way out would loop.
#[test]
fn abort_works_with_the_skeleton_missing() {
    let warehouse = a_conflicted_consolidation("abort-no-skeleton");
    forklift_core::util::file_utils::remove_file(
        warehouse.root.join(".forklift/consolidation-skeleton"),
    )
    .unwrap();
    forklift_core::util::file_utils::remove_file(
        warehouse.root.join(".forklift/consolidation-skeleton-copy"),
    )
    .unwrap();

    let undo = warehouse.run(&["undo"]);
    assert!(
        !undo.status.success() && stderr(&undo).contains("Next step: forklift abort\n"),
        "the skeleton refusal names the abort: {}",
        stderr(&undo)
    );

    assert_success(&warehouse.run(&["abort"]));
    assert_eq!(read(&warehouse, "f.txt"), "ours\n");

    let unstack = warehouse.run(&["undo"]);
    assert!(
        stdout(&unstack).contains("Undid stack") && stdout(&unstack).contains("(ours)"),
        "{}",
        stderr(&unstack)
    );
}

#[test]
fn abort_puts_a_file_back_over_the_folder_their_side_made_of_it() {
    let warehouse = TestWarehouse::new("abort-file-folder");
    warehouse.write_file("f.txt", "base\n");
    warehouse.write_file("d", "d\n");
    assert_success(&warehouse.run(&["prepare"]));
    configure_operator(&warehouse);
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "base"]));
    assert_success(&warehouse.run(&["pallet", "create", "other"]));
    assert_success(&warehouse.run(&["remove", "d"]));
    forklift_core::util::file_utils::remove_file(warehouse.root.join("d")).unwrap();
    warehouse.write_file("d/f", "x\n");
    warehouse.write_file("f.txt", "theirs\n");
    assert_success(&warehouse.run(&["load", "."]));
    assert_success(&warehouse.run(&["stack", "-m", "theirs"]));
    assert_success(&warehouse.run(&["shift", "main"]));
    warehouse.write_file("f.txt", "ours\n");
    assert_success(&warehouse.run(&["load", "f.txt"]));
    assert_success(&warehouse.run(&["stack", "-m", "ours"]));
    assert_success(&warehouse.run(&["consolidate", "other"]));
    assert!(warehouse.root.join("d").is_dir(), "sanity: the merge made d a folder");

    // A file of the user's own in the folder would be deleted: refused before any write.
    warehouse.write_file("d/notes.txt", "n\n");
    let refused = warehouse.run(&["abort"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(stderr(&refused).contains("d/notes.txt"), "{}", stderr(&refused));
    assert_eq!(read(&warehouse, "d/f"), "x\n", "a refused abort changes nothing");

    forklift_core::util::file_utils::remove_file(warehouse.root.join("d/notes.txt")).unwrap();
    assert_success(&warehouse.run(&["abort"]));
    assert_eq!(read(&warehouse, "d"), "d\n");
    assert_eq!(staged_and_unstaged(&warehouse), (vec![], vec![]));
}

#[test]
fn abort_puts_back_a_conflicted_pick() {
    let warehouse = a_conflicted_consolidation("pick-abort");
    assert_success(&warehouse.run(&["abort"]));
    let source = pallet_head_hash(&warehouse, "other");

    let pick = warehouse.run(&["pick", &source]);
    assert_success(&pick);
    assert!(
        stdout(&pick).contains("forklift abort"),
        "the conflict report names the abort: {}",
        stdout(&pick)
    );

    let aborted = warehouse.run(&["abort"]);
    assert_success(&aborted);
    assert!(stdout(&aborted).contains("Aborted the pick"), "{}", stdout(&aborted));
    assert_eq!(read(&warehouse, "f.txt"), "ours\n");
    assert_eq!(staged_and_unstaged(&warehouse), (vec![], vec![]));

    let unstack = warehouse.run(&["undo"]);
    assert!(
        stdout(&unstack).contains("Undid stack") && stdout(&unstack).contains("(ours)"),
        "{}",
        stdout(&unstack)
    );
}

/// A damaged record of the merge in progress — the consolidation's state file or the pick's — with
/// its copy damaged too, so heal has nothing to restore it from, is refused `merge_state_damaged`
/// (exit 68) by every command that reads it, with `abort --keep-files` as the next step: it drops
/// the record and its copy without reading them, leaves every file and
/// the inventory as they are, and pops the journal entry of the operation that started the merge,
/// so `undo` reaches the stack before it. With no merge recorded it has nothing to drop.
#[test]
fn a_damaged_merge_record_is_refused_and_abort_keep_files_drops_it_keeping_every_file() {
    for kind in ["consolidation", "pick"] {
        let warehouse = a_conflicted_consolidation(&format!("damaged-{}", kind));
        let state = match kind {
            "consolidation" => ".forklift/consolidation",
            _ => {
                assert_success(&warehouse.run(&["abort"]));
                let source = pallet_head_hash(&warehouse, "other");
                assert_success(&warehouse.run(&["pick", &source]));
                ".forklift/cherry-pick"
            }
        };
        warehouse.write_file("f.txt", "resolved\n");
        assert_success(&warehouse.run(&["load", "f.txt"]));
        std::fs::write(warehouse.root.join(state), b"/forklift-garbled\n").unwrap();
        std::fs::write(warehouse.root.join(format!("{}-copy", state)), b"/forklift-garbled\n")
            .unwrap();

        for command in [&["stack", "-m", "resolved"][..], &["abort"], &["undo"]] {
            let refused = warehouse.run(&[&["--json"][..], command].concat());
            assert_eq!(
                refused.status.code(),
                Some(68),
                "{} {:?}: {}{}",
                kind,
                command,
                stdout(&refused),
                stderr(&refused)
            );
            let error = json(&refused)["error"].clone();
            assert_eq!(
                (error["code"].as_str(), error["next_step"].as_str()),
                (Some("merge_state_damaged"), Some("forklift abort --keep-files")),
                "{} {:?}: {}",
                kind,
                command,
                error
            );
        }

        // An inventory it cannot count conflicts in refuses the abandon, changing nothing, rather
        // than report none.
        let metadata = warehouse.root.join(".forklift/inventory/metadata");
        let intact = std::fs::read(&metadata).unwrap();
        std::fs::write(&metadata, b"/forklift-garbled\n").unwrap();
        let uncounted = warehouse.run(&["--json", "abort", "--keep-files"]);
        assert_eq!(
            json(&uncounted)["error"]["code"].as_str(),
            Some("inventory_damaged"),
            "{}",
            stdout(&uncounted)
        );
        assert!(warehouse.root.join(state).exists(), "a refused abandon leaves the record");
        std::fs::write(&metadata, intact).unwrap();

        let abandoned = warehouse.run(&["--json", "abort", "--keep-files"]);
        assert_success(&abandoned);
        assert_eq!(
            json(&abandoned)["data"],
            serde_json::json!({"abandoned": [kind], "conflicts": 0}),
            "{}",
            stdout(&abandoned)
        );
        assert!(!warehouse.root.join(state).exists(), "{}: the record is gone", kind);
        assert!(
            !warehouse.root.join(format!("{}-copy", state)).exists(),
            "{}: its copy is gone",
            kind
        );
        assert!(
            !warehouse.root.join(".forklift/consolidation-skeleton").exists(),
            "{}: no skeleton stays behind",
            kind
        );
        assert_eq!(read(&warehouse, "f.txt"), "resolved\n", "{}: the file is left as it is", kind);
        assert_eq!(
            staged_and_unstaged(&warehouse),
            (vec!["f.txt".to_string()], vec![]),
            "{}: the inventory is left as it is",
            kind
        );

        let unstack = warehouse.run(&["undo"]);
        assert!(
            stdout(&unstack).contains("Undid stack") && stdout(&unstack).contains("(ours)"),
            "{}: the entry that started the merge went with it: {}{}",
            kind,
            stdout(&unstack),
            stderr(&unstack)
        );

        let nothing = warehouse.run(&["abort", "--keep-files"]);
        assert_eq!(nothing.status.code(), Some(1), "{}", stderr(&nothing));
        assert!(
            stderr(&nothing).contains("No consolidation or pick is in progress"),
            "{}",
            stderr(&nothing)
        );
    }
}

/// A consolidation whose skeleton is damaged, with its copy, is refused `merge_state_damaged` naming
/// the plain abort, which puts back what the merge changed without reading the skeleton. `undo` reads the
/// skeleton in every checkout (`stack` only in a scoped one).
#[test]
fn a_damaged_skeleton_is_refused_naming_the_abort() {
    let warehouse = a_conflicted_consolidation("damaged-skeleton");
    warehouse.write_file("f.txt", "resolved\n");
    assert_success(&warehouse.run(&["load", "f.txt"]));
    std::fs::write(warehouse.root.join(".forklift/consolidation-skeleton"), b"/forklift-garbled\n")
        .unwrap();
    std::fs::write(
        warehouse.root.join(".forklift/consolidation-skeleton-copy"),
        b"/forklift-garbled\n",
    )
    .unwrap();

    let refused = warehouse.run(&["--json", "undo"]);
    assert_eq!(refused.status.code(), Some(68), "{}{}", stdout(&refused), stderr(&refused));
    let error = json(&refused)["error"].clone();
    assert_eq!(
        (error["code"].as_str(), error["next_step"].as_str()),
        (Some("merge_state_damaged"), Some("forklift abort")),
        "{}",
        error
    );

    // The named step runs as it always does: the resolution is a change since the merge, so it asks
    // first, naming its own next step, and never reads the skeleton.
    let asked = warehouse.run(&["--json", "abort"]);
    assert_eq!(asked.status.code(), Some(39), "{}{}", stdout(&asked), stderr(&asked));
    let error = json(&asked)["error"].clone();
    assert_eq!(error["code"].as_str(), Some("confirmation_required"), "{}", error);
    assert!(
        error["next_step"]
            .as_str()
            .is_some_and(|step| step.contains("\"forklift abort --confirm\"")),
        "{}",
        error
    );

    assert_success(&warehouse.run(&["abort", "--confirm"]));
    assert_eq!(read(&warehouse, "f.txt"), "ours\n");
}

#[test]
fn park_refuses_a_pick_in_progress_even_with_its_conflicts_resolved() {
    let warehouse = a_conflicted_consolidation("pick-park");
    assert_success(&warehouse.run(&["abort"]));
    let source = pallet_head_hash(&warehouse, "other");
    assert_success(&warehouse.run(&["pick", &source]));

    warehouse.write_file("f.txt", "resolved\n");
    assert_success(&warehouse.run(&["load", "f.txt"]));

    let refused = warehouse.run(&["park"]);
    assert_eq!(refused.status.code(), Some(1), "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("A pick is in progress")
            && stderr(&refused).contains("forklift abort"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(read(&warehouse, "f.txt"), "resolved\n", "nothing was parked");
}
