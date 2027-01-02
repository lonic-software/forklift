//! End-to-end tests of `forklift git mirror` and lift's mirror trigger (DESIGN.html §9.8): a real
//! `forklift-server` as the Forklift remote, a bare git repository as the mirror, and the real CLI.
//!
//! Every git call the tests make themselves, and every forklift run, ignores the machine's system
//! and global git configuration, so a developer's hooks path or credential helper cannot steer a
//! run.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use forklift_core::globals::StorageRootScope;
use forklift_core::util::gc_utils;

#[cfg(unix)]
const FORKLIFT: &str = env!("CARGO_BIN_EXE_forklift");

use crate::common;
use common::{ServerProcess, forklift_command, server_binary};

/// The git config file every launch here reads as its global one: none.
const NO_CONFIG: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

/// A scratch area for one test: warehouses, the server root, the git mirror and the shared
/// operator configuration all live under it, and it is deleted when the test ends.
struct TestArea {
    root: PathBuf,
}

impl TestArea {
    fn new(name: &str) -> TestArea {
        let root =
            std::env::temp_dir().join(format!("forklift-mirror-{}-{}", name, std::process::id()));

        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        TestArea { root }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    /// The environment of every forklift run in the area.
    fn forklift_in(&self, dir: &Path) -> Command {
        let mut command = forklift_command();
        command
            .current_dir(dir)
            .env("FORKLIFT_GLOBAL_CONFIG", self.path("area-global.toml"))
            .env("FORKLIFT_KEYS_DIR", self.path("shared-keys"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", NO_CONFIG);
        command
    }

    fn forklift(&self, relative_dir: &str, args: &[&str]) -> Output {
        self.forklift_in(&self.path(relative_dir)).args(args).output().unwrap()
    }

    fn forklift_ok(&self, relative_dir: &str, args: &[&str]) -> Output {
        let output = self.forklift(relative_dir, args);
        assert_success(&output);
        output
    }

    /// Run a command under `--json` that must succeed, returning its `data`.
    fn json(&self, relative_dir: &str, args: &[&str]) -> serde_json::Value {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        let output = self.forklift_ok(relative_dir, &all);

        serde_json::from_str::<serde_json::Value>(&stdout(&output)).unwrap()["data"].clone()
    }

    fn write_file(&self, relative_path: &str, content: &str) {
        let path = self.path(relative_path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// Write a file, load it and stack a parcel in a warehouse of the area.
    fn stack(&self, dir: &str, file: &str, content: &str, description: &str) {
        self.write_file(&format!("{}/{}", dir, file), content);
        self.forklift_ok(dir, &["load", "."]);
        self.forklift_ok(dir, &["stack", "-m", description]);
    }

    /// Lift under `--json`, returning lift's `data`.
    fn lift(&self, dir: &str) -> serde_json::Value {
        self.json(dir, &["lift"])
    }
}

impl Drop for TestArea {
    fn drop(&mut self) {
        let _ = forklift_core::util::file_utils::remove_dir_all(&self.root);
    }
}

/// A running forklift-server over a bare warehouse in the test area.
struct Server {
    _process: ServerProcess,
    url: String,
}

impl Server {
    fn start(area: &TestArea) -> Server {
        let root = area.path("server-root");
        let root = root.to_str().unwrap();

        let prepared = Command::new(server_binary())
            .env("FORKLIFT_FSYNC", "0")
            .args(["prepare", "--root", root])
            .output()
            .unwrap();
        assert_success(&prepared);

        let mut process = ServerProcess::new(
            Command::new(server_binary())
                .env("FORKLIFT_FSYNC", "0")
                .args(["serve", "--root", root, "--addr", "127.0.0.1:0", "--open"])
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );

        let mut line = String::new();
        BufReader::new(process.child().stdout.take().unwrap()).read_line(&mut line).unwrap();
        let url = line.trim().rsplit(' ').next().unwrap().to_string();
        assert!(url.starts_with("http://"), "unexpected startup line: {}", line);

        Server { _process: process, url }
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

/// git in `dir`, with no system or global configuration.
fn git(dir: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", NO_CONFIG)
        .env("GIT_AUTHOR_NAME", "Git Hand")
        .env("GIT_AUTHOR_EMAIL", "hand@git")
        .env("GIT_COMMITTER_NAME", "Git Hand")
        .env("GIT_COMMITTER_EMAIL", "hand@git")
        .output()
        .unwrap()
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let output = git(dir, args);
    assert_success(&output);
    stdout(&output).trim().to_string()
}

/// Write a raw commit object into the repository at `dir`, returning its hash.
fn write_commit(dir: &Path, tree: &str, parents: &[&str], message: &str) -> String {
    let mut object = format!("tree {}\n", tree);
    for parent in parents {
        object.push_str(&format!("parent {}\n", parent));
    }
    object.push_str("author Git Hand <hand@git> 1700000000 +0000\n");
    object.push_str("committer Git Hand <hand@git> 1700000000 +0000\n\n");
    object.push_str(message);

    let mut child = Command::new("git")
        .args(["hash-object", "-t", "commit", "-w", "--literally", "--stdin"])
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", NO_CONFIG)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(object.as_bytes()).unwrap();
    let output = child.wait_with_output().unwrap();
    assert_success(&output);

    stdout(&output).trim().to_string()
}

/// The tip of a branch in a git repository, if it has one.
fn tip(repo: &Path, branch: &str) -> Option<String> {
    let output = git(repo, &["rev-parse", "--verify", "-q", &format!("refs/heads/{}", branch)]);
    output.status.success().then(|| stdout(&output).trim().to_string())
}

/// The last line of a commit's message, read from the raw object.
fn last_line(repo: &Path, commit: &str) -> String {
    let raw = git_ok(repo, &["cat-file", "commit", commit]);
    raw.lines().last().unwrap().to_string()
}

fn parcel_line(parcel: &str) -> String {
    format!("Forklift-Parcel: {} export/1", parcel)
}

/// A server, warehouse "a" holding one lifted parcel, and an empty bare git repository at
/// "git.git" that "a" mirrors to. The first lift runs before mirror.url is set, so git is empty.
struct Fixture {
    area: TestArea,
    server: Server,
    git: PathBuf,
    first: String,
}

impl Fixture {
    fn new(name: &str) -> Fixture {
        let area = TestArea::new(name);
        let server = Server::start(&area);

        prepare_warehouse(&area, "a", &server.url);
        area.stack("a", "code.txt", "v1\n", "first");
        let first = area.lift("a")["head"].as_str().unwrap().to_string();

        let git = area.path("git.git");
        git_ok(&area.root, &["init", "-q", "--bare", "git.git"]);
        area.forklift_ok("a", &["config", "set", "mirror.url", git.to_str().unwrap()]);

        Fixture { area, server, git, first }
    }

    /// A clone of the server at `name`, mirroring nowhere.
    fn franchise(&self, name: &str) {
        self.area.forklift_ok(".", &["clone", &self.server.url, name]);
    }

    fn mirror_dir(&self, warehouse: &str) -> PathBuf {
        self.area.path(warehouse).join(".forklift").join("mirror.git")
    }

    fn roots_record(&self, warehouse: &str) -> PathBuf {
        self.area.path(warehouse).join(".forklift").join("mirror-roots")
    }
}

fn prepare_warehouse(area: &TestArea, name: &str, remote_url: &str) {
    std::fs::create_dir_all(area.path(name)).unwrap();

    area.forklift_ok(name, &["prepare"]);
    area.forklift_ok(
        name,
        &["config", "set", "--global", "operator.identifier", "tester@forklift"],
    );
    area.forklift_ok(name, &["config", "set", "remote.url", remote_url]);
}

/// The one outcome of a `--json mirror` run that succeeded, for `pallet`.
fn outcome<'a>(report: &'a serde_json::Value, pallet: &str) -> &'a serde_json::Value {
    report["pallets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["pallet"] == pallet)
        .unwrap_or_else(|| panic!("no outcome for \"{}\": {}", pallet, report))
}

/// The entries of a roots record, pallet to parcel.
fn record_entries(path: &Path) -> Vec<(String, String)> {
    let bytes = std::fs::read(path).unwrap();
    let text = std::str::from_utf8(forklift_core::util::record_utils::without_digest_line(&bytes))
        .unwrap();
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("/forklift-mirror-roots 2"), "{}", text);

    lines
        .map(|line| {
            let (pallet, parcel) = line.split_once(' ').unwrap();
            (pallet.to_string(), parcel.to_string())
        })
        .collect()
}

/// Install an executable hook in a git repository.
#[cfg(unix)]
fn install_hook(repo: &Path, name: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;

    let hooks = repo.join("hooks");
    std::fs::create_dir_all(&hooks).unwrap();
    let path = hooks.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{}", body)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A shell line that runs forklift in a warehouse of the area, with the area's environment and
/// none of the variables git sets for the hook running it.
#[cfg(unix)]
fn forklift_line(area: &TestArea, dir: &str, args: &str) -> String {
    format!(
        "(unset $(env | sed -n 's/^\\(GIT_[A-Za-z_]*\\)=.*/\\1/p'); cd '{}' && FORKLIFT_FSYNC=0 \
        FORKLIFT_GLOBAL_CONFIG='{}' FORKLIFT_KEYS_DIR='{}' GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
        HOME='{}' '{}' {}) >> '{}' 2>&1\n",
        area.path(dir).display(),
        area.path("area-global.toml").display(),
        area.path("shared-keys").display(),
        area.root.display(),
        FORKLIFT,
        args,
        area.path("hook.log").display(),
    )
}

/// Memo test 2: a second run with nothing new pushes nothing.
///
/// Revert: classify `G == N` as a push → the run reports "pushed".
#[test]
fn an_idle_run_pushes_nothing() {
    let fixture = Fixture::new("idle");
    let area = &fixture.area;

    let first = area.json("a", &["git", "mirror"]);
    assert_eq!(outcome(&first, "main")["status"], "pushed", "{}", first);
    let pushed = tip(&fixture.git, "main").unwrap();

    let second = area.json("a", &["git", "mirror"]);
    assert_eq!(outcome(&second, "main")["status"], "up_to_date", "{}", second);
    assert_eq!(outcome(&second, "main")["exported"], 0, "{}", second);
    assert_eq!(tip(&fixture.git, "main").unwrap(), pushed);
}

/// Memo test 3: a lift advances git by exactly one fast-forward commit, whose last line names the
/// lifted parcel and this build's layout.
///
/// Revert: drop the lift trigger → git does not move; export from scratch → `exported` is 2.
#[test]
fn a_lift_advances_git_by_one_fast_forward_naming_its_parcel() {
    let fixture = Fixture::new("one-parcel");
    let area = &fixture.area;

    area.forklift_ok("a", &["git", "mirror"]);
    let before = tip(&fixture.git, "main").unwrap();
    assert_eq!(last_line(&fixture.git, &before), parcel_line(&fixture.first));

    area.stack("a", "code.txt", "v2\n", "second");
    let lifted = area.lift("a");
    let head = lifted["head"].as_str().unwrap();
    assert_eq!(lifted["mirror"]["status"], "pushed", "{}", lifted);
    assert_eq!(lifted["mirror"]["exported"], 1, "{}", lifted);

    let after = tip(&fixture.git, "main").unwrap();
    assert_eq!(
        git_ok(&fixture.git, &["rev-list", "--count", &format!("{}..{}", before, after)]),
        "1"
    );
    assert_eq!(git_ok(&fixture.git, &["rev-parse", &format!("{}^", after)]), before);
    assert_eq!(last_line(&fixture.git, &after), parcel_line(head));
}

/// Memo test 4: a commit made on git's branch is never overwritten. The next lift's export is a
/// sibling of it, so the pallet is refused as diverged, naming the commit.
///
/// Revert: push with `--force` → git's branch moves to the export.
#[test]
fn a_foreign_commit_on_the_git_branch_is_a_divergence_and_stays() {
    let fixture = Fixture::new("divergence");
    let area = &fixture.area;

    area.forklift_ok("a", &["git", "mirror"]);
    let mirrored = tip(&fixture.git, "main").unwrap();
    let tree = git_ok(&fixture.git, &["rev-parse", &format!("{}^{{tree}}", mirrored)]);
    let foreign = write_commit(&fixture.git, &tree, &[&mirrored], "Made in git\n");
    git_ok(&fixture.git, &["update-ref", "refs/heads/main", &foreign]);

    area.stack("a", "code.txt", "v2\n", "second");
    let lifted = area.lift("a");
    assert_eq!(lifted["mirror"]["status"], "diverged", "{}", lifted);
    assert!(lifted["mirror"]["message"].as_str().unwrap().contains(&foreign), "{}", lifted);
    assert_eq!(tip(&fixture.git, "main").unwrap(), foreign);

    // An explicit run fails, and its JSON error still carries the report.
    let explicit = area.forklift("a", &["--json", "git", "mirror"]);
    assert_eq!(explicit.status.code(), Some(33), "{}", stdout(&explicit));
    let document: serde_json::Value = serde_json::from_str(&stdout(&explicit)).unwrap();
    assert_eq!(document["error"]["code"], "mirror_incomplete", "{}", document);
    let details = &document["error"]["details"];
    assert_eq!(details["url"], fixture.git.to_str().unwrap(), "{}", document);
    assert_eq!(outcome(details, "main")["status"], "diverged", "{}", document);
    assert_eq!(tip(&fixture.git, "main").unwrap(), foreign);
}

/// Memo test 5: a git-side amend that keeps the parcel line is a divergence, and nothing built on
/// the amended commit is pushed.
///
/// Revert: seed the export from the fetched tip → the child is exported on the amended commit and
/// pushed as a fast-forward of it.
#[test]
fn a_git_side_rewrite_is_a_divergence() {
    let fixture = Fixture::new("rewrite");
    let area = &fixture.area;

    area.forklift_ok("a", &["git", "mirror"]);
    let mirrored = tip(&fixture.git, "main").unwrap();
    let message = git_ok(&fixture.git, &["log", "-1", "--format=%B", &mirrored]);
    let empty = git_ok(&fixture.git, &["hash-object", "-t", "tree", "-w", "--stdin"]);
    let amended = write_commit(&fixture.git, &empty, &[], &format!("{}\n", message));
    assert_eq!(last_line(&fixture.git, &amended), parcel_line(&fixture.first));
    git_ok(&fixture.git, &["update-ref", "refs/heads/main", &amended]);

    area.stack("a", "code.txt", "v2\n", "second");
    let lifted = area.lift("a");
    assert_eq!(lifted["mirror"]["status"], "diverged", "{}", lifted);
    assert!(lifted["mirror"]["message"].as_str().unwrap().contains(&amended), "{}", lifted);
    assert_eq!(tip(&fixture.git, "main").unwrap(), amended);
}

/// Memo tests 6 and 8 (the race whose new tip the local repository lacks): another warehouse lifts
/// and mirrors a later parcel between this run's export and its push. The push is rejected, the
/// re-fetch finds git moved to that warehouse's export of the later lift, and the run ends as
/// already ahead, exit 0. The race is staged by a reference-transaction hook in this warehouse's
/// mirror repository, which fires once the exported ref is written.
///
/// Revert: treat every rejection as final → "failed"; drop the already-ahead case → "diverged".
#[cfg(unix)]
#[test]
fn git_already_ahead_after_a_race_the_mirror_lacks_ends_already_ahead() {
    let fixture = Fixture::new("ahead");
    let area = &fixture.area;

    fixture.franchise("b");
    area.forklift_ok("b", &["config", "set", "mirror.url", fixture.git.to_str().unwrap()]);
    area.stack("b", "code.txt", "from b\n", "later");

    // Create the mirror repository, with nothing yet on git.
    area.forklift_ok("a", &["config", "set", "mirror.pallets", "none-yet"]);
    area.forklift_ok("a", &["git", "mirror"]);
    area.forklift_ok("a", &["config", "set", "mirror.pallets", "main"]);

    install_hook(
        &fixture.mirror_dir("a"),
        "reference-transaction",
        &format!(
            "[ \"$1\" = committed ] || exit 0\ngrep -q refs/forklift/exported/main || exit 0\n\
        [ -e '{marker}' ] && exit 0\ntouch '{marker}'\n{lift}",
            marker = area.path("raced").display(),
            lift = forklift_line(area, "b", "lift"),
        ),
    );

    let report = area.json("a", &["git", "mirror"]);
    assert!(area.path("raced").exists(), "the race never ran");
    let log = std::fs::read_to_string(area.path("hook.log")).unwrap_or_default();
    assert!(log.contains("Mirrored \"main\""), "the other warehouse did not mirror: {}", log);

    let main = outcome(&report, "main");
    assert_eq!(main["status"], "already_ahead", "{}", report);
    let git_tip = tip(&fixture.git, "main").unwrap();
    assert_eq!(main["commit"], git_tip.as_str(), "{}", report);
    assert_ne!(last_line(&fixture.git, &git_tip), parcel_line(&fixture.first));
}

/// Memo test 8, the race whose new tip the local repository already holds: git's branch is moved,
/// mid-run, to a commit this warehouse exported for another pallet, at the head the Forklift remote
/// also moved to. Git rejects the push as a non-fast-forward; the run re-fetches and ends as
/// already ahead, never as a divergence.
///
/// Revert: classify before the re-fetch only (no retry) → "failed".
#[cfg(unix)]
#[test]
fn a_race_to_a_tip_the_mirror_holds_ends_already_ahead() {
    let fixture = Fixture::new("race-held");
    let area = &fixture.area;

    area.forklift_ok("a", &["pallet", "create", "feat"]);
    area.stack("a", "code.txt", "feat\n", "on feat");
    area.lift("a");
    area.forklift_ok("a", &["shift", "main"]);

    area.forklift_ok("a", &["config", "set", "mirror.pallets", "feat"]);
    area.forklift_ok("a", &["git", "mirror"]);
    area.forklift_ok("a", &["config", "set", "mirror.pallets", "main"]);

    // B moves the remote's main to feat's head, ready to lift.
    fixture.franchise("b");
    area.forklift_ok("b", &["lower", "feat"]);
    area.forklift_ok("b", &["consolidate", "feat"]);

    install_hook(
        &fixture.mirror_dir("a"),
        "reference-transaction",
        &format!(
            "[ \"$1\" = committed ] || exit 0\ngrep -q refs/forklift/exported/main || exit 0\n\
        [ -e '{marker}' ] && exit 0\ntouch '{marker}'\n{lift}\
        git --git-dir='{mirror}' push -q '{git}' refs/forklift/exported/feat:refs/heads/main >> '{log}' 2>&1\n",
            marker = area.path("raced").display(),
            lift = forklift_line(area, "b", "lift"),
            mirror = fixture.mirror_dir("a").display(),
            git = fixture.git.display(),
            log = area.path("hook.log").display(),
        ),
    );

    let report = area.json("a", &["git", "mirror"]);
    assert!(area.path("raced").exists(), "the race never ran");
    assert_eq!(
        tip(&fixture.git, "main"),
        tip(&fixture.git, "feat"),
        "{}",
        std::fs::read_to_string(area.path("hook.log")).unwrap_or_default()
    );
    assert_eq!(outcome(&report, "main")["status"], "already_ahead", "{}", report);
}

/// Memo test 9: a hook's decline is quoted and reported as a failure after one re-fetch, never as
/// a lost race, since git's branch did not move.
///
/// Revert: key the race on the porcelain "!" line → "raced" after three attempts.
#[cfg(unix)]
#[test]
fn a_hook_decline_is_quoted_and_not_a_race() {
    let fixture = Fixture::new("decline");
    let area = &fixture.area;

    install_hook(&fixture.git, "pre-receive", "echo 'pushes are frozen by policy' >&2\nexit 1\n");

    let refused = area.forklift("a", &["git", "mirror"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    let error = stderr(&refused);
    assert!(error.contains("pushes are frozen by policy"), "{}", error);
    assert!(error.contains("Fix the cause git reports"), "{}", error);
    assert!(!error.contains("kept moving"), "{}", error);
    assert_eq!(tip(&fixture.git, "main"), None);
}

/// Memo test 7: a commit pushed by hand on top of the mirrored tip is a divergence naming it, not
/// "already ahead", even under a later commit whose last line names a parcel of the pallet's lifted
/// history: the hand-written one carries no parcel line.
///
/// Revert: drop the N..G parcel-line check → "already ahead", exit 0.
#[test]
fn a_foreign_commit_stacked_on_the_tip_is_a_divergence() {
    let fixture = Fixture::new("stacked");
    let area = &fixture.area;

    area.forklift_ok("a", &["git", "mirror"]);
    let mirrored = tip(&fixture.git, "main").unwrap();
    let tree = git_ok(&fixture.git, &["rev-parse", &format!("{}^{{tree}}", mirrored)]);
    let foreign = write_commit(&fixture.git, &tree, &[&mirrored], "Hand-written\n");
    let labelled = write_commit(
        &fixture.git,
        &tree,
        &[&foreign],
        &format!("Copied\n\n{}\n", parcel_line(&fixture.first)),
    );
    git_ok(&fixture.git, &["update-ref", "refs/heads/main", &labelled, &mirrored]);

    let refused = area.forklift("a", &["git", "mirror"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    let error = stderr(&refused);
    assert!(
        error.contains(&foreign) && error.contains("not part of this warehouse's export"),
        "{}",
        error
    );
    assert!(!stdout(&refused).contains("already ahead"), "{}", stdout(&refused));
}

/// Memo test 10: a git branch written in another export layout is layout skew, naming both
/// layouts, not a divergence.
///
/// Revert: drop the layout case from the classification → a divergence.
#[test]
fn a_branch_in_another_layout_is_layout_skew() {
    let fixture = Fixture::new("skew");
    let area = &fixture.area;

    let empty = git_ok(&fixture.git, &["hash-object", "-t", "tree", "-w", "--stdin"]);
    let other = write_commit(
        &fixture.git,
        &empty,
        &[],
        &format!("first\n\nForklift-Parcel: {} export/2\n", fixture.first),
    );
    git_ok(&fixture.git, &["update-ref", "refs/heads/main", &other]);

    let refused = area.forklift("a", &["git", "mirror"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    let error = stderr(&refused);
    assert!(error.contains("export layout 2") && error.contains("export layout 1"), "{}", error);
    assert!(!error.contains("not part of this warehouse's export"), "{}", error);
    assert_eq!(tip(&fixture.git, "main").unwrap(), other);
}

/// Memo test 12: only what the Forklift remote holds is mirrored, never a stacked, unlifted parcel.
///
/// Revert: mirror the local pallet head → git receives the unlifted parcel.
#[test]
fn an_unlifted_parcel_never_reaches_git() {
    let fixture = Fixture::new("unlifted");
    let area = &fixture.area;

    area.forklift_ok("a", &["git", "mirror"]);
    let mirrored = tip(&fixture.git, "main").unwrap();
    area.stack("a", "code.txt", "local only\n", "unlifted");

    let report = area.json("a", &["git", "mirror"]);
    assert_eq!(outcome(&report, "main")["status"], "up_to_date", "{}", report);
    assert_eq!(tip(&fixture.git, "main").unwrap(), mirrored);
}

/// Memo test 13: an exported commit whose last line was rewritten in the mirror's repository, once
/// to name another parcel of the history and once another layout, is refused with the step to
/// delete `.forklift/mirror.git`.
///
/// Revert: drop the tip's parent check → the other-parcel run exports on the rewritten commit and
/// reports a divergence instead; drop the layout check → the layout run is not refused locally.
#[test]
fn a_rewritten_exported_commit_is_refused_with_the_delete_step() {
    let fixture = Fixture::new("lockstep");
    let area = &fixture.area;

    area.stack("a", "code.txt", "v2\n", "second");
    let second = area.lift("a")["head"].as_str().unwrap().to_string();
    area.forklift_ok("a", &["git", "mirror"]);

    let mirror = fixture.mirror_dir("a");
    let exported = git_ok(&mirror, &["rev-parse", "refs/forklift/exported/main"]);
    let parent = git_ok(&mirror, &["rev-parse", &format!("{}^", exported)]);
    let tree = git_ok(&mirror, &["rev-parse", &format!("{}^{{tree}}", exported)]);

    // Another parcel of the history, in this layout; the right parcel, in another layout.
    for line in [parcel_line(&fixture.first), format!("Forklift-Parcel: {} export/2", second)] {
        let rewritten = write_commit(&mirror, &tree, &[&parent], &format!("second\n\n{}\n", line));
        git_ok(&mirror, &["update-ref", "refs/forklift/exported/main", &rewritten]);

        let refused = area.forklift("a", &["git", "mirror"]);
        assert!(!refused.status.success(), "{}", stdout(&refused));
        assert!(
            stderr(&refused)
                .contains("Delete .forklift/mirror.git and run \"forklift git mirror\""),
            "{}: {}",
            line,
            stderr(&refused)
        );
    }
}

/// Memo test 14: a parcel whose parent list repeats a parent (imported from git) is exported with
/// the repeat dropped, and a later run that descends through it finds the commit's parents line up.
///
/// Revert: compare the commit's parents with the parcel's undeduplicated list → the second run
/// refuses its own repository.
#[test]
fn a_repeated_parent_mirrors_on_every_run() {
    let area = TestArea::new("duplicate-parent");
    let server = Server::start(&area);

    // A git history: A, then M with A as both parents, then T. Branch feat stays at A.
    let source = area.path("source");
    std::fs::create_dir_all(&source).unwrap();
    git_ok(&source, &["init", "-q", "-b", "main"]);
    area.write_file("source/code.txt", "a\n");
    git_ok(&source, &["add", "code.txt"]);
    git_ok(&source, &["commit", "-q", "-m", "A"]);
    let a = git_ok(&source, &["rev-parse", "HEAD"]);
    let tree = git_ok(&source, &["rev-parse", "HEAD^{tree}"]);
    let m = write_commit(&source, &tree, &[&a, &a], "M\n");
    let t = write_commit(&source, &tree, &[&m], "T\n");
    git_ok(&source, &["update-ref", "refs/heads/main", &t]);
    git_ok(&source, &["branch", "feat", &a]);

    area.forklift_ok("source", &["prepare"]);
    area.forklift_ok(
        "source",
        &["config", "set", "--global", "operator.identifier", "tester@forklift"],
    );
    area.forklift_ok("source", &["git", "import", "."]);
    area.forklift_ok("source", &["config", "set", "remote.url", &server.url]);
    let main = area.lift("source")["head"].as_str().unwrap().to_string();
    area.forklift_ok("source", &["shift", "feat"]);
    area.lift("source");
    area.forklift_ok("source", &["shift", "main"]);

    // The merge parcel keeps its repeated parent.
    let tip_parcel = area.json("source", &["store", "peek", &main]);
    let merge = tip_parcel["parents"][0].as_str().unwrap().to_string();
    let merge_parcel = area.json("source", &["store", "peek", &merge]);
    assert_eq!(merge_parcel["parents"].as_array().unwrap().len(), 2, "{}", merge_parcel);

    let git = area.path("git.git");
    git_ok(&area.root, &["init", "-q", "--bare", "git.git"]);
    area.forklift_ok("source", &["config", "set", "mirror.url", git.to_str().unwrap()]);
    area.forklift_ok("source", &["config", "set", "mirror.pallets", "main"]);
    area.forklift_ok("source", &["git", "mirror"]);

    // feat's head lies below the merge, so this run descends through it from main's export.
    area.forklift_ok("source", &["config", "set", "mirror.pallets", "main,feat"]);
    let report = area.json("source", &["git", "mirror"]);
    assert_eq!(outcome(&report, "feat")["status"], "pushed", "{}", report);
    assert_eq!(outcome(&report, "feat")["exported"], 0, "{}", report);
    let merged = git_ok(&git, &["rev-parse", "main^"]);
    assert_eq!(git_ok(&git, &["rev-list", "--parents", "-n", "1", &merged]).split(' ').count(), 2);
}

/// Memo test 16: after mirror.git is deleted, the next run exports everything again, byte for
/// byte, so git already holds it and nothing is pushed.
///
/// Revert: any nondeterminism in the export → a divergence.
#[test]
fn a_deleted_mirror_repository_re_exports_and_pushes_nothing() {
    let fixture = Fixture::new("deleted");
    let area = &fixture.area;

    area.stack("a", "code.txt", "v2\n", "second");
    area.lift("a");
    area.forklift_ok("a", &["git", "mirror"]);
    let mirrored = tip(&fixture.git, "main").unwrap();

    forklift_core::util::file_utils::remove_dir_all(fixture.mirror_dir("a")).unwrap();

    let report = area.json("a", &["git", "mirror"]);
    assert_eq!(outcome(&report, "main")["status"], "up_to_date", "{}", report);
    assert_eq!(outcome(&report, "main")["exported"], 2, "{}", report);
    assert_eq!(tip(&fixture.git, "main").unwrap(), mirrored);
}

/// Memo test 17: a pallet whose push failed keeps its export in the roots record, so gc keeps its
/// history and the next run pushes the same export without writing it again. The pallet is one
/// this warehouse holds no ref for, so only the record keeps its history.
///
/// Revert: rewrite the record to the pallets that went through → the second run re-exports feat.
#[cfg(unix)]
#[test]
fn a_failed_push_resumes_without_re_exporting_after_gc() {
    let fixture = Fixture::new("resume");
    let area = &fixture.area;

    fixture.franchise("b");
    area.forklift_ok("b", &["pallet", "create", "feat"]);
    area.stack("b", "feat.txt", "feat\n", "feat only");
    area.lift("b");

    install_hook(
        &fixture.git,
        "pre-receive",
        "while read old new ref; do [ \"$ref\" = refs/heads/feat ] && { echo 'feat is frozen' >&2; exit 1; }; done\nexit 0\n",
    );

    let refused = area.forklift("a", &["git", "mirror"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(stderr(&refused).contains("feat is frozen"), "{}", stderr(&refused));
    assert!(tip(&fixture.git, "main").is_some());

    {
        let _scope = StorageRootScope::enter(&area.path("a"));
        gc_utils::collect_garbage(0).expect("gc runs");
    }

    forklift_core::util::file_utils::remove_file(fixture.git.join("hooks").join("pre-receive"))
        .unwrap();
    let report = area.json("a", &["git", "mirror"]);
    assert_eq!(outcome(&report, "feat")["status"], "pushed", "{}", report);
    assert_eq!(outcome(&report, "feat")["exported"], 0, "{}", report);
}

/// Memo test 18: the history of a mirrored pallet this warehouse holds no ref for survives gc
/// through the roots record, so after another lift only the new parcel is exported.
///
/// Revert: drop the roots record from gc's roots → feat's history is collected and re-exported.
#[test]
fn a_boundary_survives_gc_and_only_the_new_parcel_exports() {
    let fixture = Fixture::new("boundary-gc");
    let area = &fixture.area;

    fixture.franchise("b");
    area.forklift_ok("b", &["pallet", "create", "feat"]);
    area.stack("b", "feat.txt", "feat 1\n", "feat one");
    area.lift("b");

    let first = area.json("a", &["git", "mirror"]);
    assert_eq!(outcome(&first, "feat")["status"], "pushed", "{}", first);

    {
        let _scope = StorageRootScope::enter(&area.path("a"));
        gc_utils::collect_garbage(0).expect("gc runs");
    }

    area.stack("b", "feat.txt", "feat 2\n", "feat two");
    area.lift("b");

    let second = area.json("a", &["git", "mirror"]);
    assert_eq!(outcome(&second, "feat")["status"], "pushed", "{}", second);
    assert_eq!(outcome(&second, "feat")["exported"], 1, "{}", second);
}

/// A roots record that is tainted and then lost, as a power loss leaves a birth write whose folder
/// sync failed, is resolved by heal with a note: no heal pass writes the record, so this reaches
/// the vanished disposition through the command. Heal exits 0 with nothing left recorded and
/// writes no record back. After a gc that no record holds feat's history through, the next run
/// still pushes feat and records its root again, as the note says.
///
/// Revert: the mirror roots shape's disposition back to `None` → heal refuses with exit 21 → red.
#[test]
fn heal_clears_a_taint_naming_a_lost_roots_record_and_the_next_run_records_it_again() {
    let fixture = Fixture::new("lost-roots-heal");
    let area = &fixture.area;

    fixture.franchise("b");
    area.forklift_ok("b", &["pallet", "create", "feat"]);
    area.stack("b", "feat.txt", "feat 1\n", "feat one");
    area.lift("b");

    let first = area.json("a", &["git", "mirror"]);
    assert_eq!(outcome(&first, "feat")["status"], "pushed", "{}", first);
    let record = fixture.roots_record("a");
    assert!(
        record_entries(&record).iter().any(|(pallet, _)| pallet == "feat"),
        "sanity: feat is recorded"
    );

    let taints = forklift_core::util::taint_utils::taint_dir_path_under(&area.path("a"));
    std::fs::create_dir_all(&taints).unwrap();
    std::fs::write(
        taints.join("taint-1-0"),
        forklift_core::util::taint_utils::taint_file_bytes(["mirror-roots"]),
    )
    .unwrap();
    forklift_core::util::file_utils::remove_file(&record).unwrap();

    let healed = area.forklift("a", &["heal"]);
    let said = format!("{}{}", stdout(&healed), stderr(&healed));
    assert_success(&healed);
    assert!(said.contains("the git mirror's roots record \"mirror-roots\" is gone; Forklift reads a missing one as \
        an empty one"), "{}", said);
    assert!(
        std::fs::read_dir(&taints).map(|entries| entries.count() == 0).unwrap_or(true),
        "nothing stays recorded: {}",
        said
    );
    assert!(!record.exists(), "heal writes no roots record back");

    {
        let _scope = StorageRootScope::enter(&area.path("a"));
        gc_utils::collect_garbage(0).expect("gc runs");
    }

    area.stack("b", "feat.txt", "feat 2\n", "feat two");
    area.lift("b");

    let second = area.json("a", &["git", "mirror"]);
    assert_eq!(outcome(&second, "feat")["status"], "pushed", "{}", second);
    assert!(
        record_entries(&record).iter().any(|(pallet, _)| pallet == "feat"),
        "feat is recorded again"
    );
}

/// Memo test 20: a mirror failure never fails the lift. An unreachable mirror is reported with
/// git's message and the step `forklift git mirror`; a mirror that asks for credentials fails at once,
/// because git may not prompt inside a lift.
///
/// Revert: drop GIT_TERMINAL_PROMPT=0 → git's message no longer says prompts are disabled.
/// Revert: keep a coded refusal's frame in the outcome → the damaged record's message is not it.
#[test]
fn a_lift_reports_an_unreachable_mirror_without_failing() {
    let fixture = Fixture::new("unreachable");
    let area = &fixture.area;

    let missing = area.path("missing.git");
    area.forklift_ok("a", &["config", "set", "mirror.url", missing.to_str().unwrap()]);
    area.stack("a", "code.txt", "v2\n", "second");
    let lifted = area.lift("a");
    assert_eq!(lifted["mirror"]["status"], "failed", "{}", lifted);
    let message = lifted["mirror"]["message"].as_str().unwrap();
    assert!(
        message.contains("git fetch from the mirror failed")
            && message.contains("forklift git mirror"),
        "{}",
        message
    );

    // A record the mirror reads is damaged: a coded refusal, told in words.
    let record = area.path("a").join(".forklift").join("redactions-applied");
    std::fs::write(&record, b"garbage\n").unwrap();
    let lifted = area.lift("a");
    assert_eq!(lifted["mirror"]["status"], "failed", "{}", lifted);
    let message = lifted["mirror"]["message"].as_str().unwrap();
    assert!(
        message.starts_with("The record of applied redactions")
            && message.ends_with("(Next step: forklift heal)"),
        "{}",
        message
    );
    forklift_core::util::file_utils::remove_file(&record).unwrap();

    // A git host that wants credentials for everything.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/repo.git", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            let _ = stream.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"git\"\r\n\
                Content-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });

    area.forklift_ok("a", &["config", "set", "mirror.url", &url]);
    area.stack("a", "code.txt", "v3\n", "third");
    let started = std::time::Instant::now();
    let lifted = area.lift("a");
    assert!(started.elapsed() < std::time::Duration::from_secs(60));
    assert_eq!(lifted["mirror"]["status"], "failed", "{}", lifted);
    let message = lifted["mirror"]["message"].as_str().unwrap();
    assert!(
        message.contains("terminal prompts disabled") && message.contains("forklift git mirror"),
        "{}",
        message
    );
}

/// A pass-through HTTP proxy that answers the requests `refuse` picks, by their request line, with
/// a 500. It sees each request before the server does.
pub(crate) struct RefusingProxy {
    pub(crate) url: String,
}

impl RefusingProxy {
    pub(crate) fn start(
        upstream: &str,
        refuse: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> RefusingProxy {
        let refuse = std::sync::Arc::new(refuse);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let upstream = upstream.trim_start_matches("http://").trim_end_matches('/').to_string();

        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(downstream) = stream else { continue };
                let upstream = upstream.clone();
                let refuse = std::sync::Arc::clone(&refuse);
                std::thread::spawn(move || RefusingProxy::serve(downstream, &upstream, &*refuse));
            }
        });

        RefusingProxy { url }
    }

    fn serve(
        mut downstream: std::net::TcpStream,
        upstream: &str,
        refuse: &(dyn Fn(&str) -> bool + Send + Sync),
    ) {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 8192];

        let header_end = loop {
            if let Some(position) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                break position + 4;
            }
            match downstream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            }
        };

        let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
        let mut lines = head.split("\r\n").filter(|line| !line.is_empty());
        let request_line = lines.next().unwrap_or_default().to_string();
        let headers: Vec<String> = lines
            .filter(|line| !line.to_ascii_lowercase().starts_with("connection:"))
            .map(str::to_string)
            .collect();
        let content_length: usize = headers
            .iter()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(|v| v.trim().to_string())
            })
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);

        let mut body = buffer[header_end..].to_vec();
        while body.len() < content_length {
            match downstream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => body.extend_from_slice(&chunk[..n]),
            }
        }

        if refuse(&request_line) {
            let _ = downstream.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return;
        }

        let Ok(mut server) = std::net::TcpStream::connect(upstream) else { return };
        let mut forwarded =
            format!("{}\r\n{}\r\nConnection: close\r\n\r\n", request_line, headers.join("\r\n"))
                .into_bytes();
        forwarded.extend_from_slice(&body);
        if server.write_all(&forwarded).is_err() {
            return;
        }

        let _ = std::io::copy(&mut server, &mut downstream);
        let _ = downstream.shutdown(std::net::Shutdown::Both);
    }
}

/// Memo test 21: a lift whose meta pallet fails after the working pallet landed ends in an error,
/// and no automatic mirror runs.
///
/// Revert: mirror before the meta-failure check → git receives the pallet.
#[test]
fn a_failed_meta_pallet_lift_runs_no_mirror() {
    let fixture = Fixture::new("meta-failed");
    let area = &fixture.area;

    area.forklift_ok("a", &["office", "enroll"]);
    area.forklift_ok("a", &["manifest", "approve", "main", "-m", "LGTM"]);
    area.stack("a", "code.txt", "v2\n", "second");

    let proxy = RefusingProxy::start(&fixture.server.url, |request| {
        request.starts_with("POST ")
            && (request.contains("/v1/pallets/@manifest")
                || request.contains("/v1/pallets/%40manifest"))
    });
    area.forklift_ok("a", &["config", "set", "remote.url", &proxy.url]);

    let lifted = area.forklift("a", &["lift"]);
    assert!(!lifted.status.success(), "{}", stdout(&lifted));
    assert!(stderr(&lifted).contains("@manifest"), "{}", stderr(&lifted));
    assert!(
        stdout(&lifted).contains("Lifted pallet \"main\""),
        "the working pallet must land: {}",
        stdout(&lifted)
    );
    assert!(!stdout(&lifted).contains("Mirrored"), "{}", stdout(&lifted));
    assert_eq!(tip(&fixture.git, "main"), None);
}

/// Memo test 22: a scoped bay holds only part of each tree, so lift's mirror is skipped there and
/// `forklift git mirror` refuses.
///
/// Revert: drop the scope gate → the lift mirrors a partial tree.
#[test]
fn a_scoped_bay_skips_the_lift_mirror_and_refuses_mirror() {
    let fixture = Fixture::new("scoped");
    let area = &fixture.area;

    area.stack("a", "docs/readme.txt", "docs\n", "docs");
    area.lift("a");
    let bay = area.path("bay");
    area.forklift_ok("a", &["bay", "add", "scoped", bay.to_str().unwrap(), "--scope", "docs"]);

    area.stack("bay", "docs/readme.txt", "docs 2\n", "from the bay");
    let lifted = area.lift("bay");
    assert_eq!(lifted["mirror"]["status"], "skipped", "{}", lifted);

    let refused = area.forklift("bay", &["git", "mirror"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(stderr(&refused).contains("scoped bay"), "{}", stderr(&refused));
}

/// Memo test 23: a run that finds the mirror lock held reports busy without waiting, and a holder
/// killed with SIGKILL releases it. The holder is a run held inside its push by a pre-push hook;
/// the other runs start in a second bay, since each bay has its own warehouse lock and the mirror
/// lock is the one they share.
///
/// The holder held bay `a`'s warehouse lock too, and that is released with it: a mutating command
/// in `a` runs after the kill with nothing removed.
///
/// Revert: a create-new lock file → the run after the kill still reports busy; a create-new
/// warehouse lock → the command in `a` is refused.
#[cfg(unix)]
#[test]
fn a_busy_mirror_is_reported_and_a_killed_holder_releases_it() {
    let fixture = Fixture::new("lock");
    let area = &fixture.area;

    area.forklift_ok("a", &["git", "mirror"]);
    area.forklift_ok("a", &["config", "set", "mirror.auto", "off"]);
    area.stack("a", "code.txt", "v2\n", "second");
    area.lift("a");
    let bay = area.path("bay");
    area.forklift_ok("a", &["bay", "add", "full", bay.to_str().unwrap()]);

    // Holds the lock in the exported ref's update, before the push.
    install_hook(
        &fixture.mirror_dir("a"),
        "reference-transaction",
        &format!(
            "[ \"$1\" = committed ] || exit 0\ngrep -q refs/forklift/exported/main || exit 0\n\
        touch '{}'\nsleep 30\n",
            area.path("holding").display()
        ),
    );

    let mut holder = area
        .forklift_in(&area.path("a"))
        .args(["git", "mirror"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let started = std::time::Instant::now();
    while !area.path("holding").exists() {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "the holder never reached its push"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    let busy = area.forklift("bay", &["git", "mirror"]);
    assert!(!busy.status.success(), "{}", stdout(&busy));
    assert!(stderr(&busy).contains("Another mirror run"), "{}", stderr(&busy));

    holder.kill().unwrap();
    holder.wait().unwrap();
    forklift_core::util::file_utils::remove_file(
        fixture.mirror_dir("a").join("hooks").join("reference-transaction"),
    )
    .unwrap();

    let report = area.json("bay", &["git", "mirror"]);
    assert_eq!(outcome(&report, "main")["status"], "pushed", "{}", report);

    area.stack("a", "code.txt", "v3\n", "after the holder was killed");
}

/// Memo test 24: a configured pallet the remote lacks, and one git refuses as a branch name, are
/// skipped without writing a ref, and the run succeeds.
///
/// Revert: check the branch name after the export → an exported ref is written for it.
#[test]
fn unmirrorable_pallets_are_skipped_without_refs() {
    let fixture = Fixture::new("unmirrorable");
    let area = &fixture.area;

    area.forklift_ok("a", &["pallet", "create", "feature.lock"]);
    area.stack("a", "code.txt", "lock\n", "on feature.lock");
    area.lift("a");
    area.forklift_ok("a", &["shift", "main"]);

    area.forklift_ok("a", &["config", "set", "mirror.pallets", "ghost,feature.lock"]);
    let report = area.json("a", &["git", "mirror"]);
    assert_eq!(outcome(&report, "ghost")["status"], "skipped", "{}", report);
    assert_eq!(outcome(&report, "feature.lock")["status"], "skipped", "{}", report);

    let refs = git_ok(&fixture.mirror_dir("a"), &["for-each-ref", "--format=%(refname)"]);
    assert_eq!(refs, "", "{}", refs);
    assert_eq!(git_ok(&fixture.git, &["for-each-ref"]), "");
}

/// Memo test 25: git's main fast-forwarded to feat's export carries this layout's parcel lines,
/// but feat's head is not in main's history on the Forklift remote, so it is a divergence.
///
/// Revert: drop the check that git's parcel is in the pallet's lifted history → "already ahead".
///
/// Over the Windows time budget (10.3 and 11.2 s on the Windows CI runner in two runs, 0.6 s alone on an
/// M-series Mac): about 17 launches of forklift and the server, and each `git mirror` run starts
/// git processes of its own. Most of them are the [`Fixture`], the least any mirror run needs: a
/// server, a warehouse with a lifted parcel, and a git repository to mirror to.
#[test]
fn a_fast_forward_to_another_pallet_is_a_divergence() {
    let fixture = Fixture::new("other-pallet");
    let area = &fixture.area;

    area.forklift_ok("a", &["pallet", "create", "feat"]);
    area.stack("a", "code.txt", "feat\n", "on feat");
    area.lift("a");
    area.forklift_ok("a", &["shift", "main"]);
    area.forklift_ok("a", &["git", "mirror"]);

    let feat = tip(&fixture.git, "feat").unwrap();
    git_ok(&fixture.git, &["push", "-q", ".", "refs/heads/feat:refs/heads/main"]);

    area.forklift_ok("a", &["config", "set", "mirror.pallets", "main"]);
    let refused = area.forklift("a", &["git", "mirror"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(
        stderr(&refused).contains(&feat)
            && stderr(&refused).contains("not part of this warehouse's export"),
        "{}",
        stderr(&refused)
    );
}

/// Memo test 26, the mirror's half: an unreadable roots record is rebuilt from every exported ref,
/// by an explicit run and by lift's trigger, not left holding the one pallet the run touched.
///
/// Revert: start from an empty record when it cannot be read → the trigger leaves only main.
///
/// Over the Windows time budget (10.5 and 11.3 s on the Windows CI runner in two runs, 0.8 s alone on an
/// M-series Mac): about 19 launches of forklift and the server, and each `git mirror` run starts
/// git processes of its own. Most of them are the [`Fixture`], the least any mirror run needs: a
/// server, a warehouse with a lifted parcel, and a git repository to mirror to.
#[test]
fn an_unreadable_roots_record_is_rebuilt_from_the_exported_refs() {
    let fixture = Fixture::new("record");
    let area = &fixture.area;

    area.forklift_ok("a", &["pallet", "create", "feat"]);
    area.stack("a", "code.txt", "feat\n", "on feat");
    area.lift("a");
    area.forklift_ok("a", &["shift", "main"]);
    area.forklift_ok("a", &["git", "mirror"]);

    let pallets = |entries: Vec<(String, String)>| {
        entries.into_iter().map(|(pallet, _)| pallet).collect::<Vec<_>>()
    };

    std::fs::write(fixture.roots_record("a"), "not a record\n").unwrap();
    area.stack("a", "code.txt", "v2\n", "second");
    let lifted = area.lift("a");
    assert_eq!(lifted["mirror"]["status"], "pushed", "{}", lifted);
    assert_eq!(pallets(record_entries(&fixture.roots_record("a"))), ["feat", "main"]);

    std::fs::write(fixture.roots_record("a"), "not a record\n").unwrap();
    area.forklift_ok("a", &["git", "mirror"]);
    assert_eq!(pallets(record_entries(&fixture.roots_record("a"))), ["feat", "main"]);
}

/// A run whose last write of the roots record is refused by a durability taint recorded during
/// the run still reports every pallet: the write's failure is one more line of
/// `mirror_incomplete`, whose details carry the run's report. Git's pre-receive hook records the
/// taint while main is pushed, and feat, no longer in the mirrored set, makes that last write
/// change the record.
///
/// Revert: fail the run on the last write's error (`?`) → the error is the write's alone, with no
/// `mirror_incomplete` and no report → red.
#[cfg(unix)]
#[test]
fn a_taint_recorded_during_the_run_joins_the_report_instead_of_replacing_it() {
    let fixture = Fixture::new("record-taint");
    let area = &fixture.area;

    area.forklift_ok("a", &["pallet", "create", "feat"]);
    area.stack("a", "code.txt", "feat\n", "on feat");
    area.lift("a");
    area.forklift_ok("a", &["shift", "main"]);
    area.forklift_ok("a", &["git", "mirror"]);
    let before = record_entries(&fixture.roots_record("a"));
    assert_eq!(
        before.iter().map(|(pallet, _)| pallet.as_str()).collect::<Vec<_>>(),
        ["feat", "main"]
    );

    area.forklift_ok("a", &["config", "set", "mirror.auto", "off"]);
    area.forklift_ok("a", &["config", "set", "mirror.pallets", "main"]);
    area.stack("a", "code.txt", "v2\n", "second");
    area.lift("a");

    let staged = area.path("taint-staged");
    std::fs::write(
        &staged,
        forklift_core::util::taint_utils::taint_file_bytes(["objects/zz/recorded-during-the-run"]),
    )
    .unwrap();
    let taint_dir = area.path("a/.forklift/taint");
    install_hook(
        &fixture.git,
        "pre-receive",
        &format!(
            "mkdir -p '{}' && cp '{}' '{}/taint-99999-0'\n",
            taint_dir.display(),
            staged.display(),
            taint_dir.display()
        ),
    );

    let run = area.forklift("a", &["--json", "git", "mirror"]);
    assert_eq!(run.status.code(), Some(33), "{}{}", stdout(&run), stderr(&run));
    let document: serde_json::Value = serde_json::from_str(&stdout(&run)).unwrap();
    assert_eq!(document["error"]["code"], "mirror_incomplete", "{}", document);
    assert_eq!(outcome(&document["error"]["details"], "main")["status"], "pushed", "{}", document);
    let message = document["error"]["message"].as_str().unwrap();
    assert!(message.contains("The mirror record could not be written: "), "{}", message);
    let line = message
        .lines()
        .find(|line| line.starts_with("The mirror record could not be written: "))
        .unwrap();
    // The line ends on the taint's own refusal: nothing after it promises what a later run does.
    assert!(line.ends_with("until it is healed."), "{}", line);
    assert!(message.contains(forklift_core::util::taint_utils::GATE_TAINT_MARKER), "{}", message);
    assert!(taint_dir.join("taint-99999-0").is_file(), "the hook recorded the taint");

    // main's entry went in before its push; the last write, which would drop feat, did not land.
    let after = record_entries(&fixture.roots_record("a"));
    assert_eq!(
        after.iter().map(|(pallet, _)| pallet.as_str()).collect::<Vec<_>>(),
        ["feat", "main"]
    );
    assert_ne!(after, before);
}

/// A relative `mirror.url` is read from the warehouse's root, from the main tree and from a bay
/// alike, never from the mirror's own repository.
///
/// Revert: run git's network calls in the mirror's repository → "../git.git" names a folder
/// inside `.forklift`, and the run fails.
#[test]
fn a_relative_url_is_read_from_the_warehouse_root() {
    let fixture = Fixture::new("relative");
    let area = &fixture.area;

    area.forklift_ok("a", &["config", "set", "mirror.url", "../git.git"]);
    let report = area.json("a", &["git", "mirror"]);
    assert_eq!(outcome(&report, "main")["status"], "pushed", "{}", report);

    area.forklift_ok("a", &["config", "set", "mirror.auto", "off"]);
    area.stack("a", "code.txt", "v2\n", "second");
    let second = area.lift("a")["head"].as_str().unwrap().to_string();
    let bay = area.path("bay");
    area.forklift_ok("a", &["bay", "add", "full", bay.to_str().unwrap()]);

    let report = area.json("bay", &["git", "mirror"]);
    assert_eq!(outcome(&report, "main")["status"], "pushed", "{}", report);
    assert_eq!(last_line(&fixture.git, &tip(&fixture.git, "main").unwrap()), parcel_line(&second));
}

/// The hooks of the mirror's own repository (and so the user's global hooks folder) never run
/// on the mirror's fetches and pushes.
///
/// Revert: drop the empty hooks path → the pre-push hook runs and declines the push.
#[cfg(unix)]
#[test]
fn hooks_never_run_on_the_mirror_network_calls() {
    let fixture = Fixture::new("no-hooks");
    let area = &fixture.area;

    area.forklift_ok("a", &["git", "mirror"]);
    install_hook(
        &fixture.mirror_dir("a"),
        "pre-push",
        &format!("touch '{}'\nexit 1\n", area.path("hooked").display()),
    );

    area.stack("a", "code.txt", "v2\n", "second");
    let lifted = area.lift("a");
    assert_eq!(lifted["mirror"]["status"], "pushed", "{}", lifted);
    assert!(!area.path("hooked").exists(), "the pre-push hook ran");
}

/// A push still rejected on its last attempt is classified once more after the re-fetch: git's
/// branch, moved by the racer to the export itself, ends the run up to date, not raced.
///
/// Revert: report "raced" straight after the last rejection → "raced".
#[cfg(unix)]
#[test]
fn a_race_that_ends_at_the_export_is_up_to_date() {
    let fixture = Fixture::new("last-race");
    let area = &fixture.area;

    area.forklift_ok("a", &["git", "mirror"]);
    area.forklift_ok("a", &["config", "set", "mirror.auto", "off"]);
    for version in ["v2", "v3", "v4"] {
        area.stack("a", "code.txt", &format!("{}\n", version), version);
        area.lift("a");
    }

    // Export the three new parcels elsewhere, and give git their commits off its branch.
    let scratch = area.path("scratch.git");
    git_ok(&area.root, &["init", "-q", "--bare", "scratch.git"]);
    area.forklift_ok("a", &["config", "set", "mirror.url", scratch.to_str().unwrap()]);
    area.forklift_ok("a", &["git", "mirror"]);
    let export = tip(&scratch, "main").unwrap();
    git_ok(&scratch, &["push", "-q", fixture.git.to_str().unwrap(), "main:refs/held/main"]);
    area.forklift_ok("a", &["config", "set", "mirror.url", fixture.git.to_str().unwrap()]);

    // Every push is declined while main moves one step closer, reaching the export on the third.
    install_hook(
        &fixture.git,
        "pre-receive",
        &format!(
            "n=$(cat '{count}' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '{count}'\n\
        case $n in 1) t='{export}~2';; 2) t='{export}~1';; *) t='{export}';; esac\n\
        (unset $(env | sed -n 's/^\\(GIT_[A-Za-z_]*\\)=.*/\\1/p'); \
        git --git-dir='{git}' update-ref refs/heads/main \"$t\") >> '{log}' 2>&1\nexit 1\n",
            count = area.path("attempts").display(),
            export = export,
            git = fixture.git.display(),
            log = area.path("hook.log").display(),
        ),
    );

    let report = area.json("a", &["git", "mirror"]);
    assert_eq!(std::fs::read_to_string(area.path("attempts")).unwrap().trim(), "3", "{}", report);
    assert_eq!(outcome(&report, "main")["status"], "up_to_date", "{}", report);
    assert_eq!(tip(&fixture.git, "main").unwrap(), export);
}

/// An exported ref whose parcel this warehouse fetches only during the run becomes a boundary
/// once fetched: a clone handed another warehouse's mirror repository writes nothing again.
///
/// Revert: take the boundaries once, before the fetch → feat's parcel is exported again.
#[test]
fn an_exported_parcel_fetched_by_the_run_is_built_on() {
    let fixture = Fixture::new("promote");
    let area = &fixture.area;

    fixture.franchise("b");
    area.forklift_ok("a", &["config", "set", "mirror.auto", "off"]);
    area.forklift_ok("a", &["pallet", "create", "feat"]);
    area.stack("a", "feat.txt", "feat\n", "feat only");
    area.lift("a");
    area.forklift_ok("a", &["config", "set", "mirror.pallets", "main,feat"]);
    let report = area.json("a", &["git", "mirror"]);
    assert_eq!(outcome(&report, "feat")["status"], "pushed", "{}", report);

    copy_dir(&fixture.mirror_dir("a"), &fixture.mirror_dir("b"));
    area.forklift_ok("b", &["config", "set", "mirror.url", fixture.git.to_str().unwrap()]);
    area.forklift_ok("b", &["config", "set", "mirror.pallets", "main,feat"]);

    let report = area.json("b", &["git", "mirror"]);
    assert_eq!(outcome(&report, "feat")["status"], "up_to_date", "{}", report);
    assert_eq!(outcome(&report, "feat")["exported"], 0, "{}", report);
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &to.join(entry.file_name()));
        } else {
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
}

/// A pallet whose exported commit is damaged is refused alone: the other pallets of the run still
/// go through.
///
/// Revert: fail the run on the first exported ref that cannot become a boundary → main is not
/// pushed.
#[test]
fn a_damaged_export_refuses_only_its_own_pallet() {
    let fixture = Fixture::new("damaged-one");
    let area = &fixture.area;

    area.forklift_ok("a", &["config", "set", "mirror.auto", "off"]);
    area.forklift_ok("a", &["pallet", "create", "feat"]);
    area.stack("a", "feat.txt", "feat\n", "feat only");
    area.lift("a");
    area.forklift_ok("a", &["shift", "main"]);
    area.forklift_ok("a", &["config", "set", "mirror.pallets", "main,feat"]);
    area.forklift_ok("a", &["git", "mirror"]);

    let mirror = fixture.mirror_dir("a");
    let exported = git_ok(&mirror, &["rev-parse", "refs/forklift/exported/feat"]);
    let parent = git_ok(&mirror, &["rev-parse", &format!("{}^", exported)]);
    let tree = git_ok(&mirror, &["rev-parse", &format!("{}^{{tree}}", exported)]);
    let feat = git_ok(&mirror, &["log", "-1", "--format=%B", &exported]);
    let feat_parcel = feat
        .trim_end()
        .rsplit('\n')
        .next()
        .unwrap()
        .strip_prefix("Forklift-Parcel: ")
        .unwrap()
        .split(' ')
        .next()
        .unwrap()
        .to_string();

    // feat's tip names main's first parcel, which has no parent (caught checking its parents);
    // then feat's own parcel in another layout (caught reading its last line).
    let lines = [parcel_line(&fixture.first), format!("Forklift-Parcel: {} export/2", feat_parcel)];
    for (round, line) in lines.iter().enumerate() {
        let rewritten = write_commit(&mirror, &tree, &[&parent], &format!("feat\n\n{}\n", line));
        git_ok(&mirror, &["update-ref", "refs/forklift/exported/feat", &rewritten]);

        area.stack("a", "code.txt", &format!("v{}\n", round + 2), "next");
        let head = area.lift("a")["head"].as_str().unwrap().to_string();

        let run = area.forklift("a", &["--json", "git", "mirror"]);
        assert_eq!(run.status.code(), Some(33), "{}: {}", line, stdout(&run));
        let document: serde_json::Value = serde_json::from_str(&stdout(&run)).unwrap();
        let details = &document["error"]["details"];
        assert_eq!(outcome(details, "main")["status"], "pushed", "{}: {}", line, document);
        assert_eq!(outcome(details, "feat")["status"], "damaged", "{}: {}", line, document);
        assert!(
            outcome(details, "feat")["message"]
                .as_str()
                .unwrap()
                .contains("Delete .forklift/mirror.git"),
            "{}: {}",
            line,
            document
        );
        assert_eq!(
            last_line(&fixture.git, &tip(&fixture.git, "main").unwrap()),
            parcel_line(&head)
        );
    }
}

/// Every file under a directory, recursively.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(files_under(&path));
        } else {
            files.push(path);
        }
    }
    files
}

/// A head the anchor does not vouch for never reaches git: the remote serves the anchor this
/// warehouse holds over a main moved to an unsigned parcel (by a client that found the anchor and
/// office stripped), and the mirror refuses main without exporting it.
///
/// Revert: let the mirror skip `verify_take`, and git's main moves to the unsigned parcel.
///
/// Over the Windows time budget (10.5 and 10.3 s on the Windows CI runner in two runs, 0.6 s alone on an
/// M-series Mac): about 21 launches of forklift and the server, and each `git mirror` run starts
/// git processes of its own. Most of them are the [`Fixture`], the least any mirror run needs: a
/// server, a warehouse with a lifted parcel, and a git repository to mirror to.
#[test]
fn a_head_the_anchor_does_not_vouch_for_is_never_exported() {
    let fixture = Fixture::new("unverified");
    let area = &fixture.area;
    area.forklift_ok("a", &["office", "enroll"]);
    area.stack("a", "code.txt", "v2\n", "signed");
    area.lift("a");

    fixture.franchise("b");
    area.forklift_ok("b", &["config", "set", "mirror.url", fixture.git.to_str().unwrap()]);
    area.forklift_ok("b", &["git", "mirror"]);
    let mirrored = tip(&fixture.git, "main").unwrap();

    let trust = area.path("server-root/.forklift/trust");
    // The office's ref and its copy, both: which of the two a walk meets first is its order.
    let office: Vec<PathBuf> = files_under(&area.path("server-root/.forklift"))
        .into_iter()
        .filter(|entry| entry.file_name().is_some_and(|name| name == "office"))
        .collect();
    assert_eq!(office.len(), 2, "{:?}", office);
    let copy = area.path("server-root/.forklift/trust-copy");
    let stripped: Vec<(PathBuf, Vec<u8>)> = [trust, copy]
        .into_iter()
        .chain(office)
        .map(|path| {
            let bytes = std::fs::read(&path).unwrap();
            forklift_core::util::file_utils::remove_file(&path).unwrap();
            (path, bytes)
        })
        .collect();

    fixture.franchise("c");
    area.stack("c", "code.txt", "forged\n", "forged");
    let forged = area.lift("c")["head"].as_str().unwrap().to_string();
    for (path, bytes) in &stripped {
        std::fs::write(path, bytes).unwrap();
    }

    let run = area.forklift("b", &["--json", "git", "mirror"]);
    let report: serde_json::Value = serde_json::from_str(&stdout(&run)).unwrap();
    assert_eq!(report["error"]["code"], "mirror_incomplete", "{}", report);
    let main = outcome(&report["error"]["details"], "main");
    assert_eq!(main["status"], "failed", "{}", report);
    let message = main["message"].as_str().unwrap();
    assert!(
        message.contains("does not verify against the trust anchor this warehouse holds"),
        "{}",
        message
    );
    assert!(message.contains(&forged), "{}", message);
    assert!(message.contains("Run \"forklift audit\""), "the pallet names its step: {}", message);
    assert_eq!(tip(&fixture.git, "main").unwrap(), mirrored);
}

/// A tag on an old parcel of a long-mirrored pallet follows the lift that lifts it, as an annotated
/// tag over that parcel's commit, found below the exported ref in a run that exported nothing: the
/// very object `git export` writes. The next run finds git holding it and pushes nothing.
///
/// Revert: drop the tags from the lift trigger → git has no tag; skip the export of a tag's parcel
/// → it is left out as not exported; drop the held-object check → the second run counts nothing in
/// step.
#[test]
fn a_tag_on_an_old_parcel_follows_the_lift_as_the_export_tag() {
    let fixture = Fixture::new("tag-old");
    let area = &fixture.area;

    area.forklift_ok("a", &["git", "mirror"]);
    area.stack("a", "code.txt", "v2\n", "second");
    area.lift("a");
    let main = tip(&fixture.git, "main").unwrap();

    area.forklift_ok("a", &["tag", "create", "v1.0", &fixture.first, "-m", "release"]);
    let lifted = area.lift("a");
    assert_eq!(lifted["mirror"]["status"], "up_to_date", "{}", lifted);
    assert_eq!(lifted["mirror"]["tags"], serde_json::json!(["v1.0"]), "{}", lifted);
    let object = git_ok(&fixture.git, &["rev-parse", "refs/tags/v1.0"]);
    assert_eq!(git_ok(&fixture.git, &["cat-file", "-t", &object]), "tag");
    assert_eq!(
        git_ok(&fixture.git, &["rev-parse", "refs/tags/v1.0^{commit}"]),
        git_ok(&fixture.git, &["rev-parse", &format!("{}^", main)])
    );

    let exported = area.path("exported");
    area.forklift_ok("a", &["git", "export", exported.to_str().unwrap()]);
    assert_eq!(git_ok(&exported, &["rev-parse", "refs/tags/v1.0"]), object);

    let again = area.json("a", &["git", "mirror"]);
    assert_eq!(again["tags"], serde_json::json!([]), "{}", again);
    assert_eq!(again["tags_in_step"], 1, "{}", again);
}

/// A tag git already holds as another object is refused and never forced: the lift reports it and
/// goes through, and `git mirror` fails naming the step. A name differing from one of git's own
/// tags only in case is left out without failing anything.
///
/// Revert: skip the check against the object git holds and force the tag refspec → git's v1.0
/// moves; read git's "already exists" as any other refusal → the step is not named; check case
/// against the export's tags alone → "rc" is pushed.
#[test]
fn a_tag_git_holds_differently_is_refused_and_never_forced() {
    let fixture = Fixture::new("tag-conflict");
    let area = &fixture.area;

    area.forklift_ok("a", &["git", "mirror"]);
    let main = tip(&fixture.git, "main").unwrap();
    git_ok(&fixture.git, &["update-ref", "refs/tags/v1.0", &main]);
    git_ok(&fixture.git, &["update-ref", "refs/tags/RC", &main]);

    area.forklift_ok("a", &["tag", "create", "v1.0", "main"]);
    area.forklift_ok("a", &["tag", "create", "rc", "main"]);
    area.forklift_ok("a", &["tag", "create", "v1.1", "main"]);
    let lifted = area.lift("a");
    assert_eq!(lifted["mirror"]["tags"], serde_json::json!(["v1.1"]), "{}", lifted);
    assert_eq!(lifted["mirror"]["refused_tags"][0]["name"], "v1.0", "{}", lifted);
    assert_eq!(lifted["mirror"]["skipped_tags"][0]["name"], "rc", "{}", lifted);
    assert!(
        lifted["mirror"]["skipped_tags"][0]["reason"].as_str().unwrap().contains("only in case"),
        "{}",
        lifted
    );

    let refused = area.forklift("a", &["--json", "git", "mirror"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    let value: serde_json::Value = serde_json::from_str(&stdout(&refused)).unwrap();
    assert_eq!(value["error"]["code"], "mirror_incomplete", "{}", value);
    let message = value["error"]["message"].as_str().unwrap();
    assert!(message.contains("tag \"v1.0\"") && message.contains("never forced"), "{}", message);
    assert_eq!(git_ok(&fixture.git, &["rev-parse", "refs/tags/v1.0"]), main);
    // Listed rather than resolved: on a filesystem that folds case, "rc" would resolve to "RC".
    assert_eq!(
        git_ok(&fixture.git, &["for-each-ref", "--format=%(refname)", "refs/tags"]),
        "refs/tags/RC\nrefs/tags/v1.0\nrefs/tags/v1.1"
    );
}

/// A tag never brings history of its own: one on a parcel of a pallet the mirror does not carry is
/// left out, and git receives neither the tag nor the parcel. A lift of another pallet passes it
/// over without naming it.
///
/// Revert: drop the in-step check on a tag's parcel → the tag and its parcel's commit reach git;
/// name every skip in a lift → the lift lists "f1".
#[test]
fn a_tag_on_a_pallet_not_mirrored_is_left_out() {
    let fixture = Fixture::new("tag-unmirrored");
    let area = &fixture.area;

    fixture.franchise("b");
    area.forklift_ok("b", &["pallet", "create", "feat"]);
    area.stack("b", "feat.txt", "feat 1\n", "feat one");
    area.forklift_ok("b", &["tag", "create", "f1", "feat"]);
    area.lift("b");

    area.forklift_ok("a", &["config", "set", "mirror.pallets", "main"]);
    let report = area.json("a", &["git", "mirror"]);
    assert_eq!(report["tags"], serde_json::json!([]), "{}", report);
    assert_eq!(report["skipped_tags"][0]["name"], "f1", "{}", report);
    assert!(
        report["skipped_tags"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("on no branch the mirror holds"),
        "{}",
        report
    );
    assert!(!git(&fixture.git, &["rev-parse", "--verify", "-q", "refs/tags/f1"]).status.success());
    assert_eq!(git_ok(&fixture.git, &["rev-list", "--all", "--count"]), "1");

    area.stack("a", "code.txt", "v2\n", "second");
    let lifted = area.lift("a");
    assert_eq!(lifted["mirror"]["status"], "pushed", "{}", lifted);
    assert!(lifted["mirror"].get("skipped_tags").is_none(), "{}", lifted);
}

/// A mirror repository found damaged while finding a tag's commit fails the run with the delete
/// step; it is not a tag left out. The damage sits below the tip's own parent check: the commit of
/// main's first parcel names another parcel, and git holds the same rewritten history, so main is
/// in step and only the tag's descent reaches it.
///
/// Revert: let a problem finding a tag's commit be an ordinary skip → the run exits 0.
#[test]
fn a_damaged_mirror_under_a_tag_fails_the_tags() {
    let fixture = Fixture::new("tag-damaged");
    let area = &fixture.area;

    area.forklift_ok("a", &["config", "set", "mirror.auto", "off"]);
    area.stack("a", "code.txt", "v2\n", "second");
    let second = area.lift("a")["head"].as_str().unwrap().to_string();
    area.stack("a", "code.txt", "v3\n", "third");
    area.lift("a");
    area.forklift_ok("a", &["git", "mirror"]);

    let mirror = fixture.mirror_dir("a");
    let commits: Vec<String> =
        git_ok(&mirror, &["rev-list", "--reverse", "refs/forklift/exported/main"])
            .lines()
            .map(str::to_string)
            .collect();
    assert_eq!(commits.len(), 3);
    let mut parent: Option<String> = None;
    for (index, commit) in commits.iter().enumerate() {
        let tree = git_ok(&mirror, &["rev-parse", &format!("{}^{{tree}}", commit)]);
        let message = match index {
            0 => format!("first\n\n{}\n", parcel_line(&second)),
            _ => git_ok(&mirror, &["log", "-1", "--format=%B", commit]) + "\n",
        };
        let parents: Vec<&str> = parent.iter().map(String::as_str).collect();
        parent = Some(write_commit(&mirror, &tree, &parents, &message));
    }
    let rewritten = parent.unwrap();
    git_ok(&mirror, &["update-ref", "refs/forklift/exported/main", &rewritten]);
    git_ok(
        &mirror,
        &["push", "-q", fixture.git.to_str().unwrap(), &format!("+{}:refs/heads/main", rewritten)],
    );

    area.forklift_ok("a", &["tag", "create", "v0", &fixture.first]);
    area.lift("a");
    let run = area.forklift("a", &["--json", "git", "mirror"]);
    assert_eq!(run.status.code(), Some(33), "{}", stdout(&run));
    let document: serde_json::Value = serde_json::from_str(&stdout(&run)).unwrap();
    let details = &document["error"]["details"];
    assert_eq!(outcome(details, "main")["status"], "up_to_date", "{}", document);
    assert!(
        details["tags_error"].as_str().unwrap().contains("Delete .forklift/mirror.git"),
        "{}",
        document
    );
    assert!(!git(&fixture.git, &["rev-parse", "--verify", "-q", "refs/tags/v0"]).status.success());
}

/// `git export`'s `remote_left_behind`, as `(name, head)` pairs.
fn left_behind(export: &serde_json::Value) -> Vec<(String, String)> {
    export["remote_left_behind"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|left| {
            (left["name"].as_str().unwrap().to_string(), left["head"].as_str().unwrap().to_string())
        })
        .collect()
}

#[test]
fn an_export_from_a_fresh_clone_names_each_remote_pallet_it_has_no_branch_for() {
    let fixture = Fixture::new("export-left-behind");
    let area = &fixture.area;

    // "alias" is a second name for main's head: its work is exported, but not its branch.
    area.forklift_ok("a", &["pallet", "create", "alias"]);
    let alias = area.lift("a")["head"].as_str().unwrap().to_string();
    area.forklift_ok("a", &["pallet", "create", "feature"]);
    area.stack("a", "feature.txt", "f\n", "feature work");
    let feature = area.lift("a")["head"].as_str().unwrap().to_string();

    fixture.franchise("b");
    let export = area.json("b", &["git", "export", area.path("out").to_str().unwrap()]);
    assert_eq!(export["branches"], serde_json::json!(["main"]), "{}", export);
    assert_eq!(
        left_behind(&export),
        [("alias".to_string(), alias), ("feature".to_string(), feature.clone())],
        "{}",
        export
    );

    let human = stdout(
        &area.forklift_ok("b", &["git", "export", area.path("out-human").to_str().unwrap()]),
    );
    assert!(human.contains("warning: the export has no branch for the remote's pallet \"feature\" as it \
        stands there; \"forklift lower feature\" brings it here.\n  Then export again, into a new path.\n"),
        "{}", human);

    // The way out the warning names: lowered, each pallet is exported and nothing is left behind,
    // and a pallet here ahead of the remote's is not left behind either.
    area.forklift_ok("b", &["lower", "feature"]);
    area.forklift_ok("b", &["lower", "alias"]);
    area.stack("b", "more.txt", "m\n", "ahead of the remote");
    let export = area.json("b", &["git", "export", area.path("out-lowered").to_str().unwrap()]);
    assert_eq!(export["branches"], serde_json::json!(["alias", "feature", "main"]), "{}", export);
    assert!(export.get("remote_left_behind").is_none(), "{}", export);
}

#[test]
fn an_export_names_a_pallet_behind_the_remote_even_when_another_holds_its_head() {
    let fixture = Fixture::new("export-left-behind-reached");
    let area = &fixture.area;
    area.forklift_ok("a", &["pallet", "create", "feature"]);
    area.stack("a", "feature.txt", "a\n", "feature work");
    area.lift("a");
    fixture.franchise("b");
    area.forklift_ok("b", &["lower", "feature"]);

    // The remote's "feature" moves on, and "carry" brings its new head here; "feature" here stays.
    area.stack("a", "feature.txt", "b\n", "more feature work");
    let feature = area.lift("a")["head"].as_str().unwrap().to_string();
    area.forklift_ok("a", &["pallet", "create", "carry"]);
    area.lift("a");
    area.forklift_ok("b", &["lower", "carry"]);

    let export = area.json("b", &["git", "export", area.path("out").to_str().unwrap()]);
    assert_eq!(export["branches"], serde_json::json!(["carry", "feature", "main"]), "{}", export);
    assert_eq!(left_behind(&export), [("feature".to_string(), feature)], "{}", export);
}

#[test]
fn an_export_names_the_remote_tags_and_meta_pallets_it_lacks() {
    let fixture = Fixture::new("export-left-meta");
    let area = &fixture.area;
    // "b" clones an @tags the remote then moves past, so the two differ rather than one lacking it.
    area.forklift_ok("a", &["tag", "create", "v0", "main"]);
    area.lift("a");
    fixture.franchise("b");

    // After the clone, the remote gains a tag and a haul that "b" does not hold.
    area.forklift_ok("a", &["tag", "create", "v1", "main"]);
    area.lift("a");
    area.forklift_ok("a", &["pallet", "create", "feature"]);
    area.stack("a", "feature.txt", "f\n", "feature work");
    area.lift("a");
    area.forklift_ok(
        "a",
        &[
            "haul", "open", "--target", "main", "--source", "feature", "--title", "Add f", "-m",
            "why",
        ],
    );
    area.lift("a");
    assert!(!area.path("b/.forklift/meta/haul").exists());

    let export = area.json("b", &["git", "export", area.path("out").to_str().unwrap()]);
    let names: Vec<String> = left_behind(&export).into_iter().map(|(name, _)| name).collect();
    assert_eq!(names, ["@tags", "feature"], "{}", export);
    assert_eq!(export["not_exported"], serde_json::json!(["@haul"]), "{}", export);
    assert_eq!(export["tags"], serde_json::json!(["v0"]), "{}", export);

    let human = stdout(
        &area.forklift_ok("b", &["git", "export", area.path("out-human").to_str().unwrap()]),
    );
    assert!(
        human.contains(
            "warning: the remote's tags include some this export does not; a \
        \"forklift lower\" of any pallet brings them here."
        ),
        "{}",
        human
    );
    assert!(
        human.contains("Not exported, as git has no equivalent: @haul (hauls and their reviews)."),
        "{}",
        human
    );

    // Lowering brings the remote's tags (and its hauls) along with the pallet.
    area.forklift_ok("b", &["lower", "feature"]);
    let export = area.json("b", &["git", "export", area.path("out-lowered").to_str().unwrap()]);
    assert!(export.get("remote_left_behind").is_none(), "{}", export);
    assert_eq!(export["tags"], serde_json::json!(["v0", "v1"]), "{}", export);
    assert_eq!(export["not_exported"], serde_json::json!(["@haul"]), "{}", export);
}

#[test]
fn an_export_still_succeeds_and_says_so_when_the_remote_cannot_be_asked() {
    let area = TestArea::new("export-unreachable");
    // Nothing listens on port 1.
    prepare_warehouse(&area, "a", "http://127.0.0.1:1");
    area.stack("a", "code.txt", "v1\n", "first");

    let export = area.json("a", &["git", "export", area.path("out").to_str().unwrap()]);
    assert_eq!(export["branches"], serde_json::json!(["main"]), "{}", export);
    assert!(export["remote_unchecked"].as_str().is_some_and(|why| !why.is_empty()), "{}", export);
    assert!(export.get("remote_left_behind").is_none(), "{}", export);

    let human = stdout(
        &area.forklift_ok("a", &["git", "export", area.path("out-human").to_str().unwrap()]),
    );
    assert!(
        human.contains("warning: could not ask the remote which pallets it holds"),
        "{}",
        human
    );
    assert!(human.contains("\"forklift pallet list --remote\" lists them."), "{}", human);
}

#[test]
fn an_export_without_a_remote_asks_nothing_and_counts_parked_work() {
    let area = TestArea::new("export-parked");
    std::fs::create_dir_all(area.path("a")).unwrap();
    area.forklift_ok("a", &["prepare"]);
    area.forklift_ok("a", &["config", "set", "--global", "operator.identifier", "tester@forklift"]);
    area.stack("a", "code.txt", "v1\n", "first");
    area.write_file("a/code.txt", "v2\n");
    area.forklift_ok("a", &["park"]);

    let export = area.json("a", &["git", "export", area.path("out").to_str().unwrap()]);
    assert_eq!(export["parked"], 1, "{}", export);
    assert!(export.get("remote_unchecked").is_none(), "{}", export);
    assert_eq!(export["not_exported"], serde_json::json!([]), "{}", export);

    let human = stdout(
        &area.forklift_ok("a", &["git", "export", area.path("out-human").to_str().unwrap()]),
    );
    assert!(human.contains("warning: 1 parked parcel(s) were not exported."), "{}", human);
    assert!(!human.contains("Not exported, as git has no equivalent"), "{}", human);

    // Parked work is bay-local, and another bay's is counted too.
    area.forklift_ok("a", &["bay", "add", "other", area.path("bay").to_str().unwrap()]);
    area.write_file("bay/code.txt", "v3\n");
    area.forklift_ok("bay", &["park"]);
    let export = area.json("a", &["git", "export", area.path("out-bays").to_str().unwrap()]);
    assert_eq!(export["parked"], 2, "{}", export);

    // What can fail is read before the repository is made, so a failure leaves nothing to clear
    // before trying again at the same path.
    std::fs::write(area.path("a/.forklift/parked"), "not a parked list").unwrap();
    let failed = area.forklift("a", &["git", "export", area.path("out-failed").to_str().unwrap()]);
    assert!(!failed.status.success(), "{}", stdout(&failed));
    assert!(!area.path("out-failed").exists());
}

/// A mirror run after this warehouse applied a redaction leaves the file out of every commit it
/// writes, and names it with the parcels whose commits left it out. That holds for a commit built
/// on one an earlier run wrote while the file was there: a folder git already holds with the file
/// is not reused. The earlier commit keeps it, as nothing rewrites what was pushed.
///
/// Revert: reuse a seeded commit's tree with no check for redacted content → the change's commit
/// holds `other/secret.env` and the report names nothing.
#[test]
fn a_mirror_leaves_out_a_file_whose_redaction_is_applied_even_under_a_reused_folder() {
    let fixture = Fixture::new("redacted");
    let area = &fixture.area;

    area.stack("a", "other/secret.env", "TOKEN=hunter2\n", "leak");
    let leak = area.lift("a")["head"].as_str().unwrap().to_string();
    let leaked = tip(&fixture.git, "main").unwrap();
    assert!(
        git_ok(&fixture.git, &["ls-tree", "-r", "--name-only", &leaked])
            .contains("other/secret.env")
    );

    // Lifted without mirroring: the change still carries the file, in a folder it did not touch.
    area.forklift_ok("a", &["config", "set", "mirror.auto", "off"]);
    area.stack("a", "code.txt", "v2\n", "change");
    let change =
        std::fs::read_to_string(area.path("a/.forklift/pallets/main")).unwrap().trim().to_string();
    forklift_core::util::file_utils::remove_file(area.path("a/other/secret.env")).unwrap();
    area.forklift_ok("a", &["load", "."]);
    area.forklift_ok("a", &["stack", "-m", "take the leak out"]);
    area.lift("a");

    let recorded = area.json(
        "a",
        &["redact", "record", &format!("{}:other/secret.env", leak), "-m", "leaked token"],
    );
    let hash = recorded["hash"].as_str().unwrap().to_string();
    area.lift("a");
    // The server settles the apply after it answers the write, so its report may lag the lift.
    let mut state = serde_json::Value::Null;
    for _ in 0..500 {
        area.forklift("a", &["redact", "apply"]);
        state = area.json("a", &["redact", "list"])["redactions"][0]["status"]["state"].clone();
        if state == "applied" {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(state, "applied");

    let mirrored = area.json("a", &["git", "mirror"]);
    let main = outcome(&mirrored, "main");
    assert_eq!(main["status"], "pushed", "{}", mirrored);
    assert_eq!(main["exported"], 2, "{}", mirrored);
    let tip_commit = tip(&fixture.git, "main").unwrap();
    let change_commit = git_ok(&fixture.git, &["rev-parse", &format!("{}^", tip_commit)]);
    assert_eq!(last_line(&fixture.git, &change_commit), parcel_line(&change));
    assert_eq!(
        main["redacted"],
        serde_json::json!([
            { "path": "other/secret.env", "hash": hash, "parcels": [change] }
        ]),
        "{}",
        mirrored
    );
    assert_eq!(git_ok(&fixture.git, &["ls-tree", "-r", "--name-only", &change_commit]), "code.txt");
    assert_eq!(git_ok(&fixture.git, &["rev-parse", &format!("{}^", change_commit)]), leaked);
}
