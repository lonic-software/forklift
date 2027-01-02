//! End-to-end tests of the remote stack: a real `forklift-server` process serving a
//! bare warehouse over HTTP, driven by the real CLI — lift, lower, clone, bundles,
//! trust, and the server-side verification guarantees of the protocol.

use forklift_core::util::progress_utils::Progress;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

mod common;
use common::{ServerProcess, backdate, forklift_command, hold_store_access, server_binary};

/// `forklift-server` with fsync off, for the same reason as [`forklift_command`].
fn server_command() -> Command {
    let mut command = Command::new(server_binary());
    command.env("FORKLIFT_FSYNC", "0");
    command
}

/// A bearer token's SHA-256 digest, the only form `forklift-server` is configured with.
fn token_digest(token: &str) -> String {
    <sha2::Sha256 as sha2::Digest>::digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{:02x}", byte))
        .collect()
}

/// A `forklift-server` tokens file binding each `(token, operator id)` pair, by the token's
/// digest.
fn operators_file(operators: &[(&str, &str)]) -> String {
    let mut file = "[operators_sha256]\n".to_string();
    for (token, identifier) in operators {
        file.push_str(&format!("\"{}\" = \"{}\"\n", token_digest(token), identifier));
    }
    file
}

/// A scratch area for one test: warehouses, the server root, the shared key directory
/// and the per-"machine" global configurations all live under it, and it is deleted
/// when the test ends.
struct TestArea {
    root: PathBuf,
}

impl TestArea {
    fn new(name: &str) -> TestArea {
        let root =
            std::env::temp_dir().join(format!("forklift-remote-{}-{}", name, std::process::id()));

        // A leftover directory from a previous run must not leak state into this one.
        let _ = forklift_core::util::file_utils::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        TestArea { root }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    /// Run the CLI inside a directory of the area. The global configuration and the
    /// key directory are shared across the whole area — the same operator working from
    /// several copies of the warehouse.
    fn forklift(&self, relative_dir: &str, args: &[&str]) -> Output {
        forklift_command()
            .args(args)
            .current_dir(self.path(relative_dir))
            .env("FORKLIFT_GLOBAL_CONFIG", self.path("area-global.toml"))
            .env("FORKLIFT_KEYS_DIR", self.path("shared-keys"))
            .output()
            .unwrap()
    }

    fn write_file(&self, relative_path: &str, content: &str) {
        let path = self.path(relative_path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// Write deterministic, seeded pseudo-random raw bytes to a path under the area — for a
    /// large (chunk-threshold-crossing) file, which `write_file`'s `&str` content cannot express.
    /// No clock/RNG, so the content (and thus its chunking) is reproducible.
    fn write_large_file(&self, relative_path: &str, seed: u64, size: usize) {
        let path = self.path(relative_path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();

        let mut bytes = Vec::with_capacity(size);
        let mut state = seed;
        while bytes.len() < size {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            bytes.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
        }
        bytes.truncate(size);

        std::fs::write(path, bytes).unwrap();
    }

    fn read_file(&self, relative_path: &str) -> String {
        std::fs::read_to_string(self.path(relative_path)).unwrap()
    }
}

/// The chunk threshold (bytes): content at or above this is stored chunked. Mirrors
/// `chunk_utils::CHUNK_THRESHOLD_BYTES` (a frozen format constant).
const CHUNK_THRESHOLD: usize = 8 * 1024 * 1024;

impl Drop for TestArea {
    fn drop(&mut self) {
        let _ = forklift_core::util::file_utils::remove_dir_all(&self.root);
    }
}

/// A running forklift-server over a bare warehouse in the test area.
struct Server {
    process: ServerProcess,
    url: String,
}

impl Server {
    /// Prepare a bare warehouse under `area` and serve it on an ephemeral port.
    fn start(area: &TestArea, token: Option<&str>) -> Server {
        let root = area.path("server-root");
        let root_str = root.to_str().unwrap().to_string();

        let prepared = server_command().args(["prepare", "--root", &root_str]).output().unwrap();

        assert!(
            prepared.status.success(),
            "server prepare failed: {}",
            String::from_utf8_lossy(&prepared.stderr)
        );

        Server::spawn(
            vec![
                "serve".to_string(),
                "--root".to_string(),
                root_str,
                "--addr".to_string(),
                "127.0.0.1:0".to_string(),
            ],
            token,
        )
    }

    /// Serve a bare warehouse with a per-operator token file (transport authorization).
    fn start_with_tokens(area: &TestArea, token: Option<&str>, tokens_relative: &str) -> Server {
        let root = area.path("server-root");
        let root_str = root.to_str().unwrap().to_string();

        let prepared = server_command().args(["prepare", "--root", &root_str]).output().unwrap();

        assert!(
            prepared.status.success(),
            "server prepare failed: {}",
            String::from_utf8_lossy(&prepared.stderr)
        );

        Server::spawn(
            vec![
                "serve".to_string(),
                "--root".to_string(),
                root_str,
                "--addr".to_string(),
                "127.0.0.1:0".to_string(),
                "--tokens".to_string(),
                area.path(tokens_relative).to_str().unwrap().to_string(),
            ],
            token,
        )
    }

    /// Prepare and serve a bare warehouse under a named root of the area — a second,
    /// independent remote alongside `start`'s `server-root`.
    fn start_at(area: &TestArea, root_relative: &str, token: Option<&str>) -> Server {
        let root = area.path(root_relative);
        let root_str = root.to_str().unwrap().to_string();

        let prepared = server_command().args(["prepare", "--root", &root_str]).output().unwrap();

        assert!(
            prepared.status.success(),
            "server prepare failed: {}",
            String::from_utf8_lossy(&prepared.stderr)
        );

        Server::spawn(
            vec![
                "serve".to_string(),
                "--root".to_string(),
                root_str,
                "--addr".to_string(),
                "127.0.0.1:0".to_string(),
            ],
            token,
        )
    }

    /// Serve a folder of warehouses (multi-warehouse mode) on an ephemeral port.
    fn start_multi(area: &TestArea, token: Option<&str>) -> Server {
        let base = area.path("warehouses-base");
        std::fs::create_dir_all(&base).unwrap();

        Server::spawn(
            vec![
                "serve".to_string(),
                "--warehouses".to_string(),
                base.to_str().unwrap().to_string(),
                "--addr".to_string(),
                "127.0.0.1:0".to_string(),
            ],
            token,
        )
    }

    fn spawn(mut args: Vec<String>, token: Option<&str>) -> Server {
        match token {
            Some(token) => {
                args.push("--token-sha256".to_string());
                args.push(token_digest(token));
            }
            // No token on the command line: every caller here that passes `None` is either
            // testing genuinely open (`Principal::Open`) server behavior, or already configures
            // auth another way via `--config` (a file `token_sha256`, `[hooks]` authentication, or
            // `--tokens`) — forklift-server no longer infers "open" from an empty auth config
            // (it refuses to start instead), so this harness must say so explicitly. When auth
            // *is* configured some other way, a configured token/tokens/authentication hook
            // always takes precedence over `open` in `check_auth`, so this flag is inert there
            // and load-bearing only for the genuinely-open callers.
            None => args.push("--open".to_string()),
        }

        let mut process = ServerProcess::new(
            server_command()
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );

        // The single startup line carries the bound address (port 0 picks a free one).
        let stdout = process.child().stdout.take().unwrap();
        let mut line = String::new();

        BufReader::new(stdout).read_line(&mut line).unwrap();

        let url =
            line.trim().rsplit(' ').next().expect("the startup line ends with the URL").to_string();

        assert!(url.starts_with("http://"), "unexpected startup line: {}", line);

        Server { process, url }
    }

    /// Stop serving, so the remote cannot be reached.
    fn stop(&mut self) {
        self.process.stop();
    }

    /// Serve `server-root` again at the same address, after [`Server::stop`] killed it: the killed
    /// server holds nothing, so nothing is removed first.
    fn restart(&mut self, area: &TestArea) {
        let addr = self.url.trim_start_matches("http://").to_string();
        let restarted = Server::spawn(
            vec![
                "serve".to_string(),
                "--root".to_string(),
                area.path("server-root").to_str().unwrap().to_string(),
                "--addr".to_string(),
                addr,
            ],
            None,
        );

        assert_eq!(restarted.url, self.url, "the server came back at the same address");
        *self = restarted;
    }

    fn rebuild_bundle(&self, area: &TestArea) -> Output {
        let output = server_command()
            .args(["bundle", "--root", area.path("server-root").to_str().unwrap()])
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "server bundle failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        output
    }
}

/// A server process that has already ended: `serve` with nothing to serve refuses and exits,
/// standing in for a server that aborted. Nothing waits for it but [`ServerProcess::exited`],
/// so the harness's own look is the one that finds the exit, as it is for a server that aborts.
fn ended_server() -> ServerProcess {
    let mut server = ServerProcess::new(
        server_command().arg("serve").stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap(),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = server.exited() {
            break status;
        }
        assert!(std::time::Instant::now() < deadline, "serve with nothing to serve exits");
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    assert!(!status.success(), "serve with nothing to serve refuses");
    server
}

/// A server that ended before the test stopped it fails the test when the harness stops it, so
/// a debug server's abort on a swallowed storage panic is not read as the failed request a test
/// expected. Every other test here stops or drops a server still running, and passes.
///
/// Revert: stop without looking at how the server had ended → no panic → red.
#[test]
#[should_panic(expected = "the server this test launched ended on its own (")]
fn a_server_that_ended_before_it_was_stopped_fails_the_test() {
    drop(ended_server());
}

/// A test already failing reports its own failure over a server that ended: a second panic,
/// raised while the first unwinds, would abort the whole test binary.
///
/// Revert: check the server while the thread panics → the binary aborts → red.
#[test]
#[should_panic(expected = "the test's own failure")]
fn a_failing_test_reports_its_own_failure_over_a_server_that_ended() {
    let _server = ended_server();
    panic!("the test's own failure");
}

/// A caller that reports the ending itself gets it once, and the drop after it passes.
///
/// Revert: a drop that checks again after the report → panic → red.
#[test]
fn an_ending_reported_to_the_caller_is_not_reported_again() {
    let mut server = ended_server();
    assert!(server.stop_and_report().is_some_and(|status| status.code() == Some(1)));
}

/// Send a bodyless raw GET and return `(status line, response body)` — the GET counterpart of
/// `http_post_json`, used where a test needs to check the refusal's wording, not just its status.
fn http_get(server_url: &str, path: &str) -> (String, String) {
    let address = server_url.strip_prefix("http://").unwrap();
    let mut stream = std::net::TcpStream::connect(address).unwrap();

    write!(
        stream,
        "GET {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        path, address
    )
    .unwrap();

    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();

    let status = response.lines().next().unwrap_or_default().to_string();
    let body = response.split("\r\n\r\n").nth(1).unwrap_or_default().to_string();

    (status, body)
}

/// Send a bodyless raw HTTP request and return the response's status line.
fn http_status(server_url: &str, method: &str, path: &str, token: Option<&str>) -> String {
    let address = server_url.strip_prefix("http://").unwrap();
    let mut stream = std::net::TcpStream::connect(address).unwrap();

    let auth =
        token.map(|token| format!("Authorization: Bearer {}\r\n", token)).unwrap_or_default();

    write!(
        stream,
        "{} {} HTTP/1.1\r\nHost: {}\r\n{}Content-Length: 0\r\nConnection: close\r\n\r\n",
        method, path, address, auth
    )
    .unwrap();

    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();

    response.lines().next().unwrap_or_default().to_string()
}

/// POST a JSON body over raw HTTP and return `(status line, response body)`. Keeps the
/// upload-targets contract test honest — it asserts the exact wire shape the one client flow
/// depends on, without going through the client that consumes it.
fn http_post_json(server_url: &str, path: &str, body: &str) -> (String, String) {
    http_send_json(server_url, "POST", path, body)
}

/// Send a JSON body with `method` over raw HTTP and return `(status line, response body)`.
fn http_send_json(server_url: &str, method: &str, path: &str, body: &str) -> (String, String) {
    http_send_json_as(server_url, method, path, body, None)
}

/// [`http_send_json`], with `token` as the bearer credential when one is given.
fn http_send_json_as(
    server_url: &str,
    method: &str,
    path: &str,
    body: &str,
    token: Option<&str>,
) -> (String, String) {
    let address = server_url.strip_prefix("http://").unwrap();
    let mut stream = std::net::TcpStream::connect(address).unwrap();

    let auth =
        token.map(|token| format!("Authorization: Bearer {}\r\n", token)).unwrap_or_default();

    write!(
        stream,
        "{} {} HTTP/1.1\r\nHost: {}\r\n{}Content-Type: application/json\r\n\
        Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        method,
        path,
        address,
        auth,
        body.len(),
        body
    )
    .unwrap();

    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();

    let status = response.lines().next().unwrap_or_default().to_string();
    let body = response.split("\r\n\r\n").nth(1).unwrap_or_default().to_string();

    (status, body)
}

#[track_caller]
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

/// The `details` of a `trust_changed` refusal under `--json`: exit 22, the error document on
/// stdout.
fn trust_changed_details(output: &Output) -> serde_json::Value {
    assert_eq!(output.status.code(), Some(22), "{}{}", stdout(output), stderr(output));
    let value: serde_json::Value = serde_json::from_str(&stdout(output)).unwrap();
    assert_eq!(value["error"]["code"], "trust_changed", "{}", value);
    value["error"]["details"].clone()
}

/// Walk a parcel's tree to the object at a warehouse path via `peek --json`, run in a directory
/// of the area — so a test can find (then delete) an object and prove a later walk skips it.
fn path_object_hash(area: &TestArea, dir: &str, parcel: &str, path: &str) -> String {
    let peeked = area.forklift(dir, &["--json", "store", "peek", parcel]);
    assert_success(&peeked);
    let value: serde_json::Value = serde_json::from_str(&stdout(&peeked)).unwrap();
    let mut hash = value["data"]["tree"].as_str().unwrap().to_string();

    for component in path.split('/') {
        let peeked = area.forklift(dir, &["--json", "store", "peek", &hash]);
        assert_success(&peeked);
        let value: serde_json::Value = serde_json::from_str(&stdout(&peeked)).unwrap();
        hash = value["data"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == component)
            .unwrap_or_else(|| panic!("no tree entry \"{}\" under {}", component, hash))["hash"]
            .as_str()
            .unwrap()
            .to_string();
    }

    hash
}

/// The object-store path of a loose object in a warehouse under the area (bays share it).
fn object_store_path(area: &TestArea, warehouse_dir: &str, hash: &str) -> PathBuf {
    area.path(warehouse_dir).join(".forklift").join("objects").join(&hash[0..2]).join(&hash[2..])
}

/// Create a warehouse under the area with the operator configured and the remote set.
fn prepare_warehouse(area: &TestArea, name: &str, remote_url: &str) {
    std::fs::create_dir_all(area.path(name)).unwrap();

    assert_success(&area.forklift(name, &["prepare"]));
    assert_success(
        &area.forklift(
            name,
            &["config", "set", "--global", "operator.identifier", "tester@forklift"],
        ),
    );
    assert_success(&area.forklift(name, &["config", "set", "remote.url", remote_url]));
}

/// FORK-109, at the site the bug actually lived: `lift_pallet_inner`'s candidate loop.
///
/// The loop walks each new parcel's tree against its parents' trees, and shares one
/// `seen_trees` ledger across the whole push — recording a subtree as visited *before* the
/// base-explained check, so a hash pruned once is never collected again. That is correct only
/// if parents are walked before their children. The old code iterated a reversed DFS preorder,
/// which is not a topological order.
///
/// The DAG below is the smallest one that exposes it end to end. `P` introduces `shared/`; `A`
/// and `B` both descend from `P` and leave `shared/` alone; `M` merges them:
///
/// ```text
///   R (remote head) → P → A ┐
///                     └─ B ─┴→ M (local head)
/// ```
///
/// The DFS emits `[M, B, P, A]`, so reversing it walks `A` before its own parent `P`. `A`
/// prunes `shared/` as explained by `P` and marks the hash seen; `P`'s own walk then reaches
/// `shared/` — genuinely new, since `R` has never seen it — finds it already marked, and skips
/// it. The subtree and its blob are never uploaded, the server's closure audit refuses the
/// push, and because the walk is deterministic the retry fails identically.
///
/// A unit test on the ordering function cannot catch a regression here: the loop can be
/// rewritten `for parcel_hash in new_parcels.iter().rev()` and still compile, with every
/// ordering test green. This one fails.
#[test]
fn a_lift_uploads_a_subtree_introduced_by_a_parent_of_both_merge_sides() {
    let area = TestArea::new("fork109-merge-order");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/base.txt", "base\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));

    // P — introduces `shared/`, which neither branch below will touch. Not lifted, so it is
    // part of the push under test.
    area.write_file("a/shared/s.txt", "introduced by P\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "P adds shared/"]));
    let p = pallet_head(&area, "a", "main");

    // B — a second line off P, touching only a root file.
    assert_success(&area.forklift("a", &["pallet", "create", "side", &p])); // pallet create also shifts
    area.write_file("a/b.txt", "b\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "B edits b.txt"]));

    // A — back on main, also off P, also touching only a root file.
    assert_success(&area.forklift("a", &["shift", "main"]));
    area.write_file("a/a.txt", "a\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "A edits a.txt"]));

    // M — the merge. Its ancestry re-reaches P through both sides.
    assert_success(&area.forklift("a", &["consolidate", "side"]));

    // The push carries M, A, B and P against a remote still at the base. If `shared/` is
    // dropped from the candidate set, the server's closure audit refuses this.
    let lifted = area.forklift("a", &["lift"]);
    assert_success(&lifted);

    // And the content really arrived: a fresh clone materializes the subtree P introduced.
    assert_success(&area.forklift(".", &["clone", &server.url, "verify"]));
    assert_eq!(area.read_file("verify/shared/s.txt"), "introduced by P\n");
    assert_eq!(area.read_file("verify/a.txt"), "a\n");
    assert_eq!(area.read_file("verify/b.txt"), "b\n");
}

/// A clone made into a directory that becomes a git working tree stages nothing of its
/// `.forklift` folder with `git add -A`, the warehouse configuration with the clone's token
/// included.
// Revert: drop the self-ignore from `warehouse_utils::fill` → ".forklift/config/warehouse.toml" is listed.
#[test]
fn git_add_all_stages_nothing_of_a_clones_forklift_folder() {
    let area = TestArea::new("clone-git-self-ignore");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/a.txt", "a\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a"]));
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "secret"]));
    assert!(area.read_file("b/.forklift/config/warehouse.toml").contains("secret"));

    let git = |args: &[&str]| {
        let output = Command::new("git")
            .args(args)
            .current_dir(area.path("b"))
            .output()
            .expect("git must be installed to run this test");
        assert!(
            output.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    git(&["init", "-q", "-b", "main"]);
    assert_eq!(git(&["add", "-A", "-n"]), "add 'a.txt'\n");
}

/// The ignore file is tracked content, like `.gitignore`: a warehouse that receives a pallet
/// tracking it gets the remote's rules, by either route a fresh warehouse takes onto a remote
/// pallet. Both routes prepare the target first, so a `prepare` that wrote a template ignore file
/// would collide with the tracked one.
#[test]
fn the_ignore_file_travels_with_the_pallet() {
    let area = TestArea::new("ignore-file-travels");
    let server = Server::start(&area, None);

    let rules = "# build output\n/build\n";
    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/.forkliftignore", rules);
    area.write_file("a/src.txt", "src\n");
    area.write_file("a/build/out.txt", "generated\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "track the ignore rules"]));
    assert_success(&area.forklift("a", &["lift"]));

    // Route 1: clone into a new directory.
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    assert_eq!(area.read_file("b/.forkliftignore"), rules);
    assert!(!area.path("b/build").exists(), "an ignored path is never part of the pallet");

    // The received rules are in force: an ignored build folder reads clean.
    area.write_file("b/build/out.txt", "generated in b\n");
    let status = area.forklift("b", &["stocktake"]);
    assert_success(&status);
    assert!(stdout(&status).contains("matches the inventory"), "{}", stdout(&status));

    // An edit to the rules is a change like any other, and reaches the other side.
    let widened = "# build output\n/build\n*.log\n";
    area.write_file("a/.forkliftignore", widened);
    assert_success(&area.forklift("a", &["load", ".forkliftignore"]));
    assert_success(&area.forklift("a", &["stack", "-m", "ignore logs"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("b", &["lower"]));
    assert_eq!(area.read_file("b/.forkliftignore"), widened);
}

/// The other route onto a remote pallet: prepare a fresh warehouse, point it at the remote and
/// lower. A template ignore file from `prepare` would make lower refuse to write the tracked one.
#[test]
fn a_prepared_warehouse_lowers_the_tracked_ignore_file() {
    let area = TestArea::new("ignore-file-lowered");
    let server = Server::start(&area, None);

    let rules = "/build\n";
    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/.forkliftignore", rules);
    area.write_file("a/src.txt", "src\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "track the ignore rules"]));
    assert_success(&area.forklift("a", &["lift"]));

    prepare_warehouse(&area, "c", &server.url);
    assert_success(&area.forklift("c", &["lower"]));
    assert_eq!(area.read_file("c/.forkliftignore"), rules);

    area.write_file("c/build/out.txt", "generated in c\n");
    let status = area.forklift("c", &["stocktake"]);
    assert_success(&status);
    assert!(stdout(&status).contains("matches the inventory"), "{}", stdout(&status));
}

/// A sparse clone whose scope leaves out the root holds the root ignore file in scope all
/// the same: it is fetched and materialized, its rules are in force, and an edit to it stacks
/// and travels both ways, while the other root files stay sealed. A staged edit in scope the
/// remote leaves alone is carried through the sparse lower.
#[test]
fn a_sparse_franchise_keeps_the_root_ignore_file_in_scope() {
    let area = TestArea::new("sparse-ignore-file");
    let server = Server::start(&area, None);

    let rules = "/src/build\n";
    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/.forkliftignore", rules);
    area.write_file("dev/README", "readme v1\n");
    area.write_file("dev/src/a.txt", "a v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src"]));
    assert_eq!(
        area.read_file("sparse/.forkliftignore"),
        rules,
        "the root ignore file is materialized"
    );
    assert!(!area.path("sparse/README").exists(), "another root file stays sealed");
    assert!(!area.path("sparse/docs").exists(), "an out-of-scope folder stays sealed");

    // The scope report names it, apart from the declared prefixes.
    let scope = area.forklift("sparse", &["--json", "scope"]);
    assert_success(&scope);
    let scope_json: serde_json::Value = serde_json::from_str(&stdout(&scope)).unwrap();
    assert_eq!(
        scope_json["data"]["checkout_scope"],
        serde_json::json!(["src"]),
        "{}",
        stdout(&scope)
    );
    assert_eq!(
        scope_json["data"]["implicit_scope"],
        serde_json::json!([".forkliftignore", ".gitignore"]),
        "{}",
        stdout(&scope)
    );
    assert_eq!(scope_json["data"]["fetch_scope"], serde_json::json!(["src"]), "{}", stdout(&scope));
    assert_eq!(
        scope_json["data"]["implicit_fetch_scope"],
        serde_json::json!([".forkliftignore", ".gitignore"]),
        "{}",
        stdout(&scope)
    );

    // The rules are in force: an ignored build folder inside the scope reads clean.
    area.write_file("sparse/src/build/out.txt", "generated\n");
    let status = area.forklift("sparse", &["stocktake"]);
    assert_success(&status);
    assert!(stdout(&status).contains("matches the inventory"), "{}", stdout(&status));

    // An edit to the rules made in the sparse checkout stacks, lifts and reaches a full one.
    let widened = "/src/build\n*.log\n";
    area.write_file("sparse/.forkliftignore", widened);
    assert_success(&area.forklift("sparse", &["load", ".forkliftignore"]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "ignore logs"]));
    assert_success(&area.forklift("sparse", &["lift"]));
    assert_success(&area.forklift("dev", &["lower"]));
    assert_eq!(area.read_file("dev/.forkliftignore"), widened);
    assert_eq!(
        area.read_file("dev/README"),
        "readme v1\n",
        "the sealed root file survives the sparse stack"
    );
    assert_eq!(area.read_file("dev/docs/guide.md"), "guide v1\n");

    // And an edit made on the full side reaches the sparse one.
    let narrowed = "/src/build\n";
    area.write_file("dev/.forkliftignore", narrowed);
    area.write_file("dev/README", "readme v2\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "drop the log rule"]));
    assert_success(&area.forklift("dev", &["lift"]));
    // A staged edit in scope that the remote's parcel leaves alone is carried through the lower.
    area.write_file("sparse/src/a.txt", "a mine\n");
    assert_success(&area.forklift("sparse", &["load", "src"]));
    assert_success(&area.forklift("sparse", &["lower"]));
    assert_eq!(area.read_file("sparse/.forkliftignore"), narrowed);
    assert!(!area.path("sparse/README").exists(), "the lowered root file stays sealed");

    let status = area.forklift("sparse", &["--json", "stocktake"]);
    let json: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert_eq!(
        json["data"]["staged"],
        serde_json::json!([{"kind": "modified", "path": "src/a.txt"}]),
        "{}",
        stdout(&status)
    );
    assert!(json["data"].get("unstaged").is_none(), "{}", stdout(&status));
}

/// The root ignore file is in scope without being a declared prefix, so the sparse verbs that
/// guard a prefix's shape or contents treat it as an ordinary file: unstaging an edit to it is
/// no type change, and an edit to it does not block narrowing some other prefix away.
#[test]
fn a_sparse_checkout_unstages_the_root_ignore_file_and_narrows_past_an_edit_to_it() {
    let area = TestArea::new("sparse-ignore-file-verbs");
    let server = Server::start(&area, None);

    let rules = "/src/build\n";
    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/.forkliftignore", rules);
    area.write_file("dev/src/a.txt", "a v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(
        &area.forklift(".", &["clone", &server.url, "sparse", "--only", "src", "--only", "docs"]),
    );

    // A staged edit to the rules unstages back to the head's version, by name and as part of
    // the root folder — the folder form rebuilds the root shard, whose files are on the spine.
    area.write_file("sparse/.forkliftignore", "/src/build\n*.log\n");
    assert_success(&area.forklift("sparse", &["load", ".forkliftignore"]));
    assert_success(&area.forklift("sparse", &["unload", ".forkliftignore"]));
    assert_success(&area.forklift("sparse", &["load", ".forkliftignore"]));
    assert_success(&area.forklift("sparse", &["unload", "."]));
    let status = area.forklift("sparse", &["--json", "stocktake"]);
    assert_success(&status);
    let json: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert_eq!(
        json["data"]["staged_count"],
        serde_json::json!(0),
        "the edit is unstaged: {}",
        stdout(&status)
    );
    assert_eq!(
        json["data"]["unstaged"],
        serde_json::json!([{"kind": "modified", "path": ".forkliftignore"}]),
        "{}",
        stdout(&status)
    );

    // The edit is still on disk, unstaged; narrowing "docs" away is not blocked by it.
    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));
    assert!(!area.path("sparse/docs").exists(), "the narrowed prefix is de-materialized");
    assert_eq!(
        area.read_file("sparse/.forkliftignore"),
        "/src/build\n*.log\n",
        "the unstaged edit to the rules survives the narrow"
    );
}

/// A sparse clone holds the `.gitignore` of every folder above its scope, so it ignores exactly
/// what a full checkout ignores there: each is fetched and materialized, an edit to one stacks and
/// travels both ways, and a `.gitignore` beside the scope stays sealed.
#[test]
fn a_sparse_franchise_holds_the_spine_gitignore_files_and_ignores_what_a_full_one_does() {
    let area = TestArea::new("sparse-spine-gitignore");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/.gitignore", "*.log\n");
    area.write_file("dev/src/.gitignore", "build/\n");
    area.write_file("dev/src/api/.gitignore", "tmp/\n");
    area.write_file("dev/src/api/a.txt", "a v1\n");
    area.write_file("dev/src/web/.gitignore", "*.txt\n");
    area.write_file("dev/src/web/w.md", "w v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));
    assert_eq!(
        area.read_file("sparse/.gitignore"),
        "*.log\n",
        "the root .gitignore is materialized"
    );
    assert_eq!(
        area.read_file("sparse/src/.gitignore"),
        "build/\n",
        "a spine .gitignore is materialized"
    );
    assert_eq!(area.read_file("sparse/src/api/.gitignore"), "tmp/\n");
    assert!(!area.path("sparse/src/web").exists(), "a .gitignore beside the scope stays sealed");
    assert!(!area.path("sparse/docs").exists());

    let scope = area.forklift("sparse", &["--json", "scope"]);
    assert_success(&scope);
    let scope_json: serde_json::Value = serde_json::from_str(&stdout(&scope)).unwrap();
    let implicit = serde_json::json!([".forkliftignore", ".gitignore", "src/.gitignore"]);
    assert_eq!(scope_json["data"]["implicit_scope"], implicit, "{}", stdout(&scope));
    assert_eq!(scope_json["data"]["implicit_fetch_scope"], implicit, "{}", stdout(&scope));

    // Each level's rules are in force in both checkouts alike, and an unignored file still shows.
    for checkout in ["dev", "sparse"] {
        for file in
            ["src/api/x.log", "src/api/build/out.o", "src/api/tmp/t", "src/api/deep/build/o"]
        {
            area.write_file(&format!("{}/{}", checkout, file), "generated\n");
        }
        area.write_file(&format!("{}/src/api/new.txt", checkout), "new\n");
        let status = area.forklift(checkout, &["--json", "stocktake"]);
        assert_success(&status);
        let json: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
        assert_eq!(
            json["data"]["staged_count"],
            serde_json::json!(0),
            "{}: {}",
            checkout,
            stdout(&status)
        );
        assert_eq!(
            json["data"]["unstaged"],
            serde_json::json!([{"kind": "untracked", "path": "src/api/new.txt"}]),
            "{}: {}",
            checkout,
            stdout(&status)
        );
        forklift_core::util::file_utils::remove_file(
            area.path(&format!("{}/src/api/new.txt", checkout)),
        )
        .unwrap();
    }

    // An edit to a spine .gitignore made in the sparse checkout stacks, lifts and reaches a full one.
    area.write_file("sparse/src/.gitignore", "build/\n*.o\n");
    assert_success(&area.forklift("sparse", &["load", "src/.gitignore"]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "ignore objects"]));
    assert_success(&area.forklift("sparse", &["lift"]));
    assert_success(&area.forklift("dev", &["lower"]));
    assert_eq!(area.read_file("dev/src/.gitignore"), "build/\n*.o\n");
    assert_eq!(
        area.read_file("dev/src/web/.gitignore"),
        "*.txt\n",
        "the sealed .gitignore survives the sparse stack"
    );
    assert_eq!(area.read_file("dev/docs/guide.md"), "guide v1\n");

    // And an edit made on the full side reaches the sparse one.
    area.write_file("dev/.gitignore", "*.log\n*.tmp\n");
    assert_success(&area.forklift("dev", &["load", ".gitignore"]));
    assert_success(&area.forklift("dev", &["stack", "-m", "ignore tmp"]));
    assert_success(&area.forklift("dev", &["lift"]));
    assert_success(&area.forklift("sparse", &["lower"]));
    assert_eq!(area.read_file("sparse/.gitignore"), "*.log\n*.tmp\n");

    let status = area.forklift("sparse", &["--json", "stocktake"]);
    assert_success(&status);
    let json: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert_eq!(json["data"]["staged_count"], serde_json::json!(0), "{}", stdout(&status));
}

/// Narrowing a prefix away takes the `.gitignore` of each folder no kept path is under with it, so
/// it refuses while that file holds uncommitted work, and otherwise removes the file and its staged
/// entry, after which a scoped stack goes through.
#[test]
fn narrow_takes_a_spine_gitignore_it_no_longer_needs_and_refuses_while_it_is_edited() {
    let area = TestArea::new("sparse-narrow-spine-gitignore");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/.gitignore", "*.log\n");
    area.write_file("dev/src/.gitignore", "build/\n");
    area.write_file("dev/src/api/a.txt", "a v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    area.write_file("dev/lib/l.txt", "l v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift(
        ".",
        &["clone", &server.url, "sparse", "--only", "src/api", "--only", "docs", "--only", "lib"],
    ));
    assert_eq!(area.read_file("sparse/src/.gitignore"), "build/\n");

    // A staged edit to it blocks narrowing src/api away, naming the file, and survives.
    area.write_file("sparse/src/.gitignore", "build/\n*.o\n");
    assert_success(&area.forklift("sparse", &["load", "src/.gitignore"]));
    let refused = area.forklift("sparse", &["--json", "scope", "narrow", "src/api"]);
    assert_eq!(refused.status.code(), Some(12), "narrow_unclean exits 12: {}", stderr(&refused));
    let json: serde_json::Value = serde_json::from_str(&stdout(&refused)).unwrap();
    assert_eq!(json["error"]["code"], "narrow_unclean", "{}", stdout(&refused));
    assert!(
        json["error"]["message"].as_str().unwrap().contains("\"src/.gitignore\""),
        "{}",
        stdout(&refused)
    );
    assert_eq!(area.read_file("sparse/src/.gitignore"), "build/\n*.o\n");
    assert!(area.path("sparse/src/api/a.txt").exists(), "nothing is removed by a refused narrow");

    // Unstaged, the edit still blocks it.
    assert_success(&area.forklift("sparse", &["unload", "src/.gitignore"]));
    let refused = area.forklift("sparse", &["--json", "scope", "narrow", "src/api"]);
    assert_eq!(refused.status.code(), Some(12), "{}", stderr(&refused));

    // The rules it keeps do not block narrowing docs away: the narrowed scope still holds them.
    area.write_file("sparse/.gitignore", "*.log\n*.tmp\n");
    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));
    assert_eq!(area.read_file("sparse/.gitignore"), "*.log\n*.tmp\n");
    area.write_file("sparse/.gitignore", "*.log\n");

    // Reverted, the narrow goes through: the file and its staged entry leave with the prefix,
    // and the folder stays with what else is in it.
    area.write_file("sparse/src/.gitignore", "build/\n");
    area.write_file("sparse/src/build/out.o", "generated\n");
    assert_success(&area.forklift("sparse", &["scope", "narrow", "src/api"]));
    assert!(
        !area.path("sparse/src/.gitignore").exists(),
        "the spine .gitignore leaves with the prefix"
    );
    assert!(!area.path("sparse/src/api").exists());
    assert_eq!(
        area.read_file("sparse/src/build/out.o"),
        "generated\n",
        "the folder keeps what is not tracked"
    );
    let scope = area.forklift("sparse", &["--json", "scope"]);
    let scope_json: serde_json::Value = serde_json::from_str(&stdout(&scope)).unwrap();
    assert_eq!(
        scope_json["data"]["implicit_scope"],
        serde_json::json!([".forkliftignore", ".gitignore"]),
        "{}",
        stdout(&scope)
    );

    // No removal is staged for it, and what it ignored is no longer ignored: the rules left too.
    let status = area.forklift("sparse", &["--json", "stocktake"]);
    assert_success(&status);
    let json: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert_eq!(json["data"]["staged_count"], serde_json::json!(0), "{}", stdout(&status));
    assert_eq!(
        json["data"]["unstaged"],
        serde_json::json!([{"kind": "untracked", "path": "src/"}]),
        "{}",
        stdout(&status)
    );
    forklift_core::util::file_utils::remove_dir_all(area.path("sparse/src")).unwrap();

    // A scoped stack goes through, and a full checkout keeps the file.
    area.write_file("sparse/lib/l.txt", "l v2\n");
    assert_success(&area.forklift("sparse", &["load", "lib/l.txt"]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "lib v2"]));
    assert_success(&area.forklift("sparse", &["lift"]));
    assert_success(&area.forklift("dev", &["lower"]));
    assert_eq!(area.read_file("dev/lib/l.txt"), "l v2\n");
    assert_eq!(area.read_file("dev/src/.gitignore"), "build/\n");
    assert_eq!(area.read_file("dev/src/api/a.txt"), "a v1\n");
}

/// What leaves on a narrow is what the narrowed scope stops holding: a dropped prefix a kept one
/// still holds takes nothing with it.
///
/// Revert: remove a dropped prefix a kept one holds → the edit is lost.
#[test]
fn narrow_removes_only_what_leaves_the_scope() {
    let area = TestArea::new("sparse-narrow-leaves");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/lib/sub/s.txt", "s v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift(
        ".",
        &["clone", &server.url, "sparse", "--only", "lib", "--only", "lib/sub", "--only", "docs"],
    ));

    // lib still holds lib/sub, so dropping it removes nothing and keeps the edit in it.
    area.write_file("sparse/lib/sub/s.txt", "s v2\n");
    assert_success(&area.forklift("sparse", &["scope", "narrow", "lib/sub"]));
    assert_eq!(area.read_file("sparse/lib/sub/s.txt"), "s v2\n");
    let status = area.forklift("sparse", &["--json", "stocktake"]);
    let json: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert_eq!(
        json["data"]["unstaged"],
        serde_json::json!([{"kind": "modified", "path": "lib/sub/s.txt"}]),
        "{}",
        stdout(&status)
    );
    assert_success(&area.forklift("sparse", &["load", "lib/sub/s.txt"]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "s v2"]));
}

/// A scope file written before the root ignore file joined every scope is refused on read, rather
/// than read under today's meaning — under which the never-inventoried ignore file would show as
/// a removal and the next stack would commit it.
#[test]
fn a_sparse_warehouse_with_an_unversioned_scope_file_is_refused() {
    let area = TestArea::new("sparse-legacy-scope");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/.forkliftignore", "/src/build\n");
    area.write_file("dev/src/a.txt", "a v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src"]));

    // Rewrite the recorded scopes in the unversioned form an older Forklift wrote.
    // So is format 3, whose scopes left the spine .gitignore files out.
    for contents in ["src\n", "/forklift-scope 3\nsrc\n"] {
        for file in ["sparse/.forklift/config/fetch-scope", "sparse/.forklift/scope"] {
            assert!(area.path(file).exists(), "the sparse clone records {}", file);
            std::fs::write(area.path(file), contents).unwrap();
        }

        for verb in [&["stocktake"][..], &["stack", "-m", "nothing"][..]] {
            let refused = area.forklift("sparse", verb);
            assert!(
                !refused.status.success(),
                "{:?} must refuse {:?}: {}",
                verb,
                contents,
                stdout(&refused)
            );
            assert!(
                stderr(&refused).contains("older version of Forklift"),
                "{:?}: {}",
                verb,
                stderr(&refused)
            );
            // The fetch scope is read first, and heal is its way out.
            assert!(
                stderr(&refused).contains("\"forklift heal\""),
                "{:?}: {}",
                verb,
                stderr(&refused)
            );
        }
    }
}

#[test]
fn lift_franchise_lower_round_trip() {
    let area = TestArea::new("round-trip");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/readme.txt", "hello remote\n");
    area.write_file("a/src/main.txt", "fn main\n");

    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first parcel"]));

    area.write_file("a/readme.txt", "hello remote, twice\n");
    assert_success(&area.forklift("a", &["load", "readme.txt"]));
    assert_success(&area.forklift("a", &["stack", "-m", "second parcel"]));

    let lifted = area.forklift("a", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted pallet \"main\""), "{}", stdout(&lifted));

    // Lifting again is a clean no-op.
    let again = area.forklift("a", &["lift"]);
    assert_success(&again);
    assert!(stdout(&again).contains("Already up to date"), "{}", stdout(&again));

    // Clone into a fresh directory.
    let franchised = area.forklift(".", &["clone", &server.url, "b"]);
    assert_success(&franchised);
    assert!(stdout(&franchised).contains("Cloned"), "{}", stdout(&franchised));

    assert_eq!(area.read_file("b/readme.txt"), "hello remote, twice\n");
    assert_eq!(area.read_file("b/src/main.txt"), "fn main\n");

    // The clone is a normal warehouse: clean, with the full history.
    let status = area.forklift("b", &["stocktake"]);
    assert_success(&status);
    assert!(stdout(&status).contains("nothing is staged"), "{}", stdout(&status));
    assert!(stdout(&status).contains("matches the inventory"), "{}", stdout(&status));

    let history = area.forklift("b", &["history"]);
    assert_success(&history);
    assert!(stdout(&history).contains("first parcel"));
    assert!(stdout(&history).contains("second parcel"));

    // New work in A flows to B through the remote.
    area.write_file("a/src/main.txt", "fn main v2\n");
    assert_success(&area.forklift("a", &["load", "src/main.txt"]));
    assert_success(&area.forklift("a", &["stack", "-m", "third parcel"]));
    assert_success(&area.forklift("a", &["lift"]));

    let lowered = area.forklift("b", &["lower"]);
    assert_success(&lowered);
    assert!(stdout(&lowered).contains("Lowered pallet \"main\""), "{}", stdout(&lowered));
    assert_eq!(area.read_file("b/src/main.txt"), "fn main v2\n");

    let lowered_again = area.forklift("b", &["lower"]);
    assert_success(&lowered_again);
    assert!(stdout(&lowered_again).contains("Already up to date"), "{}", stdout(&lowered_again));
}

/// A text long enough for its versions to be stored as deltas, ending in `end`.
fn long_text(end: &str) -> String {
    (0..2000).map(|n| format!("line {}\n", n)).chain([format!("{}\n", end)]).collect()
}

/// Leave `directory`'s store holding the file content `text` only as a delta whose base is lost,
/// whatever copy it held loose. Returns its hash.
fn hold_on_a_lost_base(area: &TestArea, directory: &str, text: &str) -> String {
    use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
    use forklift_core::model::blob::Blob;
    use forklift_core::util::file_utils;
    use forklift_core::util::pack_utils::{IngestBase, IngestStored, StoreIngest};

    let blob = |content: &str| {
        LooseObjectBuilder::build_blob(&Blob { content: content.as_bytes().to_vec() })
    };
    let (base, target) = (blob(&long_text("the lost base")), blob(text));
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(directory));
    let _ = file_utils::remove_file(file_utils::get_path_for_object_file(&target.hash).unwrap());
    assert!(!file_utils::does_object_exist(&target.hash).unwrap(), "no pack held it");
    let packs = || -> std::collections::BTreeSet<PathBuf> {
        let folder = area.path(&format!("{}/.forklift/objects/pack", directory));
        let entries = std::fs::read_dir(folder).into_iter().flatten();
        entries.map(|entry| entry.unwrap().path()).collect()
    };
    let before = packs();
    let mut ingest = StoreIngest::new().unwrap();
    ingest.store(&base).unwrap();
    ingest.finish().unwrap();
    let of_base: Vec<PathBuf> = packs().difference(&before).cloned().collect();
    assert!(!of_base.is_empty(), "the base has a pack of its own to lose");

    let mut ingest = StoreIngest::new().unwrap();
    let on_base = IngestBase { hash: &base.hash, bytes: &base.content, depth: 0 };
    let stored = ingest.store_with_base(&target, Some(on_base)).unwrap();
    assert_eq!(stored, IngestStored::Delta { depth: 1 });
    ingest.finish().unwrap();
    for pack in of_base {
        file_utils::remove_file(pack).unwrap();
    }
    assert!(file_utils::does_object_exist(&target.hash).unwrap());
    assert!(file_utils::retrieve_object_by_hash_uncached(&target.hash).is_err());
    target.hash
}

/// A clone that holds a new version of a file only as a delta whose base is lost gets a readable
/// copy from `lower`, and the file with it.
#[test]
fn a_lower_replaces_an_object_whose_delta_base_is_lost() {
    use forklift_core::util::file_utils;

    let area = TestArea::new("lower-lost-base");
    let server = Server::start(&area, None);
    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/f.txt", "first\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    let new = long_text("a changed end");
    let target = hold_on_a_lost_base(&area, "b", &new);

    area.write_file("a/f.txt", &new);
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "second"]));
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift("b", &["lower"]));
    assert_eq!(area.read_file("b/f.txt"), new);
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("b"));
    file_utils::retrieve_object_by_hash_uncached(&target).unwrap();
}

/// A pass-through HTTP proxy in front of a real server that answers every batch fetch with a `404`,
/// as a remote without the batch endpoint would.
struct BatchlessProxy {
    url: String,
    batch_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl BatchlessProxy {
    fn start(upstream: &str) -> BatchlessProxy {
        let batch_requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&batch_requests);
        let proxy = InterceptingProxy::start(upstream, move |path| {
            path.ends_with("/objects/batch").then(|| {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
            })
        });

        BatchlessProxy { url: proxy.url, batch_requests }
    }
}

/// A pass-through HTTP proxy in front of a real server. A request whose path `intercept` answers
/// gets that answer (a whole HTTP response); everything else is forwarded unchanged, one request
/// per connection (`Connection: close` on the forwarded request, so the server closes after its
/// answer and the copy below ends).
struct InterceptingProxy {
    url: String,
}

type Intercept = dyn Fn(&str, &str) -> Option<Vec<u8>> + Send + Sync;
type Rewrite = dyn Fn(&str) -> String + Send + Sync;

impl InterceptingProxy {
    fn start(
        upstream: &str,
        intercept: impl Fn(&str) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> InterceptingProxy {
        InterceptingProxy::start_seeing(upstream, move |path, _| intercept(path))
    }

    /// As [`InterceptingProxy::start`], with `intercept` also given the request's head.
    fn start_seeing(
        upstream: &str,
        intercept: impl Fn(&str, &str) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> InterceptingProxy {
        InterceptingProxy::launch(
            upstream,
            std::sync::Arc::new(intercept),
            std::sync::Arc::new(str::to_string),
        )
    }

    /// A proxy that intercepts nothing and forwards each request with its path rewritten by
    /// `rewrite`, as an intermediary that normalizes paths before routing does.
    fn start_rewriting(
        upstream: &str,
        rewrite: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> InterceptingProxy {
        InterceptingProxy::launch(
            upstream,
            std::sync::Arc::new(|_: &str, _: &str| None),
            std::sync::Arc::new(rewrite),
        )
    }

    fn launch(
        upstream: &str,
        intercept: std::sync::Arc<Intercept>,
        rewrite: std::sync::Arc<Rewrite>,
    ) -> InterceptingProxy {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let upstream = upstream.trim_start_matches("http://").trim_end_matches('/').to_string();

        // The acceptor lives for the rest of the test process, like `HookServer`'s.
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(downstream) = stream else { continue };
                let upstream = upstream.clone();
                let intercept = std::sync::Arc::clone(&intercept);
                let rewrite = std::sync::Arc::clone(&rewrite);

                std::thread::spawn(move || {
                    InterceptingProxy::serve(downstream, &upstream, &*intercept, &*rewrite)
                });
            }
        });

        InterceptingProxy { url }
    }

    fn serve(
        mut downstream: std::net::TcpStream,
        upstream: &str,
        intercept: &Intercept,
        rewrite: &Rewrite,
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

        let path = request_line.split_whitespace().nth(1).unwrap_or_default();

        if let Some(answer) = intercept(path, &head) {
            let _ = downstream.write_all(&answer);
            return;
        }

        let Ok(mut server) = std::net::TcpStream::connect(upstream) else { return };
        let request_line = request_line.replacen(path, &rewrite(path), 1);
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

/// A remote whose batch lane closes is named in the command's output, and a healthy one is not
/// (FORK-268). The same change is lowered twice: once straight from the server, once through a proxy
/// that refuses every batch fetch, so the only difference between the runs is the lane.
///
/// Revert: drop `report.batch_lane = client.batch_lane_closure()` from `lower` → the proxied run
/// prints no line and carries no `batch_lane`; set it unconditionally → the direct run carries one.
#[test]
fn lower_names_a_closed_batch_lane_and_a_healthy_lower_does_not() {
    let area = TestArea::new("batch-lane");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/docs/readme.txt", "hello\n");
    area.write_file("a/src/main.txt", "fn main\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first"]));
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "direct"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "proxied"]));

    // Two directories and two files change, so the lower's tree and blob waves each miss more
    // than one object and go to the batch lane.
    area.write_file("a/docs/readme.txt", "hello again\n");
    area.write_file("a/src/main.txt", "fn main v2\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "second"]));
    assert_success(&area.forklift("a", &["lift"]));

    let proxy = BatchlessProxy::start(&server.url);
    assert_success(&area.forklift("proxied", &["config", "set", "remote.url", &proxy.url]));

    let fallback = "does not serve batch downloads";

    let direct = area.forklift("direct", &["lower"]);
    assert_success(&direct);
    assert!(stdout(&direct).contains("Lowered pallet \"main\""), "{}", stdout(&direct));
    assert!(
        !stdout(&direct).contains(fallback),
        "a healthy lower names no fallback: {}",
        stdout(&direct)
    );
    assert!(!stdout(&direct).contains("one object at a time"), "{}", stdout(&direct));

    let proxied = area.forklift("proxied", &["--json", "lower"]);
    assert_success(&proxied);
    assert!(
        proxy.batch_requests.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "the lower must have asked the proxy for a batch, or this run proves nothing"
    );
    let document: serde_json::Value = serde_json::from_str(&stdout(&proxied)).unwrap();
    assert_eq!(document["data"]["outcome"], "lowered", "{}", document);
    assert_eq!(document["data"]["batch_lane"], "endpoint_absent", "{}", document);
    assert_eq!(area.read_file("proxied/src/main.txt"), "fn main v2\n");

    // The human form names it in one line; the direct run's JSON carries no field at all.
    area.write_file("a/docs/readme.txt", "hello a third time\n");
    area.write_file("a/src/main.txt", "fn main v3\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "third"]));
    assert_success(&area.forklift("a", &["lift"]));

    let human = area.forklift("proxied", &["lower"]);
    assert_success(&human);
    assert!(stdout(&human).contains(fallback), "{}", stdout(&human));

    let direct_json = area.forklift("direct", &["--json", "lower"]);
    assert_success(&direct_json);
    let document: serde_json::Value = serde_json::from_str(&stdout(&direct_json)).unwrap();
    assert_eq!(document["data"]["outcome"], "lowered", "{}", document);
    assert!(document["data"].get("batch_lane").is_none(), "{}", document);
}

// A lower refused over an untracked file where the remote's head adds one changes nothing, and leaves
// no interrupted operation behind. Revert: raise lower's operation marker before its collision
// check → every later command refuses until heal, and heal completes a lower that never ran.
#[test]
fn a_lower_refused_over_an_untracked_file_leaves_nothing_standing() {
    let area = TestArea::new("lower-collision");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/readme.txt", "hello\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    area.write_file("a/added.txt", "theirs\n");
    assert_success(&area.forklift("a", &["load", "added.txt"]));
    assert_success(&area.forklift("a", &["stack", "-m", "second"]));
    assert_success(&area.forklift("a", &["lift"]));

    area.write_file("b/added.txt", "mine\n");
    let lowered = area.forklift("b", &["lower"]);
    assert!(!lowered.status.success(), "the untracked file must refuse the lower");
    assert_eq!(area.read_file("b/added.txt"), "mine\n");

    let stacked = area.forklift("b", &["stack", "-m", "nothing"]);
    assert!(
        stderr(&stacked).contains("Nothing to stack"),
        "no operation may stand: {}",
        stderr(&stacked)
    );
}

/// A bay whose remote moved only `app.txt` lowers past every local change the new parcel leaves
/// alone, and each comes through as it was: an unstaged edit, an unstaged removal, a staged edit,
/// a staged removal, a staged move into a new nested directory and a staged new file in one.
///
/// Reverts: the lower's whole-bay clean check back → refused; the carried build dropped → the
/// staged changes are demoted to unstaged ones and the backdated edit to `bob.txt`, proved
/// against the tree's hash, vanishes; the rollup clear dropped → every staged change hides behind
/// the root's rollup, which still names the remote's tree; the kept state dropped → the staged removal comes back as unstaged.
#[test]
fn a_lower_keeps_the_local_changes_the_remote_left_alone() {
    let area = TestArea::new("lower-keeps-disjoint");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    for (path, content) in [
        ("app.txt", "app v1\n"),
        ("bob.txt", "bob v1\n"),
        ("staged.txt", "staged v1\n"),
        ("gone.txt", "gone\n"),
        ("lost.txt", "lost\n"),
        ("mv/from.txt", "moving\n"),
    ] {
        area.write_file(&format!("a/{}", path), content);
    }
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    area.write_file("a/app.txt", "app v2\n");
    assert_success(&area.forklift("a", &["load", "app.txt"]));
    assert_success(&area.forklift("a", &["stack", "-m", "second"]));
    assert_success(&area.forklift("a", &["lift"]));

    area.write_file("b/staged.txt", "staged mine\n");
    forklift_core::util::file_utils::remove_file(area.path("b/gone.txt")).unwrap();
    forklift_core::util::file_utils::remove_file(area.path("b/mv/from.txt")).unwrap();
    area.write_file("b/new/deep/to.txt", "moving\n");
    area.write_file("b/fresh/nested/new.txt", "fresh\n");
    assert_success(&area.forklift("b", &["load", "."]));
    area.write_file("b/bob.txt", "bob mine\n");
    // Old enough that a stat taken now proves whatever hash it is recorded with.
    backdate(&area.path("b/bob.txt"), 60);
    forklift_core::util::file_utils::remove_file(area.path("b/lost.txt")).unwrap();
    let before = stdout(&area.forklift("b", &["--json", "stocktake"]));

    assert_success(&area.forklift("b", &["lower"]));
    assert_eq!(area.read_file("b/app.txt"), "app v2\n");
    assert_eq!(area.read_file("b/bob.txt"), "bob mine\n");
    let status = area.forklift("b", &["--json", "stocktake"]);
    let json: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    let was: serde_json::Value = serde_json::from_str(&before).unwrap();
    assert_eq!(json["data"]["staged"], was["data"]["staged"], "{}", stdout(&status));
    assert_eq!(json["data"]["staged"].as_array().map(Vec::len), Some(4), "{}", stdout(&status));
    assert_eq!(
        json["data"]["unstaged"],
        serde_json::json!([{"kind": "modified", "path": "bob.txt"}, {"kind": "removed", "path": "lost.txt"}]),
        "{}",
        stdout(&status)
    );
}

/// A half-finished `unload` is not a local change to carry: the lower refuses until it is run
/// again, and the bay stays where it was.
///
/// Revert: drop the check in `shift_utils::collect_carried` → the lower succeeds and clears the
/// record, red.
#[test]
fn a_lower_over_a_stopped_unload_refuses() {
    let area = TestArea::new("lower-stopped-unload");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/app.txt", "app v1\n");
    area.write_file("a/dir/kept.txt", "kept\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    area.write_file("a/app.txt", "app v2\n");
    assert_success(&area.forklift("a", &["load", "app.txt"]));
    assert_success(&area.forklift("a", &["stack", "-m", "second"]));
    assert_success(&area.forklift("a", &["lift"]));

    area.write_file("b/dir/kept.txt", "kept, edited\n");
    assert_success(&area.forklift("b", &["load", "."]));
    let marker = forklift_core::util::load_guard_utils::marker_path_under(&area.path("b"));
    for at in 1..20 {
        forklift_command()
            .args(["unload", "dir"])
            .current_dir(area.path("b"))
            .env("FORKLIFT_GLOBAL_CONFIG", area.path("area-global.toml"))
            .env("FORKLIFT_DEBUG_CRASH_AT_RENAME", at.to_string())
            .output()
            .unwrap();
        if marker.exists() {
            break;
        }
    }
    assert!(marker.exists(), "no stop left the unload unfinished");

    let refused = area.forklift("b", &["lower"]);
    assert_eq!(refused.status.code(), Some(20), "{}", stderr(&refused));
    assert_eq!(area.read_file("b/app.txt"), "app v1\n");

    assert_success(&area.forklift("b", &["unload", "dir"]));
    assert_success(&area.forklift("b", &["lower"]));
    assert_eq!(area.read_file("b/app.txt"), "app v2\n");
}

/// A lower carries local changes across without reading the ignore file, so one the current
/// dialect refuses does not stop it: here the bay's own unstaged edit of `.forkliftignore` to an
/// old regex-dialect line. The edit comes through as it was, and stocktake still refuses the line.
#[test]
fn a_lower_carries_a_change_while_the_ignore_file_is_refused() {
    let area = TestArea::new("lower-refused-ignore");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/app.txt", "app v1\n");
    area.write_file("a/.forkliftignore", "target/\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    area.write_file("a/app.txt", "app v2\n");
    assert_success(&area.forklift("a", &["load", "app.txt"]));
    assert_success(&area.forklift("a", &["stack", "-m", "second"]));
    assert_success(&area.forklift("a", &["lift"]));

    area.write_file("b/.forkliftignore", "^target(/.*)?$\n");
    let refused = area.forklift("b", &["stocktake"]);
    assert!(
        !refused.status.success() && stderr(&refused).contains("reads as a regex"),
        "{}",
        stderr(&refused)
    );

    assert_success(&area.forklift("b", &["lower"]));
    assert_eq!(area.read_file("b/app.txt"), "app v2\n");
    assert_eq!(area.read_file("b/.forkliftignore"), "^target(/.*)?$\n");
    let refused = area.forklift("b", &["stocktake"]);
    assert!(
        !refused.status.success() && stderr(&refused).contains("reads as a regex"),
        "{}",
        stderr(&refused)
    );

    area.write_file("b/.forkliftignore", "re:^target(/.*)?$\n");
    let status = json_of(&area.forklift("b", &["--json", "stocktake"]));
    assert_eq!(
        status["data"]["unstaged"],
        serde_json::json!([{"kind": "modified", "path": ".forkliftignore"}]),
        "{}",
        status
    );
}

/// A lower whose remote parcel touches a local change refuses, naming every such path and none
/// it leaves alone, and changes nothing: a staged and an unstaged edit the remote overwrites, a
/// staged new file where the remote creates a directory, one where it creates a file in place of
/// the new file's directory, and one under a directory the remote removes.
///
/// Reverts: the descendant half of the overlap rule dropped → `flip` goes unnamed; its ancestor
/// half dropped → `d/new.txt` and `old/new.txt` go unnamed.
#[test]
fn a_lower_over_a_local_change_it_would_touch_refuses_and_changes_nothing() {
    let area = TestArea::new("lower-overlap");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    for (path, content) in [
        ("app.txt", "app v1\n"),
        ("app2.txt", "app2 v1\n"),
        ("old/x.txt", "x\n"),
        ("safe.txt", "safe\n"),
    ] {
        area.write_file(&format!("a/{}", path), content);
    }
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    area.write_file("a/app.txt", "app v2\n");
    area.write_file("a/app2.txt", "app2 v2\n");
    area.write_file("a/flip/inner.txt", "theirs\n");
    area.write_file("a/d", "theirs\n");
    forklift_core::util::file_utils::remove_dir_all(area.path("a/old")).unwrap();
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "second"]));
    assert_success(&area.forklift("a", &["lift"]));

    area.write_file("b/app.txt", "app mine\n");
    area.write_file("b/flip", "mine\n");
    area.write_file("b/d/new.txt", "mine\n");
    area.write_file("b/old/new.txt", "mine\n");
    assert_success(&area.forklift("b", &["load", "."]));
    area.write_file("b/app2.txt", "app2 mine\n");
    area.write_file("b/safe.txt", "safe mine\n");
    let before = stdout(&area.forklift("b", &["--json", "stocktake"]));

    let lowered = area.forklift("b", &["lower"]);
    assert!(!lowered.status.success(), "{}", stdout(&lowered));
    let message = stderr(&lowered);
    for named in ["\"app.txt\"", "\"app2.txt\"", "\"flip\"", "\"d/new.txt\"", "\"old/new.txt\""] {
        assert!(message.contains(named), "{} must be named: {}", named, message);
    }
    assert!(!message.contains("safe.txt"), "{}", message);
    assert_eq!(area.read_file("b/app.txt"), "app mine\n");
    assert_eq!(area.read_file("b/app2.txt"), "app2 mine\n");
    assert_eq!(area.read_file("b/d/new.txt"), "mine\n");
    assert_eq!(stdout(&area.forklift("b", &["--json", "stocktake"])), before);
}

/// A lower in a bay with a consolidation in progress is refused as that, before anything else.
///
/// Revert: drop lower's mid-merge refusal → it is refused as diverged instead, a refusal whose next
/// step (consolidating the remote's head) cannot run while this merge stands.
#[test]
fn a_lower_during_a_consolidation_is_refused() {
    let area = TestArea::new("lower-mid-merge");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/app.txt", "app v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    area.write_file("a/other.txt", "theirs\n");
    assert_success(&area.forklift("a", &["load", "other.txt"]));
    assert_success(&area.forklift("a", &["stack", "-m", "second"]));
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift("b", &["pallet", "create", "side"]));
    area.write_file("b/app.txt", "side\n");
    assert_success(&area.forklift("b", &["load", "app.txt"]));
    assert_success(&area.forklift("b", &["stack", "-m", "side"]));
    assert_success(&area.forklift("b", &["shift", "main"]));
    area.write_file("b/app.txt", "main\n");
    assert_success(&area.forklift("b", &["load", "app.txt"]));
    assert_success(&area.forklift("b", &["stack", "-m", "main"]));
    let consolidated = area.forklift("b", &["consolidate", "side"]);
    assert!(
        area.path("b/.forklift/consolidation").exists(),
        "{}{}",
        stdout(&consolidated),
        stderr(&consolidated)
    );

    let lowered = area.forklift("b", &["lower"]);
    assert!(
        !lowered.status.success() && stderr(&lowered).contains("A consolidation is in progress"),
        "{}",
        stderr(&lowered)
    );
}

/// A lower over an undo that stopped before it put a consolidation back is refused, naming the
/// undo. The bay stands on a parcel the remote's head descends from, and the merge's output touches
/// nothing the remote changed, so the lower would fast-forward and carry that output onto the
/// remote's head: the undo could then no longer resume, and the next stack would record the output
/// as an ordinary parcel without the consolidation's second parent. After the refusal the undo
/// finishes, and the stack has both parents.
///
/// Revert: drop the unfinished-undo refusal from refuse_mid_merge → the lower fast-forwards.
#[test]
fn a_lower_over_a_stopped_undo_of_a_consolidation_names_the_undo() {
    let area = TestArea::new("lower-over-stopped-undo");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/f.txt", "base\n");
    area.write_file("a/g.txt", "g\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    assert_success(&area.forklift("b", &["pallet", "create", "side"]));
    area.write_file("b/f.txt", "side\n");
    assert_success(&area.forklift("b", &["load", "f.txt"]));
    assert_success(&area.forklift("b", &["stack", "-m", "side"]));
    assert_success(&area.forklift("b", &["shift", "main"]));
    area.write_file("b/f.txt", "main\n");
    assert_success(&area.forklift("b", &["load", "f.txt"]));
    assert_success(&area.forklift("b", &["stack", "-m", "main"]));
    assert_success(&area.forklift("b", &["lift"]));

    assert_success(&area.forklift("a", &["lower"]));
    area.write_file("a/g.txt", "g2\n");
    assert_success(&area.forklift("a", &["load", "g.txt"]));
    assert_success(&area.forklift("a", &["stack", "-m", "g2"]));
    assert_success(&area.forklift("a", &["lift"]));

    let consolidated = area.forklift("b", &["consolidate", "side"]);
    assert!(
        area.path("b/.forklift/consolidation").exists(),
        "{}{}",
        stdout(&consolidated),
        stderr(&consolidated)
    );
    area.write_file("b/f.txt", "resolved\n");
    assert_success(&area.forklift("b", &["load", "f.txt"]));
    assert_success(&area.forklift("b", &["stack", "-m", "resolved"]));

    // The undo runs, then the bay is put back where an undo stopped before its merge state leaves
    // it: the entry still journaled and marked, and no consolidation recorded.
    let journal = area.path("b/.forklift/journal.json");
    let stacked = std::fs::read_to_string(&journal).unwrap();
    assert_success(&area.forklift("b", &["undo"]));
    for name in [
        "consolidation",
        "consolidation-copy",
        "consolidation-skeleton",
        "consolidation-skeleton-copy",
    ] {
        let path = area.path(&format!("b/.forklift/{}", name));
        if path.exists() {
            forklift_core::util::file_utils::remove_file(&path).unwrap();
        }
    }
    let at = stacked.rfind("\"undo_started\":false").expect("the journal has an unmarked entry");
    std::fs::write(
        &journal,
        format!(
            "{}\"undo_started\":true{}",
            &stacked[..at],
            &stacked[at + "\"undo_started\":false".len()..]
        ),
    )
    .unwrap();
    let position = std::fs::read_to_string(area.path("b/.forklift/position")).unwrap();

    let refused = area.forklift("b", &["--json", "lower"]);
    assert_eq!(refused.status.code(), Some(72), "{}{}", stdout(&refused), stderr(&refused));
    let error =
        serde_json::from_str::<serde_json::Value>(&stdout(&refused)).unwrap()["error"].clone();
    assert_eq!(
        (error["code"].as_str(), error["next_step"].as_str()),
        (Some("undo_unfinished"), Some("forklift undo")),
        "{}",
        error
    );
    // The lower has already synced trust and the meta pallets by the time it refuses, so its
    // message claims only that the bay was not moved.
    let message = error["message"].as_str().unwrap();
    assert!(
        message.contains("The bay was not moved.") && !message.contains("Nothing was"),
        "{}",
        message
    );
    assert_eq!(
        std::fs::read_to_string(area.path("b/.forklift/position")).unwrap(),
        position,
        "the bay stays where it was"
    );
    assert_eq!(area.read_file("b/f.txt"), "resolved\n");
    assert_eq!(area.read_file("b/g.txt"), "g\n");

    assert_success(&area.forklift("b", &["undo"]));
    assert_success(&area.forklift("b", &["stack", "-m", "restacked"]));
    let history = serde_json::from_str::<serde_json::Value>(&stdout(
        &area.forklift("b", &["--json", "history"]),
    ))
    .unwrap();
    assert_eq!(
        history["data"]["entries"][0]["parents"].as_array().map(Vec::len),
        Some(2),
        "{}",
        history
    );
}

// A bay whose pallet another bay already lowered to the remote's head is behind, not up to date.
// Revert: lower's "up to date" check on the pallet's ref ahead of its currency check → it reports
// up to date and the bay's files stay behind.
#[test]
fn lowering_in_a_bay_another_bay_already_lowered_names_the_catch_up() {
    let area = TestArea::new("lower-stale-bay");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/f.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    let bay_dir = area.path("b-bay");
    assert_success(&area.forklift("b", &["bay", "add", "w", bay_dir.to_str().unwrap()]));
    assert_success(&area.forklift("b-bay", &["shift", "main"]));

    area.write_file("a/f.txt", "v2\n");
    assert_success(&area.forklift("a", &["load", "f.txt"]));
    assert_success(&area.forklift("a", &["stack", "-m", "second"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("b", &["lower"]));

    let lowered = area.forklift("b-bay", &["lower"]);
    assert!(
        !lowered.status.success() && stderr(&lowered).contains("forklift shift main"),
        "{}{}",
        stdout(&lowered),
        stderr(&lowered)
    );
    assert_eq!(area.read_file("b-bay/f.txt"), "v1\n");
}

#[test]
fn the_direct_head_answers_upload_targets_all_direct() {
    // The direct head (`forklift-server`) has no staging prefix, so its `upload-targets`
    // negotiation answers with `present` for what it holds and every missing hash in `direct`
    // (empty `targets`) — the exact shape that lets ONE client code path serve both this head
    // and a storage-backed one. The whole suite already lifts through this endpoint; this pins
    // the wire contract directly.
    let area = TestArea::new("upload-targets-direct");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/doc.txt", "content\n");
    assert_success(&area.forklift("a", &["load", "."]));

    let stacked = area.forklift("a", &["stack", "-m", "first"]);
    assert_success(&stacked);
    let head = stdout(&stacked)
        .split_whitespace()
        .find(|word| word.len() == 64)
        .expect("the stack output carries the parcel hash")
        .to_string();

    let request = format!("{{\"session\":\"lift-x\",\"hashes\":[\"{}\"]}}", head);

    // Before the lift the new head is missing: `direct`, never staged.
    let (status, body) = http_post_json(&server.url, "/v1/objects/upload-targets", &request);
    assert!(status.starts_with("HTTP/1.1 200"), "{} / {}", status, body);
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["targets"], serde_json::json!({}), "a direct head stages nothing: {}", body);
    assert!(
        json["direct"].as_array().unwrap().iter().any(|h| h == &serde_json::json!(head)),
        "the missing head must be offered as a direct upload: {}",
        body
    );

    // After the lift the same hash is `present`, nothing left to upload.
    assert_success(&area.forklift("a", &["lift"]));
    let (_, body) = http_post_json(&server.url, "/v1/objects/upload-targets", &request);
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        json["present"].as_array().unwrap().iter().any(|h| h == &serde_json::json!(head)),
        "after lifting the object is present: {}",
        body
    );
    assert!(json["direct"].as_array().unwrap().is_empty(), "nothing left to upload: {}", body);
    assert_eq!(json["targets"], serde_json::json!({}), "{}", body);
}

#[test]
fn upload_targets_rejects_an_invalid_hash_as_client_error() {
    // An invalid hash (non-hex, too short) is a client mistake, not a server fault: `upload-
    // targets` must map it to 422, the same idiom `GET /v1/objects/{hash}` uses, not a 500.
    let area = TestArea::new("upload-targets-invalid-hash");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);

    let request = "{\"session\":\"lift-x\",\"hashes\":[\"not-a-valid-hash\"]}";
    let (status, body) = http_post_json(&server.url, "/v1/objects/upload-targets", request);
    assert!(status.starts_with("HTTP/1.1 422"), "{} / {}", status, body);
}

#[test]
fn every_hash_taking_endpoint_refuses_an_uppercase_spelling_as_client_error() {
    // Loose objects live under the lowercase spelling, so a case-sensitive file system missed an
    // uppercase one that a case-insensitive file system or a pack index found. The store now
    // answers for no other spelling, and the server refuses one with a 422 before it gets there,
    // the same answer on every platform, without repeating the value back.
    let area = TestArea::new("uppercase-hash-refused");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/doc.txt", "content\n");
    assert_success(&area.forklift("a", &["load", "."]));
    let stacked = area.forklift("a", &["stack", "-m", "first"]);
    assert_success(&stacked);
    let head = stdout(&stacked)
        .split_whitespace()
        .find(|word| word.len() == 64)
        .expect("the stack output carries the parcel hash")
        .to_string();
    assert_success(&area.forklift("a", &["lift"]));

    let upper = head.to_ascii_uppercase();
    assert_ne!(upper, head, "the parcel hash must carry a letter for the probe to mean anything");

    // The control: the canonical spelling is present, so the refusals below are about spelling.
    let (status, body) = http_post_json(
        &server.url,
        "/v1/objects/missing",
        &format!("{{\"hashes\":[\"{}\"]}}", head),
    );
    assert!(status.starts_with("HTTP/1.1 200"), "{} / {}", status, body);
    assert!(!body.contains(&head), "the lifted parcel is present: {}", body);

    let batch = format!("{{\"hashes\":[\"{}\"]}}", upper);
    let targets = format!("{{\"session\":\"lift-x\",\"hashes\":[\"{}\"]}}", upper);
    let responses = [
        ("missing", http_post_json(&server.url, "/v1/objects/missing", &batch)),
        ("intact", http_post_json(&server.url, "/v1/objects/intact", &batch)),
        ("upload-targets", http_post_json(&server.url, "/v1/objects/upload-targets", &targets)),
        ("batch", http_post_json(&server.url, "/v1/objects/batch", &batch)),
        (
            "holds",
            http_post_json(
                &server.url,
                "/v1/holds/main",
                &format!("{{\"candidates\":[\"{}\"]}}", upper),
            ),
        ),
        ("object", http_get(&server.url, &format!("/v1/objects/{}", upper))),
        ("signature", http_get(&server.url, &format!("/v1/signatures/{}", upper))),
        ("object put", http_send_json(&server.url, "PUT", &format!("/v1/objects/{}", upper), "{}")),
        (
            "signature put",
            http_send_json(&server.url, "PUT", &format!("/v1/signatures/{}", upper), "{}"),
        ),
    ];
    for (endpoint, (status, body)) in responses {
        assert!(status.starts_with("HTTP/1.1 422"), "{}: {} / {}", endpoint, status, body);
        // The spelling check's own refusal, not another 422 further in.
        assert!(body.contains("not an object hash"), "{}: {}", endpoint, body);
        assert!(
            !body.contains(&upper),
            "{}: the client's value is not repeated: {}",
            endpoint,
            body
        );
    }
}

#[test]
fn the_holds_endpoint_answers_held_for_lifted_history_and_not_held_for_the_rest() {
    let area = TestArea::new("holds-endpoint");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    let mut parcels = Vec::new();
    for (round, content) in ["one\n", "two\n"].iter().enumerate() {
        area.write_file("a/doc.txt", content);
        assert_success(&area.forklift("a", &["load", "."]));
        let stacked = area.forklift("a", &["stack", "-m", &format!("round {}", round)]);
        assert_success(&stacked);
        parcels.push(
            stdout(&stacked)
                .split_whitespace()
                .find(|word| word.len() == 64)
                .expect("the stack output carries the parcel hash")
                .to_string(),
        );
    }
    assert_success(&area.forklift("a", &["lift"]));

    let stranger = "0".repeat(64);
    let request =
        format!("{{\"candidates\":[\"{}\",\"{}\",\"{}\"]}}", parcels[0], parcels[1], stranger);

    let (status, body) = http_post_json(&server.url, "/v1/holds/main", &request);
    assert!(status.starts_with("HTTP/1.1 200"), "{} / {}", status, body);
    let holds: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(holds["holds"][&parcels[0]], "held", "an ancestor of the head: {}", body);
    assert_eq!(holds["holds"][&parcels[1]], "held", "the head itself: {}", body);
    assert_eq!(holds["holds"][&stranger], "not_held", "the whole history was read: {}", body);

    // A pallet the warehouse does not have holds nothing.
    let (status, body) = http_post_json(&server.url, "/v1/holds/elsewhere", &request);
    assert!(status.starts_with("HTTP/1.1 200"), "{} / {}", status, body);
    let holds: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(holds["holds"][&parcels[1]], "not_held", "{}", body);

    // One candidate past the cap, and a name no pallet can carry, are refused.
    let over_cap: Vec<String> = (0..17).map(|n| format!("\"{:064x}\"", n)).collect();
    let (status, body) = http_post_json(
        &server.url,
        "/v1/holds/main",
        &format!("{{\"candidates\":[{}]}}", over_cap.join(",")),
    );
    assert!(status.starts_with("HTTP/1.1 422"), "{} / {}", status, body);

    let (status, body) = http_post_json(&server.url, "/v1/holds/../main", &request);
    assert!(status.starts_with("HTTP/1.1 422"), "{} / {}", status, body);
}

/// A lift checks what it adds and trusts the history behind the old head, so it lands over an older
/// file the server lost. The check the docs name for that loss, `heal` in the served root, runs
/// beside the server, needs no office, and names the lost object, where `audit` does not run.
// Revert: judge no absent object lost (`find_lost_objects` leaves `absent` empty) → heal exits 0.
#[test]
fn heal_in_the_served_root_names_what_a_lift_does_not_notice_lost() {
    let area = TestArea::new("lost-behind-old-head");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/kept/old.txt", "unchanged\n");
    stack_file(&area, "a", "new.txt", "one\n");
    assert_success(&area.forklift("a", &["lift"]));

    let healthy = area.forklift("server-root", &["--json", "heal"]);
    assert_success(&healthy);

    let old_head = remote_pallet_head(&server, "main").unwrap();
    let lost = path_object_hash(&area, "a", &old_head, "kept/old.txt");
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "server-root", &lost))
        .expect("the server holds the file loose");

    stack_file(&area, "a", "new.txt", "two\n");
    assert_success(&area.forklift("a", &["lift"]));
    assert_ne!(remote_pallet_head(&server, "main").unwrap(), old_head, "the lift landed");

    let audited = area.forklift("server-root", &["audit", "--full", "main"]);
    assert!(stderr(&audited).contains("Trust is not established"), "{}", stderr(&audited));

    let healed = area.forklift("server-root", &["--json", "heal"]);
    assert_eq!(healed.status.code(), Some(58), "{}{}", stdout(&healed), stderr(&healed));
    let refused: serde_json::Value = serde_json::from_str(&stdout(&healed)).unwrap();
    assert_eq!(refused["error"]["code"], "objects_lost", "{}", refused);
    assert_eq!(
        refused["error"]["details"]["objects_lost"]["hashes"][0]["hash"],
        lost.as_str(),
        "{}",
        refused
    );
}

/// A pallet that diverged from the remote is never overwritten: the lift refuses and names the
/// lower, which merges the remote's head in. A merge that conflicts stops with the consolidation
/// in progress and exits with its own code; abort abandons it, and resolving and stacking completes
/// it, after which the lift goes through.
// Revert: send the diverged lower back to the refusal → exit 5, no consolidation in progress.
#[test]
fn a_diverged_lower_merges_and_stops_on_a_conflict() {
    let area = TestArea::new("diverged");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/base.txt", "base\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    // A and B both stack on top of the same base; A lifts first.
    area.write_file("a/base.txt", "a's version\n");
    assert_success(&area.forklift("a", &["load", "base.txt"]));
    assert_success(&area.forklift("a", &["stack", "-m", "a work"]));
    assert_success(&area.forklift("a", &["lift"]));
    let theirs = area.read_file("a/.forklift/pallets/main").trim().to_string();

    // B has nothing of its own yet: the remote is strictly ahead, which is not a divergence.
    let behind = area.forklift("b", &["--json", "lift"]);
    assert_eq!(behind.status.code(), Some(28), "{}{}", stdout(&behind), stderr(&behind));
    let value: serde_json::Value = serde_json::from_str(&stdout(&behind)).unwrap();
    assert_eq!(value["error"]["code"], "remote_ahead", "{}", value);
    assert_eq!(value["error"]["next_step"], "forklift lower", "{}", value);

    area.write_file("b/base.txt", "b's version\n");
    assert_success(&area.forklift("b", &["load", "base.txt"]));
    assert_success(&area.forklift("b", &["stack", "-m", "b work"]));
    let ours = user_head(&area, "b", "main");

    // B's lift must be refused: the remote moved. Nothing may be overwritten.
    let refused = area.forklift("b", &["--json", "lift"]);
    assert_eq!(refused.status.code(), Some(5), "{}{}", stdout(&refused), stderr(&refused));
    let value = json_of(&refused);
    assert_eq!(value["error"]["code"], "diverged", "{}", value);
    assert_eq!(value["error"]["next_step"], "forklift lower; then forklift lift", "{}", value);

    // B's lower merges the remote's head in, and both sides changed base.txt.
    let conflicted = area.forklift("b", &["--json", "lower"]);
    assert_eq!(
        conflicted.status.code(),
        Some(47),
        "{}{}",
        stdout(&conflicted),
        stderr(&conflicted)
    );
    let value = json_of(&conflicted);
    assert_eq!(value["error"]["code"], "merge_conflicts", "{}", value);
    assert!(
        value["error"]["message"].as_str().unwrap().contains("conflict markers: base.txt."),
        "{}",
        value
    );
    assert_eq!(value["error"]["details"]["paths"], serde_json::json!(["base.txt"]), "{}", value);
    assert_eq!(user_head(&area, "b", "main"), ours, "a conflict stacks nothing");
    let stocktake = json_of(&area.forklift("b", &["--json", "stocktake"]));
    assert_eq!(stocktake["data"]["consolidation_in_progress"], "remote", "{}", stocktake);

    // Abort puts the pallet back as it was; a second lower stops on the same conflict.
    assert_success(&area.forklift("b", &["abort"]));
    assert_eq!(area.read_file("b/base.txt"), "b's version\n");
    let again = area.forklift("b", &["lower"]);
    assert_eq!(again.status.code(), Some(47), "{}{}", stdout(&again), stderr(&again));
    assert!(stderr(&again).contains("forklift abort"), "{}", stderr(&again));

    // Resolving and stacking completes the merge, which the lift publishes.
    area.write_file("b/base.txt", "both\n");
    assert_success(&area.forklift("b", &["load", "base.txt"]));
    assert_success(&area.forklift("b", &["stack", "-m", "both"]));
    let merged = user_head(&area, "b", "main");
    assert_eq!(parents_of(&area, "b", &merged), vec![ours, theirs]);
    assert_success(&area.forklift("b", &["lift"]));

    assert_success(&area.forklift("a", &["lower"]));
    assert_eq!(area.read_file("a/base.txt"), "both\n");
}

/// A diverged lower whose merge is clean stacks it at once, as a parcel with both heads for
/// parents, and reports `merged`; the lift that follows fast-forwards the remote onto it.
// Revert: drop the served-head record after the merge → nothing observable here; report.merged
// unset → `merged` missing from the report.
#[test]
fn a_clean_diverged_lower_stacks_the_merge() {
    let area = TestArea::new("diverged-clean");
    let server = Server::start(&area, None);
    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/base.txt", "base\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    area.write_file("a/theirs.txt", "a\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a work"]));
    assert_success(&area.forklift("a", &["lift"]));
    let theirs = area.read_file("a/.forklift/pallets/main").trim().to_string();

    area.write_file("b/ours.txt", "b\n");
    assert_success(&area.forklift("b", &["load", "."]));
    assert_success(&area.forklift("b", &["stack", "-m", "b work"]));
    let ours = user_head(&area, "b", "main");

    let lowered = area.forklift("b", &["--json", "lower"]);
    assert_success(&lowered);
    let value = json_of(&lowered)["data"].clone();
    assert_eq!(value["outcome"], "merged", "{}", value);
    let merged = value["merged"].as_str().unwrap().to_string();
    assert_eq!(user_head(&area, "b", "main"), merged);
    assert_eq!(parents_of(&area, "b", &merged), vec![ours, theirs]);
    assert_eq!(area.read_file("b/theirs.txt"), "a\n");
    assert_eq!(area.read_file("b/ours.txt"), "b\n");
    let stocktake = json_of(&area.forklift("b", &["--json", "stocktake"]));
    assert!(stocktake["data"]["consolidation_in_progress"].is_null(), "{}", stocktake);

    assert_success(&area.forklift("b", &["lift"]));
    assert_eq!(area.read_file("server-root/.forklift/pallets/main").trim(), merged);
}

/// Local changes to tracked files block a diverged lower before anything is merged: it refuses
/// with the `conflict` code consolidate's own check shares, and writes nothing.
// Revert: skip the clean check in `merge_diverged` → the merge runs over the edit.
#[test]
fn a_dirty_diverged_lower_refuses_and_writes_nothing() {
    let area = TestArea::new("diverged-dirty");
    let server = Server::start(&area, None);
    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/base.txt", "base\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    area.write_file("a/theirs.txt", "a\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a work"]));
    assert_success(&area.forklift("a", &["lift"]));

    area.write_file("b/ours.txt", "b\n");
    assert_success(&area.forklift("b", &["load", "."]));
    assert_success(&area.forklift("b", &["stack", "-m", "b work"]));
    let ours = user_head(&area, "b", "main");
    assert_success(&area.forklift("b", &["pallet", "create", "side", &ours]));
    assert_success(&area.forklift("b", &["shift", "main"]));
    area.write_file("b/base.txt", "edited\n");

    let refused = area.forklift("b", &["--json", "lower"]);
    assert_eq!(refused.status.code(), Some(4), "{}{}", stdout(&refused), stderr(&refused));
    let value = json_of(&refused);
    assert_eq!(value["error"]["code"], "conflict", "{}", value);
    assert_eq!(value["error"]["next_step"], "forklift park; then forklift lower", "{}", value);
    assert_eq!(user_head(&area, "b", "main"), ours);
    assert_eq!(area.read_file("b/base.txt"), "edited\n");
    assert!(!area.path("b/theirs.txt").exists());
    let stocktake = json_of(&area.forklift("b", &["--json", "stocktake"]));
    assert!(stocktake["data"]["consolidation_in_progress"].is_null(), "{}", stocktake);

    // Consolidate's and shift's own checks refuse with the same code, each naming itself again.
    for command in ["consolidate", "shift"] {
        let refused = area.forklift("b", &["--json", command, "side"]);
        assert_eq!(refused.status.code(), Some(4), "{}{}", stdout(&refused), stderr(&refused));
        let value = json_of(&refused);
        assert_eq!(value["error"]["code"], "conflict", "{}", value);
        assert_eq!(
            value["error"]["next_step"],
            format!("forklift park; then forklift {} side", command).as_str()
        );
    }

    // Its next step clears it.
    run_next_steps(&area, "b", "forklift park; then forklift lower");
    assert_eq!(parents_of(&area, "b", &user_head(&area, "b", "main")).len(), 2);
}

// Revert: pallet_moved back to an unclassified 409 → the body carries no code.
#[test]
fn a_stale_ref_update_is_a_remote_ahead_refusal_on_the_wire() {
    let area = TestArea::new("stale-ref-update");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/f.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first"]));
    assert_success(&area.forklift("a", &["lift"]));
    let first = area.read_file("a/.forklift/pallets/main").trim().to_string();

    area.write_file("a/f.txt", "v2\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "second"]));
    assert_success(&area.forklift("a", &["lift"]));
    let second = area.read_file("a/.forklift/pallets/main").trim().to_string();
    assert_ne!(first, second);

    // A client one parcel behind: it expects "first" while the pallet is at "second".
    let request = format!("{{\"old_head\":\"{}\",\"new_head\":\"{}\"}}", first, first);
    let (status, body) = http_post_json(&server.url, "/v1/pallets/main", &request);
    assert!(status.starts_with("HTTP/1.1 409"), "{} / {}", status, body);

    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["code"], "remote_ahead", "{}", body);
    assert_eq!(value["next_step"], "forklift lower", "{}", body);
    let message = value["error"].as_str().unwrap();
    assert!(
        message.contains(&second) && !message.contains('\u{1f}'),
        "the de-framed message: {}",
        body
    );
}

#[test]
fn a_scoped_merge_lifts_without_reading_the_out_of_scope_object() {
    // A scoped bay's merge-then-lift, end to end: a scoped bay's lower merges a diverged remote "work"
    // head that changed an out-of-scope subtree (adopting it by hash into the merge), then lifts.
    // The lift's negotiation walk must prune that subtree against the merge's second parent — the
    // remote head it is lifting against — and never load it. To prove that, the out-of-scope
    // object is deleted from the local store before the lift; the remote already holds it, so the
    // ref update still goes through and the server's closure check passes.
    let area = TestArea::new("scoped-merge-lift");
    let server = Server::start(&area, None);

    // dev seeds the base on main, then registers a scoped "work" pallet on the server.
    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let work_dir = area.path("dev-work");
    assert_success(&area.forklift(
        "dev",
        &["bay", "add", "work", work_dir.to_str().unwrap(), "--scope", "src/api"],
    ));
    assert_success(&area.forklift("dev-work", &["lift"])); // server "work" = base

    // A second machine clones the scoped "work" pallet (full), changes the out-of-scope subtree,
    // and lifts it — so the server's "work" head now carries an out-of-scope change dev never made.
    assert_success(&area.forklift(".", &["clone", &server.url, "up", "--pallet", "work"]));
    area.write_file("up/src/web/w.txt", "web v2 from up\n");
    assert_success(&area.forklift("up", &["load", "."]));
    assert_success(&area.forklift("up", &["stack", "-m", "up edits web (out of scope for dev)"]));
    assert_success(&area.forklift("up", &["lift"]));
    let remote_web_head = area.read_file("up/.forklift/pallets/work").trim().to_string();

    // dev's scoped bay makes an in-scope edit, diverging its "work" head from the server's.
    std::fs::write(work_dir.join("src/api/a.txt"), "api v2 from dev\n").unwrap();
    assert_success(&area.forklift("dev-work", &["load", "."]));
    assert_success(&area.forklift("dev-work", &["stack", "-m", "dev edits api"]));

    // Lower fetches the diverged remote head (with its out-of-scope object) and merges it into
    // work — the scoped bay adopts the out-of-scope subtree by hash into the stacked merge parcel.
    let lowered = area.forklift("dev-work", &["--json", "lower"]);
    assert_eq!(json_of(&lowered)["data"]["outcome"], "merged", "{}", stdout(&lowered));

    // Make the out-of-scope object impossible to read (a sparse store would never have fetched it):
    // the merge already committed its hash, so the lift must not need its bytes.
    let web_tree = path_object_hash(&area, "dev-work", &remote_web_head, "src/web");
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "dev", &web_tree))
        .expect("the out-of-scope object existed");

    // The lift succeeds: its closure walk prunes the out-of-scope subtree against the merge's
    // second parent (the remote "work" head) and never loads it; the remote already holds it.
    let lifted = area.forklift("dev-work", &["lift"]);
    assert_success(&lifted);
    assert!(
        stdout(&lifted).contains("Lifted") || stdout(&lifted).contains("up to date"),
        "the scoped merge must lift: {}",
        stdout(&lifted)
    );
}

#[test]
fn server_never_exposes_an_unverified_object() {
    let area = TestArea::new("verify");
    let server = Server::start(&area, None);

    // A well-formed PUT whose body does not match the claimed hash must be rejected,
    // and the hash must stay unfetchable. Raw HTTP keeps the client honest.
    let claimed = "a".repeat(64);
    let body = b"not the content of that hash";

    let address = server.url.strip_prefix("http://").unwrap();
    let mut stream = std::net::TcpStream::connect(address).unwrap();

    write!(
        stream,
        "PUT /v1/objects/{} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        claimed, address, body.len()
    ).unwrap();
    stream.write_all(body).unwrap();

    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();

    assert!(response.starts_with("HTTP/1.1 422"), "unexpected response: {}", response);

    let mut check = std::net::TcpStream::connect(address).unwrap();
    write!(
        check,
        "GET /v1/objects/{} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        claimed, address
    )
    .unwrap();

    let mut fetched = String::new();
    check.read_to_string(&mut fetched).unwrap();

    assert!(fetched.starts_with("HTTP/1.1 404"), "unexpected response: {}", fetched);
}

#[test]
fn signed_history_round_trips_and_the_server_audits() {
    let area = TestArea::new("signed");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "pre-trust parcel"]));

    // Trust: from here on every parcel is signed, and the remote enforces it.
    assert_success(&area.forklift("a", &["office", "enroll"]));

    area.write_file("a/code.txt", "v2 signed\n");
    assert_success(&area.forklift("a", &["load", "code.txt"]));
    assert_success(&area.forklift("a", &["stack", "-m", "signed parcel"]));

    let lifted = area.forklift("a", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted the office pallet"), "{}", stdout(&lifted));

    // The clone adopts the anchor and audits clean offline.
    let franchised = area.forklift(".", &["clone", &server.url, "b"]);
    assert_success(&franchised);
    assert!(
        stdout(&franchised).contains("Adopted the remote's trust anchor"),
        "{}",
        stdout(&franchised)
    );

    let audit = area.forklift("b", &["audit"]);
    assert_success(&audit);
    assert!(stdout(&audit).contains("verified"), "{}", stdout(&audit));

    // The same operator works from B (the key directory is shared): signed lift works.
    area.write_file("b/code.txt", "v3 from b\n");
    assert_success(&area.forklift("b", &["load", "code.txt"]));
    assert_success(&area.forklift("b", &["stack", "-m", "signed from b"]));
    assert_success(&area.forklift("b", &["lift"]));

    let lowered = area.forklift("a", &["lower"]);
    assert_success(&lowered);
    assert_eq!(area.read_file("a/code.txt"), "v3 from b\n");
    assert_success(&area.forklift("a", &["audit"]));

    // A parcel whose signature sidecar is stripped must be refused by the remote:
    // the audit at the ref update is the server-side guarantee.
    area.write_file("a/code.txt", "v4 tampered\n");
    assert_success(&area.forklift("a", &["load", "code.txt"]));
    let stacked = area.forklift("a", &["stack", "-m", "to be tampered"]);
    assert_success(&stacked);

    let line = stdout(&stacked);
    let hash = line
        .split_whitespace()
        .find(|word| word.len() == 64)
        .expect("the stack output contains the parcel hash")
        .to_string();

    let (folder, file) = hash.split_at(2);
    let sidecar = area.path(&format!("a/.forklift/objects/{}/{}.sig", folder, file));
    forklift_core::util::file_utils::remove_file(&sidecar).expect("the signature sidecar exists");

    let refused = area.forklift("a", &["lift"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("signature"), "{}", stderr(&refused));
}

#[test]
fn optimistic_lift_auto_merges_a_disjoint_divergence_but_stops_on_overlap() {
    let area = TestArea::new("optimistic");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/shared.txt", "base\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "initial"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    // A publishes a change to a file only it touches.
    area.write_file("a/from_a.txt", "a\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a's file"]));
    assert_success(&area.forklift("a", &["lift"]));

    // B, still at the base, stacks a change to a *different* file and lifts. The remote has
    // diverged, but the change is disjoint — so the lift auto-merges and goes through
    // instead of stopping (optimistic lift, §7.7).
    area.write_file("b/from_b.txt", "b\n");
    assert_success(&area.forklift("b", &["load", "."]));
    assert_success(&area.forklift("b", &["stack", "-m", "b's file"]));
    let lifted = area.forklift("b", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("auto-merged"), "{}", stdout(&lifted));

    // A lowers and now has both files; the merged history audits clean.
    assert_success(&area.forklift("a", &["lower"]));
    assert_eq!(area.read_file("a/from_b.txt"), "b\n");
    assert_eq!(area.read_file("a/from_a.txt"), "a\n");
    assert_success(&area.forklift("a", &["audit"]));

    // Overlap: both edit the *same* file. A publishes first.
    area.write_file("a/shared.txt", "from a\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a edits shared"]));
    assert_success(&area.forklift("a", &["lift"]));

    // B (now behind) edits the same file differently and lifts — the merge would conflict,
    // so the lift refuses instead of auto-merging, and the warehouse stays clean.
    area.write_file("b/shared.txt", "from b\n");
    assert_success(&area.forklift("b", &["load", "."]));
    assert_success(&area.forklift("b", &["stack", "-m", "b edits shared"]));
    let refused = area.forklift("b", &["lift"]);
    assert!(!refused.status.success(), "an overlapping divergence must not auto-merge");
    assert!(
        stderr(&refused).contains("diverged")
            && stderr(&refused).contains("forklift lower; then forklift lift"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(area.read_file("b/shared.txt"), "from b\n"); // untouched — no half-merge
}

/// The optimistic auto-merge (`lift::try_auto_merge`) calls the same shared
/// `merge_head_into_current` `consolidate` and `cherry-pick` do: it writes real merge output
/// into the working inventory and only afterwards records consolidation state
/// (`.forklift/consolidation`), before ever reaching `stack_utils::stack_parcel`'s own late
/// guard. The up-front incomplete-load guard at the top of `merge_head_into_current` must refuse
/// before any of that runs: removing it makes the state-file assertion below go red, exactly
/// like the `consolidate`/`cherry-pick`/`haul merge` cases in `cli.rs`.
#[test]
fn optimistic_lift_refuses_on_an_incomplete_load_before_writing_consolidation_state() {
    let area = TestArea::new("optimistic-incomplete-load");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/shared.txt", "base\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "initial"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    // A publishes a change to a file only it touches.
    area.write_file("a/from_a.txt", "a\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a's file"]));
    assert_success(&area.forklift("a", &["lift"]));

    // B, still at the base, stacks a disjoint change of its own — the remote has diverged, and
    // the change is disjoint, so an ordinary lift would auto-merge (optimistic lift, §7.7).
    area.write_file("b/from_b.txt", "b\n");
    assert_success(&area.forklift("b", &["load", "."]));
    assert_success(&area.forklift("b", &["stack", "-m", "b's file"]));

    // Simulate a load killed outright partway through its walk in B's warehouse (see
    // `load_guard_utils::marker_path_under`'s doc comment for why this is a faithful stand-in
    // for a real interrupted load, driven through a spawned `forklift` subprocess).
    let marker_path = forklift_core::util::load_guard_utils::marker_path_under(&area.path("b"));
    std::fs::write(&marker_path, "./\n").unwrap();

    let lifted = area.forklift("b", &["--json", "lift"]);
    assert!(
        !lifted.status.success(),
        "the lift must refuse, not auto-merge over an incomplete load"
    );
    assert_eq!(lifted.status.code(), Some(20));
    let value: serde_json::Value = serde_json::from_str(&stdout(&lifted)).unwrap();
    assert_eq!(value["error"]["code"], "incomplete_load");

    // The auto-merge must not have gotten far enough to write its own in-progress state, or to
    // apply anything to the working directory.
    assert!(
        !area.path("b/.forklift/consolidation").exists(),
        "the optimistic auto-merge's consolidation state must not be written while an \
        incomplete load is outstanding"
    );
    assert!(!area.path("b/from_a.txt").exists(), "the auto-merge must not have applied anything");

    // Healing the load lets the lift auto-merge normally.
    forklift_core::util::file_utils::remove_file(&marker_path).unwrap();
    let healed = area.forklift("b", &["lift"]);
    assert_success(&healed);
    assert!(stdout(&healed).contains("auto-merged"), "{}", stdout(&healed));
}

/// A lift over a merge in progress makes no merge of its own, which would write over the one
/// standing: it stops with the diverged error, whose lower then says what to finish first, and the
/// merge in progress is left byte for byte.
///
/// Revert: drop the lift's mid-merge check → the merge primitive's own guard refuses instead,
/// naming no lower, red. Read the merge records before the diverged test → the lift of a pallet
/// that is only ahead is refused over a damaged pick state, red.
#[test]
fn a_lift_over_a_merge_in_progress_stops_diverged_and_leaves_it() {
    let area = TestArea::new("lift-mid-merge");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/shared.txt", "base\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "initial"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    // A lift that merges nothing never reads the merge records, so a damaged one does not stop it.
    area.write_file("a/from_a.txt", "a\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a's file"]));
    area.write_file("a/.forklift/cherry-pick", "/forklift-garbled\n");
    assert_success(&area.forklift("a", &["lift"]));
    forklift_core::util::file_utils::remove_file(area.path("a/.forklift/cherry-pick")).unwrap();

    // B diverges with its own parcel, and has a local merge in progress, resolved to its side and
    // loaded, so its tree is clean.
    assert_success(&area.forklift("b", &["pallet", "create", "side"]));
    area.write_file("b/shared.txt", "side\n");
    assert_success(&area.forklift("b", &["load", "."]));
    assert_success(&area.forklift("b", &["stack", "-m", "side"]));
    assert_success(&area.forklift("b", &["shift", "main"]));
    area.write_file("b/shared.txt", "b\n");
    assert_success(&area.forklift("b", &["load", "."]));
    assert_success(&area.forklift("b", &["stack", "-m", "b's change"]));
    let _ = area.forklift("b", &["consolidate", "side"]);
    assert!(
        area.path("b/.forklift/consolidation").exists(),
        "the consolidate stopped on its conflict"
    );
    area.write_file("b/shared.txt", "b\n");
    assert_success(&area.forklift("b", &["load", "shared.txt"]));
    let state = std::fs::read(area.path("b/.forklift/consolidation")).unwrap();

    let refused = area.forklift("b", &["lift"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(
        stderr(&refused).contains("diverged")
            && stderr(&refused).contains("Next step: forklift lower; then forklift lift"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(
        std::fs::read(area.path("b/.forklift/consolidation")).unwrap(),
        state,
        "the merge in progress is untouched"
    );
    assert!(!area.path("b/from_a.txt").exists(), "nothing of theirs was merged in");
}

#[test]
fn manifest_syncs_across_remotes_and_replays_when_diverged() {
    let area = TestArea::new("manifest-remote");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first parcel"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));

    // Record an approval, then lift — the @manifest meta pallet rides along.
    assert_success(&area.forklift("a", &["manifest", "approve", "main", "-m", "LGTM"]));
    let lifted = area.forklift("a", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted the @manifest pallet"), "{}", stdout(&lifted));

    // A clone carries the manifest, not just the working history.
    let franchised = area.forklift(".", &["clone", &server.url, "b"]);
    assert_success(&franchised);
    assert!(
        stdout(&franchised).contains("Adopted the @manifest pallet"),
        "{}",
        stdout(&franchised)
    );
    assert!(stdout(&area.forklift("b", &["manifest", "show", "main"])).contains("LGTM"));

    // Diverge the manifest: B records and publishes a note; A records a different note
    // on the same base without lowering first.
    assert_success(&area.forklift("b", &["manifest", "note", "main", "-m", "from b"]));
    assert_success(&area.forklift("b", &["lift"]));

    assert_success(&area.forklift("a", &["manifest", "note", "main", "-m", "from a"]));
    let refused = area.forklift("a", &["lift"]);
    assert!(!refused.status.success(), "a diverged manifest lift must be refused");
    assert!(stderr(&refused).contains("lower"), "{}", stderr(&refused));

    // Lowering replays A's note onto B's head (conflict-free: the entries sit at different
    // cells) and lifts the result.
    let lowered = area.forklift("a", &["lower"]);
    assert_success(&lowered);
    assert!(
        stdout(&lowered).contains("Replayed the local @manifest changes"),
        "{}",
        stdout(&lowered)
    );
    assert_success(&area.forklift("a", &["lift"]));

    // Both notes and the approval are now visible from A, and B sees them after lowering.
    let a_view = stdout(&area.forklift("a", &["manifest", "show", "main"]));
    assert!(
        a_view.contains("from a") && a_view.contains("from b") && a_view.contains("LGTM"),
        "{}",
        a_view
    );

    assert_success(&area.forklift("b", &["lower"]));
    let b_view = stdout(&area.forklift("b", &["manifest", "show", "main"]));
    assert!(b_view.contains("from a") && b_view.contains("from b"), "{}", b_view);

    // The replayed manifest audits clean on both sides.
    assert!(stdout(&area.forklift("b", &["audit", "@manifest"])).contains("verified"));
}

/// The tag rules across a remote: the server admits a tag only from a signer who is an admin
/// as it admits it, while a warehouse adopting tags already admitted keeps one whose tagger has
/// been demoted since; and a name both sides tagged replays only by keeping the remote's tag.
///
/// Over the Windows time budget on purpose (16.8 and 10.0 s on the Windows CI runner in two runs,
/// 0.5 s alone on an M-series Mac): it is about 46 launches, which is where the Windows time goes.
/// The demotion and the replay act on tags and admins the steps before them enrolled and lifted,
/// so splitting it would rebuild that state for every part.
#[test]
fn tags_sync_hold_the_admin_rule_at_admission_and_never_move() {
    let area = TestArea::new("tags-remote");
    area.write_file("tokens.toml", &operators_file(&[("w-token", "worker@forklift")]));
    let server = Server::start_with_tokens(&area, Some("root"), "tokens.toml");

    prepare_warehouse(&area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    let base = pallet_head(&area, "a", "main");
    area.write_file("a/code.txt", "v2\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "second"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));

    let worker_id = "worker@forklift";
    let worker = keygen_admit_args(&area, worker_id);
    assert_success(&area.forklift(
        "a",
        &["office", "admit", &worker[0], &worker[1], &worker[2], "--role", "admin"],
    ));
    assert_success(&area.forklift("a", &["lift"]));

    // The worker, an admin for now, tags and publishes a release; a second tag stays local.
    assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "w-token"]));
    assert_success(&area.forklift("b", &["config", "set", "operator.identifier", worker_id]));
    assert_success(&area.forklift("b", &["tag", "create", "v1.0", "main", "-m", "release"]));

    let lifted = area.forklift("b", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted the @tags pallet"), "{}", stdout(&lifted));
    assert_success(&area.forklift("b", &["tag", "create", "v1.1", "main"]));

    // Meanwhile the admin tags the same name at another parcel. The lower conflicts on it; keeping
    // ours would move a published tag, so only keeping theirs replays.
    assert_success(&area.forklift("a", &["tag", "create", "v1.0", &base]));
    let conflicted = area.forklift("a", &["--json", "lower"]);
    assert_eq!(conflicted.status.code(), Some(24), "{}", stdout(&conflicted));
    let value: serde_json::Value = serde_json::from_str(&stdout(&conflicted)).unwrap();
    assert_eq!(value["error"]["details"]["pallets"][0]["pallet"], "@tags");
    assert_eq!(value["error"]["details"]["pallets"][0]["conflicts"][0]["path"], "v1.0");

    let refused = area.forklift("a", &["lower", "--keep", "@tags:v1.0=ours"]);
    assert!(!refused.status.success(), "keeping ours would move a published tag");
    assert!(stderr(&refused).contains("never changed or removed"), "{}", stderr(&refused));

    assert_success(&area.forklift("a", &["lower", "--keep", "@tags:v1.0=theirs", "--confirm"]));
    let shown = stdout(&area.forklift("a", &["--json", "tag", "show", "v1.0"]));
    let value: serde_json::Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(value["data"]["tagger"], worker_id, "{}", shown);
    assert_ne!(value["data"]["subject"], base.as_str(), "{}", shown);

    // The admin demotes the worker.
    assert_success(&area.forklift("a", &["office", "role", worker_id, "writer"]));
    assert_success(&area.forklift("a", &["lift"]));

    // A fresh clone adopts the admitted release although its tagger is no longer an admin.
    let franchised = area.forklift(".", &["clone", &server.url, "c", "--token", "root"]);
    assert_success(&franchised);
    assert!(stdout(&franchised).contains("Adopted the @tags pallet"), "{}", stdout(&franchised));
    assert!(stdout(&area.forklift("c", &["tag", "show", "v1.0"])).contains("release"));

    // The worker's unpublished tag is now refused by the server, and a new one locally. The working
    // pallet still lifts, which the refusal names under --json, where no human line says so.
    assert_success(&area.forklift("b", &["lower"]));
    stack_file(&area, "b", "worker.txt", "w\n");
    let worker_head = pallet_head(&area, "b", "main");
    let refused = area.forklift("b", &["--json", "lift"]);
    let message = json_of(&refused)["error"]["message"].as_str().unwrap().to_string();
    assert!(message.contains("not an admin"), "{}", message);
    assert!(
        message.ends_with(&format!(" This lift still lifted pallet \"main\" to {}.", worker_head)),
        "{}",
        message
    );
    let refused = area.forklift("b", &["lift"]);
    assert!(!refused.status.success(), "a demoted tagger's tag must not be admitted");
    assert!(stderr(&refused).contains("not an admin"), "{}", stderr(&refused));
    assert!(
        stderr(&refused)
            .contains("\"forklift lower --keep @tags:<path>=theirs --confirm\" drops it"),
        "{}",
        stderr(&refused)
    );

    // From a pallet with nothing stacked, the failed @tags is all the lift did: it does not say
    // there was nothing to lift.
    stand_bay_at(&area, "b", "fresh", "");
    let refused = area.forklift("b", &["lift"]);
    assert_eq!(refused.status.code(), Some(1), "{}", stderr(&refused));
    assert!(
        stderr(&refused)
            .contains("Pallet \"fresh\" has nothing stacked yet, so it was not lifted."),
        "{}",
        stderr(&refused)
    );
    assert!(
        stderr(&refused).contains("not an admin") && !stderr(&refused).contains("This lift still"),
        "{}",
        stderr(&refused)
    );
    stand_bay_at(&area, "b", "main", &worker_head);

    // The way out: lower with theirs at the refused tag. Ours is refused, since nothing on the
    // remote conflicts with it, and so is theirs at a path with no local change.
    let remote_tags = area.read_file("c/.forklift/meta/tags").trim().to_string();
    assert_ne!(
        area.read_file("b/.forklift/meta/tags").trim(),
        remote_tags,
        "b's @tags must start ahead"
    );

    let kept_ours = area.forklift("b", &["lower", "--keep", "@tags:v1.1=ours"]);
    assert!(!kept_ours.status.success(), "{}", stdout(&kept_ours));
    assert!(stderr(&kept_ours).contains("v1.1 is not in conflict"), "{}", stderr(&kept_ours));

    let stale = area.forklift("b", &["lower", "--keep", "@tags:v9.9=theirs", "--confirm"]);
    assert!(!stale.status.success(), "{}", stdout(&stale));
    assert!(stderr(&stale).contains("v9.9 has no local change"), "{}", stderr(&stale));

    let refused = area.forklift("b", &["tag", "create", "v2.0", "main"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("is not an admin"), "{}", stderr(&refused));

    // With its key retired as well the worker can sign nothing, and theirs still drops the tag:
    // a drop signs no parcel. The admin first takes the worker's parcel on main.
    assert_success(&area.forklift("a", &["lower"]));
    let list = stdout(&area.forklift("a", &["office", "list"]));
    let worker_key_id = list
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with("key "))
        .and_then(|line| line.split_whitespace().nth(1))
        .expect("office list shows the worker's key")
        .to_string();
    assert_success(&area.forklift("a", &["office", "retire", &worker_key_id]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("b", &["lower"]));

    assert_success(&area.forklift("b", &["lower", "--keep", "@tags:v1.1=theirs", "--confirm"]));
    assert_eq!(
        area.read_file("b/.forklift/meta/tags").trim(),
        remote_tags,
        "theirs returns @tags to the remote's head"
    );
    assert!(
        !area.forklift("b", &["tag", "show", "v1.1"]).status.success(),
        "the refused tag is dropped"
    );
    assert!(
        stdout(&area.forklift("b", &["tag", "show", "v1.0"])).contains("release"),
        "the admitted tag stays"
    );
    assert_success(&area.forklift("b", &["lift"]));

    // In sync again, a resolution has nothing to resolve.
    let in_sync = area.forklift("b", &["lower", "--keep", "@tags:v1.1=theirs", "--confirm"]);
    assert!(!in_sync.status.success(), "{}", stdout(&in_sync));
    assert!(
        stderr(&in_sync).contains("@tags holds no local change the remote lacks"),
        "{}",
        stderr(&in_sync)
    );
}

/// A held tag whose tagger was demoted since is told with the hint that the remote refuses such a
/// change, as a failed lift of it is: dropping the held tag alone would leave the lift refused.
// Revert: hold a lift without its hint → the hint is missing.
#[test]
fn a_held_tag_the_remote_would_refuse_names_the_drop_hint_too() {
    let area = TestArea::new("held-tag-hint");
    area.write_file("tokens.toml", &operators_file(&[("w-token", "worker@forklift")]));
    let server = Server::start_with_tokens(&area, Some("root"), "tokens.toml");

    prepare_warehouse(&area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));

    let worker_id = "worker@forklift";
    let worker = keygen_admit_args(&area, worker_id);
    assert_success(&area.forklift(
        "a",
        &["office", "admit", &worker[0], &worker[1], &worker[2], "--role", "admin"],
    ));
    assert_success(&area.forklift("a", &["lift"]));

    // The worker, an admin for now, tags a parcel only its own warehouse holds.
    assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "w-token"]));
    assert_success(&area.forklift("b", &["config", "set", "operator.identifier", worker_id]));
    assert_success(&area.forklift("b", &["pallet", "create", "side"]));
    stack_file(&area, "b", "side.txt", "side\n");
    let side = pallet_head(&area, "b", "side");
    assert_success(&area.forklift("b", &["tag", "create", "v1", "side"]));
    assert_success(&area.forklift("b", &["shift", "main"]));

    // The admin demotes the worker, and the worker takes the office's change.
    assert_success(&area.forklift("a", &["office", "role", worker_id, "writer"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("b", &["lower"]));

    let held = area.forklift("b", &["lift"]);
    assert!(!held.status.success(), "{}", stdout(&held));
    let why = stderr(&held);
    assert!(why.contains(&format!(
        "@tags was not lifted: it adds a tag whose parcel the remote is not known to hold (v1 on {})", &side[..12]
    )), "the tag is held: {}", why);
    assert!(
        why.contains("or drop the tag with \"forklift lower --keep @tags:v1=theirs --confirm\"."),
        "its own drop: {}",
        why
    );
    assert!(why.contains(
        "If the remote refuses a local change, \"forklift lower --keep @tags:<path>=theirs --confirm\" drops it."
    ), "the hint is told: {}", why);
}

/// A haul and its comments ride the @haul pallet across a remote: a clone carries it, a diverged
/// lift is lowered and replayed, and a close or a merge racing an update is a conflict on the
/// haul's state cell, never a state recorded at a head it did not reach.
///
/// Over the Windows time budget on purpose (13.4 and 13.3 s on the Windows CI runner in two runs,
/// 0.7 s alone on an M-series Mac): it is about 60 launches, which is where the Windows time goes.
/// Each race it pins (a diverged lift, a close racing an update, a merge racing an update) starts
/// from the haul history the steps before it built, so splitting it would rebuild that history for
/// every part.
#[test]
fn hauls_sync_across_remotes_and_replay_when_diverged() {
    let area = TestArea::new("haul-remote");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/base.txt", "base\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));

    // Open a haul (feat → main) and lift — the @haul meta pallet rides along.
    assert_success(&area.forklift("a", &["pallet", "create", "feat"]));
    area.write_file("a/feat.txt", "x\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "feat work"]));
    assert_success(&area.forklift("a", &["lift"]));
    let first_head = pallet_head(&area, "a", "feat");
    assert_success(&area.forklift("a", &["shift", "main"]));

    let opened = area.forklift(
        "a",
        &[
            "--json", "haul", "open", "--target", "main", "--source", "feat", "--title", "Feat",
            "-m", "review",
        ],
    );
    assert_success(&opened);
    let id = serde_json::from_str::<serde_json::Value>(&stdout(&opened)).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let lifted = area.forklift("a", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted the @haul pallet"), "{}", stdout(&lifted));

    // A clone carries the haul.
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    assert!(
        stdout(&area.forklift("b", &["haul", "show", &id])).contains("Feat"),
        "b must see the haul"
    );

    // Diverge: B comments and publishes; A comments, and opens a second haul, on the same base
    // without lowering.
    assert_success(&area.forklift("b", &["haul", "comment", &id, "-m", "from b"]));
    assert_success(&area.forklift("b", &["lift"]));

    assert_success(&area.forklift("a", &["haul", "comment", &id, "-m", "from a"]));
    let second = area.forklift(
        "a",
        &["--json", "haul", "open", "--target", "main", "--source", "feat", "--title", "Again"],
    );
    assert_success(&second);
    let second = serde_json::from_str::<serde_json::Value>(&stdout(&second)).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let refused = area.forklift("a", &["lift"]);
    assert!(!refused.status.success(), "a diverged @haul lift must be refused");
    assert!(
        !stderr(&refused).contains("drops it"),
        "a diverged pallet is lowered, not dropped: {}",
        stderr(&refused)
    );

    // Keeping theirs at a haul A opened locally drops it whole; A's comment, under a different
    // path from B's, replays onto the remote's and lifts.
    let lowered =
        area.forklift("a", &["lower", "--keep", &format!("@haul:{}=theirs", second), "--confirm"]);
    assert_success(&lowered);
    assert!(stdout(&lowered).contains("Replayed the local @haul"), "{}", stdout(&lowered));

    let a_view = stdout(&area.forklift("a", &["haul", "show", &id]));
    assert!(a_view.contains("from a") && a_view.contains("from b"), "{}", a_view);
    assert!(
        !area.forklift("a", &["haul", "show", &second]).status.success(),
        "the kept-theirs haul is gone"
    );

    // A close racing an update is a conflict on the state cell, named and resolvable: B closes
    // the haul while A moves it to new work.
    assert_success(&area.forklift("b", &["lower"]));
    assert_success(&area.forklift("b", &["haul", "close", &id]));
    assert_success(&area.forklift("b", &["lift"]));

    assert_success(&area.forklift("a", &["shift", "feat"]));
    area.write_file("a/more.txt", "y\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "more feat work"]));
    assert_success(&area.forklift("a", &["shift", "main"]));
    assert_success(&area.forklift("a", &["haul", "update", &id]));

    let conflicted = area.forklift("a", &["--json", "lower"]);
    assert_eq!(conflicted.status.code(), Some(24), "{}", stdout(&conflicted));
    let value: serde_json::Value = serde_json::from_str(&stdout(&conflicted)).unwrap();
    let pallets = &value["error"]["details"]["pallets"];
    assert_eq!(pallets[0]["pallet"], "@haul");
    assert_eq!(pallets[0]["conflicts"][0]["path"], format!("{}/state", id));
    assert_eq!(
        pallets[0]["conflicts"][0]["theirs"]["value"],
        format!("closed at head {}", first_head)
    );

    assert_success(
        &area.forklift(
            "a",
            &["lower", "--keep", &format!("@haul:{}/state=theirs", id), "--confirm"],
        ),
    );
    let show = |side: &str| {
        serde_json::from_str::<serde_json::Value>(&stdout(
            &area.forklift(side, &["--json", "haul", "show", &id]),
        ))
        .unwrap()["data"]
            .clone()
    };
    assert_eq!(
        (show("a")["status"].as_str(), show("a")["head"].as_str()),
        (Some("closed"), Some(first_head.as_str()))
    );

    // A merge racing an update is a conflict on the same cell too, never a merge recorded at a
    // head it did not merge: B moves the haul to other work and lifts while A merges the head it
    // has. (B's source is its own `feat`, whose objects A never needs to hold.)
    assert_success(&area.forklift("b", &["haul", "reopen", &id]));
    assert_success(&area.forklift("b", &["pallet", "create", "feat"]));
    area.write_file("b/other.txt", "z\n");
    assert_success(&area.forklift("b", &["load", "."]));
    assert_success(&area.forklift("b", &["stack", "-m", "other feat work"]));
    let other_head = pallet_head(&area, "b", "feat");
    assert_success(&area.forklift("b", &["shift", "main"]));
    assert_success(&area.forklift("b", &["haul", "update", &id]));
    assert_success(&area.forklift("b", &["lift"]));

    assert_success(&area.forklift("a", &["haul", "reopen", &id]));
    assert_success(&area.forklift("a", &["haul", "update", &id]));
    let a_head = pallet_head(&area, "a", "feat");
    assert_success(&area.forklift("a", &["haul", "consolidate", &id]));
    let merge_parcel = show("a")["merge_parcel"].as_str().unwrap().to_string();

    let raced = area.forklift("a", &["--json", "lower"]);
    assert_eq!(raced.status.code(), Some(24), "{}", stdout(&raced));
    let value: serde_json::Value = serde_json::from_str(&stdout(&raced)).unwrap();
    let conflict = &value["error"]["details"]["pallets"][0]["conflicts"][0];
    assert_eq!(conflict["path"], format!("{}/state", id));
    assert_eq!(conflict["ours"]["value"], format!("merged as {} at head {}", merge_parcel, a_head));
    assert_eq!(conflict["theirs"]["value"], format!("open at head {}", other_head));

    // Keeping ours records the merge at the head it merged, over B's move — once the remote's
    // main holds the merge. Until then the replay holds the record back, and a second lower,
    // after A's main is lifted, replays it.
    let held = area.forklift("a", &["lower", "--keep", &format!("@haul:{}/state=ours", id)]);
    assert!(!held.status.success(), "{}", stdout(&held));
    assert!(
        stderr(&held)
            .contains("records a merge whose parcel the remote's target does not hold yet"),
        "{}",
        stderr(&held)
    );
    assert!(stderr(&held).contains("run \"forklift lower\" again"), "{}", stderr(&held));
    assert!(
        stderr(&held)
            .contains(&format!("\"forklift lower --keep @haul:{}/state=theirs --confirm\"", id)),
        "{}",
        stderr(&held)
    );

    // Lifted from another pallet, the record would still wait, but @haul has diverged: the lift
    // says so, rather than sending A to lift a target that would not clear it.
    assert_success(&area.forklift("a", &["shift", "feat"]));
    let diverged = area.forklift("a", &["lift"]);
    assert!(!diverged.status.success(), "{}", stdout(&diverged));
    assert!(
        stderr(&diverged).contains("\"@haul\" and the remote have diverged"),
        "{}",
        stderr(&diverged)
    );
    assert!(!stderr(&diverged).contains("was not lifted"), "{}", stderr(&diverged));
    assert_success(&area.forklift("a", &["shift", "main"]));

    let lifted = area.forklift("a", &["lift"]);
    assert!(!lifted.status.success(), "@haul is still diverged: {}", stdout(&lifted));
    assert_eq!(
        remote_pallet_head(&server, "main").as_deref(),
        Some(pallet_head(&area, "a", "main").as_str())
    );

    assert_success(&area.forklift("a", &["lower", "--keep", &format!("@haul:{}/state=ours", id)]));
    let merged = show("a");
    assert_eq!(
        (merged["status"].as_str(), merged["head"].as_str()),
        (Some("merged"), Some(a_head.as_str()))
    );
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("b", &["lower"]));
    assert_eq!(show("b")["status"], "merged");

    assert!(stdout(&area.forklift("b", &["audit", "@haul"])).contains("verified"));
}

/// The remote's head of a pallet (`main`, `@haul`), from its handshake.
fn remote_pallet_head(server: &Server, pallet: &str) -> Option<String> {
    let (_, info) = http_get(&server.url, "/v1/warehouse");
    let info: serde_json::Value = serde_json::from_str(&info).unwrap();

    info["pallets"][pallet].as_str().map(str::to_string)
}

/// Open a haul from `feat` into `main` in a warehouse under the area, returning its id.
fn open_haul(area: &TestArea, dir: &str, title: &str) -> String {
    let opened = area.forklift(
        dir,
        &["--json", "haul", "open", "--target", "main", "--source", "feat", "--title", title],
    );
    assert_success(&opened);

    serde_json::from_str::<serde_json::Value>(&stdout(&opened)).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Stack `content` at `path` on the current pallet of a warehouse under the area.
fn stack_file(area: &TestArea, dir: &str, path: &str, content: &str) {
    area.write_file(&format!("{}/{}", dir, path), content);
    assert_success(&area.forklift(dir, &["load", "."]));
    assert_success(&area.forklift(dir, &["stack", "-m", path]));
}

/// A tag waits for its parcel: a lift publishes @tags only once the remote holds every new tag's
/// subject in the history of one of its pallets — the one this lift lands, one whose head is held
/// here, or one the remote confirms when asked. A held tag names the drop that clears it.
// Revert: drop the `held_tags` check from `held_back` (lift.rs) → v2 is published on a parcel the
// remote lacks.
// Revert: skip the remote's `holds` answers in `held_tags` → v4, on a parcel only the remote's head
// (not held here) reaches, is held.
// Revert: lift @tags before the working pallet → v1 is held, its parcel not yet on the remote.
#[test]
fn a_lifted_tag_waits_until_the_remote_holds_its_parcel() {
    let area = TestArea::new("tags-held");
    let server = Server::start(&area, None);
    haul_warehouse(&area, &server);
    let local_tags = || area.read_file("a/.forklift/meta/tags").trim().to_string();

    // A tag on the head this lift lands goes with it.
    stack_file(&area, "a", "one.txt", "1\n");
    assert_success(&area.forklift("a", &["tag", "create", "v1", "main"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_eq!(remote_pallet_head(&server, "@tags"), Some(local_tags()), "v1 went with main");

    // A tag on a pallet never lifted is held while main lifts, and goes once that pallet does.
    assert_success(&area.forklift("a", &["pallet", "create", "side"]));
    stack_file(&area, "a", "side.txt", "s\n");
    let side = pallet_head(&area, "a", "side");
    assert_success(&area.forklift("a", &["shift", "main"]));
    assert_success(&area.forklift("a", &["tag", "create", "v2", "side"]));
    stack_file(&area, "a", "two.txt", "2\n");
    let published = remote_pallet_head(&server, "@tags");

    let held = area.forklift("a", &["lift"]);
    assert!(!held.status.success(), "{}", stdout(&held));
    let why = stderr(&held);
    assert!(why.contains(&format!("@tags was not lifted: it adds a tag whose parcel the remote is not known to hold (v2 on {})", &side[..12])), "{}", why);
    assert_eq!(remote_pallet_head(&server, "@tags"), published, "the remote's @tags did not move");
    assert_eq!(
        remote_pallet_head(&server, "main"),
        Some(pallet_head(&area, "a", "main")),
        "main still lifted"
    );

    assert_success(&area.forklift("a", &["shift", "side"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_eq!(remote_pallet_head(&server, "@tags"), Some(local_tags()), "v2 went with side");
    assert_success(&area.forklift("a", &["shift", "main"]));

    // The printed drop clears every held tag in one command, and the lift after it goes through.
    assert_success(&area.forklift("a", &["pallet", "create", "scratch"]));
    stack_file(&area, "a", "scratch.txt", "x\n");
    assert_success(&area.forklift("a", &["shift", "main"]));
    assert_success(&area.forklift("a", &["tag", "create", "v3", "scratch"]));
    assert_success(&area.forklift("a", &["tag", "create", "v3b", "scratch"]));
    let held = area.forklift("a", &["lift"]);
    assert!(!held.status.success(), "{}", stdout(&held));
    let printed = "forklift lower --keep @tags:v3=theirs --keep @tags:v3b=theirs --confirm";
    assert!(
        stderr(&held).contains(&format!("or drop the tags with \"{}\".", printed)),
        "{}",
        stderr(&held)
    );
    let args: Vec<&str> = printed.split(' ').skip(1).collect();
    assert_success(&area.forklift("a", &args));
    assert!(!area.forklift("a", &["tag", "show", "v3"]).status.success(), "v3 was dropped");
    assert!(!area.forklift("a", &["tag", "show", "v3b"]).status.success(), "v3b was dropped");
    assert_success(&area.forklift("a", &["lift"]));
    assert_eq!(remote_pallet_head(&server, "@tags"), Some(local_tags()), "the rest of @tags went");

    // Another operator moves the remote's main past a parcel A tags; A does not hold that head, so
    // only the remote can say it holds the parcel. From a pallet with nothing stacked, the tag goes.
    let old = pallet_head(&area, "a", "main");
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    stack_file(&area, "b", "b.txt", "b\n");
    assert_success(&area.forklift("b", &["lift"]));
    assert_success(&area.forklift("a", &["tag", "create", "v4", &old]));
    stand_bay_at(&area, "a", "fresh", "");
    let unborn = area.forklift("a", &["lift"]);
    assert!(
        stderr(&unborn).contains("This lift still lifted the @tags pallet."),
        "{}",
        stderr(&unborn)
    );
    assert_eq!(remote_pallet_head(&server, "@tags"), Some(local_tags()), "v4 went");
}

/// A lower that replays a diverged @tags holds a tag whose parcel the remote does not hold, and
/// publishes one whose parcel only the remote confirms: the lower runs before any pallet's history
/// is fetched, so the remote's moved head is not held here yet.
// Revert: drop the @tags hold from `replay` → v2 is published on a parcel the remote lacks.
#[test]
fn a_replayed_tag_waits_until_the_remote_holds_its_parcel() {
    let area = TestArea::new("tags-replay-held");
    area.write_file("tokens.toml", &operators_file(&[("w-token", "worker@forklift")]));
    let server = Server::start_with_tokens(&area, Some("root"), "tokens.toml");

    prepare_warehouse(&area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
    stack_file(&area, "a", "code.txt", "v1\n");
    assert_success(&area.forklift("a", &["office", "enroll"]));
    let worker_id = "worker@forklift";
    let worker = keygen_admit_args(&area, worker_id);
    assert_success(&area.forklift(
        "a",
        &["office", "admit", &worker[0], &worker[1], &worker[2], "--role", "admin"],
    ));
    assert_success(&area.forklift("a", &["lift"]));
    let base = pallet_head(&area, "a", "main");

    assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "w-token"]));
    assert_success(&area.forklift("b", &["config", "set", "operator.identifier", worker_id]));
    let diverge = |tag: &str, file: &str| {
        assert_success(&area.forklift("b", &["lower"]));
        stack_file(&area, "b", file, "b\n");
        assert_success(&area.forklift("b", &["tag", "create", tag, "main"]));
        assert_success(&area.forklift("b", &["lift"]));
    };

    // The remote's main moved past A's; A's tag on its own (lifted) head replays and goes.
    diverge("w1", "b1.txt");
    assert_success(&area.forklift("a", &["tag", "create", "v1", &base]));
    assert_success(&area.forklift("a", &["lower"]));
    assert_eq!(
        remote_meta_head(&area, "a", "@tags"),
        Some(area.read_file("a/.forklift/meta/tags").trim().to_string()),
        "v1 went"
    );

    // A tag on a pallet never lifted is held, and the remote's @tags does not move.
    assert_success(&area.forklift("a", &["pallet", "create", "side"]));
    stack_file(&area, "a", "side.txt", "s\n");
    let side = pallet_head(&area, "a", "side");
    assert_success(&area.forklift("a", &["shift", "main"]));
    assert_success(&area.forklift("a", &["tag", "create", "v2", "side"]));
    // Both cut a tag "c", on different parcels: a conflict A resolves by keeping B's.
    assert_success(&area.forklift("a", &["tag", "create", "c", &base]));
    assert_success(&area.forklift("b", &["tag", "create", "c", "main"]));
    diverge("w2", "b2.txt");
    let published = remote_meta_head(&area, "a", "@tags");

    let held = area.forklift("a", &["lower", "--keep", "@tags:c=theirs", "--confirm"]);
    assert!(!held.status.success(), "{}", stdout(&held));
    let why = stderr(&held);
    assert!(why.contains(&format!("@tags was not lifted: it adds a tag whose parcel the remote is not known to hold (v2 on {})", &side[..12])), "{}", why);
    assert!(why.contains("run \"forklift lower\" again"), "{}", why);
    assert_eq!(remote_meta_head(&area, "a", "@tags"), published, "the remote's @tags did not move");

    // The printed drop repeats the resolution, so run as printed it does not bring the conflict back.
    let printed = "forklift lower --keep @tags:v2=theirs --keep @tags:c=theirs --confirm";
    assert!(why.contains(&format!("or drop the tag with \"{}\".", printed)), "{}", why);
    let args: Vec<&str> = printed.split(' ').skip(1).collect();
    assert_success(&area.forklift("a", &args));
    assert!(!area.forklift("a", &["tag", "show", "v2"]).status.success(), "v2 was dropped");
    let c = area.forklift("a", &["tag", "show", "c"]);
    assert_success(&c);
    assert!(!stdout(&c).contains(&base[..12]), "c is B's: {}", stdout(&c));
    assert_eq!(
        remote_meta_head(&area, "a", "@tags"),
        Some(area.read_file("a/.forklift/meta/tags").trim().to_string()),
        "the rest went"
    );
}

/// A warehouse "a" on `server` with an enrolled office, `main` and `feat` lifted, standing on main.
fn haul_warehouse(area: &TestArea, server: &Server) {
    prepare_warehouse(area, "a", &server.url);
    stack_file(area, "a", "base.txt", "base\n");
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift("a", &["pallet", "create", "feat"]));
    stack_file(area, "a", "feat.txt", "x\n");
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("a", &["shift", "main"]));
}

/// A merge record lifts with its parcel: one lift carries the target and @haul; a record whose
/// parcel is on no target here (its merge undone) goes too; and @haul lifts with nothing stacked.
#[test]
fn a_haul_merge_lifts_with_its_target() {
    let area = TestArea::new("haul-lift-order");
    let server = Server::start(&area, None);
    haul_warehouse(&area, &server);
    let local_haul = || area.read_file("a/.forklift/meta/haul").trim().to_string();

    let first = open_haul(&area, "a", "First");
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("a", &["haul", "consolidate", &first]));

    let lifted = area.forklift("a", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted the @haul pallet"), "{}", stdout(&lifted));
    assert_eq!(remote_pallet_head(&server, "main"), Some(pallet_head(&area, "a", "main")));
    assert_eq!(remote_pallet_head(&server, "@haul"), Some(local_haul()));

    // Undone, the merge parcel is on no target here: waiting would bring nothing, so it lifts.
    // A clean haul merge is not journaled, so this one conflicts and a stack completes it.
    assert_success(&area.forklift("a", &["shift", "feat"]));
    stack_file(&area, "a", "base.txt", "feat\n");
    assert_success(&area.forklift("a", &["shift", "main"]));
    let second = open_haul(&area, "a", "Second");
    stack_file(&area, "a", "base.txt", "main\n");
    let main = pallet_head(&area, "a", "main");
    assert_success(&area.forklift("a", &["haul", "consolidate", &second]));
    stack_file(&area, "a", "base.txt", "resolved\n");
    assert_success(&area.forklift("a", &["haul", "consolidate", &second]));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&stdout(
            &area.forklift("a", &["--json", "haul", "show", &second])
        ))
        .unwrap()["data"]["status"],
        "merged"
    );
    assert_success(&area.forklift("a", &["undo"]));
    assert_eq!(pallet_head(&area, "a", "main"), main, "the undo took main back");

    let lifted = area.forklift("a", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted the @haul pallet"), "{}", stdout(&lifted));
    assert_eq!(remote_pallet_head(&server, "@haul"), Some(local_haul()));

    // With nothing stacked on the working pallet, @haul still lifts.
    open_haul(&area, "a", "Third");
    let before = remote_pallet_head(&server, "@haul");
    stand_bay_at(&area, "a", "fresh", "");

    let unstacked = area.forklift("a", &["lift"]);
    assert!(!unstacked.status.success());
    assert!(stderr(&unstacked).contains("Pallet \"fresh\" has nothing stacked yet, so it was not lifted. This lift still lifted the @haul pallet."), "{}", stderr(&unstacked));
    assert_eq!(remote_pallet_head(&server, "@haul"), Some(local_haul()));
    assert_ne!(remote_pallet_head(&server, "@haul"), before, "the new haul went");
}

/// A merge record whose parcel the remote's target does not hold waits: when the target's own
/// lift fails, and when another operator moved the remote's target to a head not held here. The
/// rest still lifts, and the record goes once the target does. Held with a tag in one lift, the
/// two name one drop: run as printed, it drops both, and the remote then holds both pallets.
// Revert: print each held pallet's own drop → no single printed command clears both.
#[test]
fn a_haul_merge_waits_while_the_remote_target_lacks_its_parcel() {
    let area = TestArea::new("haul-held");
    let server = Server::start(&area, None);
    haul_warehouse(&area, &server);

    let first = open_haul(&area, "a", "First");
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    let remote_haul = remote_pallet_head(&server, "@haul");

    // A merges and shifts away; B moves the remote's main; A's lift holds the record.
    assert_success(&area.forklift("a", &["haul", "consolidate", &first]));
    assert_success(&area.forklift("a", &["shift", "feat"]));
    stack_file(&area, "b", "b.txt", "b\n");
    assert_success(&area.forklift("b", &["lift"]));

    let held = area.forklift("a", &["lift"]);
    assert!(!held.status.success(), "{}", stdout(&held));
    let why = stderr(&held);
    assert!(why.contains("@haul was not lifted"), "{}", why);
    assert!(
        why.contains(&format!("haul {} merged as", &first[..12])) && why.contains("into \"main\""),
        "{}",
        why
    );
    assert!(why.contains("an operator who may write the target lifts it"), "{}", why);
    assert_eq!(
        remote_pallet_head(&server, "@haul"),
        remote_haul,
        "the remote's @haul did not move"
    );

    // On main, a lower fetches B's head (and refuses the divergence); the lift then merges it,
    // lands main, and the record goes with it.
    assert_success(&area.forklift("a", &["shift", "main"]));
    let _ = area.forklift("a", &["lower"]);
    let lifted = area.forklift("a", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted the @haul pallet"), "{}", stdout(&lifted));
    assert_eq!(
        remote_pallet_head(&server, "@haul"),
        Some(area.read_file("a/.forklift/meta/haul").trim().to_string())
    );

    // The target's own lift fails on an overlap: the record is held, and so is a tag on main's
    // new head, whose parcel the remote lacks too; @kv (a manifest value), which nothing holds, still
    // lifts.
    let second = open_haul(&area, "a", "Second");
    assert_success(&area.forklift("a", &["lift"]));
    let remote_haul = remote_pallet_head(&server, "@haul");

    assert_success(&area.forklift("b", &["lower"]));
    stack_file(&area, "b", "base.txt", "from b\n");
    assert_success(&area.forklift("b", &["lift"]));

    stack_file(&area, "a", "base.txt", "from a\n");
    assert_success(&area.forklift("a", &["shift", "feat"]));
    stack_file(&area, "a", "feat2.txt", "z\n");
    assert_success(&area.forklift("a", &["shift", "main"]));
    assert_success(&area.forklift("a", &["haul", "update", &second]));
    assert_success(&area.forklift("a", &["haul", "consolidate", &second]));
    assert_success(&area.forklift("a", &["tag", "create", "v1.0", "main"]));
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "green"]));

    let failed = area.forklift("a", &["lift"]);
    assert!(!failed.status.success(), "{}", stdout(&failed));
    let why = stderr(&failed);
    assert!(
        why.contains(&format!("haul {} merged as", &second[..12])) && why.contains("into \"main\""),
        "{}",
        why
    );
    assert_eq!(
        remote_pallet_head(&server, "@haul"),
        remote_haul,
        "the remote's @haul did not move"
    );
    assert!(why.contains("v1.0 on "), "a tag on main's unlifted head is held too: {}", why);
    assert_eq!(remote_pallet_head(&server, "@tags"), None, "the remote's @tags did not move");
    let kv = area.read_file("a/.forklift/meta/kv").trim().to_string();
    assert_eq!(
        remote_pallet_head(&server, "@kv"),
        Some(kv),
        "a meta pallet nothing holds still lifts"
    );

    // Neither pallet's own drop is printed, since run alone it leaves the other held: one command
    // drops both, after the facts, in the order they lifted.
    assert!(
        !why.contains("or drop the tag") && !why.contains("or drop the record"),
        "no pallet's own drop: {}",
        why
    );
    let printed = format!(
        "forklift lower --keep @tags:v1.0=theirs --keep @haul:{}/state=theirs --confirm",
        second
    );
    assert!(
        why.contains(&format!(
            "Or drop the tag of @tags and the record of @haul at once with \"{}\".",
            printed
        )),
        "{}",
        why
    );

    // Run as printed, it clears both even though the remote has no @tags at all (the same lower
    // then stops on main's divergence from B, which is not what this checks).
    let command: Vec<&str> = printed.split(' ').skip(1).collect();
    let dropped = area.forklift("a", &command);
    assert!(!stderr(&dropped).contains("Could not sync"), "nothing is held: {}", stderr(&dropped));
    assert!(stdout(&dropped).contains("Replayed the local @tags changes"), "{}", stdout(&dropped));
    assert!(!area.forklift("a", &["tag", "show", "v1.0"]).status.success(), "v1.0 was dropped");
    let shown: serde_json::Value =
        serde_json::from_str(&stdout(&area.forklift("a", &["--json", "haul", "show", &second])))
            .unwrap();
    assert_eq!(shown["data"]["status"], "open", "the merge record is dropped");
    assert_eq!(
        remote_pallet_head(&server, "@tags"),
        Some(area.read_file("a/.forklift/meta/tags").trim().to_string())
    );
    assert_eq!(
        remote_pallet_head(&server, "@haul"),
        Some(area.read_file("a/.forklift/meta/haul").trim().to_string())
    );
}

/// Held merge records name a way out for an operator who cannot lift the target: one command,
/// followed as printed, drops every record (one the remote holds a state of, one it does not hold
/// at all), and the rest of @haul (a comment) replays and lifts.
// Revert: print one command per record → the first, run alone, is still held by the other.
#[test]
fn held_haul_merges_name_one_drop_that_keeps_the_rest_of_the_haul() {
    let area = TestArea::new("haul-held-drop");
    let server = Server::start(&area, None);
    haul_warehouse(&area, &server);

    let id = open_haul(&area, "a", "First");
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("a", &["haul", "comment", &id, "-m", "kept"]));
    assert_success(&area.forklift("a", &["haul", "consolidate", &id]));

    assert_success(&area.forklift("a", &["shift", "feat"]));
    stack_file(&area, "a", "feat2.txt", "y\n");
    assert_success(&area.forklift("a", &["shift", "main"]));
    let second = open_haul(&area, "a", "Second");
    assert_success(&area.forklift("a", &["haul", "consolidate", &second]));
    assert_success(&area.forklift("a", &["shift", "feat"]));

    let held = area.forklift("a", &["lift"]);
    assert!(!held.status.success(), "{}", stdout(&held));
    let why = stderr(&held);
    assert!(why.contains(&format!("haul {} merged as", &id[..12])), "{}", why);
    assert!(why.contains(&format!("haul {} merged as", &second[..12])), "{}", why);
    // The records come in @haul's path order, that is by haul id.
    let mut keeps =
        [format!("--keep @haul:{}/state=theirs", id), format!("--keep @haul:{}=theirs", second)];
    keeps.sort();
    let printed = format!("forklift lower {} --confirm", keeps.join(" "));
    assert!(
        why.contains(&format!(
            "or drop the records with \"{}\" (which drops haul {}, not on the remote yet).",
            printed,
            &second[..12]
        )),
        "{}",
        why
    );

    let command: Vec<&str> = printed.split(' ').skip(1).collect();
    let dropped = area.forklift("a", &command);
    assert_success(&dropped);
    assert!(stdout(&dropped).contains("Replayed the local @haul"), "{}", stdout(&dropped));

    let shown: serde_json::Value =
        serde_json::from_str(&stdout(&area.forklift("a", &["--json", "haul", "show", &id])))
            .unwrap();
    assert_eq!(shown["data"]["status"], "open", "the merge record is dropped");
    assert!(
        stdout(&area.forklift("a", &["haul", "show", &id])).contains("kept"),
        "the comment stays"
    );
    let gone = area.forklift("a", &["--json", "haul", "show", &second]);
    assert!(!gone.status.success(), "the haul the remote lacked is dropped");
    assert!(stdout(&gone).contains("No haul matches"), "{}", stdout(&gone));
    assert_eq!(
        remote_pallet_head(&server, "@haul"),
        Some(area.read_file("a/.forklift/meta/haul").trim().to_string())
    );
}

/// A lower whose replay of a diverged @haul is held names one drop that also repeats the
/// resolutions it was given: run as printed, it drops both records (one the remote holds a state
/// of, one it does not hold at all) and keeps the resolved conflict on a third haul.
// Revert: leave the given resolutions out of the printed drop → it brings the conflict back.
#[test]
fn a_held_haul_replay_names_one_drop_that_repeats_its_resolutions() {
    let area = TestArea::new("haul-replay-held-drop");
    let server = Server::start(&area, None);
    haul_warehouse(&area, &server);

    let k = open_haul(&area, "a", "K");
    let h1 = open_haul(&area, "a", "H1");
    assert_success(&area.forklift("a", &["lift"]));

    // B closes K while A moves it to new work: a conflict on K's state.
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    assert_success(&area.forklift("b", &["haul", "close", &k]));
    assert_success(&area.forklift("b", &["lift"]));

    assert_success(&area.forklift("a", &["shift", "feat"]));
    stack_file(&area, "a", "feat2.txt", "y\n");
    assert_success(&area.forklift("a", &["shift", "main"]));
    assert_success(&area.forklift("a", &["haul", "update", &k]));
    assert_success(&area.forklift("a", &["haul", "consolidate", &h1]));

    assert_success(&area.forklift("a", &["shift", "feat"]));
    stack_file(&area, "a", "feat3.txt", "z\n");
    assert_success(&area.forklift("a", &["shift", "main"]));
    let h2 = open_haul(&area, "a", "H2");
    assert_success(&area.forklift("a", &["haul", "consolidate", &h2]));

    let resolved = format!("--keep @haul:{}/state=ours", k);
    let held = area.forklift("a", &["lower", "--keep", &format!("@haul:{}/state=ours", k)]);
    assert!(!held.status.success(), "{}", stdout(&held));
    let why = stderr(&held);
    assert!(
        why.contains(&format!("haul {} merged as", &h1[..12]))
            && why.contains(&format!("haul {} merged as", &h2[..12])),
        "{}",
        why
    );

    // The records come in @haul's path order, that is by haul id; the resolutions follow.
    let mut keeps =
        [format!("--keep @haul:{}/state=theirs", h1), format!("--keep @haul:{}=theirs", h2)];
    keeps.sort();
    let printed = format!("forklift lower {} {} --confirm", keeps.join(" "), resolved);
    assert!(
        why.contains(&format!(
            "or drop the records with \"{}\" (which drops haul {}, not on the remote yet).",
            printed,
            &h2[..12]
        )),
        "{}",
        why
    );

    let command: Vec<&str> = printed.split(' ').skip(1).collect();
    let dropped = area.forklift("a", &command);
    assert_success(&dropped);
    assert!(stdout(&dropped).contains("Replayed the local @haul"), "{}", stdout(&dropped));

    let status = |id: &str| {
        serde_json::from_str::<serde_json::Value>(&stdout(
            &area.forklift("a", &["--json", "haul", "show", id]),
        ))
        .unwrap()["data"]["status"]
            .clone()
    };
    assert_eq!(status(&k), "open", "K keeps A's state, as resolved");
    assert_eq!(status(&h1), "open", "H1's merge record is dropped");
    let gone = area.forklift("a", &["--json", "haul", "show", &h2]);
    assert!(!gone.status.success(), "H2, which the remote lacked, is dropped");
    assert!(stdout(&gone).contains("No haul matches"), "{}", stdout(&gone));
    assert_eq!(
        remote_pallet_head(&server, "@haul"),
        Some(area.read_file("a/.forklift/meta/haul").trim().to_string())
    );
}

/// Two meta pallets held in one lower name one drop for both, after facts that name neither's own:
/// run as printed, it drops what holds each (records, one of a haul the remote lacks, and a tag),
/// repeats each one's resolution and the one given for a pallet that conflicted, and leaves out
/// that of a pallet with nothing to resolve. The conflict still open is named beside it.
// Revert: print each held pallet's own drop → no single printed command clears both.
// Revert: repeat the resolution of a pallet that did not conflict → run as printed, it is refused
// as nothing to resolve.
#[test]
fn meta_pallets_held_in_one_lower_name_one_drop_for_all() {
    let area = TestArea::new("held-pallets-one-drop");
    let server = Server::start(&area, None);
    haul_warehouse(&area, &server);
    let feat = pallet_head(&area, "a", "feat");

    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "green"]));
    let k = open_haul(&area, "a", "K");
    let h1 = open_haul(&area, "a", "H1");
    assert_success(&area.forklift("a", &["lift"]));
    let subject = pallet_head(&area, "a", "main");

    // B closes K, cuts tag c and sets ci and env; A changes all four its own way: conflicts on
    // @haul, @tags and @kv, of which A resolves all but env.
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    assert_success(&area.forklift("b", &["haul", "close", &k]));
    assert_success(&area.forklift("b", &["tag", "create", "c", "main"]));
    assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "red"]));
    assert_success(&area.forklift("b", &["manifest", "set", "main", "env", "prod"]));
    assert_success(&area.forklift("b", &["lift"]));

    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "blue"]));
    assert_success(&area.forklift("a", &["manifest", "set", "main", "env", "dev"]));
    assert_success(&area.forklift("a", &["tag", "create", "c", &feat]));
    assert_success(&area.forklift("a", &["shift", "feat"]));
    stack_file(&area, "a", "feat2.txt", "y\n");
    assert_success(&area.forklift("a", &["shift", "main"]));
    assert_success(&area.forklift("a", &["haul", "update", &k]));
    assert_success(&area.forklift("a", &["haul", "consolidate", &h1]));
    assert_success(&area.forklift("a", &["shift", "feat"]));
    stack_file(&area, "a", "feat3.txt", "z\n");
    assert_success(&area.forklift("a", &["shift", "main"]));
    let h2 = open_haul(&area, "a", "H2");
    assert_success(&area.forklift("a", &["haul", "consolidate", &h2]));
    // A tag on main's unlifted merge, whose parcel the remote lacks.
    assert_success(&area.forklift("a", &["tag", "create", "v2", "main"]));

    let held = area.forklift(
        "a",
        &[
            "lower",
            "--keep",
            &format!("@haul:{}/state=ours", k),
            "--keep",
            "@tags:c=theirs",
            "--keep",
            &format!("@kv:{}/ci=theirs", subject),
            "--keep",
            &format!("@manifest:{}=ours", subject),
            "--confirm",
        ],
    );
    assert!(!held.status.success(), "{}", stdout(&held));
    let why = stderr(&held);
    assert!(why.contains("Could not sync 3 meta pallet(s)."), "{}", why);
    assert!(why.contains("@manifest holds no local change the remote lacks"), "{}", why);
    assert!(
        why.contains(&format!("haul {} merged as", &h1[..12])) && why.contains("v2 on "),
        "{}",
        why
    );
    assert!(
        !why.contains("or drop the records") && !why.contains("or drop the tag"),
        "no pallet's own drop: {}",
        why
    );

    let lead = "Or drop the records of @haul and the tag of @tags at once with \"";
    let at = why.find(lead).unwrap_or_else(|| panic!("one drop for both: {}", why)) + lead.len();
    let printed = &why[at..at + why[at..].find('"').unwrap()];
    assert!(
        why[at + printed.len()..]
            .starts_with(&format!("\" (which drops haul {}, not on the remote yet).", &h2[..12])),
        "{}",
        why
    );
    assert!(
        printed.contains(&format!("--keep @kv:{}/ci=theirs", subject)),
        "the conflicted pallet's resolution is repeated: {}",
        printed
    );
    assert!(
        !printed.contains("@manifest:"),
        "the resolution with nothing to resolve is left out: {}",
        printed
    );
    assert!(
        why.contains("Also: @kv conflicted with the remote"),
        "the open conflict is named: {}",
        why
    );

    // Run as printed, it drops what held both; only the open conflict is left, and resolving it
    // finishes the lower.
    let command: Vec<&str> = printed.split(' ').skip(1).collect();
    let dropped = area.forklift("a", &command);
    assert!(!dropped.status.success(), "{}", stdout(&dropped));
    assert!(!stderr(&dropped).contains("Could not sync"), "nothing held: {}", stderr(&dropped));
    assert!(
        stdout(&dropped).contains("@kv changed differently on both sides"),
        "{}",
        stdout(&dropped)
    );
    assert_success(&area.forklift(
        "a",
        &[
            "lower",
            "--keep",
            &format!("@kv:{}/ci=theirs", subject),
            "--keep",
            &format!("@kv:{}/env=theirs", subject),
            "--confirm",
        ],
    ));

    let status = |id: &str| {
        serde_json::from_str::<serde_json::Value>(&stdout(
            &area.forklift("a", &["--json", "haul", "show", id]),
        ))
        .unwrap()["data"]["status"]
            .clone()
    };
    assert_eq!(status(&k), "open", "K keeps A's state, as resolved");
    assert_eq!(status(&h1), "open", "H1's merge record is dropped");
    assert!(
        !area.forklift("a", &["haul", "show", &h2]).status.success(),
        "H2, which the remote lacked, is dropped"
    );
    assert!(!area.forklift("a", &["tag", "show", "v2"]).status.success(), "v2 is dropped");
    assert!(
        !stdout(&area.forklift("a", &["tag", "show", "c"])).contains(&feat[..12]),
        "c is B's, as resolved"
    );
    assert_eq!(
        stdout(&area.forklift("a", &["manifest", "get", &subject, "ci"])).trim(),
        "red",
        "ci is B's, as resolved"
    );
    assert_eq!(
        remote_pallet_head(&server, "@haul"),
        Some(area.read_file("a/.forklift/meta/haul").trim().to_string())
    );
    assert_eq!(
        remote_pallet_head(&server, "@tags"),
        Some(area.read_file("a/.forklift/meta/tags").trim().to_string())
    );
}

/// A merge held on the first lift of @haul names dropping it too: with no remote side, keeping
/// "theirs" replays the rest of the pallet as the remote's first parcel.
#[test]
fn a_held_haul_merge_on_a_remote_without_haul_drops_to_a_first_parcel() {
    let area = TestArea::new("haul-held-first");
    let server = Server::start(&area, None);
    haul_warehouse(&area, &server);
    assert_eq!(remote_pallet_head(&server, "@haul"), None);

    let id = open_haul(&area, "a", "First");
    assert_success(&area.forklift("a", &["haul", "consolidate", &id]));
    assert_success(&area.forklift("a", &["shift", "feat"]));

    let held = area.forklift("a", &["lift"]);
    assert!(!held.status.success(), "{}", stdout(&held));
    let why = stderr(&held);
    assert!(why.contains(&format!("haul {} merged as", &id[..12])), "{}", why);
    assert!(why.contains("an operator who may write the target lifts it"), "{}", why);
    let drop = format!("\"forklift lower --keep @haul:{}=theirs --confirm\"", id);
    assert!(why.contains(&drop), "{}", why);
    assert_eq!(remote_pallet_head(&server, "@haul"), None);

    let dropped =
        area.forklift("a", &["lower", "--keep", &format!("@haul:{}=theirs", id), "--confirm"]);
    assert_success(&dropped);
    assert!(stdout(&dropped).contains("Replayed the local @haul"), "{}", stdout(&dropped));
    assert_eq!(
        remote_pallet_head(&server, "@haul"),
        Some(area.read_file("a/.forklift/meta/haul").trim().to_string())
    );
    assert!(!area.forklift("a", &["haul", "show", &id]).status.success(), "the haul is dropped");
}

/// A fresh remote admits the whole @haul history against today's office, so a merge whose signer
/// has since lost write on the target is refused there, naming both; re-granted, it goes.
#[test]
fn a_rehost_refuses_a_merge_by_a_writer_since_ungranted_until_regranted() {
    let area = TestArea::new("haul-rehost");
    let server = Server::start(&area, None);
    prepare_warehouse(&area, "a", &server.url);
    stack_file(&area, "a", "base.txt", "base\n");
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["pallet", "create", "feat"]));
    stack_file(&area, "a", "feat.txt", "x\n");
    assert_success(&area.forklift("a", &["shift", "main"]));
    let id = open_haul(&area, "a", "Feat");

    let dev = keygen_admit_args(&area, "dev@forklift");
    assert_success(
        &area.forklift("a", &["office", "admit", &dev[0], &dev[1], &dev[2], "--role", "writer"]),
    );
    assert_success(&area.forklift("a", &["config", "set", "operator.identifier", "dev@forklift"]));
    assert_success(&area.forklift("a", &["haul", "consolidate", &id]));
    assert_success(
        &area.forklift("a", &["config", "set", "operator.identifier", "tester@forklift"]),
    );
    assert_success(
        &area.forklift("a", &["office", "role", "dev@forklift", "writer", "--pallet", "feat"]),
    );

    let refused = area.forklift("a", &["lift"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(
        stderr(&refused).contains(
            "records a merge into main, but is signed by dev@forklift, who may not write it"
        ),
        "{}",
        stderr(&refused)
    );
    assert_eq!(
        remote_pallet_head(&server, "main"),
        Some(pallet_head(&area, "a", "main")),
        "the target itself lifted"
    );
    assert_eq!(remote_pallet_head(&server, "@haul"), None);

    assert_success(&area.forklift("a", &["office", "role", "dev@forklift", "writer"]));
    let lifted = area.forklift("a", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted the @haul pallet"), "{}", stdout(&lifted));
}

#[test]
fn bundles_speed_up_franchising() {
    let area = TestArea::new("bundle");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/one.txt", "one\n");
    area.write_file("a/two.txt", "two\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "bundled history"]));
    assert_success(&area.forklift("a", &["lift"]));

    server.rebuild_bundle(&area);

    let franchised = area.forklift(".", &["clone", &server.url, "c"]);
    assert_success(&franchised);
    assert!(
        stdout(&franchised).contains("Imported the remote's bundle"),
        "{}",
        stdout(&franchised)
    );
    // Everything came from the bundle; the loose walk had nothing left to fetch.
    assert!(stdout(&franchised).contains("0 object(s) fetched loose"), "{}", stdout(&franchised));

    assert_eq!(area.read_file("c/one.txt"), "one\n");
    assert_eq!(area.read_file("c/two.txt"), "two\n");
}

#[test]
fn a_bundle_that_lags_the_remote_heads_still_imports_with_its_signatures() {
    // A bundle is rebuilt on the server's own schedule, so the heads may have moved past it. Each
    // of its signature entries names a parcel its own packs carry, so it imports whole, sidecars
    // included, and the walk fetches only what was lifted since.
    let area = TestArea::new("bundle-lagging");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    assert_success(&area.forklift("a", &["office", "enroll"]));
    area.write_file("a/one.txt", "one\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "bundled"]));
    assert_success(&area.forklift("a", &["lift"]));

    server.rebuild_bundle(&area);

    area.write_file("a/two.txt", "two\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "lifted after the bundle"]));
    assert_success(&area.forklift("a", &["lift"]));

    let franchised = area.forklift(".", &["clone", &server.url, "c"]);
    assert_success(&franchised);
    assert!(
        stdout(&franchised).contains("Imported the remote's bundle"),
        "{}",
        stdout(&franchised)
    );
    assert!(
        !stdout(&franchised).contains("and 0 signature(s)"),
        "the bundle's signed parcels keep their sidecars: {}",
        stdout(&franchised)
    );
    assert!(
        !stdout(&franchised).contains("0 object(s) fetched loose"),
        "the lift after the bundle came through the walk: {}",
        stdout(&franchised)
    );

    assert_eq!(area.read_file("c/one.txt"), "one\n");
    assert_eq!(area.read_file("c/two.txt"), "two\n");
    assert_success(&area.forklift("c", &["audit", "main"]));
}

/// A whole-warehouse bundle is read only in the version this build writes. A file in another one —
/// an older record stream, or the previous native envelope a server not yet upgraded still serves —
/// is set aside as unsupported, never imported by a reader that could not bound what it stores or
/// check its digest, and the clone completes through its verified walk. forklift-server itself
/// answers such a file `404`, so a proxy stands in for a head that serves one anyway.
///
/// Revert: treat an unsupported bundle as a failed import in `clone` → the clone fails → red.
#[test]
fn a_bundle_in_another_version_is_refused_and_franchise_falls_back_to_the_walk() {
    let area = TestArea::new("bundle-foreign-version");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/one.txt", "one\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "walked"]));
    assert_success(&area.forklift("a", &["lift"]));

    for (name, foreign) in [
        ("record-stream", "forklift-bundle 2026-07-11\nnever read"),
        ("previous-native", "forklift-bundle 2026-07-13\nnever read"),
    ] {
        let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&served);
        let proxy = InterceptingProxy::start(&server.url, move |path| {
            path.ends_with("/bundles/latest").then(|| {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    foreign.len(),
                    foreign
                )
                .into_bytes()
            })
        });

        let franchised = area.forklift(".", &["clone", &proxy.url, name]);
        assert_success(&franchised);
        assert_eq!(
            served.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "{}: the bundle was offered",
            name
        );
        assert!(
            !stdout(&franchised).contains("Imported the remote's bundle"),
            "{}",
            stdout(&franchised)
        );
        assert_eq!(area.read_file(&format!("{}/one.txt", name)), "one\n");
        assert!(
            !area.path(&format!("{}/.forklift/bundles/latest", name)).exists(),
            "{}: an unsupported bundle is not kept as the warehouse's own",
            name
        );
    }
}

/// An upgraded forklift-server still holding a latest bundle built before the upgrade answers it
/// `404`, and the clone completes through its verified walk without it.
///
/// Revert: treat a `404` for the bundle as a failed download in `clone` → the clone fails → red.
#[test]
fn a_server_holding_a_previous_version_bundle_still_franchises() {
    let area = TestArea::new("bundle-server-previous-version");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/one.txt", "one\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "walked"]));
    assert_success(&area.forklift("a", &["lift"]));

    server.rebuild_bundle(&area);
    std::fs::write(
        area.path("server-root/.forklift/bundles/latest"),
        "forklift-bundle 2026-07-13\nbuilt before the upgrade",
    )
    .unwrap();

    let franchised = area.forklift(".", &["clone", &server.url, "b"]);
    assert_success(&franchised);
    assert!(
        !stdout(&franchised).contains("Imported the remote's bundle"),
        "{}",
        stdout(&franchised)
    );
    assert_eq!(area.read_file("b/one.txt"), "one\n");
    assert!(!area.path("b/.forklift/bundles/latest").exists());
}

/// A head in front of a real server that answers the bundle itself, from `answer(n, head)` for its
/// `n`th bundle request (the head lowercased), and forwards everything else. Each bundle request's
/// head is kept.
struct BundleStub {
    url: String,
    heads: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl BundleStub {
    fn start(
        upstream: &str,
        answer: impl Fn(usize, &str) -> Vec<u8> + Send + Sync + 'static,
    ) -> BundleStub {
        let heads = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = std::sync::Arc::clone(&heads);
        let proxy = InterceptingProxy::start_seeing(upstream, move |path, head| {
            path.ends_with("/bundles/latest").then(|| {
                let head = head.to_ascii_lowercase();
                let index = {
                    let mut heads = recorded.lock().unwrap();
                    heads.push(head.clone());
                    heads.len() - 1
                };

                answer(index, &head)
            })
        });

        BundleStub { url: proxy.url, heads }
    }

    fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }
}

/// A `200` for `bundle` under `tag`, declaring its whole length but sending only its first `sent`
/// bytes before the connection closes.
fn bundle_answer(tag: &str, bundle: &[u8], sent: usize) -> Vec<u8> {
    let mut answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
        bundle.len(), tag
    ).into_bytes();
    answer.extend_from_slice(&bundle[..sent]);
    answer
}

/// The `206` that continues `bundle` from `start` under `tag`.
fn rest_of_bundle_answer(tag: &str, bundle: &[u8], start: usize) -> Vec<u8> {
    let mut answer = format!(
        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\nETag: {}\r\n\
        Connection: close\r\n\r\n",
        bundle.len() - start, start, bundle.len() - 1, bundle.len(), tag
    ).into_bytes();
    answer.extend_from_slice(&bundle[start..]);
    answer
}

/// The value of `name` in a lowercased request head.
fn request_header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|line| {
        line.strip_prefix(&format!("{}:", name)).map(|value| value.trim().to_string())
    })
}

/// The value of `key` in the clone record of `directory`.
fn franchise_record_value(area: &TestArea, directory: &str, key: &str) -> Option<String> {
    area.read_file(&format!("{}/.forklift/franchise", directory))
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{}=", key)).map(str::to_string))
}

/// A remote warehouse whose bundle is large enough to cut after several small checkpoints, and
/// that bundle's bytes.
fn warehouse_with_a_bundle(area: &TestArea) -> (Server, Vec<u8>) {
    let server = Server::start(area, None);

    prepare_warehouse(area, "a", &server.url);
    area.write_large_file("a/large.bin", 266, 96 * 1024);
    area.write_file("a/one.txt", "one\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "bundled"]));
    assert_success(&area.forklift("a", &["lift"]));
    server.rebuild_bundle(area);

    let bundle = std::fs::read(area.path("server-root/.forklift/bundles/latest")).unwrap();
    (server, bundle)
}

/// Run `clone` into `directory`, checkpointing the bundle download every 8 KiB.
fn franchise_checkpointing(area: &TestArea, url: &str, directory: &str) -> Output {
    forklift_command()
        .args(["--json", "clone", url, directory])
        .current_dir(area.path("."))
        .env("FORKLIFT_GLOBAL_CONFIG", area.path("area-global.toml"))
        .env("FORKLIFT_KEYS_DIR", area.path("shared-keys"))
        .env("FORKLIFT_BUNDLE_CHECKPOINT_BYTES", "8192")
        .output()
        .unwrap()
}

/// A bundle download cut off part-way is kept, synced and recorded, and the next attempt asks for
/// only the rest under the same tag and imports the whole.
///
/// Reverts: `fail()` writing the record without the download's last checkpoint → the record lags
/// the file → red; `prepare_resume` dropping the download → a plain request → red; a plain request
/// on resume → no `Range` → red.
#[test]
fn a_cut_off_bundle_download_is_resumed_for_the_rest_only() {
    let area = TestArea::new("bundle-resume");
    let (server, bundle) = warehouse_with_a_bundle(&area);
    let cut = bundle.len() / 2 + 17;
    let served = bundle.clone();
    let stub = BundleStub::start(&server.url, move |index, _| match index {
        0 => bundle_answer("\"t1\"", &served, cut),
        _ => rest_of_bundle_answer("\"t1\"", &served, cut),
    });

    let failed = franchise_checkpointing(&area, &stub.url, "b");
    assert!(!failed.status.success(), "{}", stdout(&failed));
    assert_eq!(franchise_record_value(&area, "b", "bundle").as_deref(), Some("partial"));
    assert_eq!(franchise_record_value(&area, "b", "bundle.etag").as_deref(), Some("\"t1\""));
    assert_eq!(franchise_record_value(&area, "b", "bundle.total"), Some(bundle.len().to_string()));
    assert_eq!(franchise_record_value(&area, "b", "bundle.length"), Some(cut.to_string()));
    assert_eq!(std::fs::read(area.path("b/.forklift/bundles/partial")).unwrap(), &bundle[..cut]);

    let resumed = franchise_checkpointing(&area, &stub.url, "b");
    assert_success(&resumed);
    assert!(json_of(&resumed)["data"].get("bundle_objects").is_some(), "{}", stdout(&resumed));
    assert_eq!(area.read_file("b/one.txt"), "one\n");
    assert!(area.path("b/.forklift/bundles/latest").is_file());
    assert!(!area.path("b/.forklift/bundles/partial").exists());

    let heads = stub.heads();
    assert_eq!(heads.len(), 2);
    assert_eq!(request_header(&heads[0], "range"), None);
    assert_eq!(request_header(&heads[1], "range"), Some(format!("bytes={}-", cut)));
    assert_eq!(request_header(&heads[1], "if-range").as_deref(), Some("\"t1\""));
}

/// A resumed download that does not reassemble the bundle — its rest from another build under the
/// same tag, or its kept start damaged — is downloaded once more in full within the same attempt,
/// and nothing of it is imported first.
///
/// Reverts: no restart → the attempt fails → red; restart only on the digest error → the damaged
/// header fails the attempt → red.
#[test]
fn a_resumed_bundle_that_does_not_reassemble_is_downloaded_again_in_full() {
    let area = TestArea::new("bundle-resume-spliced");
    let (server, bundle) = warehouse_with_a_bundle(&area);
    let cut = bundle.len() / 2;

    for (name, damage_rest) in [("spliced", true), ("zeroed", false)] {
        let served = bundle.clone();
        let mut other_build = bundle.clone();
        other_build[cut + 5] ^= 0xFF;
        let stub = BundleStub::start(&server.url, move |index, _| match index {
            0 => bundle_answer("\"t1\"", &served, cut),
            1 if damage_rest => rest_of_bundle_answer("\"t1\"", &other_build, cut),
            1 => rest_of_bundle_answer("\"t1\"", &served, cut),
            _ => bundle_answer("\"t1\"", &served, served.len()),
        });

        assert!(!franchise_checkpointing(&area, &stub.url, name).status.success());

        if !damage_rest {
            let partial = area.path(&format!("{}/.forklift/bundles/partial", name));
            let mut kept = std::fs::read(&partial).unwrap();
            kept[..64].fill(0);
            std::fs::write(&partial, kept).unwrap();
        }

        let resumed = franchise_checkpointing(&area, &stub.url, name);
        assert_success(&resumed);
        assert!(
            json_of(&resumed)["data"].get("bundle_objects").is_some(),
            "{}: {}",
            name,
            stdout(&resumed)
        );

        let heads = stub.heads();
        assert_eq!(heads.len(), 3, "{}", name);
        assert_eq!(request_header(&heads[1], "range"), Some(format!("bytes={}-", cut)), "{}", name);
        assert_eq!(
            request_header(&heads[2], "range"),
            None,
            "{}: downloaded once more in full",
            name
        );
    }
}

/// A bundle downloaded in one piece that fails its digest fails the attempt and keeps nothing: it
/// was served whole, so downloading it again would only repeat the failure.
///
/// Revert: restart on every failure → the attempt downloads it again → red.
#[test]
fn a_bundle_failing_its_digest_in_one_piece_fails_the_attempt_and_keeps_nothing() {
    let area = TestArea::new("bundle-one-piece-digest");
    let (server, mut bundle) = warehouse_with_a_bundle(&area);
    let middle = bundle.len() / 2;
    bundle[middle] ^= 0xFF;
    let stub =
        BundleStub::start(&server.url, move |_, _| bundle_answer("\"t1\"", &bundle, bundle.len()));

    let failed = franchise_checkpointing(&area, &stub.url, "b");
    assert!(!failed.status.success(), "{}", stdout(&failed));
    assert_eq!(stub.heads().len(), 1);
    assert_eq!(franchise_record_value(&area, "b", "bundle").as_deref(), Some("none"));
    assert!(!area.path("b/.forklift/bundles/partial").exists());
    assert!(!area.path("b/.forklift/bundles/latest").exists());
}

/// A complete bundle whose digest holds but whose contents do not import fails the attempt and
/// keeps nothing, whether it came in one piece, was already whole at the attempt's start, or was
/// completed by a `206`; once the head serves a good bundle, the next attempt downloads it afresh.
///
/// Revert: leave the record at partial → the next attempt resumes the bad file → red.
#[test]
fn a_digest_valid_bundle_that_fails_import_keeps_nothing() {
    let area = TestArea::new("bundle-fails-import");
    let (server, good) = warehouse_with_a_bundle(&area);

    // The same bundle with a body byte changed and its digest sealed over the change.
    let digested = good.len() - 32;
    let mut bad = good[..digested].to_vec();
    bad[digested / 2] ^= 0xFF;
    let digest = blake3::hash(&bad);
    bad.extend_from_slice(digest.as_bytes());
    let cut = bad.len() / 2;

    for (name, kept) in
        [("one-piece", None), ("kept-whole", Some(bad.len())), ("completed", Some(cut))]
    {
        let (served_bad, served_good) = (bad.clone(), good.clone());
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempt = std::sync::Arc::clone(&attempts);
        let stub = BundleStub::start(&server.url, move |_, head| {
            match (attempt.load(std::sync::atomic::Ordering::SeqCst), request_header(head, "range"))
            {
                (0, None) if kept.is_some() => bundle_answer("\"t1\"", &served_bad, cut),
                (0, None) => bundle_answer("\"t1\"", &served_bad, served_bad.len()),
                (0, Some(_)) => rest_of_bundle_answer("\"t1\"", &served_bad, cut),
                _ => bundle_answer("\"t2\"", &served_good, served_good.len()),
            }
        });

        if kept.is_some() {
            assert!(!franchise_checkpointing(&area, &stub.url, name).status.success(), "{}", name);
        }

        if kept == Some(bad.len()) {
            // Whole but not yet imported, as a crash between the last byte and the import leaves it.
            std::fs::write(area.path(&format!("{}/.forklift/bundles/partial", name)), &bad)
                .unwrap();
            let path = area.path(&format!("{}/.forklift/franchise", name));
            let bytes = std::fs::read(&path).unwrap();
            let record =
                std::str::from_utf8(forklift_core::util::record_utils::without_digest_line(&bytes))
                    .unwrap()
                    .replace(
                        &format!("bundle.length={}", cut),
                        &format!("bundle.length={}", bad.len()),
                    );
            std::fs::write(
                &path,
                forklift_core::util::record_utils::with_digest(record.into_bytes()),
            )
            .unwrap();
        }

        let failed = franchise_checkpointing(&area, &stub.url, name);
        assert!(!failed.status.success(), "{}: {}", name, stdout(&failed));
        assert_eq!(
            franchise_record_value(&area, name, "bundle").as_deref(),
            Some("none"),
            "{}",
            name
        );
        assert!(
            stdout(&failed).contains("is corrupt"),
            "{}: the import failed, not the envelope: {}",
            name,
            stdout(&failed)
        );
        assert_eq!(
            stub.heads().len(),
            if name == "completed" { 2 } else { 1 },
            "{}: a whole kept file needs no request",
            name
        );
        assert!(!area.path(&format!("{}/.forklift/bundles/partial", name)).exists(), "{}", name);

        attempts.store(1, std::sync::atomic::Ordering::SeqCst);
        let heads_before = stub.heads().len();
        let finished = franchise_checkpointing(&area, &stub.url, name);
        assert_success(&finished);
        assert!(
            json_of(&finished)["data"].get("bundle_objects").is_some(),
            "{}: {}",
            name,
            stdout(&finished)
        );
        assert_eq!(
            request_header(&stub.heads()[heads_before], "range"),
            None,
            "{}: requested afresh",
            name
        );
    }
}

/// A head that no longer has the bundle an earlier attempt kept part of drops that download, and
/// the clone completes through its verified walk.
///
/// Revert: skip the bundle phase on a `404` without clearing → the partial and its record stay → red.
#[test]
fn a_kept_bundle_download_the_head_no_longer_has_is_dropped() {
    let area = TestArea::new("bundle-resume-gone");
    let (server, bundle) = warehouse_with_a_bundle(&area);
    let cut = bundle.len() / 2;
    let stub = BundleStub::start(&server.url, move |index, _| match index {
        0 => bundle_answer("\"t1\"", &bundle, cut),
        _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    });

    assert!(!franchise_checkpointing(&area, &stub.url, "b").status.success());
    assert!(area.path("b/.forklift/bundles/partial").is_file());

    let finished = franchise_checkpointing(&area, &stub.url, "b");
    assert_success(&finished);
    assert!(json_of(&finished)["data"].get("bundle_objects").is_none(), "{}", stdout(&finished));
    assert_eq!(area.read_file("b/one.txt"), "one\n");
    assert!(!area.path("b/.forklift/bundles/partial").exists());
    assert!(!area.path("b/.forklift/bundles/latest").exists());
}

#[test]
fn a_token_protected_remote_requires_the_token() {
    let area = TestArea::new("token");
    let server = Server::start(&area, Some("sesame"));

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/secret.txt", "locked\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "guarded parcel"]));

    // Without the token the remote answers 401 to everything.
    let refused = area.forklift("a", &["lift"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("401"), "{}", stderr(&refused));

    assert_success(&area.forklift("a", &["config", "set", "remote.token", "sesame"]));
    assert_success(&area.forklift("a", &["lift"]));

    // Clone takes the token as a flag and remembers it in the configuration.
    let franchised = area.forklift(".", &["clone", &server.url, "b", "--token", "sesame"]);
    assert_success(&franchised);
    assert_eq!(area.read_file("b/secret.txt"), "locked\n");

    let token_value = area.forklift("b", &["config", "get", "remote.token"]);
    assert_success(&token_value);
    assert!(stdout(&token_value).contains("sesame"));
}

/// FORKLIFT_REMOTE_TOKEN is dialed with, ahead of a configured token and behind a --token, and is
/// never written into a configuration file or a clone's record.
/// Revert: read the token from the configuration alone in remote_token → the lift with only the
/// variable is refused 401 → red. Revert: let the variable outrank --token in clone → the clone
/// with a wrong variable and the right flag is refused → red. Revert: record the dial token in
/// clone → b's configuration holds "sesame" → red.
#[test]
fn the_environment_token_is_dialed_with_and_never_remembered() {
    let area = TestArea::new("env-token");
    let server = Server::start(&area, Some("sesame"));
    let with_token = |dir: &str, token: &str, args: &[&str]| {
        forklift_command()
            .args(args)
            .current_dir(area.path(dir))
            .env("FORKLIFT_GLOBAL_CONFIG", area.path("area-global.toml"))
            .env("FORKLIFT_KEYS_DIR", area.path("shared-keys"))
            .env("FORKLIFT_REMOTE_TOKEN", token)
            .output()
            .unwrap()
    };

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/secret.txt", "locked\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "guarded parcel"]));

    // The variable alone authenticates.
    assert_success(&with_token("a", "sesame", &["lift"]));

    // It outranks a configured token: a wrong variable is refused over a right configuration.
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "sesame"]));
    let outranked = with_token("a", "wrong", &["lower"]);
    assert!(stderr(&outranked).contains("401"), "{}", stderr(&outranked));

    // A blank variable is refused by name, not read as unset.
    let blank = with_token("a", " ", &["lower"]);
    assert!(
        stderr(&blank).contains("FORKLIFT_REMOTE_TOKEN is set but empty"),
        "{}",
        stderr(&blank)
    );

    // Clone dials with it and remembers nothing.
    assert_success(&with_token(".", "sesame", &["clone", &server.url, "b"]));
    assert_eq!(area.read_file("b/secret.txt"), "locked\n");
    let remembered = area.forklift("b", &["config", "get", "remote.token"]);
    assert!(!stdout(&remembered).contains("sesame"), "{}", stdout(&remembered));

    // A --token outranks it, and only the flag's token is remembered.
    assert_success(&with_token(".", "wrong", &["clone", &server.url, "c", "--token", "sesame"]));
    let remembered = area.forklift("c", &["config", "get", "remote.token"]);
    assert!(stdout(&remembered).contains("sesame"), "{}", stdout(&remembered));

    // With a --token the variable is not read at all, so a blank one stops nothing.
    assert_success(&with_token(".", "", &["clone", &server.url, "d", "--token", "sesame"]));
}

/// `remote move` dials the new server with `FORKLIFT_REMOTE_TOKEN` and the previous origin with the
/// token configured for it, never the variable: a move is the one command that dials two servers.
/// The new server withholds a file the cache leans on its origin for, so the move must ask the
/// previous origin, which serves it, and the move is refused naming it.
///
/// Revert: dial the previous origin with the variable → it refuses the new server's token, reads
/// as unreachable, and the move goes through.
#[test]
fn a_move_dials_the_previous_origin_with_its_own_token_never_the_variable() {
    let area = TestArea::new("env-token-move");
    let server = Server::start(&area, Some("old"));
    prepare_warehouse(&area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "old"]));
    // A draft no cache fetches, beneath two trees the cache lacks, so it leans on its origin.
    area.write_file("a/docs/notes.txt", "a draft the host takes down\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "draft"]));
    area.write_file("a/docs/notes.txt", "notes\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "notes"]));
    assert_success(&area.forklift("a", &["lift"]));
    let head = pallet_head(&area, "a", "main");
    let draft_root = history_with_roots(&area, "a", &head)[1].1.clone();
    let draft = file_of(&area, "a", &subtree_of(&area, "a", &draft_root, "docs"), "notes.txt");

    assert_success(
        &area.forklift(".", &["clone", &server.url, "cached", "--cache", "--token", "old"]),
    );

    let copy = serve_copy_with(&area, "server-root", "copy-root", Some("new"));
    let added = server_command()
        .args([
            "withhold",
            "add",
            "--root",
            area.path("copy-root").to_str().unwrap(),
            &draft,
            "--statement",
            "court order",
        ])
        .output()
        .unwrap();
    assert_success(&added);

    let moved = forklift_command()
        .args(["--json", "remote", "move", &copy.url])
        .current_dir(area.path("cached"))
        .env("FORKLIFT_GLOBAL_CONFIG", area.path("area-global.toml"))
        .env("FORKLIFT_KEYS_DIR", area.path("shared-keys"))
        .env("FORKLIFT_REMOTE_TOKEN", "new")
        .output()
        .unwrap();
    let json = json_of(&moved);
    assert_eq!(json["error"]["code"], "origin_move_incomplete", "{}", json);
    assert!(
        json["error"]["message"]
            .as_str()
            .unwrap()
            .contains(&format!("current origin \"{}\" does not withhold", server.url)),
        "the previous origin answered with its own token: {}",
        json
    );
    assert_eq!(configured_remote(&area, "cached"), server.url);
}

#[test]
fn enroll_covers_the_remote_history_in_the_trust_boundary() {
    let area = TestArea::new("enroll-boundary");
    let server = Server::start(&area, None);

    // A lifts unsigned history; B clones and lifts more, so the remote is ahead
    // of A. Without the remote check, A's enroll would set a boundary that misses the
    // remote's head — and the pallet could never be lifted again once the anchor
    // reaches the remote (trust is a one-way door, history is immutable).
    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/doc.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first"]));
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    area.write_file("b/doc.txt", "v2, unsigned, only on the remote\n");
    assert_success(&area.forklift("b", &["load", "doc.txt"]));
    assert_success(&area.forklift("b", &["stack", "-m", "second"]));
    assert_success(&area.forklift("b", &["lift"]));

    // A enrolls while behind the remote: the remote's heads join the boundary.
    assert_success(&area.forklift("a", &["office", "enroll"]));

    // A catches up, stacks signed work on top of the remote's unsigned head, and the
    // trusted remote accepts the lift: the unsigned parcel is inside the boundary.
    assert_success(&area.forklift("a", &["lower"]));
    area.write_file("a/doc.txt", "v3 signed\n");
    assert_success(&area.forklift("a", &["load", "doc.txt"]));
    assert_success(&area.forklift("a", &["stack", "-m", "signed on top"]));

    let lifted = area.forklift("a", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted the office pallet"), "{}", stdout(&lifted));
    assert!(stdout(&lifted).contains("Lifted pallet \"main\""), "{}", stdout(&lifted));
}

#[test]
fn enroll_refuses_when_the_remote_already_has_trust() {
    let area = TestArea::new("enroll-taken");
    let server = Server::start(&area, None);

    // A establishes trust and lifts it to the remote.
    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/doc.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));

    // A second warehouse pointed at the same remote must not mint its own genesis:
    // the two anchors could never be reconciled.
    prepare_warehouse(&area, "c", &server.url);

    let refused = area.forklift("c", &["office", "enroll"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("already has trust"), "{}", stderr(&refused));
}

#[test]
fn enroll_needs_the_remote_or_the_offline_flag() {
    let area = TestArea::new("enroll-offline");

    // The configured remote is unreachable: enroll must refuse (its heads cannot be
    // included in the boundary) unless --offline explicitly waives them.
    prepare_warehouse(&area, "a", "http://127.0.0.1:1");
    area.write_file("a/doc.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first"]));

    let refused = area.forklift("a", &["office", "enroll"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("--offline"), "{}", stderr(&refused));

    assert_success(&area.forklift("a", &["office", "enroll", "--offline"]));

    // A revocation's boundary asks the same remote, and says the same.
    let refused = area.forklift("a", &["office", "rotate"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("--offline"), "{}", stderr(&refused));
}

/// Whatever a handshake fails with, a boundary command keeps that failure's own words and adds the
/// same advice: enrolling waits for a remote that is not gone for good, a revocation need not.
// Revert: drop the advice in `boundary_handshake_failed` → every case is red; give a revocation
// enroll's condition → `rotate` is.
#[test]
fn a_boundary_command_advises_the_same_after_every_failed_handshake() {
    let area = TestArea::new("boundary-answers");
    let server = Server::start(&area, Some("root"));
    let answering = |status: &str, body: &str| {
        let answer = format!(
            "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status,
            body.len(),
            body
        );
        InterceptingProxy::start(&server.url, move |_| Some(answer.clone().into_bytes())).url
    };
    let other_protocol =
        r#"{"protocol":"999","default_pallet":"main","pallets":{},"trust":null,"chunking":false}"#;
    let known_code = r#"{"error":"no","code":"trust_changed","next_step":"Ask its operator."}"#;
    let unknown_code = r#"{"error":"no","code":"from_the_future","next_step":"Upgrade first."}"#;

    prepare_warehouse(&area, "enrolled", "http://127.0.0.1:1");
    area.write_file("enrolled/doc.txt", "v1\n");
    assert_success(&area.forklift("enrolled", &["load", "."]));
    assert_success(&area.forklift("enrolled", &["stack", "-m", "first"]));
    assert_success(&area.forklift("enrolled", &["office", "enroll", "--offline"]));
    prepare_warehouse(&area, "unenrolled", "http://127.0.0.1:1");

    for (url, own_words) in [
        ("http://127.0.0.1:1".to_string(), "http://127.0.0.1:1"),
        // The server's own answer to a missing token.
        (server.url.clone(), "A valid bearer token is required."),
        (answering("404 Not Found", "no such site"), "(404)"),
        (answering("502 Bad Gateway", "<html>"), "(502)"),
        (answering("200 OK", "<html>"), "is not valid JSON"),
        (
            answering("200 OK", other_protocol),
            "names a protocol version this Forklift does not recognize",
        ),
        (answering("409 Conflict", known_code), "Ask its operator."),
        (answering("409 Conflict", unknown_code), "Upgrade first."),
    ] {
        for (dir, command, advice) in [
            (
                "enrolled",
                "rotate",
                "Run this again once this failure is resolved, or pass --offline, knowing that parcels signed \
                by the revoked key that only the remote has would fall outside the boundary and fail audit.",
            ),
            (
                "unenrolled",
                "enroll",
                "Run this again once this failure is resolved, or pass --offline only if the remote is gone \
                for good: unsigned history that only the remote has would fall outside the boundary, and \
                lifting to it would be refused.",
            ),
        ] {
            assert_success(&area.forklift(dir, &["config", "set", "remote.url", &url]));
            let refused = area.forklift(dir, &["office", command]);
            let said = stderr(&refused);
            assert!(!refused.status.success(), "{} {}: {}", command, own_words, said);
            assert!(said.contains(own_words), "{} {}: {}", command, own_words, said);
            assert_eq!(said.matches(advice).count(), 1, "{} {}: {}", command, own_words, said);
            assert_eq!(said.matches("--offline").count(), 1, "{} {}: {}", command, own_words, said);
        }
    }
    assert!(!area.path("unenrolled/.forklift/trust").exists(), "nothing was enrolled");
}

#[test]
fn multi_warehouse_serving_isolates_warehouses() {
    let area = TestArea::new("multi");
    let server = Server::start_multi(&area, Some("admin"));

    // Warehouse creation is explicit and idempotent: 201, then 200.
    assert_eq!(
        http_status(&server.url, "PUT", "/warehouses/alpha", Some("admin")),
        "HTTP/1.1 201 Created"
    );
    assert_eq!(
        http_status(&server.url, "PUT", "/warehouses/alpha", Some("admin")),
        "HTTP/1.1 200 OK"
    );
    assert_eq!(
        http_status(&server.url, "PUT", "/warehouses/beta", Some("admin")),
        "HTTP/1.1 201 Created"
    );

    // Two warehouses on one server: the id travels inside remote.url.
    prepare_warehouse(&area, "a", &format!("{}/warehouses/alpha", server.url));
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "admin"]));
    area.write_file("a/alpha.txt", "alpha content\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "alpha parcel"]));
    assert_success(&area.forklift("a", &["lift"]));

    prepare_warehouse(&area, "b", &format!("{}/warehouses/beta", server.url));
    assert_success(&area.forklift("b", &["config", "set", "remote.token", "admin"]));
    area.write_file("b/beta.txt", "beta content\n");
    assert_success(&area.forklift("b", &["load", "."]));
    assert_success(&area.forklift("b", &["stack", "-m", "beta parcel"]));
    assert_success(&area.forklift("b", &["lift"]));

    // A clone of alpha gets alpha's history and nothing of beta's.
    let franchised = area.forklift(
        ".",
        &["clone", &format!("{}/warehouses/alpha", server.url), "c", "--token", "admin"],
    );
    assert_success(&franchised);
    assert_eq!(area.read_file("c/alpha.txt"), "alpha content\n");
    assert!(!area.path("c/beta.txt").exists());

    // Lifting to a warehouse that was never created is refused, with the remedy named.
    prepare_warehouse(&area, "d", &format!("{}/warehouses/gamma", server.url));
    assert_success(&area.forklift("d", &["config", "set", "remote.token", "admin"]));
    area.write_file("d/doc.txt", "content\n");
    assert_success(&area.forklift("d", &["load", "."]));
    assert_success(&area.forklift("d", &["stack", "-m", "parcel"]));

    let refused = area.forklift("d", &["lift"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("Create it first"), "{}", stderr(&refused));
}

#[test]
fn warehouse_creation_is_gated_and_validated() {
    let area = TestArea::new("create-gate");

    // An open (token-less) multi-warehouse server refuses creation outright.
    let open = Server::start_multi(&area, None);
    let (status, body) = http_send_json(&open.url, "PUT", "/warehouses/alpha", "");
    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    assert!(
        body.contains("start the server with --token-sha256, or token_sha256 in the config file"),
        "the refusal names the flag that sets the static token: {}",
        body
    );
    drop(open);

    let area = TestArea::new("create-gate2");
    let server = Server::start_multi(&area, Some("admin"));

    // The token is required, and ids are validated (no hidden folders, no traversal).
    assert_eq!(
        http_status(&server.url, "PUT", "/warehouses/alpha", None),
        "HTTP/1.1 401 Unauthorized"
    );
    assert_eq!(
        http_status(&server.url, "PUT", "/warehouses/.hidden", Some("admin")),
        "HTTP/1.1 422 Unprocessable Entity"
    );

    // A single-warehouse server has no creation surface at all.
    let area_single = TestArea::new("create-gate3");
    let single = Server::start(&area_single, Some("admin"));
    assert_eq!(
        http_status(&single.url, "PUT", "/warehouses/alpha", Some("admin")),
        "HTTP/1.1 404 Not Found"
    );
}

#[test]
fn operator_tokens_enforce_roles_and_pallet_grants() {
    let area = TestArea::new("roles");

    // Server tokens map to operator ids (opaque strings; these tests pick readable
    // ones — unset identities would mint pseudonymous UUIDs instead).
    area.write_file(
        "tokens.toml",
        &operators_file(&[("w-token", "worker@forklift"), ("r-token", "reader@forklift")]),
    );

    let server = Server::start_with_tokens(&area, Some("root"), "tokens.toml");

    // The admin (the area's default operator) establishes trust and lifts with the
    // static token.
    prepare_warehouse(&area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));

    // Admit a writer (granted "main" only) and a reader; the keys land in the area's
    // shared key directory, so the other "machines" below can sign with them.
    let worker_id = "worker@forklift";
    let reader_id = "reader@forklift";

    let worker = keygen_admit_args(&area, worker_id);
    assert_success(&area.forklift(
        "a",
        &[
            "office", "admit", &worker[0], &worker[1], &worker[2], "--role", "writer", "--pallet",
            "main",
        ],
    ));

    let reader = keygen_admit_args(&area, reader_id);
    assert_success(&area.forklift(
        "a",
        &["office", "admit", &reader[0], &reader[1], &reader[2], "--role", "reader"],
    ));

    assert_success(&area.forklift("a", &["lift"]));

    // A non-admin cannot manage the office locally either.
    let refused_admit = area.forklift("a", &["office", "role", worker_id, "admin"]);
    assert_success(&refused_admit); // the admin CAN change roles...
    assert_success(
        &area.forklift("a", &["office", "role", worker_id, "writer", "--pallet", "main"]),
    );
    assert_success(&area.forklift("a", &["lift"]));

    // The writer works from a clone, authenticated by their own token.
    let franchised = area.forklift(".", &["clone", &server.url, "b", "--token", "w-token"]);
    assert_success(&franchised);
    // The worker's identity on this "machine": the warehouse-scoped override.
    assert_success(&area.forklift("b", &["config", "set", "operator.identifier", worker_id]));

    area.write_file("b/code.txt", "v2 by worker\n");
    assert_success(&area.forklift("b", &["load", "code.txt"]));
    assert_success(&area.forklift("b", &["stack", "-m", "worker change"]));
    assert_success(&area.forklift("b", &["lift"]));

    // The worker may not admit anyone (admin move), locally refused up front.
    let refused = area.forklift("b", &["office", "admit", "x@forklift", &"a".repeat(64), "00"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("not an office admin"), "{}", stderr(&refused));

    // The writer's grant is "main" only: another pallet is refused by the remote.
    assert_success(&area.forklift("b", &["pallet", "create", "side"]));
    area.write_file("b/code.txt", "v3 on side\n");
    assert_success(&area.forklift("b", &["load", "code.txt"]));
    assert_success(&area.forklift("b", &["stack", "-m", "side change"]));

    let refused = area.forklift("b", &["lift"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("may not move pallet"), "{}", stderr(&refused));

    // Key rotation is self-service: the office lift by a non-admin passes the remote's
    // privilege check because only the signer's own keys change.
    assert_success(&area.forklift("b", &["shift", "main"]));
    assert_success(&area.forklift("b", &["office", "rotate"]));

    let lifted = area.forklift("b", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted the office pallet"), "{}", stdout(&lifted));

    // The reader can clone (read) but not lift (write).
    let franchised = area.forklift(".", &["clone", &server.url, "c", "--token", "r-token"]);
    assert_success(&franchised);
    assert_eq!(area.read_file("c/code.txt"), "v2 by worker\n");

    assert_success(&area.forklift("c", &["config", "set", "operator.identifier", reader_id]));

    area.write_file("c/code.txt", "v4 by reader\n");
    assert_success(&area.forklift("c", &["load", "code.txt"]));
    assert_success(&area.forklift("c", &["stack", "-m", "reader change"]));

    let refused = area.forklift("c", &["lift"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("reader"), "{}", stderr(&refused));

    // An unknown token is a plain 401.
    let unknown = area.forklift(".", &["clone", &server.url, "d", "--token", "wrong"]);
    assert!(!unknown.status.success());
    assert!(stderr(&unknown).contains("401"), "{}", stderr(&unknown));
}

#[test]
fn regenesis_is_gated_by_the_static_token_and_accepted_consciously() {
    let area = TestArea::new("regenesis");

    area.write_file("tokens.toml", &operators_file(&[("w-token", "worker@forklift")]));

    let server = Server::start_with_tokens(&area, Some("root"), "tokens.toml");

    // The admin sets up warehouse A, enrolls, admits a worker, and lifts.
    prepare_warehouse(&area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));

    let worker = keygen_admit_args(&area, "worker@forklift");
    assert_success(&area.forklift("a", &["office", "admit", &worker[0], &worker[1], &worker[2]]));
    assert_success(&area.forklift("a", &["lift"]));

    // The worker clones B before the reset.
    assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "w-token"]));
    assert_success(
        &area.forklift("b", &["config", "set", "operator.identifier", "worker@forklift"]),
    );

    // Total key loss on A's side: nobody can extend the chain anymore.
    forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
    assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));

    // Pushing the reset with a per-operator token is refused: its authority comes
    // from exactly the chain being replaced. Only the static token may sanction it.
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "w-token"]));
    let refused = area.forklift("a", &["lift"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("static token"), "{}", stderr(&refused));

    assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
    let lifted = area.forklift("a", &["lift"]);
    assert_success(&lifted);

    // B's next sync is refused loudly, pointing at the conscious re-accept, and the refusal
    // names both values: the remote's genesis now and the one B holds.
    let refused = area.forklift("b", &["lower"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("CHANGED"), "{}", stderr(&refused));
    assert!(stderr(&refused).contains("accept-regenesis --confirm"), "{}", stderr(&refused));

    let refused = area.forklift("b", &["--json", "lower"]);
    let details = trust_changed_details(&refused);
    assert_eq!(details["what_changed"], "regenesis");
    assert_eq!(details["subject"], server.url.as_str());
    let current = details["current"].as_str().unwrap().to_string();
    let previous = details["previous"].as_str().unwrap().to_string();
    assert_ne!(current, previous);

    // A pin is checked before the held anchor is compared, so a wrong one names itself.
    let pinned = area.forklift("b", &["--json", "lower", "--expect", &previous]);
    assert_eq!(trust_changed_details(&pinned)["what_changed"], "unexpected");

    // The description alone accepts nothing; it refuses with the same details.
    let dry = area.forklift("b", &["office", "accept-regenesis"]);
    assert!(!dry.status.success());
    assert!(stdout(&dry).contains("CHANGED"), "{}", stdout(&dry));
    let dry = area.forklift("b", &["--json", "office", "accept-regenesis"]);
    assert_eq!(trust_changed_details(&dry)["current"], current.as_str());

    // --confirm binds the acceptance to the value shown: any other value is refused, with
    // fresh details naming the current one, and nothing is accepted.
    let wrong =
        area.forklift("b", &["--json", "office", "accept-regenesis", "--confirm", &previous]);
    let details = trust_changed_details(&wrong);
    assert_eq!(details["current"], current.as_str());
    assert_eq!(details["previous"], previous.as_str());
    assert!(!area.forklift("b", &["lower"]).status.success(), "a refused confirm accepted nothing");

    // B's office is the head the new anchor adopts, so nothing is lost: a --drop-office goes unused,
    // the acceptance runs as without it, and the result says that no head was dropped.
    let office_head =
        std::fs::read_to_string(area.path("b/.forklift/meta/office")).unwrap().trim().to_string();
    let unused = area.forklift(
        "b",
        &[
            "--json",
            "office",
            "accept-regenesis",
            "--confirm",
            &current,
            "--drop-office",
            &office_head,
        ],
    );
    assert_success(&unused);
    let value = json_of(&unused);
    assert_eq!(value["data"]["accepted"], true, "{}", value);
    assert!(value["data"]["dropped_office_head"].is_null(), "{}", value);
    assert!(
        value["data"]["message"]
            .as_str()
            .unwrap()
            .contains("No office head was dropped by this run."),
        "{}",
        value
    );

    // Nothing is pending now. Re-confirming the held value is success; confirming any other is
    // refused, so a caller never reads "nothing to accept" as its value being trusted.
    let again =
        area.forklift("b", &["--json", "office", "accept-regenesis", "--confirm", &current]);
    assert_success(&again);
    assert_eq!(json_of(&again)["data"]["accepted"], false, "{}", stdout(&again));
    let stale =
        area.forklift("b", &["--json", "office", "accept-regenesis", "--confirm", &previous]);
    let details = trust_changed_details(&stale);
    assert_eq!(details["what_changed"], "unexpected");
    assert_eq!(details["current"], current.as_str());
    assert_success(&area.forklift("b", &["lower"]));

    // B's offline audit passes with the prior history attested (legacy).
    let audit = area.forklift("b", &["audit"]);
    assert!(audit.status.success(), "{}", stderr(&audit));
    assert!(stdout(&audit).contains("legacy parcel(s)"), "{}", stdout(&audit));
}

/// Plant crash debris in a warehouse — a torn taint, a parseable prefix with no `END` line — so
/// the next `heal` walks every root, the anchor's `adopts` pin included, and refuses (exit 21) if
/// any root that must be held is absent.
fn plant_torn_taint(area: &TestArea, warehouse: &str) {
    let taint_dir = area.path(warehouse).join(".forklift").join("taint");
    std::fs::create_dir_all(&taint_dir).unwrap();
    std::fs::write(taint_dir.join("taint-99999-0"), b"/forklift-taint 2\nobjects/ab/cdef\n")
        .unwrap();
}

/// Set up warehouse A on a server with static token "root", enrolled and lifted, then re-genesis
/// it and lift the reset. Returns the server; `before_reset` runs after A's first lift.
fn regenesis_on_remote(area: &TestArea, before_reset: impl FnOnce(&Server)) -> Server {
    area.write_file("tokens.toml", &operators_file(&[("w-token", "worker@forklift")]));
    let server = Server::start_with_tokens(area, Some("root"), "tokens.toml");

    prepare_warehouse(area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));

    before_reset(&server);

    forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
    assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
    assert_success(&area.forklift("a", &["lift"]));
    server
}

/// FORK-114: a clone made after a re-genesis copies the remote's anchor, whose `adopts` names
/// the remote's pre-reset office head — history the new office chain never reaches. The
/// clone must fetch it, or every `heal` on it reports that pin dangling and refuses forever.
#[test]
fn a_franchise_after_a_regenesis_holds_the_adopted_history_and_heals() {
    let area = TestArea::new("regenesis-clone-heal");
    let server = regenesis_on_remote(&area, |_| {});

    assert_success(&area.forklift(".", &["clone", &server.url, "c", "--token", "root"]));
    plant_torn_taint(&area, "c");
    let healed = area.forklift("c", &["heal"]);
    assert!(
        healed.status.success(),
        "heal must clear on a clone of a re-genesis'd remote: {:?}\n{}",
        healed.status.code(),
        stderr(&healed)
    );
}

/// A resume enforces the trust genesis its first attempt saw, as if `--expect` were given again:
/// a remote that re-genesised between the attempts is refused, never adopted, and the token the
/// first attempt was given is reused when the resume omits it.
#[test]
fn a_resume_refuses_a_remote_whose_anchor_changed_since_the_first_attempt() {
    let area = TestArea::new("clone-resume-regenesis");
    let server = regenesis_on_remote(&area, |server| {
        let failed = area
            .forklift(".", &["clone", &server.url, "half", "--token", "root", "--only", "nowhere"]);
        assert_eq!(failed.status.code(), Some(30), "{}{}", stdout(&failed), stderr(&failed));
    });

    let refused = area.forklift(".", &["--json", "clone", &server.url, "half"]);
    assert_eq!(refused.status.code(), Some(22), "{}{}", stdout(&refused), stderr(&refused));
    let value = json_of(&refused);
    assert_eq!(value["error"]["code"], "trust_changed", "{}", value);
    assert!(
        value["error"]["message"]
            .as_str()
            .unwrap()
            .contains("is bound to the genesis its first attempt saw"),
        "{}",
        value
    );
    assert!(
        value["error"]["next_step"].as_str().unwrap().contains("delete \"half\" and clone again"),
        "{}",
        value
    );
    assert!(
        area.path("half/.forklift/franchise").is_file(),
        "a refused resume keeps the directory"
    );

    // A fresh clone of the same remote adopts the new anchor (with a warning), as always.
    assert_success(&area.forklift(".", &["clone", &server.url, "fresh", "--token", "root"]));
}

/// FORK-114, the accepting side: a clone whose office fell behind before the reset accepts the
/// re-genesis. Its anchor's `adopts` names the remote's pre-reset office head, which the clone
/// never lowered; accepting must fetch it, exactly as a fresh clone does.
#[test]
fn accepting_a_regenesis_from_behind_holds_the_adopted_history_and_heals() {
    let area = TestArea::new("regenesis-accept-heal");
    let server = regenesis_on_remote(&area, |server| {
        assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "w-token"]));
        // The office moves on after B's clone, so B never holds the head the reset adopts.
        let worker = keygen_admit_args(&area, "worker@forklift");
        assert_success(
            &area.forklift("a", &["office", "admit", &worker[0], &worker[1], &worker[2]]),
        );
        assert_success(&area.forklift("a", &["lift"]));
    });
    let _ = &server;

    let refused = area.forklift("b", &["--json", "lower"]);
    let current = trust_changed_details(&refused)["current"].as_str().unwrap().to_string();
    assert_success(&area.forklift("b", &["office", "accept-regenesis", "--confirm", &current]));

    plant_torn_taint(&area, "b");
    let healed = area.forklift("b", &["heal"]);
    assert!(
        healed.status.success(),
        "heal must clear after accepting a re-genesis from behind: {:?}\n{}",
        healed.status.code(),
        stderr(&healed)
    );
}

/// Rewrite the anchor held in the server's storage to adopt `adopts`, as a dishonest server would.
fn make_server_anchor_adopt(area: &TestArea, adopts: &str) {
    let path = area.path("server-root/.forklift/trust");
    let held = std::fs::read_to_string(&path).unwrap();
    let rewritten: Vec<String> = held
        .lines()
        .map(|line| {
            if line.starts_with("adopts") {
                format!("adopts = \"{}\"", adopts)
            } else {
                line.to_string()
            }
        })
        .collect();
    assert!(
        rewritten.iter().any(|line| line.contains(adopts)),
        "the anchor adopts a head: {}",
        held
    );
    std::fs::write(&path, rewritten.join("\n") + "\n").unwrap();
}

/// Rewrite the anchor held in the server's storage to adopt no office head.
fn make_server_anchor_adopt_nothing(area: &TestArea) {
    let path = area.path("server-root/.forklift/trust");
    let held = std::fs::read_to_string(&path).unwrap();
    let rewritten: Vec<&str> = held.lines().filter(|line| !line.starts_with("adopts")).collect();
    assert!(rewritten.len() < held.lines().count(), "the anchor adopted a head: {}", held);
    std::fs::write(&path, rewritten.join("\n") + "\n").unwrap();
}

/// FORK-648: an anchor adopting no office head can never be installed, so every command against the
/// remote that declares one refuses it as malformed: none offers `--confirm`, and an acceptance asks
/// for no consent to a loss. The commands that put the remote's heads in a boundary keep the
/// refusal's code and details too, under the advice they add to any failed handshake.
// Revert: drop the `adopts` check from `TrustAnchorDto::validate` → the describing run and `lower`
// name `accept-regenesis --confirm` as the next step; keep only a refusal's
// message in `boundary_handshake_failed` → `rotate` and `enroll` report no `trust_changed`.
#[test]
fn a_regenesis_adopting_no_office_head_is_never_offered_for_acceptance() {
    let area = TestArea::new("regenesis-accept-adopts-nothing");
    let server = regenesis_on_remote(&area, |server| {
        assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "root"]));
        let worker = keygen_admit_args(&area, "worker@forklift");
        assert_success(
            &area.forklift("b", &["office", "admit", &worker[0], &worker[1], &worker[2]]),
        );
    });
    // The same re-genesis while it still adopts the old office is offered.
    let offered = area.forklift("b", &["--json", "office", "accept-regenesis"]);
    let current = trust_changed_details(&offered)["current"].as_str().unwrap().to_string();
    assert!(
        stderr(&offered).contains("--confirm") || stdout(&offered).contains("--confirm"),
        "{}{}",
        stdout(&offered),
        stderr(&offered)
    );

    make_server_anchor_adopt_nothing(&area);
    let office = std::fs::read(area.path("b/.forklift/meta/office")).unwrap();
    let trust = std::fs::read(area.path("b/.forklift/trust")).unwrap();

    for args in [
        &["--json", "office", "accept-regenesis"][..],
        &["--json", "office", "accept-regenesis", "--confirm", &current],
        &["--json", "lower"],
    ] {
        let refused = area.forklift("b", args);
        assert_eq!(trust_changed_details(&refused)["what_changed"], "malformed", "{:?}", args);
        let said = format!("{}{}", stdout(&refused), stderr(&refused));
        assert!(said.contains("adopts no office head"), "{:?}: {}", args, said);
        assert!(
            !said.contains("--confirm") && !said.contains("--drop-office"),
            "{:?}: {}",
            args,
            said
        );
    }

    prepare_warehouse(&area, "unenrolled", &server.url);
    assert_success(&area.forklift("unenrolled", &["config", "set", "remote.token", "root"]));
    for (dir, command) in [("a", "rotate"), ("unenrolled", "enroll")] {
        let refused = area.forklift(dir, &["--json", "office", command]);
        assert_eq!(trust_changed_details(&refused)["what_changed"], "malformed", "{}", command);
        let said = format!("{}{}", stdout(&refused), stderr(&refused));
        assert!(
            said.contains("Run this again once this failure is resolved"),
            "{}: {}",
            command,
            said
        );
        assert!(!said.contains("--confirm"), "{}: {}", command, said);
    }
    assert!(!area.path("unenrolled/.forklift/trust").exists(), "nothing was enrolled");

    assert_eq!(
        std::fs::read(area.path("b/.forklift/meta/office")).unwrap(),
        office,
        "the office stands"
    );
    assert_eq!(
        std::fs::read(area.path("b/.forklift/trust")).unwrap(),
        trust,
        "the held anchor stands"
    );
}

/// The head a warehouse holds for a user pallet.
fn user_head(area: &TestArea, warehouse: &str, pallet: &str) -> String {
    std::fs::read_to_string(area.path(&format!("{}/.forklift/pallets/{}", warehouse, pallet)))
        .unwrap()
        .trim()
        .to_string()
}

/// The first place a remote's anchor is taken: a clone. An anchor adopting a user head is refused
/// before the anchor is written, whatever the head's own history.
// Revert: drop the office-shape check from `fetch_adopted_history` → the clone takes the anchor.
#[test]
fn a_clone_refuses_an_anchor_adopting_anything_but_office_history() {
    let area = TestArea::new("regenesis-clone-adopts-user-head");
    let server = regenesis_on_remote(&area, |_| {});
    let main = user_head(&area, "a", "main");
    make_server_anchor_adopt(&area, &main);

    let refused = area.forklift(".", &["clone", &server.url, "c", "--token", "root"]);
    assert!(!refused.status.success(), "{}{}", stdout(&refused), stderr(&refused));
    assert!(stderr(&refused).contains("Refusing the trust anchor"), "{}", stderr(&refused));
    assert!(stderr(&refused).contains(&main), "{}", stderr(&refused));
    assert!(!area.path("c/.forklift/trust").exists(), "the anchor is not written");
}

/// The other place: accepting a re-genesis. The refused warehouse keeps the anchor it held.
// Revert: drop the office-shape check from `fetch_adopted_history` → the anchor is accepted.
#[test]
fn accepting_a_regenesis_refuses_an_anchor_adopting_anything_but_office_history() {
    let area = TestArea::new("regenesis-accept-adopts-user-head");
    let _server = regenesis_on_remote(&area, |server| {
        assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "w-token"]));
    });
    let main = user_head(&area, "a", "main");
    make_server_anchor_adopt(&area, &main);
    let held = std::fs::read(area.path("b/.forklift/trust")).unwrap();

    let current = trust_changed_details(&area.forklift("b", &["--json", "lower"]))["current"]
        .as_str()
        .unwrap()
        .to_string();
    let refused = area.forklift("b", &["office", "accept-regenesis", "--confirm", &current]);
    assert!(!refused.status.success(), "{}{}", stdout(&refused), stderr(&refused));
    assert!(stderr(&refused).contains("Refusing the trust anchor"), "{}", stderr(&refused));
    assert_eq!(
        std::fs::read(area.path("b/.forklift/trust")).unwrap(),
        held,
        "the held anchor stands"
    );
}

/// FORK-645: B moves its office before the reset and never lifts it, so the head the new anchor
/// adopts does not reach B's. Accepting refuses, naming that head and changing nothing, and so does
/// a --drop-office naming any other head. Naming it accepts and drops it.
// Revert: report no head lost in `office_head_lost` → the plain acceptance moves the office.
#[test]
fn accepting_a_regenesis_refuses_to_drop_an_unlifted_office_head_unless_it_is_named() {
    let area = TestArea::new("regenesis-accept-unlifted-office");
    let _server = regenesis_on_remote(&area, |server| {
        assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "root"]));
        let worker = keygen_admit_args(&area, "worker@forklift");
        assert_success(
            &area.forklift("b", &["office", "admit", &worker[0], &worker[1], &worker[2]]),
        );
    });
    let office = area.path("b/.forklift/meta/office");
    let unlifted = std::fs::read_to_string(&office).unwrap().trim().to_string();
    let trust = std::fs::read(area.path("b/.forklift/trust")).unwrap();
    let current = trust_changed_details(&area.forklift("b", &["--json", "lower"]))["current"]
        .as_str()
        .unwrap()
        .to_string();
    let other = "e".repeat(64);

    for named in [None, Some(other.as_str())] {
        let mut args = vec!["--json", "office", "accept-regenesis", "--confirm", current.as_str()];
        args.extend(named.iter().flat_map(|head| ["--drop-office", *head]));
        let refused = area.forklift("b", &args);
        assert_eq!(
            refused.status.code(),
            Some(39),
            "{:?}: {}{}",
            named,
            stdout(&refused),
            stderr(&refused)
        );
        let value = json_of(&refused);
        assert_eq!(value["error"]["code"], "confirmation_required", "{:?}: {}", named, value);
        assert_eq!(
            value["error"]["details"]["office_head"],
            unlifted.as_str(),
            "{:?}: {}",
            named,
            value
        );
        assert_eq!(
            value["error"]["details"]["genesis"],
            current.as_str(),
            "{:?}: {}",
            named,
            value
        );
        assert_eq!(
            value["error"]["next_step"].as_str().unwrap(),
            format!(
                "Check that the office changes at {} are not needed, then run \"forklift office accept-regenesis \
                --confirm {} --drop-office {}\" to drop them.",
                unlifted, current, unlifted
            ),
            "{:?}",
            named
        );
        assert_eq!(
            std::fs::read_to_string(&office).unwrap().trim(),
            unlifted,
            "{:?}: the office stands",
            named
        );
        assert_eq!(
            std::fs::read(area.path("b/.forklift/trust")).unwrap(),
            trust,
            "{:?}: the anchor stands",
            named
        );
    }

    // Without --confirm, --drop-office accepts nothing, even naming the right head.
    let unconfirmed =
        area.forklift("b", &["office", "accept-regenesis", "--drop-office", &unlifted]);
    assert!(!unconfirmed.status.success(), "{}", stdout(&unconfirmed));
    assert!(
        stderr(&unconfirmed).contains("--drop-office takes effect only with --confirm"),
        "{}",
        stderr(&unconfirmed)
    );
    assert_eq!(
        std::fs::read_to_string(&office).unwrap().trim(),
        unlifted,
        "unconfirmed: the office stands"
    );
    assert_eq!(
        std::fs::read(area.path("b/.forklift/trust")).unwrap(),
        trust,
        "unconfirmed: the anchor stands"
    );

    let accepted = area.forklift(
        "b",
        &[
            "--json",
            "office",
            "accept-regenesis",
            "--confirm",
            &current,
            "--drop-office",
            &unlifted,
        ],
    );
    assert_success(&accepted);
    let value = json_of(&accepted);
    assert_eq!(value["data"]["accepted"], true, "{}", value);
    assert_eq!(value["data"]["dropped_office_head"], unlifted.as_str(), "{}", value);
    assert!(
        value["data"]["message"]
            .as_str()
            .unwrap()
            .contains(&format!("Dropped office head: {}", unlifted)),
        "{}",
        value
    );
    assert_ne!(
        std::fs::read_to_string(&office).unwrap().trim(),
        unlifted,
        "the office moved to the remote's"
    );

    // A retry of the same command, its outcome unseen, is answered as already accepted: it neither
    // refuses nor claims a drop of its own.
    let retried = area.forklift(
        "b",
        &[
            "--json",
            "office",
            "accept-regenesis",
            "--confirm",
            &current,
            "--drop-office",
            &unlifted,
        ],
    );
    assert_success(&retried);
    let value = json_of(&retried);
    assert_eq!(value["data"]["accepted"], false, "{}", value);
    assert!(value["data"]["dropped_office_head"].is_null(), "{}", value);
    assert!(
        value["data"]["message"]
            .as_str()
            .unwrap()
            .contains("No office head was dropped by this run."),
        "{}",
        value
    );
    assert_success(&area.forklift("b", &["lower"]));
}

/// Clone B before a re-genesis on the remote, then leave it as an acceptance stopped between its
/// two writes leaves it: the remote's new anchor in the trust file (taken from a clone made after
/// the reset), the office and the trust file's copy as they were. Returns the remote's genesis now
/// and the anchor B held before, with the server, which stops when dropped.
fn stop_an_acceptance_between_its_writes(area: &TestArea) -> (Server, String, Vec<u8>) {
    let server = regenesis_on_remote(area, |server| {
        assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "w-token"]));
    });
    let current = trust_changed_details(&area.forklift("b", &["--json", "lower"]))["current"]
        .as_str()
        .unwrap()
        .to_string();
    let previous = std::fs::read(area.path("b/.forklift/trust")).unwrap();

    assert_success(&area.forklift(".", &["clone", &server.url, "c", "--token", "root"]));
    std::fs::write(
        area.path("b/.forklift/trust"),
        std::fs::read(area.path("c/.forklift/trust")).unwrap(),
    )
    .unwrap();
    assert_ne!(
        std::fs::read(area.path("b/.forklift/trust")).unwrap(),
        previous,
        "the trust file holds the new anchor"
    );
    assert_eq!(
        std::fs::read(area.path("b/.forklift/trust-copy")).unwrap(),
        previous,
        "the copy holds the previous anchor"
    );

    (server, current, previous)
}

/// FORK-546: an acceptance stopped before its office move holds the remote's anchor beside the
/// replaced office. Describing or accepting again is refused, never answered "nothing to accept",
/// and the next step the refusal names works from that state: heal puts the trust file back from
/// its copy, which holds the previous anchor, and the acceptance then runs.
// Revert: return `InSync` from `pending_regenesis` without verifying the office → both commands
// answer "nothing to accept" and succeed.
#[test]
fn an_acceptance_stopped_before_its_office_move_is_refused_and_heal_lets_it_run_again() {
    let area = TestArea::new("regenesis-accept-interrupted");
    let (_server, current, previous) = stop_an_acceptance_between_its_writes(&area);
    let interrupted = std::fs::read(area.path("b/.forklift/trust")).unwrap();

    for args in [
        vec!["--json", "office", "accept-regenesis"],
        vec!["--json", "office", "accept-regenesis", "--confirm", &current],
    ] {
        let refused = area.forklift("b", &args);
        assert!(!refused.status.success(), "{:?}: {}{}", args, stdout(&refused), stderr(&refused));
        assert!(
            !stdout(&refused).contains("nothing to accept"),
            "{:?}: {}",
            args,
            stdout(&refused)
        );
        let value = json_of(&refused);
        assert_eq!(value["error"]["code"], "trust_damaged", "{:?}: {}", args, value);
        assert_eq!(value["error"]["next_step"], "forklift heal", "{:?}: {}", args, value);
        assert!(value["error"]["message"].as_str().unwrap().contains(
            "An acceptance of the remote's re-genesis that stopped after writing the trust file leaves this state; accept \
            again once heal has run. The trust file can be restored from its copy."
        ), "{:?}: {}", args, value);
        assert_eq!(
            std::fs::read(area.path("b/.forklift/trust")).unwrap(),
            interrupted,
            "{:?}: the refusal writes nothing",
            args
        );
    }

    assert_success(&area.forklift("b", &["heal"]));
    assert_eq!(
        std::fs::read(area.path("b/.forklift/trust")).unwrap(),
        previous,
        "heal puts the previous anchor back from its copy"
    );

    assert_success(&area.forklift("b", &["office", "accept-regenesis", "--confirm", &current]));
    assert_success(&area.forklift("b", &["lower"]));
}

/// FORK-647: an acceptance stopped after its office move and before its copy write leaves the
/// trust file and the office new and the copy old, or missing. Accepting the same genesis again
/// answers in sync and writes the copy where heal would, and says so, so a trust file lost after it
/// is restored from a copy that verifies the office. A wrong `--confirm` writes nothing. A copy
/// that differs but also verifies the office, which heal refuses to choose over, is left as it is
/// and the answer names heal.
// Revert: write nothing in `level_trust_copy` → the "previous" and "missing" rows keep the stale
// copy. Write the copy unjudged there → the "differ" row loses its copy. Level the
// copy before the `confirmed` check → the wrong confirm writes it.
#[test]
fn accepting_again_after_a_stop_before_the_copy_write_writes_the_copy() {
    for copy_left in ["previous", "missing", "differ", "directory", "newer"] {
        let area = TestArea::new(&format!("regenesis-accept-copy-left-{}", copy_left));
        let _server = regenesis_on_remote(&area, |server| {
            assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "w-token"]));
        });
        let current = trust_changed_details(&area.forklift("b", &["--json", "lower"]))["current"]
            .as_str()
            .unwrap()
            .to_string();
        let previous = std::fs::read(area.path("b/.forklift/trust")).unwrap();
        assert_success(&area.forklift("b", &["office", "accept-regenesis", "--confirm", &current]));

        let trust = area.path("b/.forklift/trust");
        let copy = area.path("b/.forklift/trust-copy");
        let accepted = std::fs::read(&trust).unwrap();
        assert_ne!(accepted, previous, "{}: the acceptance wrote the new anchor", copy_left);
        let differing = with_later_enabling(&accepted);
        match copy_left {
            "previous" => std::fs::write(&copy, &previous).unwrap(),
            "missing" => forklift_core::util::file_utils::remove_file(&copy).unwrap(),
            "differ" => std::fs::write(&copy, &differing).unwrap(),
            "directory" => {
                forklift_core::util::file_utils::remove_file(&copy).unwrap();
                std::fs::create_dir(&copy).unwrap();
            }
            _ => std::fs::write(&copy, "version = 999\n").unwrap(),
        }
        let left = std::fs::read(&copy).ok();

        // A confirm naming another genesis is refused and writes nothing.
        let wrong =
            area.forklift("b", &["office", "accept-regenesis", "--confirm", &"0".repeat(64)]);
        assert!(!wrong.status.success(), "{}: {}{}", copy_left, stdout(&wrong), stderr(&wrong));
        assert_eq!(
            std::fs::read(&copy).ok(),
            left,
            "{}: a refused confirm leaves the copy",
            copy_left
        );
        assert_eq!(
            copy.is_dir(),
            copy_left == "directory",
            "{}: a refused confirm leaves the copy's path",
            copy_left
        );

        let again =
            area.forklift("b", &["--json", "office", "accept-regenesis", "--confirm", &current]);
        assert_success(&again);
        let value = json_of(&again);
        let message = value["data"]["message"].as_str().unwrap();
        assert_eq!(value["data"]["accepted"], false, "{}: {}", copy_left, value);
        assert!(message.contains("nothing to accept"), "{}: {}", copy_left, value);
        assert_eq!(
            std::fs::read(&trust).unwrap(),
            accepted,
            "{}: the trust file is untouched",
            copy_left
        );

        let left_for_heal = "The trust file's copy does not match the trust file in a way this command settles, and \
            it was not written; run \"forklift heal\" to see what stands.";
        // A copy that cannot be written over is left, and the answer still succeeds.
        if copy_left == "directory" || copy_left == "newer" {
            assert!(message.contains(left_for_heal), "{}: {}", copy_left, value);
            match copy_left {
                "directory" => assert!(copy.is_dir(), "directory: the copy's path is left"),
                _ => assert_eq!(
                    std::fs::read(&copy).unwrap(),
                    b"version = 999\n".to_vec(),
                    "newer: the copy is left"
                ),
            }
            continue;
        }

        if copy_left == "differ" {
            assert_eq!(
                std::fs::read(&copy).unwrap(),
                differing,
                "differ: a copy heal would not choose over is left"
            );
            assert!(message.contains(left_for_heal), "{}", value);
            let healed = area.forklift("b", &["heal"]);
            assert!(
                !healed.status.success(),
                "differ: heal refuses to choose: {}{}",
                stdout(&healed),
                stderr(&healed)
            );
            assert!(
                stderr(&healed).contains("differ, and both verify the office pallet"),
                "{}",
                stderr(&healed)
            );
            continue;
        }

        assert_eq!(
            std::fs::read(&copy).ok(),
            Some(accepted.clone()),
            "{}: the copy is brought level with the trust file",
            copy_left
        );
        assert!(message.contains(
            "The trust file's copy did not match the trust file (an acceptance that stopped before writing it leaves \
            it so) and was written from it."
        ), "{}: {}", copy_left, value);

        // The copy now stands in for a lost trust file.
        forklift_core::util::file_utils::remove_file(&trust).unwrap();
        assert_success(&area.forklift("b", &["heal"]));
        assert_eq!(
            std::fs::read(&trust).unwrap(),
            accepted,
            "{}: heal restores the accepted anchor from the copy",
            copy_left
        );
        assert_success(&area.forklift("b", &["lower"]));
    }
}

/// A server whose re-genesis stopped after its trust write and before its copy write brings the
/// copy level when it next serves the root, with no client sending the anchor again: `lift` finds
/// the anchor in place and sends none. A trust file lost after that is restored from the copy. A
/// copy heal would refuse to choose over is left, and the server's log names the root and heal.
// Revert: drop the levelling from `start_serving` → the "previous" and "missing" copies stay. Write
// the copy unjudged → the "differ" copy is lost. Log nothing for `LeftForHeal` → no line names it.
#[test]
fn a_server_served_again_levels_the_copy_its_stopped_regenesis_left() {
    for copy_left in ["previous", "missing", "differ"] {
        let area = TestArea::new(&format!("regenesis-served-copy-{}", copy_left));
        let (trust, copy) = (
            area.path("server-root/.forklift/trust"),
            area.path("server-root/.forklift/trust-copy"),
        );
        let mut previous = Vec::new();
        let mut server = regenesis_on_remote(&area, |_| previous = std::fs::read(&trust).unwrap());
        server.stop();

        let anchor = std::fs::read(&trust).unwrap();
        assert_ne!(anchor, previous, "{}: the re-genesis wrote the new anchor", copy_left);
        assert_eq!(
            std::fs::read(&copy).unwrap(),
            anchor,
            "{}: a finished install writes its copy",
            copy_left
        );
        let differing = with_later_enabling(&anchor);
        match copy_left {
            "previous" => std::fs::write(&copy, &previous).unwrap(),
            "missing" => forklift_core::util::file_utils::remove_file(&copy).unwrap(),
            _ => std::fs::write(&copy, &differing).unwrap(),
        }

        let left_for_heal =
            "the trust file's copy does not match the trust file, and it was not written";
        let logged = serve_until(&area, |logged| match copy_left {
            "differ" => logged.contains(left_for_heal),
            _ => std::fs::read(&copy).is_ok_and(|bytes| bytes == anchor),
        });
        assert_eq!(
            std::fs::read(&trust).unwrap(),
            anchor,
            "{}: the trust file is untouched",
            copy_left
        );

        if copy_left == "differ" {
            assert_eq!(std::fs::read(&copy).unwrap(), differing, "differ: the copy is left");
            let line = logged.lines().find(|line| line.contains(left_for_heal)).unwrap();
            assert!(line.contains("server-root") && line.contains("forklift heal"), "{}", line);
            continue;
        }

        assert!(
            !logged.contains("the trust file's copy"),
            "{}: a levelled copy is no warning: {}",
            copy_left,
            logged
        );
        forklift_core::util::file_utils::remove_file(&trust).unwrap();

        // A lost trust file is named as that, with its own way out, and not as a copy to check.
        let unread = "the warehouse's trust anchor could not be read";
        let logged = serve_until(&area, |logged| logged.contains(unread));
        let line = logged.lines().find(|line| line.contains(unread)).unwrap();
        assert!(line.contains("server-root") && line.contains("forklift heal"), "{}", line);
        assert!(!logged.contains("copy was not checked"), "{}", logged);

        assert_success(&area.forklift("server-root", &["heal"]));
        assert_eq!(
            std::fs::read(&trust).unwrap(),
            anchor,
            "{}: heal restores the new anchor from the copy",
            copy_left
        );
    }
}

/// Serve `server-root` until `done`, asked of the server's log so far, then stop it. Returns the
/// log; a server that is not done within 30 seconds fails the test.
fn serve_until(area: &TestArea, done: impl Fn(&str) -> bool) -> String {
    let log = area.path("server.log");
    let mut process = ServerProcess::new(
        server_command()
            .args([
                "serve",
                "--root",
                area.path("server-root").to_str().unwrap(),
                "--addr",
                "127.0.0.1:0",
                "--open",
            ])
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    let logged = || String::from_utf8_lossy(&std::fs::read(&log).unwrap()).into_owned();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);

    while !done(&logged()) {
        assert!(std::time::Instant::now() < deadline, "the server did not get there: {}", logged());
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    process.stop();
    logged()
}

/// The trust file `anchor` with another enabling time, which still verifies the office.
fn with_later_enabling(anchor: &[u8]) -> Vec<u8> {
    std::str::from_utf8(anchor)
        .unwrap()
        .lines()
        .map(|line| match line.strip_prefix("enabled_at = ") {
            Some(at) => format!("enabled_at = {}\n", at.parse::<i64>().unwrap() + 1),
            None => format!("{}\n", line),
        })
        .collect::<String>()
        .into_bytes()
}

/// The same state with the trust file's copy lost too: heal has nothing to restore the trust file
/// from, and nothing tells the state from an office damaged or tampered with, so every reader of the
/// office refuses the same way, with no heal and no story of a stopped acceptance, naming the ways
/// out that hold whichever of the anchor and the office changed, and not lower, which refuses here
/// (FORK-646). Cloning again works, and so does a backup: the trust file as it stood before lets
/// the acceptance run.
// Revert: return the caller's refusal alone for `Nothing` in `unverified_trust_refusal` → no reader
// names a backup. Or tell the stopped acceptance whatever heal would do (append
// `REGENESIS_STOPPED_PART_WAY` to every chain refusal) → the message carries it.
#[test]
fn an_office_chain_refusal_with_no_copy_names_ways_out_that_work() {
    let area = TestArea::new("regenesis-accept-interrupted-no-copy-ways-out");
    let (server, current, previous) = stop_an_acceptance_between_its_writes(&area);
    forklift_core::util::file_utils::remove_file(area.path("b/.forklift/trust-copy")).unwrap();
    let trust = area.path("b/.forklift/trust");
    let office = area.path("b/.forklift/meta/office");
    let interrupted = std::fs::read(&trust).unwrap();
    let office_head = std::fs::read(&office).unwrap();
    // Lower refuses this state: the remote's office is not this one's.
    assert!(!area.forklift("b", &["lower"]).status.success());
    area.write_file("b/signed.txt", "needs a signing key\n");
    assert_success(&area.forklift("b", &["load", "."]));

    // The acceptance, audit, and stack's signing key (read from the verified office).
    for args in [
        vec!["--json", "office", "accept-regenesis", "--confirm", &current],
        vec!["--json", "audit", "@office"],
        vec!["--json", "stack", "-m", "signed"],
    ] {
        let refused = area.forklift("b", &args);
        assert!(!refused.status.success(), "{:?}: {}{}", args, stdout(&refused), stderr(&refused));
        assert!(
            !stdout(&refused).contains("nothing to accept"),
            "{:?}: {}",
            args,
            stdout(&refused)
        );
        let value = json_of(&refused);
        assert_ne!(value["error"]["next_step"], "forklift heal", "{:?}: {}", args, value);
        let message = value["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(&format!(
                "The office chain does not reach the genesis parcel {}",
                current
            )),
            "{:?}: {}",
            args,
            value
        );
        assert!(
            !message.contains("An acceptance of the remote's re-genesis"),
            "{:?}: {}",
            args,
            value
        );
        assert!(message.contains(
            "The warehouse may have been tampered with. Nothing here tells whether the anchor or the office \
            pallet changed. Restore this warehouse from a backup if you have one, or clone it again (\"forklift \
            clone\") from a remote you trust."
        ), "{:?}: {}", args, value);
        assert!(!message.contains("forklift lower"), "{:?}: {}", args, value);
        assert_eq!(
            std::fs::read(&trust).unwrap(),
            interrupted,
            "{:?}: the refusal writes nothing",
            args
        );
        assert_eq!(
            std::fs::read(&office).unwrap(),
            office_head,
            "{:?}: nor moves the office",
            args
        );
    }

    // Heal has nothing to restore from, and says the same.
    let healed = area.forklift("b", &["heal"]);
    let said = format!("{}{}", stdout(&healed), stderr(&healed));
    assert!(said.contains("does not verify the office pallet, and its copy"), "{}", said);
    assert!(
        said.contains("Nothing here tells whether the anchor or the office pallet changed."),
        "{}",
        said
    );
    assert!(!said.contains("forklift lower"), "{}", said);
    assert_eq!(std::fs::read(&trust).unwrap(), interrupted, "heal writes nothing");

    // Cloning again works.
    assert_success(&area.forklift(".", &["clone", &server.url, "d", "--token", "root"]));
    assert_success(&area.forklift("d", &["audit", "@office"]));

    // A backup of the trust file lets the acceptance run.
    std::fs::write(&trust, &previous).unwrap();
    assert_success(&area.forklift("b", &["office", "accept-regenesis", "--confirm", &current]));
    assert_success(&area.forklift("b", &["lower"]));
}

/// Beside an anchor equal to the remote's, an office that cannot be judged is refused as itself,
/// never as an acceptance stopped part way, and never answered "nothing to accept": an unborn
/// office names `forklift lower`, since the remote holds it, and a ref naming a parcel the store
/// lacks refuses as the unreadable object it is.
// Revert: tell the stopped acceptance on every chain refusal → the "missing parcel" row carries it;
// refuse the unborn office without asking the handshake → the "unborn" row names no lower.
#[test]
fn an_office_beside_the_remote_anchor_that_cannot_be_judged_refuses_as_itself() {
    let area = TestArea::new("regenesis-accept-office-unjudged");
    let (_server, current, _) = stop_an_acceptance_between_its_writes(&area);
    let office = area.path("c/.forklift/meta/office");
    let office_copy = area.path("c/.forklift/meta-copy/office");
    let head = std::fs::read(&office).unwrap();
    let missing = format!("{}\n", "e".repeat(64));

    for row in ["unborn", "missing parcel"] {
        match row {
            "unborn" => {
                forklift_core::util::file_utils::remove_file(&office).unwrap();
                forklift_core::util::file_utils::remove_file(&office_copy).unwrap();
            }
            _ => {
                std::fs::write(&office, &missing).unwrap();
                std::fs::write(&office_copy, &missing).unwrap();
            }
        }

        let refused =
            area.forklift("c", &["--json", "office", "accept-regenesis", "--confirm", &current]);
        assert!(!refused.status.success(), "{}: {}{}", row, stdout(&refused), stderr(&refused));
        assert!(!stdout(&refused).contains("nothing to accept"), "{}: {}", row, stdout(&refused));
        let value = json_of(&refused);
        let message = value["error"]["message"].as_str().unwrap();
        assert!(
            !message.contains("An acceptance of the remote's re-genesis"),
            "{}: {}",
            row,
            value
        );
        match row {
            "unborn" => {
                assert_eq!(value["error"]["code"], "ref_damaged", "{}: {}", row, value);
                assert_eq!(value["error"]["next_step"], "forklift lower", "{}: {}", row, value);
            }
            _ => assert_eq!(value["error"]["code"], "object_unreadable", "{}: {}", row, value),
        }

        std::fs::write(&office, &head).unwrap();
        std::fs::write(&office_copy, &head).unwrap();
    }

    assert_success(&area.forklift("c", &["office", "accept-regenesis", "--confirm", &current]));
}

/// A warehouse that lost its anchor but holds an office is refused a new one, unchanged, and each
/// way out the refusal names works from that state. Only lower reads past the office: another
/// command judging the remote refuses the lost anchor rather than meeting the remote as a first
/// contact.
// Revert: let `office enroll` proceed over an office with no anchor → it writes a new anchor. Or
// pass `TrustReadMode::Adopt` from `pallet restore --remote` → it judges the remote as first contact.
#[test]
fn enroll_refuses_an_office_with_no_anchor_and_its_ways_out_work() {
    let area = TestArea::new("enroll-lost-anchor");
    let server = Server::start(&area, Some("root"));
    prepare_warehouse(&area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));

    let trust = area.path("a/.forklift/trust");
    let held = std::fs::read(&trust).unwrap();
    let office_head = |area: &TestArea| {
        let root = area.path("a");
        let _scope = forklift_core::globals::StorageRootScope::enter(&root);
        forklift_core::util::pallet_utils::get_meta_pallet_head("office").unwrap().unwrap()
    };
    let office_before = office_head(&area);
    // Without the copy enroll wrote, the born office alone witnesses the anchor; the copy's own
    // case is below.
    forklift_core::util::file_utils::remove_file(area.path("a/.forklift/trust-copy")).unwrap();

    // Way out one: restore the file from a backup.
    forklift_core::util::file_utils::remove_file(&trust).unwrap();
    let refused = area.forklift("a", &["--json", "office", "enroll"]);
    assert_eq!(refused.status.code(), Some(69), "{}{}", stdout(&refused), stderr(&refused));
    let value = json_of(&refused);
    assert_eq!(value["error"]["code"], "trust_damaged", "{}", value);
    let message = value["error"]["message"].as_str().unwrap();
    assert!(message.contains("is missing, but the office pallet is born"), "{}", message);
    assert!(message.contains("forklift lower"), "{}", message);
    assert!(!trust.exists(), "no anchor is written");
    assert_eq!(office_head(&area), office_before, "the office is not moved");

    // A reset has no anchor to replace, and must not send this state back to enroll.
    let reset = area.forklift("a", &["--json", "office", "regenesis", "--confirm"]);
    assert_eq!(
        json_of(&reset)["error"]["code"],
        "trust_damaged",
        "{}{}",
        stdout(&reset),
        stderr(&reset)
    );

    std::fs::write(&trust, &held).unwrap();
    assert_success(&area.forklift("a", &["audit", "@office"]));

    // Way out two: a remote that holds the trust. Only lower reads past the office.
    forklift_core::util::file_utils::remove_file(&trust).unwrap();
    assert!(!area.forklift("a", &["office", "enroll"]).status.success());
    let judged = area.forklift("a", &["--json", "pallet", "restore", "nothing", "--remote"]);
    assert_eq!(
        json_of(&judged)["error"]["code"],
        "trust_damaged",
        "{}{}",
        stdout(&judged),
        stderr(&judged)
    );
    assert!(!trust.exists(), "no anchor is written");
    assert_success(&area.forklift("a", &["lower"]));
    assert_eq!(std::fs::read(&trust).unwrap(), held, "lower restores the anchor");
    assert_success(&area.forklift("a", &["audit", "@office"]));
    assert_eq!(
        std::fs::read(area.path("a/.forklift/trust-copy")).unwrap(),
        held,
        "and writes its copy"
    );

    // A copy standing beside the missing file witnesses this warehouse's own anchor, so not even
    // lower writes the remote's over it; the refusal names moving the copy aside, and it stays.
    let copy = area.path("a/.forklift/trust-copy");
    forklift_core::util::file_utils::remove_file(&trust).unwrap();
    std::fs::write(&copy, "not a trust file").unwrap();
    let lowered = area.forklift("a", &["--json", "lower"]);
    let value = json_of(&lowered);
    assert_eq!(value["error"]["code"], "trust_damaged", "{}", value);
    let message = value["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("its copy stands beside it") && message.contains("move aside"),
        "{}",
        message
    );
    assert_eq!(std::fs::read(&copy).unwrap(), b"not a trust file", "the copy is unchanged");
    assert!(!trust.exists(), "no anchor is written");
    forklift_core::util::file_utils::remove_file(&copy).unwrap();

    // A trust file and copy an older version wrote are refused as that version's, not as damage,
    // and the ways out named hold from there: with both moved aside, lower takes the anchor back.
    let older = String::from_utf8(held.clone()).unwrap().replace("version = 2", "version = 1");
    assert_ne!(older.as_bytes(), held.as_slice(), "the anchor names its version");
    std::fs::write(&trust, &older).unwrap();
    std::fs::write(&copy, &older).unwrap();
    let lowered = area.forklift("a", &["--json", "lower"]);
    assert_eq!(lowered.status.code(), Some(69), "{}{}", stdout(&lowered), stderr(&lowered));
    let value = json_of(&lowered);
    assert_eq!(value["error"]["code"], "trust_damaged", "{}", value);
    let message = value["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("was written by an older version of Forklift")
            && !message.contains("is damaged"),
        "{}",
        message
    );
    assert!(
        message.contains("neither reads nor upgrades") && message.contains("move aside whichever"),
        "{}",
        message
    );
    assert_eq!(std::fs::read(&trust).unwrap(), older.as_bytes(), "the trust file is unchanged");
    forklift_core::util::file_utils::rename(&trust, area.path("trust.older")).unwrap();
    forklift_core::util::file_utils::rename(&copy, area.path("trust-copy.older")).unwrap();
    assert_success(&area.forklift("a", &["lower"]));
    assert_eq!(std::fs::read(&trust).unwrap(), held, "lower restores the anchor");
    assert_eq!(std::fs::read(&copy).unwrap(), held, "and writes its copy");
    assert_success(&area.forklift("a", &["audit", "@office"]));

    // The last resort: another folder, on its own.
    std::fs::create_dir_all(area.path("elsewhere")).unwrap();
    assert_success(&area.forklift("elsewhere", &["prepare"]));
    assert_success(&area.forklift("elsewhere", &["office", "enroll"]));
}

/// The way out for a warehouse that lost its anchor while its remote reset its trust: lower has no
/// chain to reconcile with, and a new clone holds the remote's trust.
#[test]
fn a_lost_anchor_over_a_remote_that_reset_its_trust_clones_again() {
    let area = TestArea::new("enroll-lost-anchor-regenesis");
    let server = regenesis_on_remote(&area, |server| {
        assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "root"]));
    });
    // The copy goes too: beside a copy that verifies, the way out is heal, not a new clone.
    for lost in ["trust", "trust-copy"] {
        forklift_core::util::file_utils::remove_file(area.path("b/.forklift").join(lost)).unwrap();
    }

    let refused = area.forklift("b", &["office", "enroll"]);
    assert!(stderr(&refused).contains("clone it again"), "{}", stderr(&refused));

    let lowered = area.forklift("b", &["lower"]);
    assert!(!lowered.status.success(), "{}{}", stdout(&lowered), stderr(&lowered));
    assert!(!area.path("b/.forklift/trust").exists(), "no anchor is taken");

    assert_success(&area.forklift(".", &["clone", &server.url, "c", "--token", "root"]));
    assert_success(&area.forklift("c", &["audit", "@office"]));
}

/// Write a parcel straight into the server's storage and point `pallet` at it, as a push the server
/// has no reason to refuse. Returns the parcel's hash.
fn plant_on_server(
    area: &TestArea,
    pallet: &str,
    parcel: forklift_core::model::parcel::Parcel,
) -> String {
    use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;

    let root = area.path("server-root");
    let _scope = forklift_core::globals::StorageRootScope::enter(&root);
    let mut object = LooseObjectBuilder::build_parcel(&parcel);
    object.store().unwrap();
    std::fs::write(
        forklift_core::util::pallet_utils::get_pallets_folder().join(pallet),
        format!("{}\n", object.hash),
    )
    .unwrap();
    object.hash
}

/// A sparse warehouse can hold a meta parcel only through a user head's history, its cell out of
/// scope. Adopting that parcel when the meta pallet reaches it must still fetch it in full: only meta
/// ref heads vouch that what is below them is complete.
// Revert: pass every ref head as the complete set in `fetch_meta_history` → the walk stops at the
// held parcel, and the adoption cannot read the cell.
#[test]
fn a_sparse_warehouse_adopts_in_full_a_meta_parcel_its_user_head_descends_from() {
    let area = TestArea::new("meta-bound-sparse");
    let server = Server::start(&area, Some("root"));
    prepare_warehouse(&area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
    area.write_file("a/src/code.txt", "v1\n");
    area.write_file("a/docs/readme.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["tag", "create", "v0", "main"]));
    let tags_head = || {
        let root = area.path("a");
        let _scope = forklift_core::globals::StorageRootScope::enter(&root);
        forklift_core::util::pallet_utils::get_meta_pallet_head("tags").unwrap().unwrap()
    };
    let older = tags_head();
    assert_success(&area.forklift("a", &["tag", "create", "v1", "main"]));
    let newer = tags_head();

    // Main lifts first: a lift holds back a tag whose parcel the remote does not hold.
    assert_success(&area.forklift("a", &["lift"]));

    // Stacked for real, so signed: a pallet starting at the meta head, with the bay put on it by
    // hand, since nothing would shift to a tree holding the metadata folder.
    let held = user_head(&area, "a", "main");
    let bytes = std::fs::read(area.path("a/.forklift/position")).unwrap();
    let position =
        std::str::from_utf8(forklift_core::util::record_utils::without_digest_line(&bytes))
            .unwrap();
    area.write_file("a/.forklift/pallets/descends", &format!("{}\n", newer));
    let moved = position.replacen("main", "descends", 1).replace(&held, &newer);
    std::fs::write(
        area.path("a/.forklift/position"),
        forklift_core::util::record_utils::with_digest(moved.into_bytes()),
    )
    .unwrap();
    area.write_file("a/src/code.txt", "v2\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "on a meta head"]));
    assert_success(&area.forklift("a", &["lift"]));

    // The server's main takes that history while its tags stand one parcel behind it, so a clone
    // holds the newer tags parcel only through main. Both refs are set on the server's disk, since
    // the served root refuses a move of its tags back to an ancestor.
    let descends = user_head(&area, "a", "descends");
    let move_tags = |from: &str, to: &str| {
        assert_eq!(area.read_file("server-root/.forklift/meta/tags").trim(), from);
        area.write_file("server-root/.forklift/meta/tags", &format!("{}\n", to));
    };
    move_tags(&newer, &older);
    area.write_file("server-root/.forklift/pallets/main", &format!("{}\n", descends));
    assert_success(
        &area.forklift(".", &["clone", &server.url, "sparse", "--token", "root", "--only", "src"]),
    );
    assert_eq!(user_head(&area, "sparse", "main"), descends);

    move_tags(&older, &newer);
    assert_success(&area.forklift("sparse", &["lower"]));
    assert_success(&area.forklift("sparse", &["audit", "@tags"]));
    assert!(stdout(&area.forklift("sparse", &["tag", "list"])).contains("v1"));
}

/// Stack, straight into the server's storage, a parcel on `pallet`'s head whose tree adds a
/// `.forklift` folder in the directory `at` ("" for the root), as a pre-gate push could have left it.
/// Returns the parcel's hash.
fn plant_wedged_head(area: &TestArea, pallet: &str, at: &str) -> String {
    use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
    use forklift_core::enums::dir_entry_type::DirEntryType;
    use forklift_core::model::tree_item::TreeItem;
    use forklift_core::util::object_utils;

    fn first_blob(tree: &str) -> String {
        let tree = object_utils::load_tree(tree).unwrap();
        match tree.get_files().next() {
            Some((_, item)) => item.hash.clone(),
            None => first_blob(&tree.get_subtrees().next().unwrap().1.hash),
        }
    }

    fn with_entry(tree: Option<&str>, components: &[&str], entry: TreeItem) -> String {
        let mut tree = match tree {
            Some(hash) => object_utils::load_tree(hash).unwrap(),
            None => TreeItem::new(String::new(), String::new(), DirEntryType::Tree),
        };
        match components.split_first() {
            None => tree.add_child(entry),
            Some((name, rest)) => {
                let existing = tree
                    .get_subtrees()
                    .find(|(child, _)| child == name)
                    .map(|(_, subtree)| subtree.hash.clone());
                let child = with_entry(existing.as_deref(), rest, entry);
                tree.add_child(TreeItem::new(name.to_string(), child, DirEntryType::Tree));
            }
        }
        let mut object = LooseObjectBuilder::build_tree(&tree);
        object.store().unwrap();
        object.hash
    }

    let head =
        area.read_file(&format!("server-root/.forklift/pallets/{}", pallet)).trim().to_string();
    let tree_hash = {
        let root = area.path("server-root");
        let _scope = forklift_core::globals::StorageRootScope::enter(&root);
        let root_tree = object_utils::load_parcel(&head).unwrap().tree_hash;

        let mut metadata = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
        metadata.add_child(TreeItem::new(
            "escaped.txt".to_string(),
            first_blob(&root_tree),
            DirEntryType::Normal,
        ));
        let mut metadata = LooseObjectBuilder::build_tree(&metadata);
        metadata.store().unwrap();

        let components: Vec<&str> =
            at.split('/').filter(|component| !component.is_empty()).collect();
        with_entry(
            Some(&root_tree),
            &components,
            TreeItem::new(".forklift".to_string(), metadata.hash.clone(), DirEntryType::Tree),
        )
    };

    plant_on_server(
        area,
        pallet,
        forklift_core::model::parcel::Parcel {
            tree_hash,
            parents: vec![head],
            actions: Vec::new(),
            description: Some("wedged".to_string()),
        },
    )
}

/// A warehouse "a" lifted to a fresh server, with files in "src", "src/app" and "docs".
fn lifted_with_two_directories(area: &TestArea) -> Server {
    let server = Server::start(area, None);
    prepare_warehouse(area, "a", &server.url);
    area.write_file("a/src/code.txt", "v1\n");
    area.write_file("a/src/app/main.txt", "v1\n");
    area.write_file("a/docs/readme.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["lift"]));
    server
}

/// A head holding the metadata folder at any depth is refused whole, before anything is changed for
/// it: a lower leaves the bay and the ref where they were, and a clone leaves its pallet head
/// unwritten, so the clone stays resumable rather than standing at the head half-finished. Each next
/// step names the repair, and a resume with an --only that leaves the path out finishes the clone too.
// Revert: drop `refuse_unmaterializable` before lower's marker → the planning's backstop refuses
// with no code; drop clone's check → the head is written before the materialize trips.
#[test]
fn a_lower_and_a_clone_refuse_a_wedged_head_before_changing_anything() {
    let area = TestArea::new("wedged-head-refused");
    let server = lifted_with_two_directories(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "behind"]));
    let before = user_head(&area, "behind", "main");
    let position = area.read_file("behind/.forklift/position");
    plant_wedged_head(&area, "main", "docs/deep");

    let lowered = area.forklift("behind", &["--json", "lower"]);
    assert_eq!(lowered.status.code(), Some(46), "{}{}", stdout(&lowered), stderr(&lowered));
    let value = json_of(&lowered);
    assert_eq!(value["error"]["code"], "head_not_materializable", "{}", value);
    assert_eq!(value["error"]["next_step"], "forklift lower --repair", "{}", value);
    assert!(
        value["error"]["message"].as_str().unwrap().contains("\"docs/deep/.forklift\""),
        "{}",
        value
    );
    assert_eq!(user_head(&area, "behind", "main"), before);
    assert_eq!(area.read_file("behind/.forklift/position"), position);
    assert!(!area.path("behind/docs/deep").exists());

    let cloned = area.forklift(".", &["--json", "clone", &server.url, "fresh"]);
    assert!(!cloned.status.success(), "{}{}", stdout(&cloned), stderr(&cloned));
    let value = json_of(&cloned);
    assert_eq!(value["error"]["code"], "clone_incomplete", "{}", value);
    assert_eq!(value["error"]["details"]["cause_code"], "head_not_materializable", "{}", value);
    assert_eq!(value["error"]["details"]["retry"], "change", "{}", value);
    assert!(
        value["error"]["next_step"]
            .as_str()
            .unwrap()
            .contains(&format!("\"forklift clone {} fresh --repair\"", server.url)),
        "{}",
        value
    );
    assert!(
        value["error"]["message"].as_str().unwrap().contains("\"docs/deep/.forklift\""),
        "{}",
        value
    );
    assert!(!area.path("fresh/.forklift/pallets/main").exists(), "the head is never written");
    assert!(!area.path("fresh/docs").exists());

    assert_success(&area.forklift(".", &["clone", &server.url, "fresh", "--only", "src"]));
    assert_eq!(area.read_file("fresh/src/code.txt"), "v1\n");
    assert!(!area.path("fresh/docs").exists());
}

/// A diverged bay over a wedged remote is refused as not materializable, never merged: the merge
/// would check the remote head's files out into the bay.
// Revert: drop the check before lower's diverged merge → the refusal no longer carries
// `head_not_materializable`.
#[test]
fn a_diverged_bay_over_a_wedged_remote_is_refused_as_not_materializable() {
    let area = TestArea::new("wedged-head-diverged");
    let server = lifted_with_two_directories(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    area.write_file("b/src/code.txt", "b's own\n");
    assert_success(&area.forklift("b", &["load", "."]));
    assert_success(&area.forklift("b", &["stack", "-m", "b work"]));
    let own = user_head(&area, "b", "main");
    plant_wedged_head(&area, "main", "");

    let lowered = area.forklift("b", &["--json", "lower"]);
    assert_eq!(lowered.status.code(), Some(46), "{}{}", stdout(&lowered), stderr(&lowered));
    let value = json_of(&lowered);
    assert_eq!(value["error"]["code"], "head_not_materializable", "{}", value);
    assert_eq!(value["error"]["next_step"], "forklift lower --repair", "{}", value);
    assert!(
        value["error"]["message"].as_str().unwrap().contains("holds \".forklift\""),
        "{}",
        value
    );
    assert_eq!(user_head(&area, "b", "main"), own);
    assert_eq!(area.read_file("b/src/code.txt"), "b's own\n");
    assert!(
        std::fs::read_dir(area.path("b/.forklift/pallets")).unwrap().count() == 1,
        "no pallet is made for the remote head"
    );

    // A lift's auto-merge of the remote's head is refused the same way, before it plans the merge.
    let lifted = area.forklift("b", &["--json", "lift"]);
    let value = json_of(&lifted);
    assert_eq!(value["error"]["code"], "head_not_materializable", "{}", value);
    assert_eq!(value["error"]["next_step"], "forklift lower main --repair", "{}", value);
    assert_eq!(user_head(&area, "b", "main"), own);
}

/// In a sparse warehouse only what its scope checks out is judged, the root's own entries always
/// among it: a wedged name out of scope is lowered past, even one beside the scope in a directory
/// the walk reads on its way down, while one in scope is refused.
// Revert: descend whatever the scope, or judge every entry of a directory read → an out-of-scope
// name refuses the lower; skip the root's entries when out of scope → the top-level name is lowered.
#[test]
fn a_sparse_warehouse_judges_only_what_its_scope_checks_out() {
    let area = TestArea::new("wedged-head-sparse");
    let server = lifted_with_two_directories(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/app"]));

    let mut outside = String::new();
    for at in ["docs", "src"] {
        outside = plant_wedged_head(&area, "main", at);
        assert_success(&area.forklift("sparse", &["lower"]));
        assert_eq!(user_head(&area, "sparse", "main"), outside);
    }

    for at in ["src/app", ""] {
        plant_wedged_head(&area, "main", at);
        let lowered = area.forklift("sparse", &["--json", "lower"]);
        assert_eq!(
            lowered.status.code(),
            Some(46),
            "{}: {}{}",
            at,
            stdout(&lowered),
            stderr(&lowered)
        );
        let value = json_of(&lowered);
        assert_eq!(value["error"]["code"], "head_not_materializable", "{}", value);
        let path =
            if at.is_empty() { ".forklift".to_string() } else { format!("{}/.forklift", at) };
        assert!(
            value["error"]["message"].as_str().unwrap().contains(&format!("\"{}\"", path)),
            "{}",
            value
        );
        assert_eq!(user_head(&area, "sparse", "main"), outside);
        area.write_file("server-root/.forklift/pallets/main", &format!("{}\n", outside));
    }
}

/// Run each command of a next step joined by "; then ", in `directory`, requiring each to succeed.
fn run_next_steps(area: &TestArea, directory: &str, next_step: &str) {
    for step in next_step.split("; then ") {
        let args: Vec<&str> = step
            .strip_prefix("forklift ")
            .unwrap_or_else(|| panic!("not a command: {}", step))
            .split(' ')
            .collect();
        assert_success(&area.forklift(directory, &args));
    }
}

/// Whether the parcel `ancestor` is `descendant` or in its history, read in `warehouse`'s storage.
fn descends_from(area: &TestArea, warehouse: &str, descendant: &str, ancestor: &str) -> bool {
    let root = area.path(warehouse);
    let _scope = forklift_core::globals::StorageRootScope::enter(&root);
    descendant == ancestor
        || forklift_core::util::merge_utils::is_ancestor(ancestor, descendant).unwrap()
}

/// The parents of `parcel`, read in `warehouse`'s storage.
fn parents_of(area: &TestArea, warehouse: &str, parcel: &str) -> Vec<String> {
    let root = area.path(warehouse);
    let _scope = forklift_core::globals::StorageRootScope::enter(&root);
    forklift_core::util::object_utils::load_parcel(parcel).unwrap().parents
}

/// The names of the directories in `directory` of `parcel`'s tree, read in `warehouse`'s storage.
fn directories_in(area: &TestArea, warehouse: &str, parcel: &str, directory: &str) -> Vec<String> {
    use forklift_core::util::object_utils;

    let root = area.path(warehouse);
    let _scope = forklift_core::globals::StorageRootScope::enter(&root);
    let mut tree =
        object_utils::load_tree(&object_utils::load_parcel(parcel).unwrap().tree_hash).unwrap();
    for name in directory.split('/') {
        let hash =
            tree.get_subtrees().find(|(child, _)| child.as_str() == name).unwrap().1.hash.clone();
        tree = object_utils::load_tree(&hash).unwrap();
    }
    tree.get_subtrees().map(|(name, _)| name.clone()).collect()
}

/// Lift `warehouse`, then clone the remote into `clone`: the repaired head is accepted, and every
/// client can check it out. Returns the remote's head of main.
fn lift_and_clone(area: &TestArea, server: &Server, warehouse: &str, clone: &str) -> String {
    assert_success(&area.forklift(warehouse, &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, clone]));
    assert!(!area.path(&format!("{}/docs/deep", clone)).exists());
    area.read_file("server-root/.forklift/pallets/main").trim().to_string()
}

/// A lower --repair whose bay fast-forwards stacks a parcel on the wedged head that removes the bad
/// name, drops the directory that held nothing else, and moves the pallet and the bay onto it; the
/// remote accepts its lift, and a clone checks it out. A staged file the repair leaves alone is
/// carried through it.
// Reverts: keep emptied directories in `strip` → "docs/deep" stays, an empty tree in the head; the
// repair's materialize without the carried entries → the staged file is dropped.
#[test]
fn a_lower_repair_fast_forwards_onto_a_parcel_without_the_name() {
    let area = TestArea::new("repair-fast-forward");
    let server = lifted_with_two_directories(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    let wedged = plant_wedged_head(&area, "main", "docs/deep");
    area.write_file("b/mine.txt", "mine\n");
    assert_success(&area.forklift("b", &["load", "mine.txt"]));

    let lowered = area.forklift("b", &["--json", "lower", "--repair"]);
    assert_success(&lowered);
    let status = json_of(&area.forklift("b", &["--json", "stocktake"]));
    assert_eq!(
        status["data"]["staged"],
        serde_json::json!([{"kind": "added", "path": "mine.txt"}]),
        "{}",
        status
    );
    assert_success(&area.forklift("b", &["unload", "mine.txt"]));
    forklift_core::util::file_utils::remove_file(area.path("b/mine.txt")).unwrap();
    let value = json_of(&lowered)["data"].clone();
    assert_eq!(value["outcome"], "repaired", "{}", value);
    assert_eq!(value["head"], wedged.as_str(), "{}", value);
    assert_eq!(value["repair"]["removed"], serde_json::json!(["docs/deep/.forklift"]), "{}", value);
    let repair = value["repair"]["parcel"].as_str().unwrap().to_string();
    assert_eq!(user_head(&area, "b", "main"), repair);
    assert_eq!(parents_of(&area, "b", &repair), vec![wedged.clone()]);
    assert!(area.read_file("b/.forklift/position").contains(&repair));
    assert_eq!(area.read_file("b/docs/readme.txt"), "v1\n");
    assert_eq!(directories_in(&area, "b", &wedged, "docs"), vec!["deep".to_string()]);
    assert!(
        directories_in(&area, "b", &repair, "docs").is_empty(),
        "a directory the removal emptied is dropped"
    );
    assert!(!area.path("b/docs/deep").exists());
    assert_success(&area.forklift("b", &["shift", "main"]));

    assert_eq!(lift_and_clone(&area, &server, "b", "c"), repair);
    assert_eq!(area.read_file("c/docs/readme.txt"), "v1\n");
}

/// A lower --repair on a head with nothing to repair lowers as usual, and reports no repair.
// Revert: repair whatever the head → `repair_head` finds nothing and the lower fails.
#[test]
fn a_lower_repair_of_a_clean_head_lowers_as_usual() {
    let area = TestArea::new("repair-clean-head");
    let server = lifted_with_two_directories(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    area.write_file("a/src/code.txt", "v2\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "second"]));
    assert_success(&area.forklift("a", &["lift"]));

    let lowered = area.forklift("b", &["--json", "lower", "--repair"]);
    assert_success(&lowered);
    let value = json_of(&lowered)["data"].clone();
    assert_eq!(value["outcome"], "lowered", "{}", value);
    assert!(value.get("repair").is_none(), "{}", value);
    assert_eq!(user_head(&area, "b", "main"), user_head(&area, "a", "main"));
    assert_eq!(area.read_file("b/src/code.txt"), "v2\n");
}

/// A bay behind its pallet's ref, which another bay lowered, is moved from its own base onto the
/// repair: the ref moves from where it stood, and the bay's files from where they stood.
// Revert: materialize from the ref's tree rather than the bay's base → the bay's "src/code.txt"
// keeps the old content while its base names the repair.
#[test]
fn a_lower_repair_moves_a_bay_behind_its_ref() {
    let area = TestArea::new("repair-behind-ref");
    let server = lifted_with_two_directories(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    let bay_dir = area.path("b-bay");
    assert_success(&area.forklift("b", &["bay", "add", "w", bay_dir.to_str().unwrap()]));
    assert_success(&area.forklift("b-bay", &["shift", "main"]));

    area.write_file("a/src/code.txt", "v2\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "second"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("b", &["lower"]));
    let wedged = plant_wedged_head(&area, "main", "docs/deep");

    let lowered = area.forklift("b-bay", &["--json", "lower", "--repair"]);
    assert_success(&lowered);
    let value = json_of(&lowered)["data"].clone();
    assert_eq!(value["outcome"], "repaired", "{}", value);
    let repair = value["repair"]["parcel"].as_str().unwrap().to_string();
    assert_eq!(user_head(&area, "b", "main"), repair);
    assert_eq!(parents_of(&area, "b", &repair), vec![wedged]);
    assert_eq!(area.read_file("b-bay/src/code.txt"), "v2\n");
    assert!(!area.path("b-bay/docs/deep").exists());
    assert_success(&area.forklift("b-bay", &["shift", "main"]));

    assert_eq!(lift_and_clone(&area, &server, "b-bay", "c"), repair);
    assert_eq!(area.read_file("c/src/code.txt"), "v2\n");
}

/// A pallet whose ref holds parcels the wedged head lacks keeps them: the lower merges the repair
/// into the ref, as a diverged lower merges the remote's head, and makes no pallet for it. A bay
/// another bay stacked past is refused as behind until it catches up. The merge lifts, and a clone
/// checks it out.
// Revert: move the ref onto the repair when it has diverged → the ref's own parcel is dropped.
#[test]
fn a_lower_repair_over_a_diverged_ref_merges_the_repair() {
    for stacked_past in [false, true] {
        let area =
            TestArea::new(if stacked_past { "repair-stacked-past" } else { "repair-diverged" });
        let server = lifted_with_two_directories(&area);
        assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

        // The ref's own parcel, stacked in this bay or in another bay on the same pallet.
        let stacker = if stacked_past {
            let bay_dir = area.path("b-bay");
            assert_success(&area.forklift("b", &["bay", "add", "w", bay_dir.to_str().unwrap()]));
            assert_success(&area.forklift("b-bay", &["shift", "main"]));
            "b-bay"
        } else {
            "b"
        };
        area.write_file(&format!("{}/src/code.txt", stacker), "own\n");
        assert_success(&area.forklift(stacker, &["load", "."]));
        assert_success(&area.forklift(stacker, &["stack", "-m", "own"]));
        let own = user_head(&area, "b", "main");
        let wedged = plant_wedged_head(&area, "main", "docs/deep");
        let pallets = std::fs::read_dir(area.path("b/.forklift/pallets")).unwrap().count();

        if stacked_past {
            let behind = json_of(&area.forklift("b", &["--json", "lower", "--repair"]));
            assert_eq!(behind["error"]["code"], "behind", "{}", behind);
            assert_eq!(user_head(&area, "b", "main"), own);
            run_next_steps(&area, "b", behind["error"]["next_step"].as_str().unwrap());
        }

        let lowered = area.forklift("b", &["--json", "lower", "--repair"]);
        assert_success(&lowered);
        let value = json_of(&lowered)["data"].clone();
        assert_eq!(value["outcome"], "merged", "{}", value);
        let repair = value["repair"]["parcel"].as_str().unwrap().to_string();
        assert_eq!(parents_of(&area, "b", &repair), vec![wedged.clone()]);
        let merged = value["merged"].as_str().unwrap().to_string();
        assert_eq!(user_head(&area, "b", "main"), merged);
        assert_eq!(parents_of(&area, "b", &merged), vec![own.clone(), repair.clone()]);
        assert_eq!(
            std::fs::read_dir(area.path("b/.forklift/pallets")).unwrap().count(),
            pallets,
            "no pallet is made"
        );
        assert!(!area.path("b/docs/deep").exists());

        // A rerun finds the pallet ahead of the remote and stacks nothing more.
        assert_success(&area.forklift("b", &["lower", "--repair"]));
        assert_eq!(user_head(&area, "b", "main"), merged);

        assert_success(&area.forklift("b", &["lift"]));
        assert_success(&area.forklift(".", &["clone", &server.url, "c"]));
        assert_eq!(area.read_file("c/src/code.txt"), "own\n");
        assert!(!area.path("c/docs/deep").exists());
    }
}

/// A named lower --repair moves another pallet's ref onto the repair, or, when that ref has diverged,
/// refuses, naming the shift onto it and the lower that merges the repair from there. Before the
/// repair, a shift or a consolidate of a pallet holding the name refuses with the code, naming it.
// Revert: drop the check before shift's `move_files` → the shift trips in the materialize, with
// no code; drop it before consolidate's metadata-tree check → that check refuses with no code.
#[test]
fn a_named_lower_repair_reaches_a_pallet_the_bay_is_not_on() {
    let area = TestArea::new("repair-named");
    let server = lifted_with_two_directories(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    assert_success(&area.forklift("b", &["pallet", "create", "other"]));
    let wedged = plant_wedged_head(&area, "main", "docs/deep");

    // A named lower takes the wedged head onto the ref; the backstops then refuse to check it out.
    assert_success(&area.forklift("b", &["lower", "main"]));
    assert_eq!(user_head(&area, "b", "main"), wedged);
    for command in [vec!["--json", "shift", "main"], vec!["--json", "consolidate", "main"]] {
        let refused = area.forklift("b", &command);
        assert!(
            !refused.status.success(),
            "{:?}: {}{}",
            command,
            stdout(&refused),
            stderr(&refused)
        );
        let value = json_of(&refused);
        assert_eq!(value["error"]["code"], "head_not_materializable", "{:?}: {}", command, value);
        assert_eq!(value["error"]["next_step"], "forklift lower main --repair", "{}", value);
        assert!(
            value["error"]["message"].as_str().unwrap().contains("\".forklift\" in \"docs/deep\""),
            "{}",
            value
        );
    }
    assert!(area.read_file("b/.forklift/position").contains("other"));

    let lowered = area.forklift("b", &["--json", "lower", "main", "--repair"]);
    assert_success(&lowered);
    let value = json_of(&lowered)["data"].clone();
    assert_eq!(value["outcome"], "repaired", "{}", value);
    let repair = value["repair"]["parcel"].as_str().unwrap().to_string();
    assert_eq!(user_head(&area, "b", "main"), repair);
    assert_eq!(parents_of(&area, "b", &repair), vec![wedged]);
    assert_success(&area.forklift("b", &["shift", "main"]));
    assert!(!area.path("b/docs/deep").exists());
    assert_eq!(lift_and_clone(&area, &server, "b", "c"), repair);

    // A ref that diverged from a second wedged head keeps its parcel.
    area.write_file("b/src/code.txt", "own\n");
    assert_success(&area.forklift("b", &["load", "."]));
    assert_success(&area.forklift("b", &["stack", "-m", "own"]));
    let own = user_head(&area, "b", "main");
    assert_success(&area.forklift("b", &["shift", "other"]));
    plant_wedged_head(&area, "main", "src");

    let pallets = std::fs::read_dir(area.path("b/.forklift/pallets")).unwrap().count();
    let lowered = area.forklift("b", &["--json", "lower", "main", "--repair"]);
    let value = json_of(&lowered);
    assert_eq!(value["error"]["code"], "diverged", "{}", value);
    assert_eq!(user_head(&area, "b", "main"), own);
    assert_eq!(
        std::fs::read_dir(area.path("b/.forklift/pallets")).unwrap().count(),
        pallets,
        "no pallet is made"
    );
    let next_step = value["error"]["next_step"].as_str().unwrap().to_string();
    assert_eq!(next_step, "forklift shift main; then forklift lower --repair");
    run_next_steps(&area, "b", &next_step);
    assert_success(&area.forklift("b", &["lift"]));
    let head = area.read_file("server-root/.forklift/pallets/main").trim().to_string();
    assert!(descends_from(&area, "b", &head, &own));
    assert_success(&area.forklift(".", &["clone", &server.url, "d"]));
    assert_eq!(area.read_file("d/src/code.txt"), "own\n");
}

/// A clone --repair checks out a repair of a wedged head, fresh or resuming a clone the head
/// refused, and with nothing to repair clones as usual; it reads the whole tree, so it cannot be
/// combined with --only.
// Revert: write the remote head rather than the repair in `franchise_into_prepared_target` → the
// checkout trips on the name.
#[test]
fn a_clone_repair_checks_out_a_repair_of_the_head() {
    let area = TestArea::new("repair-clone");
    let server = lifted_with_two_directories(&area);

    let cloned = area.forklift(".", &["--json", "clone", &server.url, "plain", "--repair"]);
    assert_success(&cloned);
    assert!(json_of(&cloned)["data"].get("repair").is_none(), "{}", stdout(&cloned));

    let wedged = plant_wedged_head(&area, "main", "docs/deep");
    let cloned = area.forklift(".", &["--json", "clone", &server.url, "fresh", "--repair"]);
    assert_success(&cloned);
    let value = json_of(&cloned)["data"].clone();
    assert_eq!(value["repair"]["removed"], serde_json::json!(["docs/deep/.forklift"]), "{}", value);
    let repair = value["repair"]["parcel"].as_str().unwrap().to_string();
    assert_eq!(user_head(&area, "fresh", "main"), repair);
    assert_eq!(parents_of(&area, "fresh", &repair), vec![wedged.clone()]);
    assert_eq!(area.read_file("fresh/docs/readme.txt"), "v1\n");
    assert!(!area.path("fresh/docs/deep").exists());

    let refused = area.forklift(".", &["--json", "clone", &server.url, "resumed"]);
    assert!(!refused.status.success());
    let resume = format!("forklift clone {} resumed --repair", server.url);
    assert!(
        json_of(&refused)["error"]["next_step"].as_str().unwrap().contains(&resume),
        "{}",
        stdout(&refused)
    );
    run_next_steps(&area, ".", &resume);
    assert_eq!(parents_of(&area, "resumed", &user_head(&area, "resumed", "main")), vec![wedged]);
    assert!(!area.path("resumed/docs/deep").exists());

    let combined =
        area.forklift(".", &["clone", &server.url, "scoped", "--repair", "--only", "src"]);
    assert!(!combined.status.success(), "{}{}", stdout(&combined), stderr(&combined));
    assert!(!area.path("scoped").exists());

    assert_eq!(lift_and_clone(&area, &server, "fresh", "c"), repair);
}

/// A sparse warehouse cannot build a repair, which reads the whole tree, so its lower --repair is
/// refused before anything is fetched, naming a clone --repair into a new directory; a wedged name
/// in its scope names that clone too.
// Revert: drop the sparse check at the top of lower → the repair runs over a tree it does not hold.
#[test]
fn a_sparse_lower_repair_names_a_clone_repair() {
    let area = TestArea::new("repair-sparse");
    let server = lifted_with_two_directories(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src"]));
    plant_wedged_head(&area, "main", "src");
    let clone = format!("forklift clone {} <directory> --repair", server.url);

    for args in [vec!["--json", "lower"], vec!["--json", "lower", "--repair"]] {
        let lowered = area.forklift("sparse", &args);
        assert!(!lowered.status.success(), "{:?}: {}{}", args, stdout(&lowered), stderr(&lowered));
        let value = json_of(&lowered);
        let code = if args.len() == 3 { "sparse_workspace" } else { "head_not_materializable" };
        assert_eq!(value["error"]["code"], code, "{}", value);
        assert_eq!(value["error"]["next_step"], clone.as_str(), "{}", value);
    }

    // The backstop over a pallet a named lower moved onto the head names the clone too.
    assert_success(&area.forklift("sparse", &["pallet", "create", "other"]));
    assert_success(&area.forklift("sparse", &["lower", "main"]));
    let shifted = area.forklift("sparse", &["--json", "shift", "main"]);
    let value = json_of(&shifted);
    assert_eq!(value["error"]["code"], "head_not_materializable", "{}", value);
    assert_eq!(value["error"]["next_step"], clone.as_str(), "{}", value);
}

/// FORK-114, the lifting side: a warehouse that re-genesised before it ever lifted, once or twice,
/// establishes its anchor on a fresh remote. The office lift carries only the new chain, so the
/// adopted history must be uploaded with the anchor — or the remote holds a pin it cannot serve, and
/// every clone of it fails.
#[test]
fn a_regenesis_lifted_to_a_fresh_remote_carries_its_adopted_history() {
    for resets in [1, 2] {
        let area = TestArea::new(&format!("regenesis-first-lift-{}", resets));
        let server = Server::start(&area, Some("root"));

        prepare_warehouse(&area, "a", &server.url);
        assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
        area.write_file("a/code.txt", "v1\n");
        assert_success(&area.forklift("a", &["load", "."]));
        assert_success(&area.forklift("a", &["stack", "-m", "base"]));
        assert_success(&area.forklift("a", &["office", "enroll"]));
        let mut adopted = String::new();
        for _ in 0..resets {
            adopted = area.read_file("a/.forklift/meta/office").trim().to_string();
            forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
            assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
        }
        assert_success(&area.forklift("a", &["lift"]));
        let anchor = served_trust(&area).0.unwrap();
        assert!(
            anchor.contains(&format!("adopts = \"{}\"", adopted)),
            "{} resets: {}",
            resets,
            anchor
        );

        assert_success(&area.forklift(".", &["clone", &server.url, "c", "--token", "root"]));
        plant_torn_taint(&area, "c");
        let healed = area.forklift("c", &["heal"]);
        assert!(
            healed.status.success(),
            "heal must clear on a clone of a remote first lifted after {} re-geneses: {:?}\n{}",
            resets,
            healed.status.code(),
            stderr(&healed)
        );
    }
}

/// What a re-genesis starts from: [`enrolled_over_a_remote`], then the keys lost. The caller makes
/// the re-genesis.
fn regenesis_over_a_remote(area: &TestArea, remote: &str) -> Server {
    let server = enrolled_over_a_remote(area, remote);
    forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
    server
}

/// Warehouse `a` enrolled, on a server with the static token "root" and "admin-token", which maps
/// to the operator who enrolls. The remote is left as `remote` says: "empty", "anchor alone" (a
/// first lift stopped before the office), "behind" (the office moved on here) or "in sync".
fn enrolled_over_a_remote(area: &TestArea, remote: &str) -> Server {
    area.write_file("tokens.toml", &operators_file(&[("admin-token", "tester@forklift")]));
    let server = Server::start_with_tokens(area, Some("root"), "tokens.toml");

    prepare_warehouse(area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));

    match remote {
        "empty" => {}
        "anchor alone" => {
            let (status, response) = put_local_anchor(area, &server);
            assert!(status.contains("201"), "{} {}", status, response);
        }
        "behind" => {
            assert_success(&area.forklift("a", &["lift"]));
            assert_success(&area.forklift("a", &["office", "rotate", "--offline"]));
        }
        "in sync" => assert_success(&area.forklift("a", &["lift"])),
        other => unreachable!("{}", other),
    }

    server
}

/// Send warehouse `a`'s trust anchor, and nothing else, with the static token.
fn put_local_anchor(area: &TestArea, server: &Server) -> (String, String) {
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("a"));
    let anchor = forklift_core::util::office_utils::read_trust_anchor().unwrap().unwrap();
    let body = serde_json::to_string(&forklift_core::model::remote::TrustAnchorDto::from(&anchor))
        .unwrap();
    http_send_json_as(&server.url, "PUT", "/v1/trust", &body, Some("root"))
}

/// What the server holds of trust: its anchor and its office head, `None` where it holds none.
fn served_trust(area: &TestArea) -> (Option<String>, Option<String>) {
    let held =
        |name: &str| std::fs::read_to_string(area.path("server-root/.forklift").join(name)).ok();
    (held("trust"), held("meta/office").map(|head| head.trim().to_string()))
}

/// A remote whose office is behind the head a re-genesis adopts (unborn, where a first lift stopped
/// after its anchor) is brought to that head and then takes the reset. A token that may not reset
/// trust is refused before the office moves, though it may move the office by itself. The empty
/// remote is here for the count alone.
// Revert: drop the lift of `adopts` from `send_reset` → refused, 422.
// Revert: lift it without setting `remote_office_head` → refused, 409.
// Revert: lift it before the anchor is offered → the operator token's refused lift moves the office.
#[test]
fn a_regenesis_lifts_to_a_remote_whose_office_is_behind_the_head_it_adopts() {
    for remote in ["anchor alone", "behind", "empty"] {
        let area = TestArea::new(&format!("regenesis-behind-{}", remote.replace(' ', "-")));
        let server = regenesis_over_a_remote(&area, remote);
        let old_office = area.read_file("a/.forklift/meta/office").trim().to_string();
        assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
        let new_office = area.read_file("a/.forklift/meta/office").trim().to_string();

        if remote == "anchor alone" {
            let (status, response) = put_local_anchor(&area, &server);
            assert!(status.contains("422"), "{} {}", status, response);
            assert!(
                response.contains("has no office pallet yet") && response.contains("forklift lift"),
                "{}",
                response
            );
        }

        if remote != "empty" {
            let before = served_trust(&area);
            assert_success(&area.forklift("a", &["config", "set", "remote.token", "admin-token"]));
            let refused = area.forklift("a", &["lift"]);
            assert!(
                stderr(&refused).contains("must be sanctioned by the server"),
                "{}: {}{}",
                remote,
                stdout(&refused),
                stderr(&refused)
            );
            assert_eq!(
                served_trust(&area),
                before,
                "{}: a refused reset leaves the remote as it was",
                remote
            );
            assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
        }

        let lifted = json_of(&area.forklift("a", &["--json", "lift"]));
        assert_eq!(lifted["ok"], true, "{}: {}", remote, lifted);
        assert_eq!(
            lifted["data"]["office_new_parcels"], 2,
            "{}: an old office parcel and the new one: {}",
            remote, lifted
        );

        let (anchor, office) = served_trust(&area);
        assert_eq!(office.as_deref(), Some(new_office.as_str()), "{}", remote);
        assert!(anchor.unwrap().contains(&format!("adopts = \"{}\"", old_office)), "{}", remote);

        let again = json_of(&area.forklift("a", &["--json", "lift"]));
        assert_eq!(again["ok"], true, "{}: {}", remote, again);
        assert!(again["data"]["office_new_parcels"].is_null(), "{}: {}", remote, again);

        assert_success(&area.forklift(".", &["clone", &server.url, "c", "--token", "root"]));
        assert_success(&area.forklift("c", &["audit"]));
    }
}

/// A remote that lost some of the office history a reset adopts, or holds it damaged, refuses the
/// anchor, whether the object is a parcel, a tree or a record, and keeps the one it holds. `lift`,
/// the step the refusal names, brings the history back and then lands the reset, so a new clone can
/// fetch all of it. The same holds where the remote's office has to move to the adopted head first.
// Revert: drop the re-genesis's history check from `put_trust` → the anchor lands, 201.
// Revert: drop the upload from `send_reset` → the lift is refused.
// Revert: `judge` asks for presence alone → the lift offers a damaged object nowhere, refused.
#[test]
fn a_regenesis_over_lost_office_history_is_refused_until_a_lift_restores_it() {
    for (lost, behind, is_damaged) in [
        ("parcel", false, false),
        ("tree", false, false),
        ("record", false, false),
        ("record", true, false),
        ("parcel", false, true),
        ("tree", false, true),
        ("record", false, true),
        ("record", true, true),
    ] {
        let row = format!(
            "{} {} {}",
            lost,
            if behind { "behind" } else { "in sync" },
            if is_damaged { "damaged" } else { "gone" }
        );
        let area = TestArea::new(&format!("regenesis-lost-{}", row.replace(' ', "-")));
        let server = enrolled_over_a_remote(&area, "behind");
        let first_office = served_trust(&area).1.unwrap();
        assert_success(&area.forklift("a", &["lift"]));
        if behind {
            assert_success(&area.forklift("a", &["office", "rotate", "--offline"]));
        }
        forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
        assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));

        let gone = match lost {
            "parcel" => first_office.clone(),
            _ => {
                let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("a"));
                let mut hash = forklift_core::util::object_utils::load_parcel(&first_office)
                    .unwrap()
                    .tree_hash;
                if lost == "record" {
                    hash = loop {
                        let tree = forklift_core::util::object_utils::load_tree(&hash).unwrap();
                        if let Some((_, record)) = tree.get_files().next() {
                            break record.hash.clone();
                        }
                        hash = tree.get_subtrees().next().unwrap().1.hash.clone();
                    };
                }
                hash
            }
        };
        if is_damaged {
            let path = object_store_path(&area, "server-root", &gone);
            std::fs::write(path, b"not what was stored").unwrap();
        } else {
            lose_object_in(&area, "server-root", &gone);
        }
        let before = served_trust(&area);

        if !behind {
            let (status, response) = put_local_anchor(&area, &server);
            assert!(status.contains("422"), "{}: {} {}", row, status, response);
            assert!(
                response.contains("does not hold that history completely"),
                "{}: {}",
                row,
                response
            );
        }
        assert_eq!(served_trust(&area), before, "{}: the refused reset changes nothing", row);

        assert_success(&area.forklift("a", &["lift"]));
        let new_office = area.read_file("a/.forklift/meta/office").trim().to_string();
        assert_eq!(served_trust(&area).1, Some(new_office), "{}", row);

        assert_success(&area.forklift(".", &["clone", &server.url, "c", "--token", "root"]));
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("c"));
        assert!(
            forklift_core::util::file_utils::retrieve_object_by_hash(&gone).is_ok(),
            "{}: the clone holds what was lost",
            row
        );
    }
}

/// Where this warehouse lacks some of the history it would restore to the remote, the lift says that
/// and what the remote refused, and the remote keeps its anchor and office.
// Revert: report the upload's failure alone from `send_reset` → red.
#[test]
fn a_lift_that_cannot_restore_lost_office_history_also_says_what_the_remote_refused() {
    let area = TestArea::new("regenesis-lost-on-both");
    let _server = enrolled_over_a_remote(&area, "behind");
    let first_office = served_trust(&area).1.unwrap();
    assert_success(&area.forklift("a", &["lift"]));
    forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
    assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));

    lose_object_in(&area, "server-root", &first_office);
    lose_object_in(&area, "a", &first_office);
    let before = served_trust(&area);

    let lift = area.forklift("a", &["lift"]);
    assert!(!lift.status.success());
    let said = String::from_utf8_lossy(&lift.stderr);
    assert!(
        said.contains("The remote had refused the trust reset")
            && said.contains("does not hold that history completely"),
        "{}",
        said
    );
    assert_eq!(served_trust(&area), before);
}

/// Stand warehouse `dir`'s bay on `pallet` with its files at parcel `base` ("" for none), by hand: no
/// command stands a bay on a pallet with no head once the warehouse has one, or behind its pallet.
fn stand_bay_at(area: &TestArea, dir: &str, pallet: &str, base: &str) {
    let record = format!("{}/.forklift/position", dir);
    let position = area.read_file(&record);
    let header = position.lines().next().unwrap();
    std::fs::write(
        area.path(&record),
        forklift_core::util::record_utils::with_digest(
            format!("{}\n{}\n{}\n", header, pallet, base).into_bytes(),
        ),
    )
    .unwrap();
}

/// A lift from a pallet with nothing stacked still sends the anchor and lifts the office, and its
/// error says so rather than reading as a lift that put nothing on the remote. A reset the remote took
/// is named as one, beside the office (unborn); a lift that goes through says so too (stacked). Once
/// the remote holds all of it, the error says there is nothing to lift.
// Revert: drop `with_landed` from the unborn pallet's exit → the reset and office go unsaid.
// Revert: mark the reset's anchor `AnchorSent::First` → named as a first anchor.
// Revert: drop the anchor line from `render_meta` → the stacked lift never says the anchor was replaced.
#[test]
fn a_lift_from_an_unborn_pallet_says_the_reset_and_office_it_lifted() {
    for pallet in ["unborn", "stacked"] {
        let area = TestArea::new(&format!("unborn-lift-reset-{}", pallet));
        let _server = regenesis_over_a_remote(&area, "in sync");
        let old_office = area.read_file("a/.forklift/meta/office").trim().to_string();
        assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
        let new_office = area.read_file("a/.forklift/meta/office").trim().to_string();

        if pallet == "stacked" {
            let lifted = area.forklift("a", &["lift"]);
            assert_success(&lifted);
            assert!(stdout(&lifted).starts_with(
                "Replaced the remote's trust anchor with this warehouse's re-genesis.\nLifted the office pallet: 1 new parcel(s).\n"
            ), "{}", stdout(&lifted));
            continue;
        }

        stand_bay_at(&area, "a", "fresh", "");
        let refused = area.forklift("a", &["--json", "lift"]);
        assert_eq!(refused.status.code(), Some(1), "{}", stdout(&refused));
        let message = json_of(&refused)["error"]["message"].as_str().unwrap().to_string();
        assert_eq!(
            message,
            "Pallet \"fresh\" has nothing stacked yet, so it was not lifted. This lift still replaced the remote's \
            trust anchor with this warehouse's re-genesis and lifted the office pallet (1 new parcel(s))."
        );

        let (anchor, office) = served_trust(&area);
        assert_eq!(office.as_deref(), Some(new_office.as_str()));
        assert!(anchor.unwrap().contains(&format!("adopts = \"{}\"", old_office)));

        let again = area.forklift("a", &["lift"]);
        assert_eq!(again.status.code(), Some(1), "{}", stdout(&again));
        assert!(
            stderr(&again)
                .contains("Pallet \"fresh\" has nothing stacked yet; there is nothing to lift."),
            "{}",
            stderr(&again)
        );
        assert!(!stderr(&again).contains("This lift still"), "{}", stderr(&again));
    }
}

/// A first anchor sent from a pallet with nothing stacked is named as one, beside the office.
// Revert: mark the first anchor `AnchorSent::Reset` → named as a reset.
#[test]
fn a_lift_from_an_unborn_pallet_says_the_first_anchor_it_sent() {
    let area = TestArea::new("unborn-lift-first");
    let server = enrolled_over_a_remote(&area, "empty");
    stand_bay_at(&area, "a", "fresh", "");

    let refused = area.forklift("a", &["lift"]);
    assert_eq!(refused.status.code(), Some(1), "{}", stdout(&refused));
    assert!(stderr(&refused).contains(
        "Pallet \"fresh\" has nothing stacked yet, so it was not lifted. This lift still sent the remote this \
        warehouse's trust anchor and lifted the office pallet (1 new parcel(s))."
    ), "{}", stderr(&refused));
    assert_eq!(
        served_trust(&area).1.as_deref(),
        Some(area.read_file("a/.forklift/meta/office").trim())
    );
    drop(server);
}

/// A lift refused on its working pallet names the office it lifted first under --json, where no
/// human line carries it: when the remote diverged with a conflict, and when the auto-merge refuses
/// because this bay is behind its pallet.
// Revert: drop `with_landed` from the working pallet's refused lift → the office goes unsaid.
// Revert: drop `with_landed` from the refused auto-merge → the office goes unsaid.
#[test]
fn a_refused_lift_names_the_office_it_lifted_first() {
    let area = TestArea::new("refused-lift-office");
    let server = enrolled_over_a_remote(&area, "in sync");
    let base = pallet_head(&area, "a", "main");
    assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "root"]));
    stack_file(&area, "b", "code.txt", "b\n");
    assert_success(&area.forklift("b", &["lift"]));

    // Each admission moves the office here without revoking the key both warehouses sign with.
    let admit = |operator: &str| {
        let args = keygen_admit_args(&area, operator);
        assert_success(&area.forklift("a", &["office", "admit", &args[0], &args[1], &args[2]]));
    };
    admit("first@forklift");
    stack_file(&area, "a", "code.txt", "a\n");
    let diverged = area.forklift("a", &["--json", "lift"]);
    assert_eq!(diverged.status.code(), Some(5), "{}", stdout(&diverged));
    let message = json_of(&diverged)["error"]["message"].as_str().unwrap().to_string();
    assert!(
        message.ends_with(" This lift still lifted the office pallet (1 new parcel(s))."),
        "{}",
        message
    );

    admit("second@forklift");
    stand_bay_at(&area, "a", "main", &base);

    let behind = area.forklift("a", &["--json", "lift"]);
    assert_eq!(behind.status.code(), Some(26), "{}", stdout(&behind));
    let message = json_of(&behind)["error"]["message"].as_str().unwrap().to_string();
    assert!(
        message.ends_with(" This lift still lifted the office pallet (1 new parcel(s))."),
        "{}",
        message
    );
}

/// A lift that auto-merges goes round again, and the second attempt finds the office and the meta
/// pallets the first lifted already on the remote. The report still names them: in the --json
/// success report, and in a later attempt's error. A meta pallet that fails in both attempts is
/// named once, as the last attempt's failure.
// Revert: start each attempt with an empty `Landed` → the office and @tags go unsaid.
// Revert: keep the earlier attempts' meta failures → @tags is named twice.
#[test]
fn an_auto_merged_lift_names_what_its_first_attempt_lifted() {
    for ending in ["lifted", "refused", "meta failed"] {
        let area = TestArea::new(&format!("auto-merged-landed-{}", ending));
        let server = enrolled_over_a_remote(&area, "in sync");
        let base = pallet_head(&area, "a", "main");
        assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "root"]));
        stack_file(&area, "b", "from_b.txt", "b\n");
        assert_success(&area.forklift("b", &["lift"]));

        let args = keygen_admit_args(&area, "first@forklift");
        assert_success(&area.forklift("a", &["office", "admit", &args[0], &args[1], &args[2]]));
        assert_success(&area.forklift("a", &["tag", "create", "v1.0", &base]));
        stack_file(&area, "a", "from_a.txt", "a\n");
        // Only an auto-merge moves the local head in a lift: each ending below checks that one
        // happened, so the first attempt's lines are a first attempt's.
        let stacked = pallet_head(&area, "a", "main");

        if ending == "lifted" {
            let lifted = area.forklift("a", &["--json", "lift"]);
            assert_success(&lifted);
            let data = &json_of(&lifted)["data"];
            assert_eq!(data["auto_merged"], 1, "{}", data);
            assert_eq!(data["office_new_parcels"], 1, "{}", data);
            assert_eq!(data["meta_pallets"], serde_json::json!(["@tags"]), "{}", data);
            continue;
        }

        if ending == "meta failed" {
            let proxy = InterceptingProxy::start_seeing(&server.url, |path, head| {
                (head.starts_with("POST") && path == "/v1/pallets/%40tags")
                    .then(|| b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec())
            });
            assert_success(&area.forklift("a", &["config", "set", "remote.url", &proxy.url]));
            let failed = area.forklift("a", &["--json", "lift"]);
            assert!(!failed.status.success(), "{}", stdout(&failed));
            let message = json_of(&failed)["error"]["message"].as_str().unwrap().to_string();
            assert!(message.starts_with("Could not sync 1 meta pallet(s). @tags: "), "{}", message);
            assert_eq!(message.matches("@tags: ").count(), 1, "{}", message);
            assert!(message.contains(" This lift still lifted the office pallet (1 new parcel(s)) and lifted pallet \"main\" to "), "{}", message);
            assert_ne!(pallet_head(&area, "a", "main"), stacked);
            continue;
        }

        // The second attempt's lift of the merge parcel is refused: the remote moved again.
        let moved = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let once = std::sync::Arc::clone(&moved);
        let proxy = InterceptingProxy::start_seeing(&server.url, move |path, head| {
            (head.starts_with("POST")
                && path == "/v1/pallets/main"
                && !once.swap(true, std::sync::atomic::Ordering::SeqCst))
            .then(|| {
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec()
            })
        });
        assert_success(&area.forklift("a", &["config", "set", "remote.url", &proxy.url]));
        let refused = area.forklift("a", &["lift"]);
        assert!(!refused.status.success(), "{}", stdout(&refused));
        assert!(
            stdout(&refused)
                .contains("Lifted the office pallet: 1 new parcel(s).\nLifted the @tags pallet.\n"),
            "{}",
            stdout(&refused)
        );
        assert!(moved.load(std::sync::atomic::Ordering::SeqCst));
        assert_ne!(pallet_head(&area, "a", "main"), stacked);
    }
}

/// The office lift that follows an anchor can fail. The anchor stays on the remote, and the error
/// says so: a first anchor, and a reset whose adopted office history moved the remote's office
/// before the anchor's own upload failed.
// Revert: drop `anchor: sent` from the office lift's failure in `push_local_trust` → the anchor goes unsaid.
// Revert: drop `office: office_moved` from the reset's upload failure → the moved office goes unsaid.
#[test]
fn a_lift_whose_office_fails_after_the_anchor_says_the_anchor_landed() {
    let area = TestArea::new("office-fails-after-anchor");
    let server = enrolled_over_a_remote(&area, "empty");
    let proxy = InterceptingProxy::start_seeing(&server.url, |path, head| {
        (head.starts_with("POST") && path.starts_with("/v1/pallets/") && path.contains("office"))
            .then(|| {
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec()
            })
    });
    assert_success(&area.forklift("a", &["config", "set", "remote.url", &proxy.url]));

    let refused = area.forklift("a", &["--json", "lift"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    let message = json_of(&refused)["error"]["message"].as_str().unwrap().to_string();
    assert!(
        message.ends_with(" This lift still sent the remote this warehouse's trust anchor."),
        "{}",
        message
    );
    assert!(served_trust(&area).0.is_some(), "the anchor landed");
    drop(server);

    // A reset over a remote whose office is behind lifts the adopted history first, then offers the
    // anchor again; that second upload fails here.
    let area = TestArea::new("reset-upload-fails-after-office");
    let server = regenesis_over_a_remote(&area, "behind");
    assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
    let offers = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&offers);
    let proxy = InterceptingProxy::start_seeing(&server.url, move |path, head| {
        (head.starts_with("PUT")
            && path == "/v1/trust"
            && counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1)
            .then(|| {
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec()
            })
    });
    assert_success(&area.forklift("a", &["config", "set", "remote.url", &proxy.url]));

    let refused = area.forklift("a", &["--json", "lift"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    let message = json_of(&refused)["error"]["message"].as_str().unwrap().to_string();
    assert!(
        message.ends_with(" This lift still lifted the office pallet (1 new parcel(s))."),
        "{}",
        message
    );
    assert_eq!(offers.load(std::sync::atomic::Ordering::SeqCst), 2);
}

/// A re-genesis that stopped after its trust file and before its office holds an anchor that does
/// not verify the office beside it. No remote is given that pair: the lift is refused with the
/// remote as it was. Heal, the step it names, undoes the half, and the re-genesis made again lifts.
// Revert: drop the office check from `push_local_trust` → each remote takes the anchor.
#[test]
fn a_regenesis_stopped_before_its_office_is_never_lifted() {
    for remote in ["anchor alone", "in sync", "empty"] {
        let area = TestArea::new(&format!("regenesis-half-{}", remote.replace(' ', "-")));
        let _server = regenesis_over_a_remote(&area, remote);

        // The trust file is written first, then the office, then each one's copy.
        let unmoved = ["meta/office", "meta-copy/office", "trust-copy"]
            .map(|name| area.path("a/.forklift").join(name))
            .map(|path| (std::fs::read(&path).unwrap(), path));
        assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
        for (bytes, path) in &unmoved {
            std::fs::write(path, bytes).unwrap();
        }

        let before = served_trust(&area);
        let refused = json_of(&area.forklift("a", &["--json", "lift"]));
        assert_eq!(refused["error"]["code"], "trust_damaged", "{}: {}", remote, refused);
        assert_eq!(refused["error"]["next_step"], "forklift heal", "{}: {}", remote, refused);
        assert_eq!(served_trust(&area), before, "{}: the remote is as it was", remote);

        assert_success(&area.forklift("a", &["heal"]));
        assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
        assert_success(&area.forklift("a", &["lift"]));
        let local =
            |name: &str| area.read_file(&format!("a/.forklift/{}", name)).trim().to_string();
        assert!(local("trust").contains("prior_genesis"), "{}", local("trust"));
        assert_eq!(
            served_trust(&area).0.map(|anchor| anchor.trim().to_string()),
            Some(local("trust")),
            "{}: the remote holds the reset",
            remote
        );
        assert_eq!(served_trust(&area).1, Some(local("meta/office")), "{}", remote);
    }
}

/// A remote still at an anchor that several resets replaced here takes the last of them as the direct
/// reset of its own: naming its genesis, adopting its office head, and naming nothing of the resets it
/// never had. So a clone at that anchor accepts it by the ordinary command. This warehouse's own trust
/// file stays as it was. A gc before the lift keeps the office history the remote may still need, and a
/// lift stopped between the anchor and the office goes on when run again. Before the lift, `lower` and
/// `office accept-regenesis` say the remote is behind, naming the lift and no next step, and after it
/// `lower` succeeds.
// Revert: look up the direct predecessor alone in `as_reset_of` → refused, trust_changed.
// Revert: take the last entry of `replaced` there → the rows of three resets are refused.
// Revert: take the first entry of `replaced` there → the "after a reset" row is refused.
// Revert: keep `self.boundary` as it is there → the served boundary names a skipped office.
// Revert: decide `adopted_reset` from the local anchor → the stopped row is refused as diverged.
// Revert: drop `replaced` from `collect_trust_pin_roots` → gc collects the head "behind" needs.
// Revert: drop the `as_reset_of` branch in `trust_utils::anchor_changed` → lower names another warehouse.
// Revert: set `behind` to false in `office accept_regenesis` → the description says CHANGED.
#[test]
fn a_lift_passes_over_the_resets_a_remote_never_had() {
    for (remote, resets, stopped) in [
        ("in sync", 2, false),
        ("behind", 2, false),
        ("anchor alone", 2, false),
        ("in sync", 3, false),
        ("behind", 3, false),
        ("in sync", 2, true),
        ("in sync", 1, false),
        // The remote took the first reset of three, so the entry that fits is not the oldest.
        ("after a reset", 2, false),
    ] {
        let row = format!("{}, {} resets, stopped {}", remote, resets, stopped);
        let area = TestArea::new(&format!(
            "resets-passed-{}-{}-{}",
            remote.replace(' ', "-"),
            resets,
            stopped
        ));
        let server = regenesis_over_a_remote(
            &area,
            if remote == "after a reset" { "in sync" } else { remote },
        );
        if remote == "after a reset" {
            assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
            assert_success(&area.forklift("a", &["lift"]));
            forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
        }
        let office = || area.read_file("a/.forklift/meta/office").trim().to_string();
        let anchor_of = |root: &str| {
            let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(root));
            forklift_core::util::office_utils::read_trust_anchor().unwrap().unwrap()
        };
        let clonable = remote != "anchor alone";
        if clonable {
            assert_success(&area.forklift(".", &["clone", &server.url, "old", "--token", "root"]));
        }

        let first = (anchor_of("a").genesis, office());
        let mut skipped = Vec::new();
        assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
        for reset in 1..resets {
            skipped.push((anchor_of("a").genesis, office()));
            // A parcel that only a skipped reset's key signs.
            area.write_file("a/code.txt", &format!("after reset {}\n", reset));
            assert_success(&area.forklift("a", &["load", "."]));
            assert_success(&area.forklift("a", &["stack", "-m", "between resets"]));
            forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
            assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
        }
        let last = anchor_of("a");

        {
            let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("a"));
            forklift_core::util::gc_utils::collect_garbage(0).unwrap();
            assert!(
                forklift_core::util::file_utils::does_object_exist(&first.1).unwrap(),
                "{}: gc keeps the first office head",
                row
            );
        }

        if stopped {
            let mut sent = forklift_core::model::remote::TrustAnchorDto::from(&last);
            sent.prior_genesis = Some(first.0.clone());
            sent.adopts = Some(first.1.clone());
            sent.boundary.retain(|head| *head != skipped[0].1);
            sent.boundary.push(first.1.clone());
            sent.boundary
                .push(area.read_file("server-root/.forklift/pallets/main").trim().to_string());
            let (status, response) = http_send_json_as(
                &server.url,
                "PUT",
                "/v1/trust",
                &serde_json::to_string(&sent).unwrap(),
                Some("root"),
            );
            assert!(status.contains("201"), "{}: {} {}", row, status, response);
        }

        // Before the lift, the commands that compare anchors say the remote is behind the reset here and
        // what sends one, never another warehouse, and offer no next step.
        if clonable && !stopped {
            for command in [
                &["lower"][..],
                &["office", "accept-regenesis"],
                &["office", "accept-regenesis", "--confirm", &first.0],
            ] {
                let refused = json_of(&area.forklift("a", &[&["--json"][..], command].concat()));
                assert_eq!(
                    refused["error"]["code"], "trust_changed",
                    "{}, {:?}: {}",
                    row, command, refused
                );
                assert_eq!(
                    refused["error"]["details"]["what_changed"], "unrelated",
                    "{}, {:?}: {}",
                    row, command, refused
                );
                assert_eq!(
                    refused["error"]["details"]["current"],
                    first.0.as_str(),
                    "{}, {:?}: {}",
                    row,
                    command,
                    refused
                );
                assert!(
                    refused["error"].get("next_step").is_none(),
                    "{}, {:?}: {}",
                    row,
                    command,
                    refused
                );
                let message = refused["error"]["message"].as_str().unwrap();
                assert!(
                    message.contains("BEHIND") && !message.contains("another warehouse"),
                    "{}, {:?}: {}",
                    row,
                    command,
                    message
                );
                assert!(
                    message.contains("\"forklift lift\" is what sends a reset"),
                    "{}, {:?}: {}",
                    row,
                    command,
                    message
                );
            }
            // The description's header, on stdout; the refusal's message, which says the same, is on stderr.
            let described = area.forklift("a", &["office", "accept-regenesis"]);
            let header =
                String::from_utf8_lossy(&described.stdout).lines().next().unwrap_or("").to_string();
            assert_eq!(
                header, "The remote's trust anchor is BEHIND this warehouse's:",
                "{}: {:?}",
                row, described
            );
        }

        let trust = area.read_file("a/.forklift/trust");
        let lifted = json_of(&area.forklift("a", &["--json", "lift"]));
        assert_eq!(lifted["ok"], true, "{}: {}", row, lifted);
        assert_eq!(area.read_file("a/.forklift/trust"), trust, "{}: the local anchor stays", row);
        // A lift with the static token, as here, sends the reset, and lower then goes ahead.
        if clonable {
            assert_success(&area.forklift("a", &["lower"]));
        }

        let served = anchor_of("server-root");
        assert_eq!(served.genesis, last.genesis, "{}", row);
        assert_eq!(served.prior_genesis.as_ref(), Some(&first.0), "{}", row);
        assert_eq!(served.adopts.as_ref(), Some(&first.1), "{}", row);
        assert!(served.boundary.contains(&first.1), "{}: {:?}", row, served.boundary);
        let served_text = served_trust(&area).0.unwrap();
        for (genesis, head) in &skipped {
            assert!(
                !served_text.contains(genesis) && !served_text.contains(head),
                "{}: {}",
                row,
                served_text
            );
        }
        assert_eq!(served_trust(&area).1, Some(office()), "{}", row);

        let again = json_of(&area.forklift("a", &["--json", "lift"]));
        assert_eq!(again["ok"], true, "{}: {}", row, again);
        assert!(again["data"]["office_new_parcels"].is_null(), "{}: {}", row, again);

        assert_success(&area.forklift(".", &["clone", &server.url, "fresh", "--token", "root"]));
        assert_success(&area.forklift("fresh", &["audit"]));
        if clonable {
            assert_success(
                &area.forklift("old", &["office", "accept-regenesis", "--confirm", &last.genesis]),
            );
            assert_success(&area.forklift("old", &["lower"]));
            assert_success(&area.forklift("old", &["audit"]));
        }
    }
}

/// A lift of a reset that stopped between its anchor and its office, followed by more resets here,
/// leaves a remote holding that reset with its office still where the reset adopts it. The next lift
/// finishes that reset's office move, to the office head the next reset here adopted (later than the
/// reset's first office where the office moved on under it), then sends the last reset as the direct
/// reset of the one the remote holds, so the remote ends at this warehouse's anchor and office, and a
/// fresh clone audits.
// Revert: drop `unfinished_reset` from `behind` in `push_local_trust` → refused, 422.
// Revert: pass `false` for it to the first office lift there → refused, the office lift diverged.
#[test]
fn a_lift_finishes_the_office_move_of_a_reset_it_stopped_before() {
    for (later, moved_on) in [(1, false), (2, false), (1, true), (2, true)] {
        let row = format!("{} later, moved on {}", later, moved_on);
        let area = TestArea::new(&format!("stopped-reset-then-{}-{}", later, moved_on));
        let server = regenesis_over_a_remote(&area, "in sync");
        let office = || area.read_file("a/.forklift/meta/office").trim().to_string();
        let anchor_of = |root: &str| {
            let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(root));
            forklift_core::util::office_utils::read_trust_anchor().unwrap().unwrap()
        };

        // The first reset's lift sends its anchor and stops before the office.
        let first_office = office();
        assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
        let (status, response) = put_local_anchor(&area, &server);
        assert!(status.contains("201"), "{}: {} {}", row, status, response);
        assert_eq!(
            served_trust(&area).1,
            Some(first_office.clone()),
            "{}: the office stays where the reset adopts it",
            row
        );
        let reset_office = office();
        if moved_on {
            assert_success(&area.forklift("a", &["office", "rotate", "--offline"]));
            assert_ne!(office(), reset_office, "{}: the office moved on under the reset", row);
        }
        let stopped = (anchor_of("a").genesis, office());

        for _ in 0..later {
            forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
            assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
        }
        let last = anchor_of("a");

        let lifted = json_of(&area.forklift("a", &["--json", "lift"]));
        assert_eq!(lifted["ok"], true, "{}: {}", row, lifted);

        let served = anchor_of("server-root");
        assert_eq!(served.genesis, last.genesis, "{}", row);
        assert_eq!(served.prior_genesis.as_ref(), Some(&stopped.0), "{}", row);
        assert_eq!(served.adopts.as_ref(), Some(&stopped.1), "{}", row);
        assert_eq!(served_trust(&area).1, Some(office()), "{}", row);

        let again = json_of(&area.forklift("a", &["--json", "lift"]));
        assert_eq!(again["ok"], true, "{}: {}", row, again);
        assert_success(&area.forklift(".", &["clone", &server.url, "fresh", "--token", "root"]));
        assert_success(&area.forklift("fresh", &["audit"]));
    }
}

/// A warehouse that accepts another warehouse's reset keeps its record of the anchors before the one
/// it held, the entries its held anchor listed included. So after resetting A to B and B to B2 here,
/// lifting B2 to one remote and accepting that remote's reset of B2 to C, it lists A and B, and still
/// lifts to a remote at A, which takes C as the direct reset of A; a clone at A accepts it by the
/// ordinary command. A gc after the acceptance keeps A's office head.
// Revert: install the remote's anchor as it arrived in `accept_regenesis` → the list is empty, and with
// that assertion silenced, gc collects the first office head; with that silenced too, the lift is
// refused as trust_changed.
// Revert: carry only the held anchor's own prior there → the list lacks A.
#[test]
fn an_accepted_reset_keeps_the_record_of_the_anchors_before_it() {
    let area = TestArea::new("accepted-reset-keeps-replaced");
    let server = regenesis_over_a_remote(&area, "in sync");
    let second = Server::start_at(&area, "second-root", Some("root"));
    assert_success(&area.forklift(".", &["clone", &server.url, "old", "--token", "root"]));
    let anchor_of = |root: &str| {
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(root));
        forklift_core::util::office_utils::read_trust_anchor().unwrap().unwrap()
    };
    let first =
        (anchor_of("a").genesis, area.read_file("a/.forklift/meta/office").trim().to_string());

    assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
    let middle =
        (anchor_of("a").genesis, area.read_file("a/.forklift/meta/office").trim().to_string());
    forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
    assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
    assert_success(&area.forklift("a", &["config", "set", "remote.url", &second.url]));
    assert_success(&area.forklift("a", &["lift"]));

    // Another admin, whose key is lost too, resets the second remote.
    assert_success(&area.forklift(".", &["clone", &second.url, "x", "--token", "root"]));
    forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
    assert_success(&area.forklift("x", &["office", "regenesis", "--confirm"]));
    assert_success(&area.forklift("x", &["lift"]));
    let last = anchor_of("x");

    assert_success(
        &area.forklift("a", &["office", "accept-regenesis", "--confirm", &last.genesis]),
    );
    let accepted = anchor_of("a");
    assert_eq!(accepted.genesis, last.genesis);
    let listed: Vec<(String, String)> = accepted
        .replaced
        .iter()
        .map(|replaced| (replaced.genesis.clone(), replaced.adopted.clone()))
        .collect();
    assert_eq!(listed, [first.clone(), middle], "the accepted anchor lists A, then B");
    {
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("a"));
        forklift_core::util::gc_utils::collect_garbage(0).unwrap();
        assert!(
            forklift_core::util::file_utils::does_object_exist(&first.1).unwrap(),
            "gc keeps the first office head"
        );
    }

    assert_success(&area.forklift("a", &["config", "set", "remote.url", &server.url]));
    let lifted = json_of(&area.forklift("a", &["--json", "lift"]));
    assert_eq!(lifted["ok"], true, "{}", lifted);
    let served = anchor_of("server-root");
    assert_eq!(served.genesis, last.genesis);
    assert_eq!(served.prior_genesis.as_ref(), Some(&first.0));
    assert_eq!(served.adopts.as_ref(), Some(&first.1));

    assert_success(
        &area.forklift("old", &["office", "accept-regenesis", "--confirm", &last.genesis]),
    );
    assert_success(&area.forklift("old", &["lower"]));
    assert_success(&area.forklift("old", &["audit"]));
}

/// The list of replaced anchors is taken at its word only where it fits: a remote whose genesis it does
/// not name is refused as another warehouse's, and an office head in it that is no hash is refused
/// before anything is sent.
// Revert: take any entry in `as_reset_of`, whatever its genesis → "another genesis" is not trust_changed.
// Revert: validate the local anchor in `sendable` → the remote, not this warehouse, refuses "no hash".
#[test]
fn a_replaced_anchor_that_does_not_fit_the_remote_is_refused_here() {
    for spoiled in ["another genesis", "no hash"] {
        let area = TestArea::new(&format!("replaced-{}", spoiled.replace(' ', "-")));
        let _server = regenesis_over_a_remote(&area, "behind");
        let office = area.read_file("a/.forklift/meta/office").trim().to_string();
        let genesis = {
            let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("a"));
            forklift_core::util::office_utils::read_trust_anchor().unwrap().unwrap().genesis
        };
        assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
        forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
        assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));

        let pair =
            |genesis: &str, office: &str| format!("replaced = [[\"{}\", \"{}\"]]", genesis, office);
        let wrong = match spoiled {
            "another genesis" => pair(&"f".repeat(64), &office),
            _ => pair(&genesis, "not-a-hash"),
        };
        for file in ["a/.forklift/trust", "a/.forklift/trust-copy"] {
            let trust = area.read_file(file);
            assert!(trust.contains(&pair(&genesis, &office)), "{}", trust);
            area.write_file(file, &trust.replace(&pair(&genesis, &office), &wrong));
        }

        let before = served_trust(&area);
        let refused = json_of(&area.forklift("a", &["--json", "lift"]));
        assert_eq!(refused["ok"], false, "{}: {}", spoiled, refused);
        if spoiled == "another genesis" {
            assert_eq!(refused["error"]["code"], "trust_changed", "{}", refused);
        } else {
            let message = refused["error"]["message"].as_str().unwrap();
            assert!(
                message.contains("This warehouse's own trust file cannot be sent to the remote."),
                "{}",
                message
            );
        }
        assert_eq!(served_trust(&area), before, "{}", spoiled);
    }
}

/// Another lift may bring the remote's office to the adopted head between this one's handshake and
/// its offer. The anchor is then taken at once, and the new office replaces the adopted head, not
/// the one the handshake showed.
// Revert: leave `remote_office_head` as the handshake had it → the office is refused as diverged.
#[test]
fn a_regenesis_lift_goes_on_when_another_lift_caught_the_office_up_first() {
    let area = TestArea::new("regenesis-caught-up");
    let server = regenesis_over_a_remote(&area, "behind");
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let client =
        forklift_core::util::remote_utils::RemoteClient::new(&server.url, Some("root".to_string()))
            .unwrap();
    let stale = runtime.block_on(client.fetch_info()).unwrap();
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));

    {
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("a"));
        runtime
            .block_on(forklift_core::util::remote_utils::push_local_trust(&client, &stale))
            .map(|_| ())
            .expect("the lift goes on");
    }

    assert_eq!(
        served_trust(&area).1.as_deref(),
        Some(area.read_file("a/.forklift/meta/office").trim())
    );
}

/// A trust file whose boundary holds something that is no hash still verifies the office, but no
/// remote takes it, and the refusal has the status of the mismatch a lift answers by moving the
/// office. The lift refuses it itself, with the remote as it was.
// Revert: drop the anchor's `validate()` from `sendable` in `push_local_trust` → the remote's office moves.
#[test]
fn a_malformed_regenesis_anchor_moves_nothing_on_the_remote() {
    let area = TestArea::new("regenesis-malformed");
    let _server = regenesis_over_a_remote(&area, "behind");
    assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
    let trust = area.read_file("a/.forklift/trust");
    let spoiled = trust.replacen("boundary = [", "boundary = [\"not-a-hash\", ", 1);
    assert_ne!(spoiled, trust);
    std::fs::write(area.path("a/.forklift/trust"), spoiled).unwrap();

    let before = served_trust(&area);
    let refused = area.forklift("a", &["lift"]);
    let said = stderr(&refused);
    assert!(
        said.contains("This warehouse's own trust file cannot be sent to the remote."),
        "{}",
        said
    );
    assert!(said.contains("its boundary[0] is not an object hash"), "{}", said);
    assert_eq!(served_trust(&area), before);
}

/// How the warehouse at `dir` stands to each pallet its remote holds, meta pallets included, by
/// `pallet list --remote --all`. Every pallet of the remote is compared.
fn relations_to_the_remote(
    area: &TestArea,
    dir: &str,
) -> std::collections::BTreeMap<String, String> {
    let listed = area.forklift(dir, &["--json", "pallet", "list", "--remote", "--all"]);
    assert_success(&listed);
    let data = &json_of(&listed)["data"];
    assert!(data["unnamed"].as_array().is_none_or(|unnamed| unnamed.is_empty()), "{}", data);

    ["pallets", "meta"]
        .iter()
        .flat_map(|kind| data[kind].as_array().unwrap())
        .map(|entry| {
            (
                entry["name"].as_str().unwrap().to_string(),
                entry["relation"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// A reset that does not vouch for what a clone lifted meanwhile, a user pallet or a meta one, is
/// refused by the lift itself as `reset_unvouched_head`, naming the pallet and the head, with the
/// remote as it was: a remote may not look. The way out its next step gives, a reset made in a new
/// clone with the remote's other pallets lowered there, works, and this warehouse's own reset then
/// differs from the remote's.
// Revert: send the reset over a head not reached → the server's 409 answers, not the lift.
// Revert: leave the meta pallets out of it → the server's 409 answers the "@kv" row.
// Revert: name the remote's pallet without a code → the code assertion fails.
// Revert: leave `lower` out of the way out → the new clone is not level with the remote on the "side" row.
#[test]
fn a_regenesis_that_leaves_a_remote_pallet_outside_trust_is_never_offered() {
    for remote in ["behind", "in sync"] {
        for pallet in ["main", "side", "@kv"] {
            let row = format!("{}, {}", remote, pallet);
            let area = TestArea::new(
                &format!("regenesis-outside-{}-{}", remote, pallet).replace([' ', '@'], "-"),
            );
            let server = enrolled_over_a_remote(&area, remote);

            assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "root"]));
            if pallet == "@kv" {
                assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "green"]));
            } else {
                if pallet == "side" {
                    assert_success(&area.forklift("b", &["pallet", "create", "side"]));
                }
                area.write_file("b/code.txt", "v2\n");
                assert_success(&area.forklift("b", &["load", "."]));
                assert_success(&area.forklift("b", &["stack", "-m", "second"]));
            }
            assert_success(&area.forklift("b", &["lift"]));
            let relation = if pallet == "main" { "differs" } else { "absent" };
            assert_eq!(relations_to_the_remote(&area, "a")[pallet], relation, "{}", row);

            forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
            assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
            let before = served_trust(&area);
            let refused = area.forklift("a", &["lift"]);
            let said = stderr(&refused);

            assert!(!refused.status.success(), "{}", row);
            assert!(
                said.contains(&format!("The remote's pallet \"{}\" is at", pallet)),
                "{}: {}",
                row,
                said
            );
            let head = match pallet {
                "@kv" => area.read_file("b/.forklift/meta/kv").trim().to_string(),
                pallet => pallet_head(&area, "b", pallet),
            };
            let refused = area.forklift("a", &["--json", "lift"]);
            assert_eq!(refused.status.code(), Some(73), "{}: {}", row, stdout(&refused));
            let error = json_of(&refused)["error"].clone();
            assert_eq!(error["code"], "reset_unvouched_head", "{}: {}", row, error);
            assert_eq!(
                error["details"],
                serde_json::json!({ "pallet": pallet, "head": head, "missing_parcel": null }),
                "{}",
                row
            );
            assert_eq!(error["next_step"], reset_in_a_new_clone_step(&server.url), "{}", row);
            assert_eq!(served_trust(&area), before, "{}", row);

            assert_success(&area.forklift(".", &["clone", &server.url, "c", "--token", "root"]));
            if pallet == "side" {
                assert_success(&area.forklift("c", &["lower", "side"]));
            }
            let relations = relations_to_the_remote(&area, "c");
            assert!(
                relations.contains_key(pallet)
                    && relations.values().all(|relation| relation == "same"),
                "{}: {:?}",
                row,
                relations
            );
            for step in [&["office", "regenesis", "--confirm"][..], &["lift"], &["audit"]] {
                assert_success(&area.forklift("c", step));
            }
            assert_ne!(served_trust(&area), before, "{}", row);

            let stranded = json_of(&area.forklift("a", &["--json", "lower"]));
            assert_eq!(stranded["error"]["code"], "trust_changed", "{}: {}", row, stranded);
        }
    }
}

/// A reset that does not vouch for a remote head (here a pallet deleted between the remote's anchor
/// and this reset) names the new-clone step exactly where a new clone of the remote verifies: the
/// remote's office past what its anchor adopts. Where the office still stands there (a lift of an
/// earlier reset stopped before it) or is absent (a first lift stopped after its anchor), the refusal
/// has no next step and says no clone verifies, and the clone it rules out is refused. Where the step
/// is named, the new clone makes the reset. The row of an anchor that adopts nothing is
/// `a_regenesis_that_leaves_a_remote_pallet_outside_trust_is_never_offered`.
// Revert: offer the new-clone step whatever the remote's office → the "at adopts" and "absent" rows fail.
// Revert: judge only that the office is present → the "at adopts" row fails.
// Revert: judge only the office against what the anchor adopts → the "absent" row fails.
// Revert: never offer the step → the "past adopts" row fails.
#[test]
fn a_reset_refusal_names_a_new_clone_exactly_where_one_verifies() {
    for office in ["at adopts", "absent", "past adopts"] {
        let area = TestArea::new(&format!("regenesis-clone-verifies-{}", office).replace(' ', "-"));
        let stack_side = || {
            assert_success(&area.forklift("a", &["pallet", "create", "side"]));
            area.write_file("a/code.txt", "side\n");
            assert_success(&area.forklift("a", &["load", "."]));
            assert_success(&area.forklift("a", &["stack", "-m", "side"]));
            assert_success(&area.forklift("a", &["lift"]));
            assert_success(&area.forklift("a", &["switch", "main"]));
        };
        let server = if office == "absent" {
            area.write_file("tokens.toml", &operators_file(&[("admin-token", "tester@forklift")]));
            let server = Server::start_with_tokens(&area, Some("root"), "tokens.toml");
            prepare_warehouse(&area, "a", &server.url);
            assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
            area.write_file("a/code.txt", "v1\n");
            assert_success(&area.forklift("a", &["load", "."]));
            assert_success(&area.forklift("a", &["stack", "-m", "base"]));
            assert_success(&area.forklift("a", &["lift"]));
            stack_side();
            assert_success(&area.forklift("a", &["office", "enroll"]));
            let (status, response) = put_local_anchor(&area, &server);
            assert!(status.contains("201"), "{}: {} {}", office, status, response);
            server
        } else {
            let server = enrolled_over_a_remote(&area, "in sync");
            stack_side();
            forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
            assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
            if office == "at adopts" {
                let (status, response) = put_local_anchor(&area, &server);
                assert!(status.contains("201"), "{}: {} {}", office, status, response);
            } else {
                assert_success(&area.forklift("a", &["lift"]));
            }
            server
        };
        let side = pallet_head(&area, "a", "side");
        assert_success(&area.forklift("a", &["pallet", "delete", "side", "--force"]));
        forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
        assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));

        let before = served_trust(&area);
        let refused = area.forklift("a", &["--json", "lift"]);
        assert_eq!(refused.status.code(), Some(73), "{}: {}", office, stdout(&refused));
        let error = json_of(&refused)["error"].clone();
        assert_eq!(error["code"], "reset_unvouched_head", "{}: {}", office, error);
        assert_eq!(
            error["details"],
            serde_json::json!({ "pallet": "side", "head": side, "missing_parcel": null }),
            "{}",
            office
        );
        assert_eq!(served_trust(&area), before, "{}", office);

        let clone = area.forklift(".", &["clone", &server.url, "n", "--token", "root"]);
        if office == "past adopts" {
            assert_eq!(error["next_step"], reset_in_a_new_clone_step(&server.url), "{}", office);
            assert_success(&clone);
            assert_success(&area.forklift("n", &["lower", "side"]));
            assert_success(&area.forklift("n", &["office", "regenesis", "--confirm"]));
            assert_success(&area.forklift("n", &["lift"]));
            assert_success(&area.forklift(".", &["clone", &server.url, "c", "--token", "root"]));
            assert_success(&area.forklift("c", &["audit"]));
        } else {
            assert!(error.get("next_step").is_none(), "{}: {}", office, error);
            assert!(
                error["message"].as_str().unwrap().ends_with(
                    "Nothing was lifted. No new clone of the remote verifies its office now, so none can make the reset either."
                ),
                "{}: {}", office, error
            );
            assert!(!clone.status.success(), "{}: {}", office, stderr(&clone));
        }
    }
}

/// A warehouse without keys lifts what it signed while it held them, lowers what another clone
/// lifted, and is then level with the remote by `pallet list --remote --all`. The reset made there is
/// taken.
#[test]
fn a_regenesis_made_level_with_the_remote_is_taken() {
    let area = TestArea::new("regenesis-level");
    let server = enrolled_over_a_remote(&area, "in sync");
    assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "root"]));
    let stack_on = |dir: &str, pallet: &str| {
        if pallet != "main" {
            assert_success(&area.forklift(dir, &["pallet", "create", pallet]));
        }
        area.write_file(&format!("{}/code.txt", dir), pallet);
        assert_success(&area.forklift(dir, &["load", "."]));
        assert_success(&area.forklift(dir, &["stack", "-m", "more"]));
    };
    stack_on("b", "theirs");
    assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "green"]));
    assert_success(&area.forklift("b", &["lift"]));
    stack_on("a", "main");
    assert_success(&area.forklift("a", &["manifest", "note", "main", "-m", "kept"]));
    stack_on("a", "side");
    let before = served_trust(&area);
    forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();

    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("a", &["shift", "main"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("a", &["lower", "theirs"]));
    let relations = relations_to_the_remote(&area, "a");
    for pallet in ["main", "side", "theirs", "@kv", "@manifest", "@office"] {
        assert!(relations.contains_key(pallet), "{}: {:?}", pallet, relations);
    }
    assert!(relations.values().all(|relation| relation == "same"), "{:?}", relations);

    assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_ne!(served_trust(&area), before);
    assert!(relations_to_the_remote(&area, "a").values().all(|relation| relation == "same"));
}

/// Warehouse `a` with "v1" lifted, "v2" and "v3" stacked and not lifted, and a trust anchor made over
/// them that the remote does not have: a first one made without asking the remote, or a re-genesis.
/// Returns `main`'s heads, oldest first.
fn anchored_over_unlifted_parcels(area: &TestArea, first: bool) -> (Server, [String; 3]) {
    let server;
    if first {
        server = Server::start(area, Some("root"));
        prepare_warehouse(area, "a", &server.url);
        assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
        stack_text(area, "a", "v1\n");
        assert_success(&area.forklift("a", &["lift"]));
    } else {
        server = enrolled_over_a_remote(area, "in sync");
    }
    let lifted = pallet_head(area, "a", "main");
    stack_text(area, "a", "v2\n");
    let between = pallet_head(area, "a", "main");
    stack_text(area, "a", "v3\n");
    let unlifted = pallet_head(area, "a", "main");

    if first {
        assert_success(&area.forklift("a", &["office", "enroll", "--offline"]));
    } else {
        forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
        assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
    }

    (server, [lifted, between, unlifted])
}

/// Parcels stacked here and not lifted leave the remote's head behind the one the anchor's boundary
/// lists, so the anchor a lift sends lists the remote's head too, and the trust file here stays as
/// it was. That holds for a re-genesis and for a first anchor made without asking the remote. The
/// parcels signed with the lost key then lift, and a clone takes and verifies all of it.
// Revert: send the local anchor as it is → each row is refused, "boundary does not hold".
#[test]
fn an_anchor_made_over_unlifted_parcels_is_taken() {
    for first in [false, true] {
        let area = TestArea::new(&format!("anchor-over-unlifted-{}", first));
        let (server, [lifted, _, unlifted]) = anchored_over_unlifted_parcels(&area, first);

        let local = area.read_file("a/.forklift/trust");
        assert!(local.contains(&unlifted) && !local.contains(&lifted), "{}: {}", first, local);
        assert_success(&area.forklift("a", &["lift"]));
        assert_eq!(area.read_file("a/.forklift/trust"), local, "{}", first);

        let served = served_trust(&area).0.unwrap();
        assert!(served.contains(&unlifted) && served.contains(&lifted), "{}: {}", first, served);
        assert!(
            relations_to_the_remote(&area, "a").values().all(|relation| relation == "same"),
            "{}",
            first
        );

        stack_text(&area, "a", "v4\n");
        assert_success(&area.forklift("a", &["lift"]));
        assert_eq!(
            served_trust(&area).0.unwrap(),
            served,
            "{}: a later lift sends no anchor",
            first
        );

        assert_success(&area.forklift(".", &["clone", &server.url, "c", "--token", "root"]));
        assert_success(&area.forklift("c", &["audit"]));
        assert_eq!(area.read_file("c/code.txt"), "v4\n", "{}", first);
    }
}

/// A clone holds one pallet of those its anchor's boundary lists. Its first anchor to a remote that is
/// behind lists the remote's head all the same, whichever listed head it lacks.
// Revert: walk from a listed head that is absent → the healthy clone is told its store is damaged.
#[test]
fn a_clone_that_lacks_a_boundary_head_gives_another_remote_its_first_anchor() {
    let area = TestArea::new("first-anchor-from-a-clone");
    let behind = TestArea::new("first-anchor-from-a-clone-behind");
    let server = Server::start(&area, Some("root"));
    let second = Server::start(&behind, Some("root"));
    prepare_warehouse(&area, "a", &second.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
    stack_text(&area, "a", "v1\n");
    assert_success(&area.forklift("a", &["lift"]));
    let old = pallet_head(&area, "a", "main");

    assert_success(&area.forklift("a", &["config", "set", "remote.url", &server.url]));
    stack_text(&area, "a", "v2\n");
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("a", &["pallet", "create", "feature"]));
    stack_text(&area, "a", "f\n");
    let absent = pallet_head(&area, "a", "feature");
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "c", "--token", "root"]));
    let boundary = area.read_file("c/.forklift/trust");
    let main = pallet_head(&area, "c", "main");
    assert!(boundary.find(&absent).unwrap() < boundary.find(&main).unwrap(), "{}", boundary);
    assert!(!object_present(&area, "c", &absent), "the clone lacks the first listed head");

    assert_success(&area.forklift("c", &["config", "set", "remote.url", &second.url]));
    assert_success(&area.forklift("c", &["lift"]));
    let served = served_trust(&behind).0.unwrap();
    assert!(served.contains(&old) && served.contains(&main), "{}", served);
}

/// The step a refusal names for a remote at `url` that serves no trust anchor, where this warehouse's
/// anchor does not vouch for the remote's history.
fn new_clone_step(url: &str) -> String {
    format!(
        "If remote.url names the wrong remote, set it back. If this warehouse made its trust anchor itself, \
        with \"forklift office enroll\" or \"forklift office regenesis\", and the anchor never reached this remote, make the remote's first anchor in \
        a warehouse that holds its history: clone the remote into a new folder (\"forklift clone {} <folder>\", \
        with \"--token <token>\" where the remote asks for one), run \"forklift office enroll\" there and lift \
        from it. This warehouse's anchor then differs from the remote's, so it can no longer lift or lower \
        there. If the anchor did reach this remote, it was removed there: report it to whoever runs the remote.",
        url
    )
}

/// Write `text` to warehouse `dir`'s code.txt and stack it.
fn stack_text(area: &TestArea, dir: &str, text: &str) {
    area.write_file(&format!("{}/code.txt", dir), text);
    assert_success(&area.forklift(dir, &["load", "."]));
    assert_success(&area.forklift(dir, &["stack", "-m", text.trim()]));
}

/// Where this store lacks a parcel the boundary reaches, whether one in the middle or a listed head, a
/// re-genesis is not sent: the lift cannot tell whether it vouches for the remote's head, and says that,
/// or that the parcel cannot be read where it is there. A first anchor is sent as ever, without the
/// remote's head, and the remote refuses it. Where the remote's own head is the one lost, the parcel
/// after it names it, so either anchor lists it and the
/// parcels follow.
// Revert: say nothing of what may hide a head → the missing and unreadable rows are told the re-genesis
// does not vouch. Revert: ask for a head's presence before striking it → the last row is not listed.
#[test]
fn a_damaged_store_sends_no_re_genesis_it_cannot_judge() {
    for (first, damage) in [false, true].into_iter().flat_map(|first| {
        ["middle missing", "listed head missing", "middle unreadable", "remote's head missing"]
            .map(|damage| (first, damage))
    }) {
        let row = format!("first {}, {}", first, damage);
        let area =
            TestArea::new(&format!("anchor-reach-{}-{}", first, damage.replace([' ', '\''], "-")));
        let (server, [lifted, between, unlifted]) = anchored_over_unlifted_parcels(&area, first);
        let damaged = match damage {
            "listed head missing" => &unlifted,
            "remote's head missing" => &lifted,
            _ => &between,
        };
        lose_object_in(&area, "a", damaged);
        if damage == "middle unreadable" {
            std::fs::write(object_store_path(&area, "a", damaged), b"not a parcel").unwrap();
        }

        let before = served_trust(&area);
        let output = area.forklift("a", &["lift"]);
        let said = stderr(&output);

        if damage == "remote's head missing" {
            let served = served_trust(&area).0.unwrap();
            assert!(
                served.contains(&lifted) && served.contains(&unlifted),
                "{}: {} {}",
                row,
                served,
                said
            );
            assert_success(&output);
            assert_eq!(pallet_head(&area, "server-root", "main"), unlifted, "{}", row);
            continue;
        }
        assert!(!output.status.success(), "{}", row);
        assert_eq!(served_trust(&area), before, "{}", row);
        assert!(!said.contains("does not find in the history"), "{}: {}", row, said);
        assert_eq!(said.contains("boundary does not hold"), first, "{}: {}", row, said);
        assert_eq!(
            said.contains("cannot tell whether its re-genesis vouches"),
            !first && damage != "middle unreadable",
            "{}: {}",
            row,
            said
        );
        assert!(first || said.contains(&damaged[2..]), "{}: {}", row, said);

        if !first && damage != "middle unreadable" {
            let error = json_of(&area.forklift("a", &["--json", "lift"]))["error"].clone();
            assert_eq!(error["code"], "reset_unvouched_head", "{}: {}", row, error);
            assert_eq!(error["details"]["pallet"], "main", "{}: {}", row, error);
            assert_eq!(error["details"]["head"], lifted.as_str(), "{}: {}", row, error);
            assert!(
                error["details"]["missing_parcel"].as_str().unwrap().contains(&damaged[2..]),
                "{}: {}",
                row,
                error
            );
            assert_eq!(error["next_step"], reset_in_a_new_clone_step(&server.url), "{}", row);
        }
    }
}

/// The step `reset_unvouched_head` names for the remote at `url`.
fn reset_in_a_new_clone_step(url: &str) -> String {
    format!(
        "Make the reset in a warehouse that holds the remote's pallets: clone the remote into a new folder \
        (\"forklift clone {} <folder>\", with \"--token <the operator's static token>\" where the remote asks \
        for a token, since a remote takes a reset from no other), run \"forklift lower <pallet>\" there for each \
        pallet \"forklift pallet list --remote --all\" shows as absent, then \"forklift office regenesis \
        --confirm\" and \"forklift lift\". Parcels stacked here and never lifted are not in the new clone.",
        url
    )
}

/// A remote that reset its trust is said to have, whatever state this clone's replaced office is
/// in: nothing is about to be sent that the office would have to verify.
// Revert: verify the local office before the `anchor_changed` refusal → `signature_missing`.
#[test]
fn a_lift_names_the_remotes_reset_over_a_local_office_that_does_not_verify() {
    let area = TestArea::new("regenesis-named-first");
    let _server = regenesis_on_remote(&area, |server| {
        assert_success(&area.forklift(".", &["clone", &server.url, "c", "--token", "root"]));
    });
    let (tables, _) = signature_files(&area, "c");
    assert!(!tables.is_empty(), "a clone's signatures arrive in tables");
    for table in tables {
        forklift_core::util::file_utils::remove_file(&table).unwrap();
    }
    let office = area.read_file("c/.forklift/meta/office").trim().to_string();
    assert!(!signature_held(&area, "c", &office), "the clone's office has lost its signature");

    let refused = json_of(&area.forklift("c", &["--json", "lift"]));
    assert_eq!(refused["error"]["code"], "trust_changed", "{}", refused);
}

/// FORK-262: a sparse clone never fetched what lies outside its scope, so heal's torn-taint
/// rescan must not record those sealed objects as vanished. Signing is on, so the walk also
/// starts from the trust pins and the meta pallets.
#[test]
fn a_torn_taint_in_a_sparse_franchise_heals_over_its_sealed_objects() {
    let area = TestArea::new("sparse-torn-heal");
    let server = Server::start(&area, Some("root"));

    prepare_warehouse(&area, "dev", &server.url);
    assert_success(&area.forklift("dev", &["config", "set", "remote.token", "root"]));
    area.write_file("dev/README", "readme\n");
    area.write_file("dev/src/a.txt", "a\n");
    area.write_file("dev/docs/guide.md", "guide\n");
    area.write_file("dev/docs/deep/notes.md", "notes\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["office", "enroll"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(
        &area.forklift(".", &["clone", &server.url, "sparse", "--token", "root", "--only", "src"]),
    );
    plant_torn_taint(&area, "sparse");
    let healed = area.forklift("sparse", &["--json", "heal"]);
    assert!(
        healed.status.success(),
        "heal must clear over the sealed objects of a sparse clone: {:?}\n{}\n{}",
        healed.status.code(),
        stdout(&healed),
        stderr(&healed)
    );
    assert!(
        !area.path("sparse/.forklift/taint").exists()
            || std::fs::read_dir(area.path("sparse/.forklift/taint")).unwrap().next().is_none(),
        "the taint must be cleared, not replaced by a remainder"
    );
}

/// FORK-114: the server refuses a first anchor whose `adopts` names history it does not hold —
/// it would be a pin it can never serve — and stores nothing.
#[test]
fn the_server_refuses_a_first_anchor_adopting_history_it_does_not_hold() {
    let area = TestArea::new("first-anchor-adopts");
    let server = Server::start(&area, None);

    let missing = "ab".repeat(32);
    let body = serde_json::json!({
        "genesis": "cd".repeat(32), "enabled_at": 0, "boundary": [], "adopts": missing,
    })
    .to_string();
    let (status, response) = http_send_json(&server.url, "PUT", "/v1/trust", &body);
    assert!(status.contains("422"), "{} {}", status, response);
    assert!(response.contains(&missing), "the refusal must name the pin: {}", response);

    // A held head parcel is not held history: plant only the office head of a real chain, and
    // the parcel's tree and records are still missing.
    prepare_warehouse(&area, "w", &server.url);
    assert_success(&area.forklift("w", &["office", "enroll"]));
    let office_head = std::fs::read_to_string(area.path("w/.forklift/meta/office")).unwrap();
    let office_head = office_head.trim();
    let relative =
        std::path::Path::new(".forklift/objects").join(&office_head[..2]).join(&office_head[2..]);
    let planted = area.path("server-root").join(&relative);
    std::fs::create_dir_all(planted.parent().unwrap()).unwrap();
    std::fs::copy(area.path("w").join(&relative), &planted).unwrap();
    let body = serde_json::json!({
        "genesis": "cd".repeat(32), "enabled_at": 0, "boundary": [], "adopts": office_head,
    })
    .to_string();
    let (status, response) = http_send_json(&server.url, "PUT", "/v1/trust", &body);
    assert!(status.contains("422"), "{} {}", status, response);
    assert!(response.contains(office_head), "the refusal must name the pin: {}", response);

    assert_success(&area.forklift(".", &["clone", &server.url, "d"]));
}

/// Clients refuse a malformed anchor at the handshake, so the server must never store one: trust
/// is a one-way door, and a stored malformed anchor would lock every client out for good.
#[test]
fn the_server_refuses_to_store_a_malformed_trust_anchor() {
    let area = TestArea::new("malformed-anchor");
    let server = Server::start(&area, None);

    let hash = "ab".repeat(32);
    for genesis in ["x".to_string(), hash.to_uppercase(), format!("{}\u{1b}", &hash[..63])] {
        let body =
            serde_json::json!({ "genesis": genesis, "enabled_at": 0, "boundary": [] }).to_string();
        let (status, response) = http_send_json(&server.url, "PUT", "/v1/trust", &body);
        assert!(status.contains("422"), "{:?}: {} {}", genesis, status, response);
    }

    // Nothing was stored: the handshake still declares no anchor, so a clone works.
    let (_, info) = http_get(&server.url, "/v1/warehouse");
    let info: serde_json::Value = serde_json::from_str(&info).unwrap();
    assert!(info["trust"].is_null(), "{}", info);
}

#[test]
fn an_expect_pin_is_checked_before_anything_is_fetched_and_first_contact_is_announced() {
    let area = TestArea::new("expect-pin");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));

    // A wrong pin refuses before the target exists: nothing downloaded, nothing created.
    let wrong = area.forklift(".", &["--json", "clone", &server.url, "b", "--expect", "not-it"]);
    let details = trust_changed_details(&wrong);
    assert_eq!(details["what_changed"], "unexpected");
    assert_eq!(details["subject"], server.url.as_str());
    assert!(details.get("previous").is_none(), "a clone holds no anchor yet: {}", details);
    assert!(!area.path("b").exists(), "a refused pin must not create the target");
    let genesis = details["current"].as_str().unwrap().to_string();

    // The pin is checked first: even a pallet that does not exist refuses as an unexpected
    // anchor, not as a missing pallet — so nothing resolved from it was ever fetched.
    let first = area.forklift(
        ".",
        &["--json", "clone", &server.url, "b", "--pallet", "nope", "--expect", "not-it"],
    );
    assert_eq!(trust_changed_details(&first)["what_changed"], "unexpected");

    // The right pin clones, and the first contact is still announced — on stderr, as a
    // warning document — and recorded in the report.
    let pinned = area.forklift(".", &["--json", "clone", &server.url, "b", "--expect", &genesis]);
    assert_success(&pinned);
    let report: serde_json::Value = serde_json::from_str(&stdout(&pinned)).unwrap();
    assert_eq!(report["data"]["adopted_genesis"], genesis.as_str(), "{}", report);
    let warning: serde_json::Value = serde_json::from_str(
        stderr(&pinned)
            .lines()
            .find(|line| line.contains("trust_adopted"))
            .expect("a trust_adopted warning"),
    )
    .unwrap();
    assert_eq!(
        warning["details"],
        serde_json::json!({
            "subject": server.url, "current": genesis, "what_changed": "first_contact",
        })
    );

    // Lower checks the pin against the held anchor too, and a held anchor is not re-announced.
    let wrong = area.forklift("b", &["--json", "lower", "--expect", "not-it"]);
    let details = trust_changed_details(&wrong);
    assert_eq!(details["current"], genesis.as_str());
    assert_eq!(details["previous"], genesis.as_str());

    let lowered = area.forklift("b", &["lower", "--expect", &genesis]);
    assert_success(&lowered);
    assert!(!stderr(&lowered).contains("FIRST CONTACT"), "{}", stderr(&lowered));
}

/// A remote that still holds an office but no longer declares an anchor had it stripped: an
/// honest server refuses an office lift before an anchor exists and never removes one. Syncing
/// from it would take its history unverified, so both directions refuse before any download,
/// whether or not this warehouse holds an anchor.
#[test]
fn a_remote_whose_anchor_was_stripped_is_refused_before_anything_is_fetched() {
    let area = TestArea::new("stripped-anchor");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));
    let genesis = std::fs::read_to_string(area.path("a/.forklift/trust")).unwrap();
    assert!(!genesis.is_empty());

    // Strip the anchor from the remote's storage; the office pallet stays.
    let stripped = area.path("server-root/.forklift/trust");
    assert!(stripped.is_file(), "the server keeps its anchor at {}", stripped.display());
    forklift_core::util::file_utils::remove_file(&stripped).unwrap();

    // The server reads its own trust as lost, so it answers every client as damaged, naming its
    // operator: a client can neither repair it nor tell what the remote trusts.
    let refused_as_remote_damage = |output: &Output| {
        assert_eq!(output.status.code(), Some(69), "{}{}", stdout(output), stderr(output));
        let value: serde_json::Value = serde_json::from_str(&stdout(output)).unwrap();
        assert_eq!(value["error"]["code"], "trust_damaged", "{}", value);
        assert!(
            value["error"]["next_step"]
                .as_str()
                .is_some_and(|step| step.contains("remote's operator")),
            "{}",
            value
        );
    };

    refused_as_remote_damage(&area.forklift("a", &["--json", "lower"]));
    assert_eq!(
        std::fs::read_to_string(area.path("a/.forklift/trust")).unwrap(),
        genesis,
        "the held anchor is kept"
    );

    refused_as_remote_damage(&area.forklift(".", &["--json", "clone", &server.url, "b"]));
    assert!(!area.path("b").exists(), "a refused clone must not create the target");

    // Lift refuses the same way rather than re-upload an anchor over the stripped office.
    refused_as_remote_damage(&area.forklift("a", &["--json", "lift"]));

    // And the server never stores an anchor over an office it holds without one, whoever sends
    // it: the first client to arrive would otherwise plant its own over a chain it never checked.
    let foreign =
        serde_json::json!({ "genesis": "cd".repeat(32), "enabled_at": 0, "boundary": [] });
    let (status, response) = http_send_json(&server.url, "PUT", "/v1/trust", &foreign.to_string());
    assert!(status.contains("503"), "{} {}", status, response);
    assert!(response.contains("trust_damaged"), "{}", response);
    assert!(!stripped.exists(), "nothing was stored");
}

#[test]
fn a_compromised_key_cannot_sign_beyond_its_distrust_boundary() {
    let area = TestArea::new("compromise");

    area.write_file("tokens.toml", &operators_file(&[("w-token", "worker@forklift")]));

    let server = Server::start_with_tokens(&area, Some("root"), "tokens.toml");

    prepare_warehouse(&area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));

    let worker = keygen_admit_args(&area, "worker@forklift");
    assert_success(&area.forklift("a", &["office", "admit", &worker[0], &worker[1], &worker[2]]));
    assert_success(&area.forklift("a", &["lift"]));

    // The worker lifts legitimate work before the compromise is noticed…
    assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "w-token"]));
    assert_success(
        &area.forklift("b", &["config", "set", "operator.identifier", "worker@forklift"]),
    );
    area.write_file("b/code.txt", "v2 by worker\n");
    assert_success(&area.forklift("b", &["load", "code.txt"]));
    assert_success(&area.forklift("b", &["stack", "-m", "lifted before revocation"]));
    assert_success(&area.forklift("b", &["lift"]));

    // …and stacks more that never reaches the remote before the revocation.
    area.write_file("b/code.txt", "v3 by worker\n");
    assert_success(&area.forklift("b", &["load", "code.txt"]));
    assert_success(&area.forklift("b", &["stack", "-m", "signed after the boundary"]));

    // The admin revokes the worker's key as compromised: the distrust boundary is the
    // current heads — the remote's included, so the lifted v2 stays vouched for.
    assert_success(&area.forklift("a", &["lower"]));
    let list = stdout(&area.forklift("a", &["office", "list"]));
    let worker_key_id = list
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with("key "))
        .and_then(|line| line.split_whitespace().nth(1))
        .expect("office list shows the worker's key")
        .to_string();

    let revoked = area.forklift("a", &["office", "retire", &worker_key_id, "--compromised"]);
    assert!(revoked.status.success(), "{}", stderr(&revoked));
    assert!(stdout(&revoked).contains("compromise"), "{}", stdout(&revoked));
    assert_success(&area.forklift("a", &["lift"]));

    // The remote now refuses the out-of-boundary parcel: the same audit a local
    // verifier would run offline. (The worker syncs the revocation first — the lift
    // is refused either way, this just exercises the server-side audit.)
    assert_success(&area.forklift("b", &["lower"]));
    let refused = area.forklift("b", &["lift"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("distrust boundary"), "{}", stderr(&refused));

    // Work lifted before the revocation stays valid: a fresh clone audits clean.
    assert_success(&area.forklift(".", &["clone", &server.url, "c", "--token", "w-token"]));
    let audit = area.forklift("c", &["audit"]);
    assert!(audit.status.success(), "{}", stderr(&audit));
}

// A pallet deleted before the revocation is deliberately left outside the distrust boundary: a
// deletion is how a compromised key's work is taken down, and vouching for what a tombstone holds
// would let a restore bring it back past the audit. A restore of such work stays refused.
// Revert: take the remote's tombstone heads into the boundary → the restore passes the audit.
#[test]
fn a_revocation_does_not_vouch_for_work_the_remote_keeps_under_a_tombstone() {
    let area = TestArea::new("revoke-tombstone");

    area.write_file("tokens.toml", &operators_file(&[("w-token", "worker@forklift")]));

    let server = Server::start_with_tokens(&area, Some("root"), "tokens.toml");

    prepare_warehouse(&area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));

    let worker = keygen_admit_args(&area, "worker@forklift");
    assert_success(&area.forklift("a", &["office", "admit", &worker[0], &worker[1], &worker[2]]));
    assert_success(&area.forklift("a", &["lift"]));

    // The worker lifts a side pallet, which is then deleted on the remote: only its tombstone
    // holds the worker's parcel there.
    assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "w-token"]));
    assert_success(
        &area.forklift("b", &["config", "set", "operator.identifier", "worker@forklift"]),
    );
    assert_success(&area.forklift("b", &["pallet", "create", "feat"]));
    area.write_file("b/code.txt", "v2 by worker\n");
    assert_success(&area.forklift("b", &["load", "code.txt"]));
    assert_success(&area.forklift("b", &["stack", "-m", "side work"]));
    assert_success(&area.forklift("b", &["lift"]));
    assert_success(&area.forklift("a", &["pallet", "delete", "feat", "--remote"]));

    // The admin revokes the worker's key: the boundary is the remote's live heads, not the tombstone.
    assert_success(&area.forklift("a", &["lower"]));
    let list = stdout(&area.forklift("a", &["office", "list"]));
    let worker_key_id = list
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with("key "))
        .and_then(|line| line.split_whitespace().nth(1))
        .expect("office list shows the worker's key")
        .to_string();
    assert_success(&area.forklift("a", &["office", "retire", &worker_key_id, "--compromised"]));
    assert_success(&area.forklift("a", &["lift"]));

    let restored = area.forklift("a", &["pallet", "restore", "feat", "--remote"]);
    assert!(
        !restored.status.success(),
        "the deleted work is not vouched for: {}",
        stdout(&restored)
    );
    assert!(stderr(&restored).contains("distrust boundary"), "{}", stderr(&restored));
    assert!(!area.path("server-root/.forklift/pallets/feat").exists(), "the pallet stays deleted");
}

/// Generate a keypair for the given operator id (on the area's shared key directory)
/// and return the printed admit arguments: [id, public_key, proof_of_possession].
/// The keygen runs under the target operator's id (warehouse-scope override), then
/// the admin's identity is restored.
fn keygen_admit_args(area: &TestArea, operator_id: &str) -> Vec<String> {
    let admin_output = area.forklift("a", &["config", "get", "--global", "operator.identifier"]);
    assert_success(&admin_output);
    let admin_id = stdout(&admin_output).trim().to_string();

    assert_success(&area.forklift("a", &["config", "set", "operator.identifier", operator_id]));
    let output = area.forklift("a", &["profile", "keygen"]);
    assert_success(&output);
    assert_success(&area.forklift("a", &["config", "set", "operator.identifier", &admin_id]));

    stdout(&output)
        .lines()
        .find(|line| line.trim_start().starts_with("office admit "))
        .expect("keygen prints the admit line")
        .split_whitespace()
        .skip(2)
        .map(|s| s.to_string())
        .collect()
}

#[test]
fn healthz_is_open_and_the_config_file_configures_the_server() {
    let area = TestArea::new("ops");

    // The whole serve configuration can come from a TOML file.
    let root = area.path("server-root");
    std::fs::create_dir_all(&root).unwrap();

    let prepared =
        server_command().args(["prepare", "--root", root.to_str().unwrap()]).output().unwrap();
    assert!(prepared.status.success());

    area.write_file(
        "server.toml",
        &format!(
            "root = '{}'\naddr = \"127.0.0.1:0\"\ntoken_sha256 = \"{}\"\n",
            root.to_str().unwrap(),
            token_digest("sesame")
        ),
    );

    let server = Server::spawn(
        vec![
            "serve".to_string(),
            "--config".to_string(),
            area.path("server.toml").to_str().unwrap().to_string(),
        ],
        None,
    );

    // The health endpoint needs no token; the protocol does (both from the file).
    assert_eq!(http_status(&server.url, "GET", "/healthz", None), "HTTP/1.1 200 OK");
    assert_eq!(http_status(&server.url, "GET", "/v1/warehouse", None), "HTTP/1.1 401 Unauthorized");
    assert_eq!(http_status(&server.url, "GET", "/v1/warehouse", Some("sesame")), "HTTP/1.1 200 OK");
}

#[test]
fn gc_is_refused_while_serving_then_sweeps_orphans_once_the_server_stops() {
    let area = TestArea::new("gc");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/keep.txt", "live content\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "live parcel"]));
    assert_success(&area.forklift("a", &["lift"]));

    // Plant an orphan object on the server (what an abandoned lift leaves behind).
    let orphan = area.path("server-root/.forklift/objects/aa/orphan-object");
    std::fs::create_dir_all(orphan.parent().unwrap()).unwrap();
    std::fs::write(&orphan, b"junk").unwrap();

    let root = area.path("server-root");
    let root_str = root.to_str().unwrap().to_string();

    // gc against the *live* server is refused — it would sweep the server's in-flight objects
    // and make a concurrent lift fail its ref update. It must wait until the server is stopped, and
    // it sweeps nothing when refused.
    let refused = server_command().args(["gc", "--root", &root_str]).output().unwrap();
    assert!(!refused.status.success(), "gc must be refused while a server serves this root");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("still running holds the warehouse root"),
        "the refusal should name the serve lock: {}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(orphan.exists(), "a refused gc must not have swept anything");

    // Stop the server. The harness hard-kills the child (SIGKILL), and the kernel releases its
    // serve lock with the process, so gc runs next with nothing removed.
    drop(server);

    // Within the grace period the orphan is protected...
    let output = server_command().args(["gc", "--root", &root_str]).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("deleted 0"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(orphan.exists());

    // ...with the grace period at zero it is swept, and live history survives.
    let output =
        server_command().args(["gc", "--root", &root_str, "--grace-hours", "0"]).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("deleted 1"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(!orphan.exists());

    // Live history survives the sweep: re-serve the same root (the lock is free again) and
    // clone a fresh copy.
    let server = Server::start(&area, None);
    let franchised = area.forklift(".", &["clone", &server.url, "b"]);
    assert_success(&franchised);
    assert_eq!(area.read_file("b/keep.txt"), "live content\n");
}

#[test]
fn gc_is_refused_while_another_process_writes_the_store() {
    // FORK-150: gc's grace period protects objects written recently, but a writer that dedups
    // against an old unreachable object writes nothing. So gc takes the store exclusively before
    // it computes the live set, and is refused while any writer holds it — here a CLI command in
    // another bay, stood in for by the test process's shared hold on an unserved root.
    //
    // Revert: drop the store-access acquire from `collect_garbage` → the sweep deletes the
    // orphan → red.
    let area = TestArea::new("gc-store-access");
    std::fs::create_dir_all(area.path("w")).unwrap();
    assert_success(&area.forklift("w", &["prepare"]));

    let orphan = area.path("w/.forklift/objects/aa/orphan-object");
    std::fs::create_dir_all(orphan.parent().unwrap()).unwrap();
    std::fs::write(&orphan, b"junk").unwrap();
    let root_str = area.path("w").to_str().unwrap().to_string();

    let writer = hold_store_access(&area.path("w"), false);
    let refused =
        server_command().args(["gc", "--root", &root_str, "--grace-hours", "0"]).output().unwrap();
    assert!(!refused.status.success(), "gc must be refused while another process writes the store");
    assert!(
        stderr(&refused).contains("using the object store"),
        "the refusal should say the store is in use: {}",
        stderr(&refused)
    );
    assert!(orphan.exists(), "a refused gc must not have swept anything");

    drop(writer);
    let swept =
        server_command().args(["gc", "--root", &root_str, "--grace-hours", "0"]).output().unwrap();
    assert!(swept.status.success(), "{}", stderr(&swept));
    assert!(stdout(&swept).contains("deleted 1"), "{}", stdout(&swept));
    assert!(!orphan.exists(), "with no writer, gc sweeps the orphan");
}

#[test]
fn a_warehouse_created_by_put_is_served_under_the_serve_lock() {
    // A warehouse first reached through `PUT /warehouses/W` must be served like any other: under
    // the serve lock and the shared store-access hold, so gc, a full repack and scope prune are
    // refused on it while the server runs. `put_warehouse` used to register the lockless handle it
    // ran `prepare` with, and every later request reused it.
    //
    // Revert: `put_warehouse` registers its transient handle again → gc runs on the served
    // warehouse and sweeps the orphan → red.
    let area = TestArea::new("put-serve-lock");
    let server = Server::start_multi(&area, Some("admin"));

    assert_eq!(
        http_status(&server.url, "PUT", "/warehouses/w", Some("admin")),
        "HTTP/1.1 201 Created"
    );
    assert_eq!(
        http_status(&server.url, "GET", "/warehouses/w/v1/warehouse", Some("admin")),
        "HTTP/1.1 200 OK"
    );
    // A re-PUT of a warehouse being served stays idempotent.
    assert_eq!(http_status(&server.url, "PUT", "/warehouses/w", Some("admin")), "HTTP/1.1 200 OK");

    let root = area.path("warehouses-base/w");
    let orphan = root.join(".forklift/objects/aa/orphan-object");
    std::fs::create_dir_all(orphan.parent().unwrap()).unwrap();
    std::fs::write(&orphan, b"junk").unwrap();

    let refused = server_command()
        .args(["gc", "--root", root.to_str().unwrap(), "--grace-hours", "0"])
        .output()
        .unwrap();
    assert!(!refused.status.success(), "gc must be refused on a warehouse the server serves");
    assert!(orphan.exists(), "a refused gc must not have swept anything");
    assert_eq!(
        http_status(&server.url, "GET", "/warehouses/w/v1/warehouse", Some("admin")),
        "HTTP/1.1 200 OK",
        "the warehouse is still served"
    );
}

#[test]
fn a_second_server_and_gc_are_refused_while_serving_but_bundle_is_allowed() {
    let area = TestArea::new("serve-lock");
    let server = Server::start(&area, None);
    let root_str = area.path("server-root").to_str().unwrap().to_string();

    // A second server on the same root is refused up front (one serving process per root). The
    // acquire happens before the serve loop, so this fails fast rather than blocking. --open:
    // this is a raw `Command`, not `Server::spawn`, so it needs its own explicit opt-out of
    // authentication to reach the serve-lock refusal this test is actually about, rather than the
    // auth-config refusal (checked even earlier).
    let second = server_command()
        .args(["serve", "--root", &root_str, "--addr", "127.0.0.1:0", "--open"])
        .output()
        .unwrap();
    assert!(!second.status.success(), "a second server on the same root must be refused");
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("still running holds the warehouse root"),
        "second-server refusal should name the serve lock: {}",
        String::from_utf8_lossy(&second.stderr)
    );

    // gc is likewise refused while serving.
    let gc = server_command().args(["gc", "--root", &root_str]).output().unwrap();
    assert!(!gc.status.success(), "gc must be refused while serving");
    // As a coded refusal, its next step on a line of its own, like the server's other commands.
    let refused = String::from_utf8_lossy(&gc.stderr);
    assert!(refused.contains("Refusing to gc: Another forklift process that is still running holds the warehouse root"), "{}", refused);
    assert!(refused.contains("\nNext step: Stop the server serving it"), "{}", refused);

    // bundle, by contrast, is deliberately *allowed* against a live server: it never deletes an
    // object, writes atomically, and a stale bundle is self-healing.
    let bundle = server_command().args(["bundle", "--root", &root_str]).output().unwrap();
    assert!(
        bundle.status.success(),
        "bundle must be allowed while serving: {}",
        String::from_utf8_lossy(&bundle.stderr)
    );

    drop(server);
}

#[test]
fn franchising_an_unborn_default_pallet_starts_unborn() {
    let area = TestArea::new("unborn-default");
    let server = Server::start(&area, None);

    // The remote ends up with history on "feature" only: its default pallet ("main")
    // is legitimately unborn while other pallets exist.
    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/doc.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["pallet", "create", "feature"]));
    area.write_file("a/doc.txt", "v2 on feature\n");
    assert_success(&area.forklift("a", &["load", "doc.txt"]));
    assert_success(&area.forklift("a", &["stack", "-m", "feature work"]));
    assert_success(&area.forklift("a", &["lift"]));

    // Cloning the remote's default pallet starts unborn instead of erroring.
    let franchised = area.forklift(".", &["clone", &server.url, "b"]);
    assert_success(&franchised);
    assert!(stdout(&franchised).contains("starts unborn"), "{}", stdout(&franchised));

    // A pallet asked for by name still gets typo protection.
    let typo = area.forklift(".", &["clone", &server.url, "c", "--pallet", "faeture"]);
    assert!(!typo.status.success());
    assert!(stderr(&typo).contains("no pallet \"faeture\""), "{}", stderr(&typo));
}

// ---------------------------------------------------------------------------------
// Hook protocol (docs/format/HOOK_PROTOCOL.md): a mock provider endpoint receiving
// signed hook requests from the server head.
// ---------------------------------------------------------------------------------

/// One recorded hook request: the path it hit and the signed envelope.
#[derive(Clone)]
struct HookRequest {
    path: String,
    hook: String,
    timestamp: i64,
    signature: String,
    body: Vec<u8>,
}

/// A minimal HTTP endpoint standing in for a hosting provider's hook service:
/// records every request, answers /auth, /admission and /events with canned JSON.
struct HookServer {
    url: String,
    requests: std::sync::Arc<std::sync::Mutex<Vec<HookRequest>>>,
    admit: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Deny `fetch` alone, with its own reason, while every other action is admitted.
    refuse_fetch: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl HookServer {
    fn start() -> HookServer {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let admit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let refuse_fetch = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let refusing_fetch = std::sync::Arc::clone(&refuse_fetch);

        let recorded = std::sync::Arc::clone(&requests);
        let admitting = std::sync::Arc::clone(&admit);

        // The thread lives for the rest of the test process; each test starts its own
        // endpoint on its own port, so leaking the acceptor is harmless.
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };

                let Some(request) = read_http_request(&mut stream) else { continue };

                let body = match request.path.as_str() {
                    "/auth" => {
                        let token_is_known = String::from_utf8_lossy(&request.body)
                            .contains("\"token\":\"hook-token\"");

                        if token_is_known {
                            ("200 OK", r#"{"identifier":"tester@forklift"}"#)
                        } else {
                            ("403 Forbidden", r#"{}"#)
                        }
                    }
                    "/admission" => {
                        let fetch =
                            String::from_utf8_lossy(&request.body).contains("\"action\":\"fetch\"");

                        if fetch && refusing_fetch.load(std::sync::atomic::Ordering::SeqCst) {
                            (
                                "200 OK",
                                r#"{"allow":false,"reason":"fetches are paused for this plan"}"#,
                            )
                        } else if admitting.load(std::sync::atomic::Ordering::SeqCst) {
                            ("200 OK", r#"{"allow":true}"#)
                        } else {
                            ("200 OK", r#"{"allow":false,"reason":"the quota is exhausted"}"#)
                        }
                    }
                    "/resolve" => (
                        "200 OK",
                        r#"{"names":{"tester@forklift":"Remote Tester","someone-else":"Someone Else"}}"#,
                    ),
                    _ => ("200 OK", r#"{}"#),
                };

                recorded.lock().unwrap().push(request);

                let _ = write!(
                    stream,
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.0,
                    body.1.len(),
                    body.1
                );
            }
        });

        HookServer { url, requests, admit, refuse_fetch }
    }

    fn recorded(&self) -> Vec<HookRequest> {
        self.requests.lock().unwrap().clone()
    }

    /// Wait (up to ~5s) for a recorded request on `path` whose body contains `needle`
    /// — events are delivered asynchronously after the triggering response.
    fn wait_for(&self, path: &str, needle: &str) -> HookRequest {
        for _ in 0..100 {
            let hit = self.recorded().into_iter().find(|request| {
                request.path == path && String::from_utf8_lossy(&request.body).contains(needle)
            });

            if let Some(hit) = hit {
                return hit;
            }

            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        panic!(
            "no {} request containing {:?} arrived; recorded: {:?}",
            path,
            needle,
            self.recorded()
                .iter()
                .map(|r| format!("{} {}", r.path, String::from_utf8_lossy(&r.body)))
                .collect::<Vec<String>>()
        );
    }
}

/// Read one HTTP/1.1 request (start line, headers, content-length body).
fn read_http_request(stream: &mut std::net::TcpStream) -> Option<HookRequest> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(position) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break position + 4;
        }

        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    };

    let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let path = head.lines().next()?.split_whitespace().nth(1)?.to_string();

    let header = |name: &str| -> Option<String> {
        head.lines()
            .find(|line| line.to_ascii_lowercase().starts_with(&format!("{}:", name)))
            .and_then(|line| line.split_once(':'))
            .map(|(_, value)| value.trim().to_string())
    };

    let content_length: usize = header("content-length")?.parse().ok()?;
    let mut body = buffer[header_end..].to_vec();

    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    }

    body.truncate(content_length);

    Some(HookRequest {
        path,
        hook: header("x-forklift-hook").unwrap_or_default(),
        timestamp: header("x-forklift-hook-timestamp")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0),
        signature: header("x-forklift-hook-signature").unwrap_or_default(),
        body,
    })
}

/// Assert a hook request's Blake3 MAC verifies under the shared secret — the mutual
/// authentication every hook endpoint must run before acting.
fn assert_signed(request: &HookRequest, secret: &str) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
        as i64;

    forklift_core::util::hook_utils::verify_hook_request(
        secret,
        request.timestamp,
        now,
        &request.body,
        &request.signature,
    )
    .unwrap_or_else(|reason| {
        panic!("the {} hook request must be signed: {}", request.hook, reason)
    });
}

/// Start a server whose config wires all three hooks at the mock endpoint.
fn start_hooked_server(area: &TestArea, hooks: &HookServer, secret: &str) -> Server {
    start_hooked_server_with(area, hooks, secret, "")
}

/// [`start_hooked_server`], with `extra` appended to the `[hooks]` table.
fn start_hooked_server_with(
    area: &TestArea,
    hooks: &HookServer,
    secret: &str,
    extra: &str,
) -> Server {
    let root = area.path("server-root");
    let root_str = root.to_str().unwrap().to_string();

    let prepared = server_command().args(["prepare", "--root", &root_str]).output().unwrap();
    assert!(prepared.status.success());

    area.write_file(
        "hooks.toml",
        &format!(
            "root = '{}'\naddr = \"127.0.0.1:0\"\n\n[hooks]\n\
        authentication_url = \"{}/auth\"\nauthentication_secret = \"{}\"\n\
        admission_url = \"{}/admission\"\nadmission_secret = \"{}\"\n\
        events_url = \"{}/events\"\nevents_secret = \"{}\"\n{}",
            root_str, hooks.url, secret, hooks.url, secret, hooks.url, secret, extra
        ),
    );

    Server::spawn(
        vec![
            "serve".to_string(),
            "--config".to_string(),
            area.path("hooks.toml").to_str().unwrap().to_string(),
        ],
        None,
    )
}

#[test]
fn hooks_authenticate_admit_and_notify() {
    let area = TestArea::new("hooks");
    let hooks = HookServer::start();
    let secret = "a shared hook secret";
    let server = start_hooked_server(&area, &hooks, secret);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/readme.txt", "hello hooks\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first parcel"]));

    // Without a credential the hook knows, nothing moves (the server has no static
    // token — the authentication hook is the whole gate).
    let refused = area.forklift("a", &["lift"]);
    assert!(!refused.status.success(), "an unauthenticated lift must fail");

    assert_success(&area.forklift("a", &["config", "set", "remote.token", "wrong-token"]));
    let refused = area.forklift("a", &["lift"]);
    assert!(!refused.status.success(), "a token the hook refuses must fail");

    // The hook-known credential authenticates, admission admits, the lift lands.
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "hook-token"]));
    assert_success(&area.forklift("a", &["lift"]));

    // Every hook request is signed with the shared secret, and the admission saw the
    // operator the authentication hook resolved.
    let auth = hooks.wait_for("/auth", "hook-token");
    assert_eq!(auth.hook, "authentication");
    assert_signed(&auth, secret);

    let admission = hooks.wait_for("/admission", "\"action\":\"ref_update\"");
    assert_eq!(admission.hook, "admission");
    assert_signed(&admission, secret);
    let admission_body = String::from_utf8_lossy(&admission.body).to_string();
    assert!(admission_body.contains("\"operator\":\"tester@forklift\""), "{}", admission_body);
    assert!(admission_body.contains("\"pallet\":\"main\""), "{}", admission_body);

    // The accepted lift is announced (asynchronously) as a pallet_updated event.
    let event = hooks.wait_for("/events", "\"event\":\"pallet_updated\"");
    assert_eq!(event.hook, "event");
    assert_signed(&event, secret);
    let event_body = String::from_utf8_lossy(&event.body).to_string();
    assert!(event_body.contains("\"pallet\":\"main\""), "{}", event_body);
    assert!(event_body.contains("\"new_head\""), "{}", event_body);

    // Trust establishment and a key revocation reach the events hook too: enroll
    // (PUT /v1/trust → trust_established), then rotate (the office lift carries the
    // old key's revocation → key_revoked).
    assert_success(&area.forklift("a", &["office", "enroll"]));
    area.write_file("a/readme.txt", "hello trust\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "signed parcel"]));
    assert_success(&area.forklift("a", &["lift"]));
    hooks.wait_for("/events", "\"event\":\"trust_established\"");

    assert_success(&area.forklift("a", &["office", "rotate"]));
    assert_success(&area.forklift("a", &["lift"]));
    let revoked = hooks.wait_for("/events", "\"event\":\"key_revoked\"");
    let revoked_body = String::from_utf8_lossy(&revoked.body).to_string();
    assert!(revoked_body.contains("\"detail\":\"retirement\""), "{}", revoked_body);

    // Admission is a soft gate with teeth: a denial refuses the lift, with the
    // hook's reason in the client's error.
    hooks.admit.store(false, std::sync::atomic::Ordering::SeqCst);
    area.write_file("a/readme.txt", "hello denial\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "denied parcel"]));
    let denied = area.forklift("a", &["lift"]);
    assert!(!denied.status.success(), "a lift the admission hook denies must fail");
    assert!(stderr(&denied).contains("quota is exhausted"), "{}", stderr(&denied));
}

/// FORK-304: a pallet name is the rest of the path, so a tail that is no valid name is refused
/// with a 422 before the admission hook is asked, on the ref update and the delete alike; a valid
/// slash-named tail does reach the hook, whole.
#[test]
fn a_tail_naming_no_valid_pallet_never_reaches_the_admission_hook() {
    let area = TestArea::new("hooks-bad-tail");
    let hooks = HookServer::start();
    let server = start_hooked_server(&area, &hooks, "a shared hook secret");
    let token = Some("hook-token");
    let hash = "b".repeat(64);
    let update = format!("{{\"old_head\":null,\"new_head\":\"{}\"}}", hash);

    let admitted = |action: &str| -> Vec<String> {
        hooks
            .recorded()
            .into_iter()
            .filter(|request| request.path == "/admission")
            .map(|request| String::from_utf8_lossy(&request.body).to_string())
            .filter(|body| body.contains(&format!("\"action\":\"{}\"", action)))
            .collect()
    };

    // The control: a valid name reaches the hook on both routes, so the silence below is the
    // parse's doing, not a hook that is never asked.
    let (status, body) =
        http_send_json_as(&server.url, "POST", "/v1/pallets/feature/x", &update, token);
    assert!(!status.starts_with("HTTP/1.1 404"), "{} / {}", status, body);
    let status = http_status(
        &server.url,
        "DELETE",
        &format!("/v1/pallets/feature/x?old_head={}", hash),
        token,
    );
    assert!(!status.starts_with("HTTP/1.1 404"), "{}", status);
    let updates = admitted("ref_update");
    assert!(updates.len() == 1 && updates[0].contains("\"pallet\":\"feature/x\""), "{:?}", updates);
    let deletes = admitted("ref_delete");
    assert!(deletes.len() == 1 && deletes[0].contains("\"pallet\":\"feature/x\""), "{:?}", deletes);
    let (status, body) = http_send_json_as(
        &server.url,
        "POST",
        "/v1/holds/feature/x",
        &format!("{{\"candidates\":[\"{}\"]}}", hash),
        token,
    );
    assert!(!status.starts_with("HTTP/1.1 404"), "{} / {}", status, body);
    let held =
        |pallet: &str| admitted("read").into_iter().filter(|body| body.contains(pallet)).count();
    assert_eq!(held("\"pallet\":\"feature/x\""), 1, "{:?}", admitted("read"));

    for tail in
        ["feature/..", "..%2Fmain", "feature/./x", "feature/X", "feature//x", "feature/x/", "/main"]
    {
        let (status, body) = http_send_json_as(
            &server.url,
            "POST",
            &format!("/v1/pallets/{}", tail),
            &update,
            token,
        );
        assert!(status.starts_with("HTTP/1.1 422"), "update {}: {} / {}", tail, status, body);
        let status = http_status(
            &server.url,
            "DELETE",
            &format!("/v1/pallets/{}?old_head={}", tail, hash),
            token,
        );
        assert!(status.starts_with("HTTP/1.1 422"), "delete {}: {}", tail, status);
        let (status, body) = http_send_json_as(
            &server.url,
            "POST",
            &format!("/v1/holds/{}", tail),
            &format!("{{\"candidates\":[\"{}\"]}}", hash),
            token,
        );
        assert!(status.starts_with("HTTP/1.1 422"), "holds {}: {} / {}", tail, status, body);
    }
    assert_eq!(
        admitted("ref_update").len(),
        1,
        "a refused name was put to the hook: {:?}",
        admitted("ref_update")
    );
    assert_eq!(
        admitted("ref_delete").len(),
        1,
        "a refused name was put to the hook: {:?}",
        admitted("ref_delete")
    );
    assert_eq!(held("\"pallet\""), 1, "a refused name was put to the hook: {:?}", admitted("read"));

    for (method, path) in [("POST", "/v1/pallets/"), ("POST", "/v1/holds/")] {
        let (status, body) = http_send_json_as(&server.url, method, path, &update, token);
        assert!(status.starts_with("HTTP/1.1 404"), "{} {}: {} / {}", method, path, status, body);
    }
    let status =
        http_status(&server.url, "DELETE", &format!("/v1/pallets/?old_head={}", hash), token);
    assert!(status.starts_with("HTTP/1.1 404"), "{}", status);
}

/// FORK-580: reads are put to the admission hook too. A clone is asked as `read` and `fetch`, the
/// config file's `admission_cache_secs` reaches the server (at 0 every read is asked, where the
/// default of 60 would answer the second from the cache), a policy that denies `fetch` alone
/// still answers the handshake but fails the clone with its reason, and a caller the hook
/// suspends outright can no longer clone either.
#[test]
fn reads_reach_the_admission_hook_and_a_suspended_caller_cannot_fetch() {
    let area = TestArea::new("hooks-reads");
    let hooks = HookServer::start();
    let server = start_hooked_server_with(
        &area,
        &hooks,
        "a shared hook secret",
        "admission_cache_secs = 0\n",
    );

    prepare_warehouse(&area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "hook-token"]));
    area.write_file("a/readme.txt", "hello reads\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a parcel to fetch"]));
    assert_success(&area.forklift("a", &["lift"]));

    let actions = || -> Vec<String> {
        hooks
            .recorded()
            .into_iter()
            .filter(|request| request.path == "/admission")
            .map(|request| String::from_utf8_lossy(&request.body).to_string())
            .collect()
    };
    let asked = |action: &str| {
        actions().iter().filter(|body| body.contains(&format!("\"action\":\"{}\"", action))).count()
    };

    let reads = asked("read");
    for _ in 0..2 {
        let status = http_status(&server.url, "GET", "/v1/warehouse", Some("hook-token"));
        assert!(status.starts_with("HTTP/1.1 200"), "{}", status);
    }
    assert_eq!(
        asked("read"),
        reads + 2,
        "admission_cache_secs = 0 did not reach the server: {:?}",
        actions()
    );

    assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "hook-token"]));
    assert!(asked("fetch") > 0, "a clone fetched nothing through the hook: {:?}", actions());

    hooks.refuse_fetch.store(true, std::sync::atomic::Ordering::SeqCst);
    let status = http_status(&server.url, "GET", "/v1/warehouse", Some("hook-token"));
    assert!(
        status.starts_with("HTTP/1.1 200"),
        "a policy denying fetch alone refused the handshake: {}",
        status
    );
    let paused = area.forklift(".", &["clone", &server.url, "p", "--token", "hook-token"]);
    assert!(!paused.status.success(), "a clone whose fetches the admission hook denies must fail");
    assert!(stderr(&paused).contains("fetches are paused for this plan"), "{}", stderr(&paused));
    hooks.refuse_fetch.store(false, std::sync::atomic::Ordering::SeqCst);

    hooks.admit.store(false, std::sync::atomic::Ordering::SeqCst);
    let refused = area.forklift(".", &["clone", &server.url, "c", "--token", "hook-token"]);
    assert!(!refused.status.success(), "a clone the admission hook denies must fail");
    assert!(stderr(&refused).contains("quota is exhausted"), "{}", stderr(&refused));
}

#[test]
fn an_unreachable_authentication_hook_fails_closed() {
    let area = TestArea::new("hooks-closed");

    let root = area.path("server-root");
    let prepared =
        server_command().args(["prepare", "--root", root.to_str().unwrap()]).output().unwrap();
    assert!(prepared.status.success());

    // A hook URL nothing listens on: every authentication must be refused — an
    // unreachable authorizer is a closed door, never an open one.
    area.write_file(
        "hooks.toml",
        &format!(
            "root = '{}'\naddr = \"127.0.0.1:0\"\n\n[hooks]\n\
        authentication_url = \"http://127.0.0.1:9/auth\"\nauthentication_secret = \"s\"\n",
            root.to_str().unwrap()
        ),
    );

    let server = Server::spawn(
        vec![
            "serve".to_string(),
            "--config".to_string(),
            area.path("hooks.toml").to_str().unwrap().to_string(),
        ],
        None,
    );

    prepare_warehouse(&area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "any-token"]));
    area.write_file("a/readme.txt", "hello\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "parcel"]));

    let refused = area.forklift("a", &["lift"]);
    assert!(!refused.status.success(), "an unreachable authentication hook must fail closed");
    assert!(
        stderr(&refused).contains("authentication service is unavailable"),
        "{}",
        stderr(&refused)
    );
}

#[test]
fn resolution_is_server_mediated_and_degrades_to_pseudonyms() {
    let area = TestArea::new("hooks-resolve");
    let hooks = HookServer::start();
    let secret = "a shared resolution secret";

    // A server whose only hook is resolution — the directory a provider runs. The
    // client never talks to it directly; it asks the server, which asks the directory
    // (§8.12: server-mediated so the resolution policy is enforced, not advisory).
    let root = area.path("server-root");
    let prepared =
        server_command().args(["prepare", "--root", root.to_str().unwrap()]).output().unwrap();
    assert!(prepared.status.success());

    area.write_file(
        "resolve.toml",
        &format!(
            "root = '{}'\naddr = \"127.0.0.1:0\"\n\n[hooks]\n\
        resolution_url = \"{}/resolve\"\nresolution_secret = \"{}\"\n",
            root.to_str().unwrap(),
            hooks.url,
            secret
        ),
    );

    let server = Server::spawn(
        vec![
            "serve".to_string(),
            "--config".to_string(),
            area.path("resolve.toml").to_str().unwrap().to_string(),
        ],
        None,
    );

    // A warehouse with a local office and this server as its remote.
    prepare_warehouse(&area, "a", &server.url);
    assert_success(&area.forklift("a", &["office", "enroll"]));
    area.write_file("a/readme.txt", "hello\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a parcel"]));

    // The display name never touches the chain — it can only come from the directory,
    // reached through the server.
    let history = area.forklift("a", &["history"]);
    assert_success(&history);
    assert!(stdout(&history).contains("Remote Tester <tester@forklift>"), "{}", stdout(&history));

    let listed = area.forklift("a", &["office", "list"]);
    assert_success(&listed);
    assert!(stdout(&listed).contains("tester@forklift (Remote Tester)"), "{}", stdout(&listed));

    // What reached the directory was a signed *resolution* hook request from the
    // server (not the client), naming the ids to resolve.
    let resolve = hooks.wait_for("/resolve", "tester@forklift");
    assert_eq!(resolve.hook, "resolution");
    assert_signed(&resolve, secret);

    // The hook's answer cap scales with the identifiers asked for, so the server bounds that
    // count — distinct identifiers, since a repeated one is asked about once.
    let many: Vec<String> = (0..=forklift_core::model::remote::MAX_RESOLVE_IDENTIFIERS)
        .map(|i| format!("op-{}", i))
        .collect();
    let (status, body) = http_post_json(
        &server.url,
        "/v1/resolve",
        &serde_json::json!({ "identifiers": many }).to_string(),
    );
    assert!(status.contains("422"), "{} {}", status, body);
    assert!(
        body.contains(&format!(
            "names {} distinct identifiers",
            forklift_core::model::remote::MAX_RESOLVE_IDENTIFIERS + 1
        )),
        "{}",
        body
    );

    let repeated = vec!["tester@forklift"; 20_000];
    let (status, body) = http_post_json(
        &server.url,
        "/v1/resolve",
        &serde_json::json!({ "identifiers": repeated }).to_string(),
    );
    assert!(status.contains("200"), "a repeated identifier counts once: {} {}", status, body);
    assert!(body.contains("Remote Tester"), "{}", body);

    // This directory names tester@forklift whatever it is asked; a request that did not ask about
    // that identifier gets the name it did ask about (so the answer was read) and not that one.
    let (status, body) = http_post_json(
        &server.url,
        "/v1/resolve",
        &serde_json::json!({ "identifiers": ["someone-else"] }).to_string(),
    );
    assert!(status.contains("200"), "{} {}", status, body);
    assert!(body.contains("Someone Else"), "the directory's answer was read: {}", body);
    assert!(
        !body.contains("Remote Tester"),
        "a name nobody asked about reaches the client: {}",
        body
    );

    // Resolution never fails a command: point the remote at a dead port and history
    // degrades to the pseudonymous id instead of erroring.
    assert_success(&area.forklift("a", &["config", "set", "remote.url", "http://127.0.0.1:9"]));
    let history = area.forklift("a", &["history"]);
    assert_success(&history);
    assert!(!stdout(&history).contains("Remote Tester"), "{}", stdout(&history));
    assert!(stdout(&history).contains("tester@forklift"), "{}", stdout(&history));
}

/// The resolve request limit is part of the request's contract, so a server with no directory
/// configured enforces it too: a client cannot pass against one server and fail against another.
#[test]
fn a_server_without_a_resolution_hook_still_bounds_resolve_identifiers() {
    let area = TestArea::new("resolve-limit-no-hook");
    let server = Server::start(&area, None);

    let many: Vec<String> = (0..=forklift_core::model::remote::MAX_RESOLVE_IDENTIFIERS)
        .map(|i| format!("op-{}", i))
        .collect();
    let (status, body) = http_post_json(
        &server.url,
        "/v1/resolve",
        &serde_json::json!({ "identifiers": many }).to_string(),
    );
    assert!(status.contains("422"), "{} {}", status, body);

    let (status, body) = http_post_json(
        &server.url,
        "/v1/resolve",
        &serde_json::json!({ "identifiers": ["op-1"] }).to_string(),
    );
    assert!(status.contains("200") && body.contains("\"names\":{}"), "{} {}", status, body);
}

#[test]
fn delta_bundle_reconstructs_a_files_many_versions() {
    let area = TestArea::new("delta-bundle");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);

    // A largish text file that evolves through many small edits — exactly what deltas are
    // for: the bundle should move each change, not re-ship the whole file every version.
    let version = |v: usize| -> String {
        (0..400)
            .map(|i| {
                if i == 0 {
                    format!("VERSION {}\n", v)
                } else {
                    format!("line {} lorem ipsum dolor sit amet consectetur\n", i)
                }
            })
            .collect::<String>()
    };

    area.write_file("a/big.txt", &version(1));
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "v1"]));

    for v in 2..=8 {
        area.write_file("a/big.txt", &version(v));
        assert_success(&area.forklift("a", &["load", "big.txt"]));
        assert_success(&area.forklift("a", &["stack", "-m", &format!("v{}", v)]));
    }

    assert_success(&area.forklift("a", &["lift"]));

    // The bundle build reports deltas — the successive versions were stored as differences.
    let bundle = server.rebuild_bundle(&area);
    let out = stdout(&bundle);
    assert!(
        out.contains("delta(s)") && !out.contains("0 delta(s)"),
        "the bundle should contain deltas: {}",
        out
    );

    // Clone: the client imports the *delta* bundle, reconstructs every version against
    // its base, and lands the latest content — proof the delta round-trip is correct. Every
    // object is hash-verified on import, so a bad delta would fail here (or leave a loose
    // fetch); "0 object(s) fetched loose" confirms the whole closure came from the bundle.
    let franchised = area.forklift(".", &["clone", &server.url, "b"]);
    assert_success(&franchised);
    assert!(
        stdout(&franchised).contains("Imported the remote's bundle"),
        "{}",
        stdout(&franchised)
    );
    assert!(stdout(&franchised).contains("0 object(s) fetched loose"), "{}", stdout(&franchised));

    assert_eq!(area.read_file("b/big.txt"), version(8));

    // The clone is a clean, fully-verifiable warehouse with the full history.
    let status = area.forklift("b", &["stocktake"]);
    assert_success(&status);
    assert!(stdout(&status).contains("matches the inventory"), "{}", stdout(&status));

    let history = stdout(&area.forklift("b", &["history"]));
    assert!(history.contains("v1") && history.contains("v8"), "{}", history);
}

/// A sync walks the *gap* between the heads, not the length of history.
///
/// The old walk descended every parcel back to the genesis on every `lower`, skipping only
/// the *fetch* of objects it already had — and re-probing the remote for the signature of
/// every unsigned parcel, since "no sidecar here" is indistinguishable from "not fetched
/// yet". It now stops at any parcel already reachable from a local ref head, whose closure
/// was proven complete when that ref moved.
///
/// Driven through `fetch_history` directly, because the bound is invisible from the CLI:
/// the wasted work was local walking, not bytes on the wire.
#[test]
fn a_sync_walks_the_gap_between_the_heads_not_the_history() {
    let area = TestArea::new("bounded-lower");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);

    // A history worth not re-walking.
    for version in 0..6 {
        area.write_file("a/code.txt", &format!("v{}\n", version));
        assert_success(&area.forklift("a", &["load", "."]));
        assert_success(&area.forklift("a", &["stack", "-m", &format!("parcel {}", version)]));
    }

    assert_success(&area.forklift("a", &["lift"]));

    // B clones the whole history, so its ref head has a complete closure.
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    // One more parcel on the remote.
    area.write_file("a/code.txt", "the new segment\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "the new segment"]));
    assert_success(&area.forklift("a", &["lift"]));

    let remote_head = std::fs::read_to_string(area.path("server-root/.forklift/pallets/main"))
        .unwrap()
        .trim()
        .to_string();

    let sync = |head: &str| -> forklift_core::util::remote_utils::FetchStats {
        // A current-thread runtime: `fetch_history` spawns its transfers, and the storage
        // scope is a thread-local, so the tasks must stay on this thread.
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("b"));
        let client =
            forklift_core::util::remote_utils::RemoteClient::new(&server.url, None).unwrap();

        runtime
            .block_on(forklift_core::util::remote_utils::fetch_history(
                &client,
                head,
                &Progress::NONE,
            ))
            .expect("fetch")
    };

    // Seven parcels behind it, and it walks the one that is new.
    assert_eq!(sync(&remote_head).walked_parcels, 1, "a sync must walk only the gap");

    // An interrupted sync is still healed. B's ref has not moved, so the parcel the fetch
    // above stored sits *above* the bound: deleting it leaves a gap the next sync re-walks
    // and re-fetches, exactly as the unbounded walk did.
    let stored =
        area.path(&format!("b/.forklift/objects/{}/{}", &remote_head[0..2], &remote_head[2..]));
    assert!(stored.exists(), "the earlier fetch stored the new parcel");
    forklift_core::util::file_utils::remove_file(&stored).unwrap();

    let healed = sync(&remote_head);
    assert_eq!(healed.walked_parcels, 1, "the un-referenced parcel is still walked");
    assert!(healed.fetched_objects >= 1, "an interrupted sync above the bound is healed");

    // Once the ref has moved, an up-to-date sync walks nothing at all.
    assert_success(&area.forklift("b", &["lower"]));
    assert_eq!(sync(&remote_head).walked_parcels, 0, "an up-to-date sync walks nothing");
}

/// The head parcel hash of a pallet in a warehouse under the area.
fn pallet_head(area: &TestArea, dir: &str, pallet: &str) -> String {
    area.read_file(&format!("{}/.forklift/pallets/{}", dir, pallet)).trim().to_string()
}

/// Whether a loose object is present in a warehouse's store (bays share it).
fn object_present(area: &TestArea, dir: &str, hash: &str) -> bool {
    object_store_path(area, dir, hash).exists()
}

/// The hash of a recipe's first chunk, read from a warehouse's own store (for asserting a chunk's
/// presence/absence over the wire).
fn recipe_first_chunk(area: &TestArea, dir: &str, recipe_hash: &str) -> String {
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(dir));
    forklift_core::util::object_utils::load_recipe(recipe_hash)
        .expect("load the recipe")
        .chunks
        .first()
        .expect("the recipe has at least one chunk")
        .hash
        .clone()
}

#[test]
fn a_sparse_franchise_fetches_only_the_scoped_subtree() {
    // The headline: `clone --only src/api` fetches the whole signed history but only the
    // content under src/api. The in-scope subtree and blob land; the out-of-scope subtree and a
    // top-level out-of-scope file are never downloaded — sealed by the hash the spine commits.
    let area = TestArea::new("sparse-clone");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    area.write_file("dev/top.txt", "top v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let api_tree = path_object_hash(&area, "dev", &head, "src/api");
    let api_blob = path_object_hash(&area, "dev", &head, "src/api/a.txt");
    let web_tree = path_object_hash(&area, "dev", &head, "src/web");
    let web_blob = path_object_hash(&area, "dev", &head, "src/web/w.txt");
    let top_blob = path_object_hash(&area, "dev", &head, "top.txt");

    let franchised = area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]);
    assert_success(&franchised);
    assert!(stdout(&franchised).contains("Sparse"), "{}", stdout(&franchised));

    // The working tree materializes only the in-scope subtree.
    assert_eq!(area.read_file("sparse/src/api/a.txt"), "api v1\n");
    assert!(!area.path("sparse/src/web").exists(), "out-of-scope subtree must not materialize");
    assert!(!area.path("sparse/top.txt").exists(), "out-of-scope file must not materialize");

    // The in-scope objects are present; the out-of-scope objects were never fetched.
    assert!(
        object_present(&area, "sparse", &api_tree),
        "the in-scope subtree object must be present"
    );
    assert!(object_present(&area, "sparse", &api_blob), "the in-scope blob must be present");
    assert!(
        !object_present(&area, "sparse", &web_tree),
        "the out-of-scope subtree object must be sealed, not fetched"
    );
    assert!(
        !object_present(&area, "sparse", &web_blob),
        "the out-of-scope blob must be sealed, not fetched"
    );
    assert!(
        !object_present(&area, "sparse", &top_blob),
        "the out-of-scope top-level file must be sealed, not fetched"
    );

    // The full signed history is present regardless of content scope.
    let history = area.forklift("sparse", &["history"]);
    assert_success(&history);
    assert!(stdout(&history).contains("base"), "{}", stdout(&history));

    // The store reports itself sparse; the checkout is clean.
    let scope = area.forklift("sparse", &["--json", "scope"]);
    assert_success(&scope);
    let scope_json: serde_json::Value = serde_json::from_str(&stdout(&scope)).unwrap();
    assert_eq!(
        scope_json["data"]["fetch_scope"],
        serde_json::json!(["src/api"]),
        "{}",
        stdout(&scope)
    );
    assert_eq!(
        scope_json["data"]["checkout_scope"],
        serde_json::json!(["src/api"]),
        "{}",
        stdout(&scope)
    );

    let stocktake = area.forklift("sparse", &["stocktake"]);
    assert_success(&stocktake);
    assert!(stdout(&stocktake).contains("matches the inventory"), "{}", stdout(&stocktake));

    // In-scope work stacks and lifts back to the origin, without ever needing the sealed content.
    std::fs::write(area.path("sparse/src/api/a.txt"), "api v2 from sparse\n").unwrap();
    let diff = area.forklift("sparse", &["diff"]);
    assert_success(&diff);
    assert!(stdout(&diff).contains("api v2"), "{}", stdout(&diff));

    assert_success(&area.forklift("sparse", &["load", "."]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "sparse edits api"]));

    let lifted = area.forklift("sparse", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted"), "{}", stdout(&lifted));

    // The origin now serves the in-scope edit to a full clone.
    assert_success(&area.forklift(".", &["clone", &server.url, "full"]));
    assert_eq!(area.read_file("full/src/api/a.txt"), "api v2 from sparse\n");
    assert_eq!(
        area.read_file("full/src/web/w.txt"),
        "web v1\n",
        "the sealed sibling is intact on the origin"
    );
}

#[test]
fn a_sparse_franchise_degrades_touches_to_unknown_out_of_scope() {
    // The query engine's sparse degrade (§9.4c Finding 3), end to end: a `--touches`
    // predicate whose confirming diff needs a tree the sparse clone never fetched reads
    // Unknown for that parcel — never an error — and is counted in `scope.out_of_scope`;
    // the parcel simply does not match. The same predicate against an in-scope path on the
    // very same sparse clone still matches normally.
    let area = TestArea::new("sparse-query-touches");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));

    area.write_file("dev/docs/readme.md", "docs v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    let docs_stack = area.forklift("dev", &["--json", "stack", "-m", "touch docs"]);
    assert_success(&docs_stack);
    let docs_parcel: serde_json::Value = serde_json::from_str(&stdout(&docs_stack)).unwrap();
    let docs_parcel = docs_parcel["data"]["parcel"].as_str().unwrap().to_string();

    area.write_file("dev/src/api/b.txt", "api v2\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    let src_stack = area.forklift("dev", &["--json", "stack", "-m", "touch src"]);
    assert_success(&src_stack);
    let src_parcel: serde_json::Value = serde_json::from_str(&stdout(&src_stack)).unwrap();
    let src_parcel = src_parcel["data"]["parcel"].as_str().unwrap().to_string();

    assert_success(&area.forklift("dev", &["lift"]));

    // A sparse clone scoped to src/api only: the full signed history lands, but docs/ is
    // never fetched.
    let franchised = area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]);
    assert_success(&franchised);
    assert!(stdout(&franchised).contains("Sparse"), "{}", stdout(&franchised));

    // `--touches docs/readme.md` cannot confirm the docs-touching parcel: resolving a file
    // path (not just a bare directory prefix) needs to descend into the `docs/` subtree
    // object itself to list its files, and that subtree was never fetched by the sparse
    // clone. It must degrade to Unknown rather than error — the parcel does not match, the
    // walk still succeeds, and the degrade is counted.
    let touches_docs = area.forklift("sparse", &["--json", "query", "--touches", "docs/readme.md"]);
    assert_success(&touches_docs);
    let report: serde_json::Value = serde_json::from_str(&stdout(&touches_docs)).unwrap();
    assert_eq!(report["ok"], true);
    let matched: std::collections::HashSet<String> = report["data"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["parcel"].as_str().unwrap().to_string())
        .collect();
    assert!(
        !matched.contains(&docs_parcel),
        "the docs-touching parcel must not match on a clone that never fetched docs/: {}",
        stdout(&touches_docs)
    );
    assert!(
        report["data"]["scope"]["out_of_scope"].as_u64().unwrap() > 0,
        "the sparse degrade must be counted in scope.out_of_scope: {}",
        stdout(&touches_docs)
    );
    assert!(
        report["data"]["scope"]["fetch_scope"].is_array(),
        "scope.fetch_scope must be present on a sparse warehouse: {}",
        stdout(&touches_docs)
    );

    // The in-scope path still matches correctly on the same sparse clone.
    let touches_src = area.forklift("sparse", &["--json", "query", "--touches", "src"]);
    assert_success(&touches_src);
    let report: serde_json::Value = serde_json::from_str(&stdout(&touches_src)).unwrap();
    let matched: std::collections::HashSet<String> = report["data"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["parcel"].as_str().unwrap().to_string())
        .collect();
    assert!(
        matched.contains(&src_parcel),
        "an in-scope --touches must still match on the sparse clone: {}",
        stdout(&touches_src)
    );
}

#[test]
fn a_partial_clone_missing_an_unrelated_boundary_head_still_audits_and_reads_the_parcel_as_vouched()
{
    // The presence guard, end to end: a distrust boundary can name a head this store never has
    // at all, and that absent head must never turn a parcel a *present* boundary head already
    // vouches for into "unresolved" — let alone "suspect" — nor make `audit` refuse it, even
    // though `audit_utils`'s own gap-tolerance is any-gap, not narrowed to interior gaps (see
    // `audit_utils::verify_pallet_history`'s `boundary_gap` doc: an absent head can genuinely
    // be the thing that would have vouched for some OTHER parcel, so the walk-wide gap flag has
    // to stay any-gap).
    //
    // What actually keeps THIS parcel vouched is that both readers ask `vouched` before they
    // ask about gaps: `QueryContext::fill_boundary` asks it before `resolvable`, and
    // `verify_pallet_history`'s `DistrustBoundary` arm consults `unresolved_head` only when
    // `vouched` is false. The agent's main-line parcel is vouched by `main`'s own present
    // boundary head directly, so `vouched` answers `true` regardless of the unrelated, absent
    // `side`-pallet head elsewhere in the same boundary, and the gap is never consulted.
    //
    // Construction note (a deviation from the original sketch, which tried to manufacture
    // this by un-stacking a side-pallet parcel with `undo` *after* retiring past it): a
    // pallet that is simply never lifted is simpler, and arguably the more realistic shape
    // besides, since `office retire` snapshots *every* current pallet head regardless of
    // what's ever reached the remote: a purely local, never-pushed pallet's head lands in a
    // distrust boundary exactly the same as a published one's.
    //
    // So: a second local-only pallet ("side") supplies the boundary head that a plain
    // (non-sparse) clone of `main` alone will never even hear about, let alone fetch —
    // it is flatly absent on the clone, not merely "not reachable from here". That absence
    // is irrelevant to the agent's main-line parcel, which `main`'s own present boundary
    // head vouches for regardless — on both the origin and the clone.
    let area = TestArea::new("boundary-vouched-past-an-absent-head");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/base.txt", "base\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["office", "enroll"]));

    // Admit an agent.
    assert_success(
        &area.forklift("dev", &["config", "set", "operator.identifier", "agent@forklift"]),
    );
    let keygen = area.forklift("dev", &["profile", "keygen"]);
    assert_success(&keygen);
    let admit_args: Vec<String> = stdout(&keygen)
        .lines()
        .find(|line| line.trim_start().starts_with("office admit "))
        .expect("keygen prints the admit line")
        .split_whitespace()
        .skip(2)
        .map(str::to_string)
        .collect();
    assert_success(
        &area.forklift("dev", &["config", "set", "operator.identifier", "tester@forklift"]),
    );
    assert_success(&area.forklift(
        "dev",
        &[
            "office",
            "admit",
            &admit_args[0],
            &admit_args[1],
            &admit_args[2],
            "--agent",
            "--supervisor",
            "tester@forklift",
        ],
    ));

    // The agent's main-line parcel — this is the one whose boundary classification and audit
    // the test checks. It stays reachable from `main` throughout.
    assert_success(
        &area.forklift("dev", &["config", "set", "operator.identifier", "agent@forklift"]),
    );
    area.write_file("dev/agent-main.txt", "agent main work\n");
    assert_success(&area.forklift("dev", &["load", "agent-main.txt"]));
    let agent_stack = area.forklift("dev", &["--json", "stack", "-m", "agent main work"]);
    assert_success(&agent_stack);
    let agent_parcel: serde_json::Value = serde_json::from_str(&stdout(&agent_stack)).unwrap();
    let agent_parcel = agent_parcel["data"]["parcel"].as_str().unwrap().to_string();

    // A second, local-only pallet: its head will sit in the retirement's boundary below but
    // will never reach the remote — nothing ever lifts `side`.
    assert_success(&area.forklift("dev", &["pallet", "create", "side"]));
    area.write_file("dev/side.txt", "side work\n");
    assert_success(&area.forklift("dev", &["load", "side.txt"]));
    assert_success(&area.forklift("dev", &["stack", "-m", "side work"]));
    let side_head = std::fs::read_to_string(area.path("dev/.forklift/pallets/side"))
        .expect("the side pallet has a head")
        .trim()
        .to_string();

    // Retire the agent's key: the distrust boundary snapshots every current pallet head —
    // main's and side's alike, published or not.
    assert_success(
        &area.forklift("dev", &["config", "set", "operator.identifier", "tester@forklift"]),
    );
    // `office list` does not print users in enrollment order (it groups/sorts by
    // identifier), so the agent's key is found by identifier, not by line position.
    let listing = area.forklift("dev", &["--json", "office", "list"]);
    assert_success(&listing);
    let listing: serde_json::Value = serde_json::from_str(&stdout(&listing)).unwrap();
    let agent_key_id = listing["data"]["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|user| user["identifier"] == "agent@forklift")
        .expect("the agent is enrolled")["keys"][0]["key_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_success(&area.forklift("dev", &["office", "retire", &agent_key_id, "--offline"]));

    // Back to `main` (only it ever gets lifted; `side` and its head stay purely local).
    assert_success(&area.forklift("dev", &["shift", "main"]));

    // The origin, where the side pallet's head is still right there: the agent's main-line
    // parcel is fully resolvable, and it is — legitimately — vouched (it's one of the
    // boundary's own snapshotted heads).
    let on_origin = area.forklift("dev", &["--json", "query", "main", "--class", "agent"]);
    assert_success(&on_origin);
    let origin_report: serde_json::Value = serde_json::from_str(&stdout(&on_origin)).unwrap();
    let origin_entry = origin_report["data"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["parcel"] == agent_parcel)
        .unwrap_or_else(|| {
            panic!("no match for the agent parcel on the origin: {}", origin_report)
        });
    assert_eq!(origin_entry["author"]["trust"], "signed-revoked");
    assert_eq!(
        origin_entry["signer"]["boundary"], "vouched",
        "on the origin, where the side pallet's head is present, the agent parcel resolves \
         to its real answer: {}",
        origin_report
    );
    assert_success(&area.forklift("dev", &["audit"]));

    assert_success(&area.forklift("dev", &["lift"]));

    // A fresh clone: an ordinary (non-sparse) clone fetches only what the remote
    // actually knows about — `side` was never lifted, so its head never reaches the clone
    // at all.
    let franchised = area.forklift(".", &["clone", &server.url, "clone"]);
    assert_success(&franchised);
    assert!(
        !object_store_path(&area, "clone", &side_head).exists(),
        "the side pallet's head must genuinely be absent from the clone for this test to mean \
         anything"
    );

    // `audit` must not refuse just because *some* boundary head is missing — only when the
    // parcel under test cannot be vouched *without* it. `side`'s head never reaching the
    // clone must not stop `audit` from passing: the agent's main-line parcel is reachable from
    // main's own present boundary snapshot regardless.
    //
    // The complementary case — a boundary that genuinely *cannot* be resolved for the parcel
    // under test, where `audit` must refuse honestly rather than allege tampering — cannot be
    // built from this fixture: a shipped `office retire` always folds the audited pallet's OWN
    // current head into the boundary, so that entry is trivially present here. It is exercised
    // directly against `verify_pallet_history` in `audit_utils::tests`, and end to end by
    // `retiring_a_signer_then_lifting_only_a_replacement_pallet_refuses_instead_of_accusing`
    // below, whose audited pallet is never lifted at all.
    let audit_on_clone = area.forklift("clone", &["audit"]);
    assert!(
        audit_on_clone.status.success(),
        "a missing boundary head that this parcel's vouching does not need must never make \
         audit refuse: {}",
        stderr(&audit_on_clone)
    );
    assert!(stdout(&audit_on_clone).contains("verified"), "{}", stdout(&audit_on_clone));

    let on_clone = area.forklift("clone", &["--json", "query", "main", "--class", "agent"]);
    assert_success(&on_clone);
    let clone_report: serde_json::Value = serde_json::from_str(&stdout(&on_clone)).unwrap();
    let clone_entry = clone_report["data"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["parcel"] == agent_parcel)
        .unwrap_or_else(|| panic!("no match for the agent parcel on the clone: {}", clone_report));
    assert_eq!(clone_entry["author"]["trust"], "signed-revoked");
    assert_eq!(
        clone_entry["signer"]["boundary"], "vouched",
        "the orphaned side-pallet boundary head is absent but irrelevant: `main`'s own \
         present boundary head already vouches for the agent parcel, so an absent, unrelated \
         HEAD must not read as unresolved (let alone suspect): {}",
        clone_report
    );

    // A `signer.boundary eq suspect` predicate must not match, and `eq vouched` must (the
    // predicate only ever compares against "vouched" or "suspect" — "unresolved" is not a
    // valid comparison value at all, since an unresolved boundary reads Unknown for this leaf
    // and never matches either literal). This test no longer reaches that path at all: after
    // the vouched-first reorder BOTH the origin and the clone read "vouched" here, which is
    // the point of the fixture. The Unknown arm is covered by the distrust construction
    // further down, whose parcel is genuinely unvouched behind an absent boundary head.
    for (value, must_match) in [("suspect", false), ("vouched", true)] {
        let where_clause =
            format!(r#"{{"field":"signer.boundary","op":"eq","value":"{}"}}"#, value);
        let report = area.forklift("clone", &["--json", "query", "main", "--where", &where_clause]);
        assert_success(&report);
        let report: serde_json::Value = serde_json::from_str(&stdout(&report)).unwrap();
        let matches: std::collections::HashSet<String> = report["data"]["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["parcel"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            matches.contains(&agent_parcel),
            must_match,
            "signer.boundary eq {}: expected match = {}: {}",
            value,
            must_match,
            report
        );
    }
}

/// A damaged signature in the server's own office chain is the operator's to repair: a lift
/// over it is refused as `signature_damaged`, naming the remote's operator and no server path.
// Revert: map the user-pallet lift's office-chain refusal through `unprocessable` as it stands →
// the client is told the remedy for its own store → red.
#[test]
fn a_lift_over_a_damaged_office_signature_on_the_server_names_its_operator() {
    let area = TestArea::new("lift-server-office-sig");
    let server = Server::start(&area, None);
    std::fs::create_dir_all(area.path("w")).unwrap();
    assert_success(&area.forklift("w", &["prepare"]));
    assert_success(
        &area.forklift(
            "w",
            &["config", "set", "--global", "operator.identifier", "tester@forklift"],
        ),
    );
    area.write_file("w/app.txt", "v1\n");
    assert_success(&area.forklift("w", &["load", "."]));
    assert_success(&area.forklift("w", &["stack", "-m", "first"]));
    assert_success(&area.forklift("w", &["office", "enroll"]));
    assert_success(&area.forklift("w", &["config", "set", "remote.url", &server.url]));
    assert_success(&area.forklift("w", &["lift"]));
    drop(server);

    let office = std::fs::read_to_string(area.path("server-root/.forklift/meta/office")).unwrap();
    let office = office.trim();
    let sidecar = area
        .path("server-root/.forklift/objects")
        .join(&office[0..2])
        .join(format!("{}.sig", &office[2..]));
    assert!(sidecar.exists(), "the server holds the office head's sidecar: {}", sidecar.display());
    std::fs::write(&sidecar, b"xx").unwrap();
    let root = area.path("server-root");
    let server = Server::spawn(
        vec![
            "serve".to_string(),
            "--root".to_string(),
            root.to_str().unwrap().to_string(),
            "--addr".to_string(),
            "127.0.0.1:0".to_string(),
        ],
        None,
    );
    assert_success(&area.forklift("w", &["config", "set", "remote.url", &server.url]));
    area.write_file("w/app.txt", "v2\n");
    assert_success(&area.forklift("w", &["load", "."]));
    assert_success(&area.forklift("w", &["stack", "-m", "second"]));

    let lifted = area.forklift("w", &["--json", "lift"]);

    assert!(!lifted.status.success(), "{}{}", stdout(&lifted), stderr(&lifted));
    let value = json_of(&lifted);
    assert_eq!(value["error"]["code"], "signature_damaged", "{}", value);
    let said = value.to_string();
    assert!(said.contains("operator"), "{}", value);
    assert!(said.contains("(503)"), "the server answers its own damage as a 503: {}", value);
    assert!(
        !said.contains("server-root") && !said.contains("Restore the warehouse's objects"),
        "the server's fixed text, not its reader's: {}",
        value
    );
}

/// A lower over a metadata pallet whose ref is lost while its copy stands refuses as ref_damaged,
/// naming heal, and adopts nothing: the remote's head is never taken for a pallet never written.
// Revert: read a lost meta ref as unborn → lower adopts the remote's @tags head and succeeds, red.
#[test]
fn a_lower_over_a_lost_meta_ref_refuses_and_adopts_nothing() {
    let area = TestArea::new("lower-lost-meta");
    let server = Server::start(&area, None);
    std::fs::create_dir_all(area.path("w")).unwrap();
    assert_success(&area.forklift("w", &["prepare"]));
    assert_success(
        &area.forklift(
            "w",
            &["config", "set", "--global", "operator.identifier", "tester@forklift"],
        ),
    );
    area.write_file("w/app.txt", "v1\n");
    assert_success(&area.forklift("w", &["load", "."]));
    assert_success(&area.forklift("w", &["stack", "-m", "first"]));
    assert_success(&area.forklift("w", &["office", "enroll"]));
    assert_success(&area.forklift("w", &["tag", "create", "v1", "main"]));
    assert_success(&area.forklift("w", &["config", "set", "remote.url", &server.url]));
    assert_success(&area.forklift("w", &["lift"]));
    forklift_core::util::file_utils::remove_file(area.path("w/.forklift/meta/tags")).unwrap();

    let lowered = area.forklift("w", &["--json", "lower"]);

    assert_eq!(lowered.status.code(), Some(53), "{}{}", stdout(&lowered), stderr(&lowered));
    let value = json_of(&lowered);
    assert_eq!(value["error"]["code"], "ref_damaged", "{}", value);
    assert_eq!(value["error"]["next_step"], "forklift heal", "{}", value);
    assert!(value["error"]["message"].as_str().unwrap().contains("\"@tags\""), "{}", value);
    assert!(!area.path("w/.forklift/meta/tags").exists(), "lower must not adopt the remote's head");
}

/// A lift from a warehouse whose office ref is lost beside its trust file refuses as ref_damaged
/// before it uploads anything, its copy lost or not: a fresh remote is left with no trust anchor, rather than one with
/// no office behind it. Lower is the way out it names only where the remote holds the office.
// Revert: read the office head after the anchor's upload in `push_local_trust` → the server root
// holds a trust file. Revert: pass `true` for `lowerable` → the fresh remote's row names lower.
#[test]
fn a_lift_over_a_lost_office_ref_refuses_before_uploading_the_anchor() {
    // (name, who lifted an office to the remote first, whether the ref's copy stands, the step
    // named). A copy that stands is what heal rebuilds the ref from, so that row names heal.
    for (name, lifted_first, copy_stands, step) in [
        ("fresh remote", "", false, ""),
        ("remote holds the office", "w", false, "forklift lower"),
        ("remote holds another warehouse's office", "x", false, ""),
        ("fresh remote, the copy standing", "", true, "forklift heal"),
    ] {
        let area = TestArea::new(&format!("lift-lost-office-{}", lifted_first));
        let server = Server::start(&area, None);
        if lifted_first == "x" {
            std::fs::create_dir_all(area.path("x")).unwrap();
            assert_success(&area.forklift("x", &["prepare"]));
            assert_success(&area.forklift(
                "x",
                &["config", "set", "--global", "operator.identifier", "tester@forklift"],
            ));
            area.write_file("x/other.txt", "x\n");
            assert_success(&area.forklift("x", &["load", "."]));
            assert_success(&area.forklift("x", &["stack", "-m", "other"]));
            assert_success(&area.forklift("x", &["office", "enroll"]));
            assert_success(&area.forklift("x", &["config", "set", "remote.url", &server.url]));
            assert_success(&area.forklift("x", &["lift"]));
        }
        std::fs::create_dir_all(area.path("w")).unwrap();
        assert_success(&area.forklift("w", &["prepare"]));
        assert_success(&area.forklift(
            "w",
            &["config", "set", "--global", "operator.identifier", "tester@forklift"],
        ));
        area.write_file("w/app.txt", "v1\n");
        assert_success(&area.forklift("w", &["load", "."]));
        assert_success(&area.forklift("w", &["stack", "-m", "first"]));
        assert_success(&area.forklift("w", &["office", "enroll"]));
        assert_success(&area.forklift("w", &["config", "set", "remote.url", &server.url]));
        if lifted_first == "w" {
            assert_success(&area.forklift("w", &["lift"]));
        }
        forklift_core::util::file_utils::remove_file(area.path("w/.forklift/meta/office")).unwrap();
        if !copy_stands {
            forklift_core::util::file_utils::remove_file(area.path("w/.forklift/meta-copy/office"))
                .unwrap();
        }

        let lifted = area.forklift("w", &["--json", "lift"]);

        assert_eq!(
            lifted.status.code(),
            Some(53),
            "{}: {}{}",
            name,
            stdout(&lifted),
            stderr(&lifted)
        );
        let value = json_of(&lifted);
        assert_eq!(value["error"]["code"], "ref_damaged", "{}: {}", name, value);
        assert_eq!(value["error"]["next_step"].as_str().unwrap_or(""), step, "{}: {}", name, value);
        let message = value["error"]["message"].as_str().unwrap();
        match copy_stands {
            true => assert!(
                message.contains("is lost: its file is missing, and its copy"),
                "{}: {}",
                name,
                value
            ),
            false => assert!(message.contains("Nothing was lifted."), "{}: {}", name, value),
        }
        assert_eq!(message.contains("by hand"), step.is_empty(), "{}: {}", name, value);
        assert_eq!(
            area.path("server-root/.forklift/trust").exists(),
            !lifted_first.is_empty(),
            "{}: no anchor reaches a fresh remote",
            name
        );
    }
}

/// Construction T (PR #121 round 2): the trust-arm honest refusal, reproduced end to end
/// against the ORIGIN SERVER from two entirely ordinary commands — `office enroll`,
/// `pallet create`, `lift` — never a hand-built fixture and never a deleted object. This is the
/// direct falsifier of PR #121 round 1's interior-only narrowing: under that narrowing this
/// exact, unremarkable sequence made the origin ACCUSE a genuinely pre-trust, legacy parcel of
/// tampering, and the defect was not confined to clones or the AWS Lambda head — it fired here
/// from the origin server itself, round-tripped through two ordinary commands.
///
/// `w` stacks three unsigned parcels on `main` (U1 <- U2 <- U3, no office yet), enrolls with no
/// remote configured (`office enroll`'s boundary is then purely local: exactly `[U3]`, per
/// `commands/office.rs`'s `enroll`), then creates pallet "feature" at U1 — an OLDER ancestor of
/// `main`'s current head, not `main`'s head itself. Only now is a fresh remote configured, and
/// `lift` (current pallet: "feature") uploads U1's own closure, which does NOT include U2 or U3
/// (they are U1's descendants, not its ancestors).
///
/// `push_local_trust` (`remote_utils.rs`) sends only the anchor DTO; the server's `put_trust`
/// (`forklift-server/src/server.rs`) writes it with no presence check on any boundary head. So
/// the server ends up holding `anchor.boundary = [U3]` with U3 itself absent — a HEAD gap. When
/// the "feature" ref update is then audited server-side
/// (`verify_pallet_history(U1, anchor, office_state, None)`), U1 is unsigned (pre-office) and
/// the boundary walk cannot even start (its one entry, U3, is absent) — under any-gap semantics
/// the server refuses honestly, naming U3; under the reverted interior-only narrowing it would
/// accuse U1 of tampering instead, because a head-only gap never set `boundary_gap` there.
///
/// Resolution: lifting `main` too (its own closure includes U1, U2 and U3) puts U3 on the
/// server. Retrying the very same `feature` lift then succeeds — the identical command that
/// just refused — and a fresh clone cloned from the server afterwards audits `main` as
/// fully legacy: the definitive, resolved answer.
#[test]
fn enrolling_then_lifting_to_a_fresh_remote_with_an_unlifted_other_pallet_refuses_instead_of_accusing()
 {
    let area = TestArea::new("construction-t");
    let server = Server::start(&area, None);

    // `w` is prepared with NO remote configured yet — `office enroll` below must see no
    // remote and skip the remote-heads union entirely, so the boundary is exactly `[U3]`.
    std::fs::create_dir_all(area.path("w")).unwrap();
    assert_success(&area.forklift("w", &["prepare"]));
    assert_success(
        &area.forklift(
            "w",
            &["config", "set", "--global", "operator.identifier", "tester@forklift"],
        ),
    );

    // U1, U2, U3: three unsigned, pre-office stacks on `main`.
    area.write_file("w/app.txt", "v1\n");
    assert_success(&area.forklift("w", &["load", "."]));
    assert_success(&area.forklift("w", &["stack", "-m", "U1"]));
    let u1 = pallet_head(&area, "w", "main");

    area.write_file("w/app.txt", "v2\n");
    assert_success(&area.forklift("w", &["load", "."]));
    assert_success(&area.forklift("w", &["stack", "-m", "U2"]));

    area.write_file("w/app.txt", "v3\n");
    assert_success(&area.forklift("w", &["load", "."]));
    assert_success(&area.forklift("w", &["stack", "-m", "U3"]));
    let u3 = pallet_head(&area, "w", "main");

    assert_success(&area.forklift("w", &["office", "enroll"]));
    let anchor_boundary = area.read_file("w/.forklift/trust");
    assert!(
        anchor_boundary.contains(&format!("boundary = [\"{}\"]", u3)),
        "the fixture requires the boundary to be exactly [U3]: {}",
        anchor_boundary
    );

    // "feature" starts at U1 — an ancestor of `main`'s current head, not the head itself — so
    // lifting it never touches U2 or U3.
    assert_success(&area.forklift("w", &["pallet", "create", "feature", &u1]));

    // The remote is configured only now, AFTER enroll: it plays no part in the boundary.
    assert_success(&area.forklift("w", &["config", "set", "remote.url", &server.url]));

    let first_lift = area.forklift("w", &["lift"]);
    let out = format!("{}{}", stdout(&first_lift), stderr(&first_lift));

    println!("CONSTRUCTION T, first lift: exit = {:?}\n{}", first_lift.status.code(), out.trim());

    assert!(
        !first_lift.status.success(),
        "the origin server must refuse: it cannot resolve the trust boundary for U1. output: {}",
        out
    );
    assert!(
        !out.to_lowercase().contains("tampered"),
        "no tampering accusation is expected — the server never proved U1 was stacked after \
        trust, it simply cannot resolve the boundary. output: {}",
        out
    );
    assert!(out.contains(&u1), "names the parcel under audit {}: {}", u1, out);
    assert!(out.contains(&u3), "names the missing boundary parcel {}: {}", u3, out);

    // Resolution: lift `main` too, so U3 (and U2) reach the server.
    assert_success(&area.forklift("w", &["shift", "main"]));
    assert_success(&area.forklift("w", &["lift"]));

    // The identical command that just refused now succeeds.
    assert_success(&area.forklift("w", &["shift", "feature"]));
    let second_lift = area.forklift("w", &["lift"]);
    assert!(
        second_lift.status.success(),
        "with U3 now on the server, the same lift must succeed: {}",
        stderr(&second_lift)
    );

    // The definitive, resolved answer: a fresh clone cloned from the server now audits
    // `main` as fully legacy.
    let franchised = area.forklift(".", &["clone", &server.url, "clone"]);
    assert_success(&franchised);
    let audit_on_clone = area.forklift("clone", &["audit"]);
    assert_success(&audit_on_clone);
    assert!(
        stdout(&audit_on_clone).contains("3 legacy parcel(s) predate trust and are unsigned"),
        "{}",
        stdout(&audit_on_clone)
    );
}

/// Construction D (PR #121 round 2) — the distrust-arm twin of Construction T above, and a
/// REGRESSION rather than a fresh defect: `main`'s own `unresolved_head` already returned the
/// first of ALL absent references (confirmed by reading
/// `git show main:crates/forklift-core/src/util/audit_utils.rs`), so this exact sequence was
/// already handled soundly before PR #121 round 1 narrowed it to interior-only gaps.
///
/// `w` is trusted, with admin `admin@forklift` and agent key `A`. `side` is created from
/// `main`'s current head (call it M1); as `A`, two parcels are stacked on `side`: A0, then A1
/// (`side`'s new head). Back on `main` (still at M1, untouched), the admin retires `A`:
/// `revocation_boundary` (`commands/office.rs`) snapshots every LOCAL pallet head at that
/// moment — `main`'s M1 and `side`'s A1 — so `A.distrust_boundary = [M1, A1]`. A THIRD pallet,
/// "tmp", is then created at A0 (an ancestor of A1, not A1 itself) and lifted: the office
/// parcel and "tmp" (closure of A0) reach the server, but `side` — and so A1 — never do.
///
/// M1 being present is irrelevant to A0: reachability only ever follows `.parents` (backward),
/// and A0 is a DESCENDANT of M1 (on a branch M1 never leads to), not an ancestor, so a present
/// M1 can never vouch for it either way. A1 is the entry that would matter — A0 is its direct
/// parent — and it is exactly the one absent, a HEAD gap the walk cannot see past. Server-side,
/// `verify_pallet_history(A0, anchor, office_state, None)` classifies A0 as
/// `Verdict::DistrustBoundary(A)`; `vouched` reads `false` (M1's own ancestry never reaches A0);
/// under any-gap semantics `unresolved_head` names the absent A1 and the server refuses
/// honestly; under the reverted interior-only narrowing, A1's absence is a head-only gap that
/// never lands in `interior_gaps`, so `unresolved_head` reports `None` and the server accuses
/// A0 of tampering instead — a genuinely pre-revocation parcel branded a forged backdate.
///
/// Resolution: lifting `side` (bringing A1, and so A0's presence via A1's own ancestry, fully
/// onto the server) and retrying the identical `tmp` lift succeeds. A clone made scoped
/// to "tmp" alone fetches A1 as the boundary its take's verdict needs; with A1 removed again it
/// reads A0 as `unresolved`, and fetching A1's history directly
/// into that same clone (`remote_utils::fetch_history`, the in-process idiom used elsewhere in
/// this file) flips the SAME query's answer to `vouched` — the resolved, definitive read.
#[test]
fn retiring_a_signer_then_lifting_only_a_replacement_pallet_refuses_instead_of_accusing() {
    let area = TestArea::new("construction-d");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "w", &server.url);
    assert_success(
        &area
            .forklift("w", &["config", "set", "--global", "operator.identifier", "admin@forklift"]),
    );

    area.write_file("w/base.txt", "base\n");
    assert_success(&area.forklift("w", &["load", "."]));
    assert_success(&area.forklift("w", &["stack", "-m", "base"]));
    assert_success(&area.forklift("w", &["office", "enroll"]));
    assert_success(&area.forklift("w", &["lift"]));
    let m1 = pallet_head(&area, "w", "main");

    // Admit the agent.
    assert_success(
        &area
            .forklift("w", &["config", "set", "--global", "operator.identifier", "agent@forklift"]),
    );
    let keygen = area.forklift("w", &["profile", "keygen"]);
    assert_success(&keygen);
    let admit_args: Vec<String> = stdout(&keygen)
        .lines()
        .find(|line| line.trim_start().starts_with("office admit "))
        .expect("keygen prints the admit line")
        .split_whitespace()
        .skip(2)
        .map(str::to_string)
        .collect();
    assert_success(
        &area
            .forklift("w", &["config", "set", "--global", "operator.identifier", "admin@forklift"]),
    );
    assert_success(&area.forklift(
        "w",
        &[
            "office",
            "admit",
            &admit_args[0],
            &admit_args[1],
            &admit_args[2],
            "--agent",
            "--supervisor",
            "admin@forklift",
        ],
    ));

    // "side" starts at M1 (main's current head). As the agent, stack A0 then A1 on it.
    assert_success(&area.forklift("w", &["pallet", "create", "side"]));
    assert_success(
        &area
            .forklift("w", &["config", "set", "--global", "operator.identifier", "agent@forklift"]),
    );
    area.write_file("w/side.txt", "a0\n");
    assert_success(&area.forklift("w", &["load", "."]));
    assert_success(&area.forklift("w", &["stack", "-m", "A0"]));
    let a0 = pallet_head(&area, "w", "side");

    area.write_file("w/side.txt", "a1\n");
    assert_success(&area.forklift("w", &["load", "."]));
    assert_success(&area.forklift("w", &["stack", "-m", "A1"]));
    let a1 = pallet_head(&area, "w", "side");

    // Back on `main` (still exactly M1 — untouched since it was lifted above), retire the
    // agent's key: the distrust boundary snapshots every LOCAL pallet head right now, main's
    // and side's alike.
    assert_success(
        &area
            .forklift("w", &["config", "set", "--global", "operator.identifier", "admin@forklift"]),
    );
    assert_success(&area.forklift("w", &["shift", "main"]));
    assert_eq!(pallet_head(&area, "w", "main"), m1, "main must be untouched since its own lift");

    let listing = area.forklift("w", &["--json", "office", "list"]);
    assert_success(&listing);
    let listing: serde_json::Value = serde_json::from_str(&stdout(&listing)).unwrap();
    let agent_key_id = listing["data"]["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|user| user["identifier"] == "agent@forklift")
        .expect("the agent is enrolled")["keys"][0]["key_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_success(&area.forklift("w", &["office", "retire", &agent_key_id, "--offline"]));

    // "tmp" starts at A0 — `side`'s own earlier parcel, never its current head — and is lifted.
    // `side` itself is never lifted, so A1 never reaches the server.
    assert_success(&area.forklift("w", &["pallet", "create", "tmp", &a0]));

    let first_lift = area.forklift("w", &["lift"]);
    let out = format!("{}{}", stdout(&first_lift), stderr(&first_lift));

    println!("CONSTRUCTION D, first lift: exit = {:?}\n{}", first_lift.status.code(), out.trim());

    assert!(
        !first_lift.status.success(),
        "the origin server must refuse: it cannot resolve the distrust boundary for A0. \
        output: {}",
        out
    );
    assert!(
        !out.to_lowercase().contains("tampered"),
        "no tampering accusation is expected — the server never proved A0 was signed after \
        the revocation, it simply cannot resolve the boundary. output: {}",
        out
    );
    assert!(out.contains(&a0), "names the parcel under audit {}: {}", a0, out);
    assert!(out.contains(&a1), "names the missing boundary parcel {}: {}", a1, out);

    // Resolution: lift `side` too, so A1 (and A0's presence via A1's own ancestry) reach the
    // server.
    assert_success(&area.forklift("w", &["shift", "side"]));
    assert_success(&area.forklift("w", &["lift"]));

    // The identical command that just refused now succeeds.
    assert_success(&area.forklift("w", &["shift", "tmp"]));
    let second_lift = area.forklift("w", &["lift"]);
    assert!(
        second_lift.status.success(),
        "with A1 now on the server, the same lift must succeed: {}",
        stderr(&second_lift)
    );

    // A clone scoped to "tmp" alone fetches A1 even so: verifying the take of A0 needs the
    // distrust boundary, and the take fetches what its verdict lacks. Removing A1 from the clone
    // reproduces the SAME unresolved read, pinning that it is genuinely about A1's absence, not
    // some artifact of the origin.
    let franchised = area.forklift(".", &["clone", &server.url, "tmp-clone", "--pallet", "tmp"]);
    assert_success(&franchised);
    assert!(object_present(&area, "tmp-clone", &a1), "the clone fetches the distrust boundary A1");
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "tmp-clone", &a1))
        .unwrap();

    let query_before = area.forklift("tmp-clone", &["--json", "query", "tmp"]);
    assert_success(&query_before);
    let report: serde_json::Value = serde_json::from_str(&stdout(&query_before)).unwrap();
    let a0_entry = report["data"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["parcel"] == a0)
        .unwrap_or_else(|| panic!("no match for A0 on the tmp-only clone: {}", report));
    assert_eq!(
        a0_entry["signer"]["boundary"], "unresolved",
        "a clone that never fetched `side`'s A1 must read A0 as unresolved, not vouched: {}",
        report
    );

    // The dead branch this leg exists to cover: `Leaf::SignerBoundary`'s
    // `Some(Boundary::Unresolved) => Truth::Unknown` (`query_utils.rs`) — an `Unresolved`
    // parcel must match NEITHER literal a `--where` predicate can even ask for ("unresolved"
    // itself is refused at parse time, so this is the only way to reach that arm at all).
    for value in ["vouched", "suspect"] {
        let where_clause =
            format!(r#"{{"field":"signer.boundary","op":"eq","value":"{}"}}"#, value);
        let filtered =
            area.forklift("tmp-clone", &["--json", "query", "tmp", "--where", &where_clause]);
        assert_success(&filtered);
        let filtered: serde_json::Value = serde_json::from_str(&stdout(&filtered)).unwrap();
        let matched: std::collections::HashSet<String> = filtered["data"]["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["parcel"].as_str().unwrap().to_string())
            .collect();
        assert!(
            !matched.contains(&a0),
            "an unresolved boundary must match neither \"eq {}\" (Unknown, not True): {}",
            value,
            filtered
        );
    }

    // Fetch A1's own ancestry directly into the SAME clone (the in-process idiom used
    // elsewhere in this file — `remote_utils::fetch_history`), without a second clone or
    // a `side` pallet ref: this puts A1 (and so A0, already present) fully in reach and flips
    // the identical query's answer.
    {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("tmp-clone"));
        let client =
            forklift_core::util::remote_utils::RemoteClient::new(&server.url, None).unwrap();
        runtime
            .block_on(forklift_core::util::remote_utils::fetch_history(
                &client,
                &a1,
                &Progress::NONE,
            ))
            .expect("fetch A1's ancestry");
    }

    let query_after = area.forklift("tmp-clone", &["--json", "query", "tmp"]);
    assert_success(&query_after);
    let report: serde_json::Value = serde_json::from_str(&stdout(&query_after)).unwrap();
    let a0_entry = report["data"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["parcel"] == a0)
        .unwrap_or_else(|| panic!("no match for A0 after fetching A1: {}", report));
    assert_eq!(
        a0_entry["signer"]["boundary"], "vouched",
        "with A1's ancestry now present, the identical query must read A0 as vouched: {}",
        report
    );
}

#[test]
fn lower_into_a_sparse_store_stays_pruned() {
    // A lower into a sparse store fetches new in-scope content and stays pruned on the rest: an
    // out-of-scope change made upstream is never downloaded.
    let area = TestArea::new("sparse-lower");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));

    // A full clone changes both an in-scope and an out-of-scope file, and lifts.
    assert_success(&area.forklift(".", &["clone", &server.url, "up"]));
    area.write_file("up/src/api/a.txt", "api v2 from up\n");
    area.write_file("up/src/web/w.txt", "web v2 from up\n");
    assert_success(&area.forklift("up", &["load", "."]));
    assert_success(&area.forklift("up", &["stack", "-m", "up edits both"]));
    assert_success(&area.forklift("up", &["lift"]));

    let up_head = pallet_head(&area, "up", "main");
    let new_web_tree = path_object_hash(&area, "up", &up_head, "src/web");

    // The sparse store lowers the in-scope change and stays pruned on the out-of-scope one.
    let lowered = area.forklift("sparse", &["lower"]);
    assert_success(&lowered);
    assert!(stdout(&lowered).contains("Lowered"), "{}", stdout(&lowered));

    assert_eq!(area.read_file("sparse/src/api/a.txt"), "api v2 from up\n");
    assert!(!area.path("sparse/src/web").exists(), "out-of-scope subtree still not materialized");
    assert!(
        !object_present(&area, "sparse", &new_web_tree),
        "the upstream out-of-scope change must stay sealed, not fetched"
    );
}

#[test]
fn expand_fetches_the_widened_subtree_and_a_bay_can_scope_to_it() {
    // `scope fetch` widens a sparse warehouse's fetch scope and downloads the newly in-scope subtree
    // across history; a bay can then be scoped to the newly available path.
    let area = TestArea::new("sparse-expand");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let web_tree = path_object_hash(&area, "dev", &head, "src/web");
    let web_blob = path_object_hash(&area, "dev", &head, "src/web/w.txt");

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));
    assert!(
        !object_present(&area, "sparse", &web_tree),
        "src/web is sealed after the sparse clone"
    );

    // Expand fetches the newly in-scope subtree.
    let expanded = area.forklift("sparse", &["scope", "fetch", "src/web"]);
    assert_success(&expanded);
    assert!(stdout(&expanded).contains("Widened the fetch scope"), "{}", stdout(&expanded));
    assert!(
        object_present(&area, "sparse", &web_tree),
        "scope fetch must fetch the widened subtree object"
    );
    assert!(
        object_present(&area, "sparse", &web_blob),
        "scope fetch must fetch the widened subtree's blob"
    );

    let scope = area.forklift("sparse", &["--json", "scope"]);
    let scope_json: serde_json::Value = serde_json::from_str(&stdout(&scope)).unwrap();
    assert_eq!(
        scope_json["data"]["fetch_scope"],
        serde_json::json!(["src/api", "src/web"]),
        "{}",
        stdout(&scope)
    );

    // A bay can now be scoped to the newly fetched path, and it materializes it.
    let bay_dir = area.path("sparse-web");
    assert_success(&area.forklift(
        "sparse",
        &["bay", "add", "web", bay_dir.to_str().unwrap(), "--scope", "src/web"],
    ));
    assert_eq!(std::fs::read_to_string(bay_dir.join("src/web/w.txt")).unwrap(), "web v1\n");
}

/// A sparse warehouse "sparse", scoped to `src/api`, whose diverged `lower` was refused over an
/// unloaded edit: the remote head, lifted from a full clone "up", changes `src/web` too, so the
/// refused lower fetched it with `src/web` sealed before the edit stopped its merge. Returns that
/// head and its `src/web/w.txt` blob.
fn sparse_after_a_diverged_lower(area: &TestArea, server: &Server) -> (String, String) {
    prepare_warehouse(area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "up"]));

    area.write_file("up/src/api/a.txt", "api v2 from up\n");
    area.write_file("up/src/web/w.txt", "web v2 from up\n");
    assert_success(&area.forklift("up", &["load", "."]));
    assert_success(&area.forklift("up", &["stack", "-m", "up edits both"]));
    assert_success(&area.forklift("up", &["lift"]));

    let up_head = pallet_head(area, "up", "main");
    let web_blob = path_object_hash(area, "up", &up_head, "src/web/w.txt");

    area.write_file("sparse/src/api/a.txt", "api v2 from sparse\n");
    assert_success(&area.forklift("sparse", &["load", "."]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "sparse edits api"]));
    area.write_file("sparse/src/api/a.txt", "api v3, not loaded\n");

    let lowered = area.forklift("sparse", &["--json", "lower"]);
    assert_eq!(json_of(&lowered)["error"]["code"], "conflict", "{}", stdout(&lowered));
    assert!(object_present(area, "sparse", &up_head), "the refused lower fetched the remote head");
    assert!(!object_present(area, "sparse", &web_blob), "with src/web sealed");
    area.write_file("sparse/src/api/a.txt", "api v2 from sparse\n");

    (up_head, web_blob)
}

// Revert: scope fetch skips the fetched-heads ledger → the remote head's src/web stays sealed, so the
// pallet create is refused as incomplete (the ref compare-and-set verifies the closure at the widened
// scope; the test below pins that refusal).
#[test]
fn expand_fetches_the_widened_content_of_a_head_a_refused_lower_fetched() {
    let area = TestArea::new("sparse-expand-ledger");
    let server = Server::start(&area, None);
    let (up_head, web_blob) = sparse_after_a_diverged_lower(&area, &server);

    assert_success(&area.forklift("sparse", &["scope", "fetch", "src/web"]));
    assert_success(&area.forklift(
        "sparse",
        &["pallet", "create", &format!("main-remote-{}", &up_head[..12]), &up_head],
    ));

    assert!(
        object_present(&area, "sparse", &web_blob),
        "the new pallet's head's widened content is present"
    );
}

// Revert: let the ref compare-and-set skip the closure check → the pallet create lands on a head
// whose src/web is missing.
#[test]
fn expand_leaves_a_fetched_head_the_remote_can_no_longer_serve_unable_to_become_a_pallet() {
    let area = TestArea::new("sparse-expand-unservable");
    let server = Server::start(&area, None);
    let (up_head, web_blob) = sparse_after_a_diverged_lower(&area, &server);

    forklift_core::util::file_utils::remove_file(object_store_path(
        &area,
        "server-root",
        &web_blob,
    ))
    .unwrap();

    let expanded = area.forklift("sparse", &["scope", "fetch", "src/web"]);
    assert_success(&expanded);

    let refused = area.forklift("sparse", &["pallet", "create", "x", &up_head]);
    assert!(!refused.status.success(), "an incomplete head is no new head: {}", stdout(&refused));
    assert!(stderr(&refused).contains("not completely present"), "{}", stderr(&refused));
    assert!(!area.path("sparse/.forklift/pallets/x").exists());
}

// Revert: walk every closure before checking the added paths → the unservable ref refuses the
// scope fetch first, hiding the typo.
#[test]
fn expand_checks_its_paths_before_walking_other_histories() {
    let area = TestArea::new("sparse-expand-typo");
    let server = Server::start(&area, None);
    let (up_head, web_blob) = sparse_after_a_diverged_lower(&area, &server);

    assert_success(&area.forklift("sparse", &["pallet", "create", "x", &up_head]));
    assert_success(&area.forklift("sparse", &["shift", "main"]));
    forklift_core::util::file_utils::remove_file(object_store_path(
        &area,
        "server-root",
        &web_blob,
    ))
    .unwrap();

    let refused = area.forklift("sparse", &["scope", "fetch", "src/web", "src/wbe"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("\"src/wbe\" is not a directory"), "{}", stderr(&refused));
}

/// Every file under a warehouse's `.forklift` folder but its lock files, by path, with its bytes:
/// what a command that records nothing leaves exactly as it was.
fn forklift_files(area: &TestArea, dir: &str) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut found = std::collections::BTreeMap::new();
    let mut pending = vec![area.path(dir).join(".forklift")];

    while let Some(folder) = pending.pop() {
        for entry in std::fs::read_dir(&folder).unwrap().flatten() {
            let path = entry.path();

            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_none_or(|extension| extension != "lock") {
                found.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }

    found
}

/// A remote whose head holds `src/api/a.txt` and, in two revisions, `docs/guide.md`; returns the
/// head and the guide's blob there.
fn remote_with_a_guide(area: &TestArea, server: &Server) -> (String, String) {
    prepare_warehouse(area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    area.write_file("dev/docs/guide.md", "guide v2\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "guide v2"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(area, "dev", "main");
    let guide_blob = path_object_hash(area, "dev", &head, "docs/guide.md");

    (head, guide_blob)
}

// Revert: walk the base at the widened scope before checking the added paths, or store the sealed
// trees the check reads → the refused fetch changes the store, and the out-of-scope file then reads.
#[test]
fn a_refused_scope_fetch_of_a_file_stores_nothing() {
    let area = TestArea::new("sparse-expand-file");
    let server = Server::start(&area, None);
    let (_, guide_blob) = remote_with_a_guide(&area, &server);

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));
    let before = forklift_files(&area, "sparse");

    for file in ["docs/guide.md", "docs/guide.md/below"] {
        let refused = area.forklift("sparse", &["scope", "fetch", file]);
        assert!(!refused.status.success(), "{}", stdout(&refused));
        assert!(
            stderr(&refused).contains(&format!("\"{}\" is not a directory", file)),
            "{}",
            stderr(&refused)
        );
        assert!(
            forklift_files(&area, "sparse") == before,
            "scope fetch {} changed the warehouse",
            file
        );
    }

    let shown = area.forklift("sparse", &["--json", "show", "main:docs/guide.md"]);
    assert_eq!(json_of(&shown)["error"]["code"], "out_of_scope", "{}", stdout(&shown));

    // The directory itself fetches, and with it the file.
    assert_success(&area.forklift("sparse", &["scope", "fetch", "docs"]));
    assert!(object_present(&area, "sparse", &guide_blob), "scope fetch docs fetches the guide");
}

// Revert: read every tree the check needs from the remote → a spine tree the warehouse lost is
// fetched over quietly, and the scope fetch succeeds over the damage.
#[test]
fn a_scope_fetch_over_a_lost_spine_tree_fails_naming_it() {
    let area = TestArea::new("sparse-expand-lost-spine");
    let server = Server::start(&area, None);
    remote_with_two_subtrees(&area, &server);

    let head = pallet_head(&area, "dev", "main");
    let src_tree = path_object_hash(&area, "dev", &head, "src");

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "sparse", &src_tree))
        .unwrap();

    let failed = area.forklift("sparse", &["scope", "fetch", "src/web"]);
    assert!(!failed.status.success(), "{}", stdout(&failed));
    assert!(stderr(&failed).contains(&src_tree[2..14]), "{}", stderr(&failed));
    assert!(!object_present(&area, "sparse", &src_tree), "the lost tree was fetched over");
}

// Revert: cache the check's trees by hash alone → the copy of the tree read from the remote at the
// sealed "docs" answers for the lost one at "src", and the scope fetch succeeds over the damage.
#[test]
fn a_lost_spine_tree_is_found_though_a_sealed_directory_holds_the_same_tree() {
    let area = TestArea::new("sparse-expand-lost-twin");
    let server = Server::start(&area, None);
    prepare_warehouse(&area, "dev", &server.url);
    for root in ["src", "docs"] {
        area.write_file(&format!("dev/{}/api/a.txt", root), "api v1\n");
        area.write_file(&format!("dev/{}/web/b.txt", root), "web v1\n");
    }
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "twins"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let src_tree = path_object_hash(&area, "dev", &head, "src");
    assert_eq!(
        path_object_hash(&area, "dev", &head, "docs"),
        src_tree,
        "the two directories share a tree"
    );

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "sparse", &src_tree))
        .unwrap();

    let failed = area.forklift("sparse", &["scope", "fetch", "docs/web", "src/web"]);
    assert!(!failed.status.success(), "{}", stdout(&failed));
    assert!(stderr(&failed).contains(&src_tree[2..14]), "{}", stderr(&failed));
}

// Revert: check the --only paths after the scoped fetch → the refused clone keeps the file's blobs,
// and its corrected resume reads the file outside the fetch scope.
#[test]
fn a_refused_clone_of_a_file_keeps_none_of_it() {
    let area = TestArea::new("sparse-clone-file");
    let server = Server::start(&area, None);
    let (_, guide_blob) = remote_with_a_guide(&area, &server);

    let refused =
        area.forklift(".", &["--json", "clone", &server.url, "sparse", "--only", "docs/guide.md"]);
    assert_eq!(
        json_of(&refused)["error"]["details"]["cause_code"],
        "only_prefix_not_found",
        "{}",
        stdout(&refused)
    );
    let objects = area.path("sparse/.forklift/objects");
    assert!(!objects.exists() || walk(&objects).is_empty(), "the refused clone stored objects");

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));
    assert!(!object_present(&area, "sparse", &guide_blob), "the resume kept the guide");
    let shown = area.forklift("sparse", &["--json", "show", "main:docs/guide.md"]);
    assert_eq!(json_of(&shown)["error"]["code"], "out_of_scope", "{}", stdout(&shown));

    // The directory clones, and with it the file.
    assert_success(&area.forklift(".", &["clone", &server.url, "docs", "--only", "docs"]));
    assert!(object_present(&area, "docs", &guide_blob), "clone --only docs fetches the guide");
}

// Revert: clone fetches through the scope on disk, which does not exist yet → the whole
// tree is fetched and nothing is recorded.
#[test]
fn a_sparse_franchise_records_its_head_and_fetches_only_its_scope() {
    let area = TestArea::new("sparse-clone-ledger");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let web_blob = path_object_hash(&area, "dev", &head, "src/web/w.txt");

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));

    assert!(!object_present(&area, "sparse", &web_blob), "src/web stays sealed");
    let ledger = area.read_file("sparse/.forklift/fetched-heads");
    assert!(ledger.contains(&format!("{} main", head)), "{}", ledger);
}

#[test]
fn a_sparse_franchise_seals_an_out_of_scope_chunked_file_and_expand_fetches_it() {
    // Sparse × chunked (§9.4b Stage 3): an out-of-scope chunked file fetches NOTHING — its recipe
    // is sealed by hash and, by the store invariant "recipe absent ⟹ chunks absent", none of its
    // chunks are ever named or fetched. `scope fetch` into its scope then fetches the recipe AND every
    // chunk, and a bay scoped to it materializes the file byte-for-byte.
    let area = TestArea::new("sparse-chunked");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_large_file("dev/big/giant.bin", 0xBEEF, CHUNK_THRESHOLD + 50_000);
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let recipe = path_object_hash(&area, "dev", &head, "big/giant.bin");
    let chunk = recipe_first_chunk(&area, "dev", &recipe);

    // Sparse clone excluding the chunked file's subtree.
    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));

    // Out of scope: neither the recipe nor its chunks were fetched.
    assert!(
        !object_present(&area, "sparse", &recipe),
        "the out-of-scope recipe is sealed, not fetched"
    );
    assert!(!object_present(&area, "sparse", &chunk), "an out-of-scope chunk is never fetched");
    assert!(
        !area.path("sparse/big/giant.bin").exists(),
        "the out-of-scope giant is not materialized"
    );

    // Expand into the chunked file's scope: the recipe AND its chunks arrive.
    let expanded = area.forklift("sparse", &["scope", "fetch", "big"]);
    assert_success(&expanded);
    assert!(object_present(&area, "sparse", &recipe), "scope fetch fetches the recipe");
    assert!(object_present(&area, "sparse", &chunk), "scope fetch fetches the recipe's chunks");

    // A bay scoped to the newly-fetched path materializes the giant byte-for-byte.
    let bay_dir = area.path("sparse-big");
    assert_success(
        &area.forklift(
            "sparse",
            &["bay", "add", "big", bay_dir.to_str().unwrap(), "--scope", "big"],
        ),
    );
    let original = std::fs::read(area.path("dev/big/giant.bin")).unwrap();
    let restored = std::fs::read(bay_dir.join("big/giant.bin")).unwrap();
    assert_eq!(restored, original, "the expanded chunked file materializes byte-for-byte");
}

#[test]
fn narrow_shrinks_the_scope_and_frees_nothing() {
    // `narrow` drops a subtree from this checkout's scope and de-materializes its
    // files, but frees nothing in the object store — the content is still reachable history.
    let area = TestArea::new("sparse-narrow");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let docs_tree = path_object_hash(&area, "dev", &head, "docs");
    let docs_blob = path_object_hash(&area, "dev", &head, "docs/guide.md");

    assert_success(
        &area.forklift(
            ".",
            &["clone", &server.url, "sparse", "--only", "src/api", "--only", "docs"],
        ),
    );
    assert_eq!(area.read_file("sparse/docs/guide.md"), "guide v1\n");

    // Narrow away docs.
    let narrowed = area.forklift("sparse", &["scope", "narrow", "docs"]);
    assert_success(&narrowed);
    assert!(stdout(&narrowed).contains("Narrowed away docs"), "{}", stdout(&narrowed));

    // The files are de-materialized, the in-scope ones stay, and nothing is freed.
    assert!(!area.path("sparse/docs").exists(), "narrow de-materializes the dropped subtree");
    assert_eq!(area.read_file("sparse/src/api/a.txt"), "api v1\n");
    assert!(
        object_present(&area, "sparse", &docs_tree),
        "narrow frees nothing: the subtree object stays"
    );
    assert!(object_present(&area, "sparse", &docs_blob), "narrow frees nothing: the blob stays");

    // The checkout scope shrank; a clean stocktake proves the dropped subtree is not
    // reported as a removal.
    let scope = area.forklift("sparse", &["--json", "scope"]);
    let scope_json: serde_json::Value = serde_json::from_str(&stdout(&scope)).unwrap();
    assert_eq!(
        scope_json["data"]["checkout_scope"],
        serde_json::json!(["src/api"]),
        "{}",
        stdout(&scope)
    );

    let stocktake = area.forklift("sparse", &["stocktake"]);
    assert_success(&stocktake);
    assert!(stdout(&stocktake).contains("matches the inventory"), "{}", stdout(&stocktake));
}

#[test]
fn a_sparse_workspace_refuses_to_lift_to_a_non_origin_remote() {
    // A sparse workspace only ever proved its out-of-scope closure present on its origin, so it
    // refuses to lift to a different remote up front, with a stable code — and unsetting the
    // recorded origin does not get around it: a partial warehouse with no origin is refused too.
    let origin = TestArea::new("non-origin");
    let server1 = Server::start(&origin, None);

    prepare_warehouse(&origin, "dev", &server1.url);
    origin.write_file("dev/src/api/a.txt", "api v1\n");
    origin.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&origin.forklift("dev", &["load", "."]));
    assert_success(&origin.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&origin.forklift("dev", &["lift"]));

    assert_success(&origin.forklift(".", &["clone", &server1.url, "sparse", "--only", "src/api"]));

    // A second, independent remote (empty).
    let server2 = Server::start_at(&origin, "server-root-2", None);
    assert_success(&origin.forklift("sparse", &["config", "set", "remote.url", &server2.url]));

    // The client refuses before touching the wire, with the stable code and exit 11.
    let refused = origin.forklift("sparse", &["--json", "lift"]);
    assert_eq!(refused.status.code(), Some(11), "non-origin lift exits 11: {}", stderr(&refused));
    let json: serde_json::Value = serde_json::from_str(&stdout(&refused)).unwrap();
    assert_eq!(json["error"]["code"], "non_origin_remote", "{}", stdout(&refused));
    assert!(
        json["error"]["message"].as_str().unwrap().contains(&server1.url),
        "the refusal names the origin: {}",
        stdout(&refused)
    );

    // The origin is not configuration: `config` cannot change it to agree with the remote.
    let set = origin.forklift("sparse", &["config", "set", "remote.origin", &server2.url]);
    assert!(
        !set.status.success() && stderr(&set).contains("Unknown configuration key"),
        "{}",
        stderr(&set)
    );

    // A missing origin record is refused at the client the same way, never read as the configured
    // remote, rather than left to the remote's closure check.
    //
    // Revert: let a partial warehouse with no origin dial `remote.url` → the lift reaches the
    // remote and fails there, with another code → red.
    forklift_core::util::file_utils::remove_file(origin.path("sparse/.forklift/origin")).unwrap();
    assert_success(&origin.forklift("sparse", &["config", "set", "remote.url", &server1.url]));
    let forced = origin.forklift("sparse", &["--json", "lift"]);
    assert_eq!(
        forced.status.code(),
        Some(11),
        "an originless sparse lift exits 11: {}",
        stderr(&forced)
    );
    let json: serde_json::Value = serde_json::from_str(&stdout(&forced)).unwrap();
    assert_eq!(json["error"]["code"], "non_origin_remote", "{}", stdout(&forced));
    assert!(
        json["error"]["message"].as_str().unwrap().contains("origin record")
            && json["error"]["next_step"]
                .as_str()
                .unwrap()
                .contains(&format!("remote move {}", server1.url.trim_end_matches('/'))),
        "the refusal names the missing record and the way out: {}",
        json
    );
}

/// Every command that talks to a remote from a partial warehouse talks only to its origin: pointed
/// at another remote that holds the same history and more, the remote pallet listing, `office
/// enroll` and `accept-regenesis`, `lower`, `scope fetch`, `scope prune`, `pallet delete` (asking
/// whether the remote holds the pallet's work), and the remote `--delete` and `--restore` each
/// refuse as `non_origin_remote` (exit 11), naming both remotes,
/// with every file under `.forklift` as it was. A full warehouse lowers from the same remote.
///
/// Revert: build any one command's client with `RemoteClient::from_config` again → that command
/// runs against the other remote (the listing, lower, scope fetch, scope prune and the remote delete
/// succeed; enroll, the regenesis check, the local delete and the restore fail with another code)
/// → red.
#[test]
fn a_partial_warehouse_talks_to_no_remote_but_its_origin() {
    let area = TestArea::new("origin-only");
    let server1 = Server::start(&area, None);
    let server2 = Server::start_at(&area, "server-root-2", None);

    prepare_warehouse(&area, "dev", &server1.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    area.write_file("dev/docs/d.txt", "docs v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(
        &area.forklift(
            ".",
            &["clone", &server1.url, "sparse", "--only", "src/api", "--only", "docs"],
        ),
    );
    assert_success(&area.forklift(".", &["clone", &server1.url, "full"]));

    // The other remote holds the same history, a newer head and another pallet.
    area.write_file("dev/src/api/a.txt", "api v2\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "second"]));
    assert_success(&area.forklift("dev", &["config", "set", "remote.url", &server2.url]));
    assert_success(&area.forklift("dev", &["lift"]));
    assert_success(&area.forklift("dev", &["pallet", "create", "extra"]));
    assert_success(&area.forklift("dev", &["lift"]));

    // Work only a local pallet holds, so deleting it asks the remote.
    assert_success(&area.forklift("sparse", &["pallet", "create", "old"]));
    area.write_file("sparse/src/api/old.txt", "old\n");
    assert_success(&area.forklift("sparse", &["load", "."]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "old work"]));
    assert_success(&area.forklift("sparse", &["shift", "main"]));
    // No checkout materializes docs, so pruning it asks the remote.
    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));

    assert_success(&area.forklift("sparse", &["config", "set", "remote.url", &server2.url]));
    let before = forklift_dir_snapshot(&area, "sparse");

    let commands: [&[&str]; 9] = [
        &["pallet", "list", "--remote"],
        &["office", "enroll"],
        &["office", "accept-regenesis"],
        &["lower"],
        &["scope", "fetch", "src/web"],
        &["scope", "prune", "--confirm", "docs"],
        &["pallet", "delete", "old"],
        &["pallet", "delete", "extra", "--remote"],
        &["pallet", "restore", "extra", "--remote"],
    ];
    for command in commands {
        let mut args = vec!["--json"];
        args.extend_from_slice(command);
        let refused = area.forklift("sparse", &args);
        assert_eq!(
            refused.status.code(),
            Some(11),
            "{:?}: {}{}",
            command,
            stdout(&refused),
            stderr(&refused)
        );
        let json = json_of(&refused);
        assert_eq!(json["error"]["code"], "non_origin_remote", "{:?}: {}", command, json);
        let message = json["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(&server1.url) && message.contains(&server2.url),
            "{:?}: {}",
            command,
            message
        );
        assert!(forklift_dir_snapshot(&area, "sparse") == before, "{:?} changes nothing", command);
    }

    // The other remote still has the pallet the refused delete named.
    let listed = json_of(&area.forklift("dev", &["--json", "pallet", "list", "--remote"]));
    assert!(listed.to_string().contains("extra"), "{}", listed);

    assert_success(&area.forklift("full", &["config", "set", "remote.url", &server2.url]));
    assert_success(&area.forklift("full", &["lower"]));
    assert_eq!(area.read_file("full/src/api/a.txt"), "api v2\n");
}

/// A sparse warehouse's partiality is recorded in its marker, so deleting its fetch scope no longer
/// turns it into a full one: lift, scope fetch and lower each refuse, naming the missing file and
/// cloning again, and nothing reaches the remote. Before, the warehouse read as full and lifted
/// anywhere.
///
/// Revert: read a sparse warehouse with no fetch-scope file as full (`read_fetch_state` returning
/// the full scope) → the lift goes through → red.
#[test]
fn a_sparse_warehouse_whose_fetch_scope_is_gone_is_refused() {
    let area = TestArea::new("sparse-scope-gone");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/docs/d.txt", "docs v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));
    assert_eq!(
        area.read_file("sparse/.forklift/warehouse").into_bytes(),
        forklift_core::util::warehouse_utils::framed_marker_bytes("format 1\nsparse\n")
    );
    area.write_file("sparse/src/api/a.txt", "api v2\n");
    assert_success(&area.forklift("sparse", &["load", "."]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "second"]));

    forklift_core::util::file_utils::remove_file(area.path("sparse/.forklift/config/fetch-scope"))
        .unwrap();

    for args in [&["lift"][..], &["scope", "fetch", "docs"], &["lower"]] {
        let refused = area.forklift("sparse", &[&["--json"][..], args].concat());
        assert!(!refused.status.success(), "{:?} must refuse: {}", args, stdout(&refused));
        let message = json_of(&refused)["error"]["message"].as_str().unwrap().to_string();
        assert!(
            message.contains("recorded as sparse but its fetch scope"),
            "{:?}: {}",
            args,
            message
        );
        assert!(message.contains("is missing"), "{:?}: {}", args, message);
    }
    assert!(!area.path("sparse/docs").exists(), "scope fetch fetched nothing");
    assert_success(&area.forklift("dev", &["lower"]));
    assert_eq!(
        area.read_file("dev/src/api/a.txt"),
        "api v1\n",
        "the refused lift reached the remote"
    );
}

/// A sparse warehouse's main tree records its scope when it is cloned, so deleting that file
/// does not make the main tree read as checking out every path: stocktake and stack refuse over
/// staged work, naming the missing file, instead of recording the paths it never fetched as
/// removed. The refusal is `checkout_scope_damaged` (exit 67) with `forklift heal` as its next step,
/// and heal restores the file byte for byte from the copy beside it, after which the stack goes
/// through.
///
/// Revert: read a sparse main tree with no scope file as full → the stack goes through (or tries
/// to load the unfetched docs tree) instead of refusing → red. Skip heal's restore → the scope stays
/// absent → red.
#[test]
fn a_sparse_main_tree_whose_scope_is_gone_is_refused() {
    let area = TestArea::new("sparse-main-scope-gone");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/docs/d.txt", "docs v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));
    area.write_file("sparse/src/api/a.txt", "api v2\n");
    assert_success(&area.forklift("sparse", &["load", "."]));
    forklift_core::util::file_utils::remove_file(area.path("sparse/.forklift/scope")).unwrap();

    for args in [&["stocktake"][..], &["stack", "-m", "second"]] {
        let refused = area.forklift("sparse", &[&["--json"][..], args].concat());
        assert!(!refused.status.success(), "{:?} must refuse: {}", args, stdout(&refused));
        let message = json_of(&refused)["error"]["message"].as_str().unwrap().to_string();
        assert!(
            message.contains("main tree's scope file") && message.contains("recorded as sparse"),
            "{:?}: {}",
            args,
            message
        );
        assert!(message.contains("is missing"), "{:?}: {}", args, message);
        assert_eq!(refused.status.code(), Some(67), "{:?}: {}", args, stdout(&refused));
        let error = &json_of(&refused)["error"];
        assert_eq!(error["code"], "checkout_scope_damaged", "{:?}: {}", args, error);
        assert_eq!(error["next_step"], "forklift heal", "{:?}: {}", args, error);
    }
    let log = area.forklift("sparse", &["log"]);
    assert!(!stdout(&log).contains("second"), "nothing was stacked: {}", stdout(&log));

    let healed = area.forklift("sparse", &["--json", "heal"]);
    assert_success(&healed);
    let restored = &json_of(&healed)["data"]["checkout_scope_restored"];
    assert_eq!(restored["scope"], serde_json::json!(["src/api"]), "{}", restored);
    assert_eq!(restored["chosen"], false, "{}", restored);
    assert_eq!(
        std::fs::read(area.path("sparse/.forklift/scope")).unwrap(),
        std::fs::read(area.path("sparse/.forklift/scope-copy")).unwrap(),
        "the scope is back exactly as its copy holds it"
    );
    assert_success(&area.forklift("sparse", &["stocktake"]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "second"]));
    drop(server);
}

/// In a sparse warehouse every checkout is scoped, so an unscoped `bay add` is refused before any
/// bay state exists, naming --scope and the fetch scope; the name stays free, and a scoped bay
/// under it is then added.
///
/// Revert: drop the refusal in `resolve_scope` → the bay is created, or refused only after its
/// pallet and directory exist → red.
#[test]
fn an_unscoped_bay_in_a_sparse_warehouse_is_refused_up_front() {
    let area = TestArea::new("sparse-unscoped-bay");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/docs/d.txt", "docs v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));

    let bay_dir = area.path("bay-plain");
    let refused =
        area.forklift("sparse", &["--json", "bay", "add", "plain", bay_dir.to_str().unwrap()]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    let message = json_of(&refused)["error"]["message"].as_str().unwrap().to_string();
    assert!(
        message.contains("sparse, so a bay cannot check out every path")
            && message.contains("--scope")
            && message.contains("src/api"),
        "{}",
        message
    );
    assert!(!bay_dir.exists(), "no bay directory is left behind");
    assert!(!area.path("sparse/.forklift/bays/plain").exists(), "no bay state is left behind");
    let pallets = area.forklift("sparse", &["pallet", "list"]);
    assert!(!stdout(&pallets).contains("plain"), "no pallet is left behind: {}", stdout(&pallets));

    // A root scope names the whole tree too; the refusal points at the fetch scope, not at the plain
    // bay refused above.
    let root = area.forklift(
        "sparse",
        &["--json", "bay", "add", "plain", bay_dir.to_str().unwrap(), "--scope", "."],
    );
    let message = json_of(&root)["error"]["message"].as_str().unwrap().to_string();
    assert!(
        message.contains("Name paths within the fetch scope (src/api)")
            && !message.contains("plain bay"),
        "{}",
        message
    );

    assert_success(&area.forklift(
        "sparse",
        &["bay", "add", "plain", bay_dir.to_str().unwrap(), "--scope", "src/api"],
    ));
    assert_eq!(
        area.read_file("sparse/.forklift/bays/plain/scope").lines().take(2).collect::<Vec<_>>(),
        ["/forklift-scope 5", "src/api"]
    );
}

/// A `--cache` clone is a partial warehouse, as a sparse one is: it skips the bundle, writes
/// its marker, records its origin and so refuses to lift elsewhere, runs the content audit, and
/// refuses `scope fetch`. Combined with `--only`, it is refused before anything is created.
///
/// Revert: skip the marker or the origin write → the non-origin lift is attempted; leave cache out
/// of the bundle skip → the bundle is imported; gate the audit on the scope alone → no scope.
#[test]
fn a_cache_franchise_is_a_partial_warehouse() {
    let area = TestArea::new("cache-clone");
    let (server, _bundle) = warehouse_with_a_bundle(&area);

    // Signed, so `audit` has something to verify; the bundle is rebuilt over the signed head.
    assert_success(&area.forklift("a", &["office", "enroll"]));
    area.write_file("a/one.txt", "one signed\n");
    assert_success(&area.forklift("a", &["load", "one.txt"]));
    assert_success(&area.forklift("a", &["stack", "-m", "signed"]));
    assert_success(&area.forklift("a", &["lift"]));
    server.rebuild_bundle(&area);

    // The distinguishing baseline: a full clone of the same remote imports the bundle.
    let full = area.forklift(".", &["--json", "clone", &server.url, "full"]);
    assert_success(&full);
    assert!(json_of(&full)["data"].get("bundle_objects").is_some(), "{}", stdout(&full));
    assert_eq!(
        area.read_file("full/.forklift/warehouse").into_bytes(),
        forklift_core::util::warehouse_utils::framed_marker_bytes("format 1\nfull\n")
    );

    let cached = area.forklift(".", &["--json", "clone", &server.url, "cached", "--cache"]);
    assert_success(&cached);
    assert!(
        json_of(&cached)["data"].get("bundle_objects").is_none(),
        "no bundle: {}",
        stdout(&cached)
    );
    assert_eq!(
        area.read_file("cached/.forklift/warehouse").into_bytes(),
        forklift_core::util::warehouse_utils::framed_marker_bytes("format 1\ncache\n")
    );
    assert!(
        !area.path("cached/.forklift/config/fetch-scope").exists(),
        "a cache records no fetch scope"
    );
    assert_eq!(
        origin_of(&area, "cached").as_deref(),
        Some(server.url.as_str()),
        "a cache records its origin"
    );
    assert_eq!(origin_of(&area, "full"), None, "a full warehouse records no origin");
    assert_eq!(area.read_file("cached/one.txt"), "one signed\n");

    let audit = area.forklift("cached", &["--json", "audit"]);
    assert_success(&audit);
    let scope = &json_of(&audit)["data"]["scope"];
    assert!(scope.is_object(), "the content audit runs: {}", stdout(&audit));
    assert!(scope["fetch_scope"].is_null(), "a cache is not scoped: {}", stdout(&audit));
    assert_eq!(scope["cache"], true, "the pass says it is a cache's: {}", stdout(&audit));
    let human = area.forklift("cached", &["audit"]);
    assert!(stdout(&human).contains("This warehouse is a cache"), "{}", stdout(&human));

    let expand = area.forklift("cached", &["scope", "fetch", "docs"]);
    assert!(!expand.status.success(), "{}", stdout(&expand));
    assert!(
        stderr(&expand).contains("--cache") || stdout(&expand).contains("--cache"),
        "{}{}",
        stdout(&expand),
        stderr(&expand)
    );

    let other = Server::start_at(&area, "server-root-2", None);
    assert_success(&area.forklift("cached", &["config", "set", "remote.url", &other.url]));
    let refused = area.forklift("cached", &["--json", "lift"]);
    assert_eq!(refused.status.code(), Some(11), "{}", stdout(&refused));
    let json = json_of(&refused);
    assert_eq!(json["error"]["code"], "non_origin_remote", "{}", json);
    assert!(json["error"]["message"].as_str().unwrap().contains(&server.url), "{}", json);
    assert!(json["error"]["next_step"].as_str().unwrap().contains(&server.url), "{}", json);

    let both = area.forklift(".", &["clone", &server.url, "both", "--cache", "--only", "src"]);
    assert!(!both.status.success(), "{}", stdout(&both));
    assert!(stderr(&both).contains("--only"), "{}", stderr(&both));
    assert!(!area.path("both").exists(), "nothing was created");
}

/// The parcels of `head`'s history, newest first, each with its root tree, read from `directory`.
fn history_with_roots(area: &TestArea, directory: &str, head: &str) -> Vec<(String, String)> {
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(directory));
    let mut history = Vec::new();
    let mut frontier = vec![head.to_string()];
    let mut seen = std::collections::HashSet::new();

    while let Some(hash) = frontier.pop() {
        if !seen.insert(hash.clone()) {
            continue;
        }

        let parcel = forklift_core::util::object_utils::load_parcel(&hash).unwrap();
        history.push((hash, parcel.tree_hash.clone()));
        frontier.extend(parcel.parents);
    }

    history
}

/// Whether every tree and blob below `tree` is present in `directory`'s store.
fn closure_present(area: &TestArea, directory: &str, tree: &str) -> bool {
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(directory));
    let mut frontier = vec![tree.to_string()];

    while let Some(hash) = frontier.pop() {
        if !forklift_core::util::file_utils::does_object_exist(&hash).unwrap() {
            return false;
        }

        let tree = forklift_core::util::object_utils::load_tree(&hash).unwrap();

        for (_, file) in tree.get_files() {
            if !forklift_core::util::file_utils::does_object_exist(&file.hash).unwrap() {
                return false;
            }
        }

        frontier.extend(tree.get_subtrees().map(|(_, subtree)| subtree.hash.clone()));
    }

    true
}

/// Whether `hash` is in `directory`'s store, loose or packed.
fn object_held(area: &TestArea, directory: &str, hash: &str) -> bool {
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(directory));
    forklift_core::util::file_utils::does_object_exist(hash).unwrap()
}

/// Whether `directory`'s store holds a signature for `parcel`, tabled or loose.
fn signature_held(area: &TestArea, directory: &str, parcel: &str) -> bool {
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(directory));
    forklift_core::util::sign_utils::load_raw_parcel_signature(parcel).unwrap().is_some()
}

/// The signature tables and the count of loose signature sidecars in `directory`'s store.
fn signature_files(area: &TestArea, directory: &str) -> (Vec<PathBuf>, usize) {
    let mut tables = Vec::new();
    let mut sidecars = 0;
    let mut frontier = vec![area.path(&format!("{}/.forklift/objects", directory))];

    while let Some(folder) = frontier.pop() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let path = entry.path();
            match path.extension().and_then(|extension| extension.to_str()) {
                _ if path.is_dir() => frontier.push(path),
                Some("sigs") => tables.push(path),
                Some("sig") => sidecars += 1,
                _ => {}
            }
        }
    }

    (tables, sidecars)
}

/// (vii) A fetch buffers the signatures of its walk and, below a full table's worth, writes them
/// as one signature table, no sidecar each, before the ref moves; a clone walks each pallet's
/// history apart. A fetch that dies partway leaves the parcels it stored unsigned and the ref
/// where it was; the next fetch re-walks them and stores their signatures.
///
/// Revert: publish each wave's signatures as it lands → a table per wave, and the dead fetch's
/// signatures stored → red.
#[test]
fn a_fetch_tables_the_signatures_of_its_walk_and_a_dead_one_stores_none() {
    let area = TestArea::new("fetch-sig-tables");
    let (server, head) = three_signed_parcels(&area);

    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    let (tables, sidecars) = signature_files(&area, "b");
    assert_eq!(sidecars, 0, "a fetch writes no signature sidecar");
    let history = history_with_roots(&area, "b", &head);
    for (parcel, _) in &history {
        assert!(signature_held(&area, "b", parcel), "every fetched parcel is signed: {}", parcel);
    }
    assert_eq!(tables.len(), 2, "a table per walk, main's and the office pallet's: {:?}", tables);

    // Two more parcels; the newer one's file is lost on the remote, so the next fetch dies after
    // storing the parcels and before their content is whole.
    area.write_file("a/src/code.txt", "four\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "four"]));
    area.write_file("a/lost.txt", "the remote loses this for a while\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "five"]));
    assert_success(&area.forklift("a", &["lift"]));
    let new_head = pallet_head(&area, "server-root", "main");
    let new_parcels: Vec<String> = history_with_roots(&area, "a", &new_head)
        .into_iter()
        .map(|(parcel, _)| parcel)
        .filter(|parcel| !history.iter().any(|(old, _)| old == parcel))
        .collect();
    assert_eq!(new_parcels.len(), 2, "{:?}", new_parcels);

    let lost = {
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("a"));
        let root = forklift_core::util::object_utils::load_parcel(&new_head).unwrap().tree_hash;
        let file = forklift_core::util::object_utils::load_tree(&root)
            .unwrap()
            .get_files()
            .find(|(name, _)| name.as_str() == "lost.txt")
            .map(|(_, file)| file.hash.clone());
        file.expect("the fixture's file")
    };
    let held = object_store_path(&area, "server-root", &lost);
    let aside = area.path("lost-aside");
    forklift_core::util::file_utils::rename(&held, &aside)
        .expect("the server holds the file loose");

    let died = area.forklift("b", &["lower"]);
    assert!(!died.status.success(), "the fetch dies: {}", stdout(&died));
    assert_eq!(pallet_head(&area, "b", "main"), head, "no ref moved");
    assert!(
        new_parcels.iter().any(|parcel| object_held(&area, "b", parcel)),
        "sanity: the fetch stored a parcel before it died"
    );
    for parcel in &new_parcels {
        assert!(
            !signature_held(&area, "b", parcel),
            "a dead fetch stores no signature: {}",
            parcel
        );
    }
    assert_eq!(
        signature_files(&area, "b"),
        (tables.clone(), 0),
        "a dead fetch writes no signature file"
    );

    forklift_core::util::file_utils::rename(&aside, &held).unwrap();
    assert_success(&area.forklift("b", &["lower"]));
    assert_eq!(pallet_head(&area, "b", "main"), new_head);
    for parcel in &new_parcels {
        assert!(signature_held(&area, "b", parcel), "the re-walk stores the signature: {}", parcel);
    }
    let (after, sidecars) = signature_files(&area, "b");
    assert_eq!(
        (after.len(), sidecars),
        (tables.len() + 1, 0),
        "the re-walk's signatures land in one new table: {:?}",
        after
    );
}

/// `directory`'s sealed record, compared against exactly `hashes`.
fn assert_record_is(area: &TestArea, directory: &str, hashes: &[&str]) {
    use forklift_core::util::sealed_utils;

    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(directory));
    let mut expected = sealed_utils::header_bytes();
    for hash in hashes {
        expected.extend(sealed_utils::encode_frame(sealed_utils::SealOp::Record, hash).unwrap());
    }

    assert_eq!(
        sealed_utils::read_sealed().unwrap(),
        sealed_utils::parse(&expected).unwrap().set,
        "the record must name exactly {:?}",
        hashes
    );
}

/// A remote whose `main` holds three signed parcels with three different trees, each with a
/// subdirectory, and the area's working copy `a` at its head. Returns the server and the head.
fn three_signed_parcels(area: &TestArea) -> (Server, String) {
    let server = Server::start(area, None);
    prepare_warehouse(area, "a", &server.url);
    assert_success(&area.forklift("a", &["office", "enroll"]));

    for version in ["one", "two", "three"] {
        area.write_file("a/src/code.txt", &format!("{}\n", version));
        area.write_file(&format!("a/docs/{}.txt", version), "notes\n");
        assert_success(&area.forklift("a", &["load", "."]));
        assert_success(&area.forklift("a", &["stack", "-m", version]));
    }
    assert_success(&area.forklift("a", &["lift"]));

    let head = pallet_head(area, "server-root", "main");
    (server, head)
}

/// A cache clone holds every parcel and signature of the history it fetches, and the
/// whole closure of the head it checks out; of every other parcel it records the root tree in the
/// sealed record instead of fetching it, so `audit` passes and counts them held by hash. The meta
/// pallets are fetched whole. A full clone of the same remote is the baseline that holds every
/// root, so the fixture's roots are distinct and absent only because the cache skipped them.
///
/// Revert: push each parcel's root into the cache walk's tree frontier → the older roots are
/// present and the record is empty; skip the record → the clone's ref write is refused; skip
/// the tip's content fetch → nothing is checked out; let the ref write's closure check fetch what
/// it reads → the older roots are present.
#[test]
fn a_cache_franchise_holds_the_parcels_and_its_tip_and_records_the_rest() {
    let area = TestArea::new("cache-fetch");
    let (server, head) = three_signed_parcels(&area);

    assert_success(&area.forklift(".", &["clone", &server.url, "full"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    assert_eq!(area.read_file("cached/src/code.txt"), "three\n");

    let history = history_with_roots(&area, "full", &head);
    let tip_root = history[0].1.clone();
    let older: Vec<&str> = history[1..]
        .iter()
        .map(|(_, root)| root.as_str())
        .filter(|root| *root != tip_root)
        .collect();
    assert!(older.len() >= 2, "the fixture's older parcels have roots of their own: {:?}", history);

    let mut signed = 0;
    for (parcel, root) in &history {
        assert!(object_held(&area, "cached", parcel), "every parcel is held: {}", parcel);
        assert!(closure_present(&area, "full", root), "the baseline holds every root");

        if signature_held(&area, "full", parcel) {
            signed += 1;
            assert!(signature_held(&area, "cached", parcel), "every signature is held: {}", parcel);
        }
    }
    assert!(signed >= 3, "the fixture's parcels are signed");

    assert!(closure_present(&area, "cached", &tip_root), "the tip's whole closure is held");
    for root in &older {
        assert!(!object_held(&area, "cached", root), "an older root is not fetched: {}", root);
    }
    assert_record_is(&area, "cached", &older);

    let audit = area.forklift("cached", &["--json", "audit"]);
    assert_success(&audit);
    let scope = &json_of(&audit)["data"]["scope"];
    assert_eq!(scope["held_by_hash"], older.len(), "{}", stdout(&audit));
    assert!(scope.get("present_and_recorded").is_none(), "{}", stdout(&audit));

    // The meta pallets are fetched whole, whatever the mode.
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("cached"));
    let meta: Vec<String> = forklift_core::util::pallet_utils::all_pallet_refs()
        .unwrap()
        .into_iter()
        .filter(|(pallet, _)| {
            pallet.namespace != forklift_core::util::pallet_utils::PalletNamespace::User
        })
        .map(|(_, head)| head)
        .collect();
    drop(_scope);
    assert!(!meta.is_empty(), "the signed remote has an office pallet");
    for meta_head in &meta {
        for (parcel, root) in history_with_roots(&area, "cached", meta_head) {
            assert!(
                closure_present(&area, "cached", &root),
                "a meta parcel's content is held whole: {}",
                parcel
            );
        }
    }
}

/// Every file under `directory`'s `.forklift`, with its bytes: the store, the sealed record and
/// everything else a command could write there. A lock sidecar is left out: taking a lock creates
/// it empty, and it holds nothing.
fn forklift_dir_snapshot(
    area: &TestArea,
    directory: &str,
) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let root = area.path(&format!("{}/.forklift", directory));
    let mut snapshot = std::collections::BTreeMap::new();
    let mut frontier = vec![root.clone()];

    while let Some(dir) = frontier.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                frontier.push(path);
            } else if path.extension().is_none_or(|extension| extension != "lock") {
                snapshot.insert(
                    path.strip_prefix(&root).unwrap().to_path_buf(),
                    std::fs::read(&path).unwrap(),
                );
            }
        }
    }

    snapshot
}

/// The origin recorded in the warehouse at `directory`, if any.
fn origin_of(area: &TestArea, directory: &str) -> Option<String> {
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(directory));
    forklift_core::util::origin_utils::read_origin().unwrap()
}

/// The subtree `name` of the tree `tree`, read from `directory`.
fn subtree_of(area: &TestArea, directory: &str, tree: &str, name: &str) -> String {
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(directory));
    let tree = forklift_core::util::object_utils::load_tree(tree).unwrap();
    tree.get_subtrees()
        .find(|(subtree, _)| subtree.as_str() == name)
        .map(|(_, subtree)| subtree.hash.clone())
        .unwrap()
}

/// Reading an older parcel's content in a cache fetches each object the read meets absent from the
/// origin, and the record then holds what the read did not reach: the older parcel's root and its
/// `src` subtree are fetched, while its `docs` subtree, which the root's record covered, is
/// recorded in their place. With the remote pointed elsewhere, a read refuses to fetch from it as
/// `non_origin_remote` (exit 11), naming the origin and the other remote. `diff` between two older parcels fetches the other root too, and `audit`
/// still passes over what is held.
///
/// Revert: leave the read path's absent arm without the refill → `show` fails on the absent root;
/// drop the push-down → the record misses the `docs` subtree and `audit` fails over it; map the
/// hook's refusal to a failed fetch → the exit is 1, not 11.
#[test]
fn a_cache_read_of_an_older_parcel_fetches_what_it_reads() {
    let area = TestArea::new("cache-miss-fetch");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "full"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));

    let history = history_with_roots(&area, "full", &head);
    let (oldest, oldest_root) = history[2].clone();
    let (middle, middle_root) = history[1].clone();
    let oldest_docs = subtree_of(&area, "full", &oldest_root, "docs");
    assert!(
        !object_held(&area, "cached", &oldest_root) && !object_held(&area, "cached", &oldest_docs)
    );

    let listed = area.forklift("cached", &["history", &oldest]);
    assert_success(&listed);

    let shown = area.forklift("cached", &["show", &format!("{}:src/code.txt", oldest)]);
    assert_success(&shown);
    assert_eq!(stdout(&shown), "one\n");
    assert!(object_held(&area, "cached", &oldest_root), "the read fetched the root it met absent");
    assert!(
        !object_held(&area, "cached", &oldest_docs),
        "nothing the read did not reach is fetched"
    );
    assert_record_is(&area, "cached", &[&middle_root, &oldest_docs]);

    let other = Server::start_at(&area, "server-root-2", None);
    assert_success(&area.forklift("cached", &["config", "set", "remote.url", &other.url]));
    let elsewhere = area.forklift("cached", &["show", &format!("{}:docs/two.txt", middle)]);
    assert!(!elsewhere.status.success(), "{}", stdout(&elsewhere));
    assert_eq!(
        elsewhere.status.code(),
        Some(11),
        "a remote that is not the origin is refused, not a cache miss"
    );
    assert!(
        stderr(&elsewhere).contains(&server.url) && stderr(&elsewhere).contains(&other.url),
        "the refusal names both: {}",
        stderr(&elsewhere)
    );
    let as_json = area.forklift("cached", &["--json", "show", &format!("{}:docs/two.txt", middle)]);
    assert!(stdout(&as_json).contains("\"non_origin_remote\""), "{}", stdout(&as_json));
    assert!(
        stdout(&as_json).contains("not in this cache warehouse"),
        "the refusal names the read's miss: {}",
        stdout(&as_json)
    );
    assert!(!object_held(&area, "cached", &middle_root));
    assert_success(&area.forklift("cached", &["config", "set", "remote.url", &server.url]));

    let diffed = area.forklift("cached", &["diff", &oldest, &middle]);
    assert_success(&diffed);
    assert!(stdout(&diffed).contains("code.txt"), "{}", stdout(&diffed));
    assert!(object_held(&area, "cached", &middle_root));

    let audit = area.forklift("cached", &["--json", "audit"]);
    assert_success(&audit);
}

/// A cache whose origin cannot be reached refuses a read of content it lacks as a cache miss (exit
/// 36), naming the origin, and the refused read leaves the warehouse's files byte for byte as they
/// were. Once the origin is back, the next step (running the command again) succeeds.
///
/// Revert: classify an unreachable origin as a failed fetch → the exit is 1, not 36.
#[test]
fn a_cache_read_with_its_origin_unreachable_refuses_as_a_cache_miss() {
    let area = TestArea::new("cache-miss-offline");
    let (mut server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "full"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let history = history_with_roots(&area, "full", &head);
    let (oldest, middle) = (history[2].0.clone(), history[1].0.clone());

    server.stop();
    let before = forklift_dir_snapshot(&area, "cached");

    assert_success(&area.forklift("cached", &["history", &oldest]));
    let target = format!("{}:src/code.txt", oldest);
    for args in [
        vec!["--json", "show", target.as_str()],
        vec!["--json", "diff", oldest.as_str(), middle.as_str()],
    ] {
        let refused = area.forklift("cached", &args);
        assert_eq!(
            refused.status.code(),
            Some(36),
            "{:?}: {}{}",
            args,
            stdout(&refused),
            stderr(&refused)
        );
        let json = json_of(&refused);
        assert_eq!(json["error"]["code"], "cache_miss", "{}", json);
        assert!(json["error"]["next_step"].as_str().unwrap().contains(&server.url), "{}", json);
    }

    assert!(
        forklift_dir_snapshot(&area, "cached") == before,
        "a read refused before it fetched anything changes nothing"
    );

    server.restart(&area);
    let shown = area.forklift("cached", &["show", &target]);
    assert_success(&shown);
    assert_eq!(stdout(&shown), "one\n");
}

/// `shift` to a pallet a cache lowered without checking it out reads that head's content, which the
/// record holds by hash, so the checkout fetches it from the origin.
///
/// Revert: leave the read path's absent arm without the refill → `shift` fails on the head's
/// absent root.
#[test]
fn a_cache_shift_to_a_pallet_lowered_elsewhere_fetches_its_head() {
    let area = TestArea::new("cache-miss-shift");
    let (server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));

    assert_success(&area.forklift("a", &["pallet", "create", "feature"]));
    area.write_file("a/src/feature.txt", "feature\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a feature"]));
    assert_success(&area.forklift("a", &["lift"]));
    let feature = pallet_head(&area, "server-root", "feature");

    assert_success(&area.forklift("cached", &["lower", "feature"]));
    let root = history_with_roots(&area, "cached", &feature)[0].1.clone();
    assert!(!object_held(&area, "cached", &root), "lower records the head it does not check out");

    assert_success(&area.forklift("cached", &["shift", "feature"]));
    assert_eq!(area.read_file("cached/src/feature.txt"), "feature\n");
    assert!(closure_present(&area, "cached", &root), "the checkout fetched the head's closure");
    assert_success(&area.forklift("cached", &["audit"]));
}

/// A cache lowers a pallet whose head has a tree the cache already holds, over a file it holds only
/// as a delta whose base is lost: the file is recorded, so the ref may land. Every
/// command that leans on the record then takes the file as one the origin holds: `audit` passes,
/// `heal` names it and keeps its record, `remote move` refuses a server that lacks it and takes one
/// that holds it, `store evict` keeps its record, and `restore` fetches it from the new origin.
///
/// Revert: judge the file held by presence while recording → the lower is refused as incomplete;
/// leave it out of the move's check → the refusal does not name it; leave out heal's note → red.
#[test]
fn a_cache_lower_records_a_file_whose_delta_base_is_lost() {
    let area = TestArea::new("cache-lower-lost-base");
    let (server, _) = three_signed_parcels(&area);
    let stale = serve_copy(&area, "server-root", "stale-root");
    let stack = |content: &str, message: &str| {
        area.write_file("a/long.txt", content);
        assert_success(&area.forklift("a", &["load", "."]));
        assert_success(&area.forklift("a", &["stack", "-m", message]));
    };
    let text = long_text("as first stacked");
    stack(&text, "a long file");
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let file = hold_on_a_lost_base(&area, "cached", &text);

    assert_success(&area.forklift("a", &["pallet", "create", "feature"]));
    stack("short\n", "shorten it");
    stack(&text, "and back");
    assert_success(&area.forklift("a", &["lift"]));
    let feature = pallet_head(&area, "server-root", "feature");

    assert_success(&area.forklift("cached", &["lower", "feature"]));
    assert_eq!(pallet_head(&area, "cached", "feature"), feature);
    assert!(recorded(&area, "cached", &file), "the unreadable file is recorded");
    assert_success(&area.forklift("cached", &["audit"]));

    let healed = area.forklift("cached", &["heal"]);
    assert_success(&healed);
    let note = format!("Object {} stays in the sealed-object record", file);
    assert!(stdout(&healed).contains(&note), "{}", stdout(&healed));
    assert!(recorded(&area, "cached", &file), "heal keeps the record");

    let refused = json_of(&area.forklift("cached", &["--json", "remote", "move", &stale.url]));
    assert_eq!(refused["error"]["code"], "origin_move_incomplete", "{}", refused);
    let missing = refused["error"]["details"]["missing"].as_array().unwrap();
    assert!(missing.contains(&serde_json::json!(file)), "{}", refused);
    let copy = serve_copy(&area, "server-root", "copy-root");
    assert_success(&area.forklift("cached", &["remote", "move", &copy.url]));

    assert_success(&area.forklift("cached", &["store", "evict"]));
    assert!(recorded(&area, "cached", &file), "an eviction keeps the record");
    forklift_core::util::file_utils::remove_file(area.path("cached/long.txt")).unwrap();
    assert_success(&area.forklift("cached", &["restore", "long.txt"]));
    assert_eq!(area.read_file("cached/long.txt"), text);
}

/// Every file under `directory`, its `.forklift` included, with its bytes. A lock sidecar is left
/// out, as in [`forklift_dir_snapshot`].
fn bay_snapshot(
    area: &TestArea,
    directory: &str,
) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let root = area.path(directory);
    let mut snapshot = std::collections::BTreeMap::new();
    let mut frontier = vec![root.clone()];

    while let Some(dir) = frontier.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                frontier.push(path);
            } else if path.extension().is_none_or(|extension| extension != "lock") {
                snapshot.insert(
                    path.strip_prefix(&root).unwrap().to_path_buf(),
                    std::fs::read(&path).unwrap(),
                );
            }
        }
    }

    snapshot
}

/// The hash of the file `name` in the tree `tree`, read from `directory`.
fn file_of(area: &TestArea, directory: &str, tree: &str, name: &str) -> String {
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(directory));
    let tree = forklift_core::util::object_utils::load_tree(tree).unwrap();
    tree.get_files()
        .find(|(file, _)| file.as_str() == name)
        .map(|(_, file)| file.hash.clone())
        .unwrap()
}

/// On the fixture of [`three_signed_parcels`], a `feature` pallet lifted from `a` that adds two
/// files under `src` and removes `docs/one.txt`. Returns its head, its root, and the two new
/// files' blobs.
fn lift_feature(area: &TestArea) -> (String, String, [String; 2]) {
    assert_success(&area.forklift("a", &["pallet", "create", "feature"]));
    area.write_file("a/src/feature.txt", "feature\n");
    area.write_file("a/src/more.txt", "more\n");
    forklift_core::util::file_utils::remove_file(area.path("a/docs/one.txt")).unwrap();
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a feature"]));
    assert_success(&area.forklift("a", &["lift"]));

    let head = pallet_head(area, "server-root", "feature");
    let root = history_with_roots(area, "a", &head)[0].1.clone();
    let src = subtree_of(area, "a", &root, "src");
    let blobs = [file_of(area, "a", &src, "feature.txt"), file_of(area, "a", &src, "more.txt")];

    (head, root, blobs)
}

/// A cache `shift`, a fast-forward `consolidate` and a merging one each fetch the content they are
/// about to write before they change anything, so with the origin unreachable each refuses as a
/// cache miss (exit 36) with the bay byte for byte as it was: no file removed, no marker raised. Here the target's trees are held (a `show` fetched
/// them) and only its two new blobs are recorded, so the refusal comes from the phase that fetches
/// what it writes, not from planning over the trees. With the origin back, the shift succeeds.
///
/// Revert: drop shift's or the fast-forward's presence phase → it removes `docs/one.txt` and
/// raises its marker before the first write meets the absent blob; drop the merge's → it raises
/// its marker first.
///
/// Over the 10 s budget on the Windows runner (16 s on 2026-11-03), where each refusal adds about
/// 4 s: it dials the stopped origin twice, and the same setup without the refusals takes about
/// 5 s there. The three refusals are three presence phases, each of which has to be the one that
/// refuses, and the origin has to be unreachable rather than answering with an error.
#[test]
fn a_cache_shift_with_its_origin_unreachable_refuses_before_it_changes_anything() {
    let area = TestArea::new("cache-phase-offline");
    let (mut server, _) = three_signed_parcels(&area);
    let (feature, root, blobs) = lift_feature(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    assert_success(&area.forklift("cached", &["lower", "feature"]));

    for file in ["src/code.txt", "docs/two.txt"] {
        assert_success(&area.forklift("cached", &["show", &format!("{}:{}", feature, file)]));
    }
    for tree in
        [root.clone(), subtree_of(&area, "a", &root, "src"), subtree_of(&area, "a", &root, "docs")]
    {
        assert!(object_held(&area, "cached", &tree), "the target's trees are held: {}", tree);
    }
    for blob in &blobs {
        assert!(!object_held(&area, "cached", blob), "the new blob is absent: {}", blob);
    }

    server.stop();

    let refuses_unchanged = |args: &[&str]| {
        let before = bay_snapshot(&area, "cached");
        let refused = area.forklift("cached", &[&["--json"][..], args].concat());
        assert_eq!(
            refused.status.code(),
            Some(36),
            "{:?}: {}{}",
            args,
            stdout(&refused),
            stderr(&refused)
        );
        let json = json_of(&refused);
        assert_eq!(json["error"]["code"], "cache_miss", "{:?}: {}", args, json);
        assert!(
            json["error"]["next_step"].as_str().unwrap().contains(&server.url),
            "{:?}: {}",
            args,
            json
        );
        assert!(bay_snapshot(&area, "cached") == before, "{:?} refused changes nothing", args);
    };

    refuses_unchanged(&["shift", "feature"]);
    refuses_unchanged(&["consolidate", "feature"]);

    // Diverged, the same consolidate is a merge, which takes the two blobs from `feature`.
    area.write_file("cached/local.txt", "local\n");
    assert_success(&area.forklift("cached", &["load", "."]));
    assert_success(&area.forklift("cached", &["stack", "-m", "local"]));
    refuses_unchanged(&["consolidate", "feature"]);

    server.restart(&area);
    assert_success(&area.forklift("cached", &["shift", "feature"]));
    assert_eq!(area.read_file("cached/src/more.txt"), "more\n");
    assert!(!area.path("cached/docs/one.txt").exists());
    assert_success(&area.forklift("cached", &["audit"]));
}

/// `heal` of a stopped `shift` whose fetched content is gone again asks the origin for it before it
/// removes a file, so an origin it cannot reach leaves the working directory as it was.
#[test]
fn a_cache_heal_with_its_origin_unreachable_removes_nothing() {
    cache_heal_offline("cache-heal-offline", "docs/new.txt");
}

/// The same where the file to fetch goes below the one to remove, so it can only be written after.
#[test]
fn a_cache_heal_with_its_origin_unreachable_keeps_a_file_that_becomes_a_folder() {
    cache_heal_offline("cache-heal-offline-folder", "docs/one.txt/inner.txt");
}

/// Stop a cache `shift` to a pallet that adds `added` and drops `docs/one.txt`, and `heal` it with
/// the origin gone, then with it back.
fn cache_heal_offline(name: &str, added: &str) {
    let area = TestArea::new(name);
    let (mut server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift("a", &["pallet", "create", "feature"]));
    forklift_core::util::file_utils::remove_file(area.path("a/docs/one.txt")).unwrap();
    let shown = format!("{}/shown.txt", added.rsplit_once('/').expect("a folder").0);
    area.write_file(&format!("a/{added}"), "added\n");
    area.write_file(&format!("a/{shown}"), "shown\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a feature"]));
    assert_success(&area.forklift("a", &["lift"]));
    let feature = pallet_head(&area, "server-root", "feature");
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    assert_success(&area.forklift("cached", &["lower", "feature"]));

    // The cache gets every tree this way, but not the added file.
    for file in ["src/code.txt", shown.as_str()] {
        assert_success(&area.forklift("cached", &["show", &format!("{}:{}", feature, file)]));
    }

    let metadata = area.path("cached/.forklift");
    let metadata_before = area.path("metadata-before");
    copy_dir(&metadata, &metadata_before);
    let removed = area.path("cached/docs/one.txt");
    let content = std::fs::read(&removed).unwrap();
    let marker = metadata.join(
        forklift_core::util::operation_utils::marker_path().file_name().expect("a marker file"),
    );
    for at in 1..60 {
        forklift_command()
            .args(["shift", "feature"])
            .current_dir(area.path("cached"))
            .env("FORKLIFT_GLOBAL_CONFIG", area.path("area-global.toml"))
            .env("FORKLIFT_DEBUG_CRASH_AT_RENAME", at.to_string())
            .output()
            .unwrap();
        if marker.exists() {
            break;
        }
    }
    assert!(marker.exists(), "no stop left the shift unfinished");

    // As a shift stopped right after its marker, with nothing fetched and nothing removed.
    let raised = std::fs::read(&marker).unwrap();
    forklift_core::util::file_utils::remove_dir_all(&metadata).unwrap();
    copy_dir(&metadata_before, &metadata);
    std::fs::write(&marker, raised).unwrap();
    if removed.is_dir() {
        forklift_core::util::file_utils::remove_dir_all(&removed).unwrap();
    } else {
        let _ = forklift_core::util::file_utils::remove_file(area.path(&format!("cached/{added}")));
    }
    std::fs::create_dir_all(removed.parent().unwrap()).unwrap();
    std::fs::write(&removed, content).unwrap();

    server.stop();
    let refused = area.forklift("cached", &["heal"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(removed.is_file(), "a file was removed: {}", stderr(&refused));

    server.restart(&area);
    assert_success(&area.forklift("cached", &["heal"]));
    assert_eq!(area.read_file(&format!("cached/{added}")), "added\n");
    assert!(!removed.is_file());
}

/// The proxied origin of a cache warehouse `cached` cloned through it, and every request path
/// the cache sent it since the last [`Seen::clear`].
struct Seen {
    _proxy: InterceptingProxy,
    paths: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl Seen {
    fn franchise(area: &TestArea, server: &Server) -> Seen {
        let paths: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let saw = std::sync::Arc::clone(&paths);
        let proxy = InterceptingProxy::start(&server.url, move |path| {
            saw.lock().unwrap().push(path.to_string());
            None
        });
        assert_success(&area.forklift(".", &["clone", &proxy.url, "cached", "--cache"]));
        Seen { _proxy: proxy, paths }
    }

    fn clear(&self) {
        self.paths.lock().unwrap().clear();
    }

    /// How many object requests were sent (a batch, or one object fetched alone), after asserting
    /// that none of `batched` was fetched alone.
    fn object_requests(&self, batched: &[String]) -> usize {
        let paths = self.paths.lock().unwrap().clone();
        for hash in batched {
            assert!(
                !paths.iter().any(|path| path.ends_with(hash.as_str())),
                "{} was fetched on its own: {:?}",
                hash,
                paths
            );
        }
        paths.iter().filter(|path| path.starts_with("/v1/objects/")).count()
    }
}

/// A cache `shift` onto a head whose trees the cache lacks asks the origin for them one request per
/// level of the walk, then for the files it writes in one more: the root, then `src` and `docs` in
/// one batch, then the two new blobs in another.
///
/// Revert: drop the planner's tree walk → each tree is fetched by the read that meets it, one
/// request per tree; send the files' hashes each on its own → a request per blob.
#[test]
fn a_cache_shift_fetches_the_trees_it_plans_over_one_batch_per_level() {
    let area = TestArea::new("cache-phase-levels");
    let (server, _) = three_signed_parcels(&area);
    let (_, root, blobs) = lift_feature(&area);
    let trees =
        [root.clone(), subtree_of(&area, "a", &root, "src"), subtree_of(&area, "a", &root, "docs")];

    let seen = Seen::franchise(&area, &server);
    assert_success(&area.forklift("cached", &["lower", "feature"]));
    for tree in &trees {
        assert!(!object_held(&area, "cached", tree), "the target's tree is absent: {}", tree);
    }
    seen.clear();

    assert_success(&area.forklift("cached", &["shift", "feature"]));
    assert_eq!(area.read_file("cached/src/more.txt"), "more\n");

    assert_eq!(
        seen.object_requests(&[&trees[1..], &blobs[..]].concat()),
        3,
        "{:?}",
        seen.paths.lock().unwrap()
    );
    assert_success(&area.forklift("cached", &["audit"]));
}

/// A merging `consolidate` in a cache plans over their trees one request per level, then fetches
/// every blob its planning reads in one batch: here their side of the two files both sides
/// changed, and of the file the bay deleted and they changed, which is put back in conflict.
///
/// Revert: drop the merge's tree walk → a request per tree; drop its blob batch → a request per
/// file merged; load the put-back blob during the walk again → a request for it alone.
#[test]
fn a_cache_merge_fetches_its_trees_by_level_and_its_blobs_in_one_batch() {
    let area = TestArea::new("cache-merge-levels");
    let (server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift("a", &["pallet", "create", "feature"]));
    for (file, content) in [
        ("src/code.txt", "feature\n"),
        ("docs/two.txt", "feature two\n"),
        ("docs/three.txt", "feature three\n"),
    ] {
        area.write_file(&format!("a/{}", file), content);
    }
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a feature"]));
    assert_success(&area.forklift("a", &["lift"]));
    let feature = pallet_head(&area, "server-root", "feature");
    let root = history_with_roots(&area, "a", &feature)[0].1.clone();
    let (src, docs) = (subtree_of(&area, "a", &root, "src"), subtree_of(&area, "a", &root, "docs"));
    let theirs = vec![
        root.clone(),
        src.clone(),
        docs.clone(),
        file_of(&area, "a", &src, "code.txt"),
        file_of(&area, "a", &docs, "two.txt"),
        file_of(&area, "a", &docs, "three.txt"),
    ];

    let seen = Seen::franchise(&area, &server);
    assert_success(&area.forklift("cached", &["lower", "feature"]));
    area.write_file("cached/src/code.txt", "local\n");
    area.write_file("cached/docs/two.txt", "local two\n");
    forklift_core::util::file_utils::remove_file(area.path("cached/docs/three.txt")).unwrap();
    assert_success(&area.forklift("cached", &["load", "."]));
    assert_success(&area.forklift("cached", &["stack", "-m", "local"]));
    for hash in &theirs {
        assert!(!object_held(&area, "cached", hash), "their side is absent: {}", hash);
    }
    seen.clear();

    assert_success(&area.forklift("cached", &["consolidate", "feature"]));
    assert_eq!(
        area.read_file("cached/docs/three.txt"),
        "feature three\n",
        "the file the bay deleted is put back"
    );
    for (file, ours, theirs) in
        [("src/code.txt", "local\n", "feature\n"), ("docs/two.txt", "local two\n", "feature two\n")]
    {
        let content = area.read_file(&format!("cached/{}", file));
        assert!(
            content.contains("<<<<<<<") && content.contains(ours) && content.contains(theirs),
            "{}: {}",
            file,
            content
        );
    }
    let conflicts = area.forklift("cached", &["--json", "conflicts"]);
    assert_success(&conflicts);
    let mut paths: Vec<String> = json_of(&conflicts)["data"]["conflicts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|conflict| conflict["path"].as_str().unwrap().to_string())
        .collect();
    paths.sort();
    assert_eq!(paths, ["docs/three.txt", "docs/two.txt", "src/code.txt"]);

    assert_eq!(seen.object_requests(&theirs[1..]), 3, "{:?}", seen.paths.lock().unwrap());
}

/// With the subtrees of the target absent as well, a cache `shift`, a fast-forward `consolidate`
/// and a merging one refuse as a cache miss while they plan, before they change anything.
///
/// Revert: drop the planners' prefetch → the same refusals come from the planners' reads, so
/// this stays green: it pins the code and the unchanged bay, not which fetch refused.
///
/// Over the 10 s budget on the Windows runner (19 s on 2026-11-03) for the reason
/// [`a_cache_shift_with_its_origin_unreachable_refuses_before_it_changes_anything`] is: three
/// refusals by an unreachable origin, each a planner of its own.
#[test]
fn a_cache_shift_over_absent_trees_with_its_origin_unreachable_refuses_unchanged() {
    let area = TestArea::new("cache-plan-offline");
    let (mut server, _) = three_signed_parcels(&area);
    let (_, root, _) = lift_feature(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    assert_success(&area.forklift("cached", &["lower", "feature"]));
    for tree in
        [root.clone(), subtree_of(&area, "a", &root, "src"), subtree_of(&area, "a", &root, "docs")]
    {
        assert!(!object_held(&area, "cached", &tree), "the target's tree is absent: {}", tree);
    }

    server.stop();

    let refuses_unchanged = |args: &[&str]| {
        let before = bay_snapshot(&area, "cached");
        let refused = area.forklift("cached", &[&["--json"][..], args].concat());
        assert_eq!(
            refused.status.code(),
            Some(36),
            "{:?}: {}{}",
            args,
            stdout(&refused),
            stderr(&refused)
        );
        let json = json_of(&refused);
        assert_eq!(json["error"]["code"], "cache_miss", "{:?}: {}", args, json);
        assert!(
            json["error"]["next_step"].as_str().unwrap().contains(&server.url),
            "{:?}: {}",
            args,
            json
        );
        assert!(bay_snapshot(&area, "cached") == before, "{:?} refused changes nothing", args);
    };

    refuses_unchanged(&["shift", "feature"]);
    refuses_unchanged(&["consolidate", "feature"]);

    area.write_file("cached/local.txt", "local\n");
    assert_success(&area.forklift("cached", &["load", "."]));
    assert_success(&area.forklift("cached", &["stack", "-m", "local"]));
    refuses_unchanged(&["consolidate", "feature"]);

    server.restart(&area);
    assert_success(&area.forklift("cached", &["consolidate", "feature"]));
    assert_eq!(area.read_file("cached/src/more.txt"), "more\n");
    assert_success(&area.forklift("cached", &["audit"]));
}

/// `lower` in a cache checks out the remote's new head, so it fetches that head's whole closure and
/// records the root of every other new parcel; the root of the tip it moved from stays held.
///
/// Revert: skip lower's content fetch → the checkout fails on the new head's absent root.
#[test]
fn a_cache_lower_fetches_the_new_tip_and_records_what_it_skips() {
    let area = TestArea::new("cache-lower");
    let (server, old_head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let old_root = history_with_roots(&area, "cached", &old_head)[0].1.clone();
    let recorded_before: Vec<String> = history_with_roots(&area, "cached", &old_head)[1..]
        .iter()
        .map(|(_, root)| root.clone())
        .filter(|root| *root != old_root)
        .collect();

    for version in ["four", "five"] {
        area.write_file("a/src/code.txt", &format!("{}\n", version));
        assert_success(&area.forklift("a", &["load", "."]));
        assert_success(&area.forklift("a", &["stack", "-m", version]));
    }
    assert_success(&area.forklift("a", &["lift"]));
    let new_head = pallet_head(&area, "server-root", "main");

    assert_success(&area.forklift("cached", &["lower"]));
    assert_eq!(area.read_file("cached/src/code.txt"), "five\n");
    assert_eq!(pallet_head(&area, "cached", "main"), new_head);

    let history = history_with_roots(&area, "cached", &new_head);
    let (new_root, between_root) = (history[0].1.clone(), history[1].1.clone());
    assert!(closure_present(&area, "cached", &new_root), "the new tip's closure is held");
    assert!(
        !object_held(&area, "cached", &between_root),
        "the parcel between is recorded, not fetched"
    );
    assert!(closure_present(&area, "cached", &old_root), "the tip lowered from stays held");

    let mut expected: Vec<&str> = recorded_before.iter().map(String::as_str).collect();
    expected.push(&between_root);
    assert_record_is(&area, "cached", &expected);
    assert_success(&area.forklift("cached", &["audit"]));
}

/// A cache fetch records the roots it skips before it returns, so before any caller can move a ref
/// onto the head: run in-process with no ref write after it, the record already names the new
/// head's root, and the ref has not moved.
///
/// Revert: record the roots after returning (or not at all) → the record lacks the root here.
#[test]
fn a_cache_fetch_records_before_it_returns() {
    let area = TestArea::new("cache-record-order");
    let (server, old_head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));

    area.write_file("a/src/code.txt", "four\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "four"]));
    assert_success(&area.forklift("a", &["lift"]));
    let new_head = pallet_head(&area, "server-root", "main");

    cache_fetch_in_process(&area, "cached", &server.url, &new_head);

    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("cached"));
    let new_root = forklift_core::util::object_utils::load_parcel(&new_head).unwrap().tree_hash;
    assert!(
        !forklift_core::util::file_utils::does_object_exist(&new_root).unwrap(),
        "a recorded head's root is not fetched"
    );
    assert!(
        forklift_core::util::sealed_utils::read_sealed().unwrap().contains(&new_root),
        "the root is recorded when the fetch returns"
    );
    drop(_scope);

    assert_eq!(pallet_head(&area, "cached", "main"), old_head, "the fetch moves no ref");
}

/// A lift from a cache onto a diverged remote auto-merges: the merge reads the remote head's tree,
/// so the fetch before it brings that head's whole closure, and the merged parcel lifts.
///
/// Revert: skip the auto-merge's content fetch → the merge cannot read the remote's tree.
#[test]
fn a_cache_lift_auto_merges_a_diverged_remote() {
    let area = TestArea::new("cache-auto-merge");
    let (server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));

    area.write_file("a/from_a.txt", "a\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a's file"]));
    assert_success(&area.forklift("a", &["lift"]));
    let theirs = pallet_head(&area, "server-root", "main");

    area.write_file("cached/from_cache.txt", "cache\n");
    assert_success(&area.forklift("cached", &["load", "."]));
    assert_success(&area.forklift("cached", &["stack", "-m", "the cache's file"]));
    let lifted = area.forklift("cached", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("auto-merged"), "{}", stdout(&lifted));
    assert_eq!(area.read_file("cached/from_a.txt"), "a\n");

    let their_root = history_with_roots(&area, "cached", &theirs)[0].1.clone();
    assert!(closure_present(&area, "cached", &their_root), "the merged-in head's closure is held");
    assert_success(&area.forklift("cached", &["audit"]));
}

/// A new pallet's first lift stops its walk where the pallet branched off another the remote
/// holds, since the remote holds every head's closure: it uploads the one new parcel, not the
/// history beneath it. In a cache that walk would also have read every older root the cache holds
/// only by record, fetching the history one object at a time; both recorded roots stay absent. The
/// lift lands a pallet a full clone of the remote checks out and audits.
///
/// Revert: stop the walk only at the lifted pallet's own remote head → three more parcels are sent
/// and the recorded roots are fetched.
#[test]
fn a_new_pallets_first_lift_stops_at_the_history_the_remote_holds() {
    let area = TestArea::new("lift-new-pallet");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));

    let history = history_with_roots(&area, "cached", &head);
    let (middle_root, oldest_root) = (history[1].1.clone(), history[2].1.clone());
    assert_record_is(&area, "cached", &[&middle_root, &oldest_root]);

    for warehouse in ["a", "cached"] {
        assert_success(
            &area.forklift(warehouse, &["pallet", "create", &format!("feature-{}", warehouse)]),
        );
        area.write_file(&format!("{}/src/feature.txt", warehouse), &format!("{}\n", warehouse));
        assert_success(&area.forklift(warehouse, &["load", "."]));
        assert_success(&area.forklift(warehouse, &["stack", "-m", "the feature"]));

        let lifted = area.forklift(warehouse, &["--json", "lift"]);
        assert_success(&lifted);
        let value: serde_json::Value = serde_json::from_str(&stdout(&lifted)).unwrap();
        assert_eq!(value["data"]["new_parcels"], 1, "{}: {}", warehouse, value);
    }

    assert!(
        !object_held(&area, "cached", &oldest_root),
        "the lift fetched a root it holds by record"
    );
    assert!(
        !object_held(&area, "cached", &middle_root),
        "the lift fetched a root it holds by record"
    );
    assert_success(&area.forklift("cached", &["audit"]));

    assert_success(
        &area.forklift(".", &["clone", &server.url, "full", "--pallet", "feature-cached"]),
    );
    assert_eq!(area.read_file("full/src/feature.txt"), "cached\n");
    assert_success(&area.forklift("full", &["audit"]));
}

/// Fetch `head` into `directory` in-process, as a cache fetch that no ref write follows.
fn cache_fetch_in_process(area: &TestArea, directory: &str, url: &str, head: &str) {
    // A current-thread runtime: the fetch spawns its transfers, and the storage scope is a
    // thread-local, so the tasks must stay on this thread.
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(directory));
    let client = forklift_core::util::remote_utils::RemoteClient::new(url, None).unwrap();

    runtime
        .block_on(forklift_core::util::remote_utils::fetch_history_scoped(
            &client,
            head,
            "main",
            &Progress::NONE,
        ))
        .expect("fetch");
}

/// The parcel of the remote's head can already be in a cache with its root only recorded, when a
/// fetch that checked nothing out brought it. A lift that auto-merges that head still fetches its
/// content, since the merge reads it.
///
/// Revert: fetch the head's content only when its parcel is absent → the merge cannot read the
/// remote's tree.
#[test]
fn a_cache_auto_merge_fetches_a_held_parcels_content() {
    let area = TestArea::new("cache-merge-held");
    let (server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));

    area.write_file("a/from_a.txt", "a\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a's file"]));
    assert_success(&area.forklift("a", &["lift"]));
    let theirs = pallet_head(&area, "server-root", "main");

    cache_fetch_in_process(&area, "cached", &server.url, &theirs);
    let their_root = history_with_roots(&area, "cached", &theirs)[0].1.clone();
    assert!(
        !object_held(&area, "cached", &their_root),
        "the fixture holds their parcel without its root"
    );

    area.write_file("cached/from_cache.txt", "cache\n");
    assert_success(&area.forklift("cached", &["load", "."]));
    assert_success(&area.forklift("cached", &["stack", "-m", "the cache's file"]));
    let lifted = area.forklift("cached", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("auto-merged"), "{}", stdout(&lifted));
    assert_eq!(area.read_file("cached/from_a.txt"), "a\n");
    assert!(closure_present(&area, "cached", &their_root), "the merged-in head's closure is held");
}

/// A `lower` that finds the remote diverged merges the remote head in, so a cache fetches that
/// head's content first, and the merge it stacks lifts and audits clean.
///
/// Revert: skip the head's content fetch on the diverged path → the merge cannot read the remote
/// head's files.
#[test]
fn a_diverged_cache_lower_merges_the_remote_head() {
    let area = TestArea::new("cache-lower-diverged");
    let (server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));

    area.write_file("a/from_a.txt", "a\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a's file"]));
    assert_success(&area.forklift("a", &["lift"]));

    area.write_file("cached/from_cache.txt", "cache\n");
    assert_success(&area.forklift("cached", &["load", "."]));
    assert_success(&area.forklift("cached", &["stack", "-m", "the cache's file"]));
    let lowered = area.forklift("cached", &["--json", "lower"]);
    assert_success(&lowered);
    assert_eq!(json_of(&lowered)["data"]["outcome"], "merged", "{}", stdout(&lowered));
    assert_eq!(area.read_file("cached/from_a.txt"), "a\n");
    assert_success(&area.forklift("cached", &["lift"]));
    assert_success(&area.forklift("cached", &["audit"]));
}

/// A lift onto a diverged remote from a dirty cache does not auto-merge, and is refused, naming the
/// lower that merges; the remote head's content is fetched for it all the same.
///
/// Revert: fetch the head's content only once the warehouse is found clean → the remote head's
/// root stays absent after the refusal.
#[test]
fn a_dirty_cache_lift_fetches_the_diverged_heads_content() {
    let area = TestArea::new("cache-lift-dirty");
    let (server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));

    area.write_file("a/from_a.txt", "a\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "a's file"]));
    assert_success(&area.forklift("a", &["lift"]));
    let theirs = pallet_head(&area, "server-root", "main");

    area.write_file("cached/from_cache.txt", "cache\n");
    assert_success(&area.forklift("cached", &["load", "."]));
    assert_success(&area.forklift("cached", &["stack", "-m", "the cache's file"]));
    area.write_file("cached/src/code.txt", "edited, not loaded\n");
    let lifted = area.forklift("cached", &["lift"]);
    assert!(!lifted.status.success(), "a dirty diverged lift is refused: {}", stdout(&lifted));

    let their_root = history_with_roots(&area, "cached", &theirs)[0].1.clone();
    assert!(closure_present(&area, "cached", &their_root), "the diverged head's content is held");
}

/// A content fetch that fails partway has stored its root and some trees but not what lies below
/// them. Before it returns the error it records those absences, so the closure is whole up to the
/// record. No ref moved, so the closing audit only shows the failure left nothing else behind.
///
/// Revert: return the fill's error without recording → the missing file is not recorded.
#[test]
fn a_failed_cache_fill_records_what_it_left_absent() {
    let area = TestArea::new("cache-fill-fails");
    let (server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));

    area.write_file("a/docs/deep/lost.txt", "the remote loses this\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "four"]));
    assert_success(&area.forklift("a", &["lift"]));
    let new_head = pallet_head(&area, "server-root", "main");

    let lost = {
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("a"));
        let mut tree = forklift_core::util::object_utils::load_parcel(&new_head).unwrap().tree_hash;
        for directory in ["docs", "deep"] {
            let next = forklift_core::util::object_utils::load_tree(&tree)
                .unwrap()
                .get_subtrees()
                .find(|(name, _)| name.as_str() == directory)
                .map(|(_, subtree)| subtree.hash.clone());
            tree = next.expect("the fixture's directory");
        }
        let file = forklift_core::util::object_utils::load_tree(&tree)
            .unwrap()
            .get_files()
            .find(|(name, _)| name.as_str() == "lost.txt")
            .map(|(_, file)| file.hash.clone());
        file.expect("the fixture's file")
    };
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "server-root", &lost))
        .expect("the server holds the file loose");

    let lowered = area.forklift("cached", &["lower"]);
    assert!(!lowered.status.success(), "the fill fails: {}", stdout(&lowered));
    assert_ne!(pallet_head(&area, "cached", "main"), new_head, "no ref moved");

    let new_root = history_with_roots(&area, "cached", &new_head)[0].1.clone();
    assert!(object_held(&area, "cached", &new_root), "the fill stored the root before failing");
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("cached"));
    assert!(
        forklift_core::util::sealed_utils::read_sealed().unwrap().contains(&lost),
        "the missing file is recorded"
    );
    drop(_scope);
    assert_success(&area.forklift("cached", &["audit"]));
}

/// A root can be present while objects beneath it are absent, when a fetch of its closure stopped
/// partway. Recording what a fetch skips then records those absences, not the root.
///
/// Revert: record only absent roots → the record lacks the absent subtree.
#[test]
fn recording_a_present_root_records_what_is_absent_beneath_it() {
    let area = TestArea::new("cache-record-beneath");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));

    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("cached"));
    let root = forklift_core::util::object_utils::load_parcel(&head).unwrap().tree_hash;
    let subtree = forklift_core::util::object_utils::load_tree(&root)
        .unwrap()
        .get_subtrees()
        .map(|(_, subtree)| subtree.hash.clone())
        .next()
        .expect("the fixture's root has a subdirectory");

    let loose =
        area.path(&format!("cached/.forklift/objects/{}/{}", &subtree[0..2], &subtree[2..]));
    forklift_core::util::file_utils::remove_file(&loose).expect("the subtree is loose");
    assert!(!forklift_core::util::file_utils::does_object_exist(&subtree).unwrap());
    assert!(!forklift_core::util::sealed_utils::read_sealed().unwrap().contains(&subtree));

    forklift_core::util::sealed_utils::record_absences_under(&[root.clone(), root.clone()])
        .unwrap();
    let after = forklift_core::util::sealed_utils::read_sealed().unwrap();
    assert!(after.contains(&subtree), "the absent subtree is recorded");
    assert!(!after.contains(&root), "the present root is not");
}

/// The heads `server-root` holds, as the origin would answer for them: every pallet head.
#[cfg(unix)]
fn origin_heads(area: &TestArea) -> Vec<String> {
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("server-root"));
    forklift_core::util::pallet_utils::all_pallet_refs()
        .unwrap()
        .into_iter()
        .map(|(_, head)| head)
        .collect()
}

/// Whether `directory`'s sealed record holds `hash`.
fn recorded(area: &TestArea, directory: &str, hash: &str) -> bool {
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(directory));
    forklift_core::util::sealed_utils::read_sealed().unwrap().contains(hash)
}

/// Record a move of the origin in `directory` as standing in `phase`, as the move command's first
/// step would, through the core API.
fn record_move_intent(
    area: &TestArea,
    directory: &str,
    phase: forklift_core::util::origin_move::Phase,
) {
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(directory));
    forklift_core::util::origin_move::begin_for_tests(phase);
}

/// Assert that `args`, run in `directory`, refuses as `origin_move_pending` (exit 37) in `phase`,
/// naming the way out, and leaves every file under `.forklift` as it was.
fn assert_move_pending(
    area: &TestArea,
    directory: &str,
    args: &[&str],
    phase: forklift_core::util::origin_move::Phase,
) {
    let before = forklift_dir_snapshot(area, directory);
    let refused = area.forklift(directory, &[&["--json"][..], args].concat());
    assert_eq!(
        refused.status.code(),
        Some(37),
        "{:?} ({:?}): {}{}",
        args,
        phase,
        stdout(&refused),
        stderr(&refused)
    );
    let json = json_of(&refused);
    assert_eq!(json["error"]["code"], "origin_move_pending", "{:?}: {}", args, json);
    let next_step = json["error"]["next_step"].as_str().unwrap();
    assert!(next_step.contains("remote move http://new-origin.example"), "{:?}: {}", args, json);
    assert_eq!(
        next_step.contains("remote abort"),
        phase == forklift_core::util::origin_move::Phase::Checking,
        "{:?}: only a checking move can be abandoned: {}",
        args,
        json
    );
    assert!(
        forklift_dir_snapshot(area, directory) == before,
        "{:?} ({:?}) changes nothing",
        args,
        phase
    );
}

/// While a move of a partial warehouse's origin stands, in either phase, nothing talks to a
/// remote and nothing writes what the move checks: with `remote.url` still the origin, the remote
/// listing, `office rotate` and `accept-regenesis`, `lower`, `lift`, `scope fetch`, `scope prune` and
/// the remote `--delete` and `--restore` refuse up front, and so do the local writers: an `undo`
/// that moves a pallet back, adding its head to the fetched-heads ledger, and a forced delete,
/// which removes no pallet under a move whether or not its head is already in the ledger. In a
/// cache, `evict`, a read of a parcel it never fetched, and a forced delete refuse the same way.
/// Each refusal is `origin_move_pending` (exit 37), changes nothing under `.forklift`, and offers
/// `remote abort` only while the move is still checking. Stacking, local reads and `heal` on an
/// undamaged warehouse proceed; with the intent gone, the refused commands run again.
///
/// Revert: drop the up-front check in `checked_remote` → the remote commands run (lower, the
/// listing and the cache's read succeed) → red; drop the removal funnel → the forced delete
/// removes its pallet (the sparse one too: its head is in the ledger already, so nothing is
/// written there) → red; drop the ledger funnel → the undo runs → red.
///
/// Over the Windows time budget on purpose (12.0 and 11.5 s on the Windows CI runner in two runs,
/// 0.8 s alone on an M-series Mac): it is about 75 launches, which is where the Windows time goes.
/// Thirty of them are the refusals, fifteen commands in each phase, each one launch. The promise is
/// per command, and which of the three funnels a command passes through is free to change, so each
/// command is checked rather than one per funnel.
#[test]
fn a_pending_move_of_the_origin_refuses_every_remote_client_and_every_writer_it_checks() {
    use forklift_core::util::origin_move::Phase;

    let area = TestArea::new("origin-move-pending");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift("a", &["pallet", "create", "extra"]));
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(
        &area.forklift(".", &["clone", &server.url, "sparse", "--only", "src", "--only", "docs"]),
    );
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let oldest = history_with_roots(&area, "cached", &head)[2].0.clone();

    // Local work for the deletes and the undo to act on, and a scope path no checkout holds.
    for directory in ["sparse", "cached"] {
        assert_success(&area.forklift(directory, &["pallet", "create", "old"]));
        area.write_file(&format!("{}/src/old.txt", directory), "old\n");
        assert_success(&area.forklift(directory, &["load", "."]));
        assert_success(&area.forklift(directory, &["stack", "-m", "old work"]));
        assert_success(&area.forklift(directory, &["shift", "main"]));
    }
    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));
    area.write_file("sparse/src/code.txt", "local\n");
    assert_success(&area.forklift("sparse", &["load", "."]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "local"]));

    let sparse_commands: [&[&str]; 12] = [
        &["pallet", "list", "--remote"],
        &["office", "rotate"],
        &["office", "accept-regenesis"],
        &["lower"],
        &["lift"],
        &["scope", "fetch", "notes"],
        &["scope", "prune", "--confirm", "docs"],
        &["pallet", "delete", "old"],
        &["pallet", "delete", "extra", "--remote"],
        &["pallet", "restore", "extra", "--remote"],
        &["undo"],
        &["pallet", "delete", "old", "--force"],
    ];
    let cache_commands: [&[&str]; 3] = [
        &["store", "evict"],
        &["show", &format!("{}:src/code.txt", oldest)],
        &["pallet", "delete", "old", "--force"],
    ];

    for phase in [Phase::Checking, Phase::Rewriting] {
        record_move_intent(&area, "sparse", phase);
        record_move_intent(&area, "cached", phase);

        for command in sparse_commands {
            assert_move_pending(&area, "sparse", command, phase);
        }
        for command in cache_commands {
            assert_move_pending(&area, "cached", command, phase);
        }

        // What reads only this bay, or stacks onto it, still runs.
        assert_success(&area.forklift("sparse", &["history"]));
        assert_success(&area.forklift("sparse", &["show", "main:src/code.txt"]));
        assert_success(&area.forklift("sparse", &["heal"]));
        assert_success(&area.forklift("cached", &["heal"]));

        // A checking move is abandoned; a rewriting one only a completed move clears, and the
        // fixture's server does not exist.
        for directory in ["sparse", "cached"] {
            if phase == Phase::Checking {
                assert_success(&area.forklift(directory, &["remote", "abort"]));
            } else {
                forklift_core::util::file_utils::remove_file(
                    area.path(&format!("{}/.forklift/origin-move", directory)),
                )
                .unwrap();
            }
        }
    }

    record_move_intent(&area, "sparse", Phase::Checking);
    area.write_file("sparse/src/code.txt", "under a move\n");
    assert_success(&area.forklift("sparse", &["load", "."]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "under a move"]));
    assert_success(&area.forklift("sparse", &["remote", "abort"]));

    // With the intent gone, what it refused runs.
    assert_success(&area.forklift("sparse", &["lift"]));
    assert_success(&area.forklift("cached", &["show", &format!("{}:src/code.txt", oldest)]));
    assert_success(&area.forklift("cached", &["pallet", "delete", "old", "--force"]));
    assert_success(&area.forklift("cached", &["store", "evict"]));
}

/// Copy a folder and what is in it, but for a serve lock.
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &to.join(entry.file_name()));
        } else if entry.file_name() != "serve.lock" {
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
}

/// Copy the warehouse `from` to `to`, as an operator copies a server's warehouse on the server's
/// side, and serve the copy. The copied serve lock's sidecar holds no lock: a kernel lock is not
/// copied with its file.
fn serve_copy(area: &TestArea, from: &str, to: &str) -> Server {
    serve_copy_with(area, from, to, None)
}

/// [`serve_copy`], serving the copy with `token`. The source's serve lock is not copied, so the
/// source may still be serving.
fn serve_copy_with(area: &TestArea, from: &str, to: &str, token: Option<&str>) -> Server {
    let _ = forklift_core::util::file_utils::remove_dir_all(area.path(to));
    copy_dir(&area.path(from), &area.path(to));

    Server::spawn(
        vec![
            "serve".to_string(),
            "--root".to_string(),
            area.path(to).to_str().unwrap().to_string(),
            "--addr".to_string(),
            "127.0.0.1:0".to_string(),
        ],
        token,
    )
}

/// The `remote.url` `directory` dials.
fn configured_remote(area: &TestArea, directory: &str) -> String {
    let read = area.forklift(directory, &["config", "get", "remote.url"]);
    assert_success(&read);
    stdout(&read).trim().to_string()
}

/// Whether a move of the origin stands in `directory`.
fn move_stands(area: &TestArea, directory: &str) -> bool {
    area.path(&format!("{}/.forklift/origin-move", directory)).exists()
}

/// A cache and a sparse warehouse move their origin to a copy of it, named with a trailing slash,
/// and from then on read, scope fetch and lift against the copy alone, the old origin stopped: the cache
/// reads an older parcel's content it never fetched, the sparse warehouse fetches content it left
/// out by expanding, and the cache lifts unlifted work. The cache's checkout is not its unlifted work, so an
/// eviction freed a subtree that work shares with the origin's history only beneath a root this
/// warehouse does not hold, which the move finds by reading that root from the copy. The origin
/// record and `remote.url` both name the copy in one spelling, and no move stands.
///
/// Revert: stop descending an absent tree the check finds → the shared subtree is never met and
/// the cache's move refuses; rewrite `remote.url` but not the origin → the recorded origin is
/// still the old one; drop the slash trim → the reported origin keeps the slash.
#[test]
fn a_partial_warehouse_moves_its_origin_to_a_copy_and_works_against_it() {
    let area = TestArea::new("origin-move-copy");
    let (mut server, head) = three_signed_parcels(&area);

    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src"]));
    let oldest = history_with_roots(&area, "cached", &head)[2].0.clone();

    // Unlifted work on its own pallet, stacked on "three", whose docs subtree only it and three's
    // root name; then the checkout moves past three and the eviction frees that subtree.
    assert_success(&area.forklift("cached", &["pallet", "create", "local"]));
    area.write_file("cached/src/local.txt", "local\n");
    assert_success(&area.forklift("cached", &["load", "."]));
    assert_success(&area.forklift("cached", &["stack", "-m", "local work"]));
    assert_success(&area.forklift("cached", &["shift", "main"]));
    area.write_file("a/src/code.txt", "four\n");
    area.write_file("a/docs/four.txt", "notes\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "four"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("cached", &["lower"]));
    assert_success(&area.forklift("cached", &["store", "evict"]));
    let three_docs = subtree_of(
        &area,
        "server-root",
        &history_with_roots(&area, "server-root", &head)[0].1,
        "docs",
    );
    assert!(recorded(&area, "cached", &three_docs), "the eviction freed three's docs subtree");

    let copy = serve_copy(&area, "server-root", "copy-root");
    server.stop();

    for directory in ["cached", "sparse"] {
        let moved =
            area.forklift(directory, &["--json", "remote", "move", &format!("{}/", copy.url)]);
        assert_success(&moved);
        let json = json_of(&moved);
        assert_eq!(json["data"]["origin"], copy.url.as_str(), "{}", json);
        assert_eq!(json["data"]["previous_origin"], server.url.as_str(), "{}", json);
        assert_eq!(json["data"]["finished_stopped_move"], false, "{}", json);
        assert!(json["data"]["absent_objects"].as_u64().unwrap() > 0, "{}", json);
        assert_eq!(
            origin_of(&area, directory).as_deref(),
            Some(copy.url.as_str()),
            "{}",
            directory
        );
        assert_eq!(configured_remote(&area, directory), copy.url, "{}", directory);
        assert!(!move_stands(&area, directory), "{}", directory);

        if directory == "cached" {
            assert!(
                json["data"]["read_objects"].as_u64().unwrap() > 0,
                "three's root was read from the copy: {}",
                json
            );
        }
    }

    let read = area.forklift("cached", &["show", &format!("{}:src/code.txt", oldest)]);
    assert_success(&read);
    assert_eq!(stdout(&read), "one\n");

    assert!(
        !object_present(&area, "sparse", &three_docs),
        "docs is out of the sparse warehouse's scope"
    );
    assert_success(&area.forklift("sparse", &["scope", "fetch", "docs"]));
    assert!(
        object_present(&area, "sparse", &three_docs),
        "scope fetch fetches docs from the new origin"
    );

    assert_success(&area.forklift("cached", &["shift", "local"]));
    assert_success(&area.forklift("cached", &["lift"]));
    assert_eq!(pallet_head(&area, "copy-root", "local"), pallet_head(&area, "cached", "local"));
}

/// A move to a server whose history does not reach what a cache lacks refuses as
/// `origin_move_incomplete` (exit 38), naming the missing root and the server-side copy, and leaves
/// the origin, `remote.url` and the record as they were with no move standing; once the server
/// holds a fresh copy of the origin's warehouse, the same move goes through. A server under another
/// trust anchor is refused as `trust_changed` before anything is fetched, and a full warehouse has
/// no origin to move.
///
/// Revert: skip the coverage check → the stale copy becomes the origin; keep the intent on a
/// failed check → a move stands after the refusal; skip the trust check → the other server's
/// history is walked and the refusal is another one.
#[test]
fn a_move_to_a_server_lacking_content_refuses_and_leaves_the_origin() {
    let area = TestArea::new("origin-move-incomplete");
    let (server, _) = three_signed_parcels(&area);
    let stale = serve_copy(&area, "server-root", "stale-root");

    // Two more parcels, so the cache holds the last and records the root of the one before it,
    // which only the origin holds.
    for version in ["four", "five"] {
        area.write_file("a/src/code.txt", &format!("{}\n", version));
        assert_success(&area.forklift("a", &["load", "."]));
        assert_success(&area.forklift("a", &["stack", "-m", version]));
    }
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let head = pallet_head(&area, "server-root", "main");
    let four_root = history_with_roots(&area, "cached", &head)[1].1.clone();
    assert!(recorded(&area, "cached", &four_root));

    let sealed_before = sealed_bytes(&area, "cached");
    let refused = area.forklift("cached", &["--json", "remote", "move", &stale.url]);
    assert_eq!(refused.status.code(), Some(38), "{}{}", stdout(&refused), stderr(&refused));
    let json = json_of(&refused);
    assert_eq!(json["error"]["code"], "origin_move_incomplete", "{}", json);
    assert!(
        json["error"]["details"]["missing"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!(four_root)),
        "{}",
        json
    );
    assert_eq!(
        json["error"]["details"]["missing_count"],
        json["error"]["details"]["missing"].as_array().unwrap().len()
    );
    let message = json["error"]["message"].as_str().unwrap();
    assert!(message.contains(&four_root), "{}", message);
    assert!(json["error"]["next_step"].as_str().unwrap().contains("server's side"), "{}", json);
    assert!(!move_stands(&area, "cached"));
    assert_eq!(origin_of(&area, "cached").as_deref(), Some(server.url.as_str()));
    assert_eq!(configured_remote(&area, "cached"), server.url);
    assert_eq!(sealed_bytes(&area, "cached"), sealed_before, "the record is as it was");

    // Another trust anchor is refused as such.
    let other = Server::start_at(&area, "other-root", None);
    prepare_warehouse(&area, "b", &other.url);
    assert_success(&area.forklift("b", &["office", "enroll"]));
    area.write_file("b/src/code.txt", "other\n");
    assert_success(&area.forklift("b", &["load", "."]));
    assert_success(&area.forklift("b", &["stack", "-m", "other"]));
    assert_success(&area.forklift("b", &["lift"]));
    let untrusted = area.forklift("cached", &["--json", "remote", "move", &other.url]);
    assert_eq!(json_of(&untrusted)["error"]["code"], "trust_changed", "{}", stdout(&untrusted));
    assert!(!move_stands(&area, "cached"));
    assert_eq!(origin_of(&area, "cached").as_deref(), Some(server.url.as_str()));

    // Finishing a move that stopped while rewriting refuses the same way, its code and details
    // whole, and says the move still stands.
    record_move_intent(&area, "cached", forklift_core::util::origin_move::Phase::Rewriting);
    let resumed = area.forklift("cached", &["--json", "remote", "move", &stale.url]);
    assert_eq!(resumed.status.code(), Some(38), "{}{}", stdout(&resumed), stderr(&resumed));
    let json = json_of(&resumed);
    assert_eq!(json["error"]["code"], "origin_move_incomplete", "{}", json);
    assert!(
        json["error"]["details"]["missing"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!(four_root)),
        "{}",
        json
    );
    assert!(json["error"]["message"].as_str().unwrap().contains("before this run"), "{}", json);
    assert!(move_stands(&area, "cached"));
    assert_eq!(origin_of(&area, "cached").as_deref(), Some(server.url.as_str()));

    // A fresh server-side copy holds it all, and finishes that move.
    let mut stale = stale;
    stale.stop();
    let fresh = serve_copy(&area, "server-root", "stale-root");
    assert_success(&area.forklift("cached", &["remote", "move", &fresh.url]));
    assert_eq!(origin_of(&area, "cached").as_deref(), Some(fresh.url.as_str()));
    assert!(!move_stands(&area, "cached"));

    // A full warehouse has no origin.
    assert_success(&area.forklift(".", &["clone", &server.url, "full"]));
    let full = area.forklift("full", &["remote", "move", &fresh.url]);
    assert!(
        !full.status.success() && stderr(&full).contains("forklift config set remote.url"),
        "{}",
        stderr(&full)
    );
    assert_eq!(configured_remote(&area, "full"), server.url);
}

/// Bare `remote` reports the configured remote and, for a partial warehouse, its origin, and names
/// the refusal a command dialing the remote would meet from here: a remote that is not the origin
/// (`non_origin_remote`, also for a missing origin record with no remote configured), or a move
/// of the origin standing (`origin_move_pending`), which it runs through. A full warehouse has no
/// origin, and one with no remote says so. Nothing changes.
///
/// Revert: report no refusal → `blocked` reads null under the other remote; drop the no-remote
/// arm → the bare warehouse's show fails; drop the missing-origin arm → `blocked` reads null with
/// the record and the remote gone; check the move only through the remote → `blocked` reads null
/// with the move standing and the remote gone.
#[test]
fn bare_remote_shows_the_remote_the_origin_and_what_stops_it() {
    use forklift_core::util::origin_move::Phase;

    let area = TestArea::new("remote-show");
    let (server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "full"]));
    std::fs::create_dir_all(area.path("bare")).unwrap();
    assert_success(&area.forklift("bare", &["prepare"]));
    let show = |directory: &str| {
        let shown = area.forklift(directory, &["--json", "remote"]);
        assert_success(&shown);
        json_of(&shown)["data"].clone()
    };

    let full = show("full");
    assert_eq!(full["remote"], server.url.as_str(), "{}", full);
    assert_eq!(full["partial"], false, "{}", full);
    assert_eq!(full["origin"], serde_json::Value::Null, "{}", full);
    assert_eq!(full["blocked"], serde_json::Value::Null, "{}", full);
    assert!(stdout(&area.forklift("full", &["remote"])).contains("has no origin"));

    let bare = show("bare");
    assert_eq!(bare["remote"], serde_json::Value::Null, "{}", bare);
    assert_eq!(bare["blocked"], serde_json::Value::Null, "{}", bare);
    assert!(stdout(&area.forklift("bare", &["remote"])).contains("No remote is configured"));

    let cached = show("cached");
    assert_eq!(cached["remote"], server.url.as_str(), "{}", cached);
    assert_eq!(cached["partial"], true, "{}", cached);
    assert_eq!(cached["origin"], server.url.as_str(), "{}", cached);
    assert_eq!(cached["blocked"], serde_json::Value::Null, "{}", cached);
    assert!(
        stdout(&area.forklift("cached", &["remote"])).contains(&format!("Origin: {}", server.url))
    );

    // Another remote than the origin is what every command dialing it would refuse.
    let before = forklift_dir_snapshot(&area, "cached");
    assert_success(
        &area.forklift("cached", &["config", "set", "remote.url", "http://elsewhere.example"]),
    );
    let other = show("cached");
    assert_eq!(other["remote"], "http://elsewhere.example", "{}", other);
    assert_eq!(other["origin"], server.url.as_str(), "{}", other);
    assert_eq!(other["blocked"]["code"], "non_origin_remote", "{}", other);
    assert!(
        other["blocked"]["next_step"].as_str().unwrap().contains(server.url.as_str()),
        "{}",
        other
    );
    assert!(stdout(&area.forklift("cached", &["remote"])).contains("Only the origin was proved"));
    assert_success(&area.forklift("cached", &["config", "set", "remote.url", &server.url]));
    assert_eq!(forklift_dir_snapshot(&area, "cached"), before, "showing changes nothing");

    // A missing origin record is damage whether or not a remote is configured.
    let origin = area.path("cached/.forklift/origin");
    let recorded = std::fs::read(&origin).unwrap();
    forklift_core::util::file_utils::remove_file(&origin).unwrap();
    assert_success(&area.forklift("cached", &["config", "unset", "remote.url"]));
    let lost = show("cached");
    assert_eq!(lost["remote"], serde_json::Value::Null, "{}", lost);
    assert_eq!(lost["origin"], serde_json::Value::Null, "{}", lost);
    assert_eq!(lost["blocked"]["code"], "non_origin_remote", "{}", lost);
    assert!(stdout(&area.forklift("cached", &["remote"])).contains("origin record"));
    std::fs::write(&origin, recorded).unwrap();
    assert_success(&area.forklift("cached", &["config", "set", "remote.url", &server.url]));

    record_move_intent(&area, "cached", Phase::Rewriting);
    let moving = show("cached");
    assert_eq!(moving["blocked"]["code"], "origin_move_pending", "{}", moving);
    assert_eq!(moving["origin"], server.url.as_str(), "{}", moving);
    assert!(move_stands(&area, "cached"));

    // A standing move stops clients whether or not a remote is configured.
    assert_success(&area.forklift("cached", &["config", "unset", "remote.url"]));
    let unset = show("cached");
    assert_eq!(unset["remote"], serde_json::Value::Null, "{}", unset);
    assert_eq!(unset["blocked"]["code"], "origin_move_pending", "{}", unset);
}

/// The sealed record's bytes in `directory`, or none.
fn sealed_bytes(area: &TestArea, directory: &str) -> Option<Vec<u8>> {
    std::fs::read(area.path(&format!("{}/.forklift/sealed", directory))).ok()
}

/// A move killed while checking leaves its intent; `remote abort` clears it, leaving the
/// origin, and a move started over one replaces it and completes. A move killed while rewriting
/// cannot be abandoned (`origin_move_pending`, the intent kept), and the next move finishes it,
/// checking its own server first; so does a move over an intent that does not parse, which may
/// have started rewriting. With no move standing, `remote abort` says so. While another move holds the
/// move lock, a move and an abort refuse as `origin_move_pending` and change nothing. A cache
/// whose origin record went missing records it again through a move.
///
/// Revert: let `remote abort` clear a rewriting intent → its refusal goes green; skip the move lock →
/// the held-lock rows run; report a finished stopped move as fresh → `finished_stopped_move`
/// reads false.
#[test]
fn a_stopped_move_is_abandoned_only_while_checking_and_finished_by_the_next() {
    use forklift_core::util::origin_move::Phase;

    let area = TestArea::new("origin-move-stopped");
    let (server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let copy = serve_copy(&area, "server-root", "copy-root");

    let quiet = area.forklift("cached", &["--json", "remote", "abort"]);
    assert_success(&quiet);
    assert_eq!(json_of(&quiet)["data"]["abandoned"], serde_json::Value::Null);

    record_move_intent(&area, "cached", Phase::Checking);
    let aborted = area.forklift("cached", &["--json", "remote", "abort"]);
    assert_success(&aborted);
    assert_eq!(json_of(&aborted)["data"]["abandoned"], "http://new-origin.example");
    assert!(!move_stands(&area, "cached"));
    assert_eq!(origin_of(&area, "cached").as_deref(), Some(server.url.as_str()));
    assert_success(&area.forklift("cached", &["lower"]));

    record_move_intent(&area, "cached", Phase::Checking);
    let replaced = area.forklift("cached", &["--json", "remote", "move", &copy.url]);
    assert_success(&replaced);
    assert_eq!(json_of(&replaced)["data"]["finished_stopped_move"], false);
    assert_eq!(origin_of(&area, "cached").as_deref(), Some(copy.url.as_str()));
    assert!(!move_stands(&area, "cached"));

    record_move_intent(&area, "cached", Phase::Rewriting);
    let before = forklift_dir_snapshot(&area, "cached");
    let kept = area.forklift("cached", &["--json", "remote", "abort"]);
    assert_eq!(kept.status.code(), Some(37), "{}{}", stdout(&kept), stderr(&kept));
    assert_eq!(json_of(&kept)["error"]["code"], "origin_move_pending");
    assert!(forklift_dir_snapshot(&area, "cached") == before, "a rewriting move is not abandoned");
    let finished = area.forklift("cached", &["--json", "remote", "move", &server.url]);
    assert_success(&finished);
    assert_eq!(json_of(&finished)["data"]["finished_stopped_move"], true);
    assert_eq!(origin_of(&area, "cached").as_deref(), Some(server.url.as_str()));
    assert_eq!(configured_remote(&area, "cached"), server.url);
    assert!(!move_stands(&area, "cached"));

    std::fs::write(area.path("cached/.forklift/origin-move"), "not a record\n").unwrap();
    assert_eq!(area.forklift("cached", &["--json", "remote", "abort"]).status.code(), Some(37));
    let taken_over = area.forklift("cached", &["--json", "remote", "move", &copy.url]);
    assert_success(&taken_over);
    assert_eq!(json_of(&taken_over)["data"]["finished_stopped_move"], true);
    assert_eq!(origin_of(&area, "cached").as_deref(), Some(copy.url.as_str()));
    assert!(!move_stands(&area, "cached"));

    {
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("cached"));
        let _held = forklift_core::util::lock_utils::MoveLock::try_acquire().unwrap().unwrap();
        let before = forklift_dir_snapshot(&area, "cached");

        for args in [&["remote", "move", server.url.as_str()][..], &["remote", "abort"]] {
            let refused = area.forklift("cached", &[&["--json"][..], args].concat());
            assert_eq!(
                refused.status.code(),
                Some(37),
                "{:?}: {}{}",
                args,
                stdout(&refused),
                stderr(&refused)
            );
            assert!(
                json_of(&refused)["error"]["message"].as_str().unwrap().contains("Another move"),
                "{:?}",
                args
            );
        }
        assert!(
            forklift_dir_snapshot(&area, "cached") == before,
            "a held move lock leaves everything as it was"
        );
    }

    forklift_core::util::file_utils::remove_file(area.path("cached/.forklift/origin")).unwrap();
    let missing = area.forklift("cached", &["--json", "lower"]);
    assert!(
        json_of(&missing)["error"]["next_step"]
            .as_str()
            .unwrap()
            .contains(&format!("remote move {}", copy.url.trim_end_matches('/'))),
        "{}",
        stdout(&missing)
    );
    assert_success(&area.forklift("cached", &["remote", "move", &copy.url]));
    assert_eq!(origin_of(&area, "cached").as_deref(), Some(copy.url.as_str()));
    assert_success(&area.forklift("cached", &["lower"]));
}

/// `evict` frees only a cache: a full and a sparse warehouse refuse it as a plain failure, before
/// asking any remote, and change nothing.
///
/// Revert: drop the cache check → the full warehouse plans an eviction and frees its history.
#[test]
fn evict_refuses_a_warehouse_that_is_not_a_cache() {
    let area = TestArea::new("evict-not-cache");
    let (server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "full"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src"]));

    for directory in ["full", "sparse"] {
        let before = forklift_dir_snapshot(&area, directory);
        let refused = area.forklift(directory, &["store", "evict"]);
        assert_eq!(refused.status.code(), Some(1), "{}: {}", directory, stderr(&refused));
        assert!(stderr(&refused).contains("not a cache"), "{}", stderr(&refused));
        assert!(forklift_dir_snapshot(&area, directory) == before, "{} is unchanged", directory);
    }
}

/// `evict` asks the origin which history it holds, and only the origin: with the remote pointed
/// elsewhere it refuses as `non_origin_remote` naming both, and with the origin unreachable it
/// refuses too, each leaving every file under `.forklift` as it was. With the origin back, it runs.
///
/// Revert: skip the origin check → the other remote's heads decide what is freed; ask the remote
/// after the plan → nothing changes, but the plan ran before the refusal (the unreachable case still
/// refuses, so this half pins only the order the doc states).
#[test]
fn evict_refuses_a_remote_that_is_not_the_origin_and_an_unreachable_origin() {
    let area = TestArea::new("evict-origin");
    let (mut server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let oldest = history_with_roots(&area, "cached", &head)[2].0.clone();
    assert_success(&area.forklift("cached", &["show", &format!("{}:src/code.txt", oldest)]));
    let before = forklift_dir_snapshot(&area, "cached");

    let other = Server::start_at(&area, "server-root-2", None);
    assert_success(&area.forklift("cached", &["config", "set", "remote.url", &other.url]));
    let elsewhere = area.forklift("cached", &["--json", "store", "evict"]);
    assert_eq!(elsewhere.status.code(), Some(11), "{}", stderr(&elsewhere));
    let json = json_of(&elsewhere);
    assert_eq!(json["error"]["code"], "non_origin_remote", "{}", json);
    let message = json["error"]["message"].as_str().unwrap();
    assert!(message.contains(&server.url) && message.contains(&other.url), "{}", message);
    assert_success(&area.forklift("cached", &["config", "set", "remote.url", &server.url]));

    server.stop();
    let unreachable = area.forklift("cached", &["store", "evict"]);
    assert!(!unreachable.status.success(), "{}", stdout(&unreachable));
    assert!(stderr(&unreachable).contains("nothing was changed"), "{}", stderr(&unreachable));
    assert!(forklift_dir_snapshot(&area, "cached") == before, "a refused evict changes nothing");

    server.restart(&area);
    assert_success(&area.forklift("cached", &["store", "evict"]));
}

/// An eviction frees what the origin holds and the checkout does not stand on, and keeps what only
/// local history reaches. Here the cache read the oldest parcel (fetching its root, `src` subtree
/// and file), then stacked two parcels it never lifted: the first writes the oldest parcel's
/// `code.txt` content back plus a `mine.txt`, the second changes both. The oldest parcel's root
/// and `src` are evicted and recorded; its `code.txt` blob is evicted too, though the unlifted
/// parcel shares it, since the origin holds it; the first `mine.txt` is kept, since only unlifted
/// history reaches it; the checkout's base is kept whole. Reads of both then fetch what they need
/// again, and `audit` passes.
///
/// Revert: walk local history as held → the first `mine.txt` is evicted and its read fails; drop
/// the checkout keep → the base's blobs are evicted; skip the record → the read of the oldest
/// parcel fails instead of refilling.
#[test]
fn evict_frees_what_the_origin_holds_and_a_read_fetches_it_again() {
    let area = TestArea::new("evict-frees");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let (oldest, oldest_root) = history_with_roots(&area, "cached", &head)[2].clone();
    assert_success(&area.forklift("cached", &["show", &format!("{}:src/code.txt", oldest)]));
    let oldest_src = subtree_of(&area, "cached", &oldest_root, "src");
    let one = file_of(&area, "cached", &oldest_src, "code.txt");

    area.write_file("cached/src/code.txt", "one\n");
    area.write_file("cached/src/mine.txt", "mine\n");
    assert_success(&area.forklift("cached", &["load", "."]));
    assert_success(&area.forklift("cached", &["stack", "-m", "four"]));
    let four = pallet_head(&area, "cached", "main");
    let four_src =
        subtree_of(&area, "cached", &history_with_roots(&area, "cached", &four)[0].1, "src");
    let mine = file_of(&area, "cached", &four_src, "mine.txt");
    assert_eq!(
        file_of(&area, "cached", &four_src, "code.txt"),
        one,
        "the unlifted parcel shares the blob"
    );

    area.write_file("cached/src/code.txt", "five\n");
    area.write_file("cached/src/mine.txt", "mine, five\n");
    assert_success(&area.forklift("cached", &["load", "."]));
    assert_success(&area.forklift("cached", &["stack", "-m", "five"]));
    let base_root =
        history_with_roots(&area, "cached", &pallet_head(&area, "cached", "main"))[0].1.clone();

    let evicted = area.forklift("cached", &["--json", "store", "evict"]);
    assert_success(&evicted);
    let report = &json_of(&evicted)["data"];
    assert!(report["evicted"].as_u64().unwrap() >= 3, "{}", report);
    assert!(report["not_held"].as_u64().unwrap() >= 1, "{}", report);
    assert!(report["kept_for_checkouts"].as_u64().unwrap() >= 1, "{}", report);
    assert!(report["record_dropped"].as_u64().unwrap() >= 1, "{}", report);
    assert_eq!(report["record_bound_skipped"], serde_json::Value::Null, "{}", report);

    for hash in [&oldest_root, &one] {
        assert!(
            !object_held(&area, "cached", hash) && recorded(&area, "cached", hash),
            "{} is evicted and recorded",
            hash
        );
    }
    assert!(
        !object_held(&area, "cached", &oldest_src) && !recorded(&area, "cached", &oldest_src),
        "the evicted directory only the evicted root names loses its record"
    );
    assert!(object_held(&area, "cached", &mine), "content only unlifted history reaches stays");
    assert!(closure_present(&area, "cached", &base_root), "the checkout's base stays whole");
    assert!(
        object_held(&area, "cached", &oldest) && object_held(&area, "cached", &four),
        "parcels stay"
    );

    let shown = area.forklift("cached", &["show", &format!("{}:src/code.txt", oldest)]);
    assert_success(&shown);
    assert_eq!(stdout(&shown), "one\n");
    let shown = area.forklift("cached", &["show", &format!("{}:src/mine.txt", four)]);
    assert_success(&shown);
    assert_eq!(stdout(&shown), "mine\n");
    assert_success(&area.forklift("cached", &["audit"]));

    let dry = area.forklift("cached", &["--json", "store", "evict", "--dry-run"]);
    assert_success(&dry);
    assert_eq!(json_of(&dry)["data"]["dry_run"], true);
}

/// A staged file whose content history the origin holds also has is kept: staged work never
/// depends on the network. The cache read the oldest parcel, then staged a file with its
/// `code.txt` content without stacking it; the eviction frees the oldest parcel's root but keeps
/// that blob.
///
/// Revert: drop the staged leaves from the keep set → the blob is evicted.
#[test]
fn evict_keeps_a_staged_blob_that_history_shares() {
    let area = TestArea::new("evict-staged");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let (oldest, oldest_root) = history_with_roots(&area, "cached", &head)[2].clone();
    assert_success(&area.forklift("cached", &["show", &format!("{}:src/code.txt", oldest)]));
    let one =
        file_of(&area, "cached", &subtree_of(&area, "cached", &oldest_root, "src"), "code.txt");

    area.write_file("cached/staged.txt", "one\n");
    assert_success(&area.forklift("cached", &["load", "staged.txt"]));

    assert_success(&area.forklift("cached", &["store", "evict"]));
    assert!(!object_held(&area, "cached", &oldest_root), "the oldest root is evicted");
    assert!(object_held(&area, "cached", &one), "the staged blob stays");

    assert_success(&area.forklift("cached", &["stack", "-m", "staged"]));
    assert_success(&area.forklift("cached", &["audit"]));
}

/// A consolidation in progress keeps the trees of both its sides, so it finishes as it would have.
/// The cache's `main` stacks a change to `code.txt` the origin's `feature` also changed, and
/// consolidating `feature` stops on the conflict; an eviction then keeps `feature`'s root, which no
/// checkout stands on, and stacking the resolution completes the merge.
///
/// Revert: drop the consolidation's parcels from the keep set → `feature`'s root is evicted.
#[test]
fn evict_keeps_an_in_progress_consolidation_and_it_finishes() {
    let area = TestArea::new("evict-consolidation");
    let (server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));

    assert_success(&area.forklift("a", &["pallet", "create", "feature"]));
    area.write_file("a/src/code.txt", "feature\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "feature"]));
    assert_success(&area.forklift("a", &["lift"]));
    let feature = pallet_head(&area, "server-root", "feature");

    assert_success(&area.forklift("cached", &["lower", "feature"]));
    area.write_file("cached/src/code.txt", "mine\n");
    assert_success(&area.forklift("cached", &["load", "."]));
    assert_success(&area.forklift("cached", &["stack", "-m", "mine"]));
    let consolidated = area.forklift("cached", &["consolidate", "feature"]);
    assert!(
        stdout(&consolidated).contains("conflict: src/code.txt"),
        "the consolidation stops on the conflict: {}",
        stdout(&consolidated)
    );
    assert!(
        area.path("cached/.forklift/consolidation").exists(),
        "a consolidation is in progress: {}{}",
        stdout(&consolidated),
        stderr(&consolidated)
    );
    let feature_root = history_with_roots(&area, "cached", &feature)[0].1.clone();
    assert!(object_held(&area, "cached", &feature_root));

    assert_success(&area.forklift("cached", &["store", "evict"]));
    assert!(closure_present(&area, "cached", &feature_root), "the consolidated side's tree stays");

    area.write_file("cached/src/code.txt", "resolved\n");
    assert_success(&area.forklift("cached", &["load", "."]));
    assert_success(&area.forklift("cached", &["stack", "-m", "merged"]));
    assert!(!area.path("cached/.forklift/consolidation").exists(), "the consolidation finished");
}

/// An object the origin's history reaches that is absent and unrecorded is damage, not cache
/// state: `evict` refuses over it, naming `heal`, and changes nothing. A fill killed after storing
/// a root leaves exactly that (the root present and recorded, its children absent and not):
/// `heal` unseals the root, recording its children, and `evict` then runs.
///
/// Revert: tolerate an unrecorded absence in the held walk → the first evict succeeds.
#[test]
fn evict_refuses_an_unrecorded_absence_until_heal_records_it() {
    let area = TestArea::new("evict-heal");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "full"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let oldest_root = history_with_roots(&area, "full", &head)[2].1.clone();
    assert!(recorded(&area, "cached", &oldest_root));

    let target = object_store_path(&area, "cached", &oldest_root);
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::copy(object_store_path(&area, "full", &oldest_root), &target)
        .expect("the full clone holds the root loose");
    let before = forklift_dir_snapshot(&area, "cached");

    let refused = area.forklift("cached", &["store", "evict"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(stderr(&refused).contains("forklift heal"), "{}", stderr(&refused));
    assert!(forklift_dir_snapshot(&area, "cached") == before, "a refused evict changes nothing");

    assert_success(&area.forklift("cached", &["heal"]));
    assert_success(&area.forklift("cached", &["store", "evict"]));
    assert!(!object_held(&area, "cached", &oldest_root) && recorded(&area, "cached", &oldest_root));
    assert_success(&area.forklift("cached", &["audit"]));
}

/// An eviction interrupted after its record is written and before its deletes finish leaves a
/// readable warehouse, and running `evict` again finishes. The interruption is a delete that fails
/// on a read-only fan-out folder, run in process so nothing in the binary needs a fault hook.
///
/// Revert: free before recording → the failed run leaves deleted objects unrecorded and `audit`
/// fails over them.
#[cfg(unix)]
#[test]
fn an_interrupted_evict_leaves_a_readable_warehouse_and_a_rerun_finishes() {
    use forklift_core::util::evict_utils;
    use std::os::unix::fs::PermissionsExt;

    let area = TestArea::new("evict-interrupted");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let (oldest, oldest_root) = history_with_roots(&area, "cached", &head)[2].clone();
    assert_success(&area.forklift("cached", &["show", &format!("{}:src/code.txt", oldest)]));

    let held = origin_heads(&area);
    let (plan, stuck) = {
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("cached"));
        let candidates = evict_utils::evict_candidates(
            &held,
            &forklift_core::util::lock_utils::StoreAccessLock::try_shared().unwrap(),
        )
        .unwrap();
        let origin = forklift_core::util::remote_keeps::RemoteHeld {
            heads: held,
            confirmed: candidates.into_iter().collect(),
            ..Default::default()
        };
        let store_lock = forklift_core::util::lock_utils::StoreLock::acquire().unwrap();
        let serve_lock = forklift_core::util::lock_utils::ServeLock::acquire().unwrap();
        let hold = forklift_core::util::lock_utils::StoreAccessLock::try_exclusive().unwrap();
        let plan = evict_utils::plan_evict(&origin, &hold).unwrap();
        assert!(plan.to_free.len() >= 3, "the oldest parcel's content is planned");

        // The last object goes last; make its folder refuse the delete, so the run stops there.
        let stuck = plan.to_free.last().unwrap().clone();
        let folder = object_store_path(&area, "cached", &stuck).parent().unwrap().to_path_buf();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o555)).unwrap();
        let progress = forklift_core::util::progress_utils::Progress::NONE;
        let outcome = evict_utils::carry_out(&plan, &store_lock, &serve_lock, &hold, &progress);
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(outcome.is_err(), "the delete of {} fails", stuck);
        (plan, stuck)
    };
    assert!(object_held(&area, "cached", &stuck), "the run stopped before {}", stuck);
    assert!(
        plan.to_free.iter().all(|hash| recorded(&area, "cached", hash)),
        "everything planned is recorded"
    );

    assert_success(&area.forklift("cached", &["audit"]));
    let shown = area.forklift("cached", &["show", &format!("{}:src/code.txt", oldest)]);
    assert_success(&shown);
    assert_eq!(stdout(&shown), "one\n");

    assert_success(&area.forklift("cached", &["store", "evict"]));
    assert!(!object_held(&area, "cached", &oldest_root));
    assert_success(&area.forklift("cached", &["audit"]));
}

/// Packed content is evicted too: after a `compact` moves everything the cache read into a pack,
/// `evict` rewrites the packs without what the origin holds, reports the bytes it freed, keeps
/// every parcel's signature, and a read fetches the evicted content again.
///
/// Revert: skip the repack → the oldest parcel's content stays present.
#[test]
fn evict_frees_packed_content_and_a_read_fetches_it_again() {
    let area = TestArea::new("evict-packed");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let history = history_with_roots(&area, "cached", &head);
    let (oldest, oldest_root) = history[2].clone();
    assert_success(&area.forklift("cached", &["show", &format!("{}:src/code.txt", oldest)]));
    let oldest_src = subtree_of(&area, "cached", &oldest_root, "src");
    let one = file_of(&area, "cached", &oldest_src, "code.txt");
    assert_success(&area.forklift("cached", &["store", "compact"]));
    assert!(
        !object_store_path(&area, "cached", &oldest_root).exists(),
        "sanity: the root is packed"
    );

    let dry = area.forklift("cached", &["--json", "store", "evict", "--dry-run"]);
    assert_success(&dry);
    assert!(json_of(&dry)["data"]["would_drop"].as_u64().unwrap() >= 3, "{}", json_of(&dry));

    let evicted = area.forklift("cached", &["--json", "store", "evict"]);
    assert_success(&evicted);
    let report = &json_of(&evicted)["data"];
    assert!(report["evicted"].as_u64().unwrap() >= 3, "{}", report);
    assert!(report["bytes_freed"].as_u64().unwrap() > 0, "{}", report);
    assert_eq!(report["still_packed"], 0, "{}", report);
    assert!(report["record_dropped"].as_u64().unwrap() >= 2, "{}", report);

    assert!(
        !object_held(&area, "cached", &oldest_root) && recorded(&area, "cached", &oldest_root),
        "the root is evicted and recorded"
    );
    for hash in [&oldest_src, &one] {
        assert!(
            !object_held(&area, "cached", hash) && !recorded(&area, "cached", hash),
            "{} is evicted, and only the root names it",
            hash
        );
    }
    for (parcel, _) in &history {
        assert!(
            object_held(&area, "cached", parcel) && signature_held(&area, "cached", parcel),
            "{} and its signature stay",
            parcel
        );
    }

    let shown = area.forklift("cached", &["show", &format!("{}:src/code.txt", oldest)]);
    assert_success(&shown);
    assert_eq!(stdout(&shown), "one\n");
    assert_success(&area.forklift("cached", &["audit"]));
}

/// `evict` refuses while the warehouse root is served, before planning, and changes nothing: a
/// server answering "present" for an object about to be dropped would let a client skip sending
/// it.
///
/// Revert: take no serve lock → the eviction runs.
#[test]
fn evict_refuses_while_the_root_is_served() {
    let area = TestArea::new("evict-served");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let oldest = history_with_roots(&area, "cached", &head)[2].0.clone();
    assert_success(&area.forklift("cached", &["show", &format!("{}:src/code.txt", oldest)]));

    let scope = forklift_core::globals::StorageRootScope::enter(&area.path("cached"));
    let served = forklift_core::util::lock_utils::ServeLock::acquire().unwrap();
    drop(scope);
    let before = forklift_dir_snapshot(&area, "cached");

    let refused = area.forklift("cached", &["store", "evict"]);
    assert_eq!(refused.status.code(), Some(6), "{}", stderr(&refused));
    assert!(stderr(&refused).contains("a server serving it"), "{}", stderr(&refused));
    assert!(forklift_dir_snapshot(&area, "cached") == before, "a refused evict changes nothing");

    drop(served);
    assert_success(&area.forklift("cached", &["store", "evict"]));
}

#[test]
fn lift_and_franchise_round_trip_a_chunked_file() {
    // Chunk transport, end to end (§9.4b Stage 3). A chunk-aware server advertises `chunking` on
    // its handshake, so a chunked file lifts like any other content: the recipe rides the control
    // plane, its chunks ride the blob plane (per-object negotiation + upload), and the ref advances
    // only after the commit-gate closure audit confirms every chunk is present. A fresh clone
    // then imports the tree+recipe closure (bundles never carry chunks) and fetches each chunk per
    // object, re-assembling the file byte-for-byte — proving both directions of the wire.
    let area = TestArea::new("chunked-round-trip");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/small.txt", "a normal file\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "plain work"]));

    // The plain work lifts fine — the chunk path must not touch an ordinary lift.
    let lifted = area.forklift("dev", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted pallet"), "{}", stdout(&lifted));

    // A chunked giant now lifts too — no refusal against a chunk-aware remote.
    area.write_large_file("dev/big.bin", 0xC0FFEE, CHUNK_THRESHOLD + 50_000);
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "with a giant"]));

    let lifted_giant = area.forklift("dev", &["lift"]);
    assert_success(&lifted_giant);
    assert!(
        stdout(&lifted_giant).contains("Lifted pallet"),
        "a chunked file lifts to a chunk-aware remote: {}",
        stdout(&lifted_giant)
    );

    // A fresh clone re-materializes the chunked file byte-for-byte (chunks fetched per object).
    let franchised = area.forklift(".", &["clone", &server.url, "check"]);
    assert_success(&franchised);
    assert_eq!(area.read_file("check/small.txt"), "a normal file\n");

    let original = std::fs::read(area.path("dev/big.bin")).unwrap();
    let restored = std::fs::read(area.path("check/big.bin")).unwrap();
    assert_eq!(restored.len(), CHUNK_THRESHOLD + 50_000, "the restored giant is the full size");
    assert_eq!(restored, original, "the chunked file round-trips byte-for-byte");
}

#[test]
fn a_merge_second_parent_below_the_remote_head_lifts_from_a_sparse_store() {
    // The residual from the merge stage's review: a merge whose second parent is an interior
    // ancestor of the remote head (reached via the merge's other side) carries an out-of-scope
    // change a sparse store never fetched. The lift's parcel walk must prune every parcel the
    // remote already has — not just the remote head hash — or it would try to load that sealed
    // object. Two sequential merges build exactly that shape; the lift must still succeed.
    let area = TestArea::new("sparse-second-parent");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    // The sparse workspace under test.
    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));

    // A full clone drives the remote forward twice, each time changing the out-of-scope subtree.
    assert_success(&area.forklift(".", &["clone", &server.url, "up"]));
    area.write_file("up/src/web/w.txt", "web v2 (out of scope)\n");
    assert_success(&area.forklift("up", &["load", "."]));
    assert_success(&area.forklift("up", &["stack", "-m", "up edits web (1)"]));
    assert_success(&area.forklift("up", &["lift"]));
    let p2 = pallet_head(&area, "up", "main");
    let sealed_web = path_object_hash(&area, "up", &p2, "src/web");

    // The sparse workspace makes an in-scope edit, then merges the diverged remote head p2.
    std::fs::write(area.path("sparse/src/api/a.txt"), "api v2 from sparse\n").unwrap();
    assert_success(&area.forklift("sparse", &["load", "."]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "sparse edits api (1)"]));

    let lowered = area.forklift("sparse", &["--json", "lower"]);
    assert_eq!(
        json_of(&lowered)["data"]["outcome"],
        "merged",
        "the first divergence merges: {}",
        stdout(&lowered)
    );
    assert_eq!(parents_of(&area, "sparse", &pallet_head(&area, "sparse", "main"))[1], p2);

    // The remote moves forward again, on top of p2 — so p2 becomes an interior ancestor of the
    // new remote head, reachable in the sparse workspace only through the first merge's parent.
    assert_success(&area.forklift("up", &["lower"]));
    area.write_file("up/src/web/w.txt", "web v3 (out of scope)\n");
    assert_success(&area.forklift("up", &["load", "."]));
    assert_success(&area.forklift("up", &["stack", "-m", "up edits web (2)"]));
    assert_success(&area.forklift("up", &["lift"]));
    let p3 = pallet_head(&area, "up", "main");

    // The sparse workspace merges p3 too — building the second merge whose ancestry re-reaches p2.
    let lowered = area.forklift("sparse", &["--json", "lower"]);
    assert_eq!(
        json_of(&lowered)["data"]["outcome"],
        "merged",
        "the second divergence merges: {}",
        stdout(&lowered)
    );
    assert_eq!(parents_of(&area, "sparse", &pallet_head(&area, "sparse", "main"))[1], p3);

    // p2's out-of-scope subtree was never fetched into the sparse store.
    assert!(
        !object_present(&area, "sparse", &sealed_web),
        "the interior merge parent's out-of-scope object must be sealed, not fetched"
    );

    // The lift must succeed: the parcel walk prunes p2 (and everything the remote already has),
    // never loading the sealed object; the remote holds p2's whole closure.
    let lifted = area.forklift("sparse", &["lift"]);
    assert_success(&lifted);
    assert!(
        stdout(&lifted).contains("Lifted") || stdout(&lifted).contains("up to date"),
        "the two-merge sparse lift must go through: {}",
        stdout(&lifted)
    );
}

#[test]
fn narrow_refuses_to_delete_dirty_tracked_changes() {
    // narrow has no working-directory-preserving path the way shift does — its delete is
    // unconditional once it decides to act. An unstaged edit and a staged (loaded) edit under
    // the narrowed prefix must both block it, naming the stable code, rather than be silently
    // discarded.
    let area = TestArea::new("sparse-narrow-dirty-tracked");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(
        &area.forklift(
            ".",
            &["clone", &server.url, "sparse", "--only", "src/api", "--only", "docs"],
        ),
    );

    // An unstaged edit blocks narrowing "docs".
    std::fs::write(area.path("sparse/docs/guide.md"), "guide v2 (unsaved)\n").unwrap();

    let refused = area.forklift("sparse", &["--json", "scope", "narrow", "docs"]);
    assert_eq!(refused.status.code(), Some(12), "narrow_unclean exits 12: {}", stderr(&refused));
    let json: serde_json::Value = serde_json::from_str(&stdout(&refused)).unwrap();
    assert_eq!(json["error"]["code"], "narrow_unclean", "{}", stdout(&refused));
    assert_eq!(
        area.read_file("sparse/docs/guide.md"),
        "guide v2 (unsaved)\n",
        "the unstaged edit must survive a refused narrow"
    );

    // A staged (loaded) edit blocks narrowing "src/api" too.
    std::fs::write(area.path("sparse/src/api/a.txt"), "api v2 staged\n").unwrap();
    assert_success(&area.forklift("sparse", &["load", "src/api/a.txt"]));

    let refused2 = area.forklift("sparse", &["--json", "scope", "narrow", "src/api"]);
    assert_eq!(refused2.status.code(), Some(12), "narrow_unclean exits 12: {}", stderr(&refused2));
    assert_eq!(
        area.read_file("sparse/src/api/a.txt"),
        "api v2 staged\n",
        "the staged edit must survive a refused narrow"
    );

    // Neither prefix was dropped: the checkout scope is unchanged.
    let scope = area.forklift("sparse", &["--json", "scope"]);
    let scope_json: serde_json::Value = serde_json::from_str(&stdout(&scope)).unwrap();
    assert_eq!(
        scope_json["data"]["checkout_scope"],
        serde_json::json!(["docs", "src/api"]),
        "{}",
        stdout(&scope)
    );
}

#[test]
fn narrow_refuses_to_delete_an_edited_tracked_file_a_rule_covers() {
    // A rule covers only untracked paths, so an edit to a tracked file it matches is still
    // uncommitted work that narrow's unconditional delete would destroy.
    let area = TestArea::new("sparse-narrow-ignored-tracked");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/docs/gen.txt", "gen v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(
        &area.forklift(
            ".",
            &["clone", &server.url, "sparse", "--only", "src/api", "--only", "docs"],
        ),
    );

    std::fs::write(area.path("sparse/.forkliftignore"), "/docs/gen.txt\n").unwrap();
    std::fs::write(area.path("sparse/docs/gen.txt"), "gen v2 (unsaved)\n").unwrap();

    let refused = area.forklift("sparse", &["--json", "scope", "narrow", "docs"]);
    assert_eq!(refused.status.code(), Some(12), "narrow_unclean exits 12: {}", stderr(&refused));
    assert_eq!(
        area.read_file("sparse/docs/gen.txt"),
        "gen v2 (unsaved)\n",
        "the edit must survive a refused narrow"
    );
}

#[test]
fn narrow_refuses_to_delete_untracked_files() {
    // An untracked file under the narrowed prefix — never loaded, never stacked — must also
    // block narrow: it is uncommitted work, even though it was never tracked.
    let area = TestArea::new("sparse-narrow-untracked");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(
        &area.forklift(
            ".",
            &["clone", &server.url, "sparse", "--only", "src/api", "--only", "docs"],
        ),
    );

    area.write_file("sparse/docs/scratch.md", "not tracked\n");

    let refused = area.forklift("sparse", &["--json", "scope", "narrow", "docs"]);
    assert_eq!(refused.status.code(), Some(12), "narrow_unclean exits 12: {}", stderr(&refused));
    let json: serde_json::Value = serde_json::from_str(&stdout(&refused)).unwrap();
    assert_eq!(json["error"]["code"], "narrow_unclean", "{}", stdout(&refused));
    assert!(
        json["error"]["message"].as_str().unwrap().contains("scratch.md"),
        "the refusal names the untracked file: {}",
        stdout(&refused)
    );

    assert_eq!(
        area.read_file("sparse/docs/scratch.md"),
        "not tracked\n",
        "the untracked file must survive a refused narrow"
    );
    assert!(area.path("sparse/docs/guide.md").exists(), "tracked content must survive too");
}

#[test]
fn bay_add_scope_refuses_a_spine_ancestor_outside_the_fetch_scope() {
    // A bay scope wider than the warehouse fetch scope (here, a spine ancestor whose sibling was
    // never fetched) must be refused cleanly and up front — never half-create the bay (a
    // registered pallet ref, a working directory, a redirect) before materialize discovers the
    // problem.
    let area = TestArea::new("sparse-bay-scope-spine");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));

    let bay_dir = area.path("sparse-src");
    let refused = area
        .forklift("sparse", &["bay", "add", "work", bay_dir.to_str().unwrap(), "--scope", "src"]);
    assert!(!refused.status.success(), "a bay scope wider than the fetch scope must be refused");
    assert!(stderr(&refused).contains("fetch scope"), "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("scope fetch"),
        "the refusal names scope fetch: {}",
        stderr(&refused)
    );

    // Nothing was left behind: no working directory, no bay registered, no pallet ref.
    assert!(!bay_dir.exists(), "a refused bay add must not create the working directory");
    let list = area.forklift("sparse", &["bay"]);
    assert_success(&list);
    assert!(
        !stdout(&list).contains("work"),
        "a refused bay add must not register the bay: {}",
        stdout(&list)
    );
    assert!(
        !area.path("sparse/.forklift/pallets/work").exists(),
        "a refused bay add must not create a pallet ref"
    );
}

#[test]
fn bay_add_scope_refuses_a_sealed_sibling_outside_the_fetch_scope() {
    // A bay scope naming an out-of-scope path directly (the sealed sibling itself, not a spine
    // ancestor) must also refuse cleanly — never a raw "object not found" from trying to load an
    // object that was never fetched.
    let area = TestArea::new("sparse-bay-scope-sealed");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));

    let bay_dir = area.path("sparse-web");
    let refused = area.forklift(
        "sparse",
        &["bay", "add", "work", bay_dir.to_str().unwrap(), "--scope", "src/web"],
    );
    assert!(!refused.status.success(), "a bay scope outside the fetch scope must be refused");
    assert!(
        stderr(&refused).contains("fetch scope"),
        "a clean scope refusal, not a raw object error: {}",
        stderr(&refused)
    );
    assert!(
        stderr(&refused).contains("scope fetch"),
        "the refusal names scope fetch: {}",
        stderr(&refused)
    );

    assert!(!bay_dir.exists(), "a refused bay add must not create the working directory");
}

#[test]
fn expand_recovers_after_an_unreachable_remote_leaves_the_scope_unchanged() {
    // The crash-consistency property: scope fetch must not persist the widened fetch scope until the
    // content actually landed. Simulated deterministically by pointing at an unreachable remote
    // (the same failure shape as a fetch that never completes) — the fetch scope must come back
    // unchanged, and a plain re-run against the real remote must then complete on its own,
    // proving the self-heal a premature scope write would have defeated.
    let area = TestArea::new("sparse-expand-interrupt");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let web_tree = path_object_hash(&area, "dev", &head, "src/web");

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));

    // Point at an unreachable remote and attempt to expand.
    assert_success(
        &area.forklift("sparse", &["config", "set", "remote.url", "http://127.0.0.1:9"]),
    );
    let failed = area.forklift("sparse", &["scope", "fetch", "src/web"]);
    assert!(!failed.status.success(), "scope fetch against an unreachable remote must fail");

    // The fetch scope must be unchanged — not left claiming "src/web" is in scope while nothing
    // was actually fetched (that would make the next scope fetch see it as already-in-scope and
    // no-op, defeating self-heal).
    let scope = area.forklift("sparse", &["--json", "scope"]);
    let scope_json: serde_json::Value = serde_json::from_str(&stdout(&scope)).unwrap();
    assert_eq!(
        scope_json["data"]["fetch_scope"],
        serde_json::json!(["src/api"]),
        "a failed scope fetch must not persist the widened scope: {}",
        stdout(&scope)
    );
    assert!(
        !object_present(&area, "sparse", &web_tree),
        "nothing was fetched by the failed attempt"
    );

    // Point back at the real remote: a plain re-run completes the fetch.
    assert_success(&area.forklift("sparse", &["config", "set", "remote.url", &server.url]));
    let recovered = area.forklift("sparse", &["scope", "fetch", "src/web"]);
    assert_success(&recovered);
    assert!(stdout(&recovered).contains("Widened the fetch scope"), "{}", stdout(&recovered));
    assert!(object_present(&area, "sparse", &web_tree), "the re-run must complete the fetch");

    let scope2 = area.forklift("sparse", &["--json", "scope"]);
    let scope2_json: serde_json::Value = serde_json::from_str(&stdout(&scope2)).unwrap();
    assert_eq!(
        scope2_json["data"]["fetch_scope"],
        serde_json::json!(["src/api", "src/web"]),
        "{}",
        stdout(&scope2)
    );
}

#[test]
fn lift_from_a_sparse_workspace_with_no_remote_configured_reports_the_plain_error() {
    // The origin guard must not fire when remote.url is simply unset: that is a different, plain
    // "no remote configured" problem. Treating "unset" as "configured to the empty string" would
    // wrongly compare it against the recorded origin and mask the real error behind a confusing
    // "lifting to \"\"" non-origin refusal.
    let area = TestArea::new("sparse-no-remote");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));
    assert_success(&area.forklift("sparse", &["config", "unset", "remote.url"]));

    let failed = area.forklift("sparse", &["--json", "lift"]);
    assert!(!failed.status.success(), "lift with no remote configured must fail");
    assert_ne!(
        failed.status.code(),
        Some(11),
        "must not be misclassified as non_origin_remote: {}",
        stdout(&failed)
    );

    let json: serde_json::Value = serde_json::from_str(&stdout(&failed)).unwrap();
    assert_ne!(
        json["error"]["code"],
        serde_json::json!("non_origin_remote"),
        "{}",
        stdout(&failed)
    );
    assert!(
        json["error"]["message"].as_str().unwrap().contains("No remote is configured"),
        "{}",
        stdout(&failed)
    );
}

/// One trusted warehouse, cloned sparse and in full, and everything an audit says about each.
/// The fixture is built once: the checks below only read it until the last two, which damage
/// the sparse store, one at a time.
#[test]
fn a_sparse_audit_states_its_boundary_and_re_verifies_in_scope_content() {
    let area = TestArea::new("sparse-audit");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "pre-trust base"]));

    // Establish trust: every parcel from here is signed, and the office pallet carries the keys.
    assert_success(&area.forklift("dev", &["office", "enroll"]));
    area.write_file("dev/src/api/a.txt", "api v2 signed\n");
    assert_success(&area.forklift("dev", &["load", "src/api/a.txt"]));
    assert_success(&area.forklift("dev", &["stack", "-m", "signed parcel"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let web_tree = path_object_hash(&area, "dev", &head, "src/web");
    let api_tree = path_object_hash(&area, "dev", &head, "src/api");
    let api_blob = path_object_hash(&area, "dev", &head, "src/api/a.txt");

    let franchised = area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]);
    assert_success(&franchised);
    assert!(
        stdout(&franchised).contains("Adopted the remote's trust anchor"),
        "{}",
        stdout(&franchised)
    );
    assert_success(&area.forklift(".", &["clone", &server.url, "full"]));

    // The referee: a full (unscoped) store's audit is byte-for-byte what it always was — no
    // scope boundary line, no scope field — so a sparse pass can never be confused for one.
    let audit = area.forklift("full", &["audit"]);
    assert_success(&audit);
    let report = stdout(&audit);
    assert!(report.contains("Office chain verified"), "{}", report);
    assert!(
        !report.contains("sparse"),
        "a full-store audit must not print the sparse boundary: {}",
        report
    );
    assert!(!report.contains("sealed by hash"), "{}", report);

    let audit_json = area.forklift("full", &["--json", "audit"]);
    assert_success(&audit_json);
    let json: serde_json::Value = serde_json::from_str(&stdout(&audit_json)).unwrap();
    assert!(
        json["data"]["scope"].is_null(),
        "a full-store audit --json carries no scope field: {}",
        stdout(&audit_json)
    );

    // The out-of-scope subtree was sealed, not fetched — yet the audit passes over it.
    assert!(
        !object_present(&area, "sparse", &web_tree),
        "the out-of-scope subtree must be sealed, not fetched"
    );

    // The meta/office carve-out: a sparse clone fetches office and every meta pallet at full
    // scope, so the office chain is verified with full content, exactly as a full clone would.
    // Signatures are verified in full and in-scope content by re-hash, but the rest is sealed
    // by hash — and the audit says so in a distinct statement a full-clone audit never prints.
    // The human output and the --json envelope both carry the scope boundary.
    let audit = area.forklift("sparse", &["audit"]);
    assert_success(&audit);
    let report = stdout(&audit);
    assert!(
        report.contains("Office chain verified"),
        "the office chain is verified in full: {}",
        report
    );
    assert!(report.contains("sparse"), "the boundary names the store as sparse: {}", report);
    assert!(report.contains("src/api"), "the boundary names the fetched scope: {}", report);
    assert!(report.contains("sealed by hash"), "out-of-scope content is stated sealed: {}", report);
    assert!(report.contains("advisory"), "the boundary states enforcement is advisory: {}", report);

    // --json carries the scope object only on a sparse run.
    let audit_json = area.forklift("sparse", &["--json", "audit"]);
    assert_success(&audit_json);
    let json: serde_json::Value = serde_json::from_str(&stdout(&audit_json)).unwrap();
    let scope = &json["data"]["scope"];
    assert_eq!(scope["fetch_scope"], serde_json::json!(["src/api"]), "{}", stdout(&audit_json));
    assert_eq!(scope["signatures"], serde_json::json!("verified"), "{}", stdout(&audit_json));
    assert_eq!(scope["in_scope_content"], serde_json::json!("verified"), "{}", stdout(&audit_json));
    assert_eq!(
        scope["out_of_scope_content"],
        serde_json::json!("sealed"),
        "{}",
        stdout(&audit_json)
    );
    assert_eq!(scope["enforcement"], serde_json::json!("advisory"), "{}", stdout(&audit_json));

    // The limitation, stated honestly: audit presence-checks blobs, it does not re-read their
    // content — so a present-but-corrupted in-scope blob passes the closure check (true of a
    // full-store audit too) and is caught only when it is next actually read. The blob's bytes
    // are put back afterwards, so the tamper below is the only damage the last audit sees.
    let blob_path = object_store_path(&area, "sparse", &api_blob);
    let blob_bytes = std::fs::read(&blob_path).unwrap();
    std::fs::write(&blob_path, b"corrupted-not-valid-zstd").unwrap();
    {
        let sparse_head = pallet_head(&area, "sparse", "main");
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("sparse"));
        let fetch_scope = forklift_core::util::scope_utils::read_fetch_scope().unwrap();

        // Closure passes: the blob is present, and a normal audit only presence-checks blobs.
        forklift_core::util::audit_utils::verify_parcel_closure_scoped(
            &sparse_head,
            None,
            &fetch_scope,
            false,
            None,
        )
        .expect(
            "a present (if content-corrupted) in-scope blob passes the presence-only closure check",
        );

        // Reading it does catch the corruption — the content-addressed read re-hashes.
        assert!(
            forklift_core::util::object_utils::load_blob(&api_blob).is_err(),
            "the corrupted blob must fail when it is actually read"
        );
    }
    std::fs::write(&blob_path, &blob_bytes).unwrap();
    assert_success(&area.forklift("sparse", &["audit"]));

    // The scoped closure loads every in-scope tree, and a content-addressed read re-hashes it,
    // so a corrupted in-scope subtree object is caught — the seal covers only what was never
    // fetched, never the in-scope content the audit re-verifies. Overwrite the in-scope subtree
    // object with another valid object's bytes: the read decompresses cleanly, but the re-hash
    // no longer matches the name it was fetched under.
    std::fs::write(object_store_path(&area, "sparse", &api_tree), &blob_bytes).unwrap();

    let tampered = area.forklift("sparse", &["audit"]);
    assert!(
        !tampered.status.success(),
        "a corrupted in-scope tree must fail the sparse audit: {}",
        stdout(&tampered)
    );
    assert!(
        stderr(&tampered).contains(&api_tree),
        "the refusal must name the tampered tree, not some other damage: {}",
        stderr(&tampered)
    );
}

#[test]
fn a_sparse_audit_checks_each_path_of_a_shared_spine_tree() {
    // Which entries a spine walk descends depends on the tree's path, not its hash. With scope
    // {a/x, b/y} over identical directories `a` and `b`, the walk at `a` checks only `a/x`; the
    // walk at `b` must still run to check `b/y`, even though the same tree was already walked as
    // spine at `a`. A missing object under `b/y` must fail the audit.
    let area = TestArea::new("sparse-audit-shared-spine");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    for dir in ["a", "b"] {
        area.write_file(&format!("dev/{}/x/x.txt", dir), "x\n");
        area.write_file(&format!("dev/{}/y/y.txt", dir), "y\n");
    }
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "pre-trust base"]));
    assert_success(&area.forklift("dev", &["office", "enroll"]));
    area.write_file("dev/note.txt", "signed\n");
    assert_success(&area.forklift("dev", &["load", "note.txt"]));
    assert_success(&area.forklift("dev", &["stack", "-m", "signed parcel"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    assert_eq!(
        path_object_hash(&area, "dev", &head, "a"),
        path_object_hash(&area, "dev", &head, "b"),
        "the fixture needs `a` and `b` to be one tree object"
    );
    let y_blob = path_object_hash(&area, "dev", &head, "b/y/y.txt");

    assert_success(
        &area.forklift(".", &["clone", &server.url, "sparse", "--only", "a/x", "--only", "b/y"]),
    );
    assert_success(&area.forklift("sparse", &["audit"]));

    // The blob under `b/y` is the only object in scope at `b` and nowhere else.
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "sparse", &y_blob))
        .unwrap();

    let audit = area.forklift("sparse", &["audit"]);
    assert!(
        !audit.status.success(),
        "a missing in-scope blob under the second path of a shared spine tree must fail the audit: {}",
        stdout(&audit)
    );
    assert!(
        format!("{}{}", stdout(&audit), stderr(&audit)).contains(&y_blob),
        "the failure names the missing blob: {}{}",
        stdout(&audit),
        stderr(&audit)
    );
}

#[test]
fn path_maybe_changed_absorbs_an_absent_out_of_scope_object() {
    // The cold-path hardening: computing a parcel's changed-path filter diffs its tree against
    // its parent's, which in a sparse store descends toward a sealed out-of-scope subtree the
    // store never fetched. path_maybe_changed absorbs that absence into the honest "maybe"
    // answer itself — every caller is safe by construction, not only blame's defensive wrapper.
    let area = TestArea::new("sparse-maybe-changed");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    // A second parcel changes ONLY the out-of-scope subtree, so a filter diff must descend into
    // it to be computed at all.
    area.write_file("dev/src/web/w.txt", "web v2\n");
    assert_success(&area.forklift("dev", &["load", "src/web/w.txt"]));
    assert_success(&area.forklift("dev", &["stack", "-m", "web only"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let web_tree = path_object_hash(&area, "dev", &head, "src/web");

    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));
    let sparse_head = pallet_head(&area, "sparse", "main");

    // The changed out-of-scope subtree the filter computation must descend into was never fetched.
    assert!(
        !object_present(&area, "sparse", &web_tree),
        "the changed out-of-scope subtree must be sealed"
    );

    // Force the cold path: drop any precomputed filter so the head parcel's filter is recomputed.
    let _ = forklift_core::util::file_utils::remove_dir_all(area.path("sparse/.forklift/graph"));

    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("sparse"));
    // Called directly — no `.unwrap_or(true)` — the function itself must degrade to Ok(true)
    // rather than propagate the absent-object read error out of a total query.
    let answer =
        forklift_core::util::graph_utils::path_maybe_changed(&sparse_head, "src/api/a.txt");
    assert_eq!(
        answer,
        Ok(true),
        "the cold path must absorb the absent out-of-scope object into a total \"maybe\", not an Err"
    );

    // The uncomputable filter stays unknown, and storing unknown over unknown changes nothing, so
    // asking again must not rewrite the shard: a shard is replaced by renaming a new file over
    // it, which gives it a new inode.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let shard = area.path("sparse/.forklift/graph").join(&sparse_head[..2]);
        let inode = std::fs::metadata(&shard).expect("the first query recorded the parcel").ino();
        assert_eq!(
            forklift_core::util::graph_utils::path_maybe_changed(&sparse_head, "src/api/a.txt"),
            Ok(true)
        );
        assert_eq!(
            std::fs::metadata(&shard).unwrap().ino(),
            inode,
            "a filter that stays unknown must not rewrite its shard on every query"
        );
    }
}

#[test]
fn scope_prune_frees_a_path_no_checkout_needs_and_leaves_the_rest_intact() {
    // The scope prune headline: on a sparse warehouse with two bays of different scopes, prune a
    // fetched path no checkout materializes. Its content is freed; every other scope's content
    // survives; the store still audits (the pruned path re-enters the sealed-but-unfetched
    // state, never "missing"); and the path is re-fetchable with expand.
    let area = TestArea::new("scope-prune-two-bays");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));

    // Establish trust so a later audit verifies a real office chain — and so the office/meta
    // carve-out (never scoped, never pruned) is exercised end to end.
    assert_success(&area.forklift("dev", &["office", "enroll"]));
    area.write_file("dev/src/api/a.txt", "api v2 signed\n");
    assert_success(&area.forklift("dev", &["load", "src/api/a.txt"]));
    assert_success(&area.forklift("dev", &["stack", "-m", "signed"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let docs_tree = path_object_hash(&area, "dev", &head, "docs");
    let docs_blob = path_object_hash(&area, "dev", &head, "docs/guide.md");
    let api_tree = path_object_hash(&area, "dev", &head, "src/api");
    let web_tree = path_object_hash(&area, "dev", &head, "src/web");
    let web_blob = path_object_hash(&area, "dev", &head, "src/web/w.txt");

    // A sparse clone of all three paths, then two bays of different scopes on the one store.
    assert_success(&area.forklift(
        ".",
        &[
            "clone",
            &server.url,
            "sparse",
            "--only",
            "src/api",
            "--only",
            "src/web",
            "--only",
            "docs",
        ],
    ));

    let apibay = area.path("bay-api");
    assert_success(&area.forklift(
        "sparse",
        &["bay", "add", "apibay", apibay.to_str().unwrap(), "--scope", "src/api"],
    ));
    let webbay = area.path("bay-web");
    assert_success(&area.forklift(
        "sparse",
        &["bay", "add", "webbay", webbay.to_str().unwrap(), "--scope", "src/web"],
    ));

    // The main checkout still materializes docs, so a prune of docs refuses until it narrows.
    let blocked = area.forklift("sparse", &["--json", "scope", "prune", "--confirm", "docs"]);
    assert_eq!(
        blocked.status.code(),
        Some(13),
        "a materialized path blocks the prune: {}",
        stderr(&blocked)
    );

    // Narrow docs away (the main checkout is the only one that had it), then prune it.
    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));

    let pruned = area.forklift("sparse", &["scope", "prune", "--confirm", "docs"]);
    assert_success(&pruned);
    assert!(stdout(&pruned).contains("Pruned docs"), "{}", stdout(&pruned));
    assert!(
        stdout(&pruned).contains("freed 2"),
        "docs' subtree object and blob are freed: {}",
        stdout(&pruned)
    );

    // docs' content is gone; every other scope's content — and the office/meta chain — survives.
    assert!(!object_present(&area, "sparse", &docs_tree), "the pruned subtree object is freed");
    assert!(!object_present(&area, "sparse", &docs_blob), "the pruned blob is freed");
    assert!(object_present(&area, "sparse", &api_tree), "bay apibay's content survives");
    assert!(object_present(&area, "sparse", &web_tree), "bay webbay's content survives");
    assert!(object_present(&area, "sparse", &web_blob), "bay webbay's content survives");

    // The fetch scope was narrowed — docs is sealed, not missing — so the store still audits...
    let scope = area.forklift("sparse", &["--json", "scope"]);
    let scope_json: serde_json::Value = serde_json::from_str(&stdout(&scope)).unwrap();
    assert_eq!(
        scope_json["data"]["fetch_scope"],
        serde_json::json!(["src/api", "src/web"]),
        "{}",
        stdout(&scope)
    );

    let audit = area.forklift("sparse", &["audit"]);
    assert_success(&audit);

    // ...stocktake is clean...
    let stocktake = area.forklift("sparse", &["stocktake"]);
    assert_success(&stocktake);
    assert!(stdout(&stocktake).contains("matches the inventory"), "{}", stdout(&stocktake));

    // ...an in-scope edit still stacks and lifts (the sealed docs are never needed)...
    std::fs::write(area.path("sparse/src/api/a.txt"), "api v3 after prune\n").unwrap();
    assert_success(&area.forklift("sparse", &["load", "."]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "edit after prune"]));
    assert_success(&area.forklift("sparse", &["lift"]));

    // ...and the pruned path is re-fetchable from the origin, proving it was only sealed.
    let expanded = area.forklift("sparse", &["scope", "fetch", "docs"]);
    assert_success(&expanded);
    assert!(
        object_present(&area, "sparse", &docs_tree),
        "scope fetch re-fetches the pruned subtree object"
    );
    assert!(object_present(&area, "sparse", &docs_blob), "scope fetch re-fetches the pruned blob");
}

/// A remote holding `src/api/a.txt` and `docs/guide.md` (v1), lifted from "dev", and a sparse
/// clone "sparse" fetching both paths. Returns the server, which must outlive the test.
fn sparse_with_docs(area: &TestArea) -> Server {
    let server = Server::start(area, None);

    prepare_warehouse(area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(
        &area.forklift(
            ".",
            &["clone", &server.url, "sparse", "--only", "src/api", "--only", "docs"],
        ),
    );

    server
}

/// Flip one byte of the scope record at `path`, leaving its digest line as it was, so that only
/// the digest tells the damage apart: the body, digested again, is still a scope naming a path.
/// "docs" and "src/api" become the one prefix "docs/src/api", a narrowing that stays within a
/// fetch scope naming "docs"; a record without "docs" has "src/api" become "src/apj", which lies
/// outside one naming "src/api", a state the readers refused before the digest too.
fn flip_a_scope_byte(area: &TestArea, path: &str) {
    use forklift_core::util::record_utils;

    let mut bytes = std::fs::read(area.path(path)).unwrap();
    let (from, at) = match bytes.windows(12).position(|window| window == b"docs\nsrc/api") {
        Some(index) => (b'\n', index + 4),
        None => (
            b'i',
            bytes
                .windows(7)
                .position(|window| window == b"src/api")
                .expect("a scope naming src/api")
                + 6,
        ),
    };
    assert_eq!(bytes[at], from);
    bytes[at] = if from == b'\n' { b'/' } else { b'j' };

    let body = record_utils::without_digest_line(&bytes).to_vec();
    assert_ne!(body.len(), bytes.len(), "the stale digest line is kept");
    let header =
        String::from_utf8_lossy(body.split(|byte| *byte == b'\n').next().unwrap()).into_owned();
    let version: u32 = header
        .strip_prefix("/forklift-scope ")
        .and_then(|version| version.parse().ok())
        .expect("a scope header");
    let prefixes = record_utils::from_bytes(&record_utils::with_digest(body), "scope", version)
        .expect("the flipped body is a record");
    let scope = forklift_core::util::scope_utils::PathScope::from_prefixes(prefixes);
    assert!(
        !scope.is_full() && !scope.prefixes().iter().any(|prefix| prefix.as_str() == "src/api"),
        "{:?}",
        scope.prefixes()
    );

    std::fs::write(area.path(path), bytes).unwrap();
}

/// FORK-458: heal's rebuild of a damaged inventory record in a sparse clone keeps to its fetch
/// scope, as the shard builder does: a subtree outside it was never fetched, so it names no folder
/// and holds nothing back. Revert: walk out-of-scope subtrees too → the unfetched tree reads as
/// unread, the rebuild is held and heal refuses → red.
#[test]
fn a_sparse_clone_rebuilds_its_inventory_without_the_trees_it_never_fetched() {
    let area = TestArea::new("sparse-inventory-heal");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/other/deep/x.txt", "out of scope\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));

    area.write_file("sparse/src/api/b.txt", "staged\n");
    assert_success(&area.forklift("sparse", &["load", "src/api"]));
    let metadata = area.path("sparse/.forklift/inventory/metadata");
    let sound = std::fs::read(&metadata).unwrap();
    std::fs::write(&metadata, vec![0u8; sound.len()]).unwrap();

    let output = area.forklift("sparse", &["--json", "status"]);
    assert_eq!(output.status.code(), Some(66), "{}{}", stdout(&output), stderr(&output));

    let output = area.forklift("sparse", &["--json", "heal"]);
    assert_success(&output);
    assert_eq!(std::fs::read(&metadata).unwrap(), sound, "the record is back exactly");
    assert_success(&area.forklift("sparse", &["status"]));
    drop(server);
}

/// FORK-490: a read of a path a sparse clone never fetched refuses `out_of_scope` naming the step
/// that fetches it, never `object_unreadable` and a heal that finds nothing lost. The step fits the
/// path: `scope fetch` for a directory at the base, a fresh clone for a file at the root, and
/// prose for a directory only an older revision has. It is decided after the read fails, so what
/// the store can serve still reads. Mutations: drop either command's check, the base walk, the
/// code test or the tree walk above the boundary → red.
#[test]
fn a_read_outside_the_fetch_scope_names_the_fetch_that_reaches_it() {
    let area = TestArea::new("read-out-of-scope");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    area.write_file("dev/old/gone.txt", "only in the first revision\n");
    area.write_file("dev/top.txt", "at the root\n");
    area.write_file("dev/same.txt", "api v1\n");
    area.write_file("dev/src/lib.rs", "beside the api\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "first"]));
    let first = pallet_head(&area, "dev", "main");
    forklift_core::util::file_utils::remove_dir_all(area.path("dev/old")).unwrap();
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "second"]));
    assert_success(&area.forklift("dev", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));

    let refused = |args: &[&str]| {
        let output = area.forklift("sparse", &[&["--json"][..], args].concat());
        assert_eq!(output.status.code(), Some(7), "{}{}", stdout(&output), stderr(&output));
        let value = json_of(&output);
        assert_eq!(value["error"]["code"], "out_of_scope", "{}", value);
        value["error"].clone()
    };

    let error = refused(&["show", "main:docs/guide.md"]);
    assert_eq!(error["next_step"], "forklift scope fetch docs", "{}", error);
    assert!(error["message"].as_str().unwrap().contains("reading it needs \"docs\""), "{}", error);
    let error = refused(&["redact", "record", "main:docs/guide.md", "-m", "x"]);
    assert_eq!(error["next_step"], "forklift scope fetch docs", "{}", error);

    assert_eq!(refused(&["show", "main:src/lib.rs"])["next_step"], "forklift scope fetch src");

    // Decided by what the read failed on: content the store holds through a fetched path reads, and
    // a path that does not exist is not found, never out of scope.
    let shown = area.forklift("sparse", &["--json", "show", "main:same.txt"]);
    assert_success(&shown);
    assert_eq!(json_of(&shown)["data"]["content"], "api v1\n");
    let typo = area.forklift("sparse", &["show", "main:READMEE.md"]);
    assert!(stderr(&typo).contains("was not found"), "{}", stderr(&typo));

    let error = refused(&["show", "main:top.txt"]);
    assert_eq!(
        error["next_step"], "Clone the remote again without --only, into a new directory.",
        "{}",
        error
    );

    let error = refused(&["show", &format!("{}:old/gone.txt", first)]);
    let step = error["next_step"].as_str().unwrap();
    assert!(step.starts_with("Read it in a full clone") && step.contains("\"old\""), "{}", error);

    // The named step works, and the read it was refused for then succeeds.
    let error = refused(&["show", "main:docs/guide.md"]);
    let step: Vec<&str> = error["next_step"].as_str().unwrap().split(' ').collect();
    assert_success(&area.forklift("sparse", &step[1..]));
    let shown = area.forklift("sparse", &["--json", "show", "main:docs/guide.md"]);
    assert_success(&shown);
    assert_eq!(json_of(&shown)["data"]["content"], "guide v1\n");

    // An in-scope object that is gone is still damage heal acts on.
    let head = pallet_head(&area, "sparse", "main");
    let blob = path_object_hash(&area, "sparse", &head, "src/api/a.txt");
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "sparse", &blob))
        .unwrap();
    let output = area.forklift("sparse", &["--json", "show", "main:src/api/a.txt"]);
    assert_eq!(json_of(&output)["error"]["code"], "object_unreadable", "{}", stdout(&output));

    // Redacting needs only the entry, which the fetched root tree holds, never the content: redact
    // refuses for its own reason, a head still naming the file.
    let output =
        area.forklift("sparse", &["--json", "redact", "record", "main:top.txt", "-m", "x"]);
    let message = json_of(&output)["error"]["message"].as_str().unwrap().to_string();
    assert!(message.contains("is in the head of pallet"), "{}", message);

    // A lost tree the warehouse should hold, above where the path leaves the fetch scope, is damage.
    let src = path_object_hash(&area, "sparse", &head, "src");
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "sparse", &src)).unwrap();
    let output = area.forklift("sparse", &["--json", "show", "main:src/lib.rs"]);
    assert_eq!(json_of(&output)["error"]["code"], "object_unreadable", "{}", stdout(&output));

    // A fetch scope that cannot be read is what the refusal reports, not the read's lost object.
    std::fs::write(area.path("sparse/.forklift/config/fetch-scope"), b"\xff\xfe").unwrap();
    let output = area.forklift("sparse", &["--json", "show", "main:top.txt"]);
    let message = json_of(&output)["error"]["message"].as_str().unwrap().to_string();
    assert!(message.contains("fetch-scope"), "{}", message);
}

#[test]
fn scope_prune_keeps_work_never_lifted_and_frees_it_once_lifted() {
    // FORK-251: a change stacked under the pruned path and never lifted exists only here. The
    // prune keeps it, and the parent tree its lift compares against, names the pallet, and says
    // how to free it. The parent's blob, which that lift never reads, is freed. Lifting then works, a second prune frees both sides, and scope fetch
    // fetches the lifted change back.
    let area = TestArea::new("scope-prune-unlifted");
    let _server = sparse_with_docs(&area);

    let base = pallet_head(&area, "sparse", "main");
    let v1_tree = path_object_hash(&area, "sparse", &base, "docs");
    let v1_blob = path_object_hash(&area, "sparse", &base, "docs/guide.md");

    std::fs::write(area.path("sparse/docs/guide.md"), "guide v2, never lifted\n").unwrap();
    assert_success(&area.forklift("sparse", &["load", "."]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "local docs edit"]));

    let head = pallet_head(&area, "sparse", "main");
    let v2_tree = path_object_hash(&area, "sparse", &head, "docs");
    let v2_blob = path_object_hash(&area, "sparse", &head, "docs/guide.md");

    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));

    let pruned = area.forklift("sparse", &["--json", "scope", "prune", "--confirm", "docs"]);
    assert_success(&pruned);
    let report: serde_json::Value = serde_json::from_str(&stdout(&pruned)).unwrap();
    assert_eq!(report["data"]["freed"], 1, "{}", stdout(&pruned));
    assert_eq!(report["data"]["kept_unlifted"], 3, "{}", stdout(&pruned));
    assert_eq!(
        report["data"]["unlifted_pallets"],
        serde_json::json!(["main"]),
        "{}",
        stdout(&pruned)
    );

    for kept in [&v1_tree, &v2_tree, &v2_blob] {
        assert!(object_present(&area, "sparse", kept), "unlifted work is kept: {}", kept);
    }
    assert!(
        !object_present(&area, "sparse", &v1_blob),
        "the parent's blob is not read by the lift"
    );

    // The fetch scope did narrow: docs is pruned, only its content stays until it is lifted.
    // With nothing left to free until the work is lifted, it runs without --confirm.
    let rerun = area.forklift("sparse", &["scope", "prune", "docs"]);
    assert_success(&rerun);
    assert!(
        stdout(&rerun).contains("kept because lifting history the remote does not hold"),
        "{}",
        stdout(&rerun)
    );
    assert!(stdout(&rerun).contains("\"main\""), "the pallet to lift is named: {}", stdout(&rerun));
    assert!(
        stdout(&rerun).contains("scope prune --confirm docs\" again"),
        "the rerun is named: {}",
        stdout(&rerun)
    );

    assert_success(&area.forklift("sparse", &["lift"]));

    let freed = area.forklift("sparse", &["--json", "scope", "prune", "--confirm", "docs"]);
    assert_success(&freed);
    let report: serde_json::Value = serde_json::from_str(&stdout(&freed)).unwrap();
    assert_eq!(report["data"]["kept_unlifted"], 0, "{}", stdout(&freed));
    for gone in [&v1_tree, &v2_tree, &v2_blob] {
        assert!(!object_present(&area, "sparse", gone), "lifted history is freed: {}", gone);
    }

    assert_success(&area.forklift("sparse", &["scope", "fetch", "docs"]));
    assert!(
        object_present(&area, "sparse", &v2_blob),
        "scope fetch fetches the lifted change back"
    );
}

#[test]
fn scope_prune_frees_history_the_remote_confirms_it_still_holds() {
    // FORK-254: the remote moved on from the head this warehouse was cloned from, so its
    // current head is absent here and reaches nothing. The clone recorded that head, the
    // prune asks the remote about it, and the remote confirms it still holds it, so the history
    // it reaches is freed without a lower.
    let area = TestArea::new("scope-prune-remote-ahead");
    let _server = sparse_with_docs(&area);

    let base = pallet_head(&area, "sparse", "main");
    let docs_blob = path_object_hash(&area, "sparse", &base, "docs/guide.md");
    assert_eq!(
        held_heads(&area, "sparse"),
        vec![format!("{} main", base)],
        "clone records its head"
    );

    area.write_file("dev/src/api/a.txt", "api v2\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "ahead"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));

    let pruned = area.forklift("sparse", &["--json", "scope", "prune", "--confirm", "docs"]);
    assert_success(&pruned);
    let report: serde_json::Value = serde_json::from_str(&stdout(&pruned)).unwrap();
    assert_eq!(report["data"]["kept_unlifted"], 0, "{}", stdout(&pruned));
    assert!(!object_present(&area, "sparse", &docs_blob), "history the remote confirms is freed");
}

// Revert: take the handshake's live pallets alone as the remote's heads → the deleted pallet's
// lifted work reads as never lifted and is kept.
#[test]
fn scope_prune_frees_work_the_remote_keeps_under_a_tombstone() {
    let area = TestArea::new("scope-prune-tombstone");
    let _server = sparse_with_docs(&area);

    assert_success(&area.forklift("sparse", &["pallet", "create", "side"]));
    std::fs::write(area.path("sparse/docs/guide.md"), "guide on side\n").unwrap();
    assert_success(&area.forklift("sparse", &["load", "."]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "side docs edit"]));
    let side = pallet_head(&area, "sparse", "side");
    let side_blob = path_object_hash(&area, "sparse", &side, "docs/guide.md");
    assert_success(&area.forklift("sparse", &["lift"]));
    assert_success(&area.forklift("sparse", &["shift", "main"]));

    assert_success(&area.forklift("dev", &["pallet", "delete", "side", "--remote"]));
    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));

    let pruned = area.forklift("sparse", &["--json", "scope", "prune", "--confirm", "docs"]);
    assert_success(&pruned);
    let report = json_of(&pruned);
    assert_eq!(report["data"]["kept_unlifted"], 0, "{}", report);
    assert!(
        !object_present(&area, "sparse", &side_blob),
        "the remote keeps the deleted pallet's history"
    );
}

#[test]
fn scope_prune_asks_and_lifts_a_pallet_named_with_a_slash() {
    // FORK-297: a pallet name may carry `/`, and the per-pallet routes take it whole. The lift
    // moves `feature/x` on the remote, and the prune's holds check of it is answered, so the
    // history the remote confirms under that name is freed.
    let area = TestArea::new("scope-prune-slash-pallet");
    let server = sparse_with_docs(&area);

    let base = pallet_head(&area, "sparse", "main");
    let docs_blob = path_object_hash(&area, "sparse", &base, "docs/guide.md");

    // Both remote heads move past anything the sparse warehouse holds.
    area.write_file("dev/src/api/a.txt", "api v2\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "ahead"]));
    assert_success(&area.forklift("dev", &["lift"]));
    assert_success(&area.forklift("dev", &["pallet", "create", "feature/x"]));
    assert_success(&area.forklift("dev", &["shift", "feature/x"]));
    area.write_file("dev/src/api/a.txt", "api v3\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "feature work"]));
    let feature = pallet_head(&area, "dev", "feature/x");
    assert_success(&area.forklift("dev", &["lift"]));
    assert_eq!(remote_pallet_head(&server, "feature/x").as_deref(), Some(feature.as_str()));

    // The only recorded head is under `feature/x`, so freeing the docs blob takes that pallet's
    // holds answer.
    let record = area.path("sparse/.forklift/held-heads");
    let header = std::fs::read_to_string(&record).unwrap().lines().next().unwrap().to_string();
    std::fs::write(
        &record,
        forklift_core::util::record_utils::with_digest(
            format!("{}\n{} feature/x\n", header, base).into_bytes(),
        ),
    )
    .unwrap();
    assert_eq!(held_heads(&area, "sparse"), vec![format!("{} feature/x", base)]);
    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));

    let pruned = area.forklift("sparse", &["--json", "scope", "prune", "--confirm", "docs"]);
    assert_success(&pruned);
    assert!(
        !stderr(&pruned).contains("holds_unanswered"),
        "the holds check was answered: {}",
        stderr(&pruned)
    );
    assert!(!object_present(&area, "sparse", &docs_blob), "history the remote confirms is freed");
}

/// What stands between the client and forklift-server in [`a_slash_named_pallet_crosses`]. Each
/// mode witnesses one side: behind `Decoding`, a server route that takes only one segment splits
/// the name; behind `Refusing`, a client that sends `feature%2Fx` is turned away. A client sending
/// `%2F` passes the decoding proxy, since forklift-server's routes take the decoded segments.
enum SlashProxy {
    /// Decodes `%2F` to `/` before forwarding, as the serverless head's API gateway does.
    Decoding,
    /// Refuses any request whose path holds `%2F`, as a proxy with encoded slashes disallowed does.
    Refusing,
}

/// FORK-304: lift `feature/x`, have the remote answer its holds check, and delete it, all through
/// `proxy`. forklift-server alone is no witness: it decodes `%2F` inside one segment, so a name
/// sent as `feature%2Fx` reaches it whole either way.
fn a_slash_named_pallet_crosses(proxy: SlashProxy, name: &str) {
    let area = TestArea::new(name);
    let server = Server::start(&area, None);
    let proxy = match proxy {
        SlashProxy::Decoding => InterceptingProxy::start_rewriting(&server.url, |path| {
            path.replace("%2F", "/").replace("%2f", "/")
        }),
        SlashProxy::Refusing => InterceptingProxy::start(&server.url, |path| {
            path.to_ascii_uppercase().contains("%2F").then(|| {
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec()
            })
        }),
    };

    prepare_warehouse(&area, "dev", &proxy.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));
    assert_success(
        &area
            .forklift(".", &["clone", &proxy.url, "sparse", "--only", "src/api", "--only", "docs"]),
    );
    let base = pallet_head(&area, "sparse", "main");
    let docs_blob = path_object_hash(&area, "sparse", &base, "docs/guide.md");

    // The lift moves `feature/x` on the remote, not some prefix of it.
    area.write_file("dev/src/api/a.txt", "api v2\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "ahead"]));
    assert_success(&area.forklift("dev", &["lift"]));
    assert_success(&area.forklift("dev", &["pallet", "create", "feature/x"]));
    assert_success(&area.forklift("dev", &["shift", "feature/x"]));
    area.write_file("dev/src/api/a.txt", "api v3\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "feature work"]));
    let feature = pallet_head(&area, "dev", "feature/x");
    assert_success(&area.forklift("dev", &["lift"]));
    assert_eq!(remote_pallet_head(&server, "feature/x").as_deref(), Some(feature.as_str()));

    // The only recorded head is under `feature/x`, so freeing the docs blob takes that pallet's
    // holds answer.
    let record = area.path("sparse/.forklift/held-heads");
    let header = std::fs::read_to_string(&record).unwrap().lines().next().unwrap().to_string();
    std::fs::write(
        &record,
        forklift_core::util::record_utils::with_digest(
            format!("{}\n{} feature/x\n", header, base).into_bytes(),
        ),
    )
    .unwrap();
    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));
    let pruned = area.forklift("sparse", &["--json", "scope", "prune", "--confirm", "docs"]);
    assert_success(&pruned);
    assert!(
        !stderr(&pruned).contains("holds_unanswered"),
        "the holds check was answered: {}",
        stderr(&pruned)
    );
    assert!(!object_present(&area, "sparse", &docs_blob), "history the remote confirms is freed");

    assert_success(&area.forklift("dev", &["shift", "main"]));
    assert_success(&area.forklift("dev", &["pallet", "delete", "feature/x", "--remote"]));
    assert_eq!(remote_pallet_head(&server, "feature/x"), None, "the delete removed feature/x");
    assert_eq!(
        remote_pallet_head(&server, "main").as_deref(),
        Some(pallet_head(&area, "dev", "main").as_str())
    );
}

#[test]
fn a_slash_named_pallet_crosses_a_proxy_that_decodes_encoded_slashes() {
    a_slash_named_pallet_crosses(SlashProxy::Decoding, "slash-pallet-decoding-proxy");
}

#[test]
fn a_slash_named_pallet_crosses_a_proxy_that_refuses_encoded_slashes() {
    a_slash_named_pallet_crosses(SlashProxy::Refusing, "slash-pallet-refusing-proxy");
}

/// Point the served root's `main` at `head`, as an edit on the server's disk would, or a pallet
/// re-created there after its tombstone was dropped.
fn move_served_main(area: &TestArea, head: &str) {
    std::fs::write(area.path("server-root/.forklift/pallets/main"), format!("{}\n", head)).unwrap();
}

#[test]
fn scope_prune_frees_nothing_on_a_forged_held_head() {
    // An entry is only a candidate: one naming a head the remote never took, here this
    // warehouse's own unlifted head, is answered `not_held` and frees nothing.
    let area = TestArea::new("scope-prune-forged-held-head");
    let _server = sparse_with_docs(&area);

    std::fs::write(area.path("sparse/docs/guide.md"), "guide v2, never lifted\n").unwrap();
    assert_success(&area.forklift("sparse", &["load", "."]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "local docs edit"]));
    let head = pallet_head(&area, "sparse", "main");
    let v2_blob = path_object_hash(&area, "sparse", &head, "docs/guide.md");

    let record = area.path("sparse/.forklift/held-heads");
    let bytes = std::fs::read(&record).unwrap();
    let mut text =
        String::from_utf8(forklift_core::util::record_utils::without_digest_line(&bytes).to_vec())
            .unwrap();
    text.push_str(&format!("{} main\n", head));
    std::fs::write(&record, forklift_core::util::record_utils::with_digest(text.into_bytes()))
        .unwrap();
    assert_eq!(held_heads(&area, "sparse").last(), Some(&format!("{} main", head)));

    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));
    let pruned = area.forklift("sparse", &["--json", "scope", "prune", "--confirm", "docs"]);
    assert_success(&pruned);
    let report: serde_json::Value = serde_json::from_str(&stdout(&pruned)).unwrap();
    assert_eq!(report["data"]["kept_unlifted"], 3, "{}", stdout(&pruned));
    assert!(object_present(&area, "sparse", &v2_blob), "a forged entry frees nothing");
}

#[test]
fn scope_prune_frees_nothing_the_remote_moved_back_past_or_started_over() {
    // A remote ref is not forward-only. The remote served `ahead` and this warehouse recorded it;
    // then the served `main` moves back to `base`, and later to a head of another lineage (a
    // pallet re-created under the name after its tombstone was dropped). Neither reaches `ahead`,
    // so the remote answers `not_held` and the history only `ahead` reaches is kept both times.
    let area = TestArea::new("scope-prune-remote-moved-back");
    let _server = sparse_with_docs(&area);
    let base = pallet_head(&area, "sparse", "main");

    area.write_file("dev/src/api/a.txt", "api v2\n");
    area.write_file("dev/docs/guide.md", "guide v2\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "ahead"]));
    assert_success(&area.forklift("dev", &["lift"]));
    let ahead = pallet_head(&area, "dev", "main");

    assert_success(&area.forklift("dev", &["pallet", "create", "side", &base]));
    area.write_file("dev/src/api/a.txt", "api side\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "side"]));
    assert_success(&area.forklift("dev", &["lift"]));
    let side = pallet_head(&area, "dev", "side");

    assert_success(&area.forklift("sparse", &["lower"]));
    assert_eq!(held_heads(&area, "sparse"), vec![format!("{} main", ahead)]);
    let v2_blob = path_object_hash(&area, "sparse", &ahead, "docs/guide.md");
    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));

    for (moved_to, why) in [(&base, "a head moved back"), (&side, "a re-created pallet")] {
        move_served_main(&area, moved_to);
        // The preview: what it would free, if anything, rides in the refusal's details.
        let pruned = area.forklift("sparse", &["--json", "scope", "prune", "docs"]);
        let json: serde_json::Value = serde_json::from_str(&stdout(&pruned)).unwrap();
        let report = match json["ok"].as_bool().unwrap() {
            true => &json["data"],
            false => {
                assert_eq!(json["error"]["code"], "confirmation_required", "{}: {}", why, json);
                &json["error"]["details"]
            }
        };
        assert!(report["kept_unlifted"].as_u64().unwrap() > 0, "{}: {}", why, json);
    }

    assert_success(&area.forklift("sparse", &["scope", "prune", "--confirm", "docs"]));
    assert!(
        object_present(&area, "sparse", &v2_blob),
        "history the remote no longer holds is kept"
    );
}

#[test]
fn scope_prune_refuses_and_changes_nothing_on_a_held_heads_record_that_does_not_parse() {
    // A record that does not parse is an error, never an empty record: read as empty it would only
    // free less, but it would hide that the record is broken.
    let area = TestArea::new("scope-prune-corrupt-held-heads");
    let _server = sparse_with_docs(&area);
    let base = pallet_head(&area, "sparse", "main");
    let docs_blob = path_object_hash(&area, "sparse", &base, "docs/guide.md");

    std::fs::write(area.path("sparse/.forklift/held-heads"), "not a held-heads record\n").unwrap();
    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));
    let scope_file = area.path("sparse/.forklift/config/fetch-scope");
    let scope_before = std::fs::read(&scope_file).unwrap();

    let refused = area.forklift("sparse", &["scope", "prune", "--confirm", "docs"]);
    assert!(!refused.status.success(), "a corrupt record refuses the prune");
    assert!(
        stderr(&refused).contains("held-heads") && stderr(&refused).contains("removing it is safe"),
        "the refusal names the record and the way out: {}",
        stderr(&refused)
    );
    assert!(object_present(&area, "sparse", &docs_blob), "nothing is freed");
    assert_eq!(std::fs::read(&scope_file).unwrap(), scope_before, "the fetch scope is unchanged");
}

#[test]
fn scope_prune_frees_nothing_beyond_the_current_heads_when_the_remote_cannot_answer_holds() {
    // A remote too old to know the holds endpoint answers 404: the recorded head is not confirmed,
    // so the prune frees only what the remote's current heads reach, as before the record.
    let area = TestArea::new("scope-prune-holds-404");
    let server = Server::start(&area, None);
    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&asked);
    let proxy = InterceptingProxy::start(&server.url, move |path| {
        path.contains("/v1/holds/").then(|| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        })
    });
    assert_success(
        &area
            .forklift(".", &["clone", &proxy.url, "sparse", "--only", "src/api", "--only", "docs"]),
    );
    let base = pallet_head(&area, "sparse", "main");
    let docs_blob = path_object_hash(&area, "sparse", &base, "docs/guide.md");

    area.write_file("dev/src/api/a.txt", "api v2\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "ahead"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));
    let pruned = area.forklift("sparse", &["--json", "scope", "prune", "--confirm", "docs"]);
    assert_success(&pruned);
    assert!(asked.load(std::sync::atomic::Ordering::SeqCst) > 0, "the prune asked the remote");
    let report: serde_json::Value = serde_json::from_str(&stdout(&pruned)).unwrap();
    assert_eq!(report["data"]["freed"], 0, "{}", stdout(&pruned));
    assert!(
        object_present(&area, "sparse", &docs_blob),
        "an unanswered holds check confirms nothing"
    );
    assert!(
        stderr(&pruned).contains("\"warning\":\"holds_unanswered\""),
        "the pallet left unconfirmed is named: {}",
        stderr(&pruned)
    );

    // The way out the warning names: after a lower the remote's current head is here and reaches it.
    assert_success(&area.forklift("sparse", &["lower"]));
    assert_success(&area.forklift("sparse", &["scope", "prune", "--confirm", "docs"]));
    assert!(!object_present(&area, "sparse", &docs_blob), "after a lower the prune frees it");
}

/// Without an answer to which objects it can serve, the remote's history alone never frees
/// anything: the prune, its preview and the eviction refuse and change nothing.
#[test]
fn a_prune_and_an_eviction_refuse_when_the_remote_does_not_say_what_it_can_serve() {
    let area = TestArea::new("free-missing-unanswered");
    let server = Server::start(&area, None);
    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/docs/guide.md", "guide v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let proxy = InterceptingProxy::start(&server.url, move |path| {
        path.contains("/objects/intact").then(|| {
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        })
    });
    assert_success(
        &area
            .forklift(".", &["clone", &proxy.url, "sparse", "--only", "src/api", "--only", "docs"]),
    );
    assert_success(&area.forklift(".", &["clone", &proxy.url, "cache", "--cache"]));
    let base = pallet_head(&area, "sparse", "main");
    let docs_blob = path_object_hash(&area, "sparse", &base, "docs/guide.md");
    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));
    let scope_file = area.path("sparse/.forklift/config/fetch-scope");
    let scope_before = std::fs::read(&scope_file).unwrap();

    let cases: [(&str, &[&str]); 4] = [
        ("sparse", &["scope", "prune", "docs"]),
        ("sparse", &["scope", "prune", "--confirm", "docs"]),
        ("cache", &["store", "evict", "--dry-run"]),
        ("cache", &["store", "evict"]),
    ];
    for (name, args) in cases {
        let refused = area.forklift(name, args);
        assert!(!refused.status.success(), "{:?}: {}", args, stdout(&refused));
        assert!(
            stderr(&refused).contains("404") && stderr(&refused).contains("nothing was changed"),
            "{:?}: {}",
            args,
            stderr(&refused)
        );
    }
    assert!(object_present(&area, "sparse", &docs_blob), "nothing is freed");
    assert_eq!(std::fs::read(&scope_file).unwrap(), scope_before, "the fetch scope is unchanged");
}

/// The entries of warehouse `name`'s held-heads record, as `<head> <pallet>` lines (the header
/// and the digest line skipped); none when the record is absent.
fn held_heads(area: &TestArea, name: &str) -> Vec<String> {
    match std::fs::read_to_string(area.path(&format!("{}/.forklift/held-heads", name))) {
        Ok(text) => text
            .lines()
            .skip(1)
            .filter(|line| !line.starts_with("digest "))
            .map(str::to_string)
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => panic!("the held-heads record could not be read: {}", e),
    }
}

#[test]
fn a_landed_lift_lower_or_franchise_records_its_head_and_a_refused_lift_records_nothing() {
    // FORK-254: lift records the head the remote accepted, replacing the recorded heads it descends
    // from; lower and clone record the head they were served. A lift the remote refuses records nothing, since
    // the record is written only after the compare-and-set.
    let area = TestArea::new("held-heads-record");
    let server = sparse_with_docs(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "clone"]));

    let base = pallet_head(&area, "dev", "main");
    assert_eq!(held_heads(&area, "dev"), vec![format!("{} main", base)]);

    area.write_file("dev/src/api/a.txt", "api v2\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "ahead"]));
    assert_success(&area.forklift("dev", &["lift"]));
    let ahead = pallet_head(&area, "dev", "main");
    assert_ne!(ahead, base);
    assert_eq!(
        held_heads(&area, "dev"),
        vec![format!("{} main", ahead)],
        "the new head replaces its ancestor"
    );

    // The same file as dev's change, so the lift cannot auto-merge past the remote's head.
    area.write_file("sparse/src/api/a.txt", "api local\n");
    assert_success(&area.forklift("sparse", &["load", "."]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "local"]));
    let refused = area.forklift("sparse", &["lift"]);
    assert!(
        !refused.status.success(),
        "the remote diverged, so the lift is refused: {}",
        stdout(&refused)
    );
    assert_eq!(
        held_heads(&area, "sparse"),
        vec![format!("{} main", base)],
        "the clone recorded its head, and a refused lift records nothing"
    );

    assert_success(&area.forklift("clone", &["lower"]));
    assert_eq!(pallet_head(&area, "clone", "main"), ahead);
    assert_eq!(
        held_heads(&area, "clone"),
        vec![format!("{} main", ahead)],
        "lower records the head it adopted"
    );

    // The record only names heads to ask about, so removing it is a way out of one that does not
    // parse; an up-to-date lower writes it again.
    forklift_core::util::file_utils::remove_file(area.path("clone/.forklift/held-heads")).unwrap();
    assert_success(&area.forklift("clone", &["lower"]));
    assert_eq!(
        held_heads(&area, "clone"),
        vec![format!("{} main", ahead)],
        "an up-to-date lower records the head too"
    );
}

#[test]
fn scope_prune_refuses_and_changes_nothing_when_the_remote_is_unreachable() {
    // Without the remote's heads the prune cannot tell what exists only here, so it frees nothing
    // and does not narrow the fetch scope either.
    let area = TestArea::new("scope-prune-no-remote");
    let server = sparse_with_docs(&area);

    let head = pallet_head(&area, "sparse", "main");
    let docs_blob = path_object_hash(&area, "sparse", &head, "docs/guide.md");

    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));
    let scope_file = area.path("sparse/.forklift/config/fetch-scope");
    let scope_before = std::fs::read(&scope_file).unwrap();

    drop(server);

    let refused = area.forklift("sparse", &["scope", "prune", "--confirm", "docs"]);
    assert!(!refused.status.success(), "an unreachable remote refuses the prune");
    assert!(
        stderr(&refused).contains("never frees work that exists only here; nothing was changed"),
        "{}",
        stderr(&refused)
    );
    assert!(object_present(&area, "sparse", &docs_blob), "nothing is freed");
    assert_eq!(
        std::fs::read(&scope_file).unwrap(),
        scope_before,
        "the fetch scope is not narrowed"
    );
}

#[test]
fn scope_prune_refuses_and_changes_nothing_when_the_remote_trust_changed() {
    // A remote whose genesis changed is not the one this warehouse trusts, so its heads say
    // nothing about what is safe to free: the prune refuses as a lower would, freeing nothing.
    let area = TestArea::new("scope-prune-regenesis");
    let _server = regenesis_on_remote(&area, |server| {
        area.write_file("a/docs/guide.md", "guide v1\n");
        area.write_file("a/src/x.txt", "x v1\n");
        assert_success(&area.forklift("a", &["load", "."]));
        assert_success(&area.forklift("a", &["stack", "-m", "paths"]));
        assert_success(&area.forklift("a", &["lift"]));
        assert_success(&area.forklift(
            ".",
            &["clone", &server.url, "sparse", "--token", "root", "--only", "docs", "--only", "src"],
        ));
    });

    let head = pallet_head(&area, "sparse", "main");
    let docs_blob = path_object_hash(&area, "sparse", &head, "docs/guide.md");

    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));

    let refused = area.forklift("sparse", &["scope", "prune", "--confirm", "docs"]);
    assert!(!refused.status.success(), "a changed remote genesis refuses the prune");
    assert!(stderr(&refused).contains("CHANGED"), "{}", stderr(&refused));
    assert!(stderr(&refused).contains("nothing was changed"), "{}", stderr(&refused));
    assert!(object_present(&area, "sparse", &docs_blob), "nothing is freed");
}

#[test]
fn scope_prune_refuses_while_a_bay_still_materializes_the_path() {
    // The multi-bay hazard: one object store is shared across checkouts, so pruning a path a bay
    // still materializes would break that bay. The prune refuses, naming the bay, and the bay's
    // objects are untouched — the bay's scope protects them from the prune.
    let area = TestArea::new("scope-prune-hazard");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let web_tree = path_object_hash(&area, "dev", &head, "src/web");
    let web_blob = path_object_hash(&area, "dev", &head, "src/web/w.txt");

    assert_success(&area.forklift(
        ".",
        &["clone", &server.url, "sparse", "--only", "src/api", "--only", "src/web"],
    ));

    // A bay scopes src/web; the main checkout narrows it away — so only the bay still needs it.
    let webbay = area.path("bay-web");
    assert_success(&area.forklift(
        "sparse",
        &["bay", "add", "webbay", webbay.to_str().unwrap(), "--scope", "src/web"],
    ));
    assert_success(&area.forklift("sparse", &["scope", "narrow", "src/web"]));

    // The prune refuses: the bay still materializes src/web. Exit 13, stable code, names the bay.
    let refused = area.forklift("sparse", &["--json", "scope", "prune", "--confirm", "src/web"]);
    assert_eq!(refused.status.code(), Some(13), "the bay blocks the prune: {}", stderr(&refused));
    let json: serde_json::Value = serde_json::from_str(&stdout(&refused)).unwrap();
    assert_eq!(json["error"]["code"], "scope_prune_blocked", "{}", stdout(&refused));
    assert!(
        json["error"]["message"].as_str().unwrap().contains("webbay"),
        "the refusal names the blocking bay: {}",
        stdout(&refused)
    );

    // The bay's objects — and the fetch scope — are untouched: the refusal protected them.
    assert!(
        object_present(&area, "sparse", &web_tree),
        "the bay's subtree object survives the refused prune"
    );
    assert!(
        object_present(&area, "sparse", &web_blob),
        "the bay's blob survives the refused prune"
    );

    let scope = area.forklift("sparse", &["--json", "scope"]);
    let scope_json: serde_json::Value = serde_json::from_str(&stdout(&scope)).unwrap();
    assert_eq!(
        scope_json["data"]["fetch_scope"],
        serde_json::json!(["src/api", "src/web"]),
        "the refused prune left the fetch scope unchanged: {}",
        stdout(&scope)
    );

    // The named way out, run from the refused state. src/web is the bay's whole scope, so
    // narrowing it there refuses (a checkout keeps at least one path); removing the bay is the
    // step the refusal names for that case, and the prune then goes through.
    let next_step = json["error"]["next_step"].as_str().unwrap();
    assert!(
        next_step.contains("scope narrow") && next_step.contains("remove a bay"),
        "the next step names both ways out: {}",
        next_step
    );
    let last = area.forklift("bay-web", &["scope", "narrow", "src/web"]);
    assert!(
        stderr(&last).contains("must keep at least one in-scope path"),
        "narrowing away the bay's last path refuses: {}",
        stderr(&last)
    );
    assert_success(&area.forklift("sparse", &["bay", "remove", "webbay"]));
    assert_success(&area.forklift("sparse", &["scope", "prune", "--confirm", "src/web"]));
    assert!(
        !object_present(&area, "sparse", &web_blob),
        "the prune freed src/web once the bay was gone"
    );
}

#[test]
fn scope_prune_blocked_by_the_main_trees_whole_scope_says_there_is_no_way_out() {
    // The main tree can be neither removed nor narrowed to nothing, so a path that is all of its
    // scope cannot be pruned. The refusal says so instead of naming steps that would refuse too.
    let area = TestArea::new("scope-prune-main-stuck");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/docs/guide.md", "guide\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(
        &area.forklift(
            ".",
            &["clone", &server.url, "sparse", "--only", "src/api", "--only", "docs"],
        ),
    );
    assert_success(&area.forklift("sparse", &["scope", "narrow", "src/api"]));

    let refused = area.forklift("sparse", &["--json", "scope", "prune", "--confirm", "docs"]);
    assert_eq!(
        refused.status.code(),
        Some(13),
        "the main tree blocks the prune: {}",
        stderr(&refused)
    );
    let json: serde_json::Value = serde_json::from_str(&stdout(&refused)).unwrap();
    let next_step = json["error"]["next_step"].as_str().unwrap();
    assert!(
        next_step.contains("the main tree") && next_step.contains("cannot be pruned"),
        "the refusal says the main tree's last path has no way out: {}",
        next_step
    );

    // The named limit holds: narrowing the main tree's last path refuses.
    let last = area.forklift("sparse", &["scope", "narrow", "docs"]);
    assert!(stderr(&last).contains("must keep at least one in-scope path"), "{}", stderr(&last));
}

#[test]
fn scope_prune_refuses_on_a_full_warehouse() {
    // A full (non-sparse) warehouse holds the whole tree by design; there is nothing to prune.
    let area = TestArea::new("scope-prune-full");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "full"]));
    let head = pallet_head(&area, "full", "main");
    let web_tree = path_object_hash(&area, "full", &head, "src/web");

    let refused = area.forklift("full", &["--json", "scope", "prune", "--confirm", "src/web"]);
    assert!(
        !refused.status.success(),
        "a full warehouse has nothing to prune: {}",
        stdout(&refused)
    );
    let json: serde_json::Value = serde_json::from_str(&stdout(&refused)).unwrap();
    assert!(
        json["error"]["message"].as_str().unwrap().contains("full tree"),
        "the refusal explains the warehouse is full: {}",
        stdout(&refused)
    );

    assert!(object_present(&area, "full", &web_tree), "nothing is freed on a full warehouse");
}

#[test]
fn scope_prune_previews_without_confirm_and_frees_nothing() {
    // Without --confirm a prune that would free content states what it would free and changes
    // nothing — no object deleted, no fetch scope narrowed — refusing with confirmation_required.
    // The rerun its next step names frees it, run from the subdirectory the preview was run in:
    // it names the path as given, which the root-relative "src/web" would not be from there.
    let area = TestArea::new("scope-prune-preview");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let web_tree = path_object_hash(&area, "dev", &head, "src/web");
    let web_blob = path_object_hash(&area, "dev", &head, "src/web/w.txt");

    assert_success(&area.forklift(
        ".",
        &["clone", &server.url, "sparse", "--only", "src/api", "--only", "src/web"],
    ));
    assert_success(&area.forklift("sparse", &["scope", "narrow", "src/web"]));

    let preview = area.forklift("sparse/src", &["--json", "scope", "prune", "web"]);
    assert_eq!(preview.status.code(), Some(39), "{}", stdout(&preview));
    let json: serde_json::Value = serde_json::from_str(&stdout(&preview)).unwrap();
    assert_eq!(json["error"]["code"], "confirmation_required", "{}", json);
    let details = &json["error"]["details"];
    assert_eq!(
        details["would_free"],
        serde_json::json!(2),
        "the preview counts the freeable objects: {}",
        json
    );
    assert_eq!(details["freed"], serde_json::json!(0), "the preview frees nothing: {}", json);
    assert_eq!(details["pruned"], serde_json::json!(["src/web"]), "{}", json);
    assert!(details.get("dry_run").is_none(), "{}", json);
    let next_step = json["error"]["next_step"].as_str().unwrap().to_string();

    let human = area.forklift("sparse", &["scope", "prune", "src/web"]);
    assert_eq!(human.status.code(), Some(39));
    assert!(stdout(&human).contains("would free 2 loose object(s)"), "{}", stdout(&human));

    // Nothing changed: the objects are present and the fetch scope is unchanged.
    assert!(object_present(&area, "sparse", &web_tree), "a preview frees no object");
    assert!(object_present(&area, "sparse", &web_blob), "a preview frees no object");
    let scope = area.forklift("sparse", &["--json", "scope"]);
    let scope_json: serde_json::Value = serde_json::from_str(&stdout(&scope)).unwrap();
    assert_eq!(
        scope_json["data"]["fetch_scope"],
        serde_json::json!(["src/api", "src/web"]),
        "a preview leaves the fetch scope unchanged: {}",
        stdout(&scope)
    );

    // The command the next step names, run as written, frees them.
    let quoted = next_step.split('"').nth(1).expect("the next step quotes a command");
    let named: Vec<&str> = quoted.split(' ').skip(1).collect();
    assert_eq!(named, ["scope", "prune", "--confirm", "web"], "{}", next_step);
    let freed = area.forklift("sparse/src", &named);
    assert_success(&freed);
    assert!(!object_present(&area, "sparse", &web_blob), "the confirmed prune frees the object");
}

#[test]
fn scope_prune_is_refused_while_another_process_writes_the_store() {
    // FORK-150: scope prune computes what to keep from the fetch scope and every bay's work, then
    // frees the rest. A writer in another bay — a load that dedups against a planned object, an
    // scope fetch widening the fetch scope — must not run between the two, so scope prune takes the
    // store exclusively before it reads anything, preview included, and is refused while any
    // writer holds it. The test process stands in for that writer with a shared hold.
    //
    // Revert: the handler skips the exclusive acquire → the prune runs, frees the objects and
    // narrows the fetch scope → red.
    let area = TestArea::new("scope-prune-store-access");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let web_tree = path_object_hash(&area, "dev", &head, "src/web");
    let web_blob = path_object_hash(&area, "dev", &head, "src/web/w.txt");

    assert_success(&area.forklift(
        ".",
        &["clone", &server.url, "sparse", "--only", "src/api", "--only", "src/web"],
    ));
    assert_success(&area.forklift("sparse", &["scope", "narrow", "src/web"]));

    let writer = hold_store_access(&area.path("sparse"), false);

    for args in [
        &["--json", "scope", "prune", "src/web"][..],
        &["--json", "scope", "prune", "--confirm", "src/web"][..],
    ] {
        let refused = area.forklift("sparse", args);
        assert!(
            !refused.status.success(),
            "{:?} must be refused while another process writes the store",
            args
        );
        let said = format!("{}{}", stdout(&refused), stderr(&refused));
        assert!(
            said.contains("using the object store"),
            "the refusal should say the store is in use: {}",
            said
        );
    }

    assert!(object_present(&area, "sparse", &web_tree), "a refused prune frees no object");
    assert!(object_present(&area, "sparse", &web_blob), "a refused prune frees no object");
    let scope = area.forklift("sparse", &["--json", "scope"]);
    let scope_json: serde_json::Value = serde_json::from_str(&stdout(&scope)).unwrap();
    assert_eq!(
        scope_json["data"]["fetch_scope"],
        serde_json::json!(["src/api", "src/web"]),
        "a refused prune leaves the fetch scope unchanged: {}",
        stdout(&scope)
    );

    // Once the writer is done, the same prune runs and frees them.
    drop(writer);
    assert_success(&area.forklift("sparse", &["scope", "prune", "--confirm", "src/web"]));
    assert!(
        !object_present(&area, "sparse", &web_blob),
        "with no writer, the prune frees the object"
    );
}

#[test]
fn scope_prune_resumes_after_an_interrupted_free_and_completes() {
    // Simulate a crash mid-prune: the fetch scope was already narrowed (the durable half of a
    // prune) but freeing the objects (the destructive half) was interrupted before it finished.
    // A bare re-run of the SAME path must not refuse "not a fetched path" — it must detect the
    // already-pruned case, re-derive the closure against the now-narrowed scope, and finish
    // freeing whatever the interrupted run left behind. The store stays healthy throughout.
    let area = TestArea::new("scope-prune-resume");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));

    // Trust, so the audit at the end verifies something real, not just "nothing to check."
    assert_success(&area.forklift("dev", &["office", "enroll"]));
    area.write_file("dev/src/api/a.txt", "api v2 signed\n");
    assert_success(&area.forklift("dev", &["load", "src/api/a.txt"]));
    assert_success(&area.forklift("dev", &["stack", "-m", "signed"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let web_tree = path_object_hash(&area, "dev", &head, "src/web");
    let web_blob = path_object_hash(&area, "dev", &head, "src/web/w.txt");

    assert_success(&area.forklift(
        ".",
        &["clone", &server.url, "sparse", "--only", "src/api", "--only", "src/web"],
    ));
    assert_success(&area.forklift("sparse", &["scope", "narrow", "src/web"]));

    // Simulate an interrupted prune by hand: narrow the shared fetch scope directly (step one of
    // a real prune, already durable) and delete only the blob — the child, freed before its
    // parent tree in a real run's order — leaving the parent tree behind (step two, interrupted).
    {
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("sparse"));
        let narrowed = forklift_core::util::scope_utils::PathScope::from_prefixes(["src/api"]);
        forklift_core::util::scope_utils::set_fetch_scope(&narrowed).unwrap();
    }
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "sparse", &web_blob))
        .unwrap();
    assert!(
        object_present(&area, "sparse", &web_tree),
        "the simulated interruption leaves the parent tree behind"
    );

    // A bare re-run of "src/web" — no longer a fetch-scope prefix — resumes instead of refusing.
    let resumed = area.forklift("sparse", &["--json", "scope", "prune", "--confirm", "src/web"]);
    assert_success(&resumed);
    let json: serde_json::Value = serde_json::from_str(&stdout(&resumed)).unwrap();
    assert!(json["ok"].as_bool().unwrap(), "a resumed prune must not error: {}", stdout(&resumed));
    assert_eq!(
        json["data"]["freed"],
        serde_json::json!(1),
        "the resumed prune frees exactly what the interruption left: {}",
        stdout(&resumed)
    );

    // The rest of the plan is now gone, and the store is still healthy.
    assert!(
        !object_present(&area, "sparse", &web_tree),
        "the resumed prune frees the rest of the plan"
    );
    assert_success(&area.forklift("sparse", &["audit"]));
    let stocktake = area.forklift("sparse", &["stocktake"]);
    assert_success(&stocktake);
    assert!(stdout(&stocktake).contains("matches the inventory"), "{}", stdout(&stocktake));

    // Running it again, now that nothing is left, is a clean no-op, not an error, and needs no
    // --confirm, since it has nothing to free.
    let again = area.forklift("sparse", &["--json", "scope", "prune", "src/web"]);
    assert_success(&again);
    let again_json: serde_json::Value = serde_json::from_str(&stdout(&again)).unwrap();
    assert_eq!(
        again_json["data"]["freed"],
        serde_json::json!(0),
        "a second resume finds nothing left to free: {}",
        stdout(&again)
    );
}

#[test]
fn scope_prune_reports_zero_freed_as_retained_not_already_pruned() {
    // A FRESH prune can free zero loose objects for a reason that has nothing to do with an
    // earlier, interrupted run: the pruned path's entire content is byte-identical to (and thus
    // content-addressed to the same hash as) content a still-fetched path keeps. Saying "already
    // pruned" here would be a lie — nothing was ever pruned before this call — so the report must
    // say the content is retained by other scopes instead.
    let area = TestArea::new("scope-prune-shared");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    // src/web has the exact same entry name and content as src/api, so their tree objects are
    // content-addressed to the SAME hash too — not just the blob. That makes the pruned
    // subtree's whole closure (tree and blob alike) shared with the retained src/api, so a fresh
    // prune of src/web frees nothing at all.
    area.write_file("dev/src/api/same.txt", "identical bytes\n");
    area.write_file("dev/src/web/same.txt", "identical bytes\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let web_tree = path_object_hash(&area, "dev", &head, "src/web");
    let api_tree = path_object_hash(&area, "dev", &head, "src/api");
    let web_blob = path_object_hash(&area, "dev", &head, "src/web/same.txt");
    assert_eq!(web_tree, api_tree, "the fixture's subtrees must collide by content-addressing");

    assert_success(&area.forklift(
        ".",
        &["clone", &server.url, "sparse", "--only", "src/api", "--only", "src/web"],
    ));
    assert_success(&area.forklift("sparse", &["scope", "narrow", "src/web"]));

    // A fresh prune (src/web was a live fetch-scope prefix until this call) that frees nothing:
    // both the tree and the blob under src/web are retained via src/api.
    let pruned = area.forklift("sparse", &["scope", "prune", "--confirm", "src/web"]);
    assert_success(&pruned);
    let report = stdout(&pruned);
    assert!(
        report.contains("retained by other scopes"),
        "a fresh zero-freed prune must explain the content is retained, not call it already pruned: {}",
        report
    );
    assert!(
        !report.contains("already pruned"),
        "a fresh prune must never claim to be a resume: {}",
        report
    );

    // The shared content really did survive, proving the message is not just optimistic wording.
    assert!(
        object_present(&area, "sparse", &web_tree),
        "the tree shared with src/api must survive the prune of src/web"
    );
    assert!(
        object_present(&area, "sparse", &web_blob),
        "the blob shared with src/api must survive the prune of src/web"
    );
}

#[test]
fn scope_prune_retains_a_user_blob_that_collides_with_an_office_blob() {
    // The mechanism the multi-bay/meta-carve-out retention depends on, pinned directly: prune's
    // retained set is a hash SET spanning meta (full closure) and in-scope user content, so a
    // pruned user blob that happens to share its hash with an office record (identical bytes,
    // content-addressing) must survive — and the office chain, which needs that exact content,
    // must still verify afterward. Content-addressing makes the collision easy to force
    // deliberately: copy the office's own known content into a path this test then prunes.
    let area = TestArea::new("scope-prune-office-collision");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));

    // Establish trust, which writes at least one tracked-key record under the office pallet.
    assert_success(&area.forklift("dev", &["office", "enroll"]));

    let office_head = area.read_file("dev/.forklift/meta/office").trim().to_string();
    let keys_tree = path_object_hash(&area, "dev", &office_head, ".forklift/tracked/keys");

    // Find one key record's blob hash and content via peek (never guessing the on-disk layout).
    let listing = area.forklift("dev", &["--json", "store", "peek", &keys_tree]);
    assert_success(&listing);
    let listing_json: serde_json::Value = serde_json::from_str(&stdout(&listing)).unwrap();
    let key_blob_hash = listing_json["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["item_type"].as_str().unwrap().trim() != "tree")
        .expect("the office keys tree has at least one record")["hash"]
        .as_str()
        .unwrap()
        .to_string();

    let blob_peek = area.forklift("dev", &["--json", "store", "peek", &key_blob_hash]);
    assert_success(&blob_peek);
    let blob_json: serde_json::Value = serde_json::from_str(&stdout(&blob_peek)).unwrap();
    let key_blob_content = blob_json["data"]["content"].as_str().unwrap().to_string();

    // Write the office record's EXACT content at a user-pallet path, so the stored blob hash
    // collides with the office's — proving retention is keyed by hash, not by pallet or path.
    area.write_file("dev/src/web/w.txt", &key_blob_content);
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(
        &area.forklift("dev", &["stack", "-m", "web collides with an office key record"]),
    );
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let web_blob = path_object_hash(&area, "dev", &head, "src/web/w.txt");
    assert_eq!(web_blob, key_blob_hash, "the forced collision landed on the same hash");

    assert_success(&area.forklift(
        ".",
        &["clone", &server.url, "sparse", "--only", "src/api", "--only", "src/web"],
    ));
    assert_success(&area.forklift("sparse", &["scope", "narrow", "src/web"]));

    let pruned = area.forklift("sparse", &["scope", "prune", "--confirm", "src/web"]);
    assert_success(&pruned);

    // The colliding object SURVIVES the prune: the office's full-closure retention protects it,
    // even though the only *user-pallet* path that named it was just pruned.
    assert!(
        object_present(&area, "sparse", &web_blob),
        "a user blob colliding with an office record must survive a prune of its user path"
    );

    // The office chain still verifies — proving the survival is real, not a coincidence: had the
    // object actually been freed, the office audit (which needs this exact blob's content) would
    // fail, not merely read as "missing" in some unrelated sense.
    let audit = area.forklift("sparse", &["audit"]);
    assert_success(&audit);
    assert!(stdout(&audit).contains("Office chain verified"), "{}", stdout(&audit));
}

// ---------------------------------------------------------------------------------------------
// §3.2 — heal-driven refetch: `forklift heal` fetches from a configured remote itself, inside
// the locked verb, to close the "forklift lower" wedge (a vanished-still-referenced object's
// only named remedy was blocked by the very chokepoint the refusal fired from). See
// `recovery_utils`'s module doc comment (the "Heal-driven refetch" section) for the design; the
// two-pass mechanism (`attempt_heal_driven_refetch`) is documented on that function directly,
// including the empirical finding that a bare `fetch_history_scoped` reuse does not actually
// recover the wedge's own motivating shape.
// ---------------------------------------------------------------------------------------------

/// The path of the taint directory in a warehouse under the area — the remote-harness
/// counterpart of `cli.rs`'s `taint_dir_path` (that file drives a `TestWarehouse`, this one a
/// `TestArea` directory; the on-disk layout `taint_dir_path_under` resolves is identical either
/// way).
fn taint_dir_path(area: &TestArea, dir: &str) -> PathBuf {
    forklift_core::util::taint_utils::taint_dir_path_under(&area.path(dir))
}

/// Hand-plant a complete (non-torn) taint file recording `paths` — a crash-before-heal
/// simulation, mirroring `cli.rs`'s helper of the same name.
fn plant_taint(area: &TestArea, dir: &str, paths: &[&str]) {
    let dir_path = taint_dir_path(area, dir);
    std::fs::create_dir_all(&dir_path).unwrap();
    std::fs::write(
        dir_path.join("taint-1-0"),
        forklift_core::util::taint_utils::taint_file_bytes(paths),
    )
    .unwrap();
}

/// Every regular taint file's recorded lines, unioned (dropping the header and the digest line)
/// — used to inspect exactly what a recovery attempt left standing. The paths these
/// tests plant are plain object paths, which escaping leaves as they are.
fn recorded_taint_paths(area: &TestArea, dir: &str) -> Vec<String> {
    let dir_path = taint_dir_path(area, dir);
    if !dir_path.exists() {
        return Vec::new();
    }

    let mut paths = Vec::new();
    for entry in std::fs::read_dir(&dir_path).unwrap() {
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

/// The root-relative loose-object path (`objects/<2 hex>/<rest>`) a hash lives at.
fn loose_object_relative_path(hash: &str) -> String {
    format!("objects/{}/{}", &hash[..2], &hash[2..])
}

#[test]
fn heal_driven_refetch_recovers_a_dangling_object_the_remote_has() {
    // The wedge itself (memo §1.1): before this slice, this exact scenario refused naming
    // "forklift lower" as the remedy — but `lower` hits the same taint and refuses before it
    // ever reaches its own fetch. `heal` must now drive the fetch itself and clear.
    //
    // This fixture is deliberately the "already fully published, nothing has changed since"
    // shape: the blob vanishes from the *current* pallet's own, already-lifted head. A first
    // draft of this feature that only reused `fetch_history_scoped` was found — by reproducing
    // exactly this scenario by hand — to NOT recover this shape at all: that walk never
    // re-descends into a parcel's tree once the parcel is judged already complete (reachable
    // from a local ref), which the current pallet's own unchanged head always is. See
    // `attempt_heal_driven_refetch`'s doc comment for the fix (a second, targeted pass).
    //
    // Mutation: remove the heal-driven refetch (make `resolve_the_rest` skip
    // `attempt_heal_driven_refetch`, always treating the remote as unconfigured) → `heal`
    // refuses on the recoverable object (exit 21) → red.
    let area = TestArea::new("heal-refetch-wedge");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/a.txt", "hello, this is durable content\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base parcel"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let blob = path_object_hash(&area, "dev", &head, "a.txt");
    let relative = loose_object_relative_path(&blob);

    forklift_core::util::file_utils::remove_file(object_store_path(&area, "dev", &blob)).unwrap();
    plant_taint(&area, "dev", &[&relative]);

    let status = area.forklift("dev", &["--json", "heal"]);
    assert_success(&status);
    let value: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert_eq!(value["data"]["was_tainted"], true);
    assert!(
        value["data"]["resolved"].as_array().unwrap().iter().any(|entry| entry == &blob),
        "the recovered hash must be reported resolved: {}",
        value
    );

    assert!(recorded_taint_paths(&area, "dev").is_empty(), "the taint must be fully cleared");
    assert!(object_present(&area, "dev", &blob), "the blob must actually be back on disk");

    // The warehouse is fully usable again, including the write path the taint exists to protect.
    assert_success(&area.forklift("dev", &["stocktake"]));
}

#[test]
fn heal_driven_refetch_clears_only_the_hash_the_remote_actually_has() {
    // §3.2 D3: a remainder over two hashes, the remote genuinely has only one — `heal` must
    // clear exactly the recoverable one and leave the other exactly as dangling, never
    // optimistically clearing the whole taint just because *a* fetch succeeded.
    //
    // Mutation: clear the whole remainder once any fetch attempt returns without a hard error,
    // instead of re-verifying each hash independently via `raw_object_present` → the still-
    // missing hash is silently dropped from the taint → red.
    let area = TestArea::new("heal-refetch-partial");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/a.txt", "recoverable content\n");
    area.write_file("dev/b.txt", "unrecoverable content\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "two files"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let blob_a = path_object_hash(&area, "dev", &head, "a.txt");
    let blob_b = path_object_hash(&area, "dev", &head, "b.txt");

    // The remote's own copy of b is gone too — genuinely unrecoverable, unlike a.
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "server-root", &blob_b))
        .unwrap();

    forklift_core::util::file_utils::remove_file(object_store_path(&area, "dev", &blob_a)).unwrap();
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "dev", &blob_b)).unwrap();

    let relative_a = loose_object_relative_path(&blob_a);
    let relative_b = loose_object_relative_path(&blob_b);
    plant_taint(&area, "dev", &[&relative_a, &relative_b]);

    let status = area.forklift("dev", &["--json", "heal"]);
    assert_eq!(status.status.code(), Some(21));
    let value: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert_eq!(value["error"]["code"], "durability_taint");
    assert!(
        value["error"]["message"].as_str().unwrap().contains(&blob_b),
        "the still-dangling hash must be named: {}",
        value
    );

    // Exactly b's path remains recorded; a's is gone — no more, no less.
    assert_eq!(
        recorded_taint_paths(&area, "dev"),
        vec![relative_b.clone()],
        "the remainder must be exactly the one unrecovered hash"
    );

    assert!(object_present(&area, "dev", &blob_a), "the recoverable object must actually be back");
    assert!(
        !object_present(&area, "dev", &blob_b),
        "the genuinely-unrecoverable object stays gone"
    );
}

// Heal's own refetch stores go through the ordinary write path, which self-trips
// `taint_recheck`'s standing-taint re-check, because the taint being healed stands for the
// entire run. With exactly one missing object the first (and only) store's `Err` is masked
// by `resolve_the_rest`'s unconditional `raw_object_present` recheck (D3), so
// `heal_driven_refetch_clears_only_the_hash_the_remote_actually_has` above never exercises the
// N≥2 path. This test does — it pins `SelfTripExemptionGuard` (a process-global RAII counter
// consulted only in `taint_recheck`), armed for the whole heal run and again, nested, for the whole
// of `attempt_heal_driven_refetch`.
#[test]
fn heal_driven_refetch_recovers_every_object_when_more_than_one_is_missing() {
    // The batch path's bundle import stores its records one at a time, each with its own
    // `?` — the first object's store self-trips `taint_recheck` against the still-standing taint
    // and the `Err` aborts the whole call before the second object is even attempted.
    // `resolve_the_rest`'s recovery verdict is decided by a post-fetch `raw_object_present`
    // recheck regardless of the fetch call's own `Ok`/`Err`, so whichever object *did* land is
    // still correctly reported recovered — the bug is invisible with only one missing object,
    // which is exactly the shape of the test above. With two, only one lands.
    //
    // Mutation: revert `SelfTripExemptionGuard` (or arm it nowhere that spans both
    // `attempt_heal_driven_refetch` passes and every store inside them) → one of the two objects
    // self-trips its own re-check and is reported still dangling → red.
    let area = TestArea::new("heal-refetch-multi");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/a.txt", "first recoverable content\n");
    area.write_file("dev/b.txt", "second recoverable content\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "two files"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let blob_a = path_object_hash(&area, "dev", &head, "a.txt");
    let blob_b = path_object_hash(&area, "dev", &head, "b.txt");

    // Both blobs are genuinely gone locally — the remote (which received both via `lift`) is
    // the only thing that can restore them.
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "dev", &blob_a)).unwrap();
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "dev", &blob_b)).unwrap();

    let relative_a = loose_object_relative_path(&blob_a);
    let relative_b = loose_object_relative_path(&blob_b);
    // Planted on disk via the durable-taint helper, not through the in-process gate —
    // `gate_check` is deliberately left unexempted by the fix, so this test must not accidentally
    // depend on gate behavior to reproduce the bug.
    plant_taint(&area, "dev", &[&relative_a, &relative_b]);

    let status = area.forklift("dev", &["--json", "heal"]);
    assert_success(&status);
    let value: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    let resolved = value["data"]["resolved"].as_array().unwrap();
    assert!(
        resolved.iter().any(|entry| entry == &blob_a),
        "the first recoverable hash must be reported resolved: {}",
        value
    );
    assert!(
        resolved.iter().any(|entry| entry == &blob_b),
        "the second recoverable hash must be reported resolved too, not just the first: {}",
        value
    );

    assert!(recorded_taint_paths(&area, "dev").is_empty(), "the taint must be fully cleared");
    assert!(
        object_present(&area, "dev", &blob_a),
        "the first object must actually be back on disk"
    );
    assert!(
        object_present(&area, "dev", &blob_b),
        "the second object must actually be back on disk"
    );

    // The warehouse is fully usable again, including the write path the taint exists to protect.
    assert_success(&area.forklift("dev", &["stocktake"]));
}

// The self-trip bug's *other* direction (see the module-level §3.2 doc comment on
// `attempt_heal_driven_refetch`): pass 1 (`fetch_history`/`fetch_history_scoped`, run to bring
// each pallet's real history locally up to date before the closure walk runs) stores every
// history object it fetches through the identical taint-recheck-gated path pass 2 does. This
// direction is strictly worse than the multi-object test above — that one over-refuses (loud,
// exit 21 on a recoverable object); this one silently drops a durable-taint guarantee: an
// ancestor commit pass 1 fails to restore makes the closure walk's presence-tolerant descent
// (I3 — a missing parent parcel is skipped, not treated as an error) skip straight past it, so a
// leaf referenced *only* through that ancestor's tree is misclassified unreferenced and cleared
// even though it is still genuinely dangling.
#[test]
fn heal_pass_one_restoring_a_missing_ancestor_keeps_the_closure_walk_from_falsely_clearing_a_still_referenced_leaf()
 {
    // Deterministic fixture, one pallet ("main"), two lifts:
    //   H1 (parent: none)  — tree has a.txt -> the leaf hash under test.
    //   H2 (parent: H1)    — a.txt is gone from the tree; c.txt (unrelated) takes its place.
    // The leaf is referenced *only* through H1's tree, never H2's — so the closure walk can only
    // find it by walking H2's ancestry back into H1.
    //
    // Both H1 and H2 (the parcel/commit objects themselves, not their trees or blobs) are then
    // deleted locally. Deleting only H1 is not enough to exercise pass 1 at all:
    // `fetch_history`'s own "already known complete" bound (`is_known_complete`) checks the
    // *current* pallet head (H2) first, and since H2 is dev's own exact local ref, a present H2
    // is judged complete on the spot — its own parcel is never even loaded to discover H1 as a
    // parent, so the walk never reaches H1 to notice it is missing. Deleting H2 too makes the
    // walk's very first frontier node fail its presence check, forcing it to actually fetch H2,
    // load its parcel, and cascade into checking (and, once the fix's guard is armed, restoring)
    // H1 — the same call shape `fetch_missing_objects` and the batch import use elsewhere,
    // just reached through history discovery instead of a direct hash target. Neither H1 nor H2
    // was ever locally re-fetched before this `heal` run — this is genuinely pass 1's own
    // restoration, not something already sitting on disk.
    //
    // The leaf itself is deleted from *both* sides — locally and from the server's own object
    // store (`object_store_path(&area, "server-root", ...)`, the same direct-server-deletion
    // idiom `heal_driven_refetch_clears_only_the_hash_the_remote_actually_has` above uses) — so
    // it is genuinely, permanently unrecoverable regardless of pass 1 or pass 2. That isolates
    // exactly the thing this test pins: not whether the leaf's *bytes* come back (they never can
    // here), but whether the closure walk correctly reports it still referenced (dangling) rather
    // than wrongly clearing it because an ancestor it needed to walk through never made it back.
    //
    // Mutation: revert the `SelfTripExemptionGuard` early-return in `taint_recheck` → H2's own
    // store self-trips against the leaf's still-standing taint; `fetch_history`'s wave-fetch `?`
    // aborts before `load_parcel(H2)` is ever called, so H1 is never even attempted → the closure
    // walk hits H2 (present, restored despite the `Err` — the bytes land before the recheck
    // refuses), descends into H1 (absent, I3-tolerated: skipped, not erred), never finds the
    // leaf's reference → the leaf is wrongly reported resolved and the taint clears → red.
    let area = TestArea::new("heal-pass1-ancestry");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/a.txt", "the leaf: referenced only by the older ancestor's tree\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base with the leaf"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let h1 = pallet_head(&area, "dev", "main");
    let leaf = path_object_hash(&area, "dev", &h1, "a.txt");

    forklift_core::util::file_utils::remove_file(area.path("dev/a.txt")).unwrap();
    area.write_file("dev/c.txt", "unrelated newer content\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "drop the leaf, add something else"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let h2 = pallet_head(&area, "dev", "main");
    assert_ne!(h1, h2, "the second lift must have actually moved the head");

    // The ancestry object under test — present on the remote (dev pushed it via the first lift),
    // genuinely absent locally going into the run.
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "dev", &h1)).unwrap();
    // The current head must go missing too — see the doc comment above on why, or pass 1 never
    // even looks at H1.
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "dev", &h2)).unwrap();

    // The leaf: unrecoverable from either side, on purpose (see the doc comment above).
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "dev", &leaf)).unwrap();
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "server-root", &leaf))
        .unwrap();

    let relative_leaf = loose_object_relative_path(&leaf);
    // Planted on disk via the durable-taint helper, not through the in-process gate — same
    // discipline as the other tests in this file.
    plant_taint(&area, "dev", &[&relative_leaf]);

    let status = area.forklift("dev", &["--json", "heal"]);
    assert_eq!(
        status.status.code(),
        Some(21),
        "the leaf is genuinely unrecoverable and still referenced through H1's restored \
        ancestry — heal must report it dangling, never clear it: {}",
        stdout(&status)
    );
    let value: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert_eq!(value["error"]["code"], "durability_taint");
    assert!(
        value["error"]["message"].as_str().unwrap().contains(&leaf),
        "the still-dangling leaf must be named: {}",
        value
    );

    // Not falsely cleared: the leaf's own taint is still standing, exactly as recorded.
    assert_eq!(
        recorded_taint_paths(&area, "dev"),
        vec![relative_leaf],
        "the leaf's taint must still stand — a false clear would leave this empty"
    );

    // The ancestor pass 1 needed to restore for the closure walk to see the leaf's reference at
    // all: confirm it actually landed, proving this is pass 1's own doing, not luck.
    assert!(object_present(&area, "dev", &h1), "pass 1 must have restored the missing ancestor");
    assert!(object_present(&area, "dev", &h2), "pass 1 must have restored the current head too");
}

/// Destroy pallet `pallet`'s ref in `dev`: removed, or cut to its first 20 bytes.
fn destroy_ref(area: &TestArea, pallet: &str, truncate: bool) {
    let path = area.path(&format!("dev/.forklift/pallets/{}", pallet));
    match truncate {
        true => {
            let bytes = std::fs::read(&path).unwrap();
            std::fs::write(&path, &bytes[..20]).unwrap();
        }
        false => forklift_core::util::file_utils::remove_file(&path).unwrap(),
    }
}

/// Lose object `hash` from `dev`'s store and record it in the taint, as a crash leaves it.
fn lose_object(area: &TestArea, hash: &str) {
    forklift_core::util::file_utils::remove_file(object_store_path(area, "dev", hash)).unwrap();
    plant_taint(area, "dev", &[&loose_object_relative_path(hash)]);
}

#[test]
fn a_lost_ref_waits_for_the_refetch_that_completes_a_bay_ahead() {
    // A bay stands ahead of the working tree on the same pallet, at a head whose blob is lost but
    // the remote holds. The first pass may not rebuild below the bay; once the taint recovery
    // refetches the blob, the second pass rebuilds at the bay's head.
    // Mutation: drop the second pass from heal → heal refuses the ref → red. Mutation: let a
    // verified candidate qualify without descending from every floor → the first pass rebuilds at
    // the working tree's base → red.
    let area = TestArea::new("ref-heal-bay-ahead");
    let server = Server::start(&area, None);
    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/a.txt", "base\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    assert_success(
        &area.forklift("dev", &["bay", "add", "feature", area.path("bay").to_str().unwrap()]),
    );
    assert_success(&area.forklift("bay", &["shift", "main"]));
    area.write_file("bay/y.txt", "ahead\n");
    assert_success(&area.forklift("bay", &["load", "."]));
    assert_success(&area.forklift("bay", &["stack", "-m", "ahead"]));
    assert_success(&area.forklift("bay", &["lift"]));
    let ahead = pallet_head(&area, "dev", "main");

    lose_object(&area, &path_object_hash(&area, "dev", &ahead, "y.txt"));
    destroy_ref(&area, "main", false);

    let healed = area.forklift("dev", &["--json", "heal"]);
    assert_success(&healed);
    assert_eq!(pallet_head(&area, "dev", "main"), ahead, "{}", stdout(&healed));
    assert!(
        recorded_taint_paths(&area, "dev").is_empty(),
        "the taint must be cleared: {}",
        stdout(&healed)
    );
}

/// `dev` with pallet `side` one lifted parcel ahead of `main`, which the working tree stands on.
fn side_ahead(area: &TestArea, server: &Server) -> String {
    prepare_warehouse(area, "dev", &server.url);
    area.write_file("dev/a.txt", "base\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));
    assert_success(&area.forklift("dev", &["pallet", "create", "side"]));
    area.write_file("dev/s.txt", "side\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "side"]));
    assert_success(&area.forklift("dev", &["lift"]));
    assert_success(&area.forklift("dev", &["shift", "main"]));
    pallet_head(area, "dev", "side")
}

#[test]
fn a_truncated_ref_is_salvaged_once_the_refetch_completes_its_head() {
    // Nothing stands on `side`; its truncated bytes and the journal name its head, whose blob is
    // lost but the remote holds. The rebuild lands at that head once it is refetched, never at the
    // working tree's base.
    // Mutation: make `salvage` return Nothing and drop journal candidates → heal refuses → red.
    let area = TestArea::new("ref-heal-salvage-refetch");
    let server = Server::start(&area, None);
    let side = side_ahead(&area, &server);
    let base = pallet_head(&area, "dev", "main");

    lose_object(&area, &path_object_hash(&area, "dev", &side, "s.txt"));
    destroy_ref(&area, "side", true);

    let healed = area.forklift("dev", &["--json", "heal"]);
    assert_success(&healed);
    assert_eq!(pallet_head(&area, "dev", "side"), side, "{}", stdout(&healed));
    assert_ne!(side, base);
    assert!(
        recorded_taint_paths(&area, "dev").is_empty(),
        "the taint must be cleared: {}",
        stdout(&healed)
    );
}

#[test]
fn a_truncated_ref_whose_own_parcel_was_lost_waits_for_its_refetch() {
    // The head parcel itself is lost and no journal entry is left: only the taint and the
    // truncated bytes name it, while a bay stands on `side` one parcel behind. The first pass may
    // not rebuild at the bay's base; the taint recovery refetches the parcel under a walk the
    // unreadable ref degrades, and the rebuild lands at the salvage.
    // Mutation: drop the taint's hashes from `salvage`'s matches → the first pass rebuilds at the
    // bay's base → red.
    let area = TestArea::new("ref-heal-parcel-refetch");
    let server = Server::start(&area, None);
    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/a.txt", "base\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));
    assert_success(
        &area.forklift("dev", &["bay", "add", "side", area.path("bay").to_str().unwrap()]),
    );
    assert_success(&area.forklift("dev", &["shift", "side"]));
    let behind = pallet_head(&area, "dev", "side");
    area.write_file("dev/s.txt", "side\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "side"]));
    assert_success(&area.forklift("dev", &["lift"]));
    assert_success(&area.forklift("dev", &["shift", "main"]));
    let side = pallet_head(&area, "dev", "side");
    assert_ne!(side, behind);

    forklift_core::util::file_utils::remove_file(area.path("dev/.forklift/journal.json")).unwrap();
    lose_object(&area, &side);
    destroy_ref(&area, "side", true);

    let healed = area.forklift("dev", &["--json", "heal"]);
    assert_success(&healed);
    assert_eq!(pallet_head(&area, "dev", "side"), side, "{}", stdout(&healed));
    assert!(object_present(&area, "dev", &side), "the parcel must be refetched");
    assert!(
        recorded_taint_paths(&area, "dev").is_empty(),
        "a refetched object clears under a degraded walk: {}",
        stdout(&healed)
    );
}

#[test]
fn heal_driven_refetch_treats_a_locally_repacked_object_as_recovered() {
    // §3.2 D2: the post-fetch presence check must accept "present in a pack" as recovered for a
    // recorded *loose* path, not just a bare loose read-back. A remote-fetched object always
    // lands loose on the client regardless of how the remote itself stores it (the wire format
    // is one compressed blob either way), so the shape D2 actually protects is local: an object
    // `compact` repacked out from under a standing taint's recorded loose path — the pre-existing
    // I4 mechanism (`file_utils::raw_object_present`, packed-or-loose) `resolve_the_rest`'s
    // raw-presence filter already used before this slice. This test drives it with a remote
    // configured (unlike the equivalent `heal_utils.rs` unit test), pinning that §3.2's new
    // refetch step does not regress it.
    //
    // Mutation: weaken the raw-presence filter to a bare loose read-back (drop the pack check) →
    // the object re-reports "vanished" → red.
    let area = TestArea::new("heal-refetch-packed");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/a.txt", "content that gets repacked locally\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base parcel"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let blob = path_object_hash(&area, "dev", &head, "a.txt");
    let relative = loose_object_relative_path(&blob);

    // Repack while nothing is tainted yet — `compact` needs a clean existence check.
    assert_success(&area.forklift("dev", &["store", "compact"]));
    assert!(
        !object_store_path(&area, "dev", &blob).exists(),
        "sanity: the loose copy is gone after compact"
    );

    plant_taint(&area, "dev", &[&relative]);

    let status = area.forklift("dev", &["--json", "heal"]);
    assert_success(&status);
    let value: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    // A `RecoveredPacked` verdict (I4) is reported by its recorded *path*, not its bare hash
    // (`recovery_utils::HealOutcome.resolved` formats `attempt.recovered_packed` — a set of
    // `PathBuf`s — via `display_paths`; contrast the ordinary vanished-and-unreferenced case
    // reported by hash in the other tests in this file). It also resolves via `run`'s own
    // `attempt.all_clean()` fast path here (restage_object's own I4 check catches it before
    // `resolve_the_rest` even runs), which is why the mutation for this test lives in
    // `heal_utils::restage_object`'s ENOENT branch, not `resolve_the_rest`'s raw-presence filter
    // — this test's own contribution is confirming that fast path still fires correctly with a
    // remote configured and the new refetch machinery wired in around it.
    assert!(
        value["data"]["resolved"].as_array().unwrap().iter().any(|entry| entry == &relative),
        "the pack-recovered path must be reported resolved: {}",
        value
    );
    assert!(recorded_taint_paths(&area, "dev").is_empty(), "the taint must be fully cleared");
}

#[test]
fn heal_driven_refetch_leaves_the_taint_intact_on_a_failed_fetch() {
    // §3.2 D3: a fetch that errors (here, an unreachable remote — the same deterministic
    // failure shape `expand_recovers_after_an_unreachable_remote_leaves_the_scope_unchanged`
    // uses, no real network flakiness) must leave the remainder exactly as it was; `heal` must
    // never partial-clear on the strength of merely having *attempted* a fetch.
    //
    // Mutation: treat "the fetch attempt ran without a hard panic" as grounds to clear, instead
    // of re-confirming each candidate hash via `raw_object_present` → the taint clears despite
    // nothing having actually landed → red.
    let area = TestArea::new("heal-refetch-unreachable");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/a.txt", "content the remote genuinely has\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base parcel"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let blob = path_object_hash(&area, "dev", &head, "a.txt");
    let relative = loose_object_relative_path(&blob);

    forklift_core::util::file_utils::remove_file(object_store_path(&area, "dev", &blob)).unwrap();

    // Point at an unreachable remote (a closed local port) so the fetch itself fails, before any
    // taint exists yet — planting the taint against an already-broken remote configuration.
    assert_success(&area.forklift("dev", &["config", "set", "remote.url", "http://127.0.0.1:9"]));
    plant_taint(&area, "dev", &[&relative]);

    let status = area.forklift("dev", &["--json", "heal"]);
    assert_eq!(status.status.code(), Some(21));

    assert_eq!(
        recorded_taint_paths(&area, "dev"),
        vec![relative],
        "the remainder must be exactly unchanged — nothing was actually recovered"
    );
    assert!(
        !object_store_path(&area, "dev", &blob).exists(),
        "nothing was actually fetched by the failed attempt"
    );
}

#[test]
fn heal_names_an_unreadable_fetch_scope_instead_of_blaming_connectivity() {
    // A fetch scope a full warehouse should never hold leaves its mode unreadable, so heal cannot
    // tell whether it may ask the remote at all and asks it nothing. Re-running heal cannot fix
    // that, so the remedy must name the scope file and its way out, not the "once connectivity is
    // restored" wording a transient failure gets, and must keep the reproduce-it remedy.
    //
    // Mutation: map a client that cannot be built to `ConsultedWithErrors` → the remedy never
    // names the scope file → red.
    let area = TestArea::new("heal-refetch-unreadable-scope");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/a.txt", "content the remote has\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base parcel"]));
    assert_success(&area.forklift("dev", &["lift"]));

    // A second parcel the remote never saw, so no pass can bring its blob back.
    area.write_file("dev/b.txt", "content only this warehouse ever had\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "local parcel"]));

    let head = pallet_head(&area, "dev", "main");
    let blob = path_object_hash(&area, "dev", &head, "b.txt");
    let relative = loose_object_relative_path(&blob);

    forklift_core::util::file_utils::remove_file(object_store_path(&area, "dev", &blob)).unwrap();
    area.write_file("dev/.forklift/config/fetch-scope", "src\n");
    plant_taint(&area, "dev", &[&relative]);

    let status = area.forklift("dev", &["heal"]);
    assert_eq!(status.status.code(), Some(21));

    let output = format!("{}{}", stdout(&status), stderr(&status));
    assert!(
        output.contains("fetch-scope")
            && output.contains("recorded as full but holds a fetch scope"),
        "the remedy must name the unreadable scope file: {}",
        output
    );
    assert!(output.contains("Delete that file"), "the remedy must name the way out: {}", output);
    assert!(
        output.contains("did not ask the configured remote")
            && !output.contains("connectivity")
            && output.contains("\"forklift load\" then \"forklift stack\""),
        "the remote was not asked, and reproducing it is still a way out: {}",
        output
    );
}

#[test]
fn heal_driven_refetch_recovers_a_hash_referenced_only_by_a_non_current_pallet() {
    // §3.2 D1: heal must not restrict its recovery to the current pallet's own history — a
    // vanished hash can be referenced only by a *different*, non-current pallet's published
    // head (the closure walk already treats every pallet head as a durable ref root; the
    // refetch must reach as far as that walk does).
    //
    // Mutation: remove the heal-driven refetch entirely → the object belongs to neither the
    // current pallet's tree nor anything else this warehouse would otherwise fetch → `heal`
    // refuses → red. (In this implementation the targeted, hash-addressed second pass is what
    // actually recovers it — see `attempt_heal_driven_refetch`'s doc comment: it fetches by hash
    // directly, so it does not need to know which pallet a hash belongs to at all, which
    // subsumes rather than narrows D1's own "every pallet head" goal.)
    let area = TestArea::new("heal-refetch-cross-pallet");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/main.txt", "main content\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "main parcel"]));
    assert_success(&area.forklift("dev", &["lift"]));

    // A second, published pallet: its head is a durable ref (a closure-walk root) exactly like
    // `main`'s, but it is never the *current* pallet when `heal` runs below.
    assert_success(&area.forklift("dev", &["pallet", "create", "other"]));
    area.write_file("dev/other.txt", "other content\n");
    assert_success(&area.forklift("dev", &["load", "other.txt"]));
    assert_success(&area.forklift("dev", &["stack", "-m", "other parcel"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let other_head = pallet_head(&area, "dev", "other");
    let other_blob = path_object_hash(&area, "dev", &other_head, "other.txt");
    let relative = loose_object_relative_path(&other_blob);

    // Back to `main` before the object vanishes — `heal` runs from here, not from `other`.
    assert_success(&area.forklift("dev", &["shift", "main"]));

    forklift_core::util::file_utils::remove_file(object_store_path(&area, "dev", &other_blob))
        .unwrap();
    plant_taint(&area, "dev", &[&relative]);

    let status = area.forklift("dev", &["--json", "heal"]);
    assert_success(&status);
    let value: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert!(
        value["data"]["resolved"].as_array().unwrap().iter().any(|entry| entry == &other_blob),
        "a hash referenced only by a non-current pallet must still be recovered: {}",
        value
    );
    assert!(recorded_taint_paths(&area, "dev").is_empty());
}

#[test]
fn heal_driven_refetch_force_fetches_a_corrupt_present_object() {
    // §3.2 D4: a corrupt-present recorded path (bytes present, but wrong — a hash mismatch) is
    // never picked up by an ordinary dedup-aware fetch, since `does_object_exist` already says
    // "yes" for it. `heal` must delete-then-fetch it: force it to genuinely vanish first, so the
    // ordinary fetch then pulls a good copy in behind it.
    //
    // Mutation: skip the delete-then-fetch bridge (attempt the refetch with the corrupt bytes
    // still in place) → the dedup check skips it as "already present" → it never gets a chance
    // to recover and stays in the remainder, still corrupt → red.
    let area = TestArea::new("heal-refetch-corrupt");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    let genuine_content = "the genuine content, already published to the remote\n";
    area.write_file("dev/a.txt", genuine_content);
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base parcel"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let blob = path_object_hash(&area, "dev", &head, "a.txt");
    let relative = loose_object_relative_path(&blob);
    let object_path = object_store_path(&area, "dev", &blob);

    // Corrupt the local copy in place (not valid zstd at all) — the remote's own copy is
    // untouched and good.
    std::fs::write(&object_path, b"not the real compressed bytes at all").unwrap();

    plant_taint(&area, "dev", &[&relative]);

    let status = area.forklift("dev", &["--json", "heal"]);
    assert_success(&status);
    let value: serde_json::Value = serde_json::from_str(&stdout(&status)).unwrap();
    // A recovered D4 corrupt candidate is reported by its recorded *path* (see
    // `resolve_the_rest`'s corrupt-candidate loop, which pushes `relative`, not the hash —
    // mirroring the `shard_vanished`/`RecoveredPacked` convention, not the ordinary
    // vanished-and-unreferenced one).
    assert!(
        value["data"]["resolved"].as_array().unwrap().iter().any(|entry| entry == &relative),
        "the force-fetched path must be reported resolved: {}",
        value
    );
    assert!(recorded_taint_paths(&area, "dev").is_empty(), "the taint must be fully cleared");

    // The good content is actually back — not merely "present", but correct.
    let content = {
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("dev"));
        forklift_core::util::object_utils::load_blob(&blob)
            .expect("the restored object must load")
            .content
    };
    assert_eq!(content, genuine_content.as_bytes());
}

#[test]
fn a_failed_handshake_leaves_no_target_directory_behind() {
    // The historical defect, reproduced live against a real remote: clone created
    // `.forklift`/`.forkliftignore` in the target directory nine lines before the first thing
    // that talks to the remote (`RemoteClient::fetch_info`), so a wrong token left a wedged,
    // half-initialized directory behind. The handshake must now happen before any filesystem
    // mutation, so a bad token must not even create the target directory.
    let area = TestArea::new("failed-handshake-no-leftover");
    let server = Server::start(&area, Some("right-token"));

    let dir = area.path("attempt1");
    assert!(!dir.exists());

    let failed = area.forklift(".", &["clone", &server.url, "attempt1", "--token", "wrong-token"]);
    assert!(!failed.status.success(), "a bad token must fail the clone");
    assert!(stderr(&failed).contains("401"), "{}", stderr(&failed));

    assert!(
        !dir.exists(),
        "a clone whose handshake failed must not create the target directory at all: {:?}",
        dir
    );
}

#[test]
fn a_retry_after_a_failed_handshake_succeeds_into_the_same_directory() {
    // Pins the actual user-facing bug (verbatim from the field): before the fix, a clone
    // whose handshake failed had already dirtied the target with .forklift/.forkliftignore, so
    // an immediate retry with the correct token into the *same* directory was refused — "...is
    // not empty" — even though nothing had ever synced there.
    let area = TestArea::new("retry-after-failed-handshake");
    let server = Server::start(&area, Some("right-token"));

    prepare_warehouse(&area, "dev", &server.url);
    assert_success(&area.forklift("dev", &["config", "set", "remote.token", "right-token"]));
    area.write_file("dev/code.txt", "v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let dir = area.path("attempt1");
    assert!(!dir.exists());

    // First attempt: wrong token, the handshake fails.
    let failed = area.forklift(".", &["clone", &server.url, "attempt1", "--token", "wrong-token"]);
    assert!(!failed.status.success());
    assert!(stderr(&failed).contains("401"), "{}", stderr(&failed));

    // Immediate retry, same directory, correct token: must succeed, not "is not empty".
    let retried = area.forklift(".", &["clone", &server.url, "attempt1", "--token", "right-token"]);
    assert_success(&retried);
    assert_eq!(area.read_file("attempt1/code.txt"), "v1\n");
}

/// A remote with `src/api/a.txt` and `src/web/b.txt` stacked and lifted from "dev".
fn remote_with_two_subtrees(area: &TestArea, server: &Server) {
    prepare_warehouse(area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/b.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));
}

#[test]
fn a_failed_franchise_keeps_its_directory_and_a_corrected_resume_finishes() {
    // "src/ap" (missing the final "i") names nothing in the head: refused after the handshake,
    // with the franchise recorded.
    let area = TestArea::new("clone-resume-corrected");
    let server = Server::start(&area, None);
    remote_with_two_subtrees(&area, &server);

    let failed = area.forklift(".", &["--json", "clone", &server.url, "typo", "--only", "src/ap"]);
    assert_eq!(failed.status.code(), Some(30), "{}{}", stdout(&failed), stderr(&failed));
    let value = json_of(&failed);
    assert_eq!(value["error"]["code"], "clone_incomplete", "{}", value);
    assert_eq!(value["error"]["details"]["cause_code"], "only_prefix_not_found", "{}", value);
    assert_eq!(value["error"]["details"]["retry"], "change", "{}", value);
    assert_eq!(value["error"]["details"]["directory"], "typo", "{}", value);
    assert_eq!(value["error"]["details"]["remote"], server.url.as_str(), "{}", value);
    assert!(
        value["error"]["message"].as_str().unwrap().contains("\"src/ap\" is not a directory"),
        "{}",
        value
    );

    assert!(
        area.path("typo/.forklift/franchise").is_file(),
        "the record must stand until the clone finishes"
    );
    assert!(area.path("typo/.forklift/objects").is_dir(), "what was fetched must be kept");

    // The corrected resume needs no other options and finishes in place.
    let resumed =
        area.forklift(".", &["--json", "clone", &server.url, "typo", "--only", "src/api"]);
    assert_success(&resumed);
    assert_eq!(area.read_file("typo/src/api/a.txt"), "api v1\n");
    assert!(!area.path("typo/src/web").exists(), "the resume clones at its own scope");
    assert!(!area.path("typo/.forklift/franchise").exists(), "a finished clone clears its record");
    assert_eq!(
        origin_of(&area, "typo").as_deref(),
        Some(server.url.as_str()),
        "the resume records the origin again"
    );
    assert_success(&area.forklift("typo", &["status"]));
}

#[test]
fn a_resume_keeps_the_objects_an_earlier_attempt_fetched() {
    // A full clone of the same remote fetches every object loose (the test server has no
    // bundle). A sparse attempt that failed partway, on an object the remote could not serve,
    // keeps what it stored, and a full resume of it fetches only what it lacks.
    let area = TestArea::new("clone-resume-keeps-objects");
    let server = Server::start(&area, None);
    remote_with_two_subtrees(&area, &server);

    let fresh = area.forklift(".", &["--json", "clone", &server.url, "fresh"]);
    assert_success(&fresh);
    let fresh_fetched = json_of(&fresh)["data"]["fetched_objects"].as_u64().unwrap();

    let head = pallet_head(&area, "dev", "main");
    let web_blob = path_object_hash(&area, "dev", &head, "src/web/b.txt");
    let served = object_store_path(&area, "server-root", &web_blob);
    let aside = area.path("web-blob-aside");
    forklift_core::util::file_utils::rename(&served, &aside).unwrap();

    let failed = area.forklift(".", &["clone", &server.url, "kept", "--only", "src"]);
    assert_eq!(failed.status.code(), Some(30), "{}{}", stdout(&failed), stderr(&failed));
    assert_eq!(
        origin_of(&area, "kept").as_deref(),
        Some(server.url.as_str()),
        "the origin is recorded before the fetch"
    );
    forklift_core::util::file_utils::rename(&aside, &served).unwrap();

    let resumed = area.forklift(".", &["--json", "clone", &server.url, "kept"]);
    assert_success(&resumed);
    let resumed_fetched = json_of(&resumed)["data"]["fetched_objects"].as_u64().unwrap();

    assert!(
        resumed_fetched < fresh_fetched,
        "the resume must not refetch what the first attempt stored: {} vs {}",
        resumed_fetched,
        fresh_fetched
    );
    assert_eq!(area.read_file("kept/src/api/a.txt"), "api v1\n");
    assert_eq!(area.read_file("kept/src/web/b.txt"), "web v1\n");
    assert_eq!(
        origin_of(&area, "kept"),
        None,
        "a full resume of a sparse attempt leaves no origin behind"
    );
    assert_success(&area.forklift("kept", &["status"]));
}

#[test]
fn every_other_command_refuses_inside_an_unfinished_franchise() {
    let area = TestArea::new("clone-incomplete-gate");
    let server = Server::start(&area, None);
    remote_with_two_subtrees(&area, &server);

    let failed = area.forklift(".", &["clone", &server.url, "half", "--only", "src/ap"]);
    assert_eq!(failed.status.code(), Some(30), "{}{}", stdout(&failed), stderr(&failed));

    for args in [
        &["--json", "status"][..],
        &["--json", "heal"],
        &["--json", "prepare"],
        &["--json", "audit"],
    ] {
        let refused = area.forklift("half", args);
        assert_eq!(
            refused.status.code(),
            Some(30),
            "{:?}: {}{}",
            args,
            stdout(&refused),
            stderr(&refused)
        );
        let value = json_of(&refused);
        assert_eq!(value["error"]["code"], "clone_incomplete", "{:?}: {}", args, value);
        assert_eq!(
            value["error"]["details"]["cause_code"], "only_prefix_not_found",
            "{:?}: {}",
            args, value
        );
        assert!(
            value["error"]["next_step"].as_str().unwrap().contains("--only src/ap"),
            "{:?}: {}",
            args,
            value
        );
    }

    // From a folder inside the working directory too.
    std::fs::create_dir_all(area.path("half/sub")).unwrap();
    let nested = area.forklift("half/sub", &["status"]);
    assert_eq!(nested.status.code(), Some(30), "{}{}", stdout(&nested), stderr(&nested));
}

/// A clone stopped before its warehouse marker was written is still an unfinished clone,
/// never a folder that is not a warehouse: the clone check comes before the marker's.
#[test]
fn an_unfinished_franchise_without_a_warehouse_marker_is_still_franchise_incomplete() {
    let area = TestArea::new("clone-incomplete-unmarked");
    let server = Server::start(&area, None);
    remote_with_two_subtrees(&area, &server);

    let failed = area.forklift(".", &["clone", &server.url, "half", "--only", "src/ap"]);
    assert_eq!(failed.status.code(), Some(30), "{}{}", stdout(&failed), stderr(&failed));
    let _ = forklift_core::util::file_utils::remove_file(area.path("half/.forklift/warehouse"));
    assert!(
        !area.path("half/.forklift/warehouse").exists()
            && area.path("half/.forklift/franchise").is_file()
    );

    for args in [&["--json", "status"][..], &["--json", "prepare"]] {
        let refused = area.forklift("half", args);
        let value = json_of(&refused);
        assert_eq!(value["error"]["code"], "clone_incomplete", "{:?}: {}", args, value);
    }
}

#[test]
fn a_resume_of_another_remote_is_refused_before_it_connects() {
    let area = TestArea::new("clone-resume-other-remote");
    let server = Server::start(&area, None);
    remote_with_two_subtrees(&area, &server);

    let failed = area.forklift(".", &["clone", &server.url, "half", "--only", "src/ap"]);
    assert_eq!(failed.status.code(), Some(30), "{}{}", stdout(&failed), stderr(&failed));
    let record = std::fs::read(area.path("half/.forklift/franchise")).unwrap();

    // Nothing listens there: a refusal that names the recorded remote proves no connection was tried.
    let refused = area.forklift(".", &["--json", "clone", "http://127.0.0.1:9", "half"]);
    assert_eq!(refused.status.code(), Some(30), "{}{}", stdout(&refused), stderr(&refused));
    let value = json_of(&refused);
    assert!(
        value["error"]["message"].as_str().unwrap().contains("not of http://127.0.0.1:9"),
        "{}",
        value
    );
    assert_eq!(
        std::fs::read(area.path("half/.forklift/franchise")).unwrap(),
        record,
        "the record is untouched"
    );

    // A trailing slash is the same remote.
    let resumed = area.forklift(".", &["clone", &format!("{}/", server.url), "half"]);
    assert_success(&resumed);
}

#[test]
fn a_failed_franchise_into_a_nested_target_keeps_it_and_its_ancestors() {
    let area = TestArea::new("clone-nested-kept");
    let server = Server::start(&area, None);
    remote_with_two_subtrees(&area, &server);

    let failed = area.forklift(".", &["clone", &server.url, "a/b/c", "--only", "src/ap"]);
    assert_eq!(failed.status.code(), Some(30), "{}{}", stdout(&failed), stderr(&failed));
    assert!(area.path("a/b/c/.forklift/franchise").is_file());

    assert_success(&area.forklift(".", &["clone", &server.url, "a/b/c"]));
    assert_eq!(area.read_file("a/b/c/src/web/b.txt"), "web v1\n");
}

#[test]
fn a_pre_existing_target_keeps_a_failed_franchise_and_a_non_empty_one_is_refused() {
    let area = TestArea::new("clone-preexisting-kept");
    let server = Server::start(&area, None);
    remote_with_two_subtrees(&area, &server);

    std::fs::create_dir_all(area.path("empty")).unwrap();
    let failed = area.forklift(".", &["clone", &server.url, "empty", "--only", "src/ap"]);
    assert_eq!(failed.status.code(), Some(30), "{}{}", stdout(&failed), stderr(&failed));
    assert_success(&area.forklift(".", &["clone", &server.url, "empty"]));

    // A directory holding anything clone did not put there is never admitted.
    area.write_file("busy/notes.txt", "mine\n");
    let refused = area.forklift(".", &["clone", &server.url, "busy"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("is not empty"), "{}", stderr(&refused));
    assert_eq!(area.read_file("busy/notes.txt"), "mine\n");

    // Nor is a finished warehouse: a clone that completed is not resumed over.
    let again = area.forklift(".", &["clone", &server.url, "empty"]);
    assert!(!again.status.success());
    assert!(stderr(&again).contains("is not empty"), "{}", stderr(&again));
}

#[test]
fn a_pallet_typo_is_refused_before_anything_is_created() {
    // PR #84 review, finding 6: a --pallet typo is checked against the handshake's own answer
    // (info.pallets) *before* anything is fetched or mutated — unlike the --only tree check
    // (which genuinely needs the fetched tree and cannot move this early), the handshake already
    // carries the full pallet map, so this is a pure in-memory check. Refused this early, the
    // target directory is never even created — strictly stronger than "cleaned up after a
    // failure", and it means a typo costs nothing to retry.
    let area = TestArea::new("pallet-typo-no-leftover");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/code.txt", "v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let dir = area.path("typo-pallet");
    assert!(!dir.exists());

    let failed =
        area.forklift(".", &["clone", &server.url, "typo-pallet", "--pallet", "does-not-exist"]);
    assert!(!failed.status.success(), "a --pallet typo must be refused");
    assert!(stderr(&failed).contains("no pallet \"does-not-exist\""), "{}", stderr(&failed));

    assert!(
        !dir.exists(),
        "a --pallet typo must be refused before the target directory is ever created: {:?}",
        dir
    );
}

#[test]
fn a_pallet_typo_is_refused_before_a_broken_bundle_would_otherwise_fail_first() {
    // Pins the *ordering* specifically, which the previous test does not: "the pallet typo is
    // refused" holds whether the pallet is checked before or after the fetch, so that assertion
    // alone cannot tell the two apart. Here
    // the remote's bundle is deliberately corrupted — a recognized header, an unparseable
    // payload — so importing it is a hard, unrelated failure. With the pallet check moved before
    // any fetch, a --pallet typo is reported and the broken bundle is never even downloaded.
    // Before this fix, the bundle install ran first in `franchise_into_prepared_target` and its
    // own hard failure would have been reported instead, masking the pallet typo entirely.
    let area = TestArea::new("pallet-typo-before-broken-bundle");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/code.txt", "v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    server.rebuild_bundle(&area);

    // A recognized header (so it is not gracefully skipped as an unsupported version) over a
    // garbage payload with no digest (so import refuses it outright: a hard failure, not
    // "nothing to import").
    let bundle_path = area.path("server-root/.forklift/bundles/latest");
    std::fs::write(
        &bundle_path,
        format!(
            "{}\nthis is not a valid pack section table",
            forklift_core::util::bundle_utils::BUNDLE_HEADER
        ),
    )
    .unwrap();

    let dir = area.path("typo-vs-broken-bundle");

    let failed = area.forklift(
        ".",
        &["clone", &server.url, "typo-vs-broken-bundle", "--pallet", "does-not-exist"],
    );
    assert!(!failed.status.success());
    assert!(
        stderr(&failed).contains("no pallet \"does-not-exist\""),
        "the pallet typo must be reported, not the (also broken) bundle: {}",
        stderr(&failed)
    );
    assert!(!dir.exists());
}

#[test]
fn franchise_ignores_an_unrelated_ambient_warehouses_tor_setting() {
    // PR #84 review, finding 5: moving the handshake before the cwd switch means it now runs in
    // whatever directory the operator happened to invoke clone from — which may be a
    // pre-existing, unrelated warehouse with its own `remote.tor`/`remote.torProxy`. Inheriting
    // that warehouse's Tor policy for a brand-new clone elsewhere would be a cwd-dependent,
    // security-relevant surprise, so the initial handshake reads *global* configuration only.
    //
    // "outer" sets remote.tor = on (route every remote through Tor) and remote.torProxy to a
    // port nothing listens on, at WAREHOUSE scope. If the initial handshake ever inherited this,
    // routing the plain http:// test server through that dead proxy would make it unreachable.
    let area = TestArea::new("clone-tor-scope-independent");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/code.txt", "v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    std::fs::create_dir_all(area.path("outer")).unwrap();
    assert_success(&area.forklift("outer", &["prepare"]));
    assert_success(&area.forklift("outer", &["config", "set", "remote.tor", "on"]));
    assert_success(
        &area.forklift("outer", &["config", "set", "remote.torProxy", "socks5h://127.0.0.1:9"]),
    );

    // Run from inside "outer": the plain http:// test server must still be reached directly.
    let franchised = area.forklift("outer", &["clone", &server.url, "sub"]);
    assert_success(&franchised);
    assert_eq!(area.read_file("outer/sub/code.txt"), "v1\n");
}

#[test]
fn a_failure_after_the_bundle_install_keeps_it_and_the_resume_skips_the_download() {
    // A non-sparse clone installs the remote's bundle as native packs and reads them in this
    // same process (adopting trust walks the enrolled office's history, which the bundle covers),
    // so they are mapped when a later step fails. The trigger is a second parcel the
    // already-built bundle does not cover, whose object the remote then no longer has: the
    // incremental walk fails *after* the bundle is installed and read. The finished import is
    // remembered, and a resume once the remote is whole again does not download it a second time.
    let area = TestArea::new("post-handshake-cleanup-with-packs");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/a.txt", "first parcel\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "pre-trust base"]));
    assert_success(&area.forklift("dev", &["office", "enroll"]));

    // Built now: covers the office enrollment and this first parcel only.
    server.rebuild_bundle(&area);

    // A second parcel, lifted after the bundle was built — the bundle cannot cover it.
    area.write_file("dev/b.txt", "second parcel, not in the bundle\n");
    assert_success(&area.forklift("dev", &["load", "b.txt"]));
    assert_success(&area.forklift("dev", &["stack", "-m", "second parcel"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let head = pallet_head(&area, "dev", "main");
    let blob_b = path_object_hash(&area, "dev", &head, "b.txt");

    // The remote's own copy is now genuinely gone: whatever the incremental walk retries, it
    // cannot recover an object the far end no longer has.
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "server-root", &blob_b))
        .unwrap();

    let failed = area.forklift(".", &["clone", &server.url, "packed"]);
    assert_eq!(
        failed.status.code(),
        Some(30),
        "clone must fail when a required object has vanished from the remote: {}",
        stderr(&failed)
    );
    assert!(
        area.read_file("packed/.forklift/franchise").contains("bundle=imported"),
        "{}",
        area.read_file("packed/.forklift/franchise")
    );

    let blob = object_store_path(&area, "dev", &blob_b);
    std::fs::copy(&blob, object_store_path(&area, "server-root", &blob_b)).unwrap();

    let resumed = area.forklift(".", &["--json", "clone", &server.url, "packed"]);
    assert_success(&resumed);
    let value = json_of(&resumed);
    assert!(
        value["data"].get("bundle_objects").is_none(),
        "the imported bundle is kept, not fetched again: {}",
        value
    );
    assert_eq!(area.read_file("packed/b.txt"), "second parcel, not in the bundle\n");
}

#[test]
fn franchise_into_an_absolute_target_path_succeeds() {
    // PR #84 review round 3, finding 1: `claim_target`'s round-2 shape walked path components
    // one at a time via `std::fs::create_dir`, tolerating only `ErrorKind::AlreadyExists`. On an
    // absolute path, `Path::components()` yields a `Prefix`/`RootDir` pair before the first real
    // component (on Windows: `Prefix("C:")` then `RootDir`, building up "C:\" as the second
    // `current` the loop tried to create); `CreateDirectoryW` on a drive root (or a UNC share
    // root) returns `PermissionDenied`, not `AlreadyExists`, so that loop refused every absolute
    // Windows target before ever contacting the remote.
    //
    // Every other clone test in this file passes a relative target, which cannot exercise
    // this at all: POSIX's `mkdir` on an existing root or intermediate directory (`/`, `/Users`,
    // …) always reports `EEXIST`, so this defect shape is invisible on macOS/Linux CI — the
    // reviewer verified this directly. This test is the missing axis; its ability to discriminate
    // the fix is Windows-specific in the same way the mmap-registry probe's was (see
    // `pack_utils::an_mmapd_pack_does_not_block_its_own_directory_removal`), and was confirmed
    // red (against the round-2 per-component `claim_target`, temporarily reinstated) and green
    // (against the current one) on `windows-latest` directly — see the PR discussion for both
    // runs, since this file's own suite cannot reproduce the distinction locally either way.
    //
    // `TestArea::path` already returns an absolute path (it's rooted at `std::env::temp_dir()`),
    // so no extra resolution is needed here — passing it straight to `clone` as `directory`
    // is exactly the case that broke.
    let area = TestArea::new("clone-absolute-target");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/code.txt", "v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));

    let absolute_target = area.path("cloned-absolute");
    assert!(absolute_target.is_absolute(), "the test itself must exercise an absolute path");

    let franchised = area.forklift(".", &["clone", &server.url, absolute_target.to_str().unwrap()]);
    assert_success(&franchised);
    assert_eq!(std::fs::read_to_string(absolute_target.join("code.txt")).unwrap(), "v1\n");
}

/// `lift` and `lower` report their phases on a `PULT_EVENTS` channel (the channel itself — fd
/// validation, a vanished reader — is covered in `tests/integration/events.rs`).
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[path = "channel/mod.rs"]
mod channel;

/// `heal` rebuilds or sets a sparse warehouse's damaged fetch scope.
#[path = "fetch_scope_heal/mod.rs"]
mod fetch_scope_heal;

/// `heal` restores or sets a checkout's damaged scope.
#[path = "checkout_scope_heal/mod.rs"]
mod checkout_scope_heal;

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod progress_events {
    use super::*;

    /// Run the CLI in `relative_dir` with a fresh pipe as its channel, returning the output and
    /// the status lines read from it.
    fn forklift_with_events(
        area: &TestArea,
        relative_dir: &str,
        args: &[&str],
    ) -> (Output, Vec<String>) {
        let mut command = forklift_command();
        command
            .args(args)
            .current_dir(area.path(relative_dir))
            .env("FORKLIFT_GLOBAL_CONFIG", area.path("area-global.toml"))
            .env("FORKLIFT_KEYS_DIR", area.path("shared-keys"));

        let (output, text) = channel::run_and_collect(&mut command);
        let statuses = text
            .lines()
            .filter_map(|line| line.strip_prefix("status ").map(str::to_string))
            .collect();

        (output, statuses)
    }

    #[test]
    fn lift_and_lower_report_their_phases() {
        let area = TestArea::new("events");
        let server = Server::start(&area, None);

        prepare_warehouse(&area, "a", &server.url);
        area.write_file("a/readme.txt", "hello\n");
        assert_success(&area.forklift("a", &["load", "."]));
        assert_success(&area.forklift("a", &["stack", "-m", "first parcel"]));

        // Uploading is followed by per-object progress, and updating the remote ends the run, so
        // neither can be replaced by the status after it.
        let (lifted, statuses) = forklift_with_events(&area, "a", &["lift"]);
        assert_success(&lifted);
        for phase in ["Uploading objects", "Updating the remote"] {
            assert!(
                statuses.iter().any(|status| status == phase),
                "missing {:?} in {:?}",
                phase,
                statuses
            );
        }

        assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

        area.write_file("a/readme.txt", "hello, twice\n");
        area.write_file("a/new.txt", "new\n");
        assert_success(&area.forklift("a", &["load", "."]));
        assert_success(&area.forklift("a", &["stack", "-m", "second parcel"]));
        assert_success(&area.forklift("a", &["lift"]));

        // Writing files is followed by per-file progress and the rebuild ends the run, so
        // neither can be replaced by the status after it.
        let (lowered, statuses) = forklift_with_events(&area, "b", &["lower"]);
        assert_success(&lowered);
        for phase in ["Writing files", "Rebuilding the inventory"] {
            assert!(
                statuses.iter().any(|status| status == phase),
                "missing {:?} in {:?}",
                phase,
                statuses
            );
        }
        assert_eq!(area.read_file("b/new.txt"), "new\n");
    }
}

/// A lower across a case-only rename removes the old spelling before it writes the new one. On a
/// case-insensitive file system the two name one file, so writing `Foo` first and removing `foo`
/// after would delete the file it just wrote. On a case-sensitive one the rename is ordinary.
#[test]
fn a_lower_across_a_case_only_rename_keeps_the_file() {
    let area = TestArea::new("case-only-rename");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/foo", "lower\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "first"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    forklift_core::util::file_utils::remove_file(area.path("a/foo")).unwrap();
    area.write_file("a/Foo", "upper\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "rename foo to Foo"]));
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift("b", &["lower"]));
    let names: Vec<String> = std::fs::read_dir(area.path("b"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        names.contains(&"Foo".to_string()) && !names.contains(&"foo".to_string()),
        "b holds {:?}",
        names
    );
    assert_eq!(area.read_file("b/Foo"), "upper\n");

    let status = area.forklift("b", &["stocktake"]);
    assert_success(&status);
    assert!(stdout(&status).contains("matches the inventory"), "{}", stdout(&status));
}

/// The full hash of a revision in a warehouse.
fn parcel_hash(area: &TestArea, dir: &str, revision: &str) -> String {
    let set = area.forklift(dir, &["--json", "manifest", "keys", revision]);
    assert_success(&set);
    let value: serde_json::Value = serde_json::from_str(&stdout(&set)).unwrap();

    value["data"]["subject"].as_str().expect("a scoped listing names its subject").to_string()
}

#[test]
fn unsigned_metadata_lifts_and_lowers_through_a_server_that_never_enrolled() {
    let area = TestArea::new("unsigned-meta-remote");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["tag", "create", "v1.0", "main", "-m", "release"]));
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "green"]));

    // The server checks the unsigned parcels against no office, and stores them.
    let lifted = area.forklift("a", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted the @tags pallet"), "{}", stdout(&lifted));
    assert!(stdout(&lifted).contains("Lifted the @kv pallet"), "{}", stdout(&lifted));
    assert_eq!(
        remote_pallet_head(&server, "@tags"),
        Some(area.read_file("a/.forklift/meta/tags").trim().to_string())
    );

    // A clone adopts them, still unsigned and by the declared operator.
    let cloned = area.forklift(".", &["clone", &server.url, "b"]);
    assert_success(&cloned);
    assert!(stdout(&cloned).contains("Adopted the @tags pallet"), "{}", stdout(&cloned));
    assert!(
        stdout(&area.forklift("b", &["tag", "show", "v1.0"]))
            .contains("tester@forklift (unsigned)")
    );

    // A change made on the clone travels back the same way.
    assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "red"]));
    assert_success(&area.forklift("b", &["lift"]));
    assert_success(&area.forklift("a", &["lower"]));
    assert_eq!(stdout(&area.forklift("a", &["manifest", "get", "main", "ci"])).trim(), "red");

    // The clone records a change it does not lift before the remote enrolls, and falls behind
    // on the tags: a store that does not hold the boundary its head leads to fetches it.
    assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "blue"]));
    assert_success(&area.forklift("a", &["tag", "create", "v1.1", "main"]));
    assert_success(&area.forklift("a", &["lift"]));

    // Enrolling folds the remote's metadata into the boundary, so the server takes the anchor
    // and keeps it, unsigned, under trust.
    assert_success(&area.forklift(".", &["clone", &server.url, "c"]));
    assert_success(&area.forklift("c", &["office", "enroll"]));
    assert_success(&area.forklift("c", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "d"]));
    for pallet in ["@tags", "@kv"] {
        let audit = area.forklift("d", &["audit", pallet]);
        assert_eq!(
            audit.status.code(),
            Some(0),
            "{}: {}{}",
            pallet,
            stdout(&audit),
            stderr(&audit)
        );
    }
    assert!(
        stdout(&area.forklift("d", &["tag", "show", "v1.0"]))
            .contains("tester@forklift (unsigned)")
    );

    // The clone's change was not part of what the anchor vouches for: taking the anchor names
    // it and keeps it.
    let lowered = area.forklift("b", &["--json", "lower"]);
    assert_success(&lowered);
    let warning = stderr(&lowered);
    assert!(
        warning.contains("\"meta_unvouched\"")
            && warning.contains("\"@kv\"")
            && !warning.contains("\"@tags\""),
        "{}",
        warning
    );
    assert!(!warning.contains("\"pallets_unvouched\""), "{}", warning);
    assert_eq!(stdout(&area.forklift("b", &["manifest", "get", "main", "ci"])).trim(), "blue");

    // An operator with no key here can only get one, or drop the change the remote has a head
    // to keep.
    assert_success(&area.forklift("b", &["config", "set", "operator.identifier", "bob@forklift"]));
    let keyless = area.forklift("b", &["lift"]);
    assert!(!keyless.status.success(), "{}", stdout(&keyless));
    let said = stderr(&keyless);
    assert!(said.contains("\"forklift profile keygen\""), "{}", said);
    assert!(
        said.contains("\"forklift lower --keep @kv:") && said.contains("/ci=theirs --confirm\""),
        "{}",
        said
    );
    assert_success(&area.forklift("b", &["config", "unset", "operator.identifier"]));

    // Its operator holds a key now, so the lift re-signs the change and lands it as one signed
    // parcel on the remote head; the unvouched parcel never leaves the clone.
    let remote_kv = remote_pallet_head(&server, "@kv").expect("the remote holds @kv");
    let lifted = area.forklift("b", &["lift"]);
    assert_success(&lifted);
    assert!(
        stdout(&lifted).contains("Lifted the @kv pallet")
            && stdout(&lifted).contains("Re-signed @kv "),
        "{}",
        stdout(&lifted)
    );
    let kv = area.read_file("b/.forklift/meta/kv").trim().to_string();
    assert_eq!(remote_pallet_head(&server, "@kv"), Some(kv.clone()));
    assert_ne!(kv, remote_kv);

    // Once landed, there is nothing left to lift or lower.
    let again = area.forklift("b", &["lift"]);
    assert_success(&again);
    assert!(
        !stdout(&again).contains("@kv") && !stdout(&again).contains("Re-signed"),
        "{}",
        stdout(&again)
    );
    assert_success(&area.forklift("b", &["lower"]));
    assert_eq!(area.read_file("b/.forklift/meta/kv").trim(), kv);

    assert_success(&area.forklift("d", &["lower"]));
    assert_eq!(stdout(&area.forklift("d", &["manifest", "get", "main", "ci"])).trim(), "blue");
    let audit = area.forklift("d", &["audit", "@kv"]);
    assert_eq!(audit.status.code(), Some(0), "{}{}", stdout(&audit), stderr(&audit));
}

/// An operator with no key who resolved a conflict is shown one drop that repeats the resolution:
/// run as printed, it drops the other local change and keeps the remote's side of the conflict.
// Revert: build the printed drop from the planned changes alone → run as printed, it brings the
// conflict back.
#[test]
fn a_keyless_drop_repeats_the_resolutions_of_its_run() {
    let area = TestArea::new("keyless-drop-carries");
    let server = Server::start(&area, None);
    prepare_warehouse(&area, "a", &server.url);
    stack_file(&area, "a", "base.txt", "base\n");
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "green"]));
    assert_success(&area.forklift("a", &["lift"]));

    // B changes the value A changes too, and adds one of its own.
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "red"]));
    assert_success(&area.forklift("b", &["manifest", "set", "main", "env", "prod"]));
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "blue"]));
    assert_success(&area.forklift("a", &["lift"]));

    let subject = pallet_head(&area, "b", "main");
    let resolution = format!("@kv:{}/ci=theirs", subject);
    assert_success(&area.forklift("b", &["config", "set", "operator.identifier", "bob@forklift"]));
    let keyless = area.forklift("b", &["lower", "--keep", &resolution, "--confirm"]);
    assert!(!keyless.status.success(), "{}", stdout(&keyless));
    let said = stderr(&keyless);
    assert!(said.contains("\"forklift profile keygen\""), "{}", said);
    let printed =
        format!("forklift lower --keep @kv:{}/env=theirs --keep {} --confirm", subject, resolution);
    assert!(said.contains(&format!("drop the local changes with \"{}\"", printed)), "{}", said);

    let command: Vec<&str> = printed.split(' ').skip(1).collect();
    assert_success(&area.forklift("b", &command));
    assert_eq!(
        stdout(&area.forklift("b", &["manifest", "get", "main", "ci"])).trim(),
        "blue",
        "the remote's side is kept"
    );
    assert!(
        !area.forklift("b", &["manifest", "get", "main", "env"]).status.success(),
        "the local change is dropped"
    );
    assert_eq!(
        remote_pallet_head(&server, "@kv"),
        Some(area.read_file("b/.forklift/meta/kv").trim().to_string())
    );
}

/// A lift that holds one meta pallet in its re-signing replay (a @kv change written before trust,
/// lifted by an operator with no key) and another in its own lift (a tag whose parcel the remote
/// lacks) names one drop for both: run as printed, it drops both, and the remote then holds both
/// pallets.
// Revert: tell a lift's replay hold alone → @kv's own drop is printed, which leaves the tag held.
#[test]
fn a_lift_holding_a_replay_and_a_tag_names_one_drop_for_both() {
    let area = TestArea::new("lift-replay-tag-one-drop");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    stack_file(&area, "a", "code.txt", "v1\n");
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "green"]));
    assert_success(&area.forklift("a", &["tag", "create", "v0", "main"]));
    assert_success(&area.forklift("a", &["lift"]));

    // B records a change before trust and lowers the office C enrolled after, then tags a parcel
    // the remote lacks; an operator with no key lifts.
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "blue"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "c"]));
    assert_success(&area.forklift("c", &["office", "enroll"]));
    assert_success(&area.forklift("c", &["lift"]));
    assert_success(&area.forklift("b", &["lower"]));
    assert_success(&area.forklift("b", &["pallet", "create", "side"]));
    stack_file(&area, "b", "side.txt", "s\n");
    let side = pallet_head(&area, "b", "side");
    assert_success(&area.forklift("b", &["tag", "create", "v1", "side"]));
    assert_success(&area.forklift("b", &["shift", "main"]));
    assert_success(&area.forklift("b", &["config", "set", "operator.identifier", "bob@forklift"]));
    let subject = pallet_head(&area, "b", "main");

    let held = area.forklift("b", &["lift"]);
    assert!(!held.status.success(), "{}", stdout(&held));
    let why = stderr(&held);
    assert!(why.contains("Replaying the local @kv needs a signing key"), "{}", why);
    assert!(why.contains(&format!(
        "@tags: @tags was not lifted: it adds a tag whose parcel the remote is not known to hold (v1 on {}). It goes \
         once a pallet of the remote holds the parcel: lift a pallet whose history holds it here, if one does, and \
         it goes with that lift.", &side[..12]
    )), "the tag is held: {}", why);
    assert!(
        !why.contains("drop the local changes with") && !why.contains("or drop the tag"),
        "no pallet's own drop: {}",
        why
    );
    let printed =
        format!("forklift lower --keep @kv:{}/ci=theirs --keep @tags:v1=theirs --confirm", subject);
    assert!(
        why.contains(&format!(
            "Or drop the local changes of @kv and the tag of @tags at once with \"{}\".",
            printed
        )),
        "{}",
        why
    );

    let command: Vec<&str> = printed.split(' ').skip(1).collect();
    assert_success(&area.forklift("b", &command));
    assert!(!area.forklift("b", &["tag", "show", "v1"]).status.success(), "v1 was dropped");
    assert_eq!(
        stdout(&area.forklift("b", &["manifest", "get", "main", "ci"])).trim(),
        "green",
        "the remote's side is kept"
    );
    assert_eq!(
        remote_pallet_head(&server, "@kv"),
        Some(area.read_file("b/.forklift/meta/kv").trim().to_string())
    );
    assert_eq!(
        remote_pallet_head(&server, "@tags"),
        Some(area.read_file("b/.forklift/meta/tags").trim().to_string())
    );
}

/// A lift that re-signed a cell and landed it on the remote, but could not move the local head
/// after, says which cells the remote now holds re-signed; the next lower recognises them as the
/// local change itself rather than a conflict with it.
#[test]
fn a_re_signed_lift_whose_local_head_did_not_move_catches_up_without_a_conflict() {
    let area = TestArea::new("unsigned-meta-resign-failed");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "green"]));
    assert_success(&area.forklift("a", &["lift"]));

    // The clone records a change before trust, and lowers the enrolled office after.
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "blue"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "c"]));
    assert_success(&area.forklift("c", &["office", "enroll"]));
    assert_success(&area.forklift("c", &["lift"]));
    assert_success(&area.forklift("b", &["lower"]));
    let unvouched = area.read_file("b/.forklift/meta/kv").trim().to_string();

    // Just as the remote takes the replay, something else moves the clone's @kv.
    let remote_kv = remote_pallet_head(&server, "@kv").expect("the remote holds @kv");
    let kv_ref = area.path("b/.forklift/meta/kv");
    let moved = std::sync::atomic::AtomicBool::new(false);
    let proxy = InterceptingProxy::start_seeing(&server.url, move |path, head| {
        let ref_update = head.starts_with("POST") && path == "/v1/pallets/%40kv";
        if ref_update && !moved.swap(true, std::sync::atomic::Ordering::SeqCst) {
            std::fs::write(&kv_ref, format!("{}\n", remote_kv)).unwrap();
        }
        None
    });
    assert_success(&area.forklift("b", &["config", "set", "remote.url", &proxy.url]));

    let failed = area.forklift("b", &["lift"]);
    assert!(!failed.status.success(), "{}", stdout(&failed));
    let said = stderr(&failed);
    assert!(said.contains("its local head was not moved"), "{}", said);
    assert!(stdout(&failed).contains("Re-signed @kv "), "{}", stdout(&failed));
    assert!(!said.contains("re-signed under your current key"), "{}", said);
    let replayed = remote_pallet_head(&server, "@kv").expect("the remote holds the replay");

    // Put the unvouched head back: the remote holds its change re-signed, so lower adopts.
    area.write_file("b/.forklift/meta/kv", &format!("{}\n", unvouched));
    let lowered = area.forklift("b", &["lower"]);
    assert_success(&lowered);
    assert!(!stderr(&lowered).contains("conflict"), "{}", stderr(&lowered));
    assert_eq!(area.read_file("b/.forklift/meta/kv").trim(), replayed);
    assert_eq!(stdout(&area.forklift("b", &["manifest", "get", "main", "ci"])).trim(), "blue");
    let again = area.forklift("b", &["lift"]);
    assert_success(&again);
    assert!(!stdout(&again).contains("@kv"), "{}", stdout(&again));
}

/// A re-signing replay can land on the remote and then fail to move the local head. Those cells
/// stay named by a lift that auto-merges and goes again, whose second attempt finds the replay on
/// the remote and re-signs nothing, and by a lower's error. Both name the pallet as lifted too, in
/// a --json error and in a human's report lines.
// Revert: let the replay report its re-signed cells only once the local head moved → both go unsaid.
// Revert: record the replayed pallet only once the local head moved → the pallet goes unsaid.
#[test]
fn a_replay_that_landed_and_then_failed_names_its_re_signed_cells() {
    for (command, json) in [("lift", true), ("lift", false), ("lower", false), ("lower", true)] {
        let area = TestArea::new(&format!("resign-landed-then-failed-{}-{}", command, json));
        let server = Server::start(&area, None);

        prepare_warehouse(&area, "a", &server.url);
        area.write_file("a/code.txt", "v1\n");
        assert_success(&area.forklift("a", &["load", "."]));
        assert_success(&area.forklift("a", &["stack", "-m", "base"]));
        assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "green"]));
        assert_success(&area.forklift("a", &["lift"]));

        // The clone records a change before trust, and lowers the enrolled office after.
        assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
        assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "blue"]));
        assert_success(&area.forklift(".", &["clone", &server.url, "c"]));
        assert_success(&area.forklift("c", &["office", "enroll"]));
        assert_success(&area.forklift("c", &["lift"]));
        assert_success(&area.forklift("b", &["lower"]));

        // The lift's first attempt re-signs b's @kv onto the remote's, and auto-merges main, which
        // c moved meanwhile. The lower replays b's @kv onto one c moved.
        match command {
            "lift" => {
                stack_file(&area, "c", "from_c.txt", "c\n");
                stack_file(&area, "b", "from_b.txt", "b\n");
            }
            _ => assert_success(&area.forklift("c", &["manifest", "set", "main", "from-c", "c"])),
        }
        assert_success(&area.forklift("c", &["lift"]));
        let stacked = pallet_head(&area, "b", "main");
        let replay_base = remote_pallet_head(&server, "@kv").expect("the remote holds @kv");

        // Just as the remote takes the replay, something else moves b's @kv.
        let kv_ref = area.path("b/.forklift/meta/kv");
        let moved = std::sync::atomic::AtomicBool::new(false);
        let proxy = InterceptingProxy::start_seeing(&server.url, move |path, head| {
            let ref_update = head.starts_with("POST") && path == "/v1/pallets/%40kv";
            if ref_update && !moved.swap(true, std::sync::atomic::Ordering::SeqCst) {
                std::fs::write(&kv_ref, format!("{}\n", replay_base)).unwrap();
            }
            None
        });
        assert_success(&area.forklift("b", &["config", "set", "remote.url", &proxy.url]));

        let args: &[&str] = if json { &["--json", command] } else { &[command] };
        let failed = area.forklift("b", args);
        assert!(!failed.status.success(), "{}{}", stdout(&failed), stderr(&failed));
        if json {
            let message = json_of(&failed)["error"]["message"].as_str().unwrap().to_string();
            assert!(
                message.contains("Also: the remote now holds @kv ")
                    && message.contains("re-signed under your current key"),
                "{}: {}",
                command,
                message
            );
            assert_eq!(
                message.matches("re-signed under your current key").count(),
                1,
                "{}: {}",
                command,
                message
            );
            let pallet = match command {
                "lift" => "lifted the @kv pallet",
                _ => "Also: the local @kv changes were replayed onto the remote's and lifted.",
            };
            assert_eq!(message.matches(pallet).count(), 1, "{}: {}", command, message);
        } else {
            let printed = stdout(&failed);
            let pallet = match command {
                "lift" => "Lifted the @kv pallet.",
                _ => "Replayed the local @kv changes onto the remote's and lifted them.",
            };
            assert_eq!(
                printed.matches(pallet).count(),
                1,
                "{}: {}{}",
                command,
                printed,
                stderr(&failed)
            );
            assert!(
                printed.contains("Re-signed @kv "),
                "{}: {}{}",
                command,
                printed,
                stderr(&failed)
            );
        }
        if command == "lift" {
            // Only an auto-merge moves the local head in a lift.
            assert_ne!(pallet_head(&area, "b", "main"), stacked);
        }
    }
}

/// A lower that stops on one meta pallet's conflict, or on its working pallet's own failure, still
/// names another pallet's replay that it lifted and the cells that replay re-signed onto the
/// remote: under --json in its error, for a human in the report lines.
// Revert: leave `with_resigned` off the --json exits → the re-signed @tags goes unsaid.
// Revert: leave `with_replayed` off the --json exits → the replayed @tags goes unsaid.
#[test]
fn a_lower_that_stops_after_a_replay_names_what_the_replay_landed() {
    for (json, pallet_fails) in [(true, false), (false, false), (true, true), (false, true)] {
        let area = TestArea::new(&format!("resign-then-stop-{}-{}", json, pallet_fails));
        let server = Server::start(&area, None);

        prepare_warehouse(&area, "a", &server.url);
        area.write_file("a/code.txt", "v1\n");
        assert_success(&area.forklift("a", &["load", "."]));
        assert_success(&area.forklift("a", &["stack", "-m", "base"]));
        assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "green"]));
        assert_success(&area.forklift("a", &["tag", "create", "v0.9", "main"]));
        assert_success(&area.forklift("a", &["lift"]));

        // Before trust the clone tags and changes ci; after it, the enrolled side changes both too.
        assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
        assert_success(&area.forklift("b", &["tag", "create", "v1.0", "main"]));
        assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "amber"]));
        assert_success(&area.forklift(".", &["clone", &server.url, "c"]));
        assert_success(&area.forklift("c", &["office", "enroll"]));
        assert_success(&area.forklift("c", &["lift"]));
        assert_success(&area.forklift("c", &["manifest", "set", "main", "ci", "red"]));
        assert_success(&area.forklift("c", &["tag", "create", "c1", "main"]));
        assert_success(&area.forklift("c", &["lift"]));

        // The working pallet's own failure: the clone's position names a pallet the remote lacks.
        if pallet_fails {
            stand_bay_at(&area, "b", "fresh", "");
        }

        // @tags replays b's tag re-signed and lifts it; @kv conflicts on ci.
        let args: &[&str] = if json { &["--json", "lower"] } else { &["lower"] };
        let stopped = area.forklift("b", args);
        assert!(!stopped.status.success(), "{}{}", stdout(&stopped), stderr(&stopped));
        // The working pallet's failure outranks the conflict, whose exit is 24.
        if pallet_fails {
            assert_ne!(stopped.status.code(), Some(24), "{}{}", stdout(&stopped), stderr(&stopped));
            if !json {
                assert!(
                    stderr(&stopped).contains("The remote has no pallet \"fresh\""),
                    "{}",
                    stderr(&stopped)
                );
            }
        } else {
            assert_eq!(stopped.status.code(), Some(24), "{}{}", stdout(&stopped), stderr(&stopped));
        }
        if json {
            let value = json_of(&stopped);
            let code = if pallet_fails { "pallet_not_found" } else { "meta_conflict" };
            assert_eq!(value["error"]["code"], code, "{}", value);
            if !pallet_fails {
                assert_eq!(value["error"]["details"]["pallets"][0]["pallet"], "@kv", "{}", value);
            }
            let message = value["error"]["message"].as_str().unwrap();
            assert!(message.contains("Also: the remote now holds @tags "), "{}", message);
            assert_eq!(
                message.matches("re-signed under your current key").count(),
                1,
                "{}",
                message
            );
            let replayed =
                "Also: the local @tags changes were replayed onto the remote's and lifted.";
            assert_eq!(message.matches(replayed).count(), 1, "{}", message);
        } else {
            let printed = stdout(&stopped);
            assert!(printed.contains("Re-signed @tags "), "{}{}", printed, stderr(&stopped));
            assert!(
                printed.contains(
                    "Replayed the local @tags changes onto the remote's and lifted them."
                ),
                "{}{}",
                printed,
                stderr(&stopped)
            );
            assert!(
                !stderr(&stopped).contains("re-signed under your current key"),
                "{}",
                stderr(&stopped)
            );
            assert!(
                !stderr(&stopped).contains("were replayed onto the remote's"),
                "{}",
                stderr(&stopped)
            );
        }
        assert_eq!(
            remote_pallet_head(&server, "@tags"),
            Some(area.read_file("b/.forklift/meta/tags").trim().to_string())
        );
    }
}

/// A lift that re-signs and lands metadata and then fails on the working pallet still names the
/// cells the remote now holds re-signed: in its error, or for a human, in the lines printed
/// before it when the working pallet's own lift is what failed.
#[test]
fn a_lift_that_fails_after_re_signing_names_the_cells_that_landed() {
    for (json, diverged) in [(false, false), (true, false), (false, true), (true, true)] {
        let area = TestArea::new(&format!("unsigned-meta-resign-then-fail-{}-{}", json, diverged));
        let server = Server::start(&area, None);

        prepare_warehouse(&area, "a", &server.url);
        area.write_file("a/code.txt", "v1\n");
        assert_success(&area.forklift("a", &["load", "."]));
        assert_success(&area.forklift("a", &["stack", "-m", "base"]));
        assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "green"]));
        assert_success(&area.forklift("a", &["lift"]));

        assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
        assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "blue"]));
        assert_success(&area.forklift(".", &["clone", &server.url, "c"]));
        assert_success(&area.forklift("c", &["office", "enroll"]));
        assert_success(&area.forklift("c", &["lift"]));
        assert_success(&area.forklift("b", &["lower"]));

        if diverged {
            // Both sides change one line: the auto-merge cannot, and the working lift fails.
            assert_success(&area.forklift("a", &["lower"]));
            area.write_file("a/code.txt", "remote\n");
            assert_success(&area.forklift("a", &["load", "."]));
            assert_success(&area.forklift("a", &["stack", "-m", "remote"]));
            assert_success(&area.forklift("a", &["lift"]));
            area.write_file("b/code.txt", "local\n");
            assert_success(&area.forklift("b", &["load", "."]));
            assert_success(&area.forklift("b", &["stack", "-m", "local"]));
        } else {
            // The clone's position names a pallet with nothing stacked.
            stand_bay_at(&area, "b", "fresh", "");
        }

        let args: &[&str] = if json { &["--json", "lift"] } else { &["lift"] };
        let failed = area.forklift("b", args);
        assert!(!failed.status.success(), "{}", stdout(&failed));
        let said = format!("{}{}", stdout(&failed), stderr(&failed));
        assert!(
            said.contains(if diverged { "diverged" } else { "has nothing stacked yet" }),
            "{}",
            said
        );
        let named = said.contains("the remote now holds @kv ")
            && said.contains("re-signed under your current key");
        let printed = stdout(&failed).contains("Re-signed @kv ");
        assert!(
            if json || !diverged { named && !printed } else { printed && !named },
            "{}: {}",
            diverged,
            said
        );
        assert_eq!(
            remote_pallet_head(&server, "@kv"),
            Some(area.read_file("b/.forklift/meta/kv").trim().to_string())
        );
    }
}

/// A lift whose working pallet went through but whose other meta pallet failed names, under --json,
/// the cells the remote now holds re-signed beside what it lifted, as a human report prints them.
/// When the remote refuses the re-signing replay itself, neither the pallet nor its cells landed,
/// and neither is named.
// Revert: drop `with_resigned` from the meta failure's --json exit → the re-signed @kv goes unsaid.
// Revert: record the replay before the remote accepts it, or on any replay failure → the refused
// @kv is named.
#[test]
fn a_lift_whose_meta_pallet_fails_after_re_signing_names_the_cells_that_landed() {
    for (json, refused) in [(true, "tags"), (false, "tags"), (true, "kv"), (false, "kv")] {
        let area =
            TestArea::new(&format!("unsigned-meta-resign-then-meta-fails-{}-{}", json, refused));
        let server = Server::start(&area, None);

        prepare_warehouse(&area, "a", &server.url);
        area.write_file("a/code.txt", "v1\n");
        assert_success(&area.forklift("a", &["load", "."]));
        assert_success(&area.forklift("a", &["stack", "-m", "base"]));
        assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "green"]));
        assert_success(&area.forklift("a", &["lift"]));

        assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
        assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "blue"]));
        assert_success(&area.forklift(".", &["clone", &server.url, "c"]));
        assert_success(&area.forklift("c", &["office", "enroll"]));
        assert_success(&area.forklift("c", &["lift"]));
        assert_success(&area.forklift("b", &["lower"]));
        stack_file(&area, "b", "code.txt", "v2\n");
        assert_success(&area.forklift("b", &["tag", "create", "v1.0", "main"]));

        let refused_path = format!("/v1/pallets/%40{}", refused);
        let proxy = InterceptingProxy::start_seeing(&server.url, move |path, head| {
            (head.starts_with("POST") && path == refused_path).then(|| {
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec()
            })
        });
        assert_success(&area.forklift("b", &["config", "set", "remote.url", &proxy.url]));
        let kv_before = remote_pallet_head(&server, "@kv");

        let args: &[&str] = if json { &["--json", "lift"] } else { &["lift"] };
        let failed = area.forklift("b", args);
        assert!(!failed.status.success(), "{}", stdout(&failed));
        let said = format!("{}{}", stdout(&failed), stderr(&failed));
        assert!(
            said.contains(&format!("Could not sync 1 meta pallet(s). @{}: ", refused)),
            "{}",
            said
        );
        let named = said.contains("Also: the remote now holds @kv ")
            && said.contains("re-signed under your current key");
        let printed = stdout(&failed).contains("Re-signed @kv ");
        let lifted =
            said.contains(if json { "lifted the @kv pallet" } else { "Lifted the @kv pallet." });
        if refused == "kv" {
            assert!(!lifted, "the refused @kv is named as lifted: {}", said);
            assert!(!named && !printed, "the refused @kv's cells are named: {}", said);
            assert_eq!(remote_pallet_head(&server, "@kv"), kv_before);
        } else {
            assert!(if json { named && !printed } else { printed && !named }, "{}", said);
            assert!(lifted, "{}", said);
        }
        assert_eq!(remote_pallet_head(&server, "main"), Some(pallet_head(&area, "b", "main")));
    }
}

/// Another operator's change from before trust is never re-signed: the lift names it, and keeping
/// theirs drops it even from a pallet the remote does not hold yet, leaving a signed root with
/// no cells in place of the unvouched head.
#[test]
fn another_operators_pre_trust_change_drops_to_an_empty_signed_root() {
    let area = TestArea::new("unsigned-meta-empty-root");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["lift"]));

    // On the clone, someone else tags without a key; then the remote enrolls.
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    assert_success(&area.forklift("b", &["config", "set", "operator.identifier", "bob@forklift"]));
    assert_success(&area.forklift("b", &["tag", "create", "v1.0", "main"]));
    assert_success(&area.forklift("b", &["config", "unset", "operator.identifier"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "c"]));
    assert_success(&area.forklift("c", &["office", "enroll"]));
    assert_success(&area.forklift("c", &["lift"]));
    assert_success(&area.forklift("b", &["lower"]));

    // With no remote head even dropping the change needs a key, to sign the empty root.
    assert_success(&area.forklift("b", &["config", "set", "operator.identifier", "bob@forklift"]));
    let keyless = area.forklift("b", &["lift"]);
    assert!(!keyless.status.success(), "{}", stdout(&keyless));
    let said = stderr(&keyless);
    assert!(
        said.contains("\"forklift profile keygen\"") && said.contains("\"forklift office admit\""),
        "{}",
        said
    );
    assert!(!said.contains("--keep"), "{}", said);
    assert_success(&area.forklift("b", &["config", "unset", "operator.identifier"]));

    let refused = area.forklift("b", &["lift"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    let said = stderr(&refused);
    assert!(
        said.contains("The cell v1.0 ") && said.contains("another operator (bob@forklift)"),
        "{}",
        said
    );
    assert_eq!(remote_pallet_head(&server, "@tags"), None);

    let dropped = area.forklift("b", &["lower", "--keep", "@tags:v1.0=theirs", "--confirm"]);
    assert_success(&dropped);
    let root = area.read_file("b/.forklift/meta/tags").trim().to_string();
    assert_eq!(remote_pallet_head(&server, "@tags"), Some(root));
    assert!(!stdout(&area.forklift("b", &["tag", "list"])).contains("v1.0"));

    let again = area.forklift("b", &["lift"]);
    assert_success(&again);
    assert!(!stdout(&again).contains("@tags"), "{}", stdout(&again));
    let audit = area.forklift("c", &["lower"]);
    assert_success(&audit);
    let audit = area.forklift("c", &["audit", "@tags"]);
    assert_eq!(audit.status.code(), Some(0), "{}{}", stdout(&audit), stderr(&audit));
}

#[test]
fn a_server_refuses_an_anchor_once_its_metadata_moved_past_the_boundary() {
    let area = TestArea::new("unsigned-meta-boundary");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["tag", "create", "v1.0", "main"]));
    assert_success(&area.forklift("a", &["lift"]));

    // The enroll records the remote's heads; another unsigned tag lands on the server after.
    assert_success(&area.forklift(".", &["clone", &server.url, "c"]));
    assert_success(&area.forklift("c", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["tag", "create", "v1.1", "main"]));
    assert_success(&area.forklift("a", &["lift"]));
    let tags = remote_pallet_head(&server, "@tags");

    // The anchor would leave that tag standing unvouched, so the server does not take it.
    let refused = area.forklift("c", &["lift"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(stderr(&refused).contains("@tags"), "{}", stderr(&refused));
    assert_eq!(remote_pallet_head(&server, "@tags"), tags);
    assert!(!area.path("server-root/.forklift/trust").exists(), "the server must hold no anchor");
}

#[test]
fn kv_refuses_readers_under_an_office() {
    let area = TestArea::new("kv-office");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));

    assert!(stdout(&area.forklift("a", &["manifest", "keys"])).contains("No custom metadata"));

    assert_success(&area.forklift("a", &["office", "enroll"]));

    // A reader may not write, though reading stays open to it.
    let reader = keygen_admit_args(&area, "reader@forklift");
    assert_success(&area.forklift(
        "a",
        &["office", "admit", &reader[0], &reader[1], &reader[2], "--role", "reader"],
    ));
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "green"]));

    assert_success(
        &area.forklift("a", &["config", "set", "operator.identifier", "reader@forklift"]),
    );
    let refused = area.forklift("a", &["manifest", "set", "main", "ci", "red"]);
    assert!(!refused.status.success(), "a reader's kv write must be refused");
    assert!(stderr(&refused).contains("reader"), "{}", stderr(&refused));
    let refused = area.forklift("a", &["manifest", "unset", "main", "ci"]);
    assert!(!refused.status.success(), "a reader's kv unset must be refused");
    assert_eq!(stdout(&area.forklift("a", &["manifest", "get", "main", "ci"])).trim(), "green");

    // Nor may it deliver, which writes a pallet and a manifest entry: the target stays put.
    assert_success(&area.forklift("a", &["config", "unset", "operator.identifier"]));
    assert_success(&area.forklift("a", &["pallet", "create", "draft"]));
    area.write_file("a/code.txt", "v2\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "draft work"]));
    let main_head = pallet_head(&area, "a", "main");

    assert_success(
        &area.forklift("a", &["config", "set", "operator.identifier", "reader@forklift"]),
    );
    let refused = area.forklift("a", &["deliver", "main"]);
    assert!(!refused.status.success(), "a reader's deliver must be refused");
    assert!(stderr(&refused).contains("reader cannot deliver"), "{}", stderr(&refused));
    assert_eq!(pallet_head(&area, "a", "main"), main_head, "the target must not move");
}

/// Taking "theirs" drops local changes nobody else holds, so it needs --confirm: without it the
/// lower lists what each "theirs" would drop, refuses with `confirmation_required` and changes
/// nothing. Keeping "ours" loses nothing and needs no --confirm.
#[test]
fn lower_needs_confirm_only_to_take_theirs() {
    let area = TestArea::new("lower-theirs-confirm");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    let subject = parcel_hash(&area, "a", "main");
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "green"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    // Both sides change the same key.
    assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "blue"]));
    assert_success(&area.forklift("b", &["lift"]));
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "violet"]));
    let theirs = format!("@kv:{}/ci=theirs", subject);

    let refused = area.forklift("a", &["--json", "lower", "--keep", &theirs]);
    assert_eq!(refused.status.code(), Some(39), "{}", stdout(&refused));
    let value: serde_json::Value = serde_json::from_str(&stdout(&refused)).unwrap();
    assert_eq!(value["error"]["code"], "confirmation_required", "{}", value);
    assert_eq!(
        value["error"]["details"]["theirs"],
        serde_json::json!([format!("@kv:{}/ci", subject)]),
        "{}",
        value
    );
    assert!(value["error"]["next_step"].as_str().unwrap().contains("--confirm"), "{}", value);
    assert_eq!(
        stdout(&area.forklift("a", &["manifest", "get", "main", "ci"])).trim(),
        "violet",
        "nothing was dropped"
    );

    let human = area.forklift("a", &["lower", "--keep", &theirs]);
    assert_eq!(human.status.code(), Some(39));
    assert!(stdout(&human).contains(&format!("@kv:{}/ci", subject)), "{}", stdout(&human));

    // The way out the refusal names: the same lower with --confirm.
    assert_success(&area.forklift("a", &["lower", "--keep", &theirs, "--confirm"]));
    assert_eq!(stdout(&area.forklift("a", &["manifest", "get", "main", "ci"])).trim(), "blue");

    // Keeping ours needs no --confirm.
    assert_success(&area.forklift("b", &["lower"]));
    assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "red"]));
    assert_success(&area.forklift("b", &["lift"]));
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "amber"]));
    assert_success(&area.forklift("a", &["lower", "--keep", &format!("@kv:{}/ci=ours", subject)]));
    assert_success(&area.forklift("b", &["lower"]));
    assert_eq!(stdout(&area.forklift("b", &["manifest", "get", "main", "ci"])).trim(), "amber");
}

#[test]
fn kv_syncs_replays_disjoint_changes_and_resolves_conflicts_with_keep() {
    let area = TestArea::new("kv-remote");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));

    let subject = parcel_hash(&area, "a", "main");

    // Set, read and lift — @kv rides along with the working pallet.
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "green"]));
    assert_eq!(stdout(&area.forklift("a", &["manifest", "get", "main", "ci"])).trim(), "green");
    let again = area.forklift("a", &["manifest", "set", "main", "ci", "green"]);
    assert_success(&again);
    assert!(stdout(&again).contains("nothing to change"), "{}", stdout(&again));

    let lifted = area.forklift("a", &["lift"]);
    assert_success(&lifted);
    assert!(stdout(&lifted).contains("Lifted the @kv pallet"), "{}", stdout(&lifted));

    // A clone carries it, readable by the full hash too.
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    assert_eq!(stdout(&area.forklift("b", &["manifest", "get", &subject, "ci"])).trim(), "green");

    // Disjoint divergence: B sets one key and lifts, A another without lowering. A's lift is
    // refused for @kv alone, and lowering replays A's change onto the remote's and lifts it.
    assert_success(&area.forklift("b", &["manifest", "set", "main", "from-b", "b"]));
    assert_success(&area.forklift("b", &["lift"]));

    assert_success(&area.forklift("a", &["manifest", "set", "main", "from-a", "a"]));
    let refused = area.forklift("a", &["lift"]);
    assert!(!refused.status.success(), "a diverged @kv lift must be refused");
    assert!(stderr(&refused).contains("lower"), "{}", stderr(&refused));
    // A refusal frame reaching the joined error would print its code as a word of the message.
    assert!(
        !stderr(&refused).contains("remote_ahead"),
        "a meta failure carries no refusal frame: {}",
        stderr(&refused)
    );

    let lowered = area.forklift("a", &["lower"]);
    assert_success(&lowered);
    assert!(stdout(&lowered).contains("Replayed the local @kv changes"), "{}", stdout(&lowered));

    assert_success(&area.forklift("b", &["lower"]));
    for dir in ["a", "b"] {
        let listing = stdout(&area.forklift(dir, &["manifest", "keys", "main"]));
        assert!(
            listing.contains("from-a = a")
                && listing.contains("from-b = b")
                && listing.contains("ci = green"),
            "{}: {}",
            dir,
            listing
        );
    }

    // A conflict: both change the same key. Lowering lifts nothing for @kv and exits 24,
    // naming the path and both sides.
    assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "red"]));
    assert_success(&area.forklift("b", &["lift"]));
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "amber"]));

    let conflicted = area.forklift("a", &["--json", "lower"]);
    assert_eq!(conflicted.status.code(), Some(24), "{}", stdout(&conflicted));
    let value: serde_json::Value = serde_json::from_str(&stdout(&conflicted)).unwrap();
    assert_eq!(value["error"]["code"], "meta_conflict");
    let pallets = &value["error"]["details"]["pallets"];
    assert_eq!(pallets[0]["pallet"], "@kv");
    assert_eq!(pallets[0]["conflicts"][0]["path"], format!("{}/ci", subject));
    assert_eq!(pallets[0]["conflicts"][0]["ours"]["value"], "amber");
    assert_eq!(pallets[0]["conflicts"][0]["theirs"]["value"], "red");
    assert_eq!(
        stdout(&area.forklift("a", &["manifest", "get", "main", "ci"])).trim(),
        "amber",
        "a conflicted lower leaves the local @kv as it was"
    );

    // Keeps that cannot apply are refused: a pallet without resolutions, a malformed side.
    let refused = area.forklift("a", &["lower", "--keep", "@office:main=ours"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("takes no resolutions"), "{}", stderr(&refused));
    let refused = area.forklift("a", &["lower", "--keep", &format!("@kv:{}/ci=mine", subject)]);
    assert!(!refused.status.success());

    // A meta pallet is spelled with its "@", as everywhere else: the bare name is refused and
    // the refusal names the spelling that works, though this keep would otherwise resolve.
    let bare = area.forklift("a", &["lower", "--keep", &format!("kv:{}/ci=ours", subject)]);
    assert!(!bare.status.success(), "a keep naming the pallet without its @ must be refused");
    assert!(
        stderr(&bare).contains(&format!("--keep @kv:{}/ci=ours", subject)),
        "{}",
        stderr(&bare)
    );
    assert_eq!(
        stdout(&area.forklift("b", &["manifest", "get", "main", "ci"])).trim(),
        "red",
        "nothing was lifted for the refused keep"
    );

    // Keeping ours lifts the local value over the remote's.
    let kept = area.forklift("a", &["lower", "--keep", &format!("@kv:{}/ci=ours", subject)]);
    assert_success(&kept);
    assert!(stdout(&kept).contains("Replayed"), "{}", stdout(&kept));
    assert_success(&area.forklift("b", &["lower"]));
    assert_eq!(stdout(&area.forklift("b", &["manifest", "get", "main", "ci"])).trim(), "amber");

    // Keeping theirs takes the remote's value.
    assert_success(&area.forklift("b", &["manifest", "set", "main", "ci", "blue"]));
    assert_success(&area.forklift("b", &["lift"]));
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "violet"]));
    let kept = area
        .forklift("a", &["lower", "--keep", &format!("@kv:{}/ci=theirs", subject), "--confirm"]);
    assert_success(&kept);
    assert_eq!(stdout(&area.forklift("a", &["manifest", "get", "main", "ci"])).trim(), "blue");

    // A keep for a pallet that did not diverge is refused rather than silently ignored.
    let stale = area
        .forklift("a", &["lower", "--keep", &format!("@kv:{}/ci=theirs", subject), "--confirm"]);
    assert!(!stale.status.success(), "a keep with nothing to resolve must be refused");

    // On a pallet only this side moved, theirs drops the change it names and replays the rest.
    assert_success(&area.forklift("a", &["manifest", "set", "main", "drop", "x"]));
    assert_success(&area.forklift("a", &["manifest", "set", "main", "stay", "y"]));
    let kept = area
        .forklift("a", &["lower", "--keep", &format!("@kv:{}/drop=theirs", subject), "--confirm"]);
    assert_success(&kept);
    assert!(stdout(&kept).contains("Replayed"), "{}", stdout(&kept));
    assert!(
        !area.forklift("a", &["manifest", "get", "main", "drop"]).status.success(),
        "the named change is dropped"
    );
    assert_success(&area.forklift("b", &["lower"]));
    assert_eq!(
        stdout(&area.forklift("b", &["manifest", "get", "main", "stay"])).trim(),
        "y",
        "the rest is replayed onto the remote"
    );
    assert!(!area.forklift("b", &["manifest", "get", "main", "drop"]).status.success());

    // Unset removes the key; the log shows every change, newest first.
    assert_success(&area.forklift("a", &["manifest", "unset", "main", "ci"]));
    assert!(!area.forklift("a", &["manifest", "get", "main", "ci"]).status.success());
    let log = stdout(&area.forklift("a", &["manifest", "log", "main", "ci"]));
    let lines: Vec<&str> = log.lines().collect();
    assert!(lines[0].ends_with("removed") && lines[1].ends_with("= blue"), "{}", log);
    assert!(log.contains("= green"), "{}", log);
    assert_success(&area.forklift("a", &["lift"]));
}

#[test]
fn a_conflicted_kv_pallet_does_not_hold_back_the_working_pallet() {
    let area = TestArea::new("kv-isolation");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    area.write_file("a/code.txt", "v1\n");
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "base"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "green"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    let base = parcel_hash(&area, "a", "main");

    // B moves the working pallet and @kv; A changes the same key without lowering.
    area.write_file("b/code.txt", "v2\n");
    assert_success(&area.forklift("b", &["load", "."]));
    assert_success(&area.forklift("b", &["stack", "-m", "second"]));
    assert_success(&area.forklift("b", &["manifest", "set", &base, "ci", "red"]));
    assert_success(&area.forklift("b", &["lift"]));
    assert_success(&area.forklift("a", &["manifest", "set", "main", "ci", "amber"]));

    // The lower still brings the working pallet down, then reports the @kv conflict, naming the
    // head the working pallet lowered to.
    let lowered = area.forklift("a", &["--json", "lower"]);
    assert_eq!(lowered.status.code(), Some(24), "{}{}", stdout(&lowered), stderr(&lowered));
    assert_eq!(area.read_file("a/code.txt"), "v2\n", "the working pallet must lower despite @kv");
    let value: serde_json::Value = serde_json::from_str(&stdout(&lowered)).unwrap();
    assert_eq!(value["error"]["details"]["lowered"]["pallet"], "main");
    assert_eq!(value["error"]["details"]["lowered"]["head"], parcel_hash(&area, "b", "main"));

    let again = area.forklift("a", &["lower"]);
    assert_eq!(again.status.code(), Some(24));
    assert!(
        stdout(&again).contains("ours") && stdout(&again).contains("theirs"),
        "{}",
        stdout(&again)
    );

    // When the working pallet itself fails, its error leads and still names the conflict.
    assert_success(&area.forklift("a", &["pallet", "create", "side"]));
    let failed = area.forklift("a", &["lower"]);
    assert!(!failed.status.success());
    assert_ne!(
        failed.status.code(),
        Some(24),
        "the working pallet's failure outranks the conflict"
    );
    assert!(
        stderr(&failed).contains("no pallet") && stderr(&failed).contains("@kv conflicted"),
        "{}",
        stderr(&failed)
    );
}

/// A bay's working directory holds a `.forklift` folder too, but `forklift-server` neither
/// prepares nor serves one as a warehouse: prepare would fill the bay's folder with warehouse
/// pieces, and serve would hand out a directory that is not a warehouse.
#[test]
fn the_server_neither_prepares_nor_serves_a_bay() {
    let area = TestArea::new("server-bay-root");
    let bay = area.path("bay");
    let forklift = bay.join(".forklift");
    std::fs::create_dir_all(&forklift).unwrap();
    std::fs::write(forklift.join("redirect"), "redirect").unwrap();
    let bay_str = bay.to_str().unwrap();

    let prepared = server_command().args(["prepare", "--root", bay_str]).output().unwrap();
    assert_eq!(
        std::fs::read_dir(&forklift).unwrap().count(),
        1,
        "prepare must create nothing in the bay's folder"
    );
    assert!(stderr(&prepared).contains("belongs to a bay"), "{}", stderr(&prepared));
    assert!(!prepared.status.success());

    // Waited on with a deadline: a server that took the bay for a warehouse would serve it forever.
    let mut serving = server_command()
        .args(["serve", "--root", bay_str, "--addr", "127.0.0.1:0", "--open"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while serving.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > deadline {
            let _ = serving.kill();
            let _ = serving.wait();
            panic!("forklift-server served a bay as a warehouse");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let served = serving.wait_with_output().unwrap();
    assert!(stderr(&served).contains("is a bay's working directory"), "{}", stderr(&served));
    assert!(!served.status.success());
}

// ---- Remote pallets: `lower <pallet>`, `pallet list --remote`, the pallet_not_found refusal ----

/// Warehouse "a" lifts `main` (base.txt), "b" clones it, then "a" lifts `feat` (feat.txt) and
/// stands on main again. "b" has no `feat` ref; returns the remote's feat head.
fn remote_with_a_side_pallet(area: &TestArea, server: &Server) -> String {
    prepare_warehouse(area, "a", &server.url);
    stack_file(area, "a", "base.txt", "base\n");
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));

    assert_success(&area.forklift("a", &["pallet", "create", "feat"]));
    stack_file(area, "a", "feat.txt", "feat v1\n");
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("a", &["shift", "main"]));

    assert!(!area.path("b/.forklift/pallets/feat").exists());
    pallet_head(area, "a", "feat")
}

/// Stack `content` at `path` on `pallet` in "a" and lift it, leaving "a" on main.
fn advance_remote(area: &TestArea, pallet: &str, path: &str, content: &str) {
    assert_success(&area.forklift("a", &["shift", pallet]));
    stack_file(area, "a", path, content);
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("a", &["shift", "main"]));
}

fn json_of(output: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout(output))
        .unwrap_or_else(|_| panic!("{}{}", stdout(output), stderr(output)))
}

// Revert: route a named lower through the working pallet's path → the bay moves onto feat.
#[test]
fn lowering_another_pallet_creates_its_ref_and_leaves_the_bay_alone() {
    let area = TestArea::new("lower-named-create");
    let server = Server::start(&area, None);
    let feat = remote_with_a_side_pallet(&area, &server);

    let position = area.read_file("b/.forklift/position");
    area.write_file("b/base.txt", "unloaded edit\n");

    let lowered = area.forklift("b", &["--json", "lower", "feat"]);
    assert_success(&lowered);
    let value = json_of(&lowered);
    assert_eq!(value["data"]["outcome"], "created", "{}", value);
    assert_eq!(value["data"]["pallet"], "feat", "{}", value);

    assert_eq!(pallet_head(&area, "b", "feat"), feat);
    assert_eq!(area.read_file("b/.forklift/position"), position, "the bay stays where it was");
    assert_eq!(area.read_file("b/base.txt"), "unloaded edit\n", "the bay's files are untouched");
    assert!(!area.path("b/feat.txt").exists());

    area.write_file("b/base.txt", "base\n");
    assert_success(&area.forklift("b", &["shift", "feat"]));
    assert_eq!(area.read_file("b/feat.txt"), "feat v1\n");
}

// Revert: drop the ahead check → the named lower moves b's feat back to the remote's head.
#[test]
fn lowering_another_pallet_fast_forwards_keeps_ahead_and_refuses_diverged() {
    let area = TestArea::new("lower-named-outcomes");
    let server = Server::start(&area, None);
    remote_with_a_side_pallet(&area, &server);
    assert_success(&area.forklift("b", &["lower", "feat"]));

    advance_remote(&area, "feat", "feat.txt", "feat v2\n");
    let lowered = area.forklift("b", &["--json", "lower", "feat"]);
    assert_success(&lowered);
    assert_eq!(json_of(&lowered)["data"]["outcome"], "lowered");
    assert_eq!(pallet_head(&area, "b", "feat"), pallet_head(&area, "a", "feat"));

    let again = area.forklift("b", &["--json", "lower", "feat"]);
    assert_eq!(json_of(&again)["data"]["outcome"], "up_to_date");

    assert_success(&area.forklift("b", &["shift", "feat"]));
    stack_file(&area, "b", "local.txt", "local\n");
    assert_success(&area.forklift("b", &["shift", "main"]));
    let ahead_head = pallet_head(&area, "b", "feat");

    let ahead = area.forklift("b", &["--json", "lower", "feat"]);
    assert_success(&ahead);
    assert_eq!(json_of(&ahead)["data"]["outcome"], "ahead");
    assert_eq!(pallet_head(&area, "b", "feat"), ahead_head);

    advance_remote(&area, "feat", "feat.txt", "feat v3\n");
    let diverged = area.forklift("b", &["--json", "lower", "feat"]);
    assert_eq!(diverged.status.code(), Some(5), "{}{}", stdout(&diverged), stderr(&diverged));
    let value = json_of(&diverged);
    assert_eq!(value["error"]["code"], "diverged");
    assert_eq!(
        value["error"]["next_step"], "forklift shift feat; then forklift lower",
        "{}",
        value
    );
    assert_eq!(pallet_head(&area, "b", "feat"), ahead_head, "a diverged lower moves nothing");
}

// Revert: write the ref before fetching → the failed lower leaves a ref over a missing closure.
#[test]
fn a_named_lower_whose_fetch_fails_leaves_no_ref() {
    let area = TestArea::new("lower-named-fetch-fails");
    let server = Server::start(&area, None);
    let feat = remote_with_a_side_pallet(&area, &server);

    let blob = path_object_hash(&area, "a", &feat, "feat.txt");
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "server-root", &blob))
        .unwrap();

    let failed = area.forklift("b", &["lower", "feat"]);
    assert!(!failed.status.success(), "{}", stdout(&failed));
    assert!(
        !area.path("b/.forklift/pallets/feat").exists(),
        "no ref before the closure is complete"
    );
}

// Revert: report every local head as same → feat/side relations collapse.
#[test]
fn pallet_list_remote_lists_the_remotes_pallets_against_this_warehouse() {
    let area = TestArea::new("pallet-list-remote");
    let server = Server::start(&area, None);
    remote_with_a_side_pallet(&area, &server);
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["pallet", "create", "side"]));
    stack_file(&area, "a", "side.txt", "side v1\n");
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("a", &["shift", "main"]));

    assert_success(&area.forklift("b", &["lower", "feat"]));
    assert_success(&area.forklift("b", &["lower", "side"]));
    stack_file(&area, "b", "local.txt", "local\n");
    advance_remote(&area, "side", "side.txt", "side v2\n");
    assert_success(&area.forklift("a", &["pallet", "create", "fresh"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("a", &["shift", "main"]));

    let pallets_before = std::fs::read_dir(area.path("b/.forklift/pallets")).unwrap().count();
    let objects_before = std::fs::read_dir(area.path("b/.forklift/objects")).unwrap().count();

    let listed = area.forklift("b", &["--json", "pallet", "list", "--remote"]);
    assert_success(&listed);
    let value = json_of(&listed);
    let relation = |name: &str| {
        value["data"]["pallets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap_or_else(|| panic!("no {} in {}", name, value))["relation"]
            .clone()
    };

    assert_eq!(relation("main"), "local_ahead", "{}", value);
    assert_eq!(relation("feat"), "same", "{}", value);
    assert_eq!(relation("side"), "differs", "{}", value);
    assert_eq!(relation("fresh"), "absent", "{}", value);
    assert!(value["data"].get("meta").is_none(), "meta pallets only with --all: {}", value);
    assert!(
        value["data"]["pallets"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| !e["name"].as_str().unwrap().starts_with('@'))
    );

    let all = json_of(&area.forklift("b", &["--json", "pallet", "list", "--remote", "--all"]));
    assert!(
        all["data"]["meta"].as_array().unwrap().iter().any(|e| e["name"] == "@office"),
        "{}",
        all
    );

    assert_eq!(
        std::fs::read_dir(area.path("b/.forklift/pallets")).unwrap().count(),
        pallets_before
    );
    assert_eq!(
        std::fs::read_dir(area.path("b/.forklift/objects")).unwrap().count(),
        objects_before
    );
    assert!(!area.path("b/.forklift/pallets/fresh").exists(), "listing creates no ref");
}

/// The `--json` error document of a failed command, after checking its exit code.
fn refusal_of(output: &Output, exit: i32) -> serde_json::Value {
    assert_eq!(output.status.code(), Some(exit), "{}{}", stdout(output), stderr(output));
    json_of(output)["error"].clone()
}

/// The remote's head of meta pallet `name`, if it has one, read through `dir`'s remote listing.
fn remote_meta_head(area: &TestArea, dir: &str, name: &str) -> Option<String> {
    let listed = json_of(&area.forklift(dir, &["--json", "pallet", "list", "--remote", "--all"]));
    listed["data"]["meta"]
        .as_array()?
        .iter()
        .find(|entry| entry["name"] == name)
        .map(|entry| entry["remote_head"].as_str().unwrap().to_string())
}

// Revert: drop the tombstone arm of `acknowledged_tombstone` → the remote refuses the lift after
// the upload, naming the restore, not "--recreate"; drop the acknowledgement from the creation →
// the remote refuses "--recreate".
#[test]
fn a_pallet_deleted_on_the_remote_is_listed_and_lifts_back_only_acknowledged() {
    let area = TestArea::new("remote-delete-recreate");
    let server = Server::start(&area, None);
    let feat = remote_with_a_side_pallet(&area, &server);
    assert_success(&area.forklift("b", &["lower", "feat"]));

    let deleted = area.forklift("a", &["--json", "pallet", "delete", "feat", "--remote"]);
    assert_success(&deleted);
    let value = json_of(&deleted);
    assert_eq!(value["data"]["head"], feat.as_str(), "{}", value);
    assert_eq!(
        value["data"]["local_head"],
        feat.as_str(),
        "the local pallet is untouched: {}",
        value
    );
    assert!(!area.path("server-root/.forklift/pallets/feat").exists(), "the remote's ref is gone");
    assert_eq!(pallet_head(&area, "a", "feat"), feat, "and the local one stays");
    assert_eq!(value["data"]["already"], false, "{}", value);

    // A rerun, as after a delete whose answer was lost, finds it deleted and reports it done.
    let again = area.forklift("a", &["--json", "pallet", "delete", "feat", "--remote"]);
    assert_success(&again);
    let value = json_of(&again);
    assert_eq!(value["data"]["already"], true, "{}", value);
    assert_eq!(value["data"]["head"], feat.as_str(), "{}", value);

    let listed = json_of(&area.forklift("b", &["--json", "pallet", "list", "--remote"]));
    assert!(
        listed["data"]["pallets"].as_array().unwrap().iter().all(|entry| entry["name"] != "feat"),
        "{}",
        listed
    );
    assert_eq!(listed["data"]["deleted"][0]["name"], "feat", "{}", listed);
    assert_eq!(listed["data"]["deleted"][0]["head"], feat.as_str(), "{}", listed);
    assert_eq!(listed["data"]["deleted"][0]["local_head"], feat.as_str(), "{}", listed);

    let lowered = refusal_of(&area.forklift("b", &["--json", "lower", "feat"]), 29);
    assert!(lowered["message"].as_str().unwrap().contains("was deleted"), "{}", lowered);
    assert_eq!(lowered["next_step"], "forklift pallet restore feat --remote", "{}", lowered);

    // This clone's work descends from the deleted head: "--recreate" re-creates the pallet with it.
    assert_success(&area.forklift("b", &["shift", "feat"]));
    stack_file(&area, "b", "more.txt", "more\n");
    // An office change waits to lift too: the refusal comes before the office uploads.
    let office_before = remote_meta_head(&area, "b", "@office");
    assert_success(&area.forklift("b", &["office", "enroll"]));
    let refused = refusal_of(&area.forklift("b", &["--json", "lift"]), 35);
    assert_eq!(refused["code"], "pallet_deleted_on_remote", "{}", refused);
    assert_eq!(refused["next_step"], "forklift lift --recreate", "{}", refused);
    assert!(!area.path("server-root/.forklift/pallets/feat").exists(), "nothing was lifted");
    assert_eq!(remote_meta_head(&area, "b", "@office"), office_before, "not even the office");

    assert_success(&area.forklift("b", &["lift", "--recreate"]));
    assert_eq!(pallet_head(&area, "server-root", "feat"), pallet_head(&area, "b", "feat"));
    let listed = json_of(&area.forklift("b", &["--json", "pallet", "list", "--remote"]));
    assert!(
        listed["data"].get("deleted").is_none(),
        "the re-creation cleared the tombstone: {}",
        listed
    );
}

// Revert: drop the `--at` check on the live head → the stale pin deletes the newer head; drop it on
// the tombstone → the pin to another head reports done; print no head in the human listing → its
// assertion fails.
#[test]
fn a_remote_delete_pinned_with_at_deletes_only_that_head() {
    let area = TestArea::new("remote-delete-at");
    let server = Server::start(&area, None);
    let read = remote_with_a_side_pallet(&area, &server);
    advance_remote(&area, "feat", "feat.txt", "feat v2\n");
    let now = pallet_head(&area, "server-root", "feat");
    assert_ne!(read, now);

    let listed = area.forklift("b", &["pallet", "list", "--remote"]);
    assert_success(&listed);
    assert!(
        stdout(&listed).contains(&format!("  feat at {} (not here;", now)),
        "{}",
        stdout(&listed)
    );

    // Pinned to the head read before someone lifted: refused, nothing sent.
    let refused = refusal_of(
        &area.forklift("b", &["--json", "pallet", "delete", "feat", "--remote", "--at", &read]),
        28,
    );
    assert_eq!(refused["code"], "remote_ahead", "{}", refused);
    assert_eq!(refused["next_step"], "forklift pallet list --remote", "{}", refused);
    let message = refused["message"].as_str().unwrap();
    assert!(message.contains(&format!("is at {}, not at {}", now, read)), "{}", message);
    assert!(
        message.contains("\"forklift pallet delete feat --remote --at <head>\""),
        "{}",
        message
    );
    assert!(
        !message.contains(&format!("--at {}", now)),
        "no ready-made delete of a head nobody looked at: {}",
        message
    );
    assert_eq!(pallet_head(&area, "server-root", "feat"), now, "the remote's pallet is untouched");

    let deleted =
        area.forklift("b", &["--json", "pallet", "delete", "feat", "--remote", "--at", &now]);
    assert_success(&deleted);
    assert_eq!(json_of(&deleted)["data"]["head"], now.as_str());
    assert_eq!(json_of(&deleted)["data"]["already"], false);
    assert!(!area.path("server-root/.forklift/pallets/feat").exists());

    // A pinned rerun, as after a lost answer, finds it deleted at that head: done.
    let again =
        area.forklift("b", &["--json", "pallet", "delete", "feat", "--remote", "--at", &now]);
    assert_success(&again);
    assert_eq!(json_of(&again)["data"]["already"], true);

    // Pinned to a head the deletion did not keep: refused, whoever deleted it.
    let other = refusal_of(
        &area.forklift("b", &["--json", "pallet", "delete", "feat", "--remote", "--at", &read]),
        35,
    );
    assert_eq!(other["code"], "pallet_deleted_on_remote", "{}", other);
    assert_eq!(other["next_step"], "forklift pallet list --remote", "{}", other);
    assert!(
        other["message"]
            .as_str()
            .unwrap()
            .contains(&format!("is deleted at {}, not at {}", now, read)),
        "{}",
        other
    );

    let malformed =
        area.forklift("b", &["pallet", "delete", "feat", "--remote", "--at", &now[..12]]);
    assert!(
        !malformed.status.success() && stderr(&malformed).contains("takes a pallet's full head"),
        "{}",
        stderr(&malformed)
    );
    let local = area.forklift("a", &["pallet", "delete", "feat", "--at", &now]);
    assert!(
        !local.status.success() && stderr(&local).contains("so it takes \"--remote\""),
        "{}",
        stderr(&local)
    );
    assert_eq!(
        pallet_head(&area, "a", "feat"),
        now,
        "\"--at\" without \"--remote\" deletes nothing here"
    );
}

// Revert: pass an unframed delete error on as it is → it names neither the head nor the pinned
// rerun.
#[test]
fn a_remote_delete_of_unknown_fate_names_its_head_and_the_pinned_rerun() {
    let area = TestArea::new("remote-delete-unknown");
    let server = Server::start(&area, None);
    let feat = remote_with_a_side_pallet(&area, &server);

    let body = "the storage is busy";
    let proxy = InterceptingProxy::start_seeing(&server.url, move |_, head| {
        head.starts_with("DELETE").then(|| format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(), body
        ).into_bytes())
    });
    assert_success(&area.forklift("a", &["config", "set", "remote.url", &proxy.url]));

    let failed = area.forklift("a", &["pallet", "delete", "feat", "--remote"]);
    assert!(!failed.status.success(), "{}", stdout(&failed));
    let said = stderr(&failed);
    assert!(said.contains(&format!("The delete was for \"feat\" at {}.", feat)), "{}", said);
    assert!(said.contains(&format!("\"forklift pallet delete feat --remote --at {}\" runs this delete again at that head only", feat)), "{}", said);
    assert_eq!(
        pallet_head(&area, "server-root", "feat"),
        feat,
        "the proxy answered for the remote"
    );
}

// Revert: send no tombstone with the remote restore → the remote refuses it; offer "--recreate" to
// work that does not descend → the remote refuses that lift instead of the client.
#[test]
fn a_stale_clone_restores_a_pallet_deleted_on_the_remote_rather_than_re_creating_it() {
    let area = TestArea::new("remote-delete-restore");
    let server = Server::start(&area, None);
    let feat = remote_with_a_side_pallet(&area, &server);
    assert_success(&area.forklift("a", &["pallet", "delete", "feat", "--remote"]));

    // "b" never lowered "feat": its own "feat" starts from main, which the deleted head descends from.
    assert_success(&area.forklift("b", &["pallet", "create", "feat"]));
    stack_file(&area, "b", "other.txt", "other\n");
    for args in [&["--json", "lift"][..], &["--json", "lift", "--recreate"]] {
        let refused = refusal_of(&area.forklift("b", args), 35);
        assert_eq!(
            refused["next_step"], "forklift pallet restore feat --remote",
            "{:?}: {}",
            args, refused
        );
        assert!(refused["message"].as_str().unwrap().contains("does not descend"), "{}", refused);
    }

    let restored = area.forklift("b", &["--json", "pallet", "restore", "feat", "--remote"]);
    assert_success(&restored);
    assert_eq!(json_of(&restored)["data"]["head"], feat.as_str());
    assert_eq!(
        pallet_head(&area, "server-root", "feat"),
        feat,
        "the remote has it back at the deleted head"
    );

    let again = area.forklift("b", &["pallet", "restore", "feat", "--remote"]);
    assert!(
        !again.status.success() && stderr(&again).contains("is not deleted"),
        "{}{}",
        stdout(&again),
        stderr(&again)
    );
    let named = area.forklift("b", &["pallet", "create", "feat", "--remote"]);
    assert_eq!(named.status.code(), Some(2), "a usage error: {}", stderr(&named));
    assert!(stderr(&named).contains("unexpected argument '--remote'"), "{}", stderr(&named));
}

// Revert: send `Retry-After` on every 503 → the client waits the damage out, retrying, well past
// the bound below → red. Revert: classify the code like any other remote refusal → the next step
// is the operator's command alone, with no word of whose it is → red.
#[test]
fn a_lift_to_a_remote_whose_tombstones_are_damaged_names_its_operator_and_does_not_retry() {
    let area = TestArea::new("remote-tombstones-damaged");
    let server = Server::start(&area, None);
    prepare_warehouse(&area, "a", &server.url);
    stack_file(&area, "a", "base.txt", "base\n");
    assert_success(&area.forklift("a", &["lift"]));
    std::fs::write(area.path("server-root/.forklift/tombstones"), b"\xff\xfe not a list").unwrap();
    stack_file(&area, "a", "more.txt", "more\n");

    let started = std::time::Instant::now();
    let refused = refusal_of(&area.forklift("a", &["--json", "lift"]), 55);

    assert!(
        started.elapsed() < std::time::Duration::from_secs(8),
        "no retry: {:?}",
        started.elapsed()
    );
    assert_eq!(refused["code"], "tombstones_damaged", "{}", refused);
    let next_step = refused["next_step"].as_str().unwrap();
    assert!(next_step.starts_with("Ask the remote's operator"), "{}", refused);
    assert!(
        next_step.contains("forklift-server tombstone repair --root <warehouse>"),
        "{}",
        refused
    );
    assert!(
        !next_step.contains(&*area.path("server-root").to_string_lossy()),
        "no server path: {}",
        refused
    );
    let message = refused["message"].as_str().unwrap();
    assert!(message.contains("list of deleted pallets"), "{}", refused);
    assert!(
        !message.contains(&*area.path("server-root").to_string_lossy()),
        "no server path: {}",
        refused
    );
}

// Revert: drop the capability check → the delete is sent, and reaches the server behind the proxy.
#[test]
fn a_remote_whose_handshake_lists_no_tombstones_is_never_sent_a_delete() {
    let area = TestArea::new("remote-delete-unsupported");
    let server = Server::start(&area, None);
    let feat = remote_with_a_side_pallet(&area, &server);
    let main = pallet_head(&area, "a", "main");

    // The handshake an older head sends: no "tombstones".
    let handshake = serde_json::json!({
        "protocol": forklift_core::model::remote::PROTOCOL_VERSION,
        "default_pallet": "main",
        "pallets": { "main": main, "feat": feat },
        "trust": null,
    })
    .to_string();
    let deletes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&deletes);
    let proxy = InterceptingProxy::start_seeing(&server.url, move |path, head| {
        if head.starts_with("DELETE") {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }

        path.ends_with("/v1/warehouse").then(|| format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            handshake.len(), handshake
        ).into_bytes())
    });
    assert_success(&area.forklift("a", &["config", "set", "remote.url", &proxy.url]));

    for verb in ["delete", "restore"] {
        let refused = area.forklift("a", &["pallet", verb, "feat", "--remote"]);
        assert!(!refused.status.success(), "{}", stdout(&refused));
        assert!(
            stderr(&refused).contains("does not support deleting pallets"),
            "{}",
            stderr(&refused)
        );
    }
    assert_eq!(deletes.load(std::sync::atomic::Ordering::SeqCst), 0, "nothing was sent");
    assert!(area.path("server-root/.forklift/pallets/feat").exists());
}

// Revert: walk only the handshake's live pallets in the delete's containment → the local delete
// refuses work the remote still keeps under its tombstone.
#[test]
fn a_local_delete_counts_work_the_remote_keeps_under_a_tombstone_as_held() {
    let area = TestArea::new("remote-delete-containment");
    let server = Server::start(&area, None);
    remote_with_a_side_pallet(&area, &server);
    assert_success(&area.forklift("b", &["lower", "feat"]));
    assert_success(&area.forklift("a", &["pallet", "delete", "feat", "--remote"]));

    let deleted = area.forklift("b", &["--json", "pallet", "delete", "feat"]);
    assert_success(&deleted);
    assert_eq!(json_of(&deleted)["data"]["contained_by"], "the remote", "{}", stdout(&deleted));
}

// Revert: name `pallet create` whatever the remote → the remote warehouse's next step is not lower.
#[test]
fn a_missing_pallet_is_a_coded_refusal_naming_lower_only_with_a_remote() {
    let area = TestArea::new("pallet-not-found");
    let server = Server::start(&area, None);
    remote_with_a_side_pallet(&area, &server);
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("b", &["lower"]));

    for args in [
        &["shift", "nope"][..],
        &["consolidate", "nope"],
        &["audit", "nope"],
        &["haul", "open", "--target", "nope", "--source", "main", "--title", "t"],
        &["haul", "open", "--target", "main", "--source", "nope", "--title", "t"],
    ] {
        let mut json = vec!["--json"];
        json.extend_from_slice(args);
        let refused = area.forklift("b", &json);
        assert_eq!(
            refused.status.code(),
            Some(29),
            "{:?}: {}{}",
            args,
            stdout(&refused),
            stderr(&refused)
        );
        let value = json_of(&refused);
        assert_eq!(value["error"]["code"], "pallet_not_found", "{:?}: {}", args, value);
        assert_eq!(value["error"]["next_step"], "forklift lower nope", "{:?}: {}", args, value);
    }

    let refused = area.forklift("b", &["--json", "audit", "@haul"]);
    assert_eq!(refused.status.code(), Some(29), "{}{}", stdout(&refused), stderr(&refused));
    assert_eq!(
        json_of(&refused)["error"]["next_step"],
        "forklift lower",
        "a bare lower syncs meta pallets"
    );

    std::fs::create_dir_all(area.path("solo")).unwrap();
    assert_success(&area.forklift("solo", &["prepare"]));
    stack_file(&area, "solo", "x.txt", "x\n");
    let refused = area.forklift("solo", &["--json", "shift", "nope"]);
    assert_eq!(refused.status.code(), Some(29), "{}{}", stdout(&refused), stderr(&refused));
    let value = json_of(&refused);
    assert_eq!(value["error"]["next_step"], "forklift pallet create nope", "{}", value);
    assert!(!value["error"]["message"].as_str().unwrap().contains("lower"), "{}", value);
}

// Revert: list every remote pallet in the refusal → "@office" is named.
#[test]
fn lowering_a_pallet_the_remote_lacks_names_only_user_pallets() {
    let area = TestArea::new("lower-named-missing");
    let server = Server::start(&area, None);
    remote_with_a_side_pallet(&area, &server);
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));

    let refused = area.forklift("b", &["lower", "nope"]);
    assert!(!refused.status.success());
    let message = stderr(&refused);
    assert!(message.contains("feat") && message.contains("pallet list --remote"), "{}", message);
    assert!(!message.contains('@'), "{}", message);
    assert!(
        !message.contains("FIRST CONTACT"),
        "refused before the remote's trust is adopted: {}",
        message
    );

    let refused = area.forklift("b", &["--json", "lower", "nope"]);
    assert_eq!(refused.status.code(), Some(29), "{}{}", stdout(&refused), stderr(&refused));
    let value = json_of(&refused);
    assert_eq!(
        (value["error"]["code"].as_str(), value["error"]["next_step"].as_str()),
        (Some("pallet_not_found"), Some("forklift pallet list --remote")),
        "{}",
        value
    );

    // A pin the remote fails is refused as such, not as the remote's missing pallet.
    let pinned = area.forklift("b", &["--json", "lower", "nope", "--expect", &"0".repeat(64)]);
    assert!(!pinned.status.success());
    assert_ne!(json_of(&pinned)["error"]["code"], "pallet_not_found", "{}", stdout(&pinned));

    // The current pallet the remote lacks is the same condition, with the remedy at that site.
    assert_success(&area.forklift("b", &["pallet", "create", "local-only"]));
    let bare = area.forklift("b", &["--json", "lower"]);
    assert_eq!(bare.status.code(), Some(29), "{}{}", stdout(&bare), stderr(&bare));
    assert_eq!(json_of(&bare)["error"]["next_step"], "forklift lift");
}

// Revert: judge only the handshake's pin before the missing-pallet refusal → it reports the
// other warehouse's pallet list instead of its changed anchor.
#[test]
fn lowering_a_missing_pallet_from_a_remote_with_another_anchor_refuses_the_anchor() {
    let area = TestArea::new("lower-named-missing-anchor");
    let server = Server::start(&area, None);
    remote_with_a_side_pallet(&area, &server);
    // B enrolls an anchor of its own before A publishes one, so the remote's is a different one —
    // unpinned, the handshake alone does not tell them apart.
    assert_success(&area.forklift("b", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));

    let refused = area.forklift("b", &["--json", "lower", "nope"]);
    trust_changed_details(&refused);
}

// Revert: drop the unborn-bay check → the lower creates feat under the bay standing on it.
#[test]
fn a_named_lower_does_not_create_a_pallet_a_bay_stands_on_unborn() {
    let area = TestArea::new("lower-named-unborn-bay");
    let server = Server::start(&area, None);
    remote_with_a_side_pallet(&area, &server);

    let bay_dir = area.path("b-bay");
    assert_success(&area.forklift("b", &["bay", "add", "w", bay_dir.to_str().unwrap()]));
    // No command puts a bay on an unborn pallet other than a fresh warehouse's first, so the
    // position is written by hand.
    let position = area.read_file("b/.forklift/bays/w/position");
    let header = position.lines().next().unwrap();
    std::fs::write(
        area.path("b/.forklift/bays/w/position"),
        forklift_core::util::record_utils::with_digest(
            format!("{}\nfeat\n\n", header).into_bytes(),
        ),
    )
    .unwrap();

    let refused = area.forklift("b", &["lower", "feat"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(
        stderr(&refused).contains("Bay \"w\" stands on pallet \"feat\""),
        "{}",
        stderr(&refused)
    );
    assert!(!area.path("b/.forklift/pallets/feat").exists());
}

// Revert: let the named lower re-point the bay → the other bay's stack is not behind.
#[test]
fn a_bay_on_a_pallet_another_bay_lowered_is_behind_until_it_shifts() {
    let area = TestArea::new("lower-named-other-bay");
    let server = Server::start(&area, None);
    remote_with_a_side_pallet(&area, &server);
    assert_success(&area.forklift("b", &["lower", "feat"]));

    let bay_dir = area.path("b-bay");
    assert_success(&area.forklift("b", &["bay", "add", "w", bay_dir.to_str().unwrap()]));
    assert_success(&area.forklift("b-bay", &["shift", "feat"]));

    advance_remote(&area, "feat", "feat.txt", "feat v2\n");
    assert_success(&area.forklift("b", &["lower", "feat"]));
    assert_eq!(area.read_file("b-bay/feat.txt"), "feat v1\n");

    area.write_file("b-bay/other.txt", "other\n");
    assert_success(&area.forklift("b-bay", &["load", "."]));
    let behind = area.forklift("b-bay", &["stack", "-m", "behind"]);
    assert_eq!(behind.status.code(), Some(26), "{}{}", stdout(&behind), stderr(&behind));
    assert!(stderr(&behind).contains("forklift shift feat"), "{}", stderr(&behind));

    forklift_core::util::file_utils::remove_file(bay_dir.join("other.txt")).unwrap();
    assert_success(&area.forklift("b-bay", &["load", "."]));
    assert_success(&area.forklift("b-bay", &["shift", "feat"]));
    assert_eq!(area.read_file("b-bay/feat.txt"), "feat v2\n");
}

// Revert: send `lower <current>` down the named path → the bay's files stay at v1.
#[test]
fn lowering_the_current_pallet_by_name_is_a_bare_lower() {
    let area = TestArea::new("lower-named-current");
    let server = Server::start(&area, None);
    remote_with_a_side_pallet(&area, &server);

    advance_remote(&area, "main", "base.txt", "base v2\n");
    let lowered = area.forklift("b", &["--json", "lower", "main"]);
    assert_success(&lowered);
    assert_eq!(json_of(&lowered)["data"]["outcome"], "lowered");
    assert_eq!(area.read_file("b/base.txt"), "base v2\n", "the bay moves with its pallet");
}

// Revert: fetch the named pallet unscoped → src/web arrives before the expand.
#[test]
fn a_sparse_warehouse_lowers_another_pallet_within_scope_and_expand_widens_it() {
    let area = TestArea::new("lower-named-sparse");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "dev", &server.url);
    area.write_file("dev/src/api/a.txt", "api v1\n");
    area.write_file("dev/src/web/w.txt", "web v1\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "base"]));
    assert_success(&area.forklift("dev", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "sparse", "--only", "src/api"]));

    assert_success(&area.forklift("dev", &["pallet", "create", "feat"]));
    area.write_file("dev/src/web/w.txt", "web v2 on feat\n");
    assert_success(&area.forklift("dev", &["load", "."]));
    assert_success(&area.forklift("dev", &["stack", "-m", "feat edits web"]));
    assert_success(&area.forklift("dev", &["lift"]));
    let feat = pallet_head(&area, "dev", "feat");
    let web_blob = path_object_hash(&area, "dev", &feat, "src/web/w.txt");

    assert_success(&area.forklift("sparse", &["lower", "feat"]));
    assert_eq!(pallet_head(&area, "sparse", "feat"), feat);
    assert!(!object_present(&area, "sparse", &web_blob), "the out-of-scope change stays sealed");

    assert_success(&area.forklift("sparse", &["scope", "fetch", "src/web"]));
    assert!(
        object_present(&area, "sparse", &web_blob),
        "scope fetch widens the lowered pallet's history too"
    );
}

// Revert: skip the remote ask in the delete's containment → the lowered pallet refuses without
// "--force".
#[test]
fn a_lowered_pallet_the_remote_holds_deletes_without_force() {
    let area = TestArea::new("delete-remote-held");
    let server = Server::start(&area, None);
    let feat = remote_with_a_side_pallet(&area, &server);
    assert_success(&area.forklift("b", &["lower", "feat"]));

    let deleted = area.forklift("b", &["--json", "pallet", "delete", "feat"]);
    assert_success(&deleted);
    let value = json_of(&deleted);
    assert_eq!(value["data"]["contained_by"], "the remote", "{}", value);
    assert_eq!(value["data"]["head"], feat.as_str(), "{}", value);
    assert!(!area.path("b/.forklift/pallets/feat").exists());

    // Work the remote does not hold is refused.
    assert_success(&area.forklift("b", &["undo"]));
    assert_success(&area.forklift("b", &["shift", "feat"]));
    stack_file(&area, "b", "local.txt", "local\n");
    assert_success(&area.forklift("b", &["shift", "main"]));
    let refused = area.forklift("b", &["pallet", "delete", "feat"]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("Neither does the remote"), "{}", stderr(&refused));
}

#[test]
fn scope_prune_keeps_unlifted_history_behind_a_deleted_pallet_for_its_undo() {
    let area = TestArea::new("scope-prune-deleted");
    let _server = sparse_with_docs(&area);

    assert_success(&area.forklift("sparse", &["pallet", "create", "side"]));
    std::fs::write(area.path("sparse/docs/guide.md"), "guide on side, never lifted\n").unwrap();
    assert_success(&area.forklift("sparse", &["load", "."]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "side docs edit"]));
    let head = pallet_head(&area, "sparse", "side");
    let blob = path_object_hash(&area, "sparse", &head, "docs/guide.md");
    assert_success(&area.forklift("sparse", &["shift", "main"]));
    assert_success(&area.forklift("sparse", &["pallet", "delete", "side", "--force"]));

    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));
    let pruned = area.forklift("sparse", &["--json", "scope", "prune", "--confirm", "docs"]);
    assert_success(&pruned);
    let report = json_of(&pruned);
    assert!(report["data"]["kept_for_deleted"].as_u64().unwrap() > 0, "{}", report);
    assert!(object_present(&area, "sparse", &blob), "the deleted pallet's unlifted work is kept");

    assert_success(&area.forklift("sparse", &["undo"]));
    assert_eq!(pallet_head(&area, "sparse", "side"), head);
}

// A pallet whose ref file is lost and whose copy stands holds its unlifted work in a class of its
// own: no ref names it, so the report points at heal, never at lifting. Red-first: the sentence and
// the field did not exist before.
#[test]
fn scope_prune_keeps_the_unlifted_history_a_lost_refs_copy_names_and_points_at_heal() {
    let area = TestArea::new("scope-prune-copy");
    let _server = sparse_with_docs(&area);

    assert_success(&area.forklift("sparse", &["pallet", "create", "side"]));
    std::fs::write(area.path("sparse/docs/guide.md"), "guide on side, never lifted\n").unwrap();
    assert_success(&area.forklift("sparse", &["load", "."]));
    assert_success(&area.forklift("sparse", &["stack", "-m", "side docs edit"]));
    let head = pallet_head(&area, "sparse", "side");
    let blob = path_object_hash(&area, "sparse", &head, "docs/guide.md");
    assert_success(&area.forklift("sparse", &["shift", "main"]));
    assert_success(&area.forklift("sparse", &["scope", "narrow", "docs"]));
    forklift_core::util::file_utils::remove_file(area.path("sparse/.forklift/pallets/side"))
        .unwrap();
    assert!(area.path("sparse/.forklift/pallets-copy/side").is_file(), "the copy stands");

    let pruned = area.forklift("sparse", &["scope", "prune", "--confirm", "docs"]);
    assert_success(&pruned);
    let said = stdout(&pruned);
    assert!(said.contains(
        "object(s) were kept because they belong to history that only the copy of a pallet's ref names, where the ref itself \
        is missing, so there is no ref to lift. \"forklift heal\" rebuilds such a pallet from its copy, or says why it cannot."
    ), "{}", said);
    assert!(!said.contains("Lift that work"), "{}", said);
    assert!(object_present(&area, "sparse", &blob), "the copy's unlifted work is kept");

    // Run again, the plan counts the same keeps.
    let again = area.forklift("sparse", &["--json", "scope", "prune", "--confirm", "docs"]);
    assert_success(&again);
    let report = json_of(&again);
    assert!(report["data"]["kept_for_copies"].as_u64().unwrap() > 0, "{}", report);
    assert_eq!(report["data"]["kept_unlifted"], 0, "{}", report);
    assert_eq!(report["data"]["unlifted_pallets"], serde_json::json!([]), "{}", report);
}

// A remote whose trust changed is not asked what it holds: the delete refuses before reading its
// heads, which still name the pallet's head.
#[test]
fn a_delete_refuses_a_remote_whose_trust_changed_instead_of_asking_it() {
    let area = TestArea::new("delete-remote-regenesis");
    let _server = regenesis_on_remote(&area, |server| {
        assert_success(&area.forklift("a", &["pallet", "create", "feat"]));
        stack_file(&area, "a", "feat.txt", "feat v1\n");
        assert_success(&area.forklift("a", &["lift"]));
        assert_success(&area.forklift("a", &["shift", "main"]));
        assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "root"]));
        assert_success(&area.forklift("b", &["lower", "feat"]));
    });

    let refused = area.forklift("b", &["pallet", "delete", "feat"]);
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(stderr(&refused).contains("CHANGED"), "{}", stderr(&refused));
    assert!(stderr(&refused).contains("nothing was deleted"), "{}", stderr(&refused));
    assert!(area.path("b/.forklift/pallets/feat").exists());
}

/// The message of a `history_unverified` refusal under `--json`: exit 34, the error document on
/// stdout.
#[track_caller]
fn history_unverified_message(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(34), "{}{}", stdout(output), stderr(output));
    let value: serde_json::Value = serde_json::from_str(&stdout(output)).unwrap();
    assert_eq!(value["error"]["code"], "history_unverified", "{}", value);
    value["error"]["message"].as_str().unwrap().to_string()
}

/// The message of a refused clone whose cause is `history_unverified`: a clone reports
/// any failure as `clone_incomplete` (exit 30), keeping what it fetched for a resume.
#[track_caller]
fn franchise_history_unverified_message(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(30), "{}{}", stdout(output), stderr(output));
    let value: serde_json::Value = serde_json::from_str(&stdout(output)).unwrap();
    assert_eq!(value["error"]["details"]["cause_code"], "history_unverified", "{}", value);
    value["error"]["message"].as_str().unwrap().to_string()
}

/// A remote whose main was signed under an anchor, then stripped of both its anchor and its
/// office, and moved by an anchorless client "c" to an unsigned parcel. "b" cloned while it
/// was whole, so it holds the anchor and stands at the signed head.
struct StrippedRemote {
    server: Server,
    /// The signed head "b" stands at.
    signed: String,
    /// The unsigned head the remote now serves for main.
    forged: String,
    /// The stripped files and what they held, to put the anchor and office back.
    stripped: Vec<(PathBuf, Vec<u8>)>,
}

impl StrippedRemote {
    fn new(area: &TestArea) -> StrippedRemote {
        let server = Server::start(area, None);

        prepare_warehouse(area, "a", &server.url);
        stack_file(area, "a", "code.txt", "v1\n");
        stack_file(area, "a", "lib/util.txt", "util\n");
        assert_success(&area.forklift("a", &["office", "enroll"]));
        stack_file(area, "a", "code.txt", "v2\n");
        assert_success(&area.forklift("a", &["lift"]));

        assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
        assert!(area.path("b/.forklift/trust").is_file());
        let signed = pallet_head(area, "b", "main");

        let trust = area.path("server-root/.forklift/trust");
        // The office ref and its copy.
        let office: Vec<PathBuf> = walk(&area.path("server-root/.forklift"))
            .into_iter()
            .filter(|entry| entry.file_name().is_some_and(|name| name == "office"))
            .collect();
        assert_eq!(office.len(), 2, "{:?}", office);

        let mut stripped = Vec::new();
        for path in [trust, area.path("server-root/.forklift/trust-copy")].into_iter().chain(office)
        {
            stripped.push((path.clone(), std::fs::read(&path).unwrap()));
            forklift_core::util::file_utils::remove_file(&path).unwrap();
        }

        // An anchorless client lifts an unsigned parcel, and the anchorless server takes it.
        assert_success(&area.forklift(".", &["clone", &server.url, "c"]));
        assert!(!area.path("c/.forklift/trust").exists());
        stack_file(area, "c", "code.txt", "forged\n");
        assert_success(&area.forklift("c", &["lift"]));
        let forged = pallet_head(area, "c", "main");
        assert_eq!(remote_pallet_head(&server, "main"), Some(forged.clone()));

        StrippedRemote { server, signed, forged, stripped }
    }

    /// Put the stripped anchor and office back: the remote serves its anchor again, over a main
    /// that does not verify against it.
    fn restore(&self) {
        for (path, bytes) in &self.stripped {
            std::fs::write(path, bytes).unwrap();
        }
    }
}

/// Whether an interrupted operation's marker stands in a warehouse under the area.
fn operation_standing(area: &TestArea, dir: &str) -> bool {
    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path(dir));
    forklift_core::util::operation_utils::read().unwrap().is_some()
}

/// A warehouse holding an anchor takes nothing a stripped remote serves past it: a lower of the
/// working pallet refuses before its first durable record, leaving the ref, the working files and
/// no operation marker behind, and so does a lower of a pallet by name. Its step, and that of the
/// lift, which sends nothing, says an anchor that reached the remote was removed there, since a
/// stripped remote looks like one that never took it. Revert: let `verify_take` return the
/// preconditions before judging, and the lower fast-forwards b to the forged parcel.
#[test]
fn a_lower_refuses_history_a_stripped_remote_serves_and_takes_nothing() {
    let area = TestArea::new("take-stripped-lower");
    let remote = StrippedRemote::new(&area);

    let refused = area.forklift("b", &["--json", "lower"]);
    let message = history_unverified_message(&refused);
    assert!(message.contains("carries no signature"), "{}", message);
    let value: serde_json::Value = serde_json::from_str(&stdout(&refused)).unwrap();
    assert_eq!(
        value["error"]["next_step"],
        new_clone_step(&remote.server.url).as_str(),
        "the step says a removed anchor is reported"
    );
    let lifted = area.forklift("b", &["lift"]);
    assert!(stderr(&lifted).contains(&new_clone_step(&remote.server.url)), "{}", stderr(&lifted));
    assert!(!area.path("server-root/.forklift/trust").exists(), "the lift sent no anchor");
    assert!(message.contains(&remote.forged), "{}", message);
    assert!(message.contains("Nothing was taken."), "{}", message);
    assert_eq!(pallet_head(&area, "b", "main"), remote.signed);
    assert_eq!(area.read_file("b/code.txt"), "v2\n");
    assert!(!operation_standing(&area, "b"), "a refused take raises no operation");

    assert_success(&area.forklift("b", &["pallet", "create", "side"]));
    let named = area.forklift("b", &["--json", "lower", "main"]);
    history_unverified_message(&named);
    assert_eq!(pallet_head(&area, "b", "main"), remote.signed);
    assert_eq!(area.read_file("b/code.txt"), "v2\n");

    // Nor does a warehouse that never held an anchor stop taking from one that never had one.
    assert_success(&area.forklift(".", &["clone", &remote.server.url, "d"]));
    assert_eq!(pallet_head(&area, "d", "main"), remote.forged);
    assert_success(&area.forklift("c", &["lower"]));
}

/// What a refused lower fetched is in the store, but adopting it by hash refuses the same way:
/// a pallet created at it, and a lift whose auto-merge would take it, whose remote serves its
/// anchor again, so its step is the audit. Revert: the same mutation of `verify_take`, and the
/// pallet create makes the pallet at the forged parcel. Revert: read every handshake as serving no
/// anchor → the auto-merge's step names a new clone.
#[test]
fn a_take_by_hash_or_by_auto_merge_refuses_unverified_history() {
    let area = TestArea::new("take-stripped-hash");
    let remote = StrippedRemote::new(&area);

    history_unverified_message(&area.forklift("b", &["--json", "lower"]));
    assert!(
        object_present(&area, "b", &remote.forged),
        "the refused lower fetched the forged parcel"
    );

    let created = area.forklift("b", &["--json", "pallet", "create", "forged", &remote.forged]);
    let message = history_unverified_message(&created);
    assert!(message.contains("was not moved to it"), "{}", message);
    assert!(!area.path("b/.forklift/pallets/forged").exists());

    // With the anchor back, the lift finds the remote ahead under the same anchor and office.
    remote.restore();
    stack_file(&area, "b", "other.txt", "local\n");
    let local = pallet_head(&area, "b", "main");
    let lifted = area.forklift("b", &["--json", "lift"]);
    history_unverified_message(&lifted);
    let value: serde_json::Value = serde_json::from_str(&stdout(&lifted)).unwrap();
    assert_eq!(
        value["error"]["next_step"],
        "Run \"forklift audit\" where this history came from, and take it only once that passes.",
        "a remote serving an anchor is not sent to a new clone"
    );
    assert_eq!(pallet_head(&area, "b", "main"), local);
    assert_eq!(area.read_file("b/code.txt"), "v2\n");
    assert_eq!(remote_pallet_head(&remote.server, "main"), Some(remote.forged.clone()));
}

/// At first contact the anchor a remote serves is checked against what it serves before anything
/// is installed: a clone, a sparse one, and a lower in a warehouse holding no anchor refuse,
/// and leave no anchor, office or pallet behind. Revert: the same mutation of `verify_take`, and
/// the clone installs the anchor over the forged main.
#[test]
fn first_contact_refuses_history_that_does_not_verify_against_the_served_anchor() {
    let area = TestArea::new("take-first-contact");
    let remote = StrippedRemote::new(&area);
    assert_success(&area.forklift(".", &["clone", &remote.server.url, "e"]));
    remote.restore();

    let franchised = area.forklift(".", &["--json", "clone", &remote.server.url, "d"]);
    let message = franchise_history_unverified_message(&franchised);
    assert!(message.contains("the trust anchor the remote serves"), "{}", message);
    assert!(!area.path("d/.forklift/trust").exists(), "no anchor installed");
    assert!(!area.path("d/.forklift/pallets/main").exists(), "no pallet adopted");
    assert!(
        !walk(&area.path("d/.forklift"))
            .iter()
            .any(|entry| entry.starts_with(area.path("d/.forklift/meta"))),
        "no office or other meta pallet adopted"
    );

    let sparse = area.forklift(".", &["--json", "clone", &remote.server.url, "s", "--only", "lib"]);
    franchise_history_unverified_message(&sparse);
    assert!(!area.path("s/.forklift/trust").exists(), "no anchor installed");

    // "e" cloned the stripped remote, so it holds no anchor and stands at the forged head;
    // the restored anchor does not vouch for it, and a lower installs nothing.
    let lowered = area.forklift("e", &["--json", "lower"]);
    history_unverified_message(&lowered);
    assert!(!area.path("e/.forklift/trust").exists(), "no anchor installed");
    assert!(
        !walk(&area.path("e/.forklift"))
            .iter()
            .any(|entry| entry.file_name().is_some_and(|name| name == "office")),
        "no office installed"
    );
}

/// A partial client lowering a post-enrollment pallet whose unsigned pre-enrollment ancestry is
/// bounded only by another pallet's boundary head fetches that boundary and takes it; the take
/// then audits clean and leaves nothing for heal. A remote that cannot serve the boundary refuses,
/// naming it. Revert: let `verify_take` refuse a gap without fetching, and `lower y` refuses.
#[test]
fn a_partial_client_fetches_the_trust_boundary_it_lacks() {
    let area = TestArea::new("take-boundary-gap");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    stack_file(&area, "a", "code.txt", "v1\n");
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift("a", &["pallet", "create", "side"]));
    stack_file(&area, "a", "code.txt", "s1\n");
    let s1 = pallet_head(&area, "a", "side");
    stack_file(&area, "a", "code.txt", "s2\n");
    let s2 = pallet_head(&area, "a", "side");
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift("a", &["shift", "main"]));
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift("a", &["pallet", "create", "y", &s1]));
    stack_file(&area, "a", "code.txt", "y\n");
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    assert!(!object_present(&area, "b", &s2), "the clone did not fetch side");
    assert_success(&area.forklift("b", &["lower", "y"]));
    assert_success(&area.forklift("b", &["audit", "y"]));
    let healed = area.forklift("b", &["heal"]);
    assert_success(&healed);
    assert!(stdout(&healed).contains("Nothing to heal"), "{}", stdout(&healed));

    // A remote that no longer holds the boundary head cannot vouch for y.
    assert_success(&area.forklift(".", &["clone", &server.url, "c"]));
    forklift_core::util::file_utils::remove_file(object_store_path(&area, "server-root", &s2))
        .unwrap();
    let refused = area.forklift("c", &["--json", "lower", "y"]);
    let message = history_unverified_message(&refused);
    assert!(message.contains(&s2), "{}", message);
    assert!(!area.path("c/.forklift/pallets/y").exists());
}

/// Work stacked here before the remote enrolled is not vouched for by the anchor a later lower
/// installs: the install records it, and a take never skips its history as a known-verified head.
/// A head the anchor does vouch for stays known. Revert: let a held take count every local head as
/// known, and `pallet create copy` adopts the unsigned head.
#[test]
fn an_anchor_taken_from_a_remote_does_not_vouch_for_local_work_it_never_saw() {
    let area = TestArea::new("take-unvouched-local");
    let server = Server::start(&area, None);

    prepare_warehouse(&area, "a", &server.url);
    stack_file(&area, "a", "code.txt", "v1\n");
    assert_success(&area.forklift("a", &["lift"]));
    let base = pallet_head(&area, "a", "main");

    assert_success(&area.forklift(".", &["clone", &server.url, "w"]));
    assert_success(&area.forklift("w", &["pallet", "create", "feature"]));
    stack_file(&area, "w", "code.txt", "local\n");
    let local = pallet_head(&area, "w", "feature");
    assert_success(&area.forklift("w", &["shift", "main"]));

    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));

    let lowered = area.forklift("w", &["lower"]);
    assert_success(&lowered);
    assert!(
        stderr(&lowered).contains("Adopted the remote's trust anchor")
            || stdout(&lowered).contains("Adopted the remote's trust anchor"),
        "{}{}",
        stdout(&lowered),
        stderr(&lowered)
    );
    // The command says which pallet it could not vouch for, and only that one.
    let warning = stderr(&lowered);
    assert!(warning.contains("pallet(s) \"feature\""), "{}", warning);
    assert!(!warning.contains("\"main\""), "{}", warning);
    let recorded = area.read_file("w/.forklift/unvouched-heads");
    assert!(recorded.contains(&local), "{}", recorded);
    assert!(!recorded.contains(&base), "{}", recorded);

    let refused = area.forklift("w", &["--json", "pallet", "create", "copy", &local]);
    let message = history_unverified_message(&refused);
    assert!(message.contains(&local), "{}", message);
    assert!(!area.path("w/.forklift/pallets/copy").exists());

    assert_success(&area.forklift("w", &["pallet", "create", "kept", &base]));
}

/// Stand an interrupted lower of b's main from `from` to `to` — interrupted after it wrote the
/// files and before it wrote the ref, so b holds `to`'s files with the ref and position at `from` —
/// recording the office its take was verified against: the one b holds, or another.
fn interrupt_lower(area: &TestArea, from: &str, to: &str, office_moved: bool) {
    use forklift_core::util::operation_utils::{Operation, OperationKind};
    use forklift_core::util::pallet_utils::{BayPosition, OfficePrecondition, RefPreconditions};
    use forklift_core::util::{audit_utils, object_utils, operation_utils, pallet_utils};

    let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("b"));
    let (_, office) = audit_utils::verified_local_trust().unwrap().expect("b holds an anchor");
    pallet_utils::update_pallet_head("main", Some(to), from, &RefPreconditions::NONE).unwrap();
    pallet_utils::write_position(&BayPosition::new("main", Some(from.to_string()))).unwrap();

    let mut operation = Operation::new(
        OperationKind::Lower,
        BayPosition::new("main", Some(from.to_string())),
        Some(object_utils::load_parcel(from).unwrap().tree_hash),
        BayPosition::new("main", Some(to.to_string())),
    );
    operation.target_tree = Some(object_utils::load_parcel(to).unwrap().tree_hash);
    operation.expected = Some(from.to_string());
    let preconditions = office.preconditions();
    operation.office = match office_moved {
        true => OfficePrecondition::At(Some("0".repeat(64))),
        false => preconditions.office,
    };
    operation.anchor = preconditions.anchor;
    operation_utils::raise(&operation).unwrap();
    operation_utils::forget_raised_for_tests();
}

/// Heal rolls an interrupted lower forward only under the office and anchor its take was verified
/// against: with the office it recorded still standing it finishes the take, and with the office
/// moved since it undoes it. Revert: let heal's roll-forward write with no preconditions, and the
/// moved office is rolled forward too.
#[test]
fn heal_finishes_an_interrupted_lower_only_under_the_office_it_was_verified_against() {
    let area = TestArea::new("take-heal");
    let server = Server::start(&area, None);
    prepare_warehouse(&area, "a", &server.url);
    stack_file(&area, "a", "code.txt", "v1\n");
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "b"]));
    let from = pallet_head(&area, "b", "main");

    stack_file(&area, "a", "code.txt", "v2\n");
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift("b", &["lower"]));
    let to = pallet_head(&area, "b", "main");

    for (office_moved, head, content) in [(false, &to, "v2\n"), (true, &from, "v1\n")] {
        assert_success(&area.forklift("b", &["shift", "main"]));
        interrupt_lower(&area, &from, &to, office_moved);
        assert!(operation_standing(&area, "b"));

        let healed = area.forklift("b", &["heal"]);
        assert_success(&healed);
        assert!(!operation_standing(&area, "b"));
        assert_eq!(
            &pallet_head(&area, "b", "main"),
            head,
            "office moved: {}; {}",
            office_moved,
            stdout(&healed)
        );
        assert_eq!(area.read_file("b/code.txt"), content, "office moved: {}", office_moved);
    }
}

/// "a", an admin, holding a worker's lifted `feat` and the worker's open haul of it, with main
/// diverged so merging `feat` conflicts. Returns the server, the haul id and the worker's head.
fn worker_feat(area: &TestArea) -> (Server, String, String) {
    area.write_file("tokens.toml", &operators_file(&[("w-token", "worker@forklift")]));
    let server = Server::start_with_tokens(area, Some("root"), "tokens.toml");

    prepare_warehouse(area, "a", &server.url);
    assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
    stack_file(area, "a", "code.txt", "v1\n");
    assert_success(&area.forklift("a", &["office", "enroll"]));
    let worker = keygen_admit_args(area, "worker@forklift");
    assert_success(&area.forklift("a", &["office", "admit", &worker[0], &worker[1], &worker[2]]));
    assert_success(&area.forklift("a", &["lift"]));

    assert_success(&area.forklift(".", &["clone", &server.url, "b", "--token", "w-token"]));
    assert_success(
        &area.forklift("b", &["config", "set", "operator.identifier", "worker@forklift"]),
    );
    assert_success(&area.forklift("b", &["pallet", "create", "feat"]));
    stack_file(area, "b", "code.txt", "worker\n");
    assert_success(&area.forklift("b", &["lift"]));
    assert_success(&area.forklift("b", &["shift", "main"]));
    let id = open_haul(area, "b", "Worker");
    assert_success(&area.forklift("b", &["lift"]));
    let worked = pallet_head(area, "b", "feat");

    // a takes both while the worker's key is trusted.
    assert_success(&area.forklift("a", &["lower", "feat"]));
    assert_success(&area.forklift("a", &["lower"]));
    stack_file(area, "a", "code.txt", "admin\n");

    (server, id, worked)
}

/// Retire the worker's key as compromised in "a", once a holds no head at the worker's parcel —
/// the haul, closed meanwhile, would keep `feat` — so the distrust boundary does not hold it.
fn retire_worker_beyond_feat(area: &TestArea, id: &str) {
    assert_success(&area.forklift("a", &["haul", "close", id]));
    assert_success(&area.forklift("a", &["pallet", "delete", "feat"]));

    let list = stdout(&area.forklift("a", &["office", "list"]));
    let worker_key_id = list
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with("key "))
        .and_then(|line| line.split_whitespace().nth(1))
        .expect("office list shows the worker's key")
        .to_string();
    assert_success(
        &area.forklift("a", &["office", "retire", &worker_key_id, "--compromised", "--offline"]),
    );
}

/// A merge signed here makes the merged history this warehouse's, so the stack completing a
/// conflicted consolidation judges the merged head under the office it signs under, not the one
/// the consolidation began under: a worker's parcel, vouched for then, refuses once the worker's
/// key is retired with a boundary that does not hold it. Revert: drop the stack's re-verify, and
/// the stack signs the merge.
#[test]
fn a_conflicted_consolidation_is_judged_under_the_office_its_stack_signs_under() {
    let area = TestArea::new("take-compromised-stack");
    let (_server, id, worked) = worker_feat(&area);
    let main = pallet_head(&area, "a", "main");

    let consolidated = area.forklift("a", &["consolidate", "feat"]);
    assert_success(&consolidated);
    assert!(stdout(&consolidated).contains("conflict: code.txt"), "{}", stdout(&consolidated));
    retire_worker_beyond_feat(&area, &id);

    area.write_file("a/code.txt", "resolved\n");
    assert_success(&area.forklift("a", &["load", "code.txt"]));
    let stacked = area.forklift("a", &["--json", "stack", "-m", "resolved"]);
    let message = history_unverified_message(&stacked);
    assert!(message.contains(&worked), "{}", message);
    assert!(message.contains("Nothing was stacked."), "{}", message);
    assert_eq!(pallet_head(&area, "a", "main"), main);
}

/// A haul merge judges the proposed head before merging anything: the worker's parcel refuses
/// once the worker's key is retired with a boundary that does not hold it. Revert: drop haul
/// merge's verify, and the merge goes ahead.
#[test]
fn a_haul_merge_refuses_a_head_its_office_does_not_vouch_for() {
    let area = TestArea::new("take-compromised-haul");
    let (_server, id, worked) = worker_feat(&area);
    let main = pallet_head(&area, "a", "main");

    retire_worker_beyond_feat(&area, &id);
    assert_success(&area.forklift("a", &["haul", "reopen", &id]));
    let merged = area.forklift("a", &["--json", "haul", "consolidate", &id]);
    let message = history_unverified_message(&merged);
    assert!(message.contains(&worked), "{}", message);
    assert_eq!(pallet_head(&area, "a", "main"), main);
    assert_eq!(area.read_file("a/code.txt"), "admin\n");
}

/// At first contact the office a remote serves is verified against the anchor it serves before
/// anything is installed: an anchor from another warehouse over this one's office refuses, and
/// leaves no anchor or office behind. Revert: drop `prepare_remote_trust`'s office-chain check,
/// and the clone installs the foreign anchor.
#[test]
fn first_contact_refuses_an_office_its_served_anchor_does_not_root() {
    let area = TestArea::new("take-foreign-anchor");
    let server = Server::start(&area, None);
    prepare_warehouse(&area, "a", &server.url);
    stack_file(&area, "a", "code.txt", "v1\n");
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["lift"]));

    // Another warehouse enrolls an office of its own; its anchor replaces the remote's.
    prepare_warehouse(&area, "x", "http://127.0.0.1:1");
    stack_file(&area, "x", "code.txt", "x\n");
    assert_success(&area.forklift("x", &["office", "enroll", "--offline"]));
    std::fs::copy(area.path("x/.forklift/trust"), area.path("server-root/.forklift/trust"))
        .unwrap();

    let franchised = area.forklift(".", &["--json", "clone", &server.url, "d"]);
    let message = franchise_history_unverified_message(&franchised);
    assert!(message.contains("The office history"), "{}", message);
    assert!(!area.path("d/.forklift/trust").exists(), "no anchor installed");
    assert!(
        !walk(&area.path("d/.forklift"))
            .iter()
            .any(|entry| entry.starts_with(area.path("d/.forklift/meta"))),
        "no office installed"
    );
}

/// An anchored remote whose default pallet is unborn still clones: there is no history to
/// judge, so the anchor and office are installed and the pallet starts unborn.
#[test]
fn an_anchored_remote_with_an_unborn_default_pallet_franchises() {
    let area = TestArea::new("take-unborn");
    let server = Server::start(&area, None);
    prepare_warehouse(&area, "a", &server.url);
    stack_file(&area, "a", "code.txt", "v1\n");
    assert_success(&area.forklift("a", &["office", "enroll"]));
    assert_success(&area.forklift("a", &["pallet", "create", "feature"]));
    stack_file(&area, "a", "code.txt", "feature\n");
    assert_success(&area.forklift("a", &["lift"]));
    assert_eq!(remote_pallet_head(&server, "main"), None);

    let franchised = area.forklift(".", &["clone", &server.url, "b"]);
    assert_success(&franchised);
    assert!(stdout(&franchised).contains("starts unborn"), "{}", stdout(&franchised));
    assert!(area.path("b/.forklift/trust").is_file());
    assert_success(&area.forklift("b", &["lower", "feature"]));
}

fn walk(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}

// Heal of a partial warehouse whose origin record or sealed record is damaged (FORK-451).

/// The step a refusal names to record `server`'s URL as the origin again, split into its arguments.
fn move_step(server_url: &str) -> (String, Vec<String>) {
    let url = server_url.trim_end_matches('/').to_string();
    (format!("forklift remote move {}", url), vec!["remote".to_string(), "move".to_string(), url])
}

/// Damage `directory`'s origin record: delete it, or put bytes in it that are not a URL.
fn damage_origin(area: &TestArea, directory: &str, damage: &str) {
    let origin = area.path(&format!("{}/.forklift/origin", directory));
    match damage {
        "missing" => forklift_core::util::file_utils::remove_file(&origin).unwrap(),
        _ => std::fs::write(&origin, b"\xff\xfe\x00").unwrap(),
    }
}

/// Delete `directory`'s sealed record, as a lost file would.
fn lose_sealed_record(area: &TestArea, directory: &str) {
    forklift_core::util::file_utils::remove_file(
        area.path(&format!("{}/.forklift/sealed", directory)),
    )
    .unwrap();
}

/// Delete `hash`'s loose file from `directory`'s store.
fn lose_object_in(area: &TestArea, directory: &str, hash: &str) {
    forklift_core::util::file_utils::remove_file(object_store_path(area, directory, hash)).unwrap();
}

/// The hashes a `heal --json` run reports re-sealed, from a success or from a refusal's details.
fn resealed_of(output: &Output) -> Vec<String> {
    let json = json_of(output);
    let report = if json["ok"] == true { &json["data"] } else { &json["error"]["details"] };
    report["resealed"]
        .as_array()
        .map(|hashes| hashes.iter().map(|hash| hash.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

/// The notes of a `heal --json` run, from a success or from a refusal's details.
fn heal_notes(output: &Output) -> Vec<String> {
    let json = json_of(output);
    let report = if json["ok"] == true { &json["data"] } else { &json["error"]["details"] };
    report["notes"]
        .as_array()
        .map(|notes| notes.iter().map(|note| note.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

/// The older parcels' roots of a cache clone of [`three_signed_parcels`], which the clone holds
/// by hash in its sealed record, sorted.
fn sealed_older_roots(area: &TestArea, directory: &str, head: &str) -> Vec<String> {
    let history = history_with_roots(area, "a", head);
    let tip_root = history[0].1.clone();
    let mut older: Vec<String> = history[1..]
        .iter()
        .map(|(_, root)| root.clone())
        .filter(|root| *root != tip_root)
        .collect();
    older.sort();
    older.dedup();
    for root in &older {
        assert!(
            !object_held(area, directory, root) && recorded(area, directory, root),
            "{} is held by hash",
            root
        );
    }
    older
}

/// A cache whose origin record is missing, or damaged, refuses a lift as `non_origin_remote`, and the
/// step it names is a move to the configured remote, runnable as written: once run, the lift goes
/// through. With no remote configured either, the error names the recorded origin when it reads.
///
/// Revert: keep the `<url>` placeholder in the step → the step is not the runnable move; read a
/// damaged record as a plain error → the code is `error`, with no step.
#[test]
fn a_cache_whose_origin_record_is_lost_names_a_move_that_lets_a_lift_through() {
    let area = TestArea::new("origin-lost-lift");
    let (server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let (step, args) = move_step(&server.url);

    for damage in ["missing", "damaged"] {
        damage_origin(&area, "cached", damage);
        area.write_file("cached/src/code.txt", &format!("{}\n", damage));
        assert_success(&area.forklift("cached", &["load", "."]));
        assert_success(&area.forklift("cached", &["stack", "-m", damage]));

        let refused = refusal_of(&area.forklift("cached", &["--json", "lift"]), 11);
        assert_eq!(refused["code"], "non_origin_remote", "{}: {}", damage, refused);
        assert!(
            refused["next_step"].as_str().unwrap().contains(&format!("\"{}\"", step)),
            "{}: {}",
            damage,
            refused
        );
        assert_eq!(
            refused["message"].as_str().unwrap().contains("cannot be read"),
            damage == "damaged",
            "{}",
            refused
        );

        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        assert_success(&area.forklift("cached", &args));
        assert_success(&area.forklift("cached", &["lift"]));
    }

    assert_success(&area.forklift("cached", &["config", "unset", "remote.url"]));
    let refused = refusal_of(&area.forklift("cached", &["--json", "lift"]), 1);
    let message = refused["message"].as_str().unwrap();
    assert!(
        message.contains(&format!(
            "\"forklift config set remote.url {}\"",
            server.url.trim_end_matches('/')
        )),
        "{}",
        refused
    );
}

/// Bare `remote` reports a missing or damaged origin record of a cache as the block a dialling
/// command meets, with its move, and succeeds; `heal` with nothing lost refuses as
/// `non_origin_remote`, after its own repairs, naming the same move, never exit 0.
///
/// Revert: let `remote` read the damaged record as an error → it fails; drop heal's origin check →
/// heal exits 0 over a cache that cannot fetch.
#[test]
fn remote_and_heal_report_a_lost_origin_record_of_a_cache() {
    let area = TestArea::new("origin-lost-heal");
    let (server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let (step, args) = move_step(&server.url);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();

    for damage in ["missing", "damaged"] {
        damage_origin(&area, "cached", damage);

        let shown = area.forklift("cached", &["--json", "remote"]);
        assert_success(&shown);
        let report = &json_of(&shown)["data"];
        assert_eq!(report["origin"], serde_json::Value::Null, "{}: {}", damage, report);
        assert_eq!(report["blocked"]["code"], "non_origin_remote", "{}: {}", damage, report);
        assert!(
            report["blocked"]["next_step"].as_str().unwrap().contains(&step),
            "{}: {}",
            damage,
            report
        );

        let healed = refusal_of(&area.forklift("cached", &["--json", "heal"]), 11);
        assert_eq!(healed["code"], "non_origin_remote", "{}: {}", damage, healed);
        assert!(healed["next_step"].as_str().unwrap().contains(&step), "{}: {}", damage, healed);
        assert!(healed["details"].is_object(), "the run's report is carried: {}", healed);

        assert_success(&area.forklift("cached", &args));
        assert_success(&area.forklift("cached", &["heal"]));
    }
}

/// With the origin record missing and the sealed record lost too, heal refuses as `objects_lost`,
/// re-sealing nothing, and a note names the move that records the origin again; once it is run,
/// heal re-seals what the origin holds and exits 0.
///
/// Revert: drop the note → it names no move; let the origin refusal win → the code is
/// `non_origin_remote` over lost objects.
#[test]
fn heal_names_the_move_when_the_origin_and_sealed_records_are_both_lost() {
    let area = TestArea::new("origin-and-sealed-lost");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let older = sealed_older_roots(&area, "cached", &head);
    damage_origin(&area, "cached", "missing");
    lose_sealed_record(&area, "cached");
    let (step, args) = move_step(&server.url);

    let output = area.forklift("cached", &["--json", "heal"]);
    let refused = refusal_of(&output, 58);
    assert_eq!(refused["code"], "objects_lost", "{}", refused);
    assert!(resealed_of(&output).is_empty(), "{}", refused);
    assert!(
        heal_notes(&output).iter().any(|note| note.contains(&format!("\"{}\"", step))),
        "{}",
        refused
    );

    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    assert_success(&area.forklift("cached", &args));
    let healed = area.forklift("cached", &["--json", "heal"]);
    assert_success(&healed);
    assert_eq!(resealed_of(&healed), older);
}

/// A cache whose sealed record was lost reads its sealed absences as lost; heal re-seals each one
/// the origin's held history reaches, exits 0, and a later read refills it from the origin.
///
/// Revert: skip the re-seal → heal refuses as `objects_lost`.
#[test]
fn heal_reseals_what_the_origin_holds_after_the_sealed_record_is_lost() {
    let area = TestArea::new("sealed-lost-reseal");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let older = sealed_older_roots(&area, "cached", &head);
    let oldest = history_with_roots(&area, "a", &head)[2].0.clone();
    lose_sealed_record(&area, "cached");

    let healed = area.forklift("cached", &["--json", "heal"]);
    assert_success(&healed);
    assert_eq!(resealed_of(&healed), older);
    for root in &older {
        assert!(recorded(&area, "cached", root), "{} is recorded again", root);
    }

    let shown = area.forklift("cached", &["show", &format!("{}:src/code.txt", oldest)]);
    assert_success(&shown);
    assert_eq!(stdout(&shown), "one\n");
    assert_success(&area.forklift("cached", &["audit"]));
}

/// A sealed record cut on a frame boundary reads as a shorter valid record, but what the cut drops
/// is not lost silently: the dropped hash reads as a lost object, and heal re-seals it, exactly
/// that one, from the origin's held history.
///
/// Revert: skip the re-seal → heal refuses as `objects_lost`.
#[test]
fn a_sealed_record_cut_on_a_frame_boundary_reads_as_lost_and_heal_reseals_the_cut() {
    let area = TestArea::new("sealed-frame-cut");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let older = sealed_older_roots(&area, "cached", &head);
    assert!(older.len() >= 2, "a frame must stay behind the cut: {:?}", older);
    assert_record_is(&area, "cached", &older.iter().map(String::as_str).collect::<Vec<_>>());

    // One frame per hash, so the cut drops the last whole frame and keeps the others.
    use forklift_core::util::sealed_utils::{self, SealOp};
    let path = area.path("cached/.forklift/sealed");
    let mut bytes = sealed_utils::header_bytes();
    for root in &older {
        bytes.extend(sealed_utils::encode_frame(SealOp::Record, root).unwrap());
    }
    let last = older.last().unwrap();
    let cut = bytes.len() - sealed_utils::encode_frame(SealOp::Record, last).unwrap().len();
    std::fs::write(&path, &bytes[..cut]).unwrap();

    for root in &older {
        assert_eq!(recorded(&area, "cached", root), root != last, "{} after the cut", root);
    }
    let refused = refusal_of(&area.forklift("cached", &["--json", "audit"]), 1);
    let message = refused["message"].as_str().unwrap();
    assert!(
        message.contains(&format!("{} is missing", last)),
        "the cut reads as lost: {}",
        refused
    );
    assert!(message.contains("forklift heal"), "{}", refused);

    let healed = area.forklift("cached", &["--json", "heal"]);
    assert_success(&healed);
    assert_eq!(resealed_of(&healed), vec![last.clone()]);
    for root in &older {
        assert!(recorded(&area, "cached", root), "{} is recorded again", root);
    }
    let cut_parcel =
        history_with_roots(&area, "a", &head).into_iter().find(|(_, root)| root == last).unwrap().0;
    assert_success(&area.forklift("cached", &["show", &format!("{}:src/code.txt", cut_parcel)]));
    assert_success(&area.forklift("cached", &["audit"]));
}

/// A cache behind a collaborator's lift holds none of the origin's live heads, but its record of
/// earlier held heads names its own, which the origin confirms it still reaches: heal walks from
/// there and re-seals what the lost sealed record held.
///
/// Revert: walk only the origin's live heads → nothing is met and heal refuses as `objects_lost`.
#[test]
fn heal_reseals_from_a_confirmed_earlier_head_behind_a_collaborators_lift() {
    let area = TestArea::new("sealed-lost-behind");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let older = sealed_older_roots(&area, "cached", &head);

    for version in ["four", "five"] {
        area.write_file("a/src/code.txt", &format!("{}\n", version));
        assert_success(&area.forklift("a", &["load", "."]));
        assert_success(&area.forklift("a", &["stack", "-m", version]));
    }
    assert_success(&area.forklift("a", &["lift"]));
    let live = pallet_head(&area, "server-root", "main");
    assert!(!object_held(&area, "cached", &live), "the cache does not hold the origin's live head");
    lose_sealed_record(&area, "cached");

    let healed = area.forklift("cached", &["--json", "heal"]);
    assert_success(&healed);
    assert_eq!(resealed_of(&healed), older);
}

/// What the origin's held history does not reach stays lost, even when the server's store holds it
/// as an interrupted upload would leave it: a blob only unlifted local work names, copied into the
/// server's store and deleted from the cache's. Heal refuses as `objects_lost` over it, re-seals
/// nothing, asks the origin only for its handshake and its holds, and its walk descends no absent
/// tree (the older roots are absent, held by hash).
///
/// Revert: seal every lost absent object → the blob is re-sealed; descend an absent tree → the walk
/// cannot finish and says so.
#[test]
fn heal_leaves_lost_what_only_unlifted_work_reaches_and_reads_no_object_for_it() {
    let area = TestArea::new("sealed-unlifted-lost");
    let (server, head) = three_signed_parcels(&area);
    let seen = Seen::franchise(&area, &server);
    sealed_older_roots(&area, "cached", &head);

    area.write_file("cached/src/local.txt", "local\n");
    assert_success(&area.forklift("cached", &["load", "."]));
    assert_success(&area.forklift("cached", &["stack", "-m", "local"]));
    let local_root =
        history_with_roots(&area, "cached", &pallet_head(&area, "cached", "main"))[0].1.clone();
    let local =
        file_of(&area, "cached", &subtree_of(&area, "cached", &local_root, "src"), "local.txt");

    let on_server = object_store_path(&area, "server-root", &local);
    std::fs::create_dir_all(on_server.parent().unwrap()).unwrap();
    std::fs::copy(object_store_path(&area, "cached", &local), &on_server).unwrap();
    lose_object_in(&area, "cached", &local);
    // The working file no longer holds it, so heal cannot store it again from there.
    area.write_file("cached/src/local.txt", "changed\n");
    seen.clear();

    let output = area.forklift("cached", &["--json", "heal"]);
    let refused = refusal_of(&output, 58);
    assert_eq!(refused["code"], "objects_lost", "{}", refused);
    assert!(refused["message"].as_str().unwrap().contains(&local), "{}", refused);
    assert!(resealed_of(&output).is_empty(), "{}", refused);
    assert!(!recorded(&area, "cached", &local));
    assert!(
        !heal_notes(&output).iter().any(|note| note.contains("could not finish")),
        "{:?}",
        heal_notes(&output)
    );

    let paths = seen.paths.lock().unwrap().clone();
    assert!(paths.iter().any(|path| path.ends_with("/v1/warehouse")), "{:?}", paths);
    assert!(
        paths.iter().all(|path| path.ends_with("/v1/warehouse") || path.starts_with("/v1/holds")),
        "only the handshake and the holds are asked: {:?}",
        paths
    );
}

/// Content the origin's host withholds is never re-sealed, though its held history reaches it: a
/// blob the cache read before it was withheld, then lost. Heal records it unavailable instead, as a
/// fetch would have: it cannot tell a copy this cache lost from a lost entry of that record.
///
/// Revert: drop heal's re-record → the blob stays lost (exit 58). The re-seal's own withheld filter
/// is not falsifiable here, since the re-record runs first and leaves the blob no longer lost.
#[test]
fn heal_never_reseals_content_the_origin_withholds() {
    let area = TestArea::new("sealed-withheld");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let (oldest, oldest_root) = history_with_roots(&area, "a", &head)[2].clone();
    assert_success(&area.forklift("cached", &["show", &format!("{}:src/code.txt", oldest)]));
    let one =
        file_of(&area, "cached", &subtree_of(&area, "cached", &oldest_root, "src"), "code.txt");

    let withheld = server_command()
        .args([
            "withhold",
            "add",
            "--root",
            area.path("server-root").to_str().unwrap(),
            &one,
            "--statement",
            "Removed on request",
        ])
        .output()
        .unwrap();
    assert_success(&withheld);
    lose_object_in(&area, "cached", &one);

    let output = area.forklift("cached", &["--json", "heal"]);
    assert_success(&output);
    let healed = json_of(&output);
    assert_eq!(healed["data"]["recorded_unavailable"], serde_json::json!([one]), "{}", healed);
    assert!(!resealed_of(&output).contains(&one), "{}", healed);
    assert!(!recorded(&area, "cached", &one));
}

/// A chunk only a withheld recipe names is never re-sealed: the walk does not descend a recipe the
/// origin's host withholds, though the cache holds it.
///
/// Revert: descend withheld recipes → the chunk is re-sealed.
#[test]
fn heal_never_reseals_a_chunk_only_a_withheld_recipe_names() {
    let area = TestArea::new("sealed-withheld-recipe");
    let (server, _) = three_signed_parcels(&area);
    area.write_large_file("a/big.bin", 451, CHUNK_THRESHOLD + 4096);
    assert_success(&area.forklift("a", &["load", "."]));
    assert_success(&area.forklift("a", &["stack", "-m", "big"]));
    assert_success(&area.forklift("a", &["lift"]));
    let head = pallet_head(&area, "server-root", "main");
    let root = history_with_roots(&area, "a", &head)[0].1.clone();

    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let recipe = file_of(&area, "cached", &root, "big.bin");
    let chunks = {
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("cached"));
        forklift_core::util::object_utils::recipe_chunk_hashes(&recipe).unwrap()
    };
    let chunk = chunks[0].clone();
    assert!(object_held(&area, "cached", &recipe) && object_held(&area, "cached", &chunk));

    let withheld = server_command()
        .args([
            "withhold",
            "add",
            "--root",
            area.path("server-root").to_str().unwrap(),
            &recipe,
            "--statement",
            "Removed on request",
        ])
        .output()
        .unwrap();
    assert_success(&withheld);
    lose_object_in(&area, "cached", &chunk);
    // The working file no longer holds it, so heal cannot store it again from there.
    area.write_file("cached/big.bin", "changed\n");

    let output = area.forklift("cached", &["--json", "heal"]);
    let refused = refusal_of(&output, 58);
    assert!(refused["message"].as_str().unwrap().contains(&chunk), "{}", refused);
    assert!(!resealed_of(&output).contains(&chunk), "{}", refused);
    assert!(!recorded(&area, "cached", &chunk));
}

/// Meta history is fetched and kept whole, never sealed, so a lost `@office` tree is never
/// re-sealed, though the origin holds the office pallet: here the root of the office's earlier
/// parcel, which the office record does not read, so the check for lost objects stays whole.
///
/// Revert: walk the origin's meta pallet heads too, and drop the local meta exclusion → the tree
/// is re-sealed (either one alone keeps it out).
#[test]
fn heal_never_reseals_lost_office_content() {
    let area = TestArea::new("sealed-office");
    let (server, _) = three_signed_parcels(&area);
    let worker = keygen_admit_args(&area, "worker@forklift");
    assert_success(&area.forklift("a", &["office", "admit", &worker[0], &worker[1], &worker[2]]));
    assert_success(&area.forklift("a", &["lift"]));
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));

    let earlier_root = {
        let _scope = forklift_core::globals::StorageRootScope::enter(&area.path("cached"));
        let office = forklift_core::util::pallet_utils::all_pallet_refs()
            .unwrap()
            .into_iter()
            .find(|(pallet, _)| {
                pallet.namespace != forklift_core::util::pallet_utils::PalletNamespace::User
            })
            .map(|(_, head)| head)
            .unwrap();
        let head = forklift_core::util::object_utils::load_parcel(&office).unwrap();
        let earlier = forklift_core::util::object_utils::load_parcel(&head.parents[0]).unwrap();
        assert_ne!(earlier.tree_hash, head.tree_hash);
        earlier.tree_hash
    };
    lose_object_in(&area, "cached", &earlier_root);

    let output = area.forklift("cached", &["--json", "heal"]);
    let refused = refusal_of(&output, 58);
    assert!(refused["message"].as_str().unwrap().contains(&earlier_root), "{}", refused);
    assert_eq!(
        refused["details"]["objects_lost"]["degraded_sources"],
        serde_json::Value::Null,
        "{}",
        refused
    );
    assert!(!resealed_of(&output).contains(&earlier_root), "{}", refused);
    assert!(!recorded(&area, "cached", &earlier_root));
}

/// With the origin unreachable, heal re-seals nothing, says the origin did not answer, and names
/// running heal again; once the origin answers, that step heals.
///
/// Revert: treat no response as a refusal → the step is not `forklift heal`.
#[test]
fn heal_with_the_origin_unreachable_names_itself_and_seals_nothing() {
    let area = TestArea::new("sealed-unreachable");
    let (mut server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let older = sealed_older_roots(&area, "cached", &head);
    lose_sealed_record(&area, "cached");

    server.stop();
    let output = area.forklift("cached", &["--json", "heal"]);
    let refused = refusal_of(&output, 58);
    assert_eq!(refused["next_step"].as_str().unwrap(), "forklift heal", "{}", refused);
    assert!(heal_notes(&output).iter().any(|note| note.contains("did not answer")), "{}", refused);
    for root in &older {
        assert!(!recorded(&area, "cached", root), "nothing is sealed: {}", root);
    }

    server.restart(&area);
    let healed = area.forklift("cached", &["--json", "heal"]);
    assert_success(&healed);
    assert_eq!(resealed_of(&healed), older);
}

/// An origin that answers with a failure, an error status or a handshake of another protocol
/// version, is not one that did not answer: heal reports that failure as it is, on its
/// `objects_lost` refusal, never naming itself as the step, and seals nothing.
///
/// A connection the origin closes with no response at all is no answer, though it connected.
///
/// Revert: treat every handshake failure as no response → heal refuses as `objects_lost` naming
/// `forklift heal`; count only refused and timed-out connections as no response → the closed one
/// is returned as a failure.
#[test]
fn heal_returns_an_answered_handshake_failure_as_it_is() {
    let area = TestArea::new("sealed-answered");
    let (server, head) = three_signed_parcels(&area);
    let mode = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let answering = std::sync::Arc::clone(&mode);
    let other_protocol = serde_json::json!({
        "protocol": "1999-01-01", "default_pallet": "main", "pallets": {}, "trust": null,
    })
    .to_string();
    let proxy = InterceptingProxy::start(&server.url, move |path| {
        if !path.ends_with("/v1/warehouse") {
            return None;
        }
        match answering.load(std::sync::atomic::Ordering::SeqCst) {
            1 => Some(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()),
            3 => Some(Vec::new()),
            2 => Some(format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                other_protocol.len(), other_protocol
            ).into_bytes()),
            _ => None,
        }
    });
    assert_success(&area.forklift(".", &["clone", &proxy.url, "cached", "--cache"]));
    let older = sealed_older_roots(&area, "cached", &head);
    lose_sealed_record(&area, "cached");

    // A connection closed with no response at all is no answer: heal names itself.
    mode.store(3, std::sync::atomic::Ordering::SeqCst);
    let unanswered = refusal_of(&area.forklift("cached", &["--json", "heal"]), 58);
    assert_eq!(unanswered["next_step"], "forklift heal", "{}", unanswered);

    for answer in [1, 2] {
        mode.store(answer, std::sync::atomic::Ordering::SeqCst);
        let output = area.forklift("cached", &["--json", "heal"]);
        let error = refusal_of(&output, 58);
        assert_ne!(error["next_step"], "forklift heal", "{}: {}", answer, error);
        assert!(
            heal_notes(&output).iter().any(|note| note
                .starts_with("No absent object was re-sealed from the origin: The remote")),
            "{}: the failure is reported as it is: {}",
            answer,
            error
        );
        for root in &older {
            assert!(!recorded(&area, "cached", root), "{}: nothing is sealed: {}", answer, root);
        }
    }
}

/// A check for lost objects that could not read every source may call held objects absent, so heal
/// re-seals nothing over it, and says so.
///
/// Revert: re-seal over a degraded check → the older roots are re-sealed.
#[test]
fn heal_reseals_nothing_over_a_check_that_could_not_read_every_source() {
    let area = TestArea::new("sealed-degraded");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let older = sealed_older_roots(&area, "cached", &head);
    lose_sealed_record(&area, "cached");
    // A record the walk reads its roots from and heal does not repair: the walk reads past it.
    std::fs::write(
        area.path(&format!(
            "cached/.forklift/{}",
            forklift_core::util::mirror_utils::FILE_NAME_MIRROR_ROOTS
        )),
        "not a record\n",
    )
    .unwrap();

    let output = area.forklift("cached", &["--json", "heal"]);
    assert!(!output.status.success(), "{}", stdout(&output));
    assert!(resealed_of(&output).is_empty(), "{}", stdout(&output));
    assert!(
        heal_notes(&output).iter().any(|note| note.contains("could not read every source")),
        "{}",
        stdout(&output)
    );
    for root in &older {
        assert!(!recorded(&area, "cached", root), "nothing is sealed: {}", root);
    }
}

/// A lost parcel is never re-sealed, as the walk meets parcels only as heads and ancestors it
/// holds, while a lost tree the same heal reaches is: heal re-seals the middle parcel's root and
/// refuses as `objects_lost` over the oldest parcel, not as a bare error.
///
/// Revert: re-seal every lost absent object → the parcel is re-sealed and heal exits 0.
#[test]
fn heal_reseals_a_lost_tree_but_leaves_a_lost_parcel_lost() {
    let area = TestArea::new("sealed-parcel-lost");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let history = history_with_roots(&area, "a", &head);
    let (oldest, middle_root) = (history[2].0.clone(), history[1].1.clone());
    sealed_older_roots(&area, "cached", &head);
    lose_sealed_record(&area, "cached");
    lose_object_in(&area, "cached", &oldest);

    let output = area.forklift("cached", &["--json", "heal"]);
    let refused = refusal_of(&output, 58);
    assert_eq!(refused["code"], "objects_lost", "{}", refused);
    assert!(refused["message"].as_str().unwrap().contains(&oldest), "{}", refused);
    assert_eq!(resealed_of(&output), vec![middle_root.clone()], "{}", refused);
    assert!(recorded(&area, "cached", &middle_root) && !recorded(&area, "cached", &oldest));
}

/// An origin whose trust changed is refused as any lower would refuse it, and heal re-seals
/// nothing from it.
///
/// Revert: skip the trust check → heal re-seals from the reset origin and exits 0.
#[test]
fn heal_refuses_an_origin_whose_trust_changed_and_seals_nothing() {
    let area = TestArea::new("sealed-trust");
    let (server, head) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    let older = sealed_older_roots(&area, "cached", &head);

    forklift_core::util::file_utils::remove_dir_all(area.path("shared-keys")).unwrap();
    assert_success(&area.forklift("a", &["office", "regenesis", "--confirm"]));
    assert_success(&area.forklift("a", &["lift"]));
    lose_sealed_record(&area, "cached");

    let output = area.forklift("cached", &["--json", "heal"]);
    let details = trust_changed_details(&output);
    assert!(
        details["objects_lost"]["absent"].as_u64().unwrap() >= 1,
        "the report stands beside the refusal's own details: {}",
        details
    );
    let refused: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert!(
        refused["error"]["message"].as_str().unwrap().contains("absent"),
        "the refusal still names what is lost: {}",
        refused
    );
    for root in &older {
        assert!(!recorded(&area, "cached", root), "nothing is sealed: {}", root);
    }
}

/// A remote the cache may not dial for the re-seal stops it, and heal says so without losing its
/// report: a remote other than the origin is the run's own `non_origin_remote` refusal carrying
/// the lost objects, and no remote at all is a note on the `objects_lost` refusal.
///
/// Revert: return the re-seal's refusal bare → no report rides on it; return every re-seal
/// failure as the run's error → no remote replaces `objects_lost` with an uncoded error.
#[test]
fn heal_keeps_its_report_when_the_reseal_may_not_dial() {
    let area = TestArea::new("sealed-not-dialled");
    let (server, _) = three_signed_parcels(&area);
    assert_success(&area.forklift(".", &["clone", &server.url, "cached", "--cache"]));
    lose_sealed_record(&area, "cached");

    let other = Server::start_at(&area, "server-root-2", None);
    assert_success(&area.forklift("cached", &["config", "set", "remote.url", &other.url]));
    let refused = refusal_of(&area.forklift("cached", &["--json", "heal"]), 11);
    assert_eq!(refused["code"], "non_origin_remote", "{}", refused);
    assert!(refused["details"]["objects_lost"]["absent"].as_u64().unwrap() >= 1, "{}", refused);
    assert!(
        refused["message"].as_str().unwrap().contains("cannot be read from this store"),
        "{}",
        refused
    );

    assert_success(&area.forklift("cached", &["config", "unset", "remote.url"]));
    let output = area.forklift("cached", &["--json", "heal"]);
    let refused = refusal_of(&output, 58);
    assert_eq!(refused["code"], "objects_lost", "{}", refused);
    assert!(
        heal_notes(&output).iter().any(|note| note.contains("No remote is configured")),
        "{}",
        refused
    );
}

/// A first trust anchor made here that the remote's history has gone past: another warehouse lifted
/// after this one enrolled, this one enrolled offline under a remote that was ahead, or the remote is
/// another warehouse's. The remote serves no anchor. Lift refuses the anchor before sending it and
/// lower refuses the history, each naming the new clone that makes an anchor vouching for it. That
/// step is taken from each state: the anchor lifts from the clone, a later clone verifies it, and
/// this warehouse, holding another anchor, can no longer lift or lower there. Where a parcel this
/// store lost may hide the remote's head, neither is claimed: the anchor is sent for the remote to
/// judge, and lower keeps its step.
// Revert: send the first anchor as before → lift says the remote refused it, naming no clone.
// Revert: name the audit for a take from a remote serving no anchor → lower's step is the audit.
// Revert: refuse the anchor past a lost parcel too → the last row's lift names the clone.
// Revert: name the clone for a take past a gap too → the last row's lower names the clone.
#[test]
fn a_first_anchor_the_remote_went_past_names_the_new_clone_that_vouches() {
    for row in [
        "lifted after enroll",
        "enrolled offline",
        "another remote",
        "another remote, a parcel lost here",
    ] {
        let area = TestArea::new(&format!("first-anchor-passed-{}", row.replace(' ', "-")));
        let other = TestArea::new(&format!("first-anchor-passed-{}-other", row.replace(' ', "-")));
        let server = Server::start(&area, Some("root"));
        prepare_warehouse(&area, "a", &server.url);
        assert_success(&area.forklift("a", &["config", "set", "remote.token", "root"]));
        stack_text(&area, "a", "v0\n");
        let lost = pallet_head(&area, "a", "main");
        stack_text(&area, "a", "v1\n");
        assert_success(&area.forklift("a", &["lift"]));

        let (remote, url) = match row {
            "another remote" | "another remote, a parcel lost here" => {
                let second = Server::start(&other, Some("root"));
                prepare_warehouse(&other, "b", &second.url);
                assert_success(&other.forklift("b", &["config", "set", "remote.token", "root"]));
                stack_text(&other, "b", "b1\n");
                assert_success(&other.forklift("b", &["lift"]));
                assert_success(&area.forklift("a", &["office", "enroll"]));
                assert_success(&area.forklift("a", &["config", "set", "remote.url", &second.url]));
                let url = second.url.clone();
                (Some(second), url)
            }
            _ => {
                assert_success(
                    &area.forklift(".", &["clone", &server.url, "c", "--token", "root"]),
                );
                if row == "lifted after enroll" {
                    assert_success(&area.forklift("a", &["office", "enroll"]));
                }
                stack_text(&area, "c", "c1\n");
                assert_success(&area.forklift("c", &["lift"]));
                if row == "enrolled offline" {
                    assert_success(&area.forklift("a", &["office", "enroll", "--offline"]));
                }
                (None, server.url.clone())
            }
        };
        let (at, served) = match &remote {
            Some(_) => (&other, "b"),
            None => (&area, "c"),
        };
        let remote_head = pallet_head(at, served, "main");
        let step = new_clone_step(&url);

        if row == "another remote, a parcel lost here" {
            lose_object_in(&area, "a", &lost);

            let said = stderr(&area.forklift("a", &["lift"]));
            assert!(
                said.contains("The remote refused the trust anchor (409)")
                    && !said.contains("forklift clone"),
                "{}: {}",
                row,
                said
            );
            let lowered = area.forklift("a", &["--json", "lower"]);
            let value: serde_json::Value = serde_json::from_str(&stdout(&lowered)).unwrap();
            assert_eq!(value["error"]["code"], "history_unverified", "{}: {}", row, value);
            assert!(
                value["error"]["message"].as_str().unwrap().contains(&lost),
                "{}: {}",
                row,
                value
            );
            assert_eq!(
                value["error"]["next_step"],
                "Run \"forklift audit\" where this history came from, and take it only once that passes.",
                "{}: {}",
                row,
                value
            );
            continue;
        }

        let lifted = area.forklift("a", &["lift"]);
        let said = stderr(&lifted);
        assert_eq!(lifted.status.code(), Some(1), "{}: {}", row, said);
        assert!(said.contains(&format!(
            "The remote's pallet \"main\" is at {}, which this warehouse does not find in the history its trust \
            anchor vouches for, and the remote holds no trust anchor:", remote_head
        )) && said.contains("Nothing was lifted.") && said.contains(&step), "{}: {}", row, said);
        assert_eq!(served_trust(at), (None, None), "{}: nothing was sent", row);

        let lowered = area.forklift("a", &["--json", "lower"]);
        assert_eq!(lowered.status.code(), Some(34), "{}: {}", row, stdout(&lowered));
        let value: serde_json::Value = serde_json::from_str(&stdout(&lowered)).unwrap();
        assert_eq!(value["error"]["code"], "history_unverified", "{}: {}", row, value);
        assert_eq!(value["error"]["next_step"], step.as_str(), "{}: {}", row, value);
        assert!(
            value["error"]["message"]
                .as_str()
                .unwrap()
                .ends_with("The remote holds no trust anchor of its own."),
            "{}: {}",
            row,
            value
        );

        assert_success(&area.forklift(".", &["clone", &url, "n", "--token", "root"]));
        assert_success(&area.forklift("n", &["office", "enroll"]));
        assert_success(&area.forklift("n", &["lift"]));
        assert!(served_trust(at).0.unwrap().contains(&remote_head), "{}", row);
        assert_success(&area.forklift(".", &["clone", &url, "d", "--token", "root"]));
        assert_success(&area.forklift("d", &["audit"]));
        assert_eq!(pallet_head(&area, "d", "main"), remote_head, "{}", row);

        for args in [&["lift"][..], &["lower"][..]] {
            assert_eq!(area.forklift("a", args).status.code(), Some(22), "{}: {:?}", row, args);
        }
    }
}
