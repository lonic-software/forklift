# Contributing to forklift

This guide is for people working on forklift itself: the architecture, how to
build and test, the conventions the codebase holds to, and how to add a command
or a format without breaking the invariants.

The **design rationale and roadmap** live in [`../DESIGN.html`](../DESIGN.html) —
read it before making a design decision; it is the source of truth and carries a
dated changelog. The **byte-level format specs** live in
[`../format/`](../format/) and are authoritative for wire/disk layout.

Contents:
1. [Architecture](#1-architecture)
2. [Building and testing](#2-building-and-testing)
3. [Conventions](#3-conventions)
4. [Where things live](#4-where-things-live)
5. [Adding a command](#5-adding-a-command)
6. [Formats and versioning](#6-formats-and-versioning)
7. [Commit and PR conventions](#7-commit-and-pr-conventions)
8. [Keeping docs in sync](#8-keeping-docs-in-sync)

---

## 1. Architecture

Forklift is one Cargo workspace: a **core** library plus thin **heads** that adapt
it to execution environments.

```
crates/
  forklift-core        all base logic — objects, inventory, refs, diff, merge,
                       trust, the remote protocol client. NEVER prints, never
                       exits, never assumes a terminal: it returns data and errors.
  forklift             the client CLI head (on clap). Owns all presentation.
  forklift-server      the self-hostable server head (axum) — serve/prepare/bundle/gc.
  forklift-aws-lambda  the serverless head (Lambda). The protocol logic (`Head<O, R>`)
                       over two traits — `ObjectStore` (S3) and `RefStore` (DynamoDB) —
                       with in-memory fakes and the full protocol suite running in CI
                       without AWS; the SDK implementations are the next milestone.
```

The one rule that keeps the split clean: **core owns logic, heads own
presentation.** Core functions return `Result<T, String>` (data and error
messages); the head decides how to render — prose, `--json`, an HTTP response, a
Lambda reply. Anywhere core needs to interact with a terminal (e.g. prompting for
a key passphrase), it exposes a *provider seam* the head fills, rather than
prompting itself (`sign_utils::set_passphrase_provider` is the pattern).

Why a workspace and not published crates: members share atomic commits, one
lockfile, and one CI run. A private-registry dependency (the retired
`rust-cli-core`) cost a publish cycle per change — the lesson that shaped this.

---

## 2. Building and testing

```sh
cargo build --workspace          # build everything (heads locate each other in target/)
cargo test  --workspace          # the whole suite (core unit + CLI/remote integration)
cargo clippy --workspace --all-targets   # must print no warnings; CI fails on any
```

Notes:
- The remote integration tests (`crates/forklift/tests/remote.rs`) spawn a real
  `forklift-server` process next to the `forklift` binary, so run tests via a
  **workspace build** (plain `cargo test`), not a single-crate build. The crash
  (`crates/forklift/tests/integration/crash_consistency.rs`) and determinism
  (`crates/forklift/tests/integration/determinism.rs`) suites likewise drive the real binary.
- Integration tests isolate state with `FORKLIFT_GLOBAL_CONFIG` and
  `FORKLIFT_KEYS_DIR` env vars pointed at a scratch directory, so they never
  touch a developer's real config or keys. Use the same pattern for new tests
  (`TestWarehouse` / `TestArea` helpers already do this).
- Integration tests launch the binaries with `FORKLIFT_FSYNC=0`, which makes the
  suite much faster: `forklift_command()` in `crates/forklift/tests/common/mod.rs`
  (and `server_command()` in `remote.rs`) sets it. Launch through those helpers,
  not `Command::new(FORKLIFT)`. The exception is `crash_consistency.rs`, the
  durability suite, which forces fsync on. forklift-core's own unit tests skip
  every sync too, unless the test holds `file_utils::real_syncs()`; see
  [Keeping tests fast](#keeping-tests-fast).
- Each file directly under a crate's `tests/` builds as its own test binary, which CI
  compiles and links on every run. So a new integration test file for the CLI or the
  lambda head goes into that crate's `tests/integration/` as a module of its
  `main.rs`, not beside it. Give a file a binary of its own only when it changes
  process-wide state (the working directory, environment variables, resource limits):
  `cargo test` runs a binary's tests on threads of one process, so that state would
  leak into the other tests. The `main.rs` of each says which files stay outside and why.
- The hardening test spine is worth knowing when touching the object store,
  the parsers, or the parallel walks: `crates/forklift-core/tests/fuzz_formats.rs`
  fuzzes every parse entry point (must never panic) and checks round-trip
  fidelity; `crash_consistency.rs` stops `stack`, `load` and `park` before each of
  their renames in turn and checks the store after every stop; `determinism.rs` pins deterministic tree hashes,
  byte-reproducible repacks, and the warehouse-lock refusal. A parser or
  format change should keep the fuzzer green; if you add a length-prefixed field,
  bound it with a `checked_add` (never `start + length` before the bounds check).
  The fuzzed decoders also assert how much memory they hold at their peak; see
  [Decoders of untrusted bytes](#decoders-of-untrusted-bytes).
- Keep tests fast; see [Keeping tests fast](#keeping-tests-fast) below. Under
  `cargo nextest run`, which CI uses, `.config/nextest.toml` reports a test as SLOW at
  30 s and fails it at two minutes. CI runs twice
  as many tests as cores, so a test with a wall-clock bound needs margin for a shared
  core; `cargo nextest run --profile ci --test-threads $((2 * $(nproc 2>/dev/null || sysctl -n hw.ncpu)))`
  reproduces that load locally.
- CI (`.github/workflows/ci.yml`) splits the Windows tests across four runners,
  each running its share with nextest's `--partition count:K/N`; Linux and macOS
  run theirs in one job each. The last share of each OS also runs the doc-tests
  and Clippy, which fails on any warning (Linux runs it with every feature on too);
  the formatting check runs on Linux and the split-debuginfo guard on
  macOS. The `ci passed` check is green only when the generated-docs check, the
  comment-length check and every share passed; a docs-only run needs only the
  first two. Gate a merge on it, not on the individual shares. To rerun a failed share, say
  `test (windows-latest, 3/4)`, run its failing tests by name, or on Windows the
  whole share: `cargo nextest run --workspace --profile ci --partition count:3/4`.
  The share holds every fourth test of each test binary, so on another OS a test
  that exists only on some platforms shifts the rest of its binary into other
  shares, and `--partition count:3/4` there runs a different set.
- The `proof load` checks (`.github/workflows/proof-load.yml`, one per OS) run the fault-injection
  harness in `crates/proof-load` against forklift and forklift-server built for each OS's release
  target: damaged files over every census name, graded by reading every record back (a hosted
  warehouse's refusal whose remedy is its operator's, `forklift-server … --root <warehouse>`, is
  carried out by the harness as that operator: the server asked to stop, the command run over the
  warehouse it serves, the server started again, each step graded as outside knowledge; what that
  command's report names next is recorded, not run, except a takedown it asks to be restated,
  which the harness restates from its own record of the takedowns it made); the same
  faults over git's own layout for git at its defaults and tuned, whose rows are reported beside
  forklift's but fail nothing (a git layout path no row classifies fails the check, by name); and
  on Linux process kills at each of forklift's traced write calls of the `history` scenario, and
  at each of git's and tuned git's running the same steps (a program from git's `--exec-path` is
  git's, a hook or other program it starts is listed and never killed, and a step that leaves
  background maintenance running is not run for that subject), each subject's rows paired on the
  data plate by the operation they stopped and git's failing nothing (`--strace`, `--kill`; the
  traces are uploaded with the report), and power loss at each of
  those moments, before every other sync (children's included), at each line's end before it
  exits, and after each line (`--power`): the traced calls are replayed over a model that keeps
  only what was fsynced, POSIX-minimal semantics, so a loss there may survive on a real ext4, and
  every power-loss row says so. Between that durable state and the volatile one, each moment also
  leaves the calls' names over the synced bytes (metadata committed, data not), and each file
  changed since its sync torn under its durable names, never cut below its synced bytes, kept
  once per durable version rather than per write; `--power-variants` adds seeded partial states,
  and each scenario that graded states counts in its report those of each kind asked for and
  graded. In a scenario that runs lines after its record, a state owes the record once the
  record's own lines have exited, and its retry still runs the lines after them. Each state is
  written out afresh, so no file keeps its inode or times, and a stat cache trusting an unchanged
  file over a lost object is not exercised; every row says that too. A call the model cannot replay, or
  a replay whose tree differs from the traced run's at any line's start or at its end, refuses
  the scenario's power loss. The environment faults run under the faulted command of the
  scenarios named for them and are lifted before the readback and retry that grade them: a lock
  left by a holder that no longer runs is planted as a damage binding for git's lock files
  (`index.lock`, `HEAD.lock`, `refs/heads/main.lock`), while Forklift's locks are kernel locks a
  dead holder leaves nothing of; `--read-only` clears the write bits of the work folder, warehouse included, and
  is not run where that still admits a write (root, Windows); `--disk-full` fills a volume given
  as `--capped-volume` (an empty or new directory on a small volume of its own, which CI makes as
  a 128 MiB tmpfs on Linux and a RAM disk on macOS) with a ballast file, leaving none, a quarter,
  half and three quarters of the most the command consumes after any of its lines, and lifts it
  by removing the ballast. Each volume fault runs its own scenario (`folded-case`, a case-only
  rename; `folded-exec`, an untouched executable) with its clone, and the work tree from then on,
  on `--folding-volume` (an empty or new directory on a volume that folds case or keeps no
  executable bit, which CI makes as a vfat loop mount on Linux and an exFAT image on macOS): a
  probe measures which, a cell whose property does not hold is not run, and the volume is never
  lifted, since nobody lifts the file system their checkout lives on. Every hosted scenario's
  server is reached only through the harness's TCP proxy, which logs each HTTP/1.1 exchange and,
  in the network lane and wherever the server is traced, forwards one request at a time; `--network <scenario>` (CI: `lifted`,
  every OS) arms one fault of
  each kind (a delay, a dropped request, a truncated, reset or stalled response, a request cut
  toward the server, the server killed once the request is forwarded) at a seeded request of the
  faulted command, each on a fresh build, and reads back through a fresh clone of the host. A
  killed server is restarted first, and each removal its refusal to start names is carried out
  and graded as outside knowledge; one that will not start again is graded, not an error. With
  `--kill` on Linux, each hosted scenario it names also has its server killed at each mutating or
  syncing call the server makes while the faulted command runs (the `kill points (server)` row):
  each point on a fresh build with strace attached to the listening server, the server restarted
  as above, and each point's unit the route whose request held the call, or the server's
  background work; a scenario whose command only reads from the server owes none. With `--power`
  (CI: `history`, `lifted`), each hosted scenario it names also has its host's machine lose power
  (the `power loss (server)` row): one traced run goes to its end and one is cut after each answer
  the server gives, the server killed with the answer undelivered; each run's server trace is
  replayed over the warehouse as the idle server held it, its states taken from the answer before
  its cut to the server's death, and each state graded on the run's own area restored at its own
  path, the server restarted as above. A run that never reaches its cut is listed in the `server
  power-loss cuts reached` check. A fault whose condition
  no longer held when the command ended, every line of it landed, is listed as missing from its
  lane's check and fails the run; one that held
  is graded, so a refused write the tool swallowed counts as an acknowledgement. A retry resumes at the line that did not land, as a user
  re-runs the step that failed. Every
  run also checks write-op completeness: each command `forklift self schema` lists, and each leaf
  subcommand of `forklift-server --help`, must be seen writing to a warehouse in some scenario's
  trace (Linux), or be exempt in `WRITE_EXEMPTIONS` in `crates/proof-load/src/bindings.rs`; a
  read-only exemption is still run, and fails if it changes the tree it ran in (every OS). A new
  command needs a step in a `scenario::coverage()` scenario or an exemption, or the check fails.
  It also checks the server's routes: each route the route table of the `--source` tree's
  `docs/format/REMOTE_PROTOCOL.md` lists must be answered with success through the proxy while the
  scenarios are built, or be exempt in `ROUTE_EXEMPTIONS` in the same file, and a request that no
  listed route matches fails the check too. A new route needs a scenario step that sends it, or an
  exemption.
  On Linux strace is attached to each hosted scenario's server once it listens, and every write
  it makes to the warehouse it serves must fall in the write set `ROUTE_WRITES` binds to a route
  whose request was in flight when it was made (`forwarded` to `answered` in `exchanges.json`), or
  in `BACKGROUND_WRITES` or `ADMISSION_WRITES`; a writing route answered with success needs a
  write of its own, and every listed route needs a binding, read-only ones included. The traced
  writes are uploaded as `server-writes.json`. A route that writes somewhere new needs that path
  in its set, or the check fails naming the write.
  They are outside `ci passed` and their run step continues on error, so for now their grades
  fail nothing; read them in the job summary or the uploaded report. Before the run, each check
  runs `bin/check-release-binary` on the binaries it built, and that step does fail the check.
  A census row added without a damage binding or an exemption in
  `crates/proof-load/src/bindings.rs` fails the `bindings` unit test in `cargo test -p proof-load`.
  To run one scenario locally, build forklift, forklift-server and proof-load, then
  `target/debug/proof-load run --source . --out <new dir> --forklift
  target/debug/forklift --forklift-server target/debug/forklift-server --git "$(command -v git)"
  --only <scenario>`.
- The `proof load history` check (`.github/workflows/proof-load-history.yml`, Linux) runs the same
  harness weekly with `--history-from .`, so its fidelity round trips, git to Forklift to git and
  Forklift to git to Forklift, also take this repository's own history besides their fixtures, and
  its damaged-file rows run over a sample of that history's positions, starting for up to two hours
  and none past `--budget`: git's over the history itself and over Forklift's export of its import
  of it, Forklift's over that import, whose rows stand on the data plate's lines of both directions.
  It checks out the full history, since a shallow repository is refused, and runs on a pull request
  only when the workflow file itself changes. Like the per-OS checks it is outside `ci passed` and
  its run step continues on error.
- The `proof load replay` check (the `replay` job of `.github/workflows/proof-load.yml`, Linux)
  replays every two-parent merge of this repository's history on every pull request, the merge
  the pull request would land included, with `proof-load replay --ref ${{ github.sha }}`, and
  compares each with git's. It is outside `ci passed`, but its run step does not continue on error:
  a divergence, a gap, or a refused or error row with no entry in
  `crates/proof-load/replay-tickets.json` fails it
  ([the guide](proof-load.md#tickets-and-the-verdict) has the rules).
- The `proof load replay git` check (the `replay-git` job of
  `.github/workflows/proof-load-history.yml`, Linux) runs on the history job's triggers. It
  replays a seeded sample of 200 merges of git.git at a pinned commit, with the same verdict. It
  is outside `ci passed`, and its run step does not continue on error.
- The `proof load perf` check (`.github/workflows/proof-load-perf.yml`, Linux) times Forklift
  against git with `proof-load perf --shape small --reps 3 --gate self`, on every push to `main`
  and on a pull request that touches `crates/forklift-core/`, `crates/forklift/`,
  `crates/forklift-server/`, `crates/proof-load/`, the workspace's `Cargo.toml` or `Cargo.lock`, or
  `.cargo/`. It fails on the checks a shared runner can
  hold: a gross regression against tuned git, a broken ratio of Forklift's own, or one of those rows
  that could not run ([the guide](proof-load.md#the-verdict) has each). It is outside `ci passed`.
  `perf.md` and `perf.json` are uploaded. The same workflow's weekly job (also started by
  `workflow_dispatch`) runs the small and medium shapes under `--gate all`, warm and cold, with
  `bin/perf-drop-caches` dropping the caches through `sudo -n`. It keeps every run's reports on the
  orphan branch `proof-load-perf`, one commit per run and one folder per shape, before its verdict
  fails the job, and sets each run beside that shape's last kept report with `--against`. It is the
  one job there with `contents: write`, and a run on a branch other than `main` keeps nothing. A
  clearly slower row it fails on needs a ticket in `crates/proof-load/perf-tickets.json`, as
  [the guide](proof-load.md#the-verdict) says.
- The `proof load desktop` checks (`.github/workflows/proof-load-desktop.yml`, one per OS) build,
  test and Clippy `tools/proof-load-desktop`, Proof Load's egui window. It is a Cargo workspace of
  its own with its own `Cargo.lock`, so egui is in neither the root lock nor any other job's build;
  run it with `--manifest-path tools/proof-load-desktop/Cargo.toml`. The checks run when the
  desktop, `crates/proof-load`, the root `Cargo.toml` or `Cargo.lock`, or
  `docs/proof-load-design-system.html` changes, and weekly; they are outside `ci passed`, and
  Clippy fails them on any warning. Its tests hold every colour and shape token of the design
  system page to `src/theme.rs`, ban colour and font-size literals elsewhere in `src/`, and lay
  the window out in both themes without opening one, failing on any colour painted that is not a
  token. The Linux job also runs `bin/check-no-aws-lc`, which fails if aws-lc is in either lock.
- CI links on Windows with `rust-lld` (lld-link) instead of MSVC's `link.exe`, set by
  `CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER` in `ci.yml` (Linux already links with `rust-lld`
  by default and macOS with Apple's linker). Every push rebuilds all the workspace's test binaries,
  since the build cache keeps only dependencies, so links are paid on each run: on 2026-11-04 the
  switch took the Windows test build from about 527 s to 464 s of summed build time per share and
  about 20 s off each share's build time, while the forklift-core library, which does not link,
  built in the same time. Release builds (`release.yml`) and local builds keep `link.exe`. Changing the
  variable changes the build cache's key, so the first run after it builds cold.
- On macOS, `.cargo/config.toml` builds with `-Csplit-debuginfo=packed`: debuginfo
  goes into a `.dSYM` beside each binary instead of object files left under
  `target/debug` (in `deps/` through Rust 1.99, under `build/` from 1.100). Under
  the default, every incremental rebuild leaves fresh objects there and nothing
  removes the old ones. Through 1.99, rustc lists `deps/` to find
  crates, so builds slow down as it grows: with 2.9 million stale files, rebuilding
  the server and the tests after a core edit took over 3 min. With the setting it
  takes about 16 s on an 18-core Mac, and does not grow. Things to know:
  - It does not remove objects that are already there, so a target directory built
    before it needs one `cargo clean`.
  - Cargo takes rustflags from only one place. A `RUSTFLAGS` or
    `CARGO_ENCODED_RUSTFLAGS` environment variable replaces this setting, and the
    objects pile up again; if you need one, include `-Csplit-debuginfo=packed` in
    it. This setting in turn replaces `[build] rustflags` from
    your own `~/.cargo/config.toml`. Put personal flags under
    `[target.'cfg(target_os = "macos")'] rustflags` instead: cargo joins those
    lists across config files.
  - A debug binary copied away from `target/` leaves its `.dSYM` behind, so its
    backtraces lose file and line.
  - To check for the problem, `find target/debug -name '*.rcgu.o' | head -1000 | wc -l`
    should print 0. Listing the whole directory is itself slow once it is large.
- To install a working binary (e.g. to dogfood): `cargo install --path
  crates/forklift --force` (lands in `~/.cargo/bin`).

### Decoders of untrusted bytes

A decoder reading bytes another party chose (a remote's objects, packs, bundles and meta
cells, a client's request, an agent's predicate) must not panic, must accept only the one
spelling of each record, and must hold memory in proportion to the bytes it was given, never
to a length or count those bytes declare. The fuzz tests check all three. A counting test
allocator (`crates/forklift-core/src/util/peak_alloc.rs`, the `#[global_allocator]` of core's
unit tests and of `fuzz_formats.rs`) measures each fuzzed decoder's peak, and each asserts a
stated multiple of its input plus a fixed overhead. The allocator counts per thread, so a
decoder measured with it must do its work on the calling thread.

Fuzzed, with a memory bound:

- every loose object type (`loose_object_parser::parse`: blobs, trees, parcels, recipes, chunks), inventories, meta cells
  (`meta_tree::parse_cell`) and query predicates (`query_utils::parse_where`), in
  `tests/fuzz_formats.rs`;
- transport packs (`pack_utils::import_transport_packs`), bundles and record streams
  (`bundle_utils::import_bundle_bytes`, `import_batch_bytes`) and office records
  (`office_utils::parse_user_record`, `parse_key_record`), in their modules' unit tests;
- the streaming store (`object_utils::store_object_stream`), measured on large inputs rather
  than fuzzed: a blob holds a constant whatever its size, a tree, which is checked where
  it lies, its own bytes and its longest entry's, and a recipe, which is parsed whole, about four
  times its bytes. The same test holds a tree a reader does parse to three times its bytes.

The allocator counts only what Rust allocates. zstd's decoder context and window are C
allocations it does not see, so the pack and bundle bounds cover their Rust side only; the
window is bounded on its own (below). It also counts bytes live since the measurement began,
so a decoder that frees memory it was handed could reuse that much uncounted: measure a
decoder that borrows its input.

Not fuzzed, and why:

- **JSON bodies of the remote protocol**, both the client reading a server's answers and
  `forklift-server` or the Lambda head reading a client's requests. They are decoded by
  `serde_json` into derived types, with no length prefix of ours to get wrong. The client caps
  every answer it buffers (`body_utils::read_json_capped`, with per-endpoint caps in
  `remote_utils`), and `forklift-server` caps every request body (`--max-body-mb`, default
  64 MiB). The Lambda head's `parse_json` has no cap of its own and relies on the platform's
  request size limit.
- **MCP messages**, read one line at a time from stdin and decoded by `json_utils::parse_strict`
  (`serde_json` plus the duplicate-key refusal). The line has no length cap: the peer is the
  agent process that started `forklift mcp`, not a network party.
- **Typed meta records** (hauls, tags, manifests, redactions, key-value cells). Their values
  are read field by field from a cell `parse_cell` has already decoded, so the bytes are
  fuzzed there; the readers of individual fields are not.
- **Parcel signatures** (`sign_utils::parse_parcel_signature`), fetched by the client and
  accepted by both heads. It is a hand-written fixed layout read under the 64 KiB small-body
  cap on the client; it is the next candidate for the harness.
- **zstd frames** are not fuzzed beyond the packs and bundles that carry them. Every decoder of
  untrusted frames refuses a window above 8 MiB (`object_utils::MAX_DECODE_WINDOW_LOG`), so a
  frame cannot make its decoder hold more than that; `clippy.toml` bans every other way to build
  a zstd decoder, outside reads of bytes the store itself wrote.
- **Local state** Forklift wrote itself (bay files, journals, sealed and withheld lists, record
  files, config, a head's own DynamoDB items) is out of scope: it is not chosen by another party.

A decoder that hands untrusted text to a general parser takes on that parser's memory, for every
input the parser accepts and not only for the ones the format allows. toml_edit holds about 1000
times the bytes of a dotted key, so meta cells have a reader of their own (`cell_value`), which
knows only the forms Forklift writes; `parse_cell` then compares the cell with what the writer
writes for it. A cell is at most `meta_tree::MAX_CELL_BYTES`
(512 KiB) and takes under 64 times its size, which `a_costly_cell_stays_within_its_bound` checks
over the costliest value shapes the format has. Office user and key records are read by the same
reader, field by field in their fixed order (`office_utils::RecordReader`). They have no cap of their
own, only the object ceiling, since a revoked key's boundary grows with the warehouse's pallets.
Reading one asks the allocator for under 12 times its size, which
`a_costly_office_record_stays_within_its_bound` checks; an allocator that rounds short strings up can
take a little more.

### Keeping tests fast

CI runs the whole suite on three OSes on every push to a pull request that changes code,
and a pull request gets several pushes, so every second a test spends is paid many times
over. Much of the suite's time has gone to tests waiting out real timeouts or writing far
more files than they checked. Write new tests so that work does not have to be done again.

**The budget.** A new or changed test finishes in about a second on Linux and in at most
**10 s on the Windows CI runner**, which is where the suite's time goes. Windows is not a
fixed multiple of Linux: on main CI run 41699714241 (2026-11-03) the same test took about
four times as long at the median, eight times or more for one test in ten, and 22 times
for `walk_tree_survives_a_pathologically_deep_tree`, so a test that fits on Linux can
still blow the budget there. A test that needs more says why in a comment above it: what
it does that takes the time, and why a smaller version would not catch the same failure.
Not every existing test meets this yet (37 took over 10 s on Windows in that run); do not
take one of them as the model for a new test. The SLOW and failure limits in
`.config/nextest.toml` are a backstop against hangs, not the budget: a test can be well
inside them and still too slow.

**Check the time where it is paid.** Every test's time is in the CI log: nextest prints
`PASS [  12.368s]` before each name. Before merging a pull request that adds or changes
tests, look up those tests in the `test (windows-latest, K/4)` jobs. A local run on a fast
machine does not tell you what Windows will take.

**How to stay inside it:**

- **Never wait out a production timeout.** A test that has to watch a timeout or budget
  fire makes it a value the code takes and arms a short one: `remote_utils.rs` tests
  build their clients with `FAST` budgets in place of the real ones, and the server's
  hook tests arm a 1.5 s hook instead of 10 s. If the timeout is a constant, turn it into
  a parameter first.
- **Wait on the event, not the clock.** A `sleep` long enough to be safe on a loaded
  runner is far too long everywhere else. Poll for the condition with a short interval
  and an overall deadline, so the test ends as soon as the thing happens.
- **Move the deadline's clock, not the real one.** A test of what the AWS head does as its
  invocation runs out of time gives it a `Deadline` on a `TestClock`
  (`tests/support/test_clock.rs`) and moves that clock itself. A real deadline with a second
  to spare fails on a slow runner, before the request reaches the step the test is about.
- **Age a file by setting its mtime.** A stat is proven only once the file is a couple of
  seconds older than the command that records it. A test that needs a proven stat moves
  the file's mtime into the past (`backdate` and `backdate_tree` in `cli.rs`) rather than
  sleeping until it is old enough.
- **Turn on real syncs only in a test about them.** forklift-core's unit tests skip every
  sync unless the test holds `file_utils::real_syncs()`. Under a parallel run every sync
  waits on all the others: with syncs on in every test, a test that took 0.1 s alone took
  14 s in the full suite, and the suite summed 947 s against 236 s without them. Hold the
  guard in a test that checks a sync call site: that it syncs, what a failed sync does, a
  barrier count, or a sync through a particular handle (the Windows write-handle bug). The
  sync fault rigs (`SyncDirFaultGuard`, `DirSyncFaultGuard`, `TaintFaultGuard`) hold it
  while armed, so a test that arms one runs real syncs. The switch is process-wide, so the
  code under test syncs on every thread it spawns. A new sync call site needs a test that
  holds the guard and reaches it; to check, put a `panic!` inside the site's
  `fsync_enabled()` branch and run `cargo nextest run -p forklift-core --lib`, and some
  test must fail. The other crates' in-process tests, and forklift-core's own `tests/`
  suites, still run with fsync on, so count their syncs: seed a large starting state by
  writing it directly, and push only the few writes the assertion is about through the code
  under test. Under `cargo test` a guard another test holds turns syncs on for yours too, so
  a test that only passes with syncs on must hold the guard itself.
- **Make a limit something the test can set small.** A test that crosses a cap, a depth
  or a size passes a small value of it rather than building a fixture past the
  production one. `walk_tree_survives_a_pathologically_deep_tree` checks stack safety on
  a small thread stack at depth 2,000 instead of a tree 50,000 levels deep (226 s on
  Windows); a fixture of about 2,000 loose objects took 4 s on Linux and was killed at the
  two-minute limit on Windows.
- **Write only what the code under test reads.** No blob contents for a check that looks
  only at tree shape, no history beyond the parcels the assertion needs.
- **Launch through the helpers.** `forklift_command()` and `server_command()` turn fsync
  off (above); a test that builds its own `Command` pays for every sync. Each launch of a
  binary costs much more on Windows than on Linux, so a loop over launches is where a
  Windows run spends its time: launch once with many paths rather than many times with
  one. A list of names or inputs that must all be accepted goes into one fixture and one
  command, not a warehouse each. Independent fixtures that one test needs, such as the
  states of a matrix or the repeated runs of a determinism check, run on threads of their
  own with `std::thread::scope`, since each is a chain of launches that waits on nothing
  the others do.
- **Test at the cheapest level that can fail.** An integration test launches real
  binaries and pays for every launch; a unit test of the same function pays for none.
  Put the cases of a rule (every input shape, every edge) in unit tests, and keep one
  integration test per path that proves the command reaches the rule and reports it.
  Before adding an integration test, check whether an existing one already crosses the
  same wiring; if so, add an assertion to it instead of a new test.
- **Check one built state in one test.** nextest runs every test in a process of its own,
  so tests cannot share a fixture: two tests that build the same state to check different
  things about it pay for the whole build twice. Build it once and make every check in
  that test. Put the checks that only read the state first, and the ones that damage it
  last, undoing each damage before the next so that every failure has one cause.
  `a_sparse_audit_states_its_boundary_and_re_verifies_in_scope_content` in `remote.rs`
  replaced five tests that each built the same signed warehouse and sparse clone. Keep
  tests apart when a check changes the state in a way the test cannot undo: a refused
  command that has already fetched from the remote, for instance, leaves the next command
  a different starting point than a first contact would.
- **Crash at each step, not at a random time.** To test what a crash leaves behind, stop
  the command before each of its renames in turn with `FORKLIFT_DEBUG_CRASH_AT_RENAME`
  (see `crash_at_every_rename` in `crash_consistency.rs`). Killing the command after a guessed
  delay costs a long corpus and many rounds, and still lands on the one state that matters
  only by luck: the crash suite's kills caught a reordered `load` publish in 4 runs out of
  14, and stopping at every rename catches it on every run, in half a second. The stops
  reach renames only: a step that writes or removes a file in place needs its own check,
  and so does the order of syncs, since a stopped process loses nothing it wrote. Check
  at each stop only what that stop alone can show. Every check is a launch per stop, and
  a check of state that the next command heals, or that the closing read covers anyway,
  buys nothing: the `stack` and `load` crash tests took about 20 s each on Windows, when
  most of the six or seven launches at each stop were checks. Only a debug build has the
  hook: under `cargo test --release` no command stops, so these tests do not test what they
  name there. `bin/check-release-binary` fails a release binary that names the variable;
  `proof-load.yml` runs it on every pull request and `release.yml` on every release build.
- **Repetition is the cost.** A test that repeats a run to catch a race uses the fewest
  rounds that still catch the failure, and says in a comment how the count was chosen.

### Formatting

`rustfmt` formats the Rust code, with the settings in `rustfmt.toml`. Run `bin/fmt`
before you commit. It covers every Rust file, while `cargo fmt` alone leaves out
`tools/proof-load-desktop`. `bin/check` and CI run `bin/fmt --check`, which fails
when a file is not formatted.

`rustfmt` does not wrap comments, long strings, or some code inside macro calls.
Wrap those by hand at 100 columns. An expression that it cannot format, it leaves as
written, and the check does not report it. The causes seen here are a string or a macro
call too long for the line, and a comment in an unusual place. Break the string with `\`
at the line's end, move a part of the macro call into a variable, or move the comment.

Editors should format through `rustfmt`: RustRover's own formatter, its default,
does not read `rustfmt.toml`.

### Moving to a newer Rust

`rust-toolchain.toml` names the one Rust version that local builds and CI use; rustup installs it on
the first build. To move to a newer one, in a pull request of its own:

1. Change `channel` there and the image tag in the `Dockerfile` (a test holds them equal).
2. Run `bin/fmt` and `bin/full-suite`, and fix every warning the new version adds.
3. Let CI find the warnings that only Linux or Windows builds show.

### Maintainer commands (pult)

The repo ships a [pult](https://github.com/lonic-software/pult) manifest (`pult.yaml`)
so the operational commands are one launcher away; the real logic lives in `bin/`. Run
`pult` for the menu, or a command directly:

| Command | What it does |
| --- | --- |
| `pult check` | `bin/check` — the [formatting check](#formatting) + build + test + clippy, the same checks CI runs (CI runs the tests under cargo-nextest and skips them on docs-only pull requests), plus docs freshness. A test that reads a file under `docs/` must name it by its literal repo path (e.g. `"../../docs/guide/cli.md"`), because that is how CI tells a docs-only change from one a test depends on |
| `pult test` | just the test suite (fast loop) |
| `pult release` | `bin/release` — preflight, bump the workspace version, roll the changelog, tag `v<x.y.z>`, push (the tag triggers `.github/workflows/release.yml`) |
| `pult install` | build & install the CLI + server from this checkout |
| `pult dev-server` | `bin/serve` — a throwaway local `forklift-server` over `.dev/server` for testing lift/lower/clone |
| `pult design` | open `docs/DESIGN.html` (the source of truth) in a browser |
| `pult gen-docs` | `bin/gen-docs` — regenerate the derived docs (error codes, the command and alias list, per-command JSON schemas); `bin/gen-docs --check` only checks they are current |

Before opening or pushing to a pull request, run `bin/full-suite`. It runs every local suite
CI would, each step under a watchdog: the build, the workspace tests, proof-load's history
tests, the desktop tool, clippy and the guards. `bin/full-suite --list` names the steps, and
`--only` runs a subset. It has a `--self-test`. A warning in code that only builds on another
platform shows up in CI, on that platform's leg.

Cutting a release: `pult release` picks the next patch/minor/major from the latest `v*`
tag (or run `bin/release <x.y.z> --dry-run` to preflight without touching anything). It
refuses unless the working tree is clean, `main` is in sync with `origin/main`, and
[`CHANGELOG.md`](../../CHANGELOG.md) has entries under **Unreleased**, which it then rolls into the new
version. What earns an entry is listed in [§8](#8-keeping-docs-in-sync).

---

## 3. Conventions

[Code rules](code-rules.md) says how code is written here: the data, performance and
style rules, with their valid exceptions. Read it before writing or reviewing code.

The conventions below are load-bearing — most of them are enforced by tests and are the reason
forklift behaves predictably. From `DESIGN.html` §2:

- **Bounded memory.** The inventory (staging) is sharded per directory; whole-repo
  operations *stream* shards rather than accumulating them. No operation should
  need RAM proportional to repository size.
- **Shared parallelism.** Independent work (per-directory scans, per-file hashing,
  compression) fans out through `TaskExecutor` or `fanout_utils`; never spin up a
  pool of your own. It comes after avoiding and batching the work ([P7](code-rules.md#p7-run-in-parallel-last-through-the-shared-helpers)).
- **One runtime: tokio.** Networking is async; the file walker shares the runtime,
  so filesystem calls that would block go through `spawn_blocking`/`tokio::fs`.
- **Versioned formats, length-prefixed strings.** Every payload leads with a VLQ
  version code (adding a version is a match arm). Every user-controlled string
  (file names, descriptions, ids) is length-prefixed, never terminator-delimited
  — file names may contain any byte. Hashes may be newline-terminated (ASCII hex
  can't contain one).
- **Canonical paths.** All user paths normalize exactly once at the command
  boundary into `WarehousePath`: repo-relative, `/`-separated on every platform,
  no `.`/`..`, root = empty key. The storage layer never sees anything else.
- **Atomicity.** Object writes and every state file (refs, config, signatures) are
  temp-file + rename. Rename through `file_utils::rename` (or `rename_no_replace`),
  and delete through `file_utils::remove_file`, `remove_dir` and `remove_dir_all`:
  each waits up to a second for another process (an editor, indexer or antivirus
  scanner) to release a Windows handle that blocks it, and `clippy.toml` bans the
  bare `std::fs` and `tokio::fs` versions. Mutating commands hold the **warehouse lock**
  (a kernel lock on `.forklift/lock`, a file that is never deleted, held for the whole
  command) so a reader can
  never see a half-updated staging area. Read-only commands don't take it. Add a
  new mutating command to the lock list in `cli.rs`
  (`requires_warehouse_lock`). Every command on that list also holds the
  object store **shared** (`StoreAccessLock`, `.forklift/store-access.lock`)
  unless it deletes objects itself (`holds_store_access`); anything that deletes
  objects on a liveness or scope decision — a full repack, `gc`, `scope prune`, `store evict` —
  takes it exclusively with a try and refuses beside a writer. Bay lock first,
  store access second.
- **A build reads exactly one warehouse format.** `WAREHOUSE_FORMAT` is checked when a warehouse is
  opened, and the open holds `format.lock` shared until the process exits. A change to anything a
  warehouse keeps on disk starts from [the format contract](../format/WAREHOUSE_FORMAT.md).
- **The remote is untrusted storage + thin verifiers.** Anything a client uploads
  is unverified until the server checks it (hash, signature, privileges). Anything
  a client downloads is verifiable offline (content addressing + signatures).
  Nor may a peer decide how much memory we spend: read a response through
  `util::body_utils` with a cap derived from what the request can produce, stream
  anything without a fixed bound (bundles) to disk or to the importer, and build
  every zstd decoder with `object_utils::bounded_zstd_decoder` /
  `bounded_zstd_dictionary_decoder`. `clippy.toml` bans the uncapped alternatives,
  so `cargo clippy` fails on a new one; a deliberate exception carries an
  `#[allow]` with its justification.
- **Timestamps never decide security.** Validity questions (trust boundaries,
  revocation) are decided by exact ancestry in the parcel graph, never by time — a
  forged or shifted clock must change nothing.

---

## 4. Where things live

Core (`crates/forklift-core/src/`):

| Area | Modules |
|------|---------|
| Object store | `util/object_utils`, `util/file_utils`, `builder/object/…`, `parser/object/…` |
| Inventory (staging) | `util/inventory_utils`, `util/stocktake_utils`, `model/inventory` |
| Refs & history | `util/pallet_utils`, `model/parcel` |
| Diff & merge | `util/diff`, `util/lcs`, `util/merge_utils` |
| Trust / office / keys | `util/office_utils`, `util/sign_utils`, `util/audit_utils` |
| Remote protocol | `util/remote_utils`, `util/bundle_utils`, `model/remote` |
| Hooks (provider seam) | `util/hook_utils`, `model/hooks` |
| Config / identity | `util/config_utils`, `model/operator` |
| Parallelism | `model/task` (the `TaskExecutor`), `util/fanout_utils` |

CLI (`crates/forklift/src/`): `cli.rs` (the clap command surface — the single
source of truth for commands, flags, aliases, help), `main.rs` (dispatch),
`commands/<name>.rs` (one handler per command), `output.rs` (the `--json`
envelope + error/exit-code taxonomy), `passphrase.rs` (the terminal side of key
unlocking).

Docs: `format/` (byte specs, authoritative), `DESIGN.html` (design + roadmap +
changelog), `SERVER.md` (server ops), `MACHINE_INTERFACE.md` (`--json`/MCP),
`guide/` (these user-facing guides).

---

## 5. Adding a command

1. **Define it in `cli.rs`** — a variant on the `Command` enum with its args,
   flags, `visible_alias`, and `long_about`. This is the single source of truth
   for the surface; the generated help comes from here.
2. If it needs a warehouse, add it to `requires_warehouse`; if it mutates state,
   add it to `requires_warehouse_lock` (both in `cli.rs`).
3. **Write the handler** in `commands/<name>.rs`. Keep logic in `forklift-core`;
   the handler orchestrates and presents.
4. **Present through `output`** so `--json` works for free: build a `Serialize`
   result type implementing `CommandOutput`, and `output::emit(&result)` — the
   envelope's `command` comes from the parsed command line, never the handler; human mode calls `render_human()`, JSON mode wraps it in the envelope. For a
   one-line outcome use `output::message`; for silenced-under-`--json` progress
   lines use the `human!` macro. **Nothing else may print to stdout**, or `--json`
   stops being a single valid document.
5. **Dispatch it** in `main.rs`.
6. **Test it** in `tests/cli.rs` (or `tests/remote.rs` for remote behavior). Assert
   both the human output and, where it matters, the `--json` envelope.
7. **Document it** in [`cli.md`](cli.md), and run `bin/gen-docs` to add it to the generated
   command list.
8. **Approve it in `crates/forklift/surface/`.** `spec.txt` is the reviewed list of every
   command: place the new one there and classify it against each list's definition (the daily
   loop, destructive, recorded text). A family nested inside another (`self alias`) gets its own
   `self alias: install uninstall status` line, written after the line that lists it. The
   surface tests (`cargo test -p forklift --bin forklift surface_check`) fail until it agrees
   with the binary. A new name may make a prefix people
   type ambiguous (`pi` stops meaning `pick` once `pin` exists); that is expected, because
   prefixes are only for typing. Each option of a command with subcommands takes no value or
   exactly one, so the prefix expansion in `crates/forklift/src/prefix.rs` can tell its
   subcommand from its arguments; that module's tests hold it. Such a command may take positional
   arguments too (`park <paths>…`), and there the expansion matches only a subcommand's exact
   name, since a path may start one. A flag never switches a command into a different operation: an on/off flag
   declared to conflict with a positional argument (`--abort` against a URL) is a second
   operation, and the surface tests refuse it, so make it a subcommand of its own.
9. **Decide whether agents drive it.** `forklift mcp` generates its tools from the command
   definition, so a new command is an agent tool with nothing more to do: its one-line and long
   descriptions are the tool's description and each argument's help is that argument's (put
   anything an agent needs to know in the help, not elsewhere). A command only a person should
   run goes on `HUMAN_ONLY` in `crates/forklift/src/commands/mcp.rs`, with the reason, and an
   argument no agent should pass on `HUMAN_ONLY_ARGS`, which serves the tool without it. The MCP
   unit tests (`cargo test -p
   forklift --bin forklift commands::mcp`) parse every tool's arguments against the command and
   fail when one would be misread.

Any message that names a command does so as `forklift <command> …`, spelled out in full. The
same tests parse every such mention in the crates' string literals and the binary's help text
against the binary, so a hint naming a renamed command, a flag that does not exist, or a prefix
(`forklift pall`) fails CI. A top-level command named in double quotes or backticks
without `forklift ` in front fails too, because the check could not read it.

---

## 6. Formats and versioning

Object, tree, parcel, signature, pallet-ref, bundle, remote-protocol and
tracked-metadata formats each have a spec in `format/`. When you change one:

- Bump the version (a new VLQ code / a new date on the protocol) and add a
  match arm — never repurpose an existing version.
- Update the spec in `format/` so it stays byte-accurate.
- Additive protocol endpoints (old servers `404`, clients fall back) don't need a
  version bump; document the fallback.
- A forklift-server route is an entry in `ROUTES` in `crates/forklift-server/src/server.rs`
  and a row in the route table of
  [the remote protocol](../format/REMOTE_PROTOCOL.md#forklift-servers-routes). The server's tests
  fail when the two disagree, when a route is registered any other way, or when a path answers a
  method its entries do not name.
- A new file or folder name is a `FILE_NAME_*`, `FOLDER_NAME_*`, `FILE_SUFFIX_*` or
  `FILE_EXTENSION_*` constant with a row in the census of
  [the format contract](../format/WAREHOUSE_FORMAT.md#the-census); a test fails
  until it has one. A changed record or object version, or a renamed record kind, fails the frozen
  `versions` snapshot until `WAREHOUSE_FORMAT` is bumped, and a bump needs the new
  format's fixtures made with `freeze_the_current_format_fixtures` (and, for the
  AWS head, `freeze_the_current_aws_format_fixture` after an `AWS_FORMAT` bump).
- Pre-release, forklift does **not** carry legacy-tolerance code for its own
  older on-disk formats (there are no external users yet). This is a deliberate
  decision — see the `DESIGN.html` §8.14 note — so a format change may require
  rebuilding a warehouse. Don't add legacy shims without a reason recorded in the
  design doc.

---

## 7. Commit and PR conventions

**Licensing and the CLA.** The legal side of contributing lives in the root
[`CONTRIBUTING.md`](../../CONTRIBUTING.md): client/core/docs contributions are
inbound = outbound (MIT/Apache, no paperwork); contributions touching the server
heads (`forklift-server`, `forklift-aws-lambda`) or the infrastructure that
deploys them (`infra/aws-serverless`) require the
[CLA](../../CLA.md), signed once via a bot comment on your pull request.

Commit subjects follow `Area - Topic: short description`, e.g.
`Trust - Revocation: reason + distrust boundary`. The body explains the *why* and
the invariants touched, not just the *what*. A pull request's description names any
[code rule](code-rules.md) it takes an exception to, and gives the first line `bin/comment-report`
prints. When a feature lands, flip its status
chip in `DESIGN.html` §5 and add a dated changelog row in §9 — the doc is
maintained alongside the code.

---

## 8. Keeping docs in sync

Documentation is part of the change, not a follow-up. Some of it is checked: the generated docs,
the format census, the guide pages and the links fail CI when stale. The rest is checked by nobody,
and has been missed for that reason, so a pull request's description says which of the entries below
it touched, or that none applied. When a change alters:

- **anything a user of a release would notice** → add an entry under **Unreleased** in
  [`CHANGELOG.md`](../../CHANGELOG.md), in the same pull request. That means:
  - a command, flag, alias, exit code or `--json` field added, removed or changed in meaning, and any
    `--json` schema bump (update the schema number the entry names);
  - an on-disk or wire format change, above all one that makes existing warehouses or remotes
    refuse;
  - behaviour a user relies on, such as what is tracked, ignored, staged, refused or overwritten;
  - a fix to data loss, a security property or trust verification, named on its own line;
  - something removed.

  Leave out what no user can observe: refactors, tests, CI, internal speed-ups without a measured
  user-visible effect, and docs-only changes. Many small fixes of one kind share one line. Write
  for someone deciding whether to upgrade, not as a diff summary; a pull request title is not an
  entry;
- **a code rule** → update [`code-rules.md`](code-rules.md) and its one-line version in
  [`CLAUDE.md`](../../CLAUDE.md); the `code_rules` test fails when their titles differ;
- **a command's flags, name, or behavior** → update [`cli.md`](cli.md), and run `bin/gen-docs`
  when its name, alias or one-line help changed;
- **anything [`tutorial.md`](tutorial.md), [`concepts.md`](concepts.md), [`team.md`](team.md),
  [`cache.md`](cache.md), [`leaving.md`](leaving.md), [`leaked-secret.md`](leaked-secret.md) or
  [`switching.md`](switching.md) runs or shows** → update the page. The
  `guide_pages` test in `crates/forklift/tests/integration/` runs each page's commands in order and
  fails when one fails or prints something other than the page shows. Any page that gains a
  `console` block must live in `docs/guide/` and be added to that test's `RUN_PAGES`, which it
  enforces. A page that follows several people switches machines with a `<!-- machine: NAME -->`
  line between blocks, a value printed by one step and used by a later one is written `<name>`,
  and the lines under a server's startup line are everything its terminal prints later; a `git`
  step runs with none of the developer's git configuration. The module comment of `guide_pages.rs`
  says how each of these runs;
- **Proof Load's fault classes, grades, flags, lanes, report, perf report or replay report** → update
  [`proof-load.md`](proof-load.md), and the READMEs of `crates/proof-load` and
  `tools/proof-load-desktop` where they show it. Two tests in `cargo test -p proof-load` fail when
  the page leaves out a fault class, a grade or a flag of any `proof-load` subcommand;
- **a heading another page links to** → fix the links. The `doc_links` test reads every `.md` page
  in the repository and fails on a relative link to a missing file or a missing heading;
- **trust / office / key behavior** → update [`trust-and-identity.md`](trust-and-identity.md);
- **server flags / ops** → update [`../SERVER.md`](../SERVER.md);
- **the `--json` envelope, error codes, or MCP tools** → update
  [`../MACHINE_INTERFACE.md`](../MACHINE_INTERFACE.md);
- **a byte format** → update the spec in [`../format/`](../format/);
- **a design decision** → record it in [`../DESIGN.html`](../DESIGN.html) with a
  dated changelog row (the design's own history, which is not `CHANGELOG.md`), and flip the
  feature's status chip in its §5 when it lands;
- **the parallelism of an operation** → update its status in
  [`../PARALLELIZATION_PLAN.md`](../PARALLELIZATION_PLAN.md);
- **a performance item listed in [`../PERFORMANCE_BACKLOG.md`](../PERFORMANCE_BACKLOG.md)** → update
  the entry, with the measurement;
- **a row `proof-load perf` judges clearly slower, or one it no longer does** → add or remove its
  entry in `crates/proof-load/perf-tickets.json`, as
  [the guide's performance section](proof-load.md#the-verdict) says;
- **a merge `proof-load replay` fails on, or one a change fixes** → add its entry in
  `crates/proof-load/replay-tickets.json`, or remove it with the fix, as
  [the guide's replay section](proof-load.md#tickets-and-the-verdict) says.

The guides intentionally *reference* rather than duplicate `SERVER.md`,
`MACHINE_INTERFACE.md`, `DESIGN.html`, and `format/`, so there's a single place to
update for each concern. Keep it that way — duplication is what drifts.

**Generated docs never need this by hand.** `docs/generated/errors.md` (the error/exit-code
table), `docs/generated/commands.md` (every command and subcommand with its aliases),
`docs/generated/json-schemas.md` (every command's `--json` `data` schema) and
`docs/generated/mcp-tools.md` (every MCP tool with its arguments) are
produced by `bin/gen-docs` from the code itself — the `ErrorCode` enum, the clap command
definition in `crates/forklift/src/cli.rs`, and the
`#[derive(schemars::JsonSchema)]` output structs in `crates/forklift/src/commands/`
(behind the dev-only `docgen` cargo feature, never enabled in a release build; see
`crates/forklift/src/docgen.rs`). Each command registers its structs from a
`__docgen_schemas` fn through `docgen::OutputSchema::of`, which describes the serialized
shape: a field with `skip_serializing_if` comes out optional without needing
`#[serde(default)]`. `bin/gen-docs --check` regenerates them into a scratch directory
and diffs against the committed copy; CI's "generated docs" job and `bin/check` both run it, so
**stale generated docs fail CI** — if you add an error code, add or rename a command or alias,
change a command's one-line help, or change a command's `--json` output, run `pult gen-docs`
(or `./bin/gen-docs`) and commit the result along with your change; you don't hand-edit those
files. Other docs link to these pages rather than copying their tables.

The doc comments those pages are rendered from are read by people outside the project, so the
generator refuses a page that cites a `FORK-<n>` ticket, a `§<n>` section of the design
document, or a review-round label (`S<n>-F<n>`, "review round …", "round <n> finding"): a
reader cannot open any of them. State the reasoning
in the comment itself. Elsewhere in the source, a ticket reference is fine as provenance beside
reasoning that is already written out, but never as the only place the reasoning lives.
