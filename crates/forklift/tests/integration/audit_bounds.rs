//! The incremental audit reads nothing behind the head it already trusts.
//!
//! These tests do not count reads — they make the reads *impossible*. A real warehouse is
//! built with the CLI, the commit-graph is warmed, and then the parcel objects behind the
//! already-verified head are **deleted from the object store**. A bounded audit still
//! succeeds, which proves it never touched them; the full `audit` over the same warehouse
//! fails, which proves the deletion was real and the test could have noticed.
//!
//! Two shapes matter, and only the second one ever went wrong:
//!
//! * a **linear** lift, whose frontier is the single hash `old_head`; and
//! * a **merge** lift whose second parent forks *below* `old_head`. Its frontier is the
//!   merge-base set, which one hash cannot express — so the old walk sailed past the fork
//!   point and re-verified ancestry that was audited when `old_head` was committed.

use std::path::PathBuf;
use std::process::Output;

use forklift_core::globals::StorageRootScope;
use forklift_core::util::audit_utils::SealedTolerance;
use forklift_core::util::scope_utils::PathScope;
use forklift_core::util::sealed_utils::SealOp;
use forklift_core::util::{
    audit_utils, file_utils, graph_utils, object_utils, office_utils, pallet_utils, sealed_utils,
    tree_utils, unavailable, withholding,
};

use crate::common;
use common::forklift_command;

/// The chunk threshold (bytes): content at or above this is stored chunked. Mirrors
/// `chunk_utils::CHUNK_THRESHOLD_BYTES` (a frozen format constant).
const CHUNK_THRESHOLD: usize = 8 * 1024 * 1024;

/// One isolated, signed warehouse with its own home for global config + keys.
struct Warehouse {
    root: PathBuf,
    home: PathBuf,
}

impl Warehouse {
    fn new(name: &str) -> Warehouse {
        let base = std::env::temp_dir().join(format!(
            "forklift-audit-bounds-{}-{}",
            name,
            std::process::id()
        ));
        let root = base.join("warehouse");
        let home = base.join("home");
        let _ = forklift_core::util::file_utils::remove_dir_all(&base);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let warehouse = Warehouse { root, home };
        warehouse.run_ok(&["prepare"]);
        warehouse.run_ok(&["config", "set", "operator.identifier", "audit@forklift"]);
        warehouse.run_ok(&["office", "enroll"]);

        warehouse
    }

    fn run(&self, args: &[&str]) -> Output {
        forklift_command()
            .args(args)
            .current_dir(&self.root)
            .env("FORKLIFT_GLOBAL_CONFIG", self.home.join("global-config.toml"))
            .env("FORKLIFT_KEYS_DIR", self.home.join("keys"))
            .output()
            .unwrap()
    }

    fn run_ok(&self, args: &[&str]) -> Output {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "`{}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    /// Write a file and stack it as a signed parcel; return the new head of whichever pallet
    /// is currently checked out (the merge test stacks on a branch, not on `main`).
    fn stack(&self, file: &str, content: &str, message: &str) -> String {
        self.stack_files(&[(file, content)], message)
    }

    /// Write several files and stack them as **one** parcel; return the new head.
    ///
    /// The one-file [`stack`] cannot express a parcel that introduces a whole directory at once,
    /// and the difference decides whether a fixture discriminates. Splitting `P` — which
    /// introduces `b/` containing two files — into two parcels puts the first file in a tree no
    /// later prune ever explains, so the missing blob is caught under any ordering and the test
    /// passes before and after the fix it exists to pin.
    fn stack_files(&self, files: &[(&str, &str)], message: &str) -> String {
        for (file, content) in files {
            let path = self.root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }

        self.run_ok(&["load", "."]);
        self.run_ok(&["stack", "-m", message]);

        self.head(&self.current_pallet())
    }

    /// Write a large (chunk-threshold-crossing) file of deterministic bytes and stack it as a
    /// signed parcel; return the new head. The bytes are seeded and RNG-free, so the file chunks
    /// reproducibly.
    fn stack_large(&self, file: &str, seed: u64, size: usize, message: &str) -> String {
        let path = self.root.join(file);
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

        self.run_ok(&["load", "."]);
        self.run_ok(&["stack", "-m", message]);
        self.head(&self.current_pallet())
    }

    /// Delete an arbitrary object (not a parcel — no signature sidecar) from the store.
    fn delete_object(&self, hash: &str) {
        let objects = self.root.join(".forklift").join("objects").join(&hash[0..2]);
        forklift_core::util::file_utils::remove_file(objects.join(&hash[2..]))
            .expect("the object existed");
    }

    /// Overwrite an object's on-disk bytes with garbage: the file stays *present* (a presence
    /// check still passes) but its bytes no longer decode/hash to the name, so any read fails.
    fn corrupt_object(&self, hash: &str) {
        let objects = self.root.join(".forklift").join("objects").join(&hash[0..2]);
        std::fs::write(objects.join(&hash[2..]), b"corrupted-not-valid-zstd")
            .expect("the object existed");
    }

    fn current_pallet(&self) -> String {
        // The bay position record: a header line, then the pallet name, then the base.
        std::fs::read_to_string(self.root.join(".forklift").join("position"))
            .unwrap()
            .lines()
            .nth(1)
            .unwrap()
            .to_string()
    }

    fn head(&self, pallet: &str) -> String {
        let name = pallet.strip_prefix('@').unwrap_or(pallet);
        let dir = if pallet.starts_with('@') { "meta" } else { "pallets" };

        std::fs::read_to_string(self.root.join(".forklift").join(dir).join(name))
            .unwrap()
            .trim()
            .to_string()
    }

    /// Delete a parcel's object (and signature sidecar) from the store. The commit-graph
    /// keeps its record, so ancestry is still *navigable* — but nothing can read the parcel.
    fn delete_parcel(&self, hash: &str) {
        let objects = self.root.join(".forklift").join("objects").join(&hash[0..2]);

        forklift_core::util::file_utils::remove_file(objects.join(&hash[2..]))
            .expect("the parcel object existed");
        let _ = forklift_core::util::file_utils::remove_file(
            objects.join(format!("{}.sig", &hash[2..])),
        );
    }

    /// Delete `paths` from the working tree and stack that, so only history reaches their content.
    /// A keeper file stays, so the parcel is not empty.
    fn drop_from_checkout(&self, paths: &[&str]) {
        std::fs::write(self.root.join("keeper.txt"), "keeper\n").unwrap();
        for path in paths {
            forklift_core::util::file_utils::remove_file(self.root.join(path)).unwrap();
        }
        self.run_ok(&["load", "."]);
        self.run_ok(&["stack", "-m", "drop"]);
    }

    /// Write the sealed-by-hash record holding exactly `hashes`, as the record's writers would.
    fn seal(&self, hashes: &[&str]) {
        let mut bytes = sealed_utils::header_bytes();
        for hash in hashes {
            bytes.extend(sealed_utils::encode_frame(SealOp::Record, hash).unwrap());
        }

        std::fs::write(self.root.join(".forklift").join("sealed"), bytes).unwrap();
    }

    /// Write the record of applied redactions holding exactly `hashes`, as the apply would.
    fn apply(&self, hashes: &[&str]) {
        let mut sorted = hashes.to_vec();
        sorted.sort();
        let lines: String = sorted.iter().map(|hash| format!("{}\n", hash)).collect();
        std::fs::write(
            self.root.join(".forklift").join("redactions-applied"),
            forklift_core::util::record_utils::with_digest(
                format!("/forklift-redactions-applied 2\n{}", lines).into_bytes(),
            ),
        )
        .unwrap();
    }

    /// Run `work` inside this warehouse's storage scope.
    fn scoped<T>(&self, work: impl FnOnce() -> T) -> T {
        let _scope = StorageRootScope::enter(&self.root);

        work()
    }
}

/// The trust anchor and verified office state, for the signature audit. Call inside a scope.
fn office() -> (office_utils::TrustAnchor, office_utils::OfficeState) {
    let anchor = office_utils::read_trust_anchor().unwrap().expect("trust is established");
    let office_head = pallet_utils::all_pallet_refs()
        .unwrap()
        .into_iter()
        .find(|(pallet_ref, _)| pallet_ref.to_wire() == "@office")
        .map(|(_, head)| head)
        .expect("an office head");

    let state = audit_utils::verify_office_chain(&anchor, &office_head).expect("the office chain");

    (anchor, state)
}

/// The unbounded audit reports the newest failure, because it walks breadth-first from `head`.
///
/// FORK-94 gave the *incremental* gate a parents-first sort, which its candidate bases require.
/// The unbounded walk needs no such order — with no `known_complete` its base set is empty at
/// every parcel — and applying the sort there anyway would have silently swapped which of several
/// missing objects an operator is told about, from newest-first to genesis-first. That is the mode
/// several tests above use as their control, so the sort is gated and this pins the order that
/// gating preserves. Ungate it and this test names the wrong blob.
#[test]
fn the_unbounded_audit_reports_the_newest_missing_object_not_the_oldest() {
    let warehouse = Warehouse::new("fork94-unbounded-order");

    let old = warehouse.stack_files(&[("old.txt", "old\n")], "K introduces old.txt");
    let new = warehouse.stack_files(&[("new.txt", "new\n")], "N introduces new.txt");

    warehouse.scoped(|| {
        graph_utils::build_from_heads(std::slice::from_ref(&new)).expect("warm the graph");

        let old_tree = object_utils::load_parcel(&old).unwrap().tree_hash;
        let new_tree = object_utils::load_parcel(&new).unwrap().tree_hash;

        // One blob per parcel, so which one the error names says which parcel was walked first.
        let (old_blob, _) = object_utils::resolve_tree_file(&old_tree, "old.txt")
            .unwrap()
            .expect("old.txt is tracked");
        let (new_blob, _) = object_utils::resolve_tree_file(&new_tree, "new.txt")
            .unwrap()
            .expect("new.txt is tracked");
        assert_ne!(old_blob, new_blob, "the two blobs must differ or the order is unobservable");

        warehouse.delete_object(&old_blob);
        warehouse.delete_object(&new_blob);

        let err = audit_utils::verify_parcel_closure(&new, None)
            .expect_err("both blobs are gone, so the unbounded walk must fail");
        assert!(
            err.contains(&new_blob) && !err.contains(&old_blob),
            "the unbounded audit must name the newest failure ({}), not the oldest ({}): {}",
            new_blob,
            old_blob,
            err
        );
    });
}

/// A linear lift audits only its new parcels: the ancestry behind `old_head` is not read,
/// so deleting it changes nothing.
#[test]
fn a_linear_lift_reads_nothing_behind_the_verified_head() {
    let warehouse = Warehouse::new("linear");

    let first = warehouse.stack("app.txt", "v1\n", "first");
    warehouse.stack("app.txt", "v2\n", "second");
    let old_head = warehouse.stack("app.txt", "v3\n", "third");
    let new_head = warehouse.stack("app.txt", "v4\n", "the new segment");

    warehouse.scoped(|| {
        graph_utils::build_from_heads(std::slice::from_ref(&new_head))
            .expect("warm the commit-graph");
    });

    // Behind the verified head, and therefore none of the audit's business.
    warehouse.delete_parcel(&first);

    warehouse.scoped(|| {
        let (anchor, state) = office();

        audit_utils::verify_parcel_closure(&new_head, Some(&old_head))
            .expect("the bounded closure check never reads behind the verified head");

        audit_utils::verify_pallet_history(&new_head, &anchor, &state, &[old_head.as_str()])
            .expect("the bounded signature audit never reads behind the verified head");

        // The control: the deletion was real, and an unbounded audit still catches it.
        audit_utils::verify_parcel_closure(&new_head, None)
            .expect_err("a full audit must still find the missing parcel");
    });
}

/// The case that was actually broken. A merge whose second parent forks *below* `old_head`
/// must not walk past the fork point: everything there is reachable from `old_head`, and was
/// verified when `old_head` was committed.
#[test]
fn a_merge_lift_reads_nothing_below_the_fork_point() {
    let warehouse = Warehouse::new("merge");

    // The fork base, and one parcel behind it — both ancestors of `old_head`.
    let root = warehouse.stack("app.txt", "root\n", "root");
    let base = warehouse.stack("app.txt", "base\n", "base");

    // A branch forking at `base`, never lifted: its parcels are genuinely new.
    warehouse.run_ok(&["pallet", "create", "feature"]);
    let branch = warehouse.stack("feature.txt", "from the branch\n", "on the branch");

    // main moves on; that head is what the remote already trusts.
    warehouse.run_ok(&["shift", "main"]);
    let old_head = warehouse.stack("app.txt", "moved on\n", "on main");

    warehouse.run_ok(&["consolidate", "feature"]);
    let new_head = warehouse.head("main");

    warehouse.scoped(|| {
        let parents = graph_utils::parents(&new_head).expect("the merge parcel");
        assert_eq!(parents.len(), 2, "consolidate stacked a real merge parcel");

        graph_utils::build_from_heads(std::slice::from_ref(&new_head))
            .expect("warm the commit-graph");
    });

    // `root` and `base` are below the fork. They are ancestors of `old_head`, so an audit of
    // the merge has no business reading them — but the old single-hash frontier did, because
    // the walk reached them through the branch without ever passing `old_head`.
    warehouse.delete_parcel(&root);
    warehouse.delete_parcel(&base);

    warehouse.scoped(|| {
        let (anchor, state) = office();

        // The new segment is exactly the merge parcel and the branch parcel.
        let fresh = audit_utils::new_parcels(&new_head, Some(&old_head)).expect("the new segment");
        assert_eq!(fresh, vec![new_head.clone(), branch.clone()]);

        audit_utils::verify_parcel_closure(&new_head, Some(&old_head))
            .expect("the bounded closure check stops at the merge base");

        audit_utils::verify_pallet_history(&new_head, &anchor, &state, &[old_head.as_str()])
            .expect("the bounded signature audit stops at the merge base");

        // The control.
        audit_utils::verify_parcel_closure(&new_head, None)
            .expect_err("a full audit must still find the missing parcels");
    });
}

/// The commit-gate closure audit descends a chunked file's recipe and presence-checks every
/// chunk **non-tolerantly** (§9.4b W4): a ref must never advance over a chunked file whose chunks
/// never reached the store, or the file is silently unmaterializable forever. Deleting one chunk —
/// while the recipe itself stays present — makes the closure check fail, exactly the failure mode a
/// walk that stopped at the recipe hash would have missed.
#[test]
fn the_closure_check_fails_when_a_chunk_of_a_chunked_file_is_missing() {
    let warehouse = Warehouse::new("chunk-missing");

    warehouse.stack("small.txt", "a small file\n", "first");
    let head = warehouse.stack_large("big.bin", 0xABCD, CHUNK_THRESHOLD + 50_000, "a giant");

    warehouse.scoped(|| {
        graph_utils::build_from_heads(std::slice::from_ref(&head)).expect("warm the commit-graph");

        // The whole closure — recipe and every chunk — is present, so the check passes.
        audit_utils::verify_parcel_closure(&head, None).expect("all chunks present");

        // Resolve the chunked file's recipe and pick one of its chunks to delete.
        let tree = object_utils::load_parcel(&head).expect("the head parcel").tree_hash;
        let (recipe_hash, item_type) = object_utils::resolve_tree_file(&tree, "big.bin")
            .expect("resolve")
            .expect("big.bin is tracked");
        assert!(item_type.is_chunked(), "the giant is stored chunked");

        let recipe = object_utils::load_recipe(&recipe_hash).expect("the recipe");
        let victim = recipe.chunks[0].hash.clone();

        // The recipe stays; only a chunk is gone — a walk stopping at the recipe hash would pass.
        warehouse.delete_object(&victim);
        assert!(
            file_utils::does_object_exist(&recipe_hash).unwrap(),
            "the recipe itself is still present"
        );

        let err = audit_utils::verify_parcel_closure(&head, None)
            .expect_err("a missing chunk must fail the closure check");
        assert!(
            err.contains(&victim) && err.contains("missing"),
            "the error names the missing chunk: {}",
            err
        );
    });
}

/// A reload heals a chunked file's objects as it heals a small file's blob: once the file's stat
/// misses, its unchanged content is re-ingested in the store-writing mode, so a chunk that went
/// missing from the store comes back.
#[test]
fn a_reload_restores_a_missing_chunk_of_an_unchanged_chunked_file() {
    let warehouse = Warehouse::new("chunk-heal");

    let head = warehouse.stack_large("big.bin", 0x5EED, CHUNK_THRESHOLD + 50_000, "a giant");
    let victim = warehouse.scoped(|| {
        let tree = object_utils::load_parcel(&head).expect("the head parcel").tree_hash;
        let (recipe_hash, _) = object_utils::resolve_tree_file(&tree, "big.bin")
            .expect("resolve")
            .expect("big.bin is tracked");
        object_utils::load_recipe(&recipe_hash).expect("the recipe").chunks[0].hash.clone()
    });
    warehouse.delete_object(&victim);

    // Same content, different mtime: the stat misses and the content is re-proved.
    let earlier = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    std::fs::OpenOptions::new()
        .write(true)
        .open(warehouse.root.join("big.bin"))
        .unwrap()
        .set_modified(earlier)
        .unwrap();
    warehouse.run_ok(&["load", "."]);

    assert!(
        warehouse.scoped(|| file_utils::does_object_exist(&victim).unwrap()),
        "the reload must store the missing chunk again"
    );
}

/// The subtree prune (§9.4b W1): a push that leaves a large chunked file untouched must not
/// re-presence-check its ~million chunks. Proven by making the check *impossible* — a chunk of the
/// unchanged file is deleted, yet the incremental check still passes, because the file's subtree is
/// byte-identical to the prior head's and is skipped whole. The control (a full audit, and a later
/// push that *does* touch the file) proves the deletion was real and that W4 still bites the moment
/// the file changes.
#[test]
fn the_prune_skips_an_unchanged_chunked_file_but_a_touching_push_still_catches_a_missing_chunk() {
    let warehouse = Warehouse::new("prune-unchanged-chunked");

    warehouse.stack("small.txt", "v1\n", "first");
    // Introduce the large chunked file under data/.
    let with_big =
        warehouse.stack_large("data/big.bin", 0x1234, CHUNK_THRESHOLD + 40_000, "add the giant");
    // A push that touches ONLY small.txt — data/big.bin is byte-identical across this step.
    let touched_small = warehouse.stack("small.txt", "v2\n", "touch only the small file");

    warehouse.scoped(|| {
        graph_utils::build_from_heads(std::slice::from_ref(&touched_small))
            .expect("warm the graph");

        // Everything is present, so the incremental check passes to begin with.
        audit_utils::verify_parcel_closure(&touched_small, Some(&with_big)).expect("all present");

        // Delete a chunk of the (unchanged) big.bin — the recipe itself stays present.
        let big_tree = object_utils::load_parcel(&with_big).unwrap().tree_hash;
        let (recipe_hash, item_type) = object_utils::resolve_tree_file(&big_tree, "data/big.bin")
            .unwrap()
            .expect("big.bin is tracked");
        assert!(item_type.is_chunked(), "the giant is stored chunked");
        let victim = object_utils::load_recipe(&recipe_hash).unwrap().chunks[0].hash.clone();
        warehouse.delete_object(&victim);

        // THE PRUNE: `with_big` → `touched_small` did not change data/big.bin, so its subtree is
        // pruned by pure hash comparison — the missing chunk is never even looked for. (The same
        // trust the incremental audit already extends to everything behind `known_complete`.)
        audit_utils::verify_parcel_closure(&touched_small, Some(&with_big))
            .expect("an unchanged chunked file's chunks are not re-checked (the W1 prune)");

        // The control: a FULL audit walks big.bin and catches the hole — so the incremental pass
        // skipped it by the prune, not because the deletion failed to take.
        let err = audit_utils::verify_parcel_closure(&touched_small, None)
            .expect_err("a full audit walks every chunk and finds the hole");
        assert!(err.contains(&victim) && err.contains("missing"), "{}", err);
    });

    // A later push that DOES touch data/big.bin must catch a missing chunk in the changed file —
    // the prune never weakens W4 for content the push actually introduced.
    let changed_big = warehouse.stack_large(
        "data/big.bin",
        0x9999,
        CHUNK_THRESHOLD + 40_000,
        "rewrite the giant",
    );

    warehouse.scoped(|| {
        graph_utils::build_from_heads(std::slice::from_ref(&changed_big)).expect("warm the graph");

        let big_tree = object_utils::load_parcel(&changed_big).unwrap().tree_hash;
        let (recipe_hash, _) = object_utils::resolve_tree_file(&big_tree, "data/big.bin")
            .unwrap()
            .expect("big.bin is tracked");
        let victim = object_utils::load_recipe(&recipe_hash).unwrap().chunks[0].hash.clone();
        warehouse.delete_object(&victim);

        // data/big.bin CHANGED across `touched_small` → `changed_big`, so its subtree is walked in
        // full and the missing chunk fails the non-tolerant W4 descent.
        let err = audit_utils::verify_parcel_closure(&changed_big, Some(&touched_small))
            .expect_err("a changed chunked file with a missing chunk must fail (W4 preserved)");
        assert!(err.contains(&victim) && err.contains("missing"), "{}", err);
    });
}

/// FORK-94, the soundness half: a child must never shield its own parent's audit.
///
/// The prune's candidate bases now include the parcel's **immediate parents**, not only
/// `known_complete`. A parent inside the same push vouches for content only once its own
/// top-level audit has run — so `verify_parcel_closure_with` walks the segment parents-first,
/// and `verify_tree_closure` marks a hash visited before checking the bases.
///
/// Those two are sound together and unsound apart. `new_parcels` returns the segment
/// breadth-first *from head*, so without the sort a child is audited first:
///
/// ```text
///   K → P (b/ = {y, g1})  →  N1 (b/ = {y, g2})  →  N2 (b/ = {y, g1})
/// ```
///
/// `N2` is audited first, prunes `y` against pending `N1`, completes its descent of `b/` and
/// marks that tree; `N1` likewise defers `y` to pending `P`; and `P`'s own audit — the one that
/// was to discharge the chain — reaches an already-visited tree and returns. `y`'s blob is never
/// presence-checked and the ref advances over content this push introduced. Two independent
/// adversarial passes constructed this before it was implemented; today's single-base code
/// refuses the same push, so the composed remedy would have regressed below what it replaced.
#[test]
fn a_child_cannot_shield_the_parent_that_introduced_a_missing_blob() {
    let warehouse = Warehouse::new("fork94-child-shields-parent");

    let k = warehouse.stack("base.txt", "base\n", "K");

    // P introduces b/ whole — both files in one parcel, which is what makes this discriminate.
    let p = warehouse.stack_files(&[("b/y.txt", "y\n"), ("b/g.txt", "g1\n")], "P adds b/");
    // N1 changes only g, so b/ differs from P's; N2 puts it back, so b/ equals P's again.
    warehouse.stack("b/g.txt", "g2\n", "N1 edits g");
    let n2 = warehouse.stack("b/g.txt", "g1\n", "N2 reverts g");

    warehouse.scoped(|| {
        graph_utils::build_from_heads(std::slice::from_ref(&n2)).expect("warm the graph");
        audit_utils::verify_parcel_closure(&n2, Some(&k)).expect("everything is present to begin");

        // y.txt is introduced by P and never changes after. Its blob is what a wrong order
        // lets slip: explained by a parent whose own audit is still pending.
        let p_tree = object_utils::load_parcel(&p).unwrap().tree_hash;
        let (victim, _) =
            object_utils::resolve_tree_file(&p_tree, "b/y.txt").unwrap().expect("y.txt is tracked");
        warehouse.delete_object(&victim);

        let err = audit_utils::verify_parcel_closure(&n2, Some(&k))
            .expect_err("the parcel that introduced y.txt must still presence-check its blob");
        assert!(err.contains(&victim) && err.contains("missing"), "{}", err);
    });
}

/// FORK-94, the cost half: the candidate set is the **union** of `known_complete`'s subtree and
/// the parcel's parents', never the parents alone.
///
/// Replacing rather than unioning is not never-worse, and a plain revert is the counterexample
/// that killed the first form of this fix. Content-addressing lets content move away and come
/// back: `K` holds a chunked file, `P` rewrites it, `N` puts `K`'s version back. `N`'s subtree is
/// byte-identical to `known_complete`'s, so today — and under the union — it is pruned in one
/// hash comparison. Under a parents-only prune it matches no parent, and the whole subtree is
/// descended: the revert pays the diff cost twice where the current design pays it once.
///
/// The missing chunk is how that difference becomes observable: the union never looks for it
/// (`K` already vouched for that closure — the widened skip set the memo states as this fix's
/// price), a parents-only prune descends and fails on it.
#[test]
fn a_revert_to_the_known_complete_content_is_still_pruned_whole() {
    let warehouse = Warehouse::new("fork94-revert-union");

    warehouse.stack("base.txt", "base\n", "base");
    let k = warehouse.stack_large("w/big.bin", 0x1111, CHUNK_THRESHOLD + 40_000, "K's giant");
    warehouse.stack_large("w/big.bin", 0x2222, CHUNK_THRESHOLD + 40_000, "P rewrites it");
    // Same seed and size as K, so this reverts w/ to byte-identical content — and, by
    // content-addressing, to the identical subtree hash.
    let n = warehouse.stack_large("w/big.bin", 0x1111, CHUNK_THRESHOLD + 40_000, "N reverts it");

    warehouse.scoped(|| {
        graph_utils::build_from_heads(std::slice::from_ref(&n)).expect("warm the graph");

        let k_tree = object_utils::load_parcel(&k).unwrap().tree_hash;
        let n_tree = object_utils::load_parcel(&n).unwrap().tree_hash;
        assert_eq!(
            object_utils::resolve_tree_file(&k_tree, "w/big.bin").unwrap(),
            object_utils::resolve_tree_file(&n_tree, "w/big.bin").unwrap(),
            "the revert must reproduce K's content exactly, or this fixture proves nothing"
        );

        let (recipe_hash, item_type) = object_utils::resolve_tree_file(&n_tree, "w/big.bin")
            .unwrap()
            .expect("big.bin is tracked");
        assert!(item_type.is_chunked(), "the giant is stored chunked");
        let victim = object_utils::load_recipe(&recipe_hash).unwrap().chunks[0].hash.clone();
        warehouse.delete_object(&victim);

        audit_utils::verify_parcel_closure(&n, Some(&k))
            .expect("a subtree equal to known_complete's is pruned whole, revert or not");

        // The control: a full audit does descend it, so the deletion was real and this fixture
        // could have noticed.
        let err = audit_utils::verify_parcel_closure(&n, None)
            .expect_err("a full audit walks every chunk and finds the hole");
        assert!(err.contains(&victim) && err.contains("missing"), "{}", err);
    });
}

/// FORK-94, the second reachable class: the same subtree hash presented at a **relocated** path.
///
/// Both prunes are path-wise — a subtree is explained only by a base's subtree at the same name —
/// so a hash recurring where no base carries that name is explained by nothing, however trusted
/// its content. The client has always closed this by recording a hash in its visited set *before*
/// the base check, and its comment names the case; the server pruned before marking, so a pruned
/// hash was never marked and its recurrence elsewhere was descended in full.
///
/// This needs no merge, no sparseness and no staleness — one linear commit that copies an
/// unchanged directory to a second path.
///
/// **The class is closed only when the explained occurrence is walked first, and that is a
/// property of sibling order, not of the fix.** Subtrees are walked by name, so the copy is free
/// when it sorts *after* its source and is descended in full when it sorts before. Both
/// directions are asserted below, because the honest statement of what this fix buys is "the
/// recurrence is free once the hash has been settled", not "relocation is free". A test asserting
/// only the first half would read as the stronger claim.
#[test]
fn a_copied_subtree_is_free_once_its_source_has_been_settled_but_not_before() {
    // Explained first: `app/` sorts before `zz-vendor/`, so the source is pruned (and marked)
    // before the walk reaches the copy.
    let settled_first = Warehouse::new("fork94-relocation-after");
    let k = settled_first
        .stack_files(&[("app/a.txt", "a\n"), ("app/b.txt", "b\n"), ("other.txt", "v1\n")], "K");
    let n = settled_first.stack_files(
        &[("other.txt", "v2\n"), ("zz-vendor/a.txt", "a\n"), ("zz-vendor/b.txt", "b\n")],
        "N copies app/ to zz-vendor/",
    );

    settled_first.scoped(|| {
        graph_utils::build_from_heads(std::slice::from_ref(&n)).expect("warm the graph");

        let k_tree = object_utils::load_parcel(&k).unwrap().tree_hash;
        let n_tree = object_utils::load_parcel(&n).unwrap().tree_hash;
        assert_eq!(
            object_utils::resolve_tree_file(&n_tree, "zz-vendor/b.txt").unwrap(),
            object_utils::resolve_tree_file(&k_tree, "app/b.txt").unwrap(),
            "the copy must be byte-identical, or the subtree hashes differ and nothing is pruned"
        );

        let (victim, _) = object_utils::resolve_tree_file(&k_tree, "app/b.txt")
            .unwrap()
            .expect("b.txt is tracked");
        settled_first.delete_object(&victim);

        audit_utils::verify_parcel_closure(&n, Some(&k))
            .expect("app/ is settled first, so its hash recurring at zz-vendor/ costs nothing");

        let err = audit_utils::verify_parcel_closure(&n, None)
            .expect_err("a full audit walks both paths and finds the hole");
        assert!(err.contains(&victim) && err.contains("missing"), "{}", err);
    });

    // Copy first: `aa-vendor/` sorts before `web/`, so the recurrence is reached before anything
    // has settled that hash, and it is descended in full. This is the residual the memo states.
    let copy_first = Warehouse::new("fork94-relocation-before");
    let k2 = copy_first
        .stack_files(&[("web/a.txt", "a\n"), ("web/b.txt", "b\n"), ("other.txt", "v1\n")], "K");
    let n2 = copy_first.stack_files(
        &[("other.txt", "v2\n"), ("aa-vendor/a.txt", "a\n"), ("aa-vendor/b.txt", "b\n")],
        "N copies web/ to aa-vendor/",
    );

    copy_first.scoped(|| {
        graph_utils::build_from_heads(std::slice::from_ref(&n2)).expect("warm the graph");

        let k2_tree = object_utils::load_parcel(&k2).unwrap().tree_hash;
        let (victim, _) = object_utils::resolve_tree_file(&k2_tree, "web/b.txt")
            .unwrap()
            .expect("b.txt is tracked");
        copy_first.delete_object(&victim);

        let err = audit_utils::verify_parcel_closure(&n2, Some(&k2)).expect_err(
            "a copy walked before its source is genuinely new content at that path, and is \
             descended — if this ever starts passing, the class is closed under any order and \
             this test's doc comment is overcautious",
        );
        assert!(err.contains(&victim) && err.contains("missing"), "{}", err);
    });
}

/// `audit --full` re-reads every present chunk's bytes (§9.4b): a chunk whose on-disk bytes are
/// corrupted — but still *present* — passes a normal (presence-only) audit yet fails a `--full`
/// audit, because the content-addressed re-read re-hashes it and finds the mismatch. This is the
/// integrity a normal audit deliberately does not pay for, made explicit.
#[test]
fn full_audit_re_reads_chunks_and_catches_corruption_a_presence_check_misses() {
    let warehouse = Warehouse::new("full-audit-chunk");

    let head = warehouse.stack_large("big.bin", 0x5EED, CHUNK_THRESHOLD + 60_000, "a giant");

    warehouse.scoped(|| {
        let full = forklift_core::util::scope_utils::PathScope::full();

        // Corrupt one chunk's bytes but leave the object present. (Corrupt before ever reading the
        // chunk in this process, so the read cache never holds the good bytes — the on-disk
        // corruption is what the re-read must catch. Healthy --full success is proven end to end by
        // `full_audit_cli_reports_the_content_level_it_ran`, in its own fresh process.)
        let tree = object_utils::load_parcel(&head).unwrap().tree_hash;
        let (recipe_hash, _) = object_utils::resolve_tree_file(&tree, "big.bin").unwrap().unwrap();
        let victim = object_utils::load_recipe(&recipe_hash).unwrap().chunks[0].hash.clone();
        warehouse.corrupt_object(&victim);
        assert!(file_utils::does_object_exist(&victim).unwrap(), "the chunk file is still present");

        // Presence-only audit still passes — it never reads the bytes.
        audit_utils::verify_parcel_closure_scoped(&head, None, &full, false, None)
            .expect("a normal audit presence-checks chunks and does not notice corrupted bytes");

        // --full re-reads the chunk, re-hashes it, and fails.
        audit_utils::verify_parcel_closure_scoped(&head, None, &full, true, None)
            .expect_err("a --full audit re-reads every chunk and catches the corruption");
    });
}

/// `forklift audit --full` on a healthy chunked warehouse succeeds end to end and reports the
/// stronger content level in its `--json` envelope, so a consumer can tell a `--full` pass from a
/// presence-only one.
#[test]
fn full_audit_cli_reports_the_content_level_it_ran() {
    let warehouse = Warehouse::new("full-audit-cli");
    warehouse.stack_large("data/big.bin", 0xC0FFEE, CHUNK_THRESHOLD + 30_000, "a giant");

    let out = warehouse.run_ok(&["audit", "--full", "--json"]);
    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(
        stdout.contains("\"full\":true") || stdout.contains("\"full\": true"),
        "the --json envelope echoes the --full level: {}",
        stdout
    );
    assert!(
        stdout.contains("re-read and re-hashed"),
        "the --json envelope states chunks were re-read under --full: {}",
        stdout
    );

    // A plain audit of the same warehouse must NOT claim the full level.
    let plain = warehouse.run_ok(&["audit", "--json"]);
    let plain_stdout = String::from_utf8_lossy(&plain.stdout);
    assert!(
        plain_stdout.contains("\"full\":false") || plain_stdout.contains("\"full\": false"),
        "a normal audit reports full=false: {}",
        plain_stdout
    );
}

/// The office chain is verified once per `(warehouse, anchor, office head)`, not once per
/// ref update — and the memo is keyed by warehouse, so it can never answer for a store that
/// does not hold the chain.
#[test]
fn a_verified_office_chain_is_memoized_per_warehouse() {
    let warehouse = Warehouse::new("office-memo");
    warehouse.stack("app.txt", "v1\n", "first");

    let office_head = warehouse.scoped(|| {
        pallet_utils::all_pallet_refs()
            .unwrap()
            .into_iter()
            .find(|(pallet_ref, _)| pallet_ref.to_wire() == "@office")
            .map(|(_, head)| head)
            .expect("an office head")
    });

    let anchor = warehouse.scoped(|| office_utils::read_trust_anchor().unwrap().expect("trust"));

    // First call verifies for real.
    let first = warehouse
        .scoped(|| audit_utils::verify_office_chain_memoized(&anchor, &office_head))
        .expect("the office chain verifies");

    // Make re-verification impossible: the chain's parcels are gone.
    warehouse.delete_parcel(&office_head);

    let memoized = warehouse
        .scoped(|| audit_utils::verify_office_chain_memoized(&anchor, &office_head))
        .expect("the memo answers without touching the chain");
    assert_eq!(memoized.keys.len(), first.keys.len());
    assert_eq!(memoized.users.len(), first.users.len());

    // The uncached path still reads, and still fails.
    assert!(
        warehouse.scoped(|| audit_utils::verify_office_chain(&anchor, &office_head)).is_err(),
        "the deletion was real"
    );

    // The tenant boundary: another warehouse, same anchor and head, must not inherit the
    // verified state — its object store holds no such chain.
    let other = Warehouse::new("office-memo-other");

    assert!(
        other.scoped(|| audit_utils::verify_office_chain_memoized(&anchor, &office_head)).is_err(),
        "a memo must never answer across warehouses"
    );
}

/// The frontier's edge cases, stated directly.
#[test]
fn the_new_segment_is_the_gap_between_two_heads() {
    let warehouse = Warehouse::new("frontier");

    let first = warehouse.stack("app.txt", "v1\n", "first");
    let second = warehouse.stack("app.txt", "v2\n", "second");
    let third = warehouse.stack("app.txt", "v3\n", "third");

    warehouse.scoped(|| {
        // Nothing is new relative to itself.
        assert!(audit_utils::new_parcels(&third, Some(&third)).unwrap().is_empty());

        // The gap, newest first (breadth-first from the head).
        assert_eq!(
            audit_utils::new_parcels(&third, Some(&first)).unwrap(),
            vec![third.clone(), second.clone()]
        );

        // No bound walks the whole history, and the office parcels are not in this pallet.
        let all = audit_utils::new_parcels(&third, None).unwrap();
        assert_eq!(all, vec![third.clone(), second.clone(), first.clone()]);

        // A head behind the bound contributes nothing new.
        assert!(audit_utils::new_parcels(&first, Some(&third)).unwrap().is_empty());
    });
}

/// The tree a path names in a parcel's root tree.
fn subtree(head: &str, path: &str) -> String {
    let root = object_utils::load_parcel(head).unwrap().tree_hash;
    tree_utils::resolve_subtree_hash(&root, path).unwrap().expect("the path is a directory")
}

/// The audit as `forklift audit` runs it, against the warehouse's sealed record. Returns how many
/// absent objects the record held.
fn audit(head: &str, scope: &PathScope, full: bool) -> Result<usize, String> {
    audit_counting(head, scope, full).map(|(held, ..)| held)
}

/// [`audit`], returning how many absent objects the record held, how many an applied redaction
/// did and how many the host's withholding did, apart.
fn audit_counting(
    head: &str,
    scope: &PathScope,
    full: bool,
) -> Result<(usize, usize, usize), String> {
    let tolerated = sealed_utils::read_tolerated()?;
    let tolerance = SealedTolerance::new(&tolerated);
    audit_utils::verify_parcel_closure_scoped(head, None, scope, full, Some(&tolerance))?;
    Ok((tolerance.held(), tolerance.redacted(), tolerance.withheld()))
}

/// The blob (or recipe) a file path names in a parcel's root tree.
fn file_hash(head: &str, path: &str) -> String {
    let root = object_utils::load_parcel(head).unwrap().tree_hash;
    object_utils::resolve_tree_file(&root, path).unwrap().expect("the path is a file").0
}

/// An absent tree the record holds is held by hash alone: audit tolerates it and everything
/// beneath it, absent too. The push gate, given the same store and record, still refuses.
#[test]
fn audit_tolerates_a_recorded_absent_tree_and_what_lies_under_it_but_the_push_gate_does_not() {
    let warehouse = Warehouse::new("sealed-tree");
    let head = warehouse
        .stack_files(&[("keep/a.txt", "a\n"), ("gone/x/y.txt", "y\n"), ("gone/z.txt", "z\n")], "K");

    warehouse.scoped(|| {
        let full = PathScope::full();
        let gone = subtree(&head, "gone");
        let below = file_hash(&head, "gone/z.txt");
        warehouse.delete_object(&gone);
        warehouse.delete_object(&below);

        let err = audit(&head, &full, false).expect_err("an unrecorded absent tree is a loss");
        assert!(err.contains(&gone), "{}", err);

        warehouse.seal(&[&gone]);
        let held = audit(&head, &full, false)
            .expect("a recorded absent tree is held by hash, and nothing under it is checked");
        assert_eq!(held, 1, "the tree alone is held; nothing beneath it is reached");
        audit(&head, &full, true).expect("audit --full tolerates it too");

        let err = audit_utils::verify_parcel_closure(&head, None)
            .expect_err("the push gate tolerates no recorded absence");
        assert!(err.contains(&gone), "{}", err);
    });
}

/// An absent blob or recipe an applied redaction names is tolerated with no sealed record, and
/// counted apart from what the record holds; one a recorded hash names as well is counted as
/// redacted. An absence neither names is still a loss.
///
/// Revert: tally an applied absence as held → `held` counts it → red; drop the applied set from
/// the tolerance → the audit refuses the redacted blob → red.
#[test]
fn audit_tolerates_an_applied_absence_and_counts_it_apart() {
    let warehouse = Warehouse::new("applied-blob");
    let head = warehouse.stack_files(&[("a.txt", "a\n"), ("b.txt", "b\n"), ("c.txt", "c\n")], "K");

    warehouse.scoped(|| {
        let full = PathScope::full();
        let (a, b, c) =
            (file_hash(&head, "a.txt"), file_hash(&head, "b.txt"), file_hash(&head, "c.txt"));
        for hash in [&a, &b, &c] {
            warehouse.delete_object(hash);
        }
        warehouse.apply(&[&a, &b]);
        warehouse.seal(&[&b]);

        let err = audit(&head, &full, false).expect_err("an absence neither names is a loss");
        assert!(err.contains(&c), "{}", err);

        warehouse.seal(&[&b, &c]);
        assert_eq!(
            audit_counting(&head, &full, false).unwrap(),
            (1, 2, 0),
            "c held; a and b redacted"
        );
        assert_eq!(
            audit_counting(&head, &full, true).unwrap(),
            (1, 2, 0),
            "audit --full tolerates it too"
        );
    });
}

/// An absent file the host withholds is tolerated with no sealed record, and counted apart from
/// what the record holds and what a redaction applied here does; one a redaction names as well is
/// counted as redacted, and one the record names as well as withheld. An absence none names is
/// still a loss.
///
/// Revert: leave a withheld absence untallied, or tally it as held → `withheld` miscounts → red.
#[test]
fn audit_tolerates_a_withheld_absence_and_counts_it_apart() {
    let warehouse = Warehouse::new("withheld-blob");
    let head = warehouse.stack_files(
        &[("a.txt", "a\n"), ("b.txt", "b\n"), ("c.txt", "c\n"), ("d.txt", "d\n"), ("e.txt", "e\n")],
        "K",
    );

    warehouse.scoped(|| {
        let full = PathScope::full();
        let [a, b, c, d, e] =
            ["a.txt", "b.txt", "c.txt", "d.txt", "e.txt"].map(|path| file_hash(&head, path));
        for hash in [&a, &b, &c] {
            withholding::withhold(hash, "Withheld on a court order.").unwrap();
        }
        for hash in [&a, &b, &c, &d, &e] {
            warehouse.delete_object(hash);
        }
        warehouse.apply(&[&a]);
        warehouse.seal(&[&c, &d]);

        let err = audit(&head, &full, false).expect_err("an absence none names is a loss");
        assert!(err.contains(&e), "{}", err);

        warehouse.seal(&[&c, &d, &e]);
        assert_eq!(
            audit_counting(&head, &full, false).unwrap(),
            (2, 1, 2),
            "d and e held; a redacted; b and c withheld"
        );
        assert_eq!(
            audit_counting(&head, &full, true).unwrap(),
            (2, 1, 2),
            "audit --full tolerates it too"
        );
    });

    let json = warehouse.run_ok(&["audit", "--full", "--json"]);
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let scope = &report["data"]["scope"];
    assert_eq!(
        (&scope["held_by_hash"], &scope["redacted"], &scope["withheld"]),
        (&2.into(), &1.into(), &2.into()),
        "the --json envelope counts each apart: {}",
        report
    );

    let human = warehouse.run_ok(&["audit", "--full"]);
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(human_stdout.contains("2 absent object(s) are withheld"), "{}", human_stdout);
}

/// An absent file the unavailable record lists is tolerated with no sealed record, and counted
/// apart from what the record holds, what a redaction applied here does and what the host
/// withholds; one the host withholds as well is counted as withheld, and one the record names as
/// well as unavailable. An absence none names is still a loss, and the audit passes once the record
/// holds it.
///
/// Revert: leave an unavailable absence untallied, or tally it as held → `unavailable` miscounts
/// → red; drop it from the --json scope → red; drop its human line → red.
#[test]
fn audit_tolerates_an_unavailable_absence_and_counts_it_apart() {
    let warehouse = Warehouse::new("unavailable-blob");
    let head = warehouse.stack_files(
        &[("a.txt", "a\n"), ("b.txt", "b\n"), ("c.txt", "c\n"), ("d.txt", "d\n")],
        "K",
    );

    warehouse.scoped(|| {
        let full = PathScope::full();
        let [a, b, c, d] = ["a.txt", "b.txt", "c.txt", "d.txt"].map(|path| file_hash(&head, path));
        withholding::withhold(&a, "Withheld here on a court order.").unwrap();
        unavailable::record(
            [&a, &b, &c].map(|hash| (hash.clone(), "Withheld by the remote's host.".to_string())),
        )
        .unwrap();
        for hash in [&a, &b, &c, &d] {
            warehouse.delete_object(hash);
        }
        warehouse.seal(&[&c]);

        let err = audit(&head, &full, true).expect_err("an absence none names is a loss");
        assert!(err.contains(&d), "{}", err);

        warehouse.seal(&[&c, &d]);
        let tolerated = sealed_utils::read_tolerated().unwrap();
        let tolerance = SealedTolerance::new(&tolerated);
        audit_utils::verify_parcel_closure_scoped(&head, None, &full, true, Some(&tolerance))
            .unwrap();
        assert_eq!(
            (tolerance.held(), tolerance.redacted(), tolerance.withheld(), tolerance.unavailable()),
            (1, 0, 1, 2),
            "d held; a withheld; b and c unavailable"
        );
    });

    let json = warehouse.run_ok(&["audit", "--full", "--json"]);
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let scope = &report["data"]["scope"];
    assert_eq!(
        (&scope["held_by_hash"], &scope["withheld"], &scope["unavailable"]),
        (&1.into(), &1.into(), &2.into()),
        "the --json envelope counts each apart: {}",
        report
    );

    let human = warehouse.run_ok(&["audit", "--full"]);
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(human_stdout.contains("2 absent object(s) are unavailable"), "{}", human_stdout);
}

/// A full warehouse writes a head whose new parcel names a file it lacks only when the unavailable
/// record lists that file's content: its ref gate reads the record beside the applied redactions.
///
/// Revert: leave the record out of `read_removed` → the write is refused as incomplete → red.
#[test]
fn a_full_warehouse_writes_a_head_lacking_only_unavailable_content() {
    let warehouse = Warehouse::new("unavailable-head");
    let first = warehouse.stack("a.txt", "a\n", "first");
    let second = warehouse.stack("film.mkv", "the withheld film\n", "second");
    let pallet = warehouse.current_pallet();
    let none = pallet_utils::RefPreconditions::NONE;

    warehouse.scoped(|| {
        let film = file_hash(&second, "film.mkv");
        // Nothing reaches `second` once its pallet moves back, so a write of it walks its parcel.
        pallet_utils::update_pallet_head(&pallet, Some(&second), &first, &none).unwrap();
        warehouse.delete_object(&film);

        let refused = pallet_utils::update_pallet_head("other", None, &second, &none)
            .expect_err("a head lacking unrecorded content is refused");
        assert!(String::from(refused).contains(&film), "the refusal names the missing file");

        unavailable::record([(film.clone(), "Withheld by the remote's host.".to_string())])
            .unwrap();
        pallet_utils::update_pallet_head("other", None, &second, &none)
            .expect("the unavailable file is tolerated");
        assert_eq!(
            pallet_utils::get_pallet_head("other").unwrap().as_deref(),
            Some(second.as_str())
        );
    });
}

/// A full repack drops the unavailable record's entries that nothing names and those whose object
/// is back, and keeps an absent one a head names. A record it cannot read fails nothing: the
/// repack has landed, and the record is left as it is.
///
/// Revert: drop the prune from the full repack → the unnamed entry stays → red; let its error
/// fail the repack → the garbled record fails `store compact --all` → red.
#[test]
fn a_full_repack_prunes_the_unavailable_record_and_never_fails_over_it() {
    let warehouse = Warehouse::new("unavailable-prune");
    let head = warehouse.stack_files(&[("a.txt", "a\n"), ("film.mkv", "the withheld film\n")], "K");
    let (present, film, unnamed) = warehouse
        .scoped(|| (file_hash(&head, "a.txt"), file_hash(&head, "film.mkv"), "9".repeat(64)));
    warehouse.delete_object(&film);
    let statement = |hash: &String| (hash.clone(), "Withheld by the remote's host.".to_string());
    warehouse.scoped(|| unavailable::record([&present, &film, &unnamed].map(statement)).unwrap());

    warehouse.run_ok(&["store", "compact", "--all"]);
    let kept = warehouse.scoped(|| unavailable::read_unavailable().unwrap());
    assert_eq!(
        kept.entries().map(|(hash, _)| hash.clone()).collect::<Vec<_>>(),
        std::slice::from_ref(&film),
        "only the absent file a head names stays"
    );

    let record = warehouse.root.join(".forklift").join("unavailable");
    std::fs::write(
        &record,
        forklift_core::util::record_utils::with_digest(b"/forklift-unavailable 999\n".to_vec()),
    )
    .unwrap();
    warehouse.run_ok(&["store", "compact", "--all"]);
    assert_eq!(
        std::fs::read(&record).unwrap(),
        forklift_core::util::record_utils::with_digest(b"/forklift-unavailable 999\n".to_vec()),
        "never written over"
    );
}

/// Heal drops the unavailable record's entry of an object the store holds again and notes it, and
/// keeps an absent one, even one nothing names; a record it cannot read is a note, not a failure.
///
/// Revert: drop heal's step → the present entry stays → red; drop absent entries too → the
/// unnamed one goes → red; return the error → the garbled record fails heal → red.
#[test]
fn heal_drops_a_present_unavailable_entry_and_keeps_an_absent_one() {
    let warehouse = Warehouse::new("unavailable-heal");
    let head = warehouse.stack("a.txt", "a\n", "K");
    let (present, unnamed) = warehouse.scoped(|| (file_hash(&head, "a.txt"), "9".repeat(64)));
    let statement = |hash: &String| (hash.clone(), "Withheld by the remote's host.".to_string());
    warehouse.scoped(|| unavailable::record([&present, &unnamed].map(statement)).unwrap());

    let healed = warehouse.run_ok(&["heal", "--json"]);
    let report: serde_json::Value = serde_json::from_slice(&healed.stdout).unwrap();
    assert!(
        report["data"]["notes"]
            .to_string()
            .contains("1 object(s) recorded unavailable are in the store again"),
        "{}",
        report
    );
    let kept = warehouse.scoped(|| unavailable::read_unavailable().unwrap());
    assert_eq!(kept.entries().map(|(hash, _)| hash.clone()).collect::<Vec<_>>(), [unnamed]);

    std::fs::write(
        warehouse.root.join(".forklift").join("unavailable"),
        forklift_core::util::record_utils::with_digest(b"/forklift-unavailable 999\n".to_vec()),
    )
    .unwrap();
    let healed = warehouse.run_ok(&["heal", "--json"]);
    let report: serde_json::Value = serde_json::from_slice(&healed.stdout).unwrap();
    assert!(
        report["data"]["notes"].to_string().contains("was not checked against the store"),
        "{}",
        report
    );
}

/// A recorded object that is present seals nothing: audit walks it as any other tree, so an
/// unrecorded absence beneath it is still a loss.
#[test]
fn a_recorded_tree_that_is_present_seals_nothing_beneath_it() {
    let warehouse = Warehouse::new("sealed-present");
    let head = warehouse.stack_files(&[("dir/sub/a.txt", "a\n"), ("dir/b.txt", "b\n")], "K");

    warehouse.scoped(|| {
        let dir = subtree(&head, "dir");
        let lost = file_hash(&head, "dir/sub/a.txt");
        warehouse.seal(&[&dir]);
        warehouse.delete_object(&lost);

        let err = audit(&head, &PathScope::full(), false)
            .expect_err("a present recorded tree is walked, and its lost blob reported");
        assert!(err.contains(&lost), "{}", err);
    });
}

/// A recorded absent blob is tolerated where an unrecorded one is a loss.
#[test]
fn audit_tolerates_a_recorded_absent_blob_only() {
    let warehouse = Warehouse::new("sealed-blob");
    let head = warehouse.stack_files(&[("a.txt", "a\n"), ("b.txt", "b\n")], "K");

    warehouse.scoped(|| {
        let full = PathScope::full();
        let a = file_hash(&head, "a.txt");
        let b = file_hash(&head, "b.txt");
        warehouse.delete_object(&a);
        warehouse.delete_object(&b);
        warehouse.seal(&[&a]);

        let err = audit(&head, &full, false).expect_err("the unrecorded blob is still a loss");
        assert!(err.contains(&b) && !err.contains(&a), "{}", err);

        warehouse.seal(&[&a, &b]);
        let held = audit(&head, &full, false).expect("both blobs are held by hash");
        assert_eq!(held, 2, "the audit reports both held absences");
    });
}

/// A chunked file: a recorded absent recipe seals its chunks (none is checked), and a recorded
/// absent chunk under a present recipe is tolerated by audit and by audit --full, which cannot
/// assemble that file and re-reads its present chunks instead. An unrecorded absent chunk stays
/// a loss.
#[test]
fn audit_tolerates_a_recorded_absent_recipe_or_chunk() {
    let warehouse = Warehouse::new("sealed-chunks");
    let head = warehouse.stack_large("big.bin", 0x5EA1, CHUNK_THRESHOLD + 60_000, "a giant");

    warehouse.scoped(|| {
        let full = PathScope::full();
        let recipe = file_hash(&head, "big.bin");
        let chunks: Vec<String> = object_utils::load_recipe(&recipe)
            .unwrap()
            .chunks
            .iter()
            .map(|chunk| chunk.hash.clone())
            .collect();
        assert!(chunks.len() >= 2, "the fixture needs two chunks");
        warehouse.delete_object(&chunks[0]);

        let err = audit(&head, &full, false).expect_err("an unrecorded absent chunk is a loss");
        assert!(err.contains(&chunks[0]), "{}", err);

        warehouse.seal(&[&chunks[0]]);
        assert_eq!(audit(&head, &full, false).expect("a recorded absent chunk is held by hash"), 1);
        assert_eq!(
            audit(&head, &full, true).expect("audit --full re-reads a file it cannot assemble"),
            1
        );

        warehouse.delete_object(&chunks[1]);
        let err = audit(&head, &full, true)
            .expect_err("beside a recorded chunk, an unrecorded absent one is still a loss");
        assert!(err.contains(&chunks[1]), "{}", err);

        warehouse.delete_object(&recipe);
        warehouse.seal(&[&recipe]);
        audit(&head, &full, false).expect("a recorded absent recipe seals every chunk it names");

        let err = audit_utils::verify_parcel_closure(&head, None)
            .expect_err("the push gate tolerates no recorded absence");
        assert!(err.contains(&recipe), "{}", err);
    });
}

/// A file audit --full cannot assemble, because a chunk is held by hash, still has its present
/// chunks re-read: a corrupt one fails the audit.
#[test]
fn full_audit_re_reads_the_present_chunks_beside_a_recorded_absent_one() {
    let warehouse = Warehouse::new("sealed-chunks-full");
    let head = warehouse.stack_large("big.bin", 0x5EA2, CHUNK_THRESHOLD + 60_000, "a giant");

    warehouse.scoped(|| {
        let full = PathScope::full();
        let recipe = file_hash(&head, "big.bin");
        let chunks: Vec<String> = object_utils::load_recipe(&recipe)
            .unwrap()
            .chunks
            .iter()
            .map(|chunk| chunk.hash.clone())
            .collect();
        assert!(chunks.len() >= 2, "the fixture needs two chunks");

        // Corrupt before this process ever reads the chunk, so the read cache cannot hold the
        // good bytes.
        warehouse.delete_object(&chunks[0]);
        warehouse.seal(&[&chunks[0]]);
        warehouse.corrupt_object(&chunks[1]);

        audit(&head, &full, false)
            .expect("a normal audit presence-checks chunks and does not notice corrupted bytes");
        let err = audit(&head, &full, true)
            .expect_err("beside a recorded chunk, audit --full still re-reads the present ones");
        assert!(err.contains(&chunks[1]), "{}", err);
    });
}

/// In a sparse warehouse, a recorded absent tree on the scope's spine is tolerated as well.
#[test]
fn audit_tolerates_a_recorded_absent_spine_tree() {
    let warehouse = Warehouse::new("sealed-spine");
    let head = warehouse.stack_files(&[("deep/in/a.txt", "a\n"), ("deep/out.txt", "o\n")], "K");

    warehouse.scoped(|| {
        let scope = PathScope::from_prefixes(["deep/in"]);
        let deep = subtree(&head, "deep");
        warehouse.delete_object(&deep);

        let err =
            audit(&head, &scope, false).expect_err("an unrecorded absent spine tree is a loss");
        assert!(err.contains(&deep), "{}", err);

        warehouse.seal(&[&deep]);
        let held =
            audit(&head, &scope, false).expect("a recorded absent spine tree is held by hash");
        assert_eq!(held, 1);
    });
}

/// An in-scope blob directly in a spine tree (the scope names the file itself) is tolerated when
/// recorded, as in the fully-in-scope walk.
#[test]
fn audit_tolerates_a_recorded_absent_blob_on_the_spine() {
    let warehouse = Warehouse::new("sealed-spine-blob");
    let head = warehouse.stack_files(&[("deep/f.txt", "f\n"), ("deep/g.txt", "g\n")], "K");

    warehouse.scoped(|| {
        let scope = PathScope::from_prefixes(["deep/f.txt"]);
        let blob = file_hash(&head, "deep/f.txt");
        warehouse.delete_object(&blob);

        let err =
            audit(&head, &scope, false).expect_err("an unrecorded absent in-scope blob is a loss");
        assert!(err.contains(&blob), "{}", err);

        warehouse.seal(&[&blob]);
        let held =
            audit(&head, &scope, false).expect("a recorded absent in-scope blob is held by hash");
        assert_eq!(held, 1);
    });
}

/// `forklift audit --full` on a full clone that holds an object by hash alone says how many it
/// held. A plain audit of a full clone stays signature-only and makes no content claim.
#[test]
fn audit_cli_reports_what_the_record_held() {
    let warehouse = Warehouse::new("sealed-cli");
    let head = warehouse.stack_files(&[("a.txt", "a\n"), ("b.txt", "b\n")], "K");

    let plain = warehouse.run_ok(&["audit", "--json"]);
    let plain_stdout = String::from_utf8_lossy(&plain.stdout);
    assert!(
        !plain_stdout.contains("held_by_hash"),
        "nothing is held without a record: {}",
        plain_stdout
    );

    let a = warehouse.scoped(|| file_hash(&head, "a.txt"));
    warehouse.delete_object(&a);
    warehouse.seal(&[&a]);

    let signatures_only = warehouse.run_ok(&["audit", "--json"]);
    let signatures_stdout = String::from_utf8_lossy(&signatures_only.stdout);
    assert!(
        !signatures_stdout.contains("\"scope\""),
        "a plain full-clone audit stays signature-only: {}",
        signatures_stdout
    );

    let json = warehouse.run_ok(&["audit", "--full", "--json"]);
    let stdout = String::from_utf8_lossy(&json.stdout);
    assert!(
        stdout.contains("\"held_by_hash\":1") || stdout.contains("\"held_by_hash\": 1"),
        "the --json envelope counts the held absence: {}",
        stdout
    );
    assert!(!stdout.contains("\"withheld\""), "nothing withheld is omitted: {}", stdout);

    let human = warehouse.run_ok(&["audit", "--full"]);
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(human_stdout.contains("1 absent object(s) are held by hash alone"), "{}", human_stdout);
}

/// An object on disk that the record still names (a refill whose removal was lost) fails nothing,
/// and audit names `heal` as the way out. Running it from that state removes the record and keeps
/// what the tree held: the absent subtree beneath it was recorded already, so nothing is pushed
/// down, and the next audit holds it still and reports nothing on disk as recorded. Mutations:
/// drop the count from the audit → red on the first audit; have heal skip the unseal → red on the
/// heal report.
#[test]
fn audit_names_heal_for_a_present_recorded_object_and_heal_clears_it() {
    let warehouse = Warehouse::new("sealed-present-heal");
    let head = warehouse.stack_files(&[("dir/sub/a.txt", "a\n"), ("dir/b.txt", "b\n")], "K");

    let (dir, sub) = warehouse.scoped(|| (subtree(&head, "dir"), subtree(&head, "dir/sub")));
    warehouse.delete_object(&sub);
    warehouse.seal(&[&dir, &sub]);

    let scope = |output: Output| -> serde_json::Value {
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["data"]["scope"]
            .clone()
    };
    let before = scope(warehouse.run_ok(&["audit", "--full", "--json"]));
    assert_eq!(before["present_and_recorded"], 1, "{}", before);
    assert_eq!(before["held_by_hash"], 1, "{}", before);
    let human = warehouse.run_ok(&["audit", "--full"]);
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(
        human_stdout.contains("1 object(s) on disk are still recorded as held by hash alone")
            && human_stdout.contains("Run \"forklift heal\""),
        "{}",
        human_stdout
    );

    let healed: serde_json::Value =
        serde_json::from_slice(&warehouse.run_ok(&["heal", "--json"]).stdout).unwrap();
    assert_eq!(healed["data"]["unsealed"], serde_json::json!([dir]), "{}", healed);
    assert!(
        healed["data"].get("newly_held_by_hash").is_none(),
        "the subtree was recorded already: {}",
        healed
    );

    let record = warehouse.scoped(|| sealed_utils::read_sealed().unwrap());
    assert!(!record.contains(&dir) && record.contains(&sub));

    let after = scope(warehouse.run_ok(&["audit", "--full", "--json"]));
    assert!(after.get("present_and_recorded").is_none(), "{}", after);
    assert_eq!(after["held_by_hash"], 1, "the subtree is still held: {}", after);
}

/// A record heal cannot write fails the removal but not the run: the report is still emitted,
/// with the failure in `unseal_failed`, and the record is left as it was. Mutation: drop the
/// failure from the report → red.
#[test]
fn heal_reports_a_removal_it_could_not_write() {
    let warehouse = Warehouse::new("sealed-unwritable");
    let head = warehouse.stack_files(&[("dir/a.txt", "a\n")], "K");

    let dir = warehouse.scoped(|| subtree(&head, "dir"));
    warehouse.seal(&[&dir]);
    let path = warehouse.scoped(sealed_utils::sealed_path);
    let before = std::fs::read(&path).unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&path, permissions.clone()).unwrap();

    let healed: serde_json::Value =
        serde_json::from_slice(&warehouse.run_ok(&["heal", "--json"]).stdout).unwrap();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&path, permissions).unwrap();

    assert!(healed["data"]["unseal_failed"].is_string(), "{}", healed);
    assert!(healed["data"].get("unsealed").is_none(), "{}", healed);
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// heal pushes a present recorded tree's coverage down before removing its record: a blob beneath
/// it that is absent and unrecorded is recorded, so it is held by hash after the removal as it is
/// on the premise of the tree's record. The human report names both. Mutation: drop the push-down
/// records → the blob is not recorded → red.
#[test]
fn heal_pushes_a_present_recorded_trees_coverage_down() {
    let warehouse = Warehouse::new("sealed-push-down");
    let head = warehouse.stack_files(&[("dir/a.txt", "a\n"), ("dir/b.txt", "b\n")], "K");

    let (dir, a) = warehouse.scoped(|| (subtree(&head, "dir"), file_hash(&head, "dir/a.txt")));
    // Eviction never frees a staged leaf, so a file held by hash alone is in history only.
    warehouse.drop_from_checkout(&["dir/a.txt", "dir/b.txt"]);
    warehouse.delete_object(&a);
    warehouse.seal(&[&dir]);

    let healed = warehouse.run_ok(&["heal"]);
    let stdout = String::from_utf8_lossy(&healed.stdout);
    assert!(
        stdout.contains("1 object(s) are on disk again") && stdout.contains(&dir),
        "{}",
        stdout
    );
    assert!(
        stdout.contains(
            "1 absent object(s) beneath recorded objects on disk are now held by hash alone"
        ) && stdout.contains(&a),
        "{}",
        stdout
    );

    let record = warehouse.scoped(|| sealed_utils::read_sealed().unwrap());
    assert!(!record.contains(&dir) && record.contains(&a));
    warehouse.run_ok(&["audit", "--full"]);
}

/// A record this build cannot read fails the audit rather than being taken as empty.
#[test]
fn an_unreadable_record_fails_the_audit() {
    let warehouse = Warehouse::new("sealed-unreadable");
    let head = warehouse.stack_files(&[("a.txt", "a\n")], "K");
    std::fs::write(warehouse.root.join(".forklift").join("sealed"), b"/forklift-sealed 99\n")
        .unwrap();

    warehouse.scoped(|| {
        let err = audit(&head, &PathScope::full(), false)
            .expect_err("an unknown record version is refused");
        assert!(err.contains("sealed-object record") && err.contains("format"), "{}", err);
    });
}

/// Write `bytes` as this warehouse's record: the record of `kept` followed by damage that an
/// interrupted write cannot leave (more garbage than one frame) and an intact frame recording
/// `lost`. Returns the record's bytes and where the damage starts.
fn plant_damaged_record(warehouse: &Warehouse, kept: &str, lost: &str) -> (Vec<u8>, usize) {
    let mut bytes = sealed_utils::header_bytes();
    bytes.extend(sealed_utils::encode_frame(SealOp::Record, kept).unwrap());
    let at = bytes.len();
    bytes.extend(std::iter::repeat_n(0xabu8, 40_000));
    bytes.extend(sealed_utils::encode_frame(SealOp::Record, lost).unwrap());
    std::fs::write(warehouse.root.join(".forklift").join("sealed"), &bytes).unwrap();

    (bytes, at)
}

/// FORK-309: a damaged record fails the audit with `heal` as its next step, and running that step
/// from the damaged state rebuilds the record from the part before the damage, reports what it
/// dropped, and the audit passes again with what the kept part holds by hash. A record past the
/// damage is dropped, so its absent object now reads as missing. Mutations: heal skips the rebuild
/// → the second audit still fails → red; the rebuild keeps the intact frame past the damage → the
/// third audit passes → red.
#[test]
fn a_damaged_record_names_heal_and_heal_rebuilds_it() {
    let warehouse = Warehouse::new("sealed-damaged-heal");
    let head = warehouse.stack_files(&[("a.txt", "a\n"), ("b.txt", "b\n")], "K");

    let (a, b) = warehouse.scoped(|| (file_hash(&head, "a.txt"), file_hash(&head, "b.txt")));
    // Eviction never frees a staged leaf, so a file held by hash alone is in history only.
    warehouse.drop_from_checkout(&["a.txt", "b.txt"]);
    warehouse.delete_object(&a);
    let (bytes, at) = plant_damaged_record(&warehouse, &a, &b);

    let failed = warehouse.run(&["audit", "--full"]);
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        !failed.status.success()
            && stderr.contains("damaged")
            && stderr.contains("Next step: forklift heal"),
        "{}",
        stderr
    );

    let healed: serde_json::Value =
        serde_json::from_slice(&warehouse.run_ok(&["heal", "--json"]).stdout).unwrap();
    assert_eq!(
        healed["data"]["record_rebuilt"],
        serde_json::json!({ "at": at, "dropped_bytes": bytes.len() - at }),
        "{}",
        healed
    );
    assert_eq!(
        std::fs::read(warehouse.root.join(".forklift").join("sealed")).unwrap(),
        bytes[..at].to_vec()
    );

    let scope: serde_json::Value =
        serde_json::from_slice(&warehouse.run_ok(&["audit", "--full", "--json"]).stdout).unwrap();
    assert_eq!(scope["data"]["scope"]["held_by_hash"], 1, "{}", scope);

    // The dropped record held `b` by hash: absent now, it is missing rather than held.
    warehouse.delete_object(&b);
    assert!(
        !warehouse.run(&["audit", "--full"]).status.success(),
        "b's record was dropped with the damage"
    );

    // Nothing holds `b` now, so heal names it lost; the sound record is not rebuilt again.
    let human = warehouse.run(&["heal"]);
    assert_eq!(human.status.code(), Some(58), "{}", String::from_utf8_lossy(&human.stderr));
    assert!(
        String::from_utf8_lossy(&human.stderr).contains(&b),
        "{}",
        String::from_utf8_lossy(&human.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&human.stdout).contains("rebuilt"),
        "a sound record is not rebuilt again"
    );
}

/// The rebuild runs before the taint's recovery, and a run that then refuses still says what it
/// dropped, in the refusal's message. Mutation: drop the rebuild from the refusal → red.
#[test]
fn a_refusing_heal_still_reports_the_rebuild() {
    let warehouse = Warehouse::new("sealed-damaged-refusal");
    let head = warehouse.stack_files(&[("a.txt", "a\n"), ("c.txt", "c\n")], "K");

    let (a, c) = warehouse.scoped(|| (file_hash(&head, "a.txt"), file_hash(&head, "c.txt")));
    let (bytes, at) = plant_damaged_record(&warehouse, &a, &c);
    // A referenced object that vanished under a taint: heal cannot clear it, so it refuses.
    warehouse.delete_object(&c);
    let taint = forklift_core::util::taint_utils::taint_dir_path_under(&warehouse.root);
    std::fs::create_dir_all(&taint).unwrap();
    let relative = format!("objects/{}/{}", &c[..2], &c[2..]);
    std::fs::write(
        taint.join("taint-1-0"),
        forklift_core::util::taint_utils::taint_file_bytes([&relative]),
    )
    .unwrap();

    let refused = warehouse.run(&["heal", "--json"]);
    assert_eq!(refused.status.code(), Some(21));
    let value: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    let message = value["error"]["message"].as_str().unwrap();
    assert!(
        message.contains(&format!("damaged at byte {}", at))
            && message.contains("is rebuilt from the part before it"),
        "{}",
        message
    );
    assert_eq!(
        std::fs::read(warehouse.root.join(".forklift").join("sealed")).unwrap(),
        bytes[..at].to_vec()
    );
}

/// A record in another version is never rebuilt: heal leaves it byte for byte and notes it, naming
/// that version as the way to read it.
#[test]
fn heal_never_rebuilds_a_record_in_another_version() {
    let warehouse = Warehouse::new("sealed-other-version");
    warehouse.stack_files(&[("a.txt", "a\n")], "K");
    let path = warehouse.root.join(".forklift").join("sealed");
    std::fs::write(&path, b"/forklift-sealed 99\n").unwrap();

    let healed: serde_json::Value =
        serde_json::from_slice(&warehouse.run_ok(&["heal", "--json"]).stdout).unwrap();
    assert!(healed["data"].get("record_rebuilt").is_none(), "{}", healed);
    let notes = healed["data"]["notes"].to_string();
    assert!(notes.contains("Use the version of Forklift that wrote it"), "{}", notes);
    assert_eq!(std::fs::read(&path).unwrap(), b"/forklift-sealed 99\n");
}

/// A damaged record that cannot be rebuilt stops heal with its cause and the retry, said once:
/// nothing after it runs to tell the user to run heal from inside heal. The ref lock is made
/// unopenable by a folder in its place. Mutation: carry on past the failure → red.
#[test]
fn a_failed_rebuild_stops_heal() {
    let warehouse = Warehouse::new("sealed-rebuild-failed");
    warehouse.stack_files(&[("a.txt", "a\n")], "K");
    let (bytes, _) = plant_damaged_record(&warehouse, &"a".repeat(64), &"b".repeat(64));
    let lock = warehouse.root.join(".forklift").join("refs.lock");
    let _ = forklift_core::util::file_utils::remove_file(&lock);
    std::fs::create_dir(&lock).unwrap();

    let failed = warehouse.run(&["heal"]);
    forklift_core::util::file_utils::remove_dir(&lock).unwrap();
    let stderr = String::from_utf8_lossy(&failed.stderr);

    assert!(!failed.status.success(), "{}", stderr);
    assert!(stderr.contains("Heal went no further"), "{}", stderr);
    assert_eq!(stderr.matches("sealed-object record").count(), 1, "{}", stderr);
    assert_eq!(std::fs::read(warehouse.root.join(".forklift").join("sealed")).unwrap(), bytes);
}

/// A record that cannot be read at all is not known to be damaged, so heal carries on past it
/// (the only way out of a durability taint must not be blocked by it) and notes it once.
/// Mutation: stop heal on a failed read → red.
#[cfg(unix)]
#[test]
fn an_unreadable_record_does_not_stop_heal() {
    use std::os::unix::fs::PermissionsExt;

    let warehouse = Warehouse::new("sealed-unreadable-heal");
    warehouse.stack_files(&[("a.txt", "a\n")], "K");
    let path = warehouse.root.join(".forklift").join("sealed");
    std::fs::write(&path, sealed_utils::header_bytes()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&path).is_ok() {
        // Running as root: nothing is unreadable.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        return;
    }

    let healed = warehouse.run_ok(&["heal", "--json"]);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let healed: serde_json::Value = serde_json::from_slice(&healed.stdout).unwrap();

    assert_eq!(
        healed["data"]["notes"].to_string().matches("sealed-object record").count(),
        1,
        "{}",
        healed
    );
}

/// Store `object` in the current scope's store as it is, bypassing every writer's own checks.
fn forge(object: forklift_core::model::object::loose_object::LooseObject) -> String {
    object_utils::store_object_bytes(&object.hash, &object.content).expect("store the object");
    object.hash
}

/// A parcel with no parents whose root holds the folder `docs` holding `entries`.
fn forged_head(entries: Vec<forklift_core::model::tree_item::TreeItem>) -> String {
    use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
    use forklift_core::enums::dir_entry_type::DirEntryType;
    use forklift_core::model::tree_item::TreeItem;

    let mut docs = TreeItem::new("docs".to_string(), String::new(), DirEntryType::Tree);
    for entry in entries {
        docs.add_child(entry);
    }
    docs.hash = forge(LooseObjectBuilder::build_tree(&docs));
    let mut root = TreeItem::new(String::new(), String::new(), DirEntryType::Tree);
    root.add_child(docs);
    let tree_hash = forge(LooseObjectBuilder::build_tree(&root));

    forge(LooseObjectBuilder::build_parcel(&forklift_core::model::parcel::Parcel {
        tree_hash,
        parents: Vec::new(),
        actions: Vec::new(),
        description: Some("forged".to_string()),
    }))
}

/// The objects a mis-kind test names: a blob, a tree, a chunk, a recipe of that chunk, and a
/// recipe whose one chunk is the blob.
struct Kinds {
    blob: String,
    tree: String,
    chunk: String,
    recipe: String,
    blob_chunked: String,
}

fn forge_kinds() -> Kinds {
    use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
    use forklift_core::enums::dir_entry_type::DirEntryType;
    use forklift_core::model::recipe::{Recipe, RecipeChunk};

    let blob = forge(LooseObjectBuilder::build_blob(&forklift_core::model::blob::Blob {
        content: b"a blob".to_vec(),
    }));
    let mut inner = forklift_core::model::tree_item::TreeItem::new(
        String::new(),
        String::new(),
        DirEntryType::Tree,
    );
    inner.add_child(forklift_core::model::tree_item::TreeItem::new(
        "y".to_string(),
        blob.clone(),
        DirEntryType::Normal,
    ));
    let tree = forge(LooseObjectBuilder::build_tree(&inner));
    let chunk = forge(LooseObjectBuilder::build_chunk(&forklift_core::model::chunk::Chunk {
        content: b"a chunk".to_vec(),
    }));
    let recipe_of = |chunk: &str, size: u64| {
        forge(LooseObjectBuilder::build_recipe(&Recipe {
            content_hash: "0".repeat(64),
            total_size: size,
            chunks: vec![RecipeChunk { hash: chunk.to_string(), size }],
        }))
    };
    let recipe = recipe_of(&chunk, 7);
    let blob_chunked = recipe_of(&blob, 6);

    Kinds { blob, tree, chunk, recipe, blob_chunked }
}

fn entry(
    hash: &str,
    item_type: forklift_core::enums::dir_entry_type::DirEntryType,
) -> forklift_core::model::tree_item::TreeItem {
    forklift_core::model::tree_item::TreeItem::new("a.txt".to_string(), hash.to_string(), item_type)
}

/// The code a ref update's refusal carries.
fn refusal_code(refusal: audit_utils::ClosureRefusal) -> Option<forklift_core::error::RefusalCode> {
    let (audit_utils::RefUpdateAnswer::Refused { message, .. }
    | audit_utils::RefUpdateAnswer::StoreDamaged(message)) = refusal.for_ref_update();

    match forklift_core::error::CoreError::from(message) {
        forklift_core::error::CoreError::Refusal { code, .. } => Some(code),
        forklift_core::error::CoreError::Other(_) => None,
    }
}

/// Both of the self-hosted server's write gates refuse a history naming a present object as a
/// kind it is not, with `object_kind_mismatch` naming the entry: a file entry naming a tree, a
/// chunk or a recipe; a chunked entry naming a blob; a recipe naming a blob as its chunk. The local
/// walks, which only ever walk history this store already took, still check presence alone.
///
/// Revert: let the probe report presence alone → every case passes the gates → red.
#[test]
fn the_write_gates_refuse_an_entry_naming_an_object_of_another_kind() {
    use forklift_core::enums::dir_entry_type::DirEntryType::{
        ExecutableChunked, Normal, NormalChunked,
    };
    use forklift_core::enums::object_type::ObjectType;

    let warehouse = Warehouse::new("mis-kind");

    warehouse.scoped(|| {
        let kinds = forge_kinds();

        // The last field: whether presence alone passes it. A chunked entry's recipe is read, and
        // a blob there fails that read on every walk.
        for (entry, expected, found, named, presence_passes) in [
            (entry(&kinds.tree, Normal), ObjectType::Blob, ObjectType::Tree, &kinds.tree, true),
            (entry(&kinds.chunk, Normal), ObjectType::Blob, ObjectType::Chunk, &kinds.chunk, true),
            (
                entry(&kinds.recipe, Normal),
                ObjectType::Blob,
                ObjectType::Recipe,
                &kinds.recipe,
                true,
            ),
            (
                entry(&kinds.blob, NormalChunked),
                ObjectType::Recipe,
                ObjectType::Blob,
                &kinds.blob,
                false,
            ),
            (
                entry(&kinds.blob_chunked, ExecutableChunked),
                ObjectType::Chunk,
                ObjectType::Blob,
                &kinds.blob,
                true,
            ),
        ] {
            let head = forged_head(vec![entry]);
            let refusal =
                audit_utils::verify_parcel_closure_for_write(&head, None).expect_err("a mis-kind");

            match &refusal {
                audit_utils::ClosureRefusal::MisKinded(mis_kinded) => {
                    assert_eq!((&mis_kinded.hash, mis_kinded.path.as_str()), (named, "docs/a.txt"));
                    assert_eq!((mis_kinded.expected, mis_kinded.found), (expected, found));
                }
                other => panic!("expected a mis-kind, got {:?}", other),
            }
            assert_eq!(
                refusal_code(refusal),
                Some(forklift_core::error::RefusalCode::ObjectKindMismatch)
            );

            let message =
                audit_utils::verify_parcel_closure(&head, None).expect_err("the adoption gate too");
            assert!(
                message.contains(named.as_str()) && message.contains("docs/a.txt"),
                "{}",
                message
            );

            // The local walks check presence alone: every object is present.
            let local = audit_utils::verify_parcel_closure_scoped(
                &head,
                None,
                &PathScope::full(),
                false,
                None,
            );
            assert_eq!(local.is_ok(), presence_passes, "{:?}", local);
        }

        // The control: each entry naming its own kind passes.
        let clean = forged_head(vec![entry(&kinds.blob, Normal)]);
        audit_utils::verify_parcel_closure_for_write(&clean, None).expect("a blob at a file entry");
        let clean = forged_head(vec![entry(&kinds.recipe, NormalChunked)]);
        audit_utils::verify_parcel_closure_for_write(&clean, None)
            .expect("a recipe at a chunked entry");
    });
}

/// An absent object is still an incomplete history, not a mis-kind: the probe that reads kinds
/// answers presence as before.
#[test]
fn an_absent_object_is_still_incomplete_history() {
    use forklift_core::enums::dir_entry_type::DirEntryType::Normal;

    let warehouse = Warehouse::new("mis-kind-absent");

    warehouse.scoped(|| {
        let head = forged_head(vec![entry(&"7".repeat(64), Normal)]);
        let refusal =
            audit_utils::verify_parcel_closure_for_write(&head, None).expect_err("absent");

        assert!(matches!(refusal, audit_utils::ClosureRefusal::Incomplete(_)), "{:?}", refusal);
        assert_eq!(
            refusal_code(refusal),
            Some(forklift_core::error::RefusalCode::RemoteHistoryIncomplete)
        );
    });
}

/// A chunked entry naming withheld content the store still holds is refused when that content is a
/// blob, though the walk that tolerates withheld content never reads a withheld file's chunks:
/// the kind is checked before anything tolerated is consulted.
///
/// Revert: check kinds only after `skips_chunks_of` → the tolerant walk passes → red.
#[test]
fn a_withheld_but_present_blob_at_a_chunked_entry_is_refused() {
    use forklift_core::enums::dir_entry_type::DirEntryType::NormalChunked;
    use forklift_core::util::audit_utils::{ChunkProbe, ObjectProbe};
    use forklift_core::util::withholding::{ChunkDigest, WithheldSet};

    let warehouse = Warehouse::new("mis-kind-withheld");

    warehouse.scoped(|| {
        let kinds = forge_kinds();
        let head = forged_head(vec![entry(&kinds.blob, NormalChunked)]);
        let withheld =
            WithheldSet::of([(kinds.blob.clone(), "taken down".to_string(), ChunkDigest::Unknown)]);
        let removed =
            || Ok(sealed_utils::Tolerated::removed_only(Default::default(), withheld.clone()));
        let walk = |probe: &dyn Fn(&str) -> Result<ObjectProbe, String>| {
            audit_utils::verify_parcel_closure_with(
                &head,
                None,
                audit_utils::ClosureReads {
                    probe,
                    chunks_probe: &|chunks: &[String]| {
                        Ok(ChunkProbe {
                            missing: chunks
                                .iter()
                                .filter(|chunk| !file_utils::does_object_exist(chunk).unwrap())
                                .cloned()
                                .collect(),
                            mis_kinded: Vec::new(),
                        })
                    },
                    load_recipe_chunks: &|hash| object_utils::recipe_chunk_hashes_faulted(hash),
                    load_base_tree: &|hash| object_utils::load_tree(hash),
                    load_parcel: &|hash| object_utils::load_parcel(hash),
                },
                &removed,
            )
        };

        // Presence alone: the blob is no recipe, so the first walk fails, and the tolerant walk
        // skips the withheld file's chunks and passes. That is the hole.
        walk(&|hash| file_utils::does_object_exist(hash).map(ObjectProbe::presence))
            .expect("presence passes");

        let refusal = walk(&|hash| file_utils::object_type_of(hash).map(ObjectProbe::kind))
            .expect_err("a mis-kind");
        assert!(matches!(refusal, audit_utils::ClosureRefusal::MisKinded(_)), "{:?}", refusal);
    });
}

/// A mis-kind only the walk that tolerates withheld content reaches is still refused as one: the
/// first walk stops at an absent withheld file sorted before it, and the second walk, which
/// tolerates that file, goes on to the mis-kinded entry.
///
/// Revert: read the mis-kind after the first walk alone → the second walk's failure reads as
/// incomplete history → red.
#[test]
fn a_mis_kind_past_a_tolerated_absence_is_refused_as_a_mis_kind() {
    use forklift_core::enums::dir_entry_type::DirEntryType::Normal;
    use forklift_core::model::tree_item::TreeItem;
    use forklift_core::util::audit_utils::{ChunkProbe, ObjectProbe};
    use forklift_core::util::withholding::{ChunkDigest, WithheldSet};

    let warehouse = Warehouse::new("mis-kind-second-walk");

    warehouse.scoped(|| {
        let kinds = forge_kinds();
        let absent = "7".repeat(64);
        let head = forged_head(vec![
            TreeItem::new("a.txt".to_string(), absent.clone(), Normal),
            TreeItem::new("b.txt".to_string(), kinds.tree.clone(), Normal),
        ]);
        let withheld = WithheldSet::of([(absent, "taken down".to_string(), ChunkDigest::Unknown)]);
        let removed =
            || Ok(sealed_utils::Tolerated::removed_only(Default::default(), withheld.clone()));
        let refusal = audit_utils::verify_parcel_closure_with(
            &head,
            None,
            audit_utils::ClosureReads {
                probe: &|hash| file_utils::object_type_of(hash).map(ObjectProbe::kind),
                chunks_probe: &|_: &[String]| Ok(ChunkProbe::default()),
                load_recipe_chunks: &|hash| object_utils::recipe_chunk_hashes_faulted(hash),
                load_base_tree: &|hash| object_utils::load_tree(hash),
                load_parcel: &|hash| object_utils::load_parcel(hash),
            },
            &removed,
        )
        .expect_err("a mis-kind");

        match refusal {
            audit_utils::ClosureRefusal::MisKinded(mis_kinded) => {
                assert_eq!(mis_kinded.path, "docs/b.txt")
            }
            other => panic!("expected a mis-kind, got {:?}", other),
        }
    });
}

/// A packed object's kind is read as a loose one's: `object_type_of` reads a packed object whole,
/// and the gate refuses a packed tree named as a file.
///
/// Revert: answer a packed object as a blob, or as absent → red.
#[test]
fn a_packed_object_of_another_kind_is_refused() {
    use forklift_core::enums::dir_entry_type::DirEntryType::Normal;
    use forklift_core::enums::object_type::ObjectType;

    let warehouse = Warehouse::new("mis-kind-packed");
    warehouse.stack("small.txt", "a small file\n", "first");

    let (tree, head) = warehouse.scoped(|| {
        let tree = object_utils::load_parcel(&warehouse.head(&warehouse.current_pallet()))
            .unwrap()
            .tree_hash;
        (tree.clone(), forged_head(vec![entry(&tree, Normal)]))
    });
    warehouse.run_ok(&["store", "compact"]);

    warehouse.scoped(|| {
        let loose =
            warehouse.root.join(".forklift").join("objects").join(&tree[0..2]).join(&tree[2..]);
        assert!(!loose.exists(), "the tree was packed");
        assert_eq!(file_utils::object_type_of(&tree).unwrap(), Some(ObjectType::Tree));

        let refusal = audit_utils::verify_parcel_closure_for_write(&head, None)
            .expect_err("a packed mis-kind");
        assert!(matches!(refusal, audit_utils::ClosureRefusal::MisKinded(_)), "{:?}", refusal);
    });
}

/// A loose copy that does not decompress, beside a good packed copy, does not decide the kind: the
/// packed copy is peeked first, as the ordinary read looks there first, and a loose peek that
/// fails says nothing either way.
///
/// Revert: peek the loose copy first and fail the kind read on it → red. Either defence alone
/// passes this, so swapping only the order survives.
#[test]
fn a_damaged_loose_copy_beside_a_packed_one_reads_the_packed_kind() {
    use forklift_core::enums::object_type::ObjectType;

    let warehouse = Warehouse::new("mis-kind-stale-loose");
    warehouse.stack("small.txt", "a small file\n", "first");
    let tree = warehouse.scoped(|| {
        object_utils::load_parcel(&warehouse.head(&warehouse.current_pallet())).unwrap().tree_hash
    });
    warehouse.run_ok(&["store", "compact"]);

    let objects = warehouse.root.join(".forklift").join("objects").join(&tree[0..2]);
    std::fs::create_dir_all(&objects).unwrap();
    std::fs::write(objects.join(&tree[2..]), b"a stale, truncated loose copy").unwrap();

    warehouse.scoped(|| {
        assert_eq!(file_utils::object_type_of(&tree).unwrap(), Some(ObjectType::Tree));
    });
}

/// A loose copy whose header is damaged into another kind is not refused as a mis-kind: the header
/// is peeked unverified, so a mis-kind is refused only when the object read whole agrees, and a
/// copy that does not verify reads as damage, not as malformed history.
///
/// Revert: refuse on the peeked kind alone → `object_kind_mismatch` → red.
#[test]
fn a_damaged_header_is_damage_not_a_mis_kind() {
    use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
    use forklift_core::enums::dir_entry_type::DirEntryType::Normal;
    use forklift_core::enums::object_type::ObjectType;

    let warehouse = Warehouse::new("mis-kind-damaged-header");

    warehouse.scoped(|| {
        let blob = forge(LooseObjectBuilder::build_blob(&forklift_core::model::blob::Blob {
            content: b"a blob".to_vec(),
        }));
        let head = forged_head(vec![entry(&blob, Normal)]);

        // The blob's loose file now holds a tree's bytes: it decompresses, and peeks as a tree.
        let tree =
            forge(LooseObjectBuilder::build_tree(&forklift_core::model::tree_item::TreeItem::new(
                String::new(),
                String::new(),
                forklift_core::enums::dir_entry_type::DirEntryType::Tree,
            )));
        let loose = |hash: &str| {
            warehouse.root.join(".forklift").join("objects").join(&hash[0..2]).join(&hash[2..])
        };
        std::fs::copy(loose(&tree), loose(&blob)).unwrap();
        assert_eq!(file_utils::object_type_of(&blob).unwrap(), Some(ObjectType::Tree));

        let refusal =
            audit_utils::verify_parcel_closure_for_write(&head, None).expect_err("a damaged copy");
        assert!(matches!(refusal, audit_utils::ClosureRefusal::Incomplete(_)), "{:?}", refusal);
    });
}
