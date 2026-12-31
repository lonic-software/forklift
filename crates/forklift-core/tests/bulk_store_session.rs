//! `BulkStoreSession` behavior, exercised through the crate's public API.
//!
//! These live in their own integration-test binary rather than `file_utils`'s unit tests:
//! `BulkStoreSession` is backed by a genuine process-global registry (by design — see its doc
//! comment), and `cargo test` runs a crate's unit tests as many threads inside one process. A
//! session opened by one of these tests would otherwise be able to intercept an unrelated unit
//! test's unrelated `write_file_atomically` call running concurrently on another thread. Putting
//! them in a separate integration-test binary gives them their own process, so the only thing
//! that can race a session here is another test in *this* file — which `lock_session` below
//! serializes.

use forklift_core::globals::StorageRootScope;
use forklift_core::util::file_utils::{BulkStoreSession, write_file_atomically};
use forklift_core::util::taint_utils::DurablePath;
use std::sync::Mutex;

/// A scratch file under a temporary folder that is no warehouse's, as the write entries take it:
/// through the escape, since no warehouse records it.
fn scratch_file(path: &std::path::Path) -> DurablePath {
    DurablePath::outside_warehouse(path.to_path_buf())
}

/// Only this file's tests open a `BulkStoreSession` (exactly one may be active at a time), and
/// this binary still runs its tests on multiple threads — so they still need to take turns.
fn lock_session() -> std::sync::MutexGuard<'static, ()> {
    static GUARD: Mutex<()> = Mutex::new(());
    GUARD.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn a_bulk_store_session_defers_publication_until_finish() {
    // The whole point of the session: while it is open, a staged write's final name must not
    // exist yet (only its bytes, under a temp name) — and once `finish` runs, the final name
    // exists with exactly the written content.
    let _guard = lock_session();
    let temp = std::env::temp_dir().join(format!("forklift-bulk-finish-{}", std::process::id()));
    let _ = forklift_core::util::file_utils::remove_dir_all(&temp);
    std::fs::create_dir_all(&temp).unwrap();

    let target = temp.join("staged-object");
    let session = BulkStoreSession::open().unwrap();
    write_file_atomically(&scratch_file(&target), b"bulk content").unwrap();

    assert!(!target.exists(), "the final name must not exist while the session is still open");

    session.finish().unwrap();

    assert!(target.exists(), "finish must publish the staged write");
    assert_eq!(std::fs::read(&target).unwrap(), b"bulk content");

    forklift_core::util::file_utils::remove_dir_all(&temp).ok();
}

#[test]
fn dropping_a_bulk_store_session_without_finish_publishes_nothing() {
    // Abort semantics: a session dropped without `finish` must remove its staged temp files and
    // must never let the final name come into existence.
    let _guard = lock_session();
    let temp = std::env::temp_dir().join(format!("forklift-bulk-abort-{}", std::process::id()));
    let _ = forklift_core::util::file_utils::remove_dir_all(&temp);
    std::fs::create_dir_all(&temp).unwrap();

    let target = temp.join("never-published");
    {
        let _session = BulkStoreSession::open().unwrap();
        write_file_atomically(&scratch_file(&target), b"should vanish").unwrap();
        assert!(!target.exists());
        // `_session` drops here without `finish` being called.
    }

    assert!(!target.exists(), "an aborted session must never publish its staged writes");

    // No stray temp file survives the abort either.
    let leftovers: Vec<_> = std::fs::read_dir(&temp).unwrap().filter_map(|e| e.ok()).collect();
    assert!(
        leftovers.is_empty(),
        "an aborted session must remove its staged temp files, found {:?}",
        leftovers.iter().map(|e| e.file_name()).collect::<Vec<_>>()
    );

    // A fresh session can be opened immediately afterwards — the abort must fully release the
    // one-active-session slot.
    let session = BulkStoreSession::open().unwrap();
    session.finish().unwrap();

    forklift_core::util::file_utils::remove_dir_all(&temp).ok();
}

#[test]
fn writes_outside_any_session_are_unaffected_by_bulk_sessions() {
    // A write made with no session active must behave exactly as before (sync-then-rename,
    // immediately visible) — including right after a session has been used and finished, to
    // guard against the registry being left in a stuck "active" state.
    let _guard = lock_session();
    let temp = std::env::temp_dir().join(format!("forklift-bulk-outside-{}", std::process::id()));
    let _ = forklift_core::util::file_utils::remove_dir_all(&temp);
    std::fs::create_dir_all(&temp).unwrap();

    // Use and finish a session first.
    let inside_target = temp.join("inside-session");
    let session = BulkStoreSession::open().unwrap();
    write_file_atomically(&scratch_file(&inside_target), b"staged").unwrap();
    session.finish().unwrap();

    // Now write with no session active: the final name must exist immediately, with no
    // registry-driven staging in play.
    let outside_target = temp.join("outside-session");
    write_file_atomically(&scratch_file(&outside_target), b"plain write").unwrap();

    assert!(outside_target.exists(), "a write outside any session must publish immediately");
    assert_eq!(std::fs::read(&outside_target).unwrap(), b"plain write");

    let leftovers: Vec<_> = std::fs::read_dir(&temp)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "no temporary file should survive a plain write");

    forklift_core::util::file_utils::remove_dir_all(&temp).ok();
}

#[test]
fn a_failed_finish_removes_every_staged_temp_and_publishes_nothing() {
    // A barrier that returns an error (disk full, a permission flip) must not strand any staged
    // temp behind: the process is still running (unlike a hard kill, which `gc`'s ordinary
    // reachability sweep eventually reclaims — see `gc_utils`), so an actively leaked temp here
    // would accumulate for as long as the process keeps hitting this path, not just until the
    // next `gc`. Sabotage one staged write (delete its temp out from under the session) so its
    // fsync fails, and check the *other*, otherwise-healthy staged write is cleaned up too, and
    // neither ever got published.
    let _guard = lock_session();
    let temp = std::env::temp_dir().join(format!("forklift-bulk-fail-{}", std::process::id()));
    let _ = forklift_core::util::file_utils::remove_dir_all(&temp);
    std::fs::create_dir_all(&temp).unwrap();

    let target_a = temp.join("a");
    let target_b = temp.join("b");
    let session = BulkStoreSession::open().unwrap();
    write_file_atomically(&scratch_file(&target_a), b"alpha").unwrap();
    write_file_atomically(&scratch_file(&target_b), b"beta").unwrap();

    let staged_temps: Vec<_> = std::fs::read_dir(&temp)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert_eq!(staged_temps.len(), 2, "expected exactly two staged temp files before sabotage");
    forklift_core::util::file_utils::remove_file(staged_temps[0].path()).unwrap();

    let result = session.finish();
    assert!(result.is_err(), "finish must surface the sabotaged fsync as an error");

    // Neither write was published...
    assert!(!target_a.exists() && !target_b.exists(), "a failed finish must publish nothing");
    // ...and no temp file — sabotaged or not — is left behind.
    let leftovers: Vec<_> = std::fs::read_dir(&temp)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "a failed finish must remove every staged temp, found {:?}",
        leftovers.iter().map(|e| e.file_name()).collect::<Vec<_>>()
    );

    // The one-active-session slot must be released even after a failed finish.
    let session = BulkStoreSession::open().unwrap();
    session.finish().unwrap();

    forklift_core::util::file_utils::remove_dir_all(&temp).ok();
}

/// `BulkStoreSession::finish` (the second caller of the shared `run_write_barrier`, alongside
/// `WriteBatch::finish` — see `file_utils`'s own unit tests for that half) must taint its batch's
/// final paths on a trailing directory-sync failure exactly the same way. `file_utils`'s
/// test-only fault-injection rig (`DirSyncFaultGuard`) is `#[cfg(test)]`-private to that module's
/// own unit-test build, unreachable from here — an integration-test binary links the crate as an
/// ordinary external dependent, compiled *without* `--cfg test` for the library itself — so this
/// uses a *real* fault instead: a directory chmod'd to `0o300` (write+execute, no read) still
/// accepts a `rename` into it (needs only write+execute) but fails the following
/// `File::open(dir)` used to fsync it (needs read) — this was verified against this exact
/// standard-library call shape before relying on it here. Runs only as a non-root user (root
/// bypasses Unix permission checks entirely, which would make the sabotage silently do nothing).
#[cfg(unix)]
#[test]
fn a_trailing_directory_sync_failure_through_bulk_store_session_records_a_taint() {
    use std::os::unix::fs::PermissionsExt;

    if unsafe { libc::geteuid() } == 0 {
        eprintln!(
            "skipping: running as root, which bypasses the permission-based fault this test relies on"
        );
        return;
    }

    let _guard = lock_session();
    let root = std::env::temp_dir().join(format!("forklift-bulk-taint-{}", std::process::id()));
    let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    forklift_core::util::taint_utils::activate();
    let _scope = StorageRootScope::enter(&root);
    let forklift = forklift_core::globals::forklift_root();

    let blocked_dir = forklift.join("objects").join("bb");
    std::fs::create_dir_all(&blocked_dir).unwrap();
    let target_path = DurablePath::loose_object("bbb10c").unwrap();
    let target = target_path.as_path();

    let session = BulkStoreSession::open().unwrap();
    write_file_atomically(&target_path, b"content").unwrap();
    assert!(!target.exists(), "nothing may be visible before finish");

    // Block read access on the directory *after* staging — the rename inside `finish` still
    // needs only write+execute (present), but the trailing `fsync_dir_data` open needs read
    // (now absent).
    std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o300)).unwrap();

    let result = session.finish();

    // Restore permissions immediately, before any assertion can panic and skip cleanup.
    std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(result.is_err(), "a blocked directory must fail the trailing sync");
    assert!(target.exists(), "the rename itself must have landed before the directory sync failed");

    let state = forklift_core::util::taint_utils::read_taints(&forklift).unwrap();
    assert!(
        state.recorded.contains(&std::path::PathBuf::from("objects/bb/b10c")),
        "the batch's final path must be recorded as tainted, got {:?}",
        state.recorded
    );

    forklift_core::util::file_utils::remove_dir_all(&root).ok();
}

#[test]
fn the_sealed_object_record_is_written_through_an_open_session() {
    use forklift_core::util::sealed_utils::{self, SealOp};

    // The record is appended to in place, so a rewrite of it that the session staged would land
    // over the appends made before the session finished. Its writes are never staged: each is in
    // place when it returns, session or not.
    let _guard = lock_session();
    let root = std::env::temp_dir().join(format!("forklift-bulk-sealed-{}", std::process::id()));
    let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    std::fs::create_dir_all(root.join(forklift_core::globals::FOLDER_NAME_FORKLIFT_ROOT)).unwrap();
    let _scope = StorageRootScope::enter(&root);
    forklift_core::util::origin_utils::write_for_tests("http://origin.test");

    let a = "aa00000000000000000000000000000000000000000000000000000000000001";
    let b = "bb00000000000000000000000000000000000000000000000000000000000002";
    let session = BulkStoreSession::open().unwrap();

    sealed_utils::append(&[(SealOp::Record, a)]).unwrap();
    assert!(sealed_utils::read_sealed().unwrap().contains(a), "created in place, not staged");

    sealed_utils::append(&[(SealOp::Record, b), (SealOp::Remove, a)]).unwrap();
    sealed_utils::compact().unwrap();
    sealed_utils::append(&[(SealOp::Record, a)]).unwrap();

    // Finished: a compaction it had staged would land now, over the append made after it.
    session.finish().unwrap();
    let set = sealed_utils::read_sealed().unwrap();
    assert!(
        set.contains(a) && set.contains(b),
        "the compaction and the appends around it all stand"
    );

    forklift_core::util::file_utils::remove_dir_all(&root).ok();
}

#[test]
fn a_pallet_removal_refuses_inside_a_session() {
    use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
    use forklift_core::enums::dir_entry_type::DirEntryType;
    use forklift_core::model::parcel::Parcel;
    use forklift_core::model::tree_item::TreeItem;
    use forklift_core::util::pallet_utils::{
        self, PalletNamespace, RefPreconditions, RefUpdateError,
    };

    // A removal's records must be durable before the unlink, and a session would only stage them.
    let _guard = lock_session();
    let root = std::env::temp_dir().join(format!("forklift-bulk-remove-{}", std::process::id()));
    let _ = forklift_core::util::file_utils::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let _scope = StorageRootScope::enter(&root);
    forklift_core::util::warehouse_utils::prepare_warehouse(
        forklift_core::util::warehouse_utils::PrepareMode::Full,
    )
    .unwrap();

    let mut tree = LooseObjectBuilder::build_tree(&TreeItem::new(
        String::new(),
        String::new(),
        DirEntryType::Tree,
    ));
    tree.store().unwrap();
    let mut parcel = LooseObjectBuilder::build_parcel(&Parcel {
        tree_hash: tree.hash.clone(),
        parents: Vec::new(),
        actions: Vec::new(),
        description: None,
    });
    parcel.store().unwrap();
    pallet_utils::update_pallet_head("main", None, &parcel.hash, &RefPreconditions::NONE).unwrap();

    let session = BulkStoreSession::open().unwrap();
    let refused = pallet_utils::remove_pallet_head_in(
        PalletNamespace::User,
        "main",
        &parcel.hash,
        &RefPreconditions::NONE,
        None,
    );
    drop(session);

    assert!(
        matches!(&refused, Err(RefUpdateError::Failed(message)) if message.contains("bulk store session")),
        "{:?}",
        refused
    );
    assert_eq!(pallet_utils::get_pallet_head("main").unwrap(), Some(parcel.hash.clone()));

    forklift_core::util::file_utils::remove_dir_all(&root).ok();
}
