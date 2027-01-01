//! A warehouse's folder deleted or replaced while it is served: nothing is done on the folder there
//! now under the locks of the one before.

use super::*;

/// Put another lock file in place of the served one, as a replaced folder has. Windows renames no
/// folder with an open file in it, so the tests that run there replace the file alone.
fn replace_serve_lock(root: &std::path::Path) {
    let sidecar = root.join(FOLDER_NAME_FORKLIFT_ROOT).join("serve.lock");
    forklift_core::util::file_utils::remove_file(&sidecar).unwrap();
    std::fs::write(&sidecar, b"").unwrap();
}

async fn handshake(state: &Arc<AppState>, params: PathParams) -> Response {
    get_warehouse(State(Arc::clone(state)), Path(params)).await
}

fn waits(response: &Response) -> bool {
    response.headers().contains_key(axum::http::header::RETRY_AFTER)
}

/// Make `id` a warehouse that answers a handshake, in place of anything there.
fn prepare(base: &std::path::Path, id: &str) {
    std::fs::create_dir_all(base.join(id)).unwrap();
    let _scope = StorageRootScope::enter(&base.join(id));
    warehouse_utils::prepare_warehouse(warehouse_utils::PrepareMode::Full).unwrap();
}

/// A `--warehouses` server refuses one request for a replaced folder, then serves the folder there
/// now under its own locks; while a request still holds the old handle, it keeps refusing.
///
/// Reverts: skip the check in `scoped_storage_task` → the first handshake is a 200 → red. Let the
/// handle go while it is held → a 200 in the held part → red. Keep the replaced handle → the last
/// handshake is a 503 → red.
#[tokio::test]
async fn a_replaced_warehouse_is_served_afresh_under_its_own_locks() {
    let base = scratch_dir("replaced-multi");
    prepare(&base, "w1");
    let state = Arc::new(capped_state(&base, 4, &[]));
    assert_eq!(handshake(&state, warehouse_params("w1")).await.status(), StatusCode::OK);
    settle(&state, "w1").await;
    let old = resolve_handle(&state, &warehouse_params("w1")).unwrap();

    replace_serve_lock(&base.join("w1"));
    assert!(!serve_lock_held(&base, "w1"), "the old lock is not on the new file");

    for what in ["the request that finds it", "one while the old handle is held"] {
        let refused = handshake(&state, warehouse_params("w1")).await;
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE, "{what}");
        assert!(waits(&refused), "{what}");
    }

    drop(old);
    assert_eq!(handshake(&state, warehouse_params("w1")).await.status(), StatusCode::OK);
    assert!(serve_lock_held(&base, "w1"), "served under the new file's lock");

    drop(state);
    let _ = forklift_core::util::file_utils::remove_dir_all(&base);
}

/// A warehouse whose folder is gone is a 404 once its handle is let go. One made again by a `PUT` is
/// served by it, under its own locks; while a request still runs on the old folder the `PUT` is a
/// 503, and the next one after it ends a 200.
///
/// Reverts: answer the create without the empty task → the lock is not held after the 201 → red.
/// Resolve only once → a 503 in place of the 201 → red. Read a missing lock file as a failed look →
/// a 500 in place of the last 503 → red.
#[cfg(unix)]
#[tokio::test]
async fn a_warehouse_made_again_is_served_by_its_create() {
    let base = scratch_dir("replaced-put");
    prepare(&base, "w1");
    let state = Arc::new(capped_state(&base, 4, &[]));
    assert_eq!(handshake(&state, warehouse_params("w1")).await.status(), StatusCode::OK);
    settle(&state, "w1").await;

    let put = || {
        put_warehouse(
            State(Arc::clone(&state)),
            Extension(Principal::Static),
            Path(warehouse_params("w1")),
        )
    };

    forklift_core::util::file_utils::rename(base.join("w1"), base.join("aside")).unwrap();
    assert_eq!(put().await.status(), StatusCode::CREATED);
    assert!(serve_lock_held(&base, "w1"), "the new folder's lock is held");
    assert!(!serve_lock_held(&base, "aside"), "the old folder's is free");
    assert_eq!(handshake(&state, warehouse_params("w1")).await.status(), StatusCode::OK);
    settle(&state, "w1").await;

    let old = resolve_handle(&state, &warehouse_params("w1")).unwrap();
    forklift_core::util::file_utils::rename(base.join("w1"), base.join("aside2")).unwrap();
    assert_eq!(put().await.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(base.join("w1").is_dir(), "created though not served yet");
    drop(old);
    assert_eq!(put().await.status(), StatusCode::OK);
    assert!(serve_lock_held(&base, "w1"), "the new folder's lock is held");
    assert_eq!(handshake(&state, warehouse_params("w1")).await.status(), StatusCode::OK);
    settle(&state, "w1").await;

    forklift_core::util::file_utils::remove_dir_all(base.join("w1")).unwrap();
    let found = handshake(&state, warehouse_params("w1")).await;
    assert_eq!(found.status(), StatusCode::SERVICE_UNAVAILABLE);
    let gone = handshake(&state, warehouse_params("w1")).await;
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);

    drop(state);
    let _ = forklift_core::util::file_utils::remove_dir_all(&base);
}

/// The watch of a warehouse whose folder was deleted lets it go though no request asks for it, once
/// nothing else holds it.
///
/// Reverts: end the watch without letting go, or at a look that finds the handle held → the
/// warehouse stays live → red. Let go of a handle still held → `let_replaced_go` is true in the
/// held part → red.
#[tokio::test]
async fn a_replaced_warehouse_nobody_asks_for_is_let_go() {
    let base = scratch_dir("replaced-unasked");
    prepare(&base, "w1");
    let state = Arc::new(capped_state(&base, 4, &[]));
    drop(resolve_handle(&state, &warehouse_params("w1")).unwrap());
    settle(&state, "w1").await;
    let handle = resolve_handle(&state, &warehouse_params("w1")).unwrap();
    let weak = Arc::downgrade(&handle);

    replace_serve_lock(&base.join("w1"));
    assert!(handle.check_folder().is_err());
    assert!(!let_replaced_go(&state, &weak), "it is still held");
    assert!(live_ids(&state).contains("w1"));

    // Held over the watch's first look, so the second is the one that lets it go.
    tokio::spawn(async move {
        tokio::time::sleep(WITHHELD_POLL + WITHHELD_POLL / 2).await;
        drop(handle);
    });
    let watch = watch_withheld(Arc::clone(&state), weak, None);
    tokio::time::timeout(WITHHELD_POLL * 6, watch).await.expect("the watch ends");
    assert!(live_ids(&state).is_empty(), "it is let go");

    drop(state);
    let _ = forklift_core::util::file_utils::remove_dir_all(&base);
}

/// A `--root` server never serves a replaced folder: it has one handle for its lifetime.
///
/// Revert: resolve the single handle without looking at the mark → a 503 that promises an end → red.
#[tokio::test]
async fn a_replaced_root_is_refused_until_a_restart() {
    let base = scratch_dir("replaced-single");
    prepare(&base, "w");
    let handle = Arc::new(WarehouseHandle::serving(base.join("w"), true).unwrap());
    let state = Arc::new(base_state(ServeMode::Single(Arc::clone(&handle))));
    assert_eq!(handshake(&state, PathParams::new()).await.status(), StatusCode::OK);

    // The work its first request started ends, so the handshake below is what finds the folder.
    let idle = async {
        while Arc::strong_count(&handle) > 2 || handle.redacting.load(Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), idle).await.expect("it goes idle");

    replace_serve_lock(&base.join("w"));
    let found = handshake(&state, PathParams::new()).await;
    assert_eq!(found.status(), StatusCode::SERVICE_UNAVAILABLE);

    let refused = handshake(&state, PathParams::new()).await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert!(!waits(&refused), "no wait ends it");
    assert!(body_text(refused).await.contains("must restart the server"));

    drop((handle, state));
    let _ = forklift_core::util::file_utils::remove_dir_all(&base);
}

/// What runs on a replaced warehouse besides requests ends: a download that would hold the handle
/// is cut, the background tasks find it no longer served, the deletion of removed content does
/// nothing, and a drain's wait for its store-access hold is over.
///
/// Reverts: leave the downloads → the body is whole → red. Serve a replaced handle to
/// `still_served` → red. Drop the check from `delete_drained` → the deletion is `Ok` → red. Drop it
/// from `retake_once` → the hold is taken on the new folder → red.
#[tokio::test]
async fn background_work_on_a_replaced_warehouse_ends() {
    let base = scratch_dir("replaced-background");
    prepare(&base, "w1");
    let state = Arc::new(capped_state(&base, 4, &[]));
    let handle = resolve_handle(&state, &warehouse_params("w1")).unwrap();
    let store_lock = {
        let _scope = StorageRootScope::enter(&handle.root);
        let path = bundle_utils::get_latest_bundle_path();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut bundle = format!("{}\n", bundle_utils::BUNDLE_HEADER).into_bytes();
        bundle.resize(4 * 1024 * 1024, b'x');
        std::fs::write(&path, &bundle).unwrap();

        take_store_lock().expect("nothing else holds the store lock")
    };
    // Its owed apply is settled, so the download is not refused for it.
    handle.applies_discharged.store(1, Ordering::SeqCst);
    let download =
        get_bundle(State(Arc::clone(&state)), HeaderMap::new(), Path(warehouse_params("w1"))).await;
    assert_eq!(download.status(), StatusCode::OK);

    replace_serve_lock(&handle.root);
    let (deletion, holds_store) = delete_drained(&handle, store_lock);
    assert!(
        matches!(&deletion, Err(NotDeleted::Failed(why)) if why.contains("replaced")),
        "{deletion:?}"
    );
    assert!(holds_store, "the hold it has is not traded");

    assert!(
        axum::body::to_bytes(download.into_body(), usize::MAX).await.is_err(),
        "the download is cut"
    );
    assert!(matches!(still_served(&state, &Arc::downgrade(&handle), false), Served::Gone));

    *handle.store_access.lock().unwrap() = None;
    tokio::time::timeout(std::time::Duration::from_secs(20), retake_store_access(&handle))
        .await
        .expect("the wait ends");
    assert!(handle.store_access.lock().unwrap().is_none(), "nothing is taken on the new folder");

    drop((handle, state));
    let _ = forklift_core::util::file_utils::remove_dir_all(&base);
}

/// A lock file that cannot be looked at says nothing about the folder: the request fails as the
/// server's own fault, and the warehouse is served again once it can be.
///
/// Revert: take any failed look for a replaced folder → a 503 → red.
#[cfg(unix)]
#[tokio::test]
async fn a_lock_file_that_cannot_be_looked_at_replaces_nothing() {
    use std::os::unix::fs::PermissionsExt;

    let base = scratch_dir("replaced-unreadable");
    prepare(&base, "w1");
    let state = Arc::new(capped_state(&base, 4, &[]));
    let handle = resolve_handle(&state, &warehouse_params("w1")).unwrap();
    let forklift = base.join("w1").join(FOLDER_NAME_FORKLIFT_ROOT);

    std::fs::set_permissions(&forklift, std::fs::Permissions::from_mode(0o000)).unwrap();
    let failed = handshake(&state, warehouse_params("w1")).await;
    std::fs::set_permissions(&forklift, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!handle.is_replaced());
    assert_eq!(handshake(&state, warehouse_params("w1")).await.status(), StatusCode::OK);

    drop((handle, state));
    let _ = forklift_core::util::file_utils::remove_dir_all(&base);
}

/// A lock file that cannot be looked at is a fault to every answer that depends on it: a `PUT` of
/// the warehouse, and the refusal of one whose store-access hold is still to be taken back.
///
/// Reverts: answer the create without the empty task → the `PUT` is a 200 → red. Leave the
/// fault unrecorded in `retake_once` → `retake_fault` is empty → red.
#[cfg(unix)]
#[tokio::test]
async fn a_lock_file_that_cannot_be_looked_at_is_answered_as_a_fault() {
    let base = scratch_dir("replaced-loop");
    prepare(&base, "w1");
    let state = Arc::new(capped_state(&base, 4, &[]));
    let handle = resolve_handle(&state, &warehouse_params("w1")).unwrap();

    // A link to itself: nothing can be opened at it, and it is not missing.
    let sidecar = handle.root.join(FOLDER_NAME_FORKLIFT_ROOT).join("serve.lock");
    forklift_core::util::file_utils::remove_file(&sidecar).unwrap();
    std::os::unix::fs::symlink(&sidecar, &sidecar).unwrap();

    let put = put_warehouse(
        State(Arc::clone(&state)),
        Extension(Principal::Static),
        Path(warehouse_params("w1")),
    )
    .await;
    assert_eq!(put.status(), StatusCode::INTERNAL_SERVER_ERROR);

    *handle.store_access.lock().unwrap() = None;
    assert!(retake_once(&handle).is_err());
    assert!(handle.retake_fault.lock().unwrap().is_some());
    assert!(!handle.is_replaced());

    drop((handle, state));
    let _ = forklift_core::util::file_utils::remove_dir_all(&base);
}
