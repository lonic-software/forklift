//! Opening a warehouse that is not live: it holds up nothing but requests for that warehouse.

use super::*;
use std::future::Future;
use std::time::Duration;

/// Longer than any step here takes: a wait this long has failed.
const TOO_LONG: Duration = Duration::from_secs(30);

/// A warehouse whose opening stops while it reads its record of unavailable content, which is a
/// pipe here, until this is finished or dropped, or [`TOO_LONG`] has passed. A thread of its own
/// writes the pipe and removes it, so a request that blocks the test's runtime fails the test rather
/// than hanging it.
struct Stall {
    record: std::sync::mpsc::Sender<Vec<u8>>,
    reached: Arc<std::sync::atomic::AtomicBool>,
}

impl Stall {
    fn of(base: &std::path::Path, id: &str) -> Stall {
        use std::io::Write;

        let pipe = base.join(id).join(FOLDER_NAME_FORKLIFT_ROOT).join("unavailable");
        assert!(std::process::Command::new("mkfifo").arg(&pipe).status().unwrap().success());
        let (record, finished) = std::sync::mpsc::channel::<Vec<u8>>();
        let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader_came = Arc::clone(&reached);
        std::thread::spawn(move || {
            // Returns once the opening has the pipe open to read it.
            let mut held = std::fs::File::options().write(true).open(&pipe).unwrap();
            reader_came.store(true, Ordering::SeqCst);
            let record = finished.recv_timeout(TOO_LONG).unwrap_or_default();
            // Removed first, so the next opening finds no record rather than a pipe nothing writes.
            let _ = forklift_core::util::file_utils::remove_file(&pipe);
            let _ = held.write_all(&record);
        });

        Stall { record, reached }
    }

    /// Wait until the opening is stalled, with its locks taken. Not told by trying its serve lock,
    /// which it takes earlier and which the try could take from it.
    async fn reached(&self) {
        eventually("the opening is stalled", || self.reached.load(Ordering::SeqCst)).await;
    }

    /// Let the stalled opening read `record` and go on.
    fn finish(self, record: Vec<u8>) {
        self.record.send(record).unwrap();
    }
}

/// A record of unavailable content that lists nothing, so the opening that reads it succeeds.
fn no_entries() -> Vec<u8> {
    forklift_core::util::record_utils::to_bytes("unavailable", 3, std::iter::empty::<&str>())
}

type Resolving = tokio::task::JoinHandle<Result<Arc<WarehouseHandle>, HandlerError>>;

fn resolving(state: &Arc<AppState>, id: &'static str) -> Resolving {
    let state = Arc::clone(state);
    tokio::spawn(async move { resolve_warehouse(&state, &warehouse_params(id)).await })
}

/// Wait until `count` requests hold or wait for the gate of `id`.
async fn at_the_gate(state: &AppState, id: &str, count: usize) {
    eventually("the requests reach the gate", || {
        let registry = state.warehouses.lock().unwrap();
        registry.gates.get(id).is_some_and(|gate| gate.strong_count() == count)
    })
    .await;
}

async fn in_time<T>(what: &str, work: impl Future<Output = T>) -> T {
    tokio::time::timeout(TOO_LONG, work).await.unwrap_or_else(|_| panic!("{what}"))
}

/// A runtime of one thread, with `blocking` more for blocking work.
fn runtime(blocking: usize) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(blocking)
        .build()
        .unwrap()
}

/// While one warehouse's opening is stalled, another is served, live or not, though more requests
/// wait for the stalled one than there are blocking threads, as they take neither a thread nor a
/// place among the openings. Those requests are all served by the handle the one opening registers.
///
/// Reverts: open under the registry mutex → every other request waits → red. Wait for the gate on a
/// blocking thread → no thread is left → red. Take a permit before the gate → permits are taken
/// by waiters → red. Do not look again past the gate → a waiter opens it again and finds its serve
/// lock held → red.
#[test]
fn a_stalled_opening_holds_up_no_other_warehouse() {
    let base = scratch_dir("opening-stalled");
    let state = Arc::new(capped_state(&base, 8, &["slow", "live", "other"]));

    runtime(2).block_on(async {
        drop(resolve_warehouse(&state, &warehouse_params("live")).await.unwrap());
        settle(&state, "live").await;

        let stall = Stall::of(&base, "slow");
        let first = resolving(&state, "slow");
        stall.reached().await;
        let waiting: Vec<Resolving> = (0..3).map(|_| resolving(&state, "slow")).collect();
        at_the_gate(&state, "slow", 4).await;
        assert_eq!(
            state.warehouses.lock().unwrap().openings.available_permits(),
            OPENINGS_AT_ONCE - 1,
            "one opening runs"
        );

        for id in ["live", "other"] {
            let served = in_time(id, resolve_warehouse(&state, &warehouse_params(id))).await;
            assert_eq!(served.unwrap().root, base.join(id));
        }
        assert!(!first.is_finished(), "the opening was stalled all along");

        stall.finish(no_entries());
        let first = in_time("the stalled opening ends", first).await.unwrap().unwrap();
        for request in waiting {
            let served = in_time("a waiter is served", request).await.unwrap().unwrap();
            assert!(Arc::ptr_eq(&first, &served), "one handle serves every request");
        }
    });

    drop(state);
    let _ = forklift_core::util::file_utils::remove_dir_all(&base);
}

/// A request that waited for another's opening judges the warehouse itself when that one is refused:
/// the damage the first met is gone by the time the second opens it.
///
/// Revert: no gate → the second runs beside the first and finds its serve lock held → red.
#[test]
fn a_refused_opening_is_not_the_answer_of_the_request_behind_it() {
    let base = scratch_dir("opening-refused");
    let state = Arc::new(capped_state(&base, 8, &["slow"]));

    runtime(2).block_on(async {
        let stall = Stall::of(&base, "slow");
        let first = resolving(&state, "slow");
        stall.reached().await;
        let second = resolving(&state, "slow");
        at_the_gate(&state, "slow", 2).await;
        assert!(!second.is_finished(), "it waits");

        stall.finish(b"damaged".to_vec());
        let refused = in_time("the first ends", first).await.unwrap().err().unwrap();
        assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(refused.1.contains("unavailable_damaged"), "{}", refused.1);
        in_time("the second ends", second).await.unwrap().unwrap();
    });

    drop(state);
    let _ = forklift_core::util::file_utils::remove_dir_all(&base);
}

/// An opening runs to its end though its client leaves: it keeps its warehouse's gate meanwhile,
/// the next request is served by the handle it registers, and that handle's first redaction run
/// starts.
///
/// Reverts: keep the gate in the request rather than in the opening → the next request opens it too
/// and finds its serve lock held → red. Start serving after the request's wait → no run is asked →
/// red.
#[test]
fn an_opening_whose_client_left_still_serves_its_warehouse() {
    let base = scratch_dir("opening-left");
    let state = Arc::new(capped_state(&base, 8, &["slow"]));

    runtime(2).block_on(async {
        let stall = Stall::of(&base, "slow");
        let left = resolving(&state, "slow");
        stall.reached().await;
        left.abort();
        assert!(left.await.err().unwrap().is_cancelled());
        let next = resolving(&state, "slow");
        at_the_gate(&state, "slow", 2).await;

        stall.finish(no_entries());
        let handle = in_time("the next request ends", next).await.unwrap().unwrap();
        eventually("its first redaction run starts", || {
            handle.redactions_asked.load(Ordering::SeqCst) == 1
        })
        .await;
    });

    drop(state);
    let _ = forklift_core::util::file_utils::remove_dir_all(&base);
}

/// With every opening's place taken, a live warehouse is served, and so is one that went live while
/// its request waited. A request for any other is refused with a `503` to try again once its wait is
/// over, and so is one still behind another opening of its warehouse.
///
/// Reverts: no permit for an opening → the one place stays free → red. Ask for a permit before
/// looking again → the waiter is refused → red. Wait without a limit → no refusal comes → red.
#[test]
fn requests_past_the_openings_run_at_once_are_refused_after_their_wait() {
    let base = scratch_dir("opening-places");
    let state = Arc::new(capped_state(&base, 8, &["slow", "live", "other"]));
    let openings = Arc::new(tokio::sync::Semaphore::new(1));
    let waits = |wait| state.warehouses.lock().unwrap().opening_wait = wait;
    state.warehouses.lock().unwrap().openings = Arc::clone(&openings);
    waits(TOO_LONG);
    let refused = async |id: &'static str| {
        let asked = get_warehouse(State(Arc::clone(&state)), Path(warehouse_params(id)));
        let answer = in_time("the wait ends", asked).await;
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(answer.headers().contains_key(axum::http::header::RETRY_AFTER));
        let body = body_text(answer).await;
        assert!(body.contains(&format!("{id}\\\" is not open yet")), "{body}");
    };

    runtime(4).block_on(async {
        drop(resolve_warehouse(&state, &warehouse_params("live")).await.unwrap());
        let stall = Stall::of(&base, "slow");
        let first = resolving(&state, "slow");
        stall.reached().await;
        let second = resolving(&state, "slow");
        at_the_gate(&state, "slow", 2).await;
        waits(Duration::from_millis(20));
        refused("slow").await;

        // First in line for the one place, so it is taken again as the stalled opening ends.
        let taken = Arc::clone(&openings).acquire_owned();
        tokio::pin!(taken);
        let in_line = std::future::poll_fn(|context| {
            std::task::Poll::Ready(taken.as_mut().poll(context).is_pending())
        });
        assert!(in_line.await, "the stalled opening has the place");
        stall.finish(no_entries());
        let _taken = in_time("the place is free", taken).await.unwrap();

        in_time("the first ends", first).await.unwrap().unwrap();
        in_time("the second ends", second).await.unwrap().unwrap();
        in_time("live", resolve_warehouse(&state, &warehouse_params("live"))).await.unwrap();
        refused("other").await;
        assert!(!live_ids(&state).contains("other"));
    });

    drop(state);
    let _ = forklift_core::util::file_utils::remove_dir_all(&base);
}

/// A request's waits for its warehouse's gate and for a place among the openings end together,
/// [`OPENING_WAIT`] after it came. The clock is paused, so it moves only to the next timer.
///
/// Revert: give each wait its own limit → refused after eight seconds → red.
#[tokio::test(start_paused = true)]
async fn one_limit_covers_both_waits_for_an_opening() {
    let base = scratch_dir("opening-limit");
    let state = Arc::new(capped_state(&base, 8, &["w"]));
    let (gate, openings) = {
        let mut registry = state.warehouses.lock().unwrap();
        (registry.gate("w"), Arc::clone(&registry.openings))
    };
    let _places = openings.acquire_many(OPENINGS_AT_ONCE as u32).await.unwrap();
    let held = gate.lock().await;

    let came = tokio::time::Instant::now();
    let request = resolving(&state, "w");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!request.is_finished(), "it waits for the gate");
    drop(held);

    let refused = request.await.unwrap().err().unwrap();
    assert!(refused.1.contains("is not open yet"), "{}", refused.1);
    // Tokio's timers are a millisecond coarse.
    assert_eq!(came.elapsed().as_secs(), 5);

    drop(state);
    let _ = forklift_core::util::file_utils::remove_dir_all(&base);
}

/// Requests for ever more warehouses, missing ones included, leave no gate behind but the last.
///
/// Revert: never drop the gates nothing holds → four stay → red.
#[test]
fn the_gates_of_ended_openings_do_not_pile_up() {
    let base = scratch_dir("opening-gates");
    let state = capped_state(&base, 8, &["w1", "w2"]);

    for id in ["w1", "missing", "w2", "gone"] {
        assert_eq!(resolve_handle(&state, &warehouse_params(id)).is_ok(), id.starts_with('w'));
    }
    let gates: Vec<String> = state.warehouses.lock().unwrap().gates.keys().cloned().collect();
    assert_eq!(gates, ["gone"]);

    drop(state);
    let _ = forklift_core::util::file_utils::remove_dir_all(&base);
}
