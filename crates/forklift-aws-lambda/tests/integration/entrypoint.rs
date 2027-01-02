//! The HTTP edge suite: the whole protocol walk through the pure router
//! [`forklift_aws_lambda::handle`], asserting the status codes and bodies of
//! `REMOTE_PROTOCOL.md` against the in-memory fakes — the same warehouse `protocol.rs`
//! exercises at the `Head` level, one layer up at the wire.
//!
//! No AWS, no Lambda runtime: `handle` speaks the plain `http` crate, so a synthetic
//! `http::Request` *is* the request an API Gateway event would decode into. This runs on every
//! push (no `--features lambda`), exactly as CI drives it.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use http::{Request, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;

use forklift_aws_lambda::memory::{MemoryObjectStore, MemoryRefStore};
use forklift_aws_lambda::reissue::request_token;
use forklift_aws_lambda::store::{
    CasOutcome, ExpectedHead, ObjectAccess, ObjectStore, OfficePrecondition, OffloadedResponse,
    PromoteOutcome, PutOutcome, PutTarget, RedactionsPrecondition, RefHead, RefListing, RefStore,
    SignatureOutcome, TrustOutcome, TrustWriteOutcome,
};
use forklift_aws_lambda::{AuthConfig, Credentials, Head, Routing, TokenDigest, handle};

use forklift_core::globals::StorageRootScope;
use forklift_core::model::remote::{
    BATCH_CUT_BUDGET, BATCH_CUT_DEADLINE, BATCH_HEADER, CommitLiftRequest, HoldAnswer,
    HoldsRequest, HoldsResponse, LIFT_COMMIT_HEADER, LIFT_COMMIT_NOT_READY, MAX_BATCH_HASHES,
    MissingObjectsRequest, MissingObjectsResponse, RefUpdateRequest, ResolveResponse,
    TrustAnchorDto, UploadTargetsRequest, UploadTargetsResponse, WarehouseInfo,
};
use forklift_core::util::office_utils::{self, OFFICE_PALLET_NAME};
use forklift_core::util::pallet_utils::{self, PalletNamespace};
use forklift_core::util::{file_utils, object_utils, sign_utils};

// -------------------------------------------------------------------------------------------
// Shared-state store wrappers. `handle` owns a fresh `Head` per call (a per-request head is
// how multi-warehouse serving works), so a multi-request walk shares one store through an
// `Arc`. These forward *every* trait method — including the presigned overrides the fakes
// carry — so the wrapped store behaves identically to the store it wraps.
// -------------------------------------------------------------------------------------------

#[derive(Clone)]
struct SharedObjects(Arc<MemoryObjectStore>);

impl ObjectStore for SharedObjects {
    fn exists(&self, hash: &str) -> Result<bool, String> {
        self.0.exists(hash)
    }
    fn objects_staged(&self, session: &str, hashes: &[String]) -> Result<Vec<String>, String> {
        self.0.objects_staged(session, hashes)
    }
    fn get(&self, hash: &str) -> Result<Option<Vec<u8>>, String> {
        self.0.get(hash)
    }
    fn put_verified(&self, hash: &str, bytes: &[u8]) -> Result<PutOutcome, String> {
        self.0.put_verified(hash, bytes)
    }
    fn get_signature(&self, parcel_hash: &str) -> Result<Option<Vec<u8>>, String> {
        self.0.get_signature(parcel_hash)
    }
    fn put_signature(&self, parcel_hash: &str, bytes: &[u8]) -> Result<SignatureOutcome, String> {
        self.0.put_signature(parcel_hash, bytes)
    }
    fn access(&self, hash: &str) -> Result<Option<ObjectAccess>, String> {
        self.0.access(hash)
    }
    fn put_target(&self, session: Option<&str>, hash: &str) -> Result<PutTarget, String> {
        self.0.put_target(session, hash)
    }
    fn verify_and_promote(&self, session: &str, hash: &str) -> Result<PromoteOutcome, String> {
        self.0.verify_and_promote(session, hash)
    }
    fn discard_session(&self, session: &str) -> Result<(), String> {
        self.0.discard_session(session)
    }
    fn offload_response(&self, bytes: Vec<u8>) -> Result<OffloadedResponse, String> {
        self.0.offload_response(bytes)
    }
}

#[derive(Clone)]
struct SharedRefs(Arc<MemoryRefStore>);

impl RefStore for SharedRefs {
    fn read_format(&self) -> Result<Option<String>, String> {
        self.0.read_format()
    }

    fn partition_has_items(&self) -> Result<bool, String> {
        self.0.partition_has_items()
    }

    fn get_head(&self, namespace: PalletNamespace, name: &str) -> Result<RefHead, String> {
        self.0.get_head(namespace, name)
    }
    fn compare_and_set_head(
        &self,
        namespace: PalletNamespace,
        name: &str,
        expected: ExpectedHead<'_>,
        new: &str,
        office_head: OfficePrecondition<'_>,
        redactions: RedactionsPrecondition<'_>,
        anchor: Option<&str>,
        chunk_fence: Option<&str>,
        trust_seal: Option<&str>,
        format: &forklift_aws_lambda::FormatFence,
        request_token: &str,
    ) -> Result<CasOutcome, String> {
        self.0.compare_and_set_head(
            namespace,
            name,
            expected,
            new,
            office_head,
            redactions,
            anchor,
            chunk_fence,
            trust_seal,
            format,
            request_token,
        )
    }
    fn delete_head(
        &self,
        namespace: pallet_utils::PalletNamespace,
        name: &str,
        old: &str,
        office_head: OfficePrecondition<'_>,
        anchor: Option<&str>,
        format: &forklift_aws_lambda::FormatFence,
        request_token: &str,
    ) -> Result<CasOutcome, String> {
        self.0.delete_head(namespace, name, old, office_head, anchor, format, request_token)
    }
    fn list_refs(&self) -> Result<RefListing, String> {
        self.0.list_refs()
    }
    fn default_pallet(&self) -> Result<String, String> {
        self.0.default_pallet()
    }
    fn get_trust(&self) -> Result<Option<(office_utils::TrustAnchor, String)>, String> {
        self.0.get_trust()
    }
    fn put_trust_if_absent(
        &self,
        anchor: &office_utils::TrustAnchor,
        seal: forklift_aws_lambda::store::SealLift<'_>,
        format: &forklift_aws_lambda::FormatFence,
        request_token: &str,
    ) -> Result<TrustOutcome, String> {
        self.0.put_trust_if_absent(anchor, seal, format, request_token)
    }
    fn replace_trust(
        &self,
        anchor: &office_utils::TrustAnchor,
        expected_anchor: &str,
        office_head: Option<&str>,
        seal: forklift_aws_lambda::store::SealLift<'_>,
        format: &forklift_aws_lambda::FormatFence,
        request_token: &str,
    ) -> Result<TrustWriteOutcome, String> {
        self.0.replace_trust(anchor, expected_anchor, office_head, seal, format, request_token)
    }

    fn get_item(
        &self,
        key: forklift_aws_lambda::store::ItemKey<'_>,
    ) -> Result<Option<String>, String> {
        self.0.get_item(key)
    }

    fn get_items_together(
        &self,
        keys: [forklift_aws_lambda::store::ItemKey<'_>; 2],
    ) -> Result<forklift_aws_lambda::store::ItemsRead, String> {
        self.0.get_items_together(keys)
    }

    fn list_withheld(&self) -> Result<Vec<forklift_aws_lambda::store::WithheldRow>, String> {
        self.0.list_withheld()
    }

    fn put_items(
        &self,
        writes: &[forklift_aws_lambda::store::ItemWrite<'_>],
        format: &forklift_aws_lambda::FormatFence,
    ) -> Result<forklift_aws_lambda::store::RedactionWrite, String> {
        self.0.put_items(writes, format)
    }
}

/// A head over one shared warehouse, driven through `handle` request by request.
///
/// `auth` defaults to [`AuthConfig::Open`] in every constructor below — this suite drives the
/// protocol walk, not the auth seam (which has its own dedicated tests further down), so every
/// call site is deliberately pre-authenticated in this one place rather than per test.
struct Fixture {
    objects: Arc<MemoryObjectStore>,
    refs: Arc<MemoryRefStore>,
    routing: Routing,
    auth: AuthConfig,
}

impl Fixture {
    /// Single-warehouse serving over a direct (bytes-inline) store.
    fn direct() -> Fixture {
        Fixture {
            objects: Arc::new(MemoryObjectStore::new()),
            refs: Arc::new(MemoryRefStore::new()),
            routing: Routing::Single("wh".to_string()),
            auth: AuthConfig::Open,
        }
    }

    /// Single-warehouse serving over a staging (presigned-redirect) store.
    fn staging() -> Fixture {
        Fixture {
            objects: Arc::new(MemoryObjectStore::with_redirect("https://s3.example/bucket")),
            refs: Arc::new(MemoryRefStore::new()),
            routing: Routing::Single("wh".to_string()),
            auth: AuthConfig::Open,
        }
    }

    /// Multi-warehouse serving: the id travels in the path.
    fn multi() -> Fixture {
        Fixture {
            objects: Arc::new(MemoryObjectStore::new()),
            refs: Arc::new(MemoryRefStore::new()),
            routing: Routing::Multi,
            auth: AuthConfig::Open,
        }
    }

    /// Route one request against the shared store.
    fn call(&self, request: Request<Vec<u8>>) -> Response<Vec<u8>> {
        let (objects, refs) = (self.objects.clone(), self.refs.clone());

        handle(
            &self.routing,
            &self.auth,
            move |_warehouse| Ok(Head::new(SharedObjects(objects), SharedRefs(refs))),
            request,
        )
    }

    /// Route one request and report which warehouse id the router resolved for it.
    fn call_capturing(&self, request: Request<Vec<u8>>) -> (Response<Vec<u8>>, Option<String>) {
        let (objects, refs) = (self.objects.clone(), self.refs.clone());
        let seen = Rc::new(RefCell::new(None));
        let sink = Rc::clone(&seen);

        let response = handle(
            &self.routing,
            &self.auth,
            move |warehouse| {
                *sink.borrow_mut() = Some(warehouse.to_string());
                Ok(Head::new(SharedObjects(objects), SharedRefs(refs)))
            },
            request,
        );

        let resolved = seen.borrow().clone();
        (response, resolved)
    }
}

// -------------------------------------------------------------------------------------------
// Request/response helpers.
// -------------------------------------------------------------------------------------------

fn get(uri: &str) -> Request<Vec<u8>> {
    Request::builder().method("GET").uri(uri).body(Vec::new()).unwrap()
}

fn post_json<T: Serialize>(uri: &str, body: &T) -> Request<Vec<u8>> {
    Request::builder().method("POST").uri(uri).body(serde_json::to_vec(body).unwrap()).unwrap()
}

fn put_bytes(uri: &str, body: Vec<u8>) -> Request<Vec<u8>> {
    Request::builder().method("PUT").uri(uri).body(body).unwrap()
}

fn put_json<T: Serialize>(uri: &str, body: &T) -> Request<Vec<u8>> {
    Request::builder().method("PUT").uri(uri).body(serde_json::to_vec(body).unwrap()).unwrap()
}

fn delete(uri: &str) -> Request<Vec<u8>> {
    Request::builder().method("DELETE").uri(uri).body(Vec::new()).unwrap()
}

fn status(response: &Response<Vec<u8>>) -> u16 {
    response.status().as_u16()
}

fn location(response: &Response<Vec<u8>>) -> String {
    response
        .headers()
        .get(http::header::LOCATION)
        .expect("a Location header")
        .to_str()
        .unwrap()
        .to_string()
}

fn body_json<T: DeserializeOwned>(response: &Response<Vec<u8>>) -> T {
    serde_json::from_slice(response.body()).expect("a JSON body")
}

// -------------------------------------------------------------------------------------------
// The untrusted lift walk, end to end through the HTTP edge.
// -------------------------------------------------------------------------------------------

#[test]
fn the_untrusted_lift_walk_maps_every_status() {
    let area = Area::new("untrusted");
    prepare(&area, "wh");
    area.write_file("wh/readme.txt", "hello\n");
    area.write_file("wh/src/main.txt", "fn main\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "first"]);

    let harvest = harvest(&area.path("wh"));
    let main_head = harvest.head_of("main").expect("main has a head");

    let fixture = Fixture::direct();

    // Handshake: an empty warehouse.
    let response = fixture.call(get("/v1/warehouse"));
    assert_eq!(status(&response), 200);
    let info: WarehouseInfo = body_json(&response);
    assert!(info.pallets.is_empty());
    assert!(info.trust.is_none());
    assert_eq!(info.default_pallet, "main");

    // Negotiation: everything is missing.
    let all: Vec<String> = harvest.objects.keys().cloned().collect();
    let response = fixture
        .call(post_json("/v1/objects/missing", &MissingObjectsRequest { hashes: all.clone() }));
    assert_eq!(status(&response), 200);
    let missing: MissingObjectsResponse = body_json(&response);
    assert_eq!(missing.missing.len(), all.len());

    // Upload each object: a create is 201, an idempotent re-upload is 200.
    let mut first: Option<String> = None;
    for (hash, bytes) in &harvest.objects {
        let response = fixture.call(put_bytes(&format!("/v1/objects/{}", hash), bytes.clone()));
        assert_eq!(status(&response), 201, "a new object is created");
        first.get_or_insert_with(|| hash.clone());
    }
    let first = first.expect("at least one object");
    let bytes = harvest.objects[&first].clone();
    let response = fixture.call(put_bytes(&format!("/v1/objects/{}", first), bytes));
    assert_eq!(status(&response), 200, "an already-present object is an idempotent 200");

    // Nothing missing now.
    let response =
        fixture.call(post_json("/v1/objects/missing", &MissingObjectsRequest { hashes: all }));
    let missing: MissingObjectsResponse = body_json(&response);
    assert!(missing.missing.is_empty());

    // The lift commits.
    let commit = RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };
    let response = fixture.call(post_json("/v1/pallets/main", &commit));
    assert_eq!(status(&response), 200);

    // The handshake reflects it.
    let info: WarehouseInfo = body_json(&fixture.call(get("/v1/warehouse")));
    assert_eq!(info.pallets.get("main"), Some(&main_head));

    // A stale replay (the pallet now exists) is a 409, and the body is the protocol error.
    let response = fixture.call(post_json("/v1/pallets/main", &commit));
    assert_eq!(status(&response), 409);
    let error: serde_json::Value = body_json(&response);
    assert!(error.get("error").and_then(|value| value.as_str()).is_some(), "a JSON error body");
}

/// A delete names the head it deletes in the query: without it the request is a `422`; with it the
/// pallet is deleted, answered with an empty `200`, and the handshake carries its tombstone in place
/// of its head. A retry at the tombstone is `200` again; a delete from a head the pallet is not at
/// is a `409`.
#[test]
fn a_pallet_delete_answers_over_http() {
    let area = Area::new("delete");
    prepare(&area, "wh");
    area.write_file("wh/app.txt", "v1\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "first"]);
    area.forklift("wh", &["pallet", "create", "feature"]);

    let harvest = harvest(&area.path("wh"));
    let main_head = harvest.head_of("main").expect("main head");
    let fixture = Fixture::direct();
    for (hash, bytes) in &harvest.objects {
        assert_eq!(
            status(&fixture.call(put_bytes(&format!("/v1/objects/{}", hash), bytes.clone()))),
            201
        );
    }
    for pallet in ["main", "feature"] {
        let lift =
            RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };
        assert_eq!(
            status(&fixture.call(post_json(&format!("/v1/pallets/{}", pallet), &lift))),
            200,
            "{}",
            pallet
        );
    }

    let response = fixture.call(delete("/v1/pallets/feature"));
    assert_eq!(status(&response), 422);
    let body: serde_json::Value = body_json(&response);
    assert!(body["error"].as_str().expect("an error message").contains("old_head"), "{}", body);

    let stale = fixture.call(delete(&format!("/v1/pallets/feature?old_head={}", "0".repeat(64))));
    assert_eq!(status(&stale), 409);

    let uri = format!("/v1/pallets/feature?old_head={}", main_head);
    let response = fixture.call(delete(&uri));
    assert_eq!(status(&response), 200);
    assert!(response.body().is_empty(), "an empty body");

    let info: WarehouseInfo = body_json(&fixture.call(get("/v1/warehouse")));
    assert_eq!(info.pallets.get("feature"), None);
    assert_eq!(info.tombstone("feature"), Some(&main_head));
    assert_eq!(info.pallets.get("main"), Some(&main_head), "only the named pallet");

    assert_eq!(status(&fixture.call(delete(&uri))), 200, "a retry at the tombstone");
}

/// The holds walk reads parcels straight from the object store: the head and its ancestor are
/// held, a parcel outside the history is not, a pallet the warehouse lacks holds nothing, and a
/// request past the cap or naming no valid pallet is a 422.
#[test]
fn the_holds_endpoint_walks_the_stored_history() {
    let area = Area::new("holds");
    prepare(&area, "wh");
    area.write_file("wh/readme.txt", "hello\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "first"]);
    area.write_file("wh/readme.txt", "hello again\n");
    area.forklift("wh", &["load", "readme.txt"]);
    area.forklift("wh", &["stack", "-m", "second"]);

    let harvest = harvest(&area.path("wh"));
    let main_head = harvest.head_of("main").expect("main has a head");
    let first = object_utils::parse_parcel_bytes(&main_head, &harvest.objects[&main_head])
        .expect("the head is a parcel")
        .parents
        .remove(0);

    let fixture = Fixture::direct();
    for (hash, bytes) in &harvest.objects {
        assert_eq!(
            status(&fixture.call(put_bytes(&format!("/v1/objects/{}", hash), bytes.clone()))),
            201
        );
    }
    let commit = RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };
    assert_eq!(status(&fixture.call(post_json("/v1/pallets/main", &commit))), 200);

    let stranger = "0".repeat(64);
    let request =
        HoldsRequest { candidates: vec![main_head.clone(), first.clone(), stranger.clone()] };

    let response = fixture.call(post_json("/v1/holds/main", &request));
    assert_eq!(status(&response), 200);
    let holds: HoldsResponse = body_json(&response);
    assert_eq!(holds.holds[&main_head], HoldAnswer::Held, "the head itself");
    assert_eq!(holds.holds[&first], HoldAnswer::Held, "an ancestor read from the store");
    assert_eq!(holds.holds[&stranger], HoldAnswer::NotHeld, "the whole history was read");

    let holds: HoldsResponse = body_json(&fixture.call(post_json("/v1/holds/elsewhere", &request)));
    assert_eq!(
        holds.holds[&main_head],
        HoldAnswer::NotHeld,
        "a pallet the warehouse lacks holds nothing"
    );

    let over_cap = HoldsRequest { candidates: (0..17).map(|n| format!("{:064x}", n)).collect() };
    assert_eq!(status(&fixture.call(post_json("/v1/holds/main", &over_cap))), 422);
    assert_eq!(status(&fixture.call(post_json("/v1/holds/Main", &request))), 422);
    let uppercase = HoldsRequest { candidates: vec![main_head.to_ascii_uppercase()] };
    assert_eq!(status(&fixture.call(post_json("/v1/holds/main", &uppercase))), 422);
}

/// FORK-304: a pallet name with `/` arrives as literal segments, as the API gateway hands the
/// Lambda a path (it decodes `%2F` before routing), and is the whole rest of the path on all three
/// per-pallet routes. Nothing literal follows a name, so `main/holds` is a pallet, not a route.
#[test]
fn a_pallet_named_with_a_slash_routes_as_literal_segments() {
    let area = Area::new("slash-pallet");
    prepare(&area, "wh");
    area.write_file("wh/readme.txt", "hello\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "first"]);

    let harvest = harvest(&area.path("wh"));
    let main_head = harvest.head_of("main").expect("main has a head");

    let fixture = Fixture::direct();
    for (hash, bytes) in &harvest.objects {
        assert_eq!(
            status(&fixture.call(put_bytes(&format!("/v1/objects/{}", hash), bytes.clone()))),
            201
        );
    }

    let commit = RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };
    assert_eq!(status(&fixture.call(post_json("/v1/pallets/feature/x", &commit))), 200);
    assert_eq!(status(&fixture.call(post_json("/v1/pallets/main/holds", &commit))), 200);

    let info: WarehouseInfo = body_json(&fixture.call(get("/v1/warehouse")));
    assert_eq!(info.pallets.get("feature/x"), Some(&main_head));
    assert_eq!(
        info.pallets.get("main/holds"),
        Some(&main_head),
        "a ref update of the pallet main/holds"
    );
    assert_eq!(info.pallets.get("feature"), None);
    assert_eq!(info.pallets.get("main"), None);

    let request = HoldsRequest { candidates: vec![main_head.clone()] };
    let holds: HoldsResponse = body_json(&fixture.call(post_json("/v1/holds/feature/x", &request)));
    assert_eq!(
        holds.holds[&main_head],
        HoldAnswer::Held,
        "the holds of feature/x, not of a prefix"
    );

    let response = fixture.call(delete(&format!("/v1/pallets/feature/x?old_head={}", main_head)));
    assert_eq!(status(&response), 200);
    let info: WarehouseInfo = body_json(&fixture.call(get("/v1/warehouse")));
    assert_eq!(info.pallets.get("feature/x"), None);
    assert_eq!(info.tombstone("feature/x"), Some(&main_head));
    assert_eq!(info.pallets.get("main/holds"), Some(&main_head), "only the named pallet");

    // A segment that decodes to no UTF-8 name is refused, not routed as some other name.
    assert_eq!(status(&fixture.call(post_json("/v1/pallets/%FF", &commit))), 422);
}

/// A tail that is no valid pallet name is refused on every per-pallet route before the ref store
/// is touched: a `.`, `..`, empty or uppercase component is a 422, and no tail at all matches no
/// route. The heads are real and `feature/x` and `main` exist, so a tail read as one of them (a
/// `//` or trailing `/` collapsed, a `..` resolved) would move or delete it.
#[test]
fn a_tail_naming_no_valid_pallet_is_refused_on_every_route() {
    let area = Area::new("invalid-pallet-tail");
    prepare(&area, "wh");
    area.write_file("wh/readme.txt", "hello\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "first"]);
    let harvest = harvest(&area.path("wh"));
    let head = harvest.head_of("main").expect("main has a head");

    let fixture = Fixture::direct();
    for (hash, bytes) in &harvest.objects {
        assert_eq!(
            status(&fixture.call(put_bytes(&format!("/v1/objects/{}", hash), bytes.clone()))),
            201
        );
    }
    let create = RefUpdateRequest { old_head: None, new_head: head.clone(), tombstone: None };
    for name in ["feature/x", "main"] {
        assert_eq!(
            status(&fixture.call(post_json(&format!("/v1/pallets/{}", name), &create))),
            200
        );
    }

    let request = HoldsRequest { candidates: vec![head.clone()] };
    for tail in [
        "feature/..",
        "../main",
        "..%2Fmain",
        "feature/./x",
        "feature/X",
        "feature//x",
        "feature/x/",
        "/main",
    ] {
        let update = fixture.call(post_json(&format!("/v1/pallets/{}", tail), &create));
        assert_eq!(status(&update), 422, "update {}", tail);
        let holds = fixture.call(post_json(&format!("/v1/holds/{}", tail), &request));
        assert_eq!(status(&holds), 422, "holds {}", tail);
        let removal = fixture.call(delete(&format!("/v1/pallets/{}?old_head={}", tail, head)));
        assert_eq!(status(&removal), 422, "delete {}", tail);
    }

    assert_eq!(status(&fixture.call(post_json("/v1/pallets/", &create))), 404);
    assert_eq!(status(&fixture.call(post_json("/v1/holds/", &request))), 404);
    assert_eq!(status(&fixture.call(delete(&format!("/v1/pallets/?old_head={}", head)))), 404);

    let info: WarehouseInfo = body_json(&fixture.call(get("/v1/warehouse")));
    assert_eq!(info.pallets.len(), 2, "no ref moved: {:?}", info.pallets);
    assert_eq!(info.pallets.get("feature/x"), Some(&head));
    assert_eq!(info.pallets.get("main"), Some(&head));
    assert_eq!(info.tombstone("feature/x"), None);
    assert_eq!(info.tombstone("main"), None);
}

/// An empty segment outside a pallet name, in the path as the router receives it, matches no
/// route, as on `forklift-server`: a trailing slash, an empty capture and an empty warehouse id are
/// each a 404, never a 422 for an empty value. (Behind API Gateway a `//` never arrives.)
#[test]
fn an_empty_segment_outside_a_pallet_name_matches_no_route() {
    let fixture = Fixture::direct();
    let hash = "b".repeat(64);
    for request in [
        get("/v1/warehouse/"),
        get("/v1/objects/"),
        put_bytes("/v1/objects/?session=s", Vec::new()),
        get("/v1/signatures/"),
        put_bytes("/v1/signatures/", Vec::new()),
        post_json("/v1/lift//commit", &serde_json::json!({})),
        post_json("/lift//commit", &serde_json::json!({})),
        get(&format!("/v1//objects/{}", hash)),
    ] {
        let uri = request.uri().to_string();
        assert_eq!(status(&fixture.call(request)), 404, "{}", uri);
    }

    let fixture = Fixture::multi();
    for uri in [
        "/warehouses/",
        "/warehouses//v1/warehouse",
        "/warehouses/acme/",
        "/warehouses/acme/v1/warehouse/",
    ] {
        assert_eq!(status(&fixture.call(get(uri))), 404, "{}", uri);
    }
}

/// Every captured segment is percent-decoded, not only the pallet name: an object hash sent
/// encoded reads the object, and a lift session that decodes to a `/` is refused on both the
/// commit route and the upload query, since it would place its staging keys under another
/// session's sweep prefix.
#[test]
fn captured_segments_and_the_session_query_are_percent_decoded() {
    let fixture = Fixture::staging();

    let bytes = object_utils::blob_bytes(b"an object");
    let hash = object_utils::hash_object_bytes(&bytes);
    fixture.objects.put_verified(&hash, &bytes).expect("seed");
    let encoded_hash = format!("%{:02X}{}", hash.as_bytes()[0], &hash[1..]);
    assert_eq!(status(&fixture.call(get(&format!("/v1/objects/{}", encoded_hash)))), 307);

    // An encoded session decodes to the staging key of the session it names.
    let response = fixture
        .call(put_bytes(&format!("/v1/objects/{}?session=lift%2D1", hash), b"ignored".to_vec()));
    assert_eq!(status(&response), 307);
    assert_eq!(location(&response), format!("https://s3.example/bucket/staging/lift-1/{}", hash));

    let response = fixture
        .call(put_bytes(&format!("/v1/objects/{}?session=lift-1%2Fx", hash), b"ignored".to_vec()));
    assert_eq!(status(&response), 422, "a session decoding to a '/' is refused on upload");
    let response =
        fixture.call(put_bytes(&format!("/v1/objects/{}?session=%FF", hash), b"ignored".to_vec()));
    assert_eq!(status(&response), 422, "a session decoding to no UTF-8 is refused on upload");

    for session in ["lift-1/x", ""] {
        let request =
            UploadTargetsRequest { session: session.to_string(), hashes: vec![hash.clone()] };
        let response = fixture.call(post_json("/v1/objects/upload-targets", &request));
        assert_eq!(status(&response), 422, "the upload-targets session {:?} is refused", session);
    }

    let commit =
        CommitLiftRequest { control_plane: vec![hash.clone()], blobs: vec![], more: false };
    assert_eq!(status(&fixture.call(post_json("/v1/lift/lift-1%2Fx/commit", &commit))), 422);
    assert_eq!(status(&fixture.call(post_json("/v1/lift/%FF/commit", &commit))), 422);
}

/// FORK-77: a ref update naming a pallet outside the portable grammar is a 422 naming it, and
/// no ref moves — `Main` never becomes a second spelling of `main`.
#[test]
fn a_ref_update_to_a_mixed_case_pallet_is_a_422() {
    let fixture = Fixture::direct();

    let request = RefUpdateRequest { old_head: None, new_head: "b".repeat(64), tombstone: None };
    let response = fixture.call(post_json("/v1/pallets/Main", &request));
    assert_eq!(status(&response), 422);
    let error: serde_json::Value = body_json(&response);
    let message =
        error.get("error").and_then(|value| value.as_str()).unwrap_or_default().to_string();
    assert!(message.contains("\"Main\" is not a valid pallet name"), "{}", message);

    let info: WarehouseInfo = body_json(&fixture.call(get("/v1/warehouse")));
    assert!(info.pallets.is_empty(), "no ref moved: {:?}", info.pallets);
}

/// A wrong-hash upload is refused with a 422 — nothing unverified enters the store.
#[test]
fn a_tampered_upload_is_a_422() {
    let fixture = Fixture::direct();

    let response = fixture
        .call(put_bytes(&format!("/v1/objects/{}", "a".repeat(64)), b"not that content".to_vec()));
    assert_eq!(status(&response), 422);
}

/// Signatures: created (201), idempotent (200), and a conflicting sidecar is a 409.
#[test]
fn signature_endpoints_map_created_idempotent_and_conflict() {
    let area = Area::new("signatures");
    prepare(&area, "wh");
    area.forklift("wh", &["office", "enroll"]);
    area.write_file("wh/app.txt", "v1\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "signed"]);

    let harvest = harvest(&area.path("wh"));
    let (parcel, sidecar) = harvest.signatures.iter().next().expect("a signed parcel");

    let fixture = Fixture::direct();

    let path = format!("/v1/signatures/{}", parcel);
    assert_eq!(status(&fixture.call(put_bytes(&path, sidecar.clone()))), 201);
    assert_eq!(status(&fixture.call(put_bytes(&path, sidecar.clone()))), 200);

    // A GET returns the sidecar bytes.
    let response = fixture.call(get(&path));
    assert_eq!(status(&response), 200);
    assert_eq!(response.body(), sidecar);

    // A GET for an unsigned parcel is a 404.
    assert_eq!(status(&fixture.call(get(&format!("/v1/signatures/{}", "b".repeat(64))))), 404);

    // A conflicting sidecar for the same parcel is a 409.
    if let Some((_, other)) = harvest.signatures.iter().find(|(hash, _)| *hash != parcel) {
        assert_eq!(status(&fixture.call(put_bytes(&path, other.clone()))), 409);
    }
}

// -------------------------------------------------------------------------------------------
// The presigned byte plane: object reads/writes answer 307 (same method replayed at the
// target); the batch bundle answers 303 instead, since its POST must switch to a GET.
// -------------------------------------------------------------------------------------------

/// A staging store redirects object reads to the canonical key, refuses a session-less upload,
/// and redirects a session upload to the staging key — never the hash key.
#[test]
fn the_staging_byte_plane_answers_307_and_refuses_a_session_less_put() {
    let fixture = Fixture::staging();

    // Seed one object as if already promoted into S3.
    let bytes = object_utils::blob_bytes(b"an object");
    let hash = object_utils::hash_object_bytes(&bytes);
    fixture.objects.put_verified(&hash, &bytes).expect("seed");

    // A read redirects to the canonical key.
    let response = fixture.call(get(&format!("/v1/objects/{}", hash)));
    assert_eq!(status(&response), 307);
    assert_eq!(location(&response), format!("https://s3.example/bucket/objects/{}", hash));

    // A session upload redirects to the staging key, never `/objects/`.
    let response = fixture
        .call(put_bytes(&format!("/v1/objects/{}?session=lift-1", hash), b"ignored".to_vec()));
    assert_eq!(status(&response), 307);
    let target = location(&response);
    assert_eq!(target, format!("https://s3.example/bucket/staging/lift-1/{}", hash));
    assert!(!target.contains("/objects/"), "an upload must never target the hash key");

    // A session-less upload has nowhere to stage: 422.
    let response = fixture.call(put_bytes(&format!("/v1/objects/{}", hash), b"ignored".to_vec()));
    assert_eq!(status(&response), 422);

    // An absent object is a 404 (the redirect never points at a missing key).
    assert_eq!(status(&fixture.call(get(&format!("/v1/objects/{}", "c".repeat(64))))), 404);
}

/// Review fix: `?session=` with an empty value must not be treated as a real session — that
/// would presign a `staging//{hash}` key `commit_lift` could never promote, stranding the
/// object. It is routed exactly like a request with no `session` parameter: `422
/// SessionRequired`, never a `307` to a doubled-slash staging key.
#[test]
fn an_empty_session_query_value_is_treated_as_absent() {
    let fixture = Fixture::staging();

    let hash = object_utils::hash_object_bytes(b"an object");

    let response =
        fixture.call(put_bytes(&format!("/v1/objects/{}?session=", hash), b"ignored".to_vec()));
    assert_eq!(status(&response), 422, "an empty session is treated as absent, not a real one");

    // Confirm it is genuinely the "no session" path, not some other 422: the identical request
    // with a real session redirects, and one with no `?session` at all fails the same way.
    let with_real_session = fixture
        .call(put_bytes(&format!("/v1/objects/{}?session=lift-1", hash), b"ignored".to_vec()));
    assert_eq!(status(&with_real_session), 307);

    let with_no_session =
        fixture.call(put_bytes(&format!("/v1/objects/{}", hash), b"ignored".to_vec()));
    assert_eq!(status(&with_no_session), status(&response), "empty and absent answer identically");
}

/// The body-less upload negotiation sorts hashes into present/targets/direct.
#[test]
fn upload_targets_negotiates_over_http() {
    let fixture = Fixture::staging();

    let present = object_utils::blob_bytes(b"already here");
    let present_hash = object_utils::hash_object_bytes(&present);
    fixture.objects.put_verified(&present_hash, &present).expect("seed");
    let wanted_hash = object_utils::hash_object_bytes(b"not here yet");

    let request = UploadTargetsRequest {
        session: "lift-1".to_string(),
        hashes: vec![present_hash.clone(), wanted_hash.clone()],
    };
    let response = fixture.call(post_json("/v1/objects/upload-targets", &request));
    assert_eq!(status(&response), 200);

    let answer: UploadTargetsResponse = body_json(&response);
    assert_eq!(answer.present, vec![present_hash]);
    assert!(answer.direct.is_empty());
    assert_eq!(
        answer.targets.get(&wanted_hash).map(String::as_str),
        Some(format!("https://s3.example/bucket/staging/lift-1/{}", wanted_hash).as_str())
    );
}

/// Review fix: `upload-targets` has its own, smaller batch cap than the protocol's shared
/// `MAX_BATCH_HASHES` (10 000) — each response entry carries a presigned URL, not a bare hash,
/// so a `MAX_BATCH_HASHES`-sized request would answer with several megabytes of JSON, at or
/// over a Lambda synchronous response's limit. A request over the router's cap is refused
/// before `Head::upload_targets` ever runs, and the error names the cap.
#[test]
fn upload_targets_over_the_router_cap_is_a_422_naming_the_cap() {
    let fixture = Fixture::staging();

    // One over the documented cap (1000; see `entrypoint::MAX_UPLOAD_TARGETS_BATCH`).
    let hashes: Vec<String> = (0..1001).map(|i| format!("{:064x}", i)).collect();
    let request = UploadTargetsRequest { session: "lift-1".to_string(), hashes };

    let response = fixture.call(post_json("/v1/objects/upload-targets", &request));
    assert_eq!(status(&response), 422);

    let error: serde_json::Value = body_json(&response);
    let message = error["error"].as_str().expect("a JSON error body");
    assert!(message.contains("1000"), "the error should name the cap: {}", message);

    // Exactly at the cap still succeeds.
    let hashes: Vec<String> = (0..1000).map(|i| format!("{:064x}", i)).collect();
    let request = UploadTargetsRequest { session: "lift-1".to_string(), hashes };
    let response = fixture.call(post_json("/v1/objects/upload-targets", &request));
    assert_eq!(status(&response), 200, "exactly at the cap is still accepted");
}

/// `missing` takes 1,000 hashes, fewer than the 10,000 of `objects/batch`.
#[test]
fn missing_over_its_cap_is_a_422_naming_the_cap() {
    let fixture = Fixture::staging();
    for (count, expected) in [(1000, 200), (1001, 422)] {
        let hashes: Vec<String> = (0..count).map(|i| format!("{:064x}", i)).collect();
        let request = MissingObjectsRequest { hashes };
        let response = fixture.call(post_json("/v1/objects/missing", &request));
        assert_eq!(status(&response), expected, "{} hashes", count);
        if expected == 422 {
            let error: serde_json::Value = body_json(&response);
            assert!(error["error"].as_str().unwrap().contains("At most 1000 hashes"), "{}", error);
        }
    }
}

/// The full staged-commit path over HTTP: a corrupt object refuses the commit (422), a clean
/// one promotes (200) and only then becomes fetchable. Also proves both spelling of the commit
/// route (`/v1/lift/...` and `/lift/...`) reach the handler.
#[test]
fn commit_lift_verifies_and_promotes_over_http() {
    let fixture = Fixture::staging();

    let good = object_utils::blob_bytes(b"a good control-plane object");
    let good_hash = object_utils::hash_object_bytes(&good);
    let corrupt_hash = object_utils::hash_object_bytes(b"the declared content");

    fixture.objects.stage("lift-1", &good_hash, good);
    fixture.objects.stage("lift-1", &corrupt_hash, b"tampered".to_vec());

    // Neither is fetchable while merely staged.
    for hash in [&good_hash, &corrupt_hash] {
        assert_eq!(status(&fixture.call(get(&format!("/v1/objects/{}", hash)))), 404);
    }

    // A commit naming the corrupt object is refused.
    let commit = CommitLiftRequest {
        control_plane: vec![good_hash.clone(), corrupt_hash.clone()],
        blobs: vec![],
        more: false,
    };
    assert_eq!(status(&fixture.call(post_json("/v1/lift/lift-1/commit", &commit))), 422);

    // A commit over only the good object promotes it — via the un-versioned spelling.
    let commit =
        CommitLiftRequest { control_plane: vec![good_hash.clone()], blobs: vec![], more: false };
    assert_eq!(status(&fixture.call(post_json("/lift/lift-1/commit", &commit))), 200);

    // Now — and only now — it is fetchable (as a redirect to the canonical key).
    let response = fixture.call(get(&format!("/v1/objects/{}", good_hash)));
    assert_eq!(status(&response), 307);
    assert_eq!(location(&response), format!("https://s3.example/bucket/objects/{}", good_hash));
}

/// A blob still staged gets the retryable not-ready answer over HTTP: a `503` carrying the commit
/// header the client keys on and a `Retry-After`. A blob in neither place gets a plain `422`
/// with neither header, since retrying it can never succeed.
#[test]
fn a_not_ready_commit_is_a_503_with_the_commit_header_and_retry_after() {
    let fixture = Fixture::staging();
    let staged = object_utils::hash_object_bytes(b"a blob the verifier has not reached");
    fixture.objects.stage("lift-1", &staged, b"a blob the verifier has not reached".to_vec());

    let commit = CommitLiftRequest { control_plane: vec![], blobs: vec![staged], more: false };
    let response = fixture.call(post_json("/v1/lift/lift-1/commit", &commit));
    assert_eq!(status(&response), 503);
    assert_eq!(
        response.headers().get(LIFT_COMMIT_HEADER).and_then(|v| v.to_str().ok()),
        Some(LIFT_COMMIT_NOT_READY)
    );
    assert_eq!(response.headers().get("retry-after").and_then(|v| v.to_str().ok()), Some("1"));

    let gone = object_utils::hash_object_bytes(b"never uploaded");
    let commit = CommitLiftRequest { control_plane: vec![], blobs: vec![gone], more: false };
    let response = fixture.call(post_json("/v1/lift/lift-1/commit", &commit));
    assert_eq!(status(&response), 422);
    assert!(response.headers().get(LIFT_COMMIT_HEADER).is_none());
    assert!(response.headers().get("retry-after").is_none());
    let error: serde_json::Value = body_json(&response);
    assert_eq!(error["code"].as_str(), Some("staged_upload_discarded"), "{}", error);
}

/// Review fix: `commit_lift` had no batch cap at all (every other list-taking route enforces the
/// protocol's shared `MAX_BATCH_HASHES` inside `Head`). A request whose `control_plane` and
/// `blobs` lists together exceed the cap is refused with a 422 before `Head::commit_lift` runs.
#[test]
fn commit_lift_over_the_shared_cap_is_a_422() {
    let fixture = Fixture::staging();

    // The combined length is one over `MAX_BATCH_HASHES`; the two lists individually stay
    // under it, proving the cap applies to their sum, not either list alone.
    let control_plane: Vec<String> =
        (0..MAX_BATCH_HASHES / 2).map(|i| format!("{:064x}", i)).collect();
    let blobs: Vec<String> =
        (0..(MAX_BATCH_HASHES / 2 + 1)).map(|i| format!("{:064x}", i + MAX_BATCH_HASHES)).collect();
    assert!(control_plane.len() + blobs.len() > MAX_BATCH_HASHES);

    let commit = CommitLiftRequest { control_plane, blobs, more: false };
    let response = fixture.call(post_json("/v1/lift/lift-1/commit", &commit));
    assert_eq!(status(&response), 422);

    let error: serde_json::Value = body_json(&response);
    let message = error["error"].as_str().expect("a JSON error body");
    assert!(message.contains(&MAX_BATCH_HASHES.to_string()), "{}", message);
}

/// A `batch` over a store that offloads answers 303 (not 307 — this request is a POST, and the
/// presigned response URL only ever accepts GET, so the client must switch methods rather than
/// replay the POST there) to a presigned response URL, outside the object namespace; a direct
/// store streams the bundle inline as `application/octet-stream`.
#[test]
fn batch_offloads_or_streams_by_store() {
    let area = Area::new("batch");
    prepare(&area, "wh");
    area.write_file("wh/a.txt", "alpha\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "one"]);

    let harvest = harvest(&area.path("wh"));
    let hashes: Vec<String> = harvest.objects.keys().cloned().collect();

    // Direct store: the bundle streams inline.
    let direct = Fixture::direct();
    for (hash, bytes) in &harvest.objects {
        direct.objects.put_verified(hash, bytes).expect("seed");
    }
    let response = direct
        .call(post_json("/v1/objects/batch", &MissingObjectsRequest { hashes: hashes.clone() }));
    assert_eq!(status(&response), 200);
    assert_eq!(
        response.headers().get(http::header::CONTENT_TYPE).unwrap(),
        "application/octet-stream"
    );
    assert_eq!(response.headers().get(http::header::CONTENT_ENCODING).unwrap(), "identity");
    assert!(!response.body().is_empty());

    // Staging store: the bundle offloads to a presigned response URL.
    let staging = Fixture::staging();
    for (hash, bytes) in &harvest.objects {
        staging.objects.put_verified(hash, bytes).expect("seed");
    }
    let response = staging.call(post_json("/v1/objects/batch", &MissingObjectsRequest { hashes }));
    assert_eq!(
        status(&response),
        303,
        "a POST redirecting to a GET-only target answers 303, not 307"
    );
    let url = location(&response);
    assert!(url.starts_with("https://s3.example/bucket/responses/"), "{}", url);
    assert!(!url.contains("/objects/"), "a response body is never an object");
}

/// A batch the head cut short says why in a `Forklift-Batch` header on the answer to the `POST`
/// itself — the `200` with the bundle and the `303` to it alike, since a redirected client reads
/// it before following: `budget` for a cut at the byte budget, `deadline` for one near the
/// invocation deadline. A whole answer carries no such header.
/// Revert: drop the header insert from the `Batch` route → every cut answer lacks it; swap the two
/// values → each cut names the other.
#[test]
fn a_cut_batch_is_marked_with_why_on_both_answers() {
    // More than the first round of reads takes, so the late answer has some left to skip.
    let objects: Vec<(String, Vec<u8>)> = (0..20)
        .map(|i| {
            let bytes = object_utils::blob_bytes(format!("truncated-batch-{i}").as_bytes());
            (object_utils::hash_object_bytes(&bytes), bytes)
        })
        .collect();
    let hashes: Vec<String> = objects.iter().map(|(hash, _)| hash.clone()).collect();

    for fixture in [Fixture::direct(), Fixture::staging()] {
        for (hash, bytes) in &objects {
            fixture.objects.put_verified(hash, bytes).expect("seed");
        }

        let call = |byte_budget: u64, deadline: Option<std::time::SystemTime>| {
            let (objects, refs) = (fixture.objects.clone(), fixture.refs.clone());
            handle(
                &fixture.routing,
                &fixture.auth,
                move |_warehouse| {
                    let head = Head::new(SharedObjects(objects), SharedRefs(refs))
                        .with_batch_limits(byte_budget, std::time::Duration::from_secs(60));
                    Ok(match deadline {
                        Some(deadline) => head.with_deadline(deadline),
                        None => head,
                    })
                },
                post_json("/v1/objects/batch", &MissingObjectsRequest { hashes: hashes.clone() }),
            )
        };

        let mark = |response: &Response<Vec<u8>>| -> Option<String> {
            response.headers().get(BATCH_HEADER).map(|v| v.to_str().unwrap().to_string())
        };

        let cut = call(1, None);
        assert!(matches!(status(&cut), 200 | 303), "{}", status(&cut));
        assert_eq!(mark(&cut).as_deref(), Some(BATCH_CUT_BUDGET));

        let late = call(u64::MAX, Some(std::time::SystemTime::now()));
        assert_eq!(status(&late), status(&cut));
        assert_eq!(mark(&late).as_deref(), Some(BATCH_CUT_DEADLINE));

        let whole = call(u64::MAX, None);
        assert_eq!(status(&whole), status(&cut), "the same store answers the same way");
        assert!(whole.headers().get(BATCH_HEADER).is_none(), "a whole answer is unmarked");
    }
}

// -------------------------------------------------------------------------------------------
// The trusted lift, driven through the HTTP edge (the audit still runs).
// -------------------------------------------------------------------------------------------

#[test]
fn a_trusted_lift_runs_the_audit_through_http() {
    let area = Area::new("trusted");
    prepare(&area, "wh");
    area.forklift("wh", &["office", "enroll"]);
    area.write_file("wh/app.txt", "v1\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "signed one"]);

    let harvest = harvest(&area.path("wh"));
    let anchor = harvest.trust.clone().expect("trust established");
    let office_head = harvest.head_of(&format!("@{}", OFFICE_PALLET_NAME)).expect("office head");
    let main_head = harvest.head_of("main").expect("main head");

    let fixture = Fixture::direct();

    // Seed the objects and signatures directly (bulk); the interesting paths are trust + the
    // audited ref updates, driven through `handle`.
    for (hash, bytes) in &harvest.objects {
        fixture.objects.put_verified(hash, bytes).expect("seed object");
    }
    for (hash, sidecar) in &harvest.signatures {
        fixture.objects.put_signature(hash, sidecar).expect("seed signature");
    }

    // Trust: established (201), then idempotent (200).
    assert_eq!(status(&fixture.call(put_json("/v1/trust", &anchor))), 201);
    assert_eq!(status(&fixture.call(put_json("/v1/trust", &anchor))), 200);

    // A user lift before the office is refused: the audit has no keys (422).
    let premature =
        RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };
    assert_eq!(status(&fixture.call(post_json("/v1/pallets/main", &premature))), 422);

    // The office lifts to its meta path, then the working pallet audits clean.
    let office =
        RefUpdateRequest { old_head: None, new_head: office_head.clone(), tombstone: None };
    assert_eq!(
        status(&fixture.call(post_json(&format!("/v1/pallets/@{}", OFFICE_PALLET_NAME), &office))),
        200
    );
    let main = RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };
    assert_eq!(status(&fixture.call(post_json("/v1/pallets/main", &main))), 200);

    let info: WarehouseInfo = body_json(&fixture.call(get("/v1/warehouse")));
    assert_eq!(info.pallets.get("main"), Some(&main_head));
    assert_eq!(info.pallets.get(&format!("@{}", OFFICE_PALLET_NAME)), Some(&office_head));
    assert!(info.trust.is_some());
}

/// **Pins the shared bearer's authority** (`docs/DEPLOYMENT.md`'s "What the bearer tokens do —
/// and do not — control"): the shared bearer (`FORKLIFT_TOKEN_SHA256`) resolves to
/// `Principal::Static`, the deployment's own administrator credential, which every office
/// authority rule admits — exactly as `forklift-server`'s static token. Every request in this
/// test carries nothing but that bearer, and it is sufficient to move the office pallet itself,
/// the most privileged pallet a warehouse has, as it is sufficient to move an ordinary one. The
/// content-level audit (closure presence, fast-forward, the signed office chain) still runs and
/// still passes, because the pushed history really is validly signed; what this test isolates
/// is that the authority rules add nothing on top of it for this credential. Per-operator tokens
/// are where roles and grants bite (see the `an_operator_*` tests below); a deployment that wants
/// every caller judged by the office hands out operator tokens and keeps the shared bearer for
/// its administrator, or configures none.
///
/// This is deliberate, not a gap waiting to be closed: do not invert it. A head that refused its
/// own administrator credential would leave a re-genesis — which no operator may sanction —
/// with no one able to make it.
///
/// The two pushes run against **two independent fixtures**, not one shared warehouse. On a
/// trusted warehouse, the non-office `ref_update` arm refuses with a 422 ("the office pallet is
/// missing") whenever the ref store has no office head yet, so a single shared fixture would
/// make the `main` assertion causally dependent on the `@office` HTTP push above it having
/// already landed: a regression refusing the office push with `403` would flip the `main`
/// assertion to `422` for an unrelated reason. To keep the two assertions independent,
/// `main_fixture`'s office head is seeded directly through `RefStore::compare_and_set_head`,
/// never through the office HTTP endpoint, so it exists regardless of what that endpoint does.
#[test]
fn a_shared_bearer_holder_may_move_any_pallet_including_the_office() {
    let area = Area::new("shared-bearer-full-access");
    prepare(&area, "wh");
    area.forklift("wh", &["office", "enroll"]);
    area.write_file("wh/app.txt", "v1\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "signed"]);

    let harvest = harvest(&area.path("wh"));
    let anchor = harvest.trust.clone().expect("trust established");
    let office_head = harvest.head_of(&format!("@{}", OFFICE_PALLET_NAME)).expect("office head");
    let main_head = harvest.head_of("main").expect("main head");

    // Every request below carries only `Authorization: Bearer shared-secret` — the same header
    // any other holder of this one deployment-wide secret would send. Nothing else identifies
    // the caller.
    let bearer = |method: &str, uri: &str, body: Vec<u8>| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(http::header::AUTHORIZATION, "Bearer shared-secret")
            .body(body)
            .unwrap()
    };

    // A fresh fixture per assertion, each seeded with the same objects and signatures (bulk, as
    // `a_trusted_lift_runs_the_audit_through_http` does above); the interesting path here is the
    // bearer-only auth, not upload.
    let seeded_fixture = || {
        let fixture = Fixture {
            objects: Arc::new(MemoryObjectStore::new()),
            refs: Arc::new(MemoryRefStore::new()),
            routing: Routing::Single("wh".to_string()),
            auth: credentials(Some("shared-secret"), &[]),
        };
        for (hash, bytes) in &harvest.objects {
            fixture.objects.put_verified(hash, bytes).expect("seed object");
        }
        for (hash, sidecar) in &harvest.signatures {
            fixture.objects.put_signature(hash, sidecar).expect("seed signature");
        }
        fixture
    };

    // --- Assertion 1: the office pallet itself moves on the shared bearer alone, through the
    // real HTTP office-pallet endpoint, from an unborn office ref.
    let office_fixture = seeded_fixture();
    assert_eq!(
        status(&office_fixture.call(bearer(
            "PUT",
            "/v1/trust",
            serde_json::to_vec(&anchor).unwrap()
        ))),
        201,
        "trust established on the shared bearer alone"
    );

    let office =
        RefUpdateRequest { old_head: None, new_head: office_head.clone(), tombstone: None };
    assert_eq!(
        status(&office_fixture.call(bearer(
            "POST",
            &format!("/v1/pallets/@{}", OFFICE_PALLET_NAME),
            serde_json::to_vec(&office).unwrap()
        ))),
        200,
        "the office pallet moved on the shared bearer alone: the administrator credential"
    );

    // --- Assertion 2: an ordinary pallet moves on the identical bearer too. The office head is
    // seeded directly into this fixture's ref store, bypassing the HTTP endpoint assertion 1
    // exercises, so this assertion is independent of assertion 1's outcome.
    let main_fixture = seeded_fixture();
    assert_eq!(
        status(&main_fixture.call(bearer(
            "PUT",
            "/v1/trust",
            serde_json::to_vec(&anchor).unwrap()
        ))),
        201
    );
    // Anchor first: no head plants an anchor over an office that has none.
    let (_, stored_anchor) = main_fixture.refs.get_trust().expect("read trust").expect("anchor");
    assert_eq!(
        main_fixture
            .refs
            .compare_and_set_head(
                PalletNamespace::Meta,
                OFFICE_PALLET_NAME,
                ExpectedHead::Unborn,
                &office_head,
                OfficePrecondition::NotConsumed,
                RedactionsPrecondition::NotConsumed,
                Some(stored_anchor.as_str()),
                None,
                forklift_aws_lambda::store::RefStore::get_item(
                    &*main_fixture.refs,
                    forklift_aws_lambda::store::ItemKey::TrustSeal
                )
                .expect("read the trust seal")
                .as_deref(),
                &forklift_aws_lambda::format::gate(&*main_fixture.refs).expect("format gate"),
                &request_token(),
            )
            .expect("seed the office ref directly"),
        CasOutcome::Committed,
        "seeding the office ref outside the HTTP path must not itself be refused"
    );

    let main = RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };
    assert_eq!(
        status(&main_fixture.call(bearer(
            "POST",
            "/v1/pallets/main",
            serde_json::to_vec(&main).unwrap()
        ))),
        200,
        "an ordinary pallet moved on the identical bearer, independently of the office push above"
    );
}

// -------------------------------------------------------------------------------------------
// Per-operator tokens: each request judged by the office against the operator its token names.
// -------------------------------------------------------------------------------------------

/// `request` carrying `Authorization: Bearer <token>`.
fn bearing(token: &str, mut request: Request<Vec<u8>>) -> Request<Vec<u8>> {
    request.headers_mut().insert(
        http::header::AUTHORIZATION,
        format!("Bearer {}", token).parse().expect("a header value"),
    );
    request
}

/// Enroll `identifier` in `dir`'s office with `role_args` (`office role`'s arguments after the
/// identifier), from a key generated under that identifier, then switch back to the admin.
fn enroll(area: &Area, dir: &str, identifier: &str, role_args: &[&str]) {
    area.forklift(dir, &["config", "set", "operator.identifier", identifier]);
    let keygen = area.forklift_stdout(dir, &["profile", "keygen"]);
    area.forklift(dir, &["config", "set", "operator.identifier", "tester@forklift"]);

    let admit: Vec<&str> = keygen
        .lines()
        .find(|line| line.trim_start().starts_with("office admit "))
        .expect("keygen prints the admit line")
        .split_whitespace()
        .collect();
    area.forklift(dir, &admit);

    let mut role = vec!["office", "role", identifier];
    role.extend(role_args);
    area.forklift(dir, &role);
}

/// The tokens the operator tests configure: the shared bearer and one token per operator, of
/// whom `nobody@forklift` is never enrolled.
fn operator_credentials() -> AuthConfig {
    credentials(
        Some("admin-secret"),
        &[
            ("wes-token", "wes@forklift"),
            ("rea-token", "rea@forklift"),
            ("nobody-token", "nobody@forklift"),
        ],
    )
}

/// A trusted warehouse whose office enrolls `tester@forklift` (admin), `wes@forklift` (a writer
/// granted `main` only) and `rea@forklift` (a reader), with one signed parcel on `main`. Returns
/// the harvest, the office head and main's head.
fn rostered_warehouse(area: &Area) -> (Harvest, String, String) {
    prepare(area, "wh");
    area.forklift("wh", &["office", "enroll"]);
    enroll(area, "wh", "wes@forklift", &["writer", "--pallet", "main"]);
    enroll(area, "wh", "rea@forklift", &["reader"]);
    area.write_file("wh/app.txt", "v1\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "signed"]);

    let harvest = harvest(&area.path("wh"));
    let office_head = harvest.head_of(&format!("@{}", OFFICE_PALLET_NAME)).expect("office head");
    let main_head = harvest.head_of("main").expect("main head");
    (harvest, office_head, main_head)
}

/// A fixture behind [`operator_credentials`], seeded with every harvested object and signature.
fn seeded(harvest: &Harvest) -> Fixture {
    let fixture = Fixture { auth: operator_credentials(), ..Fixture::direct() };
    for (hash, bytes) in &harvest.objects {
        fixture.objects.put_verified(hash, bytes).expect("seed object");
    }
    for (hash, sidecar) in &harvest.signatures {
        fixture.objects.put_signature(hash, sidecar).expect("seed signature");
    }
    fixture
}

/// Every route by which bytes or refs reach storage, as `token`, against a trusted warehouse
/// with its office lifted. Each answer is collected, not asserted, so a test reads as a table.
fn write_routes(
    fixture: &Fixture,
    token: &str,
    office_head: &str,
    main_head: &str,
) -> Vec<(&'static str, u16)> {
    let fresh = object_utils::blob_bytes(b"bytes this operator wants stored");
    let fresh_hash = object_utils::hash_object_bytes(&fresh);
    let signed = fixture.objects.get_signature(main_head).expect("read").expect("main is signed");
    let call = |request| status(&fixture.call(bearing(token, request)));

    vec![
        (
            "upload-targets",
            call(post_json(
                "/v1/objects/upload-targets",
                &UploadTargetsRequest {
                    session: "lift-1".to_string(),
                    hashes: vec![fresh_hash.clone()],
                },
            )),
        ),
        ("object put", call(put_bytes(&format!("/v1/objects/{}", fresh_hash), fresh))),
        ("signature put", call(put_bytes(&format!("/v1/signatures/{}", main_head), signed))),
        (
            "commit",
            call(post_json(
                "/v1/lift/lift-1/commit",
                &CommitLiftRequest { control_plane: vec![], blobs: vec![], more: false },
            )),
        ),
        (
            "move main",
            call(post_json(
                "/v1/pallets/main",
                &RefUpdateRequest {
                    old_head: None,
                    new_head: main_head.to_string(),
                    tombstone: None,
                },
            )),
        ),
        (
            "move side",
            call(post_json(
                "/v1/pallets/side",
                &RefUpdateRequest {
                    old_head: None,
                    new_head: main_head.to_string(),
                    tombstone: None,
                },
            )),
        ),
        // Moving the office to a head that is not even an object: any caller the gate lets
        // through is refused 422 for the spelling, so a 403 here is the gate's alone.
        (
            "move the office",
            call(post_json(
                &format!("/v1/pallets/@{}", OFFICE_PALLET_NAME),
                &RefUpdateRequest {
                    old_head: Some(office_head.to_string()),
                    new_head: "not-a-hash".to_string(),
                    tombstone: None,
                },
            )),
        ),
    ]
}

/// A trusted warehouse with an office, lifted by the administrator over the shared bearer.
fn lifted_office(harvest: &Harvest, office_head: &str) -> Fixture {
    let fixture = seeded(harvest);
    let anchor = harvest.trust.clone().expect("trust established");

    assert_eq!(status(&fixture.call(bearing("admin-secret", put_json("/v1/trust", &anchor)))), 201);
    let office =
        RefUpdateRequest { old_head: None, new_head: office_head.to_string(), tombstone: None };
    assert_eq!(
        status(&fixture.call(bearing(
            "admin-secret",
            post_json(&format!("/v1/pallets/@{}", OFFICE_PALLET_NAME), &office)
        ))),
        200
    );
    fixture
}

/// A reader may write nothing: every upload route and every ref update is a `403`, the office
/// included. An operator the office does not enroll is refused the same way.
#[test]
fn an_operator_reader_or_stranger_is_refused_on_every_write_route() {
    let area = Area::new("operator-reader");
    let (harvest, office_head, main_head) = rostered_warehouse(&area);

    for token in ["rea-token", "nobody-token"] {
        let fixture = lifted_office(&harvest, &office_head);

        for (route, answer) in write_routes(&fixture, token, &office_head, &main_head) {
            assert_eq!(answer, 403, "{} by {}", route, token);
        }

        let info: WarehouseInfo =
            body_json(&fixture.call(bearing("admin-secret", get("/v1/warehouse"))));
        assert_eq!(info.pallets.get("main"), None, "nothing moved for {}", token);
    }
}

/// A writer granted `main` uploads, moves `main`, and may move a meta pallet, but is refused a
/// pallet outside the grant. The office move is still refused, by the office's own content check
/// (a `422` for the bad head), not by the gate.
#[test]
fn an_operator_writer_moves_only_the_pallets_it_is_granted() {
    let area = Area::new("operator-writer");
    let (harvest, office_head, main_head) = rostered_warehouse(&area);
    let fixture = lifted_office(&harvest, &office_head);

    let answers: HashMap<&str, u16> =
        write_routes(&fixture, "wes-token", &office_head, &main_head).into_iter().collect();

    assert_eq!(answers["upload-targets"], 200);
    assert_eq!(answers["object put"], 201);
    assert_eq!(answers["signature put"], 200, "the identical sidecar, idempotently");
    assert_eq!(answers["commit"], 200);
    assert_eq!(answers["move main"], 200, "main is granted");
    assert_eq!(answers["move side"], 403, "side is not");
    assert_eq!(answers["move the office"], 422, "a writer passes the meta-pallet gate");

    let info: WarehouseInfo =
        body_json(&fixture.call(bearing("admin-secret", get("/v1/warehouse"))));
    assert_eq!(info.pallets.get("main"), Some(&main_head));
    assert_eq!(info.pallets.get("side"), None);
}

/// No operator may sanction a re-genesis: its authority would come from the very chain being
/// replaced. The administrator's shared bearer may, which is also what shows the anchor offered
/// is a well-formed re-genesis the operator was refused for being an operator.
#[test]
fn an_operator_re_genesis_is_refused_and_the_shared_bearers_is_not() {
    let area = Area::new("operator-re-genesis");
    let (harvest, office_head, _) = rostered_warehouse(&area);
    let fixture = lifted_office(&harvest, &office_head);

    let prior = harvest.trust.clone().expect("trust established");
    let replacement = TrustAnchorDto {
        genesis: "b".repeat(64),
        enabled_at: prior.enabled_at + 1,
        boundary: vec![],
        prior_genesis: Some(prior.genesis.clone()),
        adopts: Some(office_head.clone()),
    };

    for token in ["wes-token", "rea-token", "nobody-token"] {
        let response = fixture.call(bearing(token, put_json("/v1/trust", &replacement)));
        assert_eq!(status(&response), 403, "a re-genesis by {}", token);
    }

    assert_eq!(
        status(&fixture.call(bearing("admin-secret", put_json("/v1/trust", &replacement)))),
        201
    );
}

/// With no trust there is no office to consult, so the token is the whole gate: any configured
/// operator token writes, enrolled anywhere or not.
#[test]
fn an_untrusted_warehouse_admits_any_operator() {
    let area = Area::new("operator-untrusted");
    prepare(&area, "wh");
    area.write_file("wh/app.txt", "v1\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "unsigned"]);

    let harvest = harvest(&area.path("wh"));
    let main_head = harvest.head_of("main").expect("main head");
    let fixture = seeded(&harvest);

    let fresh = object_utils::blob_bytes(b"bytes from a stranger");
    let fresh_hash = object_utils::hash_object_bytes(&fresh);
    assert_eq!(
        status(&fixture.call(bearing(
            "nobody-token",
            put_bytes(&format!("/v1/objects/{}", fresh_hash), fresh)
        ))),
        201
    );

    let main = RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };
    assert_eq!(
        status(&fixture.call(bearing("nobody-token", post_json("/v1/pallets/main", &main)))),
        200
    );
}

/// Multi-warehouse routing answers every id, so an id nobody has set up is not open to an
/// operator token: it may neither write there nor claim the id by establishing its trust. Once
/// the administrator has established trust, the office rules decide as anywhere else.
#[test]
fn in_multi_warehouse_routing_an_operator_writes_only_where_the_administrator_set_up() {
    let area = Area::new("operator-multi");
    let (harvest, _, main_head) = rostered_warehouse(&area);
    let anchor = harvest.trust.clone().expect("trust established");
    let fixture = Fixture { routing: Routing::Multi, ..seeded(&harvest) };

    let fresh = object_utils::blob_bytes(b"bytes for a warehouse nobody set up");
    let fresh_hash = object_utils::hash_object_bytes(&fresh);
    let object = || put_bytes(&format!("/warehouses/new/v1/objects/{}", fresh_hash), fresh.clone());
    let main = RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };

    for token in ["wes-token", "nobody-token"] {
        assert_eq!(
            status(&fixture.call(bearing(token, put_json("/warehouses/new/v1/trust", &anchor)))),
            403,
            "{}",
            token
        );
        assert_eq!(status(&fixture.call(bearing(token, object()))), 403, "{}", token);
        assert_eq!(
            status(
                &fixture.call(bearing(token, post_json("/warehouses/new/v1/pallets/main", &main)))
            ),
            403,
            "{}",
            token
        );
        assert_eq!(
            status(&fixture.call(bearing(
                token,
                delete(&format!("/warehouses/new/v1/pallets/main?old_head={}", main_head))
            ))),
            403,
            "{}",
            token
        );
        assert_eq!(
            status(&fixture.call(bearing(token, get("/warehouses/new/v1/warehouse")))),
            200,
            "reads stay open"
        );
    }

    let info: WarehouseInfo =
        body_json(&fixture.call(bearing("admin-secret", get("/warehouses/new/v1/warehouse"))));
    assert!(info.trust.is_none(), "no operator established trust");

    assert_eq!(
        status(
            &fixture.call(bearing("admin-secret", put_json("/warehouses/new/v1/trust", &anchor)))
        ),
        201
    );
    assert_eq!(
        status(&fixture.call(bearing("nobody-token", object()))),
        201,
        "set up, with no roster yet"
    );
}

/// Trust established, office not yet lifted: there is no roster, so the gate admits every
/// operator (the office's own first lift must get through). No other move may land in that
/// window, because a move's commit is not conditioned on the office: a working pallet is refused
/// by the audit for the missing office, and so is a meta pallet, which exists only under one. (A
/// delete's commit is conditioned on the office staying unborn; `protocol.rs` pins that window.)
#[test]
fn before_the_office_is_lifted_an_operator_moves_neither_a_working_nor_a_meta_pallet() {
    let area = Area::new("operator-bootstrap");
    let (harvest, _, main_head) = rostered_warehouse(&area);
    let fixture = seeded(&harvest);
    let anchor = harvest.trust.clone().expect("trust established");
    assert_eq!(status(&fixture.call(bearing("admin-secret", put_json("/v1/trust", &anchor)))), 201);

    for pallet in ["main", "@haul"] {
        let request =
            RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };
        let response = fixture
            .call(bearing("rea-token", post_json(&format!("/v1/pallets/{}", pallet), &request)));

        assert_eq!(status(&response), 422, "{}", pallet);
        let body: serde_json::Value = body_json(&response);
        let message = body["error"].as_str().expect("an error message").to_lowercase();
        assert!(message.contains("office"), "{}: {}", pallet, message);
    }

    let info: WarehouseInfo =
        body_json(&fixture.call(bearing("admin-secret", get("/v1/warehouse"))));
    assert!(info.pallets.is_empty(), "{:?}", info.pallets);
}

/// A bearer that is blank after the scheme is refused like a missing one, by every credential
/// configuration — it is never hashed and looked up.
#[test]
fn a_blank_bearer_is_refused() {
    for blank in ["Bearer ", "Bearer    "] {
        let request = Request::builder()
            .method("GET")
            .uri("/v1/warehouse")
            .header(http::header::AUTHORIZATION, blank)
            .body(Vec::new())
            .unwrap();
        assert_eq!(status(&call_with_auth(&operator_credentials(), request)), 401, "{:?}", blank);
    }
}

// -------------------------------------------------------------------------------------------
// The additive/degrading endpoints and the routing surface.
// -------------------------------------------------------------------------------------------

/// `bundles/latest` is a spec-compliant 404 until a builder ships; `resolve` is an empty map.
#[test]
fn bundle_latest_is_404_and_resolve_is_an_empty_map() {
    let fixture = Fixture::direct();

    assert_eq!(status(&fixture.call(get("/v1/bundles/latest"))), 404);

    let response = fixture.call(post_json(
        "/v1/resolve",
        &serde_json::json!({ "identifiers": ["someone@forklift"] }),
    ));
    assert_eq!(status(&response), 200);
    let resolved: ResolveResponse = body_json(&response);
    assert!(resolved.names.is_empty());

    // The identifier limit holds on this hookless head as on any other; a repeat counts once.
    let many: Vec<String> = (0..=forklift_core::model::remote::MAX_RESOLVE_IDENTIFIERS)
        .map(|i| format!("op-{}", i))
        .collect();
    let refused =
        fixture.call(post_json("/v1/resolve", &serde_json::json!({ "identifiers": many })));
    assert_eq!(status(&refused), 422);
    let refusal = String::from_utf8_lossy(refused.body()).to_string();
    assert!(
        refusal.contains(&format!(
            "names {} distinct identifiers",
            forklift_core::model::remote::MAX_RESOLVE_IDENTIFIERS + 1
        )),
        "the refusal names its count: {}",
        refusal
    );

    let repeated = vec!["op-0"; forklift_core::model::remote::MAX_RESOLVE_IDENTIFIERS * 2];
    let accepted =
        fixture.call(post_json("/v1/resolve", &serde_json::json!({ "identifiers": repeated })));
    assert_eq!(status(&accepted), 200);
}

/// Multi-warehouse routing: the id in the path reaches the head builder, a bad id is a 422, and
/// a missing `/warehouses/{id}` prefix is a 404.
#[test]
fn multi_warehouse_routing_resolves_the_path_id() {
    let fixture = Fixture::multi();

    // A valid id routes and reaches the head builder.
    let (response, resolved) = fixture.call_capturing(get("/warehouses/acme/v1/warehouse"));
    assert_eq!(status(&response), 200);
    assert_eq!(resolved.as_deref(), Some("acme"));

    // A well-formed but never-used warehouse simply hands back an empty handshake (the AWS head
    // does not track existence; that is the hosting registry's job).
    let info: WarehouseInfo = body_json(&response);
    assert!(info.pallets.is_empty());

    // An invalid id is a 422, and the head builder is never reached.
    let (response, resolved) = fixture.call_capturing(get("/warehouses/..%2Fescape/v1/warehouse"));
    assert_eq!(status(&response), 422);
    assert!(resolved.is_none());
    // A dotted-leading id is likewise rejected.
    assert_eq!(status(&fixture.call(get("/warehouses/.hidden/v1/warehouse"))), 422);
    // A mixed-case id would alias its lowercase spelling on a case-folding store: 422, unrouted.
    let (response, resolved) = fixture.call_capturing(get("/warehouses/Acme/v1/warehouse"));
    assert_eq!(status(&response), 422);
    assert!(resolved.is_none());

    // The id is percent-decoded before it is judged: `%61cme` is `acme`, `%FF` is no id.
    let (response, resolved) = fixture.call_capturing(get("/warehouses/%61cme/v1/warehouse"));
    assert_eq!(status(&response), 200);
    assert_eq!(resolved.as_deref(), Some("acme"));
    let (response, resolved) = fixture.call_capturing(get("/warehouses/%FF/v1/warehouse"));
    assert_eq!(status(&response), 422);
    assert!(resolved.is_none());

    // Without the prefix, multi mode has no warehouse to serve: 404.
    assert_eq!(status(&fixture.call(get("/v1/warehouse"))), 404);
}

/// An unknown path or a wrong method on a known resource is a 404.
#[test]
fn unknown_routes_are_404() {
    let fixture = Fixture::direct();

    assert_eq!(status(&fixture.call(get("/v1/nonsense"))), 404);
    assert_eq!(status(&fixture.call(get("/"))), 404);
    // `warehouse` is a GET-only resource; a POST does not match.
    assert_eq!(status(&fixture.call(post_json("/v1/warehouse", &serde_json::json!({})))), 404);
    // The version prefix is mandatory for the versioned endpoints.
    assert_eq!(status(&fixture.call(get("/warehouse"))), 404);
}

/// Review fix: a `500` must not forward `Head`'s internal message verbatim — that message can
/// wrap a raw SDK failure carrying a request id, a bucket or table name, which this hosted,
/// multi-tenant edge must not hand to whoever is asking. Force one via a failing `build_head`
/// (the same path a real client-building failure takes) and assert the body is generic, not the
/// detailed message.
#[test]
fn an_internal_error_is_redacted_at_the_edge_not_forwarded_verbatim() {
    let routing = Routing::Single("wh".to_string());
    let request = get("/v1/warehouse");

    let sensitive = "S3 bucket forklift-prod-customer-42 (request-id 8f1c2b, role AKIAEXAMPLE) \
        denied HeadObject";

    let response = handle(
        &routing,
        &AuthConfig::Open,
        |_warehouse_id: &str| -> Result<Head<SharedObjects, SharedRefs>, String> {
            Err(sensitive.to_string())
        },
        request,
    );

    assert_eq!(status(&response), 500);

    let body: serde_json::Value = body_json(&response);
    let message = body["error"].as_str().expect("a JSON error body");
    assert_ne!(message, sensitive, "the detailed message must not be forwarded verbatim");
    assert!(!message.contains("forklift-prod-customer-42"), "{}", message);
    assert!(!message.contains("AKIAEXAMPLE"), "{}", message);
    assert!(!message.contains("8f1c2b"), "{}", message);
}

// -------------------------------------------------------------------------------------------
// Auth: the fail-closed default, the explicit opt-out, and a configured bearer token — the
// seam every other test in this file bypasses via `Fixture`'s `AuthConfig::Open` default.
// -------------------------------------------------------------------------------------------

/// Credentials of an optional shared bearer and one operator token per `(token, identifier)`,
/// configured as a deployment configures them: by digest.
fn credentials(static_token: Option<&str>, operators: &[(&str, &str)]) -> AuthConfig {
    let digest = |token: &str| TokenDigest::of_token(token).expect("a non-blank token");
    let operators = operators
        .iter()
        .map(|(token, identifier)| (digest(token), identifier.to_string()))
        .collect();

    AuthConfig::Credentials(
        Credentials::new(static_token.map(digest), operators).expect("valid credentials"),
    )
}

/// Route one request through `handle` with an explicit `AuthConfig`, over a fresh empty store.
/// Every case here is decided by `authenticate` before the route even resolves, so which store
/// backs it is irrelevant.
fn call_with_auth(auth: &AuthConfig, request: Request<Vec<u8>>) -> Response<Vec<u8>> {
    let routing = Routing::Single("wh".to_string());

    handle(
        &routing,
        auth,
        |_warehouse| {
            Ok(Head::new(
                SharedObjects(Arc::new(MemoryObjectStore::new())),
                SharedRefs(Arc::new(MemoryRefStore::new())),
            ))
        },
        request,
    )
}

/// The safe default: no token configured, no opt-out — every request is refused, and the
/// answer carries the `WWW-Authenticate` challenge RFC 6750 prescribes.
#[test]
fn closed_by_default_refuses_every_request_with_a_challenge() {
    let response = call_with_auth(&AuthConfig::Closed, get("/v1/warehouse"));

    assert_eq!(status(&response), 401);
    assert_eq!(
        response.headers().get(http::header::WWW_AUTHENTICATE).map(|v| v.to_str().unwrap()),
        Some("Bearer")
    );

    let body: serde_json::Value = body_json(&response);
    assert!(body.get("error").and_then(|v| v.as_str()).is_some(), "a JSON error body");
}

/// The explicit opt-out: no token, but `AuthConfig::Open` — everything passes untouched.
#[test]
fn the_open_opt_out_passes_every_request() {
    let response = call_with_auth(&AuthConfig::Open, get("/v1/warehouse"));
    assert_eq!(status(&response), 200);
}

/// A configured token: the correct bearer passes; a missing header, a wrong token, and an
/// equal-length near-miss all refuse identically.
#[test]
fn a_configured_token_gates_every_request() {
    let auth = credentials(Some("secret"), &[]);

    assert_eq!(
        status(&call_with_auth(&auth, get("/v1/warehouse"))),
        401,
        "no Authorization header at all"
    );

    let bearer = |token: &str| {
        Request::builder()
            .method("GET")
            .uri("/v1/warehouse")
            .header(http::header::AUTHORIZATION, format!("Bearer {}", token))
            .body(Vec::new())
            .unwrap()
    };

    assert_eq!(status(&call_with_auth(&auth, bearer("wrong"))), 401);
    assert_eq!(
        status(&call_with_auth(&auth, bearer("secrft"))),
        401,
        "an equal-length near miss must refuse"
    );
    assert_eq!(status(&call_with_auth(&auth, bearer("secret"))), 200);
}

// -------------------------------------------------------------------------------------------
// Harness: build a warehouse with the CLI, harvest its objects/refs. (A trimmed copy of
// protocol.rs's harness, which cannot be shared across test binaries.)
// -------------------------------------------------------------------------------------------

static AREA_COUNTER: AtomicU64 = AtomicU64::new(0);

struct Area {
    root: PathBuf,
}

impl Area {
    fn new(name: &str) -> Area {
        let unique = format!(
            "forklift-edge-test-{}-{}-{}",
            name,
            std::process::id(),
            AREA_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let root = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&root).expect("create the test area");
        Area { root }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    fn forklift(&self, dir: &str, args: &[&str]) {
        self.forklift_stdout(dir, args);
    }

    /// Run the CLI as [`Area::forklift`] does, and return what it printed.
    fn forklift_stdout(&self, dir: &str, args: &[&str]) -> String {
        let working = self.path(dir);
        std::fs::create_dir_all(&working).expect("create the working directory");

        let output = forklift_command()
            .args(args)
            .current_dir(&working)
            .env("FORKLIFT_GLOBAL_CONFIG", self.path("global.toml"))
            .env("FORKLIFT_KEYS_DIR", self.path("keys"))
            .output()
            .expect("run forklift");

        assert!(
            output.status.success(),
            "forklift {:?} failed: {}{}",
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        String::from_utf8_lossy(&output.stdout).to_string()
    }

    fn write_file(&self, relative: &str, content: &str) {
        let path = self.path(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent dirs");
        }
        std::fs::write(path, content).expect("write file");
    }
}

impl Drop for Area {
    fn drop(&mut self) {
        let _ = file_utils::remove_dir_all(&self.root);
    }
}

#[path = "../support/cli_binary.rs"]
mod cli_binary;
use cli_binary::forklift_binary;

/// `forklift` with fsync off. Durability is not what these tests check, and paying an fsync per
/// write made the suite much slower.
/// Only the CLI is affected: the server half runs in this test process, which leaves fsync on.
fn forklift_command() -> Command {
    let mut command = Command::new(forklift_binary());
    command.env("FORKLIFT_FSYNC", "0");
    command
}

struct Harvest {
    objects: HashMap<String, Vec<u8>>,
    signatures: HashMap<String, Vec<u8>>,
    refs: Vec<(pallet_utils::PalletRef, String)>,
    trust: Option<TrustAnchorDto>,
}

impl Harvest {
    fn head_of(&self, wire: &str) -> Option<String> {
        self.refs
            .iter()
            .find(|(pallet_ref, _)| pallet_ref.to_wire() == wire)
            .map(|(_, head)| head.clone())
    }
}

fn harvest(warehouse: &Path) -> Harvest {
    let objects_dir = warehouse.join(".forklift").join("objects");
    let mut object_hashes: Vec<String> = Vec::new();
    let mut signature_hashes: Vec<String> = Vec::new();

    for fan in std::fs::read_dir(&objects_dir).expect("read the objects dir") {
        let fan = fan.expect("read a fan entry");
        if !fan.file_type().expect("fan file type").is_dir() {
            continue;
        }
        let prefix = fan.file_name().to_string_lossy().to_string();

        for object in std::fs::read_dir(fan.path()).expect("read a fan folder") {
            let object = object.expect("read an object entry");
            let name = object.file_name().to_string_lossy().to_string();
            match name.strip_suffix(".sig") {
                Some(rest) => signature_hashes.push(format!("{}{}", prefix, rest)),
                None => object_hashes.push(format!("{}{}", prefix, name)),
            }
        }
    }

    let _scope = StorageRootScope::enter(warehouse);

    let mut objects = HashMap::new();
    for hash in object_hashes {
        objects.insert(hash.clone(), file_utils::retrieve_object_by_hash(&hash).expect("object"));
    }

    let mut signatures = HashMap::new();
    for hash in signature_hashes {
        let sidecar = sign_utils::load_raw_parcel_signature(&hash)
            .expect("load signature")
            .expect("signature present");
        signatures.insert(hash, sidecar);
    }

    let refs = pallet_utils::all_pallet_refs().expect("read refs");
    let trust = office_utils::read_trust_anchor()
        .expect("read trust")
        .map(|anchor| TrustAnchorDto::from(&anchor));

    Harvest { objects, signatures, refs, trust }
}

fn prepare(area: &Area, dir: &str) {
    area.forklift(dir, &["prepare"]);
    area.forklift(dir, &["config", "set", "--global", "operator.identifier", "tester@forklift"]);
}

/// A store an upgrade marks while a request is committing: after every gate the request makes,
/// and before the commit's transaction checks its fence, so only that check can refuse it.
#[derive(Clone)]
struct MarkedMidRequest(Arc<MemoryRefStore>);

impl RefStore for MarkedMidRequest {
    fn read_format(&self) -> Result<Option<String>, String> {
        self.0.read_format()
    }
    fn partition_has_items(&self) -> Result<bool, String> {
        self.0.partition_has_items()
    }
    fn get_head(&self, namespace: PalletNamespace, name: &str) -> Result<RefHead, String> {
        self.0.get_head(namespace, name)
    }
    fn compare_and_set_head(
        &self,
        namespace: PalletNamespace,
        name: &str,
        expected: ExpectedHead<'_>,
        new: &str,
        office_head: OfficePrecondition<'_>,
        redactions: RedactionsPrecondition<'_>,
        anchor: Option<&str>,
        chunk_fence: Option<&str>,
        trust_seal: Option<&str>,
        format: &forklift_aws_lambda::FormatFence,
        request_token: &str,
    ) -> Result<CasOutcome, String> {
        self.0.set_format(Some(MARKED_MID_REQUEST));
        self.0.compare_and_set_head(
            namespace,
            name,
            expected,
            new,
            office_head,
            redactions,
            anchor,
            chunk_fence,
            trust_seal,
            format,
            request_token,
        )
    }
    fn delete_head(
        &self,
        namespace: PalletNamespace,
        name: &str,
        old: &str,
        office_head: OfficePrecondition<'_>,
        anchor: Option<&str>,
        format: &forklift_aws_lambda::FormatFence,
        request_token: &str,
    ) -> Result<CasOutcome, String> {
        self.0.delete_head(namespace, name, old, office_head, anchor, format, request_token)
    }
    fn list_refs(&self) -> Result<RefListing, String> {
        self.0.list_refs()
    }
    fn default_pallet(&self) -> Result<String, String> {
        self.0.default_pallet()
    }
    fn get_trust(&self) -> Result<Option<(office_utils::TrustAnchor, String)>, String> {
        self.0.get_trust()
    }
    fn put_trust_if_absent(
        &self,
        anchor: &office_utils::TrustAnchor,
        seal: forklift_aws_lambda::store::SealLift<'_>,
        format: &forklift_aws_lambda::FormatFence,
        request_token: &str,
    ) -> Result<TrustOutcome, String> {
        self.0.put_trust_if_absent(anchor, seal, format, request_token)
    }
    fn replace_trust(
        &self,
        anchor: &office_utils::TrustAnchor,
        expected_anchor: &str,
        office_head: Option<&str>,
        seal: forklift_aws_lambda::store::SealLift<'_>,
        format: &forklift_aws_lambda::FormatFence,
        request_token: &str,
    ) -> Result<TrustWriteOutcome, String> {
        self.0.replace_trust(anchor, expected_anchor, office_head, seal, format, request_token)
    }

    fn get_item(
        &self,
        key: forklift_aws_lambda::store::ItemKey<'_>,
    ) -> Result<Option<String>, String> {
        self.0.get_item(key)
    }

    fn get_items_together(
        &self,
        keys: [forklift_aws_lambda::store::ItemKey<'_>; 2],
    ) -> Result<forklift_aws_lambda::store::ItemsRead, String> {
        self.0.get_items_together(keys)
    }

    fn list_withheld(&self) -> Result<Vec<forklift_aws_lambda::store::WithheldRow>, String> {
        self.0.list_withheld()
    }

    fn put_items(
        &self,
        writes: &[forklift_aws_lambda::store::ItemWrite<'_>],
        format: &forklift_aws_lambda::FormatFence,
    ) -> Result<forklift_aws_lambda::store::RedactionWrite, String> {
        self.0.put_items(writes, format)
    }
}

/// The live mark `MarkedMidRequest` writes: an upgrade this build's chain does not do, held
/// until far past any test run.
const MARKED_MID_REQUEST: &str = "2>3 operator 0 99999999999";

/// A warehouse's first write stamps its format; a warehouse held by an upgrade this build's chain
/// does not do, live or lapsed, or one in a format this build does not read, or one holding data
/// with no format at all, is a 409 with no Retry-After on every route, and says nothing in it was
/// changed; and a ref update that gated before an upgrade marked the warehouse writes nothing, and
/// is answered the same way, except that it says it stopped before its write. A live lease on the
/// upgrade this build's chain does is a `503` with `Retry-After`.
///
/// Revert: answer any of these refusals `503`, or the live upgrade `409` → red.
#[test]
fn every_request_is_gated_on_the_warehouse_format() {
    let now = forklift_aws_lambda::format::AWS_FORMAT.to_string();
    use forklift_aws_lambda::format::{self, AWS_FORMAT};
    let area = Area::new("format-gate");
    prepare(&area, "wh");
    area.write_file("wh/app.txt", "v1\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "first"]);

    let harvest = harvest(&area.path("wh"));
    let main_head = harvest.head_of("main").expect("main head");
    let fixture = Fixture::direct();

    assert_eq!(fixture.refs.read_format().unwrap(), None);
    for (hash, bytes) in &harvest.objects {
        assert_eq!(
            status(&fixture.call(put_bytes(&format!("/v1/objects/{}", hash), bytes.clone()))),
            201
        );
    }
    let lift = RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };
    assert_eq!(status(&fixture.call(post_json("/v1/pallets/main", &lift))), 200);
    assert_eq!(
        fixture.refs.read_format().unwrap().as_deref(),
        Some(now.as_str()),
        "the first write stamps the format"
    );

    let live = format!(
        "{}>{} operator 0 {}",
        now,
        AWS_FORMAT + 1,
        format::epoch_now() + format::MARK_LEASE
    );
    let lapsed = format!("{}>{} operator 0 1", now, AWS_FORMAT + 1);
    let four_fields = format!("{}>{} operator 0", now, AWS_FORMAT + 1);
    let (next, older, oldest) = (
        (AWS_FORMAT + 1).to_string(),
        (AWS_FORMAT - 1).to_string(),
        (format::CHAIN.floor() - 1).to_string(),
    );
    for (state, says) in [
        (
            Some(live.as_str()),
            format!("being upgraded from format {} to format {} by a version", now, AWS_FORMAT + 1),
        ),
        (Some(lapsed.as_str()), "may have stopped".to_string()),
        (Some(four_fields.as_str()), "cannot read".to_string()),
        (Some(next.as_str()), format!("newer than format {}", now)),
        (Some(older.as_str()), "Its operator has to upgrade it.".to_string()),
        (Some(oldest.as_str()), "Make it again under a new id".to_string()),
        (Some("1"), "Make it again under a new id".to_string()),
        (None, "records no format".to_string()),
    ] {
        fixture.refs.set_format(state);

        for request in [get("/v1/warehouse"), post_json("/v1/pallets/feature", &lift)] {
            let response = fixture.call(request);
            assert_eq!(status(&response), 409, "{:?}", state);
            assert!(response.headers().get("retry-after").is_none(), "{:?}", state);
            let body: serde_json::Value = body_json(&response);
            assert!(body["error"].as_str().unwrap().contains(&says), "{:?}: {}", state, body);
            assert!(
                body["error"].as_str().unwrap().ends_with("Nothing in it was changed."),
                "{:?}: {}",
                state,
                body
            );
        }
    }

    // A live lease on the upgrade this build's chain does is the one refusal a wait ends.
    let upgrading = format!(
        "{}>{} operator 0 {}",
        AWS_FORMAT - 1,
        now,
        format::epoch_now() + format::MARK_LEASE
    );
    fixture.refs.set_format(Some(&upgrading));
    for request in [get("/v1/warehouse"), post_json("/v1/pallets/feature", &lift)] {
        let response = fixture.call(request);
        assert_eq!(status(&response), 503);
        assert_eq!(response.headers().get("retry-after").and_then(|v| v.to_str().ok()), Some("30"));
        let body: serde_json::Value = body_json(&response);
        assert!(
            body["error"].as_str().unwrap().contains(&format!(
                "being upgraded from format {} to format {}. Try again",
                AWS_FORMAT - 1,
                now
            )),
            "{}",
            body
        );
    }

    fixture.refs.set_format(Some(&now));
    assert_eq!(fixture.refs.get_head(PalletNamespace::User, "feature").unwrap(), RefHead::Absent);

    let refs = fixture.refs.clone();
    let objects = fixture.objects.clone();
    let response = handle(
        &fixture.routing,
        &fixture.auth,
        move |_| Ok(Head::new(SharedObjects(objects), MarkedMidRequest(refs))),
        post_json("/v1/pallets/feature", &lift),
    );

    assert_eq!(status(&response), 409);
    assert!(response.headers().get("retry-after").is_none());
    let body: serde_json::Value = body_json(&response);
    assert!(body["error"].as_str().unwrap().contains("being upgraded"), "{}", body);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .ends_with("The request stopped before this write; what it wrote before then stays."),
        "{}",
        body
    );
    assert_eq!(fixture.refs.get_head(PalletNamespace::User, "feature").unwrap(), RefHead::Absent);
    assert_eq!(
        fixture.refs.read_format().unwrap().as_deref(),
        Some(MARKED_MID_REQUEST),
        "the mark stands"
    );
}
