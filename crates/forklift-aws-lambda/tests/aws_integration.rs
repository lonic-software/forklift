//! The protocol suite against the *real* S3 + DynamoDB store implementations.
//!
//! This is the sibling of `protocol.rs`: the same security-critical semantics, but over
//! [`S3ObjectStore`] and [`DynamoRefStore`] instead of the in-memory fakes. It is **gated on
//! `FORKLIFT_AWS_TEST_ENDPOINT`** — a LocalStack (or MinIO + DynamoDB-Local) endpoint — and
//! **skips cleanly** when the variable is unset, so a plain `cargo test --workspace` never
//! needs AWS or Docker.
//!
//! To run it against LocalStack:
//!
//! ```sh
//! docker run --rm -d -p 4566:4566 localstack/localstack
//! cargo build -p forklift  # the suite drives this CLI binary; it must exist first
//! FORKLIFT_AWS_TEST_ENDPOINT=http://localhost:4566 \
//!   AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_REGION=us-east-1 \
//!   cargo test -p forklift-aws-lambda --test aws_integration
//! ```
//!
//! Credentials come from the environment (the default provider chain), and each test
//! provisions a uniquely-named bucket and table so concurrent runs never collide.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use aws_sdk_dynamodb::types::{
    AttributeDefinition, BillingMode, KeySchemaElement, KeyType, ScalarAttributeType, TableStatus,
};
use aws_smithy_http_client::tls;

use http::{Request, Response};

use forklift_aws_lambda::aws::dynamo::list_warehouses;
use forklift_aws_lambda::aws::s3::parse_staging_key;
use forklift_aws_lambda::aws::{AwsConfig, DynamoOps, S3Ops, build_clients, build_stores};
use forklift_aws_lambda::format::{self, AWS_FORMAT, UpgradeOptions};
use forklift_aws_lambda::reissue::request_token;
use forklift_aws_lambda::store::{
    CasOutcome, ExpectedHead, ItemKey, ItemWrite, ItemsRead, ObjectAccess, ObjectStore,
    OfficePrecondition, OffloadedResponse, PromoteOutcome, PutOutcome, PutTarget, RedactionWrite,
    RedactionsPrecondition, RefHead, RefStore, SealLift, SignatureOutcome, TrustOutcome,
    TrustWriteOutcome,
};
use forklift_aws_lambda::{
    AsyncBridge, AuthConfig, DynamoRefStore, FormatFence, FormatStore, Head, HeadResult, Routing,
    S3ObjectStore, handle,
};

use forklift_core::enums::object_type::ObjectType;
use forklift_core::globals::StorageRootScope;
use forklift_core::model::remote::{CommitLiftRequest, RefUpdateRequest, TrustAnchorDto};
use forklift_core::util::authority_utils::Principal;
use forklift_core::util::office_utils::OFFICE_PALLET_NAME;
use forklift_core::util::pallet_utils::{self, PalletNamespace};
use forklift_core::util::{file_utils, object_utils, sign_utils};

// ---------------------------------------------------------------------------------------
// Gating and provisioning.
// ---------------------------------------------------------------------------------------

static UNIQUE: AtomicU64 = AtomicU64::new(0);

/// The endpoint to run against, or `None` — in which case every test is a clean skip.
/// An invocation deadline no test reaches: the commit's re-issue loop keeps its attempt cap.
fn far_deadline() -> std::time::SystemTime {
    std::time::SystemTime::now() + Duration::from_secs(600)
}

fn endpoint() -> Option<String> {
    std::env::var("FORKLIFT_AWS_TEST_ENDPOINT").ok().filter(|value| !value.is_empty())
}

/// A short, unique suffix so a bucket/table/warehouse name is unique to this test.
fn unique(kind: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_nanos();
    let counter = UNIQUE.fetch_add(1, Ordering::Relaxed);

    format!("forklift-{}-{}-{}", kind, nanos, counter)
}

/// A configuration pointing at the test endpoint, with fresh bucket/table/warehouse names.
fn test_config(endpoint: &str) -> AwsConfig {
    AwsConfig::new(unique("bucket"), unique("table"), unique("warehouse"))
        .with_region("us-east-1")
        .with_endpoint_url(endpoint)
}

/// Build a **raw** S3 + DynamoDB client pair for test-only purposes that fall outside the
/// sanctioned `S3Ops`/`DynamoOps` surface (`forklift_aws_lambda::aws::{S3Ops, DynamoOps}`):
/// LocalStack provisioning (`create_bucket`/`create_table`/`describe_table` — none of which any
/// Lambda's IAM policy ever grants; Terraform provisions those in a real deployment, exactly as
/// this test does by hand for LocalStack) and a few direct pokes that deliberately bypass the
/// store to seed or inspect raw S3 state (`chunk_stage_raw`, `chunk_list_staging_keys`, and the
/// background `run_staging_verifier`'s listing).
///
/// This crate's own `S3Ops::build`/`DynamoOps::build` do the equivalent construction, but their
/// op methods are `pub(crate)` — invisible from this integration-test crate by design (see
/// `tests/integration/iam_conformance.rs`'s module docs on why: it is exactly what stops a bin from
/// calling an unaudited op directly). Duplicating the small connector-construction snippet here,
/// rather than exposing a raw-client constructor from the crate's public API, is deliberate: the
/// latter would reopen the exact hole C11 v4 closes for anything else that imported it.
async fn raw_clients(config: &AwsConfig) -> (aws_sdk_s3::Client, aws_sdk_dynamodb::Client) {
    let http_client = aws_smithy_http_client::Builder::new()
        .tls_provider(tls::Provider::Rustls(tls::rustls_provider::CryptoMode::Ring))
        .build_https();

    let mut loader =
        aws_config::defaults(aws_config::BehaviorVersion::latest()).http_client(http_client);

    if let Some(region) = &config.region {
        loader = loader.region(aws_sdk_s3::config::Region::new(region.clone()));
    }
    if let Some(endpoint) = &config.endpoint_url {
        loader = loader.endpoint_url(endpoint.clone());
    }

    let shared = loader.load().await;

    let s3 = if config.endpoint_url.is_some() {
        let s3_config = aws_sdk_s3::config::Builder::from(&shared).force_path_style(true).build();
        aws_sdk_s3::Client::from_conf(s3_config)
    } else {
        aws_sdk_s3::Client::new(&shared)
    };

    let dynamodb = aws_sdk_dynamodb::Client::new(&shared);

    (s3, dynamodb)
}

/// Create the bucket and the ref table (`wh` partition, `entity` sort), then wait for the
/// table to go active. Idempotent enough for a one-shot test: the names are unique.
async fn provision(config: &AwsConfig) {
    let (s3, dynamodb) = raw_clients(config).await;

    s3.create_bucket().bucket(&config.bucket).send().await.expect("create the bucket");

    dynamodb
        .create_table()
        .table_name(&config.table)
        .attribute_definitions(
            AttributeDefinition::builder()
                .attribute_name("wh")
                .attribute_type(ScalarAttributeType::S)
                .build()
                .expect("the wh attribute"),
        )
        .attribute_definitions(
            AttributeDefinition::builder()
                .attribute_name("entity")
                .attribute_type(ScalarAttributeType::S)
                .build()
                .expect("the entity attribute"),
        )
        .key_schema(
            KeySchemaElement::builder()
                .attribute_name("wh")
                .key_type(KeyType::Hash)
                .build()
                .expect("the partition key"),
        )
        .key_schema(
            KeySchemaElement::builder()
                .attribute_name("entity")
                .key_type(KeyType::Range)
                .build()
                .expect("the sort key"),
        )
        .billing_mode(BillingMode::PayPerRequest)
        .send()
        .await
        .expect("create the table");

    // Poll until the table is servable — creation is not synchronous.
    for _ in 0..60 {
        let described = dynamodb
            .describe_table()
            .table_name(&config.table)
            .send()
            .await
            .expect("describe the table");

        let status = described.table().and_then(|table| table.table_status());

        if status == Some(&TableStatus::Active) {
            return;
        }

        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    panic!("the table never became active");
}

// ---------------------------------------------------------------------------------------
// The store-level semantics: every trait method, and the equivalences head.rs branches on.
// ---------------------------------------------------------------------------------------

/// The full [`ObjectStore`] contract against real S3: hash-verified writes, the presigned
/// staging path, and verify-and-promote (promoted / already-present / missing / corrupt).
#[tokio::test(flavor = "multi_thread")]
async fn s3_object_store_upholds_the_object_contract() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (objects, _refs) = build_stores(&config, bridge).await.expect("build stores");
    let warehouse = config.warehouse_id.clone();

    tokio::task::spawn_blocking(move || {
        let bytes = object_utils::blob_bytes(b"a real object");
        let hash = object_utils::hash_object_bytes(&bytes);

        // Absent before it is written.
        assert!(!objects.exists(&hash).expect("exists"));
        assert!(objects.get(&hash).expect("get").is_none());

        // A hash-mismatched write is refused, and nothing lands.
        let err = objects.put_verified(&hash, b"not this").expect_err("mismatch");
        assert!(err.contains("does not match"), "{}", err);
        assert!(!objects.exists(&hash).expect("still absent"));

        // A verified write creates, and a re-write is an idempotent no-op.
        assert_eq!(objects.put_verified(&hash, &bytes).expect("put"), PutOutcome::Created);
        assert_eq!(
            objects.put_verified(&hash, &bytes).expect("re-put"),
            PutOutcome::AlreadyPresent
        );
        assert!(objects.exists(&hash).expect("exists now"));
        assert_eq!(objects.get(&hash).expect("get").as_deref(), Some(bytes.as_slice()));

        // A present object reads back as a presigned GET redirect.
        match objects.access(&hash).expect("access") {
            Some(ObjectAccess::Redirect(url)) => {
                assert!(url.contains(&format!("objects/{}/{}", warehouse, hash)), "{}", url)
            }
            other => panic!("expected a redirect, got {:?}", other.is_some()),
        }
        // An absent object has no access.
        assert!(objects.access(&"0".repeat(64)).expect("absent access").is_none());

        // The upload target is a presigned PUT under the session's staging prefix — never the
        // hash key — and a session-less upload is refused.
        let staged_hash = object_utils::hash_object_bytes(b"staged object");
        match objects.put_target(Some("lift-1"), &staged_hash).expect("target") {
            PutTarget::Staged(url) => {
                assert!(
                    url.contains(&format!("staging/{}/lift-1/{}", warehouse, staged_hash)),
                    "{}",
                    url
                );
                assert!(!url.contains("/objects/"), "an upload must never target the hash key");
            }
            _ => panic!("expected a staged target"),
        }
        assert!(matches!(
            objects.put_target(None, &staged_hash).expect("no session"),
            PutTarget::SessionRequired
        ));

        // verify_and_promote: nothing staged is Missing.
        assert_eq!(
            objects.verify_and_promote("lift-1", &staged_hash).expect("missing"),
            PromoteOutcome::Missing
        );

        objects
    })
    .await
    .expect("the blocking assertions");
}

/// Two warehouses on one bucket keep apart over real S3, so neither is a presence oracle for the
/// other: an object, a signature or a staged upload one holds is not fetchable through the other,
/// and the other's presence probes answer absent for it. Separates the per-warehouse layout from
/// the shared one, where every warehouse read `objects/{hash}`; the positive half shows the probes
/// engaged on the warehouse that holds them.
///
/// Revert: key objects, signatures or staging without the warehouse → `b` sees `a`'s copy.
#[tokio::test(flavor = "multi_thread")]
async fn two_warehouses_on_one_bucket_never_see_each_others_objects() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let (raw_s3, _dynamodb) = raw_clients(&config).await;
    let (s3, _dynamodb) = build_clients(&config).await.expect("clients");
    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let store = |warehouse: &str| {
        S3ObjectStore::new(s3.clone(), config.bucket.clone(), warehouse.to_string(), bridge.clone())
            .expect("a store")
    };
    let (a, b) = (store(&config.warehouse_id), store(&unique("other")));

    let bytes = object_utils::blob_bytes(b"only warehouse a holds this");
    let hash = object_utils::hash_object_bytes(&bytes);
    let staged = object_utils::blob_bytes(b"warehouse a staged this");
    let staged_hash = object_utils::hash_object_bytes(&staged);

    // Staged under `a`'s session, as `a`'s presigned PUT would.
    let key = format!("staging/{}/lift-1/{}", config.warehouse_id, staged_hash);
    raw_s3
        .put_object()
        .bucket(&config.bucket)
        .key(key)
        .body(staged.into())
        .send()
        .await
        .expect("stage");

    tokio::task::spawn_blocking(move || {
        assert_eq!(a.put_verified(&hash, &bytes).expect("put"), PutOutcome::Created);
        assert_eq!(a.put_signature(&hash, b"a sidecar").expect("sign"), SignatureOutcome::Created);

        // `b` cannot fetch it, and its probes answer absent.
        assert!(!b.exists(&hash).expect("b exists"));
        assert!(b.get(&hash).expect("b get").is_none());
        assert!(b.access(&hash).expect("b access").is_none());
        assert_eq!(
            b.objects_missing(std::slice::from_ref(&hash)).expect("b missing"),
            vec![hash.clone()]
        );
        assert!(b.get_signature(&hash).expect("b signature").is_none());
        assert!(
            b.objects_staged("lift-1", std::slice::from_ref(&staged_hash))
                .expect("b staged")
                .is_empty()
        );
        assert_eq!(
            b.verify_and_promote("lift-1", &staged_hash).expect("b promote"),
            PromoteOutcome::Missing
        );
        assert!(!b.exists(&staged_hash).expect("b never promoted it"));

        // `b` writing the same bytes makes its own copy, and is not told `a` had them.
        assert_eq!(b.put_verified(&hash, &bytes).expect("b put"), PutOutcome::Created);

        // `a` sees all of its own.
        assert!(a.exists(&hash).expect("a exists"));
        assert!(a.objects_missing(std::slice::from_ref(&hash)).expect("a missing").is_empty());
        assert_eq!(
            a.get_signature(&hash).expect("a signature").as_deref(),
            Some(&b"a sidecar"[..])
        );
        // The batch keeps the order asked for, a parcel with no signature included.
        let signatures = a.get_signatures(&["0".repeat(64), hash.clone()]);
        assert_eq!(signatures, vec![Ok(None), Ok(Some(b"a sidecar".to_vec()))]);
        assert_eq!(
            a.objects_staged("lift-1", std::slice::from_ref(&staged_hash)).expect("a staged"),
            vec![staged_hash.clone()]
        );
        assert_eq!(
            a.verify_and_promote("lift-1", &staged_hash).expect("a promote"),
            PromoteOutcome::Promoted
        );
        assert!(a.exists(&staged_hash).expect("a promoted it"));
    })
    .await
    .expect("the blocking assertions");
}

/// Every key and version id the bucket holds, delete markers included, sorted.
async fn every_version(s3: &aws_sdk_s3::Client, bucket: &str) -> Vec<String> {
    let listed = s3.list_object_versions().bucket(bucket).send().await.expect("list versions");
    let mut keys: Vec<String> = listed
        .versions()
        .iter()
        .filter_map(|version| version.key().map(str::to_string))
        .chain(
            listed
                .delete_markers()
                .iter()
                .filter_map(|marker| marker.key().map(|key| format!("{} (marker)", key))),
        )
        .collect();
    keys.sort();

    keys
}

/// A redaction's deletion leaves no version of what it deletes, on a bucket with versioning
/// enabled as on one without: the canonical object's every version, and the staged copy of the
/// hash in every session. Another hash's copies and another warehouse's are kept.
// Revert: delete by key instead of by version → the versioned bucket keeps the older version and a
// delete marker → red.
#[tokio::test(flavor = "multi_thread")]
async fn s3_deletion_leaves_no_version_of_a_redacted_copy() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    for versioned in [true, false] {
        let config = test_config(&endpoint);
        provision(&config).await;

        let (s3, _dynamodb) = raw_clients(&config).await;
        if versioned {
            s3.put_bucket_versioning()
                .bucket(&config.bucket)
                .versioning_configuration(
                    aws_sdk_s3::types::VersioningConfiguration::builder()
                        .status(aws_sdk_s3::types::BucketVersioningStatus::Enabled)
                        .build(),
                )
                .send()
                .await
                .expect("enable versioning");
        }

        let bridge = AsyncBridge::current().expect("a multi-thread runtime");
        let (objects, _refs) = build_stores(&config, bridge).await.expect("stores");
        let leak = object_utils::hash_object_bytes(b"leaked");
        let kept = object_utils::hash_object_bytes(b"kept");
        let wh = config.warehouse_id.clone();
        let other = format!("{}0", wh);

        let put = |key: String| {
            let s3 = s3.clone();
            let bucket = config.bucket.clone();
            async move {
                s3.put_object()
                    .bucket(bucket)
                    .key(key)
                    .body(b"bytes".to_vec().into())
                    .send()
                    .await
                    .expect("put");
            }
        };
        for key in [
            format!("objects/{}/{}", wh, leak),
            format!("objects/{}/{}", wh, leak),
            format!("objects/{}/{}", wh, kept),
            format!("staging/{}/lift-1/{}", wh, leak),
            format!("staging/{}/lift-1/{}", wh, leak),
            format!("staging/{}/lift-2/{}", wh, leak),
            format!("staging/{}/lift-1/{}", wh, kept),
            format!("staging/{}/lift-1/{}", other, leak),
            format!("objects/{}/{}", other, leak),
        ] {
            put(key).await;
        }

        // One session's copy goes, every version of it; the other sessions' copies stay.
        let objects = std::sync::Arc::new(objects);
        let (one, deleting) = (objects.clone(), leak.clone());
        tokio::task::spawn_blocking(move || {
            one.delete_staged_copy("lift-1", &deleting).expect("delete one session's copy")
        })
        .await
        .expect("the delete task");
        let listed = every_version(&s3, &config.bucket).await;
        assert!(
            !listed.contains(&format!("staging/{}/lift-1/{}", wh, leak)),
            "versioned: {}",
            versioned
        );
        assert!(
            listed.contains(&format!("staging/{}/lift-2/{}", wh, leak)),
            "versioned: {}",
            versioned
        );
        assert!(
            listed.contains(&format!("staging/{}/lift-1/{}", wh, kept)),
            "versioned: {}",
            versioned
        );

        let deleting = leak.clone();
        tokio::task::spawn_blocking(move || {
            objects.delete_canonical(&deleting).expect("delete the canonical copy");
            objects.delete_staged(&deleting).expect("delete the staged copies");
            objects.delete_canonical(&deleting).expect("an absent object is no error");
        })
        .await
        .expect("the delete task");

        let mut expected = vec![
            format!("objects/{}/{}", other, leak),
            format!("objects/{}/{}", wh, kept),
            format!("staging/{}/lift-1/{}", other, leak),
            format!("staging/{}/lift-1/{}", wh, kept),
        ];
        expected.sort();
        assert_eq!(every_version(&s3, &config.bucket).await, expected, "versioned: {}", versioned);
    }
}

/// A redaction's late sweep deletes, every version of each, the warehouse's responses written
/// before its cutoff and the redaction's own work objects. A response written after the cutoff,
/// another warehouse's responses, and another redaction's work objects are kept.
// Revert: ignore the cutoff → the early sweep deletes a younger response → red; a work delete
// that matches nothing → the redaction's work objects stay → red.
#[tokio::test(flavor = "multi_thread")]
async fn s3_late_sweep_deletes_old_responses_and_the_redactions_work_objects() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;
    let (s3, _dynamodb) = raw_clients(&config).await;
    s3.put_bucket_versioning()
        .bucket(&config.bucket)
        .versioning_configuration(
            aws_sdk_s3::types::VersioningConfiguration::builder()
                .status(aws_sdk_s3::types::BucketVersioningStatus::Enabled)
                .build(),
        )
        .send()
        .await
        .expect("enable versioning");

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (objects, _refs) = build_stores(&config, bridge).await.expect("stores");
    let leak = object_utils::hash_object_bytes(b"leaked");
    let kept = object_utils::hash_object_bytes(b"kept");
    let wh = config.warehouse_id.clone();
    let other = format!("{}0", wh);
    let put = |key: String| {
        let s3 = s3.clone();
        let bucket = config.bucket.clone();
        async move {
            s3.put_object()
                .bucket(bucket)
                .key(key)
                .body(b"bytes".to_vec().into())
                .send()
                .await
                .expect("put");
        }
    };
    for key in [
        format!("responses/{}/{}", wh, leak),
        format!("responses/{}/{}", wh, leak),
        format!("responses/{}/{}", other, leak),
        format!("redaction-work/{}/{}/pallets", wh, leak),
        format!("redaction-work/{}/{}/walk-1", wh, leak),
        format!("redaction-work/{}/{}/pallets", wh, kept),
        format!("redaction-work/{}/{}/pallets", other, leak),
    ] {
        put(key).await;
    }
    let all = every_version(&s3, &config.bucket).await;

    // A cutoff before every write keeps every response.
    let objects = std::sync::Arc::new(objects);
    let early = objects.clone();
    tokio::task::spawn_blocking(move || {
        let cutoff = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        early.delete_responses_before(cutoff).expect("delete no response")
    })
    .await
    .expect("the delete task");
    assert_eq!(
        every_version(&s3, &config.bucket).await,
        all,
        "a response younger than the cutoff is kept"
    );

    let (late, prefix) = (objects.clone(), format!("{}/", leak));
    tokio::task::spawn_blocking(move || {
        let cutoff = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        late.delete_responses_before(cutoff).expect("delete the old responses");
        late.work_delete_under(&prefix).expect("delete the redaction's work objects");
        late.work_delete_under(&prefix).expect("an absent prefix is no error");
    })
    .await
    .expect("the delete task");

    let mut expected = vec![
        format!("redaction-work/{}/{}/pallets", other, leak),
        format!("redaction-work/{}/{}/pallets", wh, kept),
        format!("responses/{}/{}", other, leak),
    ];
    expected.sort();
    assert_eq!(every_version(&s3, &config.bucket).await, expected);
}

/// verify-and-promote across the presigned path: a client's staged bytes are not fetchable
/// until promoted, a corrupt staged object is discarded, and promotion is idempotent.
#[tokio::test(flavor = "multi_thread")]
async fn s3_verify_and_promote_gates_the_canonical_namespace() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (s3, _dynamodb) = raw_clients(&config).await;
    let (objects, _refs) = build_stores(&config, bridge).await.expect("stores");
    let bucket = config.bucket.clone();

    // Stage bytes straight to the staging prefix, as a client's presigned PUT would.
    let good = object_utils::blob_bytes(b"a good staged object");
    let good_hash = object_utils::hash_object_bytes(&good);
    let corrupt_hash = object_utils::hash_object_bytes(b"the declared content");

    let stage = |key: String, body: Vec<u8>| {
        let s3 = s3.clone();
        let bucket = bucket.clone();
        async move {
            s3.put_object()
                .bucket(bucket)
                .key(key)
                .body(body.into())
                .send()
                .await
                .expect("stage bytes");
        }
    };
    let staging = format!("staging/{}/lift-1", config.warehouse_id);
    stage(format!("{}/{}", staging, good_hash), good.clone()).await;
    stage(format!("{}/{}", staging, corrupt_hash), b"tampered".to_vec()).await;

    tokio::task::spawn_blocking(move || {
        // Neither is fetchable while merely staged.
        assert!(!objects.exists(&good_hash).expect("good not canonical"));
        assert!(!objects.exists(&corrupt_hash).expect("corrupt not canonical"));

        // The corrupt one is discarded, never promoted.
        match objects.verify_and_promote("lift-1", &corrupt_hash).expect("corrupt") {
            PromoteOutcome::Corrupt { actual } => {
                assert_ne!(actual, corrupt_hash, "the bytes hash to something else")
            }
            other => panic!("expected Corrupt, got {:?}", other),
        }
        assert!(!objects.exists(&corrupt_hash).expect("still not canonical"));

        // The good one promotes, and only then is it fetchable.
        assert_eq!(
            objects.verify_and_promote("lift-1", &good_hash).expect("promote"),
            PromoteOutcome::Promoted
        );
        assert!(objects.exists(&good_hash).expect("now canonical"));
        // The promotion records the object's kind, which a ref update's closure walk reads from
        // the HEAD. Revert: promote without the metadata → the kind read errors → red.
        assert_eq!(objects.kind(&good_hash).expect("the recorded kind"), Some(ObjectType::Blob));

        // The direct writer records it too.
        let tree =
            forklift_core::builder::object::loose_object_builder::LooseObjectBuilder::build_tree(
                &forklift_core::model::tree_item::TreeItem::new(
                    String::new(),
                    String::new(),
                    forklift_core::enums::dir_entry_type::DirEntryType::Tree,
                ),
            );
        objects.put_verified(&tree.hash, &tree.content).expect("put a tree");
        assert_eq!(objects.kind(&tree.hash).expect("the recorded kind"), Some(ObjectType::Tree));
        assert_eq!(objects.kind(&fresh_absent()).expect("an absent key"), None);

        // Promotion is idempotent.
        assert_eq!(
            objects.verify_and_promote("lift-1", &good_hash).expect("retry"),
            PromoteOutcome::AlreadyPresent
        );

        // Signatures: created, idempotent, and a conflicting sidecar is refused.
        let parcel = "a".repeat(64);
        let sig_a = b"sidecar-a".to_vec();
        let sig_b = b"sidecar-b".to_vec();
        assert_eq!(objects.put_signature(&parcel, &sig_a).expect("sig"), SignatureOutcome::Created);
        assert_eq!(
            objects.put_signature(&parcel, &sig_a).expect("sig again"),
            SignatureOutcome::AlreadyPresent
        );
        assert_eq!(
            objects.put_signature(&parcel, &sig_b).expect("sig conflict"),
            SignatureOutcome::Conflict
        );
        assert_eq!(
            objects.get_signature(&parcel).expect("get sig").as_deref(),
            Some(sig_a.as_slice())
        );

        // A response body offloads to a presigned GET outside the object namespace.
        match objects.offload_response(b"a bundle".to_vec()).expect("offload") {
            OffloadedResponse::Url(url) => {
                assert!(url.contains(&format!("responses/{}/", config.warehouse_id)), "{}", url);
                assert!(!url.contains("/objects/"), "a response is never an object");
            }
            OffloadedResponse::Inline(_) => panic!("an offloading store hands out a URL"),
        }

        // discard_session sweeps staging; a promote after it is Missing (nothing staged, not
        // canonical for a brand-new hash).
        objects.discard_session("lift-1").expect("discard");
        let fresh = object_utils::hash_object_bytes(b"never staged");
        assert_eq!(
            objects.verify_and_promote("lift-1", &fresh).expect("post-discard"),
            PromoteOutcome::Missing
        );
    })
    .await
    .expect("the blocking assertions");
}

fn fresh_absent() -> String {
    object_utils::hash_object_bytes(b"an object no test ever stores")
}

/// A canonical object with no kind recorded, as an AWS format 2 warehouse's every object is, is
/// refused by the kind probe with an error naming its key, never read as present: a closure walk
/// over it fails rather than pass an object whose kind it cannot tell.
///
/// Revert: read a missing kind as `Ok(None)` or as any kind → red.
#[tokio::test(flavor = "multi_thread")]
async fn s3_an_object_with_no_recorded_kind_is_unreadable_not_present() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (s3, _dynamodb) = raw_clients(&config).await;
    let (objects, _refs) = build_stores(&config, bridge).await.expect("stores");
    let bare = object_utils::blob_bytes(b"written with no kind");
    let bare_hash = object_utils::hash_object_bytes(&bare);
    let key = format!("objects/{}/{}", config.warehouse_id, bare_hash);

    s3.put_object().bucket(&config.bucket).key(&key).body(bare.into()).send().await.expect("plant");

    tokio::task::spawn_blocking(move || {
        assert!(objects.exists(&bare_hash).expect("present"));
        let err = objects.kind(&bare_hash).expect_err("no kind recorded");
        assert!(err.contains(&key) && err.contains("forklift-kind"), "{}", err);
    })
    .await
    .expect("the blocking assertions");
}

/// The DoS-hardening review finding (C1): a staged object at or above
/// [`forklift_aws_lambda::aws::STREAMING_THRESHOLD_BYTES`] is never buffered whole —
/// `verify_and_promote` stream-hashes it through an incremental Blake3 hasher and promotes it
/// with a server-side `CopyObject` pinned to the exact bytes it hashed. This is the first time
/// that code path runs against real S3 (the unit tests in `s3.rs` exercise the pure
/// stream-hashing logic without AWS); it proves, over the real service: a corrupted large
/// object is discarded exactly as the small-object path discards one, a valid large object
/// promotes and reads back byte-identical (proof the `CopyObject`, not a buffered re-upload,
/// is what moved the bytes), and promotion stays idempotent.
#[tokio::test(flavor = "multi_thread")]
async fn s3_verify_and_promote_streams_large_staged_objects() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (s3, _dynamodb) = raw_clients(&config).await;
    let (objects, _refs) = build_stores(&config, bridge).await.expect("stores");
    let bucket = config.bucket.clone();

    // One byte over the streaming threshold: large enough to force the stream-hash +
    // CopyObject path this test exists to exercise, small enough (a few MiB) to keep the
    // test fast — the point is the code path, not the byte count.
    let size = (forklift_aws_lambda::aws::STREAMING_THRESHOLD_BYTES as usize) + 1;
    let good = object_utils::blob_bytes(&(0..size).map(|i| (i % 251) as u8).collect::<Vec<u8>>());
    let good_hash = object_utils::hash_object_bytes(&good);

    // Bytes that do NOT match the hash they are declared (staged) under — the large-object
    // analogue of `s3_verify_and_promote_gates_the_canonical_namespace`'s corrupt case.
    let mut wrong_content = good.clone();
    wrong_content[0] ^= 0xFF;
    let declared_hash =
        object_utils::hash_object_bytes(b"a declared hash the bytes will not match");

    let stage = |key: String, body: Vec<u8>| {
        let s3 = s3.clone();
        let bucket = bucket.clone();
        async move {
            s3.put_object()
                .bucket(bucket)
                .key(key)
                .body(body.into())
                .send()
                .await
                .expect("stage bytes");
        }
    };
    let staging = format!("staging/{}/lift-big", config.warehouse_id);
    // A client's presigned PUT can set any metadata on its staged copy; the promotion's copy must
    // replace it with the kind it read, never carry the client's word over.
    s3.put_object()
        .bucket(&bucket)
        .key(format!("{}/{}", staging, good_hash))
        .metadata("forklift-kind", "tree")
        .body(good.clone().into())
        .send()
        .await
        .expect("stage bytes");
    stage(format!("{}/{}", staging, declared_hash), wrong_content).await;

    tokio::task::spawn_blocking(move || {
        // The corrupt large object is discarded, never promoted, over the streaming path.
        match objects.verify_and_promote("lift-big", &declared_hash).expect("corrupt large") {
            PromoteOutcome::Corrupt { actual } => assert_ne!(actual, declared_hash),
            other => panic!("expected Corrupt, got {:?}", other),
        }
        assert!(!objects.exists(&declared_hash).expect("never canonical"));

        // The valid large object promotes via stream-hash + CopyObject, and the bytes at the
        // canonical key are exactly the ones staged.
        assert_eq!(
            objects.verify_and_promote("lift-big", &good_hash).expect("promote large"),
            PromoteOutcome::Promoted
        );
        assert!(objects.exists(&good_hash).expect("now canonical"));
        assert_eq!(objects.get(&good_hash).expect("read back").as_deref(), Some(good.as_slice()));
        // Revert: copy with the source's metadata (no `MetadataDirective::Replace`) → `tree`
        // → red.
        assert_eq!(objects.kind(&good_hash).expect("the recorded kind"), Some(ObjectType::Blob));

        // Idempotent, exactly like the small-object path.
        assert_eq!(
            objects.verify_and_promote("lift-big", &good_hash).expect("retry"),
            PromoteOutcome::AlreadyPresent
        );
    })
    .await
    .expect("the blocking assertions");
}

/// A staged blob or chunk core would not store is discarded, never promoted, over both paths of
/// the real store: a respelled blob or chunk read whole, a respelled blob streamed past the
/// threshold (judged once its hash verifies), and a chunk past the chunk ceiling (refused while it
/// streams). Each is `Malformed`, absent at its hash, and no longer staged; a respelling is
/// refused by `put_verified` as well.
#[tokio::test(flavor = "multi_thread")]
async fn s3_verify_and_promote_discards_an_object_core_would_not_store() {
    use forklift_core::builder::object::loose_object_builder::LooseObjectBuilder;
    use forklift_core::model::chunk::Chunk;

    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (s3, _dynamodb) = raw_clients(&config).await;
    let (objects, _refs) = build_stores(&config, bridge).await.expect("stores");

    // The version VLQ spelled overlong: the same object under a second hash.
    let respell = |bytes: Vec<u8>| [&[bytes[0] | 0x80, 0x00][..], &bytes[1..]].concat();
    let threshold = forklift_aws_lambda::aws::STREAMING_THRESHOLD_BYTES as usize;
    let chunk = |content: Vec<u8>| LooseObjectBuilder::build_chunk(&Chunk { content }).content;
    let cases = vec![
        ("small blob", respell(object_utils::blob_bytes(b"one meaning, one name"))),
        ("small chunk", respell(chunk(b"one meaning, one name".to_vec()))),
        ("streamed blob", respell(object_utils::blob_bytes(&vec![7u8; threshold + 1]))),
        ("streamed chunk past the chunk ceiling", chunk(vec![7u8; threshold + 1])),
    ];

    let staging = format!("staging/{}/lift-odd", config.warehouse_id);
    let mut hashes = Vec::new();
    for (what, bytes) in &cases {
        let hash = object_utils::hash_object_bytes(bytes);
        s3.put_object()
            .bucket(&config.bucket)
            .key(format!("{}/{}", staging, hash))
            .body(bytes.clone().into())
            .send()
            .await
            .expect(what);
        hashes.push((*what, hash));
    }
    let respelled = cases[0].1.clone();

    tokio::task::spawn_blocking(move || {
        for (what, hash) in &hashes {
            match objects.verify_and_promote("lift-odd", hash).expect(what) {
                PromoteOutcome::Malformed { .. } => {}
                other => panic!("{}: expected Malformed, got {:?}", what, other),
            }
            assert!(!objects.exists(hash).expect("exists"), "{}: promoted", what);
            assert_eq!(
                objects.verify_and_promote("lift-odd", hash).expect(what),
                PromoteOutcome::Missing,
                "{}: the staged copy is discarded",
                what
            );
        }

        let hash = object_utils::hash_object_bytes(&respelled);
        let err = objects.put_verified(&hash, &respelled).expect_err("a respelling");
        assert!(err.contains("not a well-formed object"), "{}", err);
        assert!(!objects.exists(&hash).expect("exists"));
    })
    .await
    .expect("the blocking assertions");
}

/// The verifier's store leaves a staged tree at or above the streaming threshold staged and
/// unpromoted, so a lift commit's store still finds it; that store judges it (here, malformed: its
/// body is not a tree's) and discards it.
///
/// Revert: drop the `Structured` arm's early return in `verify_and_promote` (or the store's
/// `holds_large_structured` flag) → the verifier's store discards it.
#[tokio::test(flavor = "multi_thread")]
async fn s3_the_verifier_store_leaves_a_large_tree_for_the_lift_commit() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (s3, _dynamodb) = raw_clients(&config).await;
    let (objects, _refs) = build_stores(&config, bridge.clone()).await.expect("stores");
    let (verifier_s3, _) = build_clients(&config).await.expect("clients");
    let verifier =
        S3ObjectStore::new(verifier_s3, config.bucket.clone(), config.warehouse_id.clone(), bridge)
            .expect("a store")
            .leaving_large_structured_staged();

    let body_len = forklift_aws_lambda::aws::STREAMING_THRESHOLD_BYTES;
    let mut tree = forklift_core::util::byte_utils::number_to_vlq_bytes(1);
    tree.extend(forklift_core::util::byte_utils::number_to_vlq_bytes(
        forklift_core::enums::object_type::ObjectType::Tree.get_code(),
    ));
    tree.extend(forklift_core::util::byte_utils::number_to_vlq_bytes(body_len));
    tree.push(0);
    tree.extend(vec![0u8; body_len as usize]);
    let hash = object_utils::hash_object_bytes(&tree);

    s3.put_object()
        .bucket(&config.bucket)
        .key(format!("staging/{}/lift-tree/{}", config.warehouse_id, hash))
        .body(tree.into())
        .send()
        .await
        .expect("stage the tree");

    tokio::task::spawn_blocking(move || {
        assert_eq!(
            verifier.verify_and_promote("lift-tree", &hash).expect("verifier"),
            PromoteOutcome::LeftStaged
        );
        assert!(!verifier.exists(&hash).expect("exists"), "promoted unparsed");

        match objects.verify_and_promote("lift-tree", &hash).expect("lift commit") {
            PromoteOutcome::Malformed { .. } => {}
            other => panic!("the lift commit's store: expected Malformed, got {:?}", other),
        }
        assert!(!objects.exists(&hash).expect("exists"));
    })
    .await
    .expect("the blocking assertions");
}

/// The full [`RefStore`] contract against real DynamoDB: the head CAS (committed / conflict
/// with the current head reported), enumeration, and the one-way trust door.
#[tokio::test(flavor = "multi_thread")]
async fn dynamo_ref_store_upholds_the_cas_and_the_trust_door() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (_objects, refs) = build_stores(&config, bridge).await.expect("stores");

    tokio::task::spawn_blocking(move || {
        let one = "1".repeat(64);
        let two = "2".repeat(64);

        // Unborn.
        assert_eq!(refs.get_head(PalletNamespace::User, "main").expect("get"), RefHead::Absent);
        assert_eq!(refs.default_pallet().expect("default"), "main");

        // A CAS naming a *non-None* `expected` head against a pallet that does not exist yet
        // (no item at all, not merely a different head) is a conflict reporting no current
        // head — not a special "missing item" case distinct from an ordinary CAS mismatch, and
        // never an error (the `UpdateItem` condition `#h = :old` simply cannot hold against an
        // item with no `head` attribute).
        // No office and no trust anchor exist yet on this warehouse, so every CAS below passes
        // `OfficePrecondition::NotConsumed` and `None` for the two new preconditions: the
        // office `ConditionCheck` is not built at all (`NotConsumed` is not `Unborn` — see
        // `OfficePrecondition`'s docs), while the anchor `ConditionCheck` is always built and
        // resolves to its "absent" mode.
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::User,
                "main",
                ExpectedHead::At(&one),
                &two,
                OfficePrecondition::NotConsumed,
                RedactionsPrecondition::NotConsumed,
                None,
                None,
                None,
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("cas against a genuinely missing item"),
            CasOutcome::Conflict { current: RefHead::Absent }
        );

        // Create, expecting no entry.
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::User,
                "main",
                ExpectedHead::Unborn,
                &one,
                OfficePrecondition::NotConsumed,
                RedactionsPrecondition::NotConsumed,
                None,
                None,
                None,
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("create"),
            CasOutcome::Committed
        );
        assert_eq!(
            refs.get_head(PalletNamespace::User, "main").expect("get").live(),
            Some(one.as_str())
        );

        // A replay expecting no entry now conflicts, reporting the current head.
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::User,
                "main",
                ExpectedHead::Unborn,
                &two,
                OfficePrecondition::NotConsumed,
                RedactionsPrecondition::NotConsumed,
                None,
                None,
                None,
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("replay"),
            CasOutcome::Conflict { current: RefHead::Live(one.clone()) }
        );

        // A fast-forward from the right expected commits.
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::User,
                "main",
                ExpectedHead::At(&one),
                &two,
                OfficePrecondition::NotConsumed,
                RedactionsPrecondition::NotConsumed,
                None,
                None,
                None,
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("ff"),
            CasOutcome::Committed
        );

        // A stale expected conflicts, again reporting the actual head.
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::User,
                "main",
                ExpectedHead::At(&one),
                &one,
                OfficePrecondition::NotConsumed,
                RedactionsPrecondition::NotConsumed,
                None,
                None,
                None,
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("stale"),
            CasOutcome::Conflict { current: RefHead::Live(two.clone()) }
        );

        // A meta pallet lives in the same partition without colliding, and enumeration returns
        // both, qualified. This is the office pallet itself, so no separate office
        // `ConditionCheck` is built regardless of what `office_head` names (the FORK-95 design
        // memo: "no two actions may target the same item").
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::Meta,
                "office",
                ExpectedHead::Unborn,
                &one,
                OfficePrecondition::NotConsumed,
                RedactionsPrecondition::NotConsumed,
                None,
                None,
                None,
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("office"),
            CasOutcome::Committed
        );
        let mut listed: Vec<(String, String)> = refs
            .list_refs()
            .expect("list")
            .live
            .into_iter()
            .map(|(pallet_ref, head)| (pallet_ref.to_wire(), head))
            .collect();
        listed.sort();
        assert_eq!(
            listed,
            vec![("@office".to_string(), one.clone()), ("main".to_string(), two.clone()),]
        );

        // The one-way trust door: established, idempotent, then refused for a different anchor.
        let anchor = TrustAnchorDto {
            genesis: one.clone(),
            enabled_at: 1_780_000_000,
            boundary: vec![two.clone()],
            prior_genesis: None,
            adopts: None,
        }
        .to_anchor();

        assert!(refs.get_trust().expect("no trust yet").is_none());

        // An anchor write whose seal is not the one stored is refused on it, and writes nothing.
        let stale = SealLift {
            sealed: r#"{"version":1,"state":"sealed","token":"never stored","sealed_until":1}"#,
            lifted: "{}",
        };
        assert_eq!(
            refs.put_trust_if_absent(
                &anchor,
                stale,
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("refused"),
            TrustOutcome::SealMoved
        );
        assert!(refs.get_trust().expect("still no trust").is_none());

        let seal = seals::plant_seal(&refs, &request_token());
        assert_eq!(
            refs.put_trust_if_absent(
                &anchor,
                seal.lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &forklift_aws_lambda::reissue::request_token()
            )
            .expect("plant"),
            TrustOutcome::Established
        );
        // A re-issue under a fresh token, after the first attempt landed: the anchor's condition
        // and the seal's both fail, and the anchor's position, first, decides.
        assert_eq!(
            refs.put_trust_if_absent(
                &anchor,
                seal.lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &forklift_aws_lambda::reissue::request_token()
            )
            .expect("idempotent"),
            TrustOutcome::AlreadyIdentical
        );

        let different = TrustAnchorDto {
            genesis: two.clone(),
            enabled_at: 1_780_000_001,
            boundary: vec![],
            prior_genesis: None,
            adopts: None,
        }
        .to_anchor();
        assert_eq!(
            refs.put_trust_if_absent(
                &different,
                seals::plant_seal(&refs, &request_token()).lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &forklift_aws_lambda::reissue::request_token()
            )
            .expect("conflict"),
            TrustOutcome::Conflict
        );

        // The stored anchor round-trips, decoded value and bytes alike.
        let (read, read_bytes) = refs.get_trust().expect("read trust").expect("present");
        assert_eq!(read.genesis, one);
        assert_eq!(read.boundary, vec![two.clone()]);
        assert_eq!(
            read_bytes,
            serde_json::to_string(&TrustAnchorDto::from(&read)).expect("re-encode for comparison"),
            "the bytes get_trust returns must be exactly what compare_and_set_head's anchor \
            precondition would compare against"
        );

        // replace_trust is the sanctioned overwrite — and, since FORK-95 slice 4, a conditional
        // one: it names the incumbent bytes it replaces and the office head it lands against.
        let office_head =
            refs.get_head(PalletNamespace::Meta, OFFICE_PALLET_NAME).expect("read the office head");
        assert_eq!(
            refs.replace_trust(
                &different,
                &read_bytes,
                office_head.live(),
                seals::plant_seal(&refs, &request_token()).lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("replace"),
            TrustWriteOutcome::Replaced
        );
        assert_eq!(refs.get_trust().expect("re-read").expect("present").0.genesis, two);
    })
    .await
    .expect("the blocking assertions");
}

/// FORK-95 slice 2's *new* commit preconditions — the office and anchor `ConditionCheck`s
/// [`DynamoRefStore::compare_and_set_head`] folds into the transaction alongside the pallet's
/// own head — exercised against **real** DynamoDB rather than the in-memory fake. Every other
/// CAS in this suite runs on a fresh warehouse with neither an office pallet nor a trust anchor,
/// so it passes `None, None` and never builds either `ConditionCheck` at all; `tests/protocol.rs`
/// already covers the same outcomes against `MemoryRefStore` through `Head::ref_update`, in
/// Rust, by construction. Neither proves what this test proves: that `classify_cancellation`'s
/// *positional* reading of `TransactionCanceledException::cancellation_reasons()` matches what
/// DynamoDB actually returns for the order `compare_and_set_head` requests actions in (pallet
/// `Update` at position 0, the office `ConditionCheck` at position 1 when built, the anchor
/// `ConditionCheck` last). A backend
/// that did not preserve that ordering would still pass every fake-backed test in this crate and
/// would silently attribute a moved office to the pallet, or a moved anchor to the office.
#[tokio::test(flavor = "multi_thread")]
async fn dynamo_ref_store_attributes_a_moved_precondition_to_its_position() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (_objects, refs) = build_stores(&config, bridge).await.expect("stores");

    tokio::task::spawn_blocking(move || {
        let office_o1 = "a".repeat(64);
        let office_o2 = "b".repeat(64);
        let main_m1 = "c".repeat(64);
        let main_m2 = "d".repeat(64);
        let side_s1 = "e".repeat(64);
        let side_s2 = "f".repeat(64);
        let genesis_g1 = "1".repeat(64);
        let genesis_g2 = "2".repeat(64);

        // Provision an office pallet and a trust anchor — the precondition every other CAS in
        // this suite runs without, and the reason those calls never build either new
        // `ConditionCheck`.
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::Meta,
                OFFICE_PALLET_NAME,
                ExpectedHead::Unborn,
                &office_o1,
                OfficePrecondition::NotConsumed,
                RedactionsPrecondition::NotConsumed,
                None,
                None,
                None,
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token(),
            )
            .expect("plant the office"),
            CasOutcome::Committed
        );

        let anchor_v1 = TrustAnchorDto {
            genesis: genesis_g1.clone(),
            enabled_at: 1_780_000_000,
            boundary: vec![],
            prior_genesis: None,
            adopts: None,
        }
        .to_anchor();
        assert_eq!(
            refs.put_trust_if_absent(
                &anchor_v1,
                seals::plant_seal(&refs, &request_token()).lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &forklift_aws_lambda::reissue::request_token()
            )
            .expect("plant trust"),
            TrustOutcome::Established
        );
        let (_decoded, bytes_a1) = refs.get_trust().expect("read trust").expect("present");

        // 1. Matching preconditions commit: create `main`, conditioned on the office head and
        // anchor bytes exactly as stored.
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::User,
                "main",
                ExpectedHead::Unborn,
                &main_m1,
                OfficePrecondition::At(&office_o1),
                RedactionsPrecondition::NotConsumed,
                Some(&bytes_a1),
                None,
                refs.get_item(ItemKey::TrustSeal).expect("read the trust seal").as_deref(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token(),
            )
            .expect("create main under matching preconditions"),
            CasOutcome::Committed
        );

        // 2. Move the office head after the snapshot above, then commit `main` with the now-stale
        // `office_head`. `main`'s own expected head still holds (`main_m1`) — position 0 passes —
        // so the only failing condition is the office `ConditionCheck` at position 1 (`main` is
        // not `@office`, so a separate office check IS built here). The anchor is untouched and
        // still matches, so a misreading of position 1 as the anchor's position — or vice versa —
        // would surface as the wrong variant, not merely the wrong `current`.
        //
        // Moving `@office` itself is necessarily a single-item CAS: the target IS the office
        // pallet, so no separate office `ConditionCheck` is built for it — DynamoDB refuses two
        // actions on the same item, and the pallet `Update`'s own condition already pins that
        // exact item. The anchor `ConditionCheck` is still always built, though, so its bytes must
        // still be supplied and correct here.
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::Meta,
                OFFICE_PALLET_NAME,
                ExpectedHead::At(&office_o1),
                &office_o2,
                OfficePrecondition::NotConsumed,
                RedactionsPrecondition::NotConsumed,
                Some(&bytes_a1),
                None,
                refs.get_item(ItemKey::TrustSeal).expect("read the trust seal").as_deref(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token(),
            )
            .expect("move the office"),
            CasOutcome::Committed
        );

        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::User,
                "main",
                ExpectedHead::At(&main_m1),
                &main_m2,
                OfficePrecondition::At(&office_o1), // stale: the office moved to office_o2 just above
                RedactionsPrecondition::NotConsumed,
                Some(&bytes_a1),
                None,
                refs.get_item(ItemKey::TrustSeal).expect("read the trust seal").as_deref(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token(),
            )
            .expect("stale office precondition"),
            CasOutcome::OfficeMoved { current: Some(office_o2.clone()) }
        );
        // The transaction is all-or-nothing: `main` did not move.
        assert_eq!(
            refs.get_head(PalletNamespace::User, "main").expect("get").live(),
            Some(main_m1.as_str())
        );

        // 3. Replace the trust anchor, then commit `main` with the now-stale anchor bytes but the
        // now-*current* office head. Position 0 and position 1 both pass this time; only the
        // anchor `ConditionCheck` — the last position — fails, proving `AnchorMoved` is read from
        // the last slot rather than conflated with the office slot immediately before it.
        let anchor_v2 = TrustAnchorDto {
            genesis: genesis_g2.clone(),
            enabled_at: 1_780_000_001,
            boundary: vec![genesis_g1.clone()],
            prior_genesis: Some(genesis_g1.clone()),
            adopts: Some(office_o1.clone()),
        }
        .to_anchor();
        let office_now =
            refs.get_head(PalletNamespace::Meta, OFFICE_PALLET_NAME).expect("read the office head");
        assert_eq!(
            refs.replace_trust(
                &anchor_v2,
                &bytes_a1,
                office_now.live(),
                seals::plant_seal(&refs, &request_token()).lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("replace trust"),
            TrustWriteOutcome::Replaced
        );
        let (_decoded, bytes_a2) = refs.get_trust().expect("read trust").expect("present");
        assert_ne!(bytes_a1, bytes_a2, "the replacement actually changed the stored bytes");

        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::User,
                "main",
                ExpectedHead::At(&main_m1),
                &main_m2,
                OfficePrecondition::At(&office_o2), // current: matches
                RedactionsPrecondition::NotConsumed,
                Some(&bytes_a1), // stale: the anchor was replaced just above
                None,
                refs.get_item(ItemKey::TrustSeal).expect("read the trust seal").as_deref(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token(),
            )
            .expect("stale anchor precondition"),
            CasOutcome::AnchorMoved
        );
        assert_eq!(
            refs.get_head(PalletNamespace::User, "main").expect("get").live(),
            Some(main_m1.as_str()),
            "still uncommitted"
        );

        // 4. An unrelated pallet moving under matching preconditions must not refuse `main`'s own
        // commit, which never names it — `side` is created and moved here, immediately before
        // `main`'s own successful commit, and does not stand in its way.
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::User,
                "side",
                ExpectedHead::Unborn,
                &side_s1,
                OfficePrecondition::At(&office_o2),
                RedactionsPrecondition::NotConsumed,
                Some(&bytes_a2),
                None,
                refs.get_item(ItemKey::TrustSeal).expect("read the trust seal").as_deref(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token(),
            )
            .expect("create side"),
            CasOutcome::Committed
        );
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::User,
                "side",
                ExpectedHead::At(&side_s1),
                &side_s2,
                OfficePrecondition::At(&office_o2),
                RedactionsPrecondition::NotConsumed,
                Some(&bytes_a2),
                None,
                refs.get_item(ItemKey::TrustSeal).expect("read the trust seal").as_deref(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token(),
            )
            .expect("move side"),
            CasOutcome::Committed
        );
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::User,
                "main",
                ExpectedHead::At(&main_m1),
                &main_m2,
                OfficePrecondition::At(&office_o2),
                RedactionsPrecondition::NotConsumed,
                Some(&bytes_a2),
                None,
                refs.get_item(ItemKey::TrustSeal).expect("read the trust seal").as_deref(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token(),
            )
            .expect("main commits under matching preconditions despite side's concurrent moves"),
            CasOutcome::Committed
        );

        // 5. A moved pallet head is still attributed to the pallet itself — position 0 — when the
        // office and anchor both match, so position 0 is not being read for the wrong thing.
        // `main` is now at `main_m2`; retry with the stale `main_m1` expectation and otherwise
        // fully current preconditions.
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::User,
                "main",
                ExpectedHead::At(&main_m1),
                &main_m2,
                OfficePrecondition::At(&office_o2),
                RedactionsPrecondition::NotConsumed,
                Some(&bytes_a2),
                None,
                refs.get_item(ItemKey::TrustSeal).expect("read the trust seal").as_deref(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token(),
            )
            .expect("stale pallet-head precondition, office and anchor both current"),
            CasOutcome::Conflict { current: RefHead::Live(main_m2.clone()) }
        );
    })
    .await
    .expect("the blocking assertions");
}

/// FORK-95 slice 4: the anchor write's own two preconditions are attributed to *their*
/// positions, against real DynamoDB.
///
/// This is the companion to `dynamo_ref_store_attributes_a_moved_precondition_to_its_position`
/// and it exists because the two transactions this store issues **order their preconditions
/// differently**. In a ref-update commit position 0 is the target pallet's head; in an anchor
/// write position 0 is the trust anchor and position 1 the office head. A classifier that had
/// been written against the first transaction's layout — the natural thing to do when the
/// second one arrived — would report a moved *pallet* for a re-genesis that lost its race, a
/// `409` naming a pallet the request never mentioned. Nothing in the Rust types prevents that;
/// only the layout the transaction is built with does, and only a real backend can confirm
/// DynamoDB returns cancellation reasons in the order this store pushes actions.
///
/// `MemoryRefStore` cannot prove any of this: it evaluates the two preconditions as ordinary
/// `if` statements under a mutex and has no positional reason list at all.
#[tokio::test(flavor = "multi_thread")]
async fn dynamo_ref_store_attributes_the_anchor_writes_preconditions_to_their_positions() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (_objects, refs) = build_stores(&config, bridge).await.expect("stores");

    tokio::task::spawn_blocking(move || {
        let office_o1 = "1".repeat(64);
        let office_o2 = "2".repeat(64);
        let genesis_g1 = "3".repeat(64);
        let genesis_g2 = "4".repeat(64);
        let genesis_g3 = "5".repeat(64);

        // Setup: an incumbent anchor, and an office pallet at `office_o1`.
        let anchor_v1 = TrustAnchorDto {
            genesis: genesis_g1.clone(),
            enabled_at: 1_780_000_000,
            boundary: vec![],
            prior_genesis: None,
            adopts: None,
        }
        .to_anchor();

        assert_eq!(
            refs.put_trust_if_absent(
                &anchor_v1,
                seals::plant_seal(&refs, &request_token()).lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &forklift_aws_lambda::reissue::request_token()
            )
            .expect("plant anchor"),
            TrustOutcome::Established
        );
        let (_decoded, bytes_a1) = refs.get_trust().expect("read trust").expect("present");

        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::Meta,
                OFFICE_PALLET_NAME,
                ExpectedHead::Unborn,
                &office_o1,
                OfficePrecondition::NotConsumed,
                RedactionsPrecondition::NotConsumed,
                Some(&bytes_a1),
                None,
                refs.get_item(ItemKey::TrustSeal).expect("read the trust seal").as_deref(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token(),
            )
            .expect("lift office to o1"),
            CasOutcome::Committed
        );

        let re_genesis = |genesis: &str, adopts: &str| {
            TrustAnchorDto {
                genesis: genesis.to_string(),
                enabled_at: 1_780_000_001,
                boundary: vec![genesis_g1.clone()],
                prior_genesis: Some(genesis_g1.clone()),
                adopts: Some(adopts.to_string()),
            }
            .to_anchor()
        };

        // 1. A stale *anchor* precondition — position 0 — with the office head current. Only
        // position 0 fails, and it must be read as the anchor rather than as anything the
        // ref-update layout would put there.
        assert_eq!(
            refs.replace_trust(
                &re_genesis(&genesis_g2, &office_o1),
                &"0".repeat(64), // never the stored bytes
                Some(&office_o1),
                seals::plant_seal(&refs, &request_token()).lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token(),
            )
            .expect("stale anchor precondition"),
            TrustWriteOutcome::AnchorMoved { current: Some(bytes_a1.clone()) },
            "the refusal must carry the incumbent's actual stored bytes, read off ALL_OLD"
        );
        let (_still, bytes_now) = refs.get_trust().expect("re-read").expect("present");
        assert_eq!(bytes_now, bytes_a1, "a refused write must not have landed");

        // 2. A stale *office* precondition — position 1 — with the anchor current. Only
        // position 1 fails, and it must not be conflated with position 0's anchor.
        assert_eq!(
            refs.replace_trust(
                &re_genesis(&genesis_g2, &office_o2),
                &bytes_a1,
                Some(&office_o2), // stale: the office is still at o1
                seals::plant_seal(&refs, &request_token()).lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token(),
            )
            .expect("stale office precondition"),
            TrustWriteOutcome::OfficeMoved { current: Some(office_o1.clone()) },
            "the refusal must carry the office pallet's actual current head"
        );
        let (_still, bytes_now) = refs.get_trust().expect("re-read").expect("present");
        assert_eq!(bytes_now, bytes_a1, "a refused write must not have landed");

        // 3. Anchor and office current, the seal not the one stored: only the seal's condition,
        // pushed last, fails, and it must be read as the seal's.
        let stale = SealLift {
            sealed: r#"{"version":1,"state":"sealed","token":"never stored","sealed_until":1}"#,
            lifted: "{}",
        };
        assert_eq!(
            refs.replace_trust(
                &re_genesis(&genesis_g2, &office_o1),
                &bytes_a1,
                Some(&office_o1),
                stale,
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("stale seal precondition"),
            TrustWriteOutcome::SealMoved
        );
        let (_still, bytes_now) = refs.get_trust().expect("re-read").expect("present");
        assert_eq!(bytes_now, bytes_a1, "a refused write must not have landed");

        // 4. Every precondition current: the re-genesis lands. Without this the refusals above
        // are also satisfied by a store that refuses everything.
        let seal = seals::plant_seal(&refs, &request_token());
        assert_eq!(
            refs.replace_trust(
                &re_genesis(&genesis_g2, &office_o1),
                &bytes_a1,
                Some(&office_o1),
                seal.lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("every precondition current"),
            TrustWriteOutcome::Replaced
        );
        let (decoded_v2, bytes_a2) = refs.get_trust().expect("re-read").expect("present");
        assert_eq!(decoded_v2.genesis, genesis_g2);
        assert_ne!(bytes_a2, bytes_a1, "the write actually changed the stored bytes");

        // 5. Re-issuing the *same* re-genesis, seal lift included, under a fresh token, against the
        // anchor it already planted is idempotent, not a conflict: the anchor precondition fails
        // (the incumbent is no longer `bytes_a1`) and so does the seal's (the write lifted it), but
        // the incumbent is exactly what this call would write. Against real DynamoDB because the
        // comparison is on the bytes DynamoDB actually stored and returned through `ALL_OLD`, which
        // no fake can establish.
        assert_eq!(
            refs.replace_trust(
                &re_genesis(&genesis_g2, &office_o1),
                &bytes_a1,
                Some(&office_o1),
                seal.lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("re-issue of an already-planted anchor"),
            TrustWriteOutcome::AlreadyIdentical
        );

        // 6. An unrelated pallet moving must not refuse the anchor write — this transaction
        // names the trust item and the office item, and nothing else in the warehouse.
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::User,
                "main",
                ExpectedHead::Unborn,
                &"6".repeat(64),
                OfficePrecondition::At(&office_o1),
                RedactionsPrecondition::NotConsumed,
                Some(&bytes_a2),
                None,
                refs.get_item(ItemKey::TrustSeal).expect("read the trust seal").as_deref(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token(),
            )
            .expect("lift an unrelated pallet"),
            CasOutcome::Committed
        );
        assert_eq!(
            refs.replace_trust(
                &re_genesis(&genesis_g3, &office_o1),
                &bytes_a2,
                Some(&office_o1),
                seals::plant_seal(&refs, &request_token()).lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("an unrelated pallet's move must not refuse the anchor write"),
            TrustWriteOutcome::Replaced
        );
    })
    .await
    .expect("the blocking assertions");
}

#[path = "support/tombstones.rs"]
mod tombstones;

/// The tombstone contract (`support/tombstones.rs`) against the real conditional writes: a delete
/// keeps the item, so a creation conditioned on the item's absence refuses it, and only a
/// re-creation conditioned on the tombstone lifts it back.
#[tokio::test(flavor = "multi_thread")]
async fn dynamo_ref_store_upholds_the_tombstone_contract() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (_objects, refs) = build_stores(&config, bridge).await.expect("stores");

    tokio::task::spawn_blocking(move || tombstones::upholds_the_tombstone_contract(&refs))
        .await
        .expect("the blocking assertions");
}

/// DynamoDB stores exactly the items the current AWS format's fixture froze on the memory store:
/// the same warehouse, written through `DynamoRefStore`, then read back raw. Without this the
/// fixture would freeze only the fake's mapping, which could drift from the items DynamoDB holds.
#[tokio::test(flavor = "multi_thread")]
async fn dynamo_ref_store_writes_the_frozen_aws_items() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (_objects, refs) = build_stores(&config, bridge).await.expect("stores");
    tokio::task::spawn_blocking(move || aws_items::populate(&refs))
        .await
        .expect("the fixture warehouse");

    let (_raw_s3, raw_dynamo) = raw_clients(&config).await;
    let queried = raw_dynamo
        .query()
        .table_name(&config.table)
        .key_condition_expression("wh = :wh")
        .expression_attribute_values(
            ":wh",
            aws_sdk_dynamodb::types::AttributeValue::S(config.warehouse_id.clone()),
        )
        .consistent_read(true)
        .send()
        .await
        .expect("query the warehouse's items");
    assert!(queried.last_evaluated_key().is_none(), "the fixture warehouse fits one page");

    let mut stored = Vec::new();
    for item in queried.items() {
        let entity =
            item.get("entity").and_then(|value| value.as_s().ok()).expect("a sort key").clone();
        for (attribute, value) in item {
            if attribute == "wh" || attribute == "entity" {
                continue;
            }
            let value = value.as_s().unwrap_or_else(|_| {
                panic!("{} {} is not a string: {:?}", entity, attribute, value)
            });
            stored.push((entity.clone(), attribute.clone(), value.clone()));
        }
    }
    stored.sort();

    assert_eq!(
        stored,
        aws_items::frozen_items(),
        "DynamoDB stores other items than AWS format {}'s fixture froze on the memory store",
        AWS_FORMAT
    );
}

/// The chunk deletion's items over real DynamoDB: a write of several items is one transaction,
/// refused whole when any one of them moved, and a head commit conditioned on the fence it read is
/// refused once the fence moved, the fence's absence included. A census frozen once stays the first
/// one written. The memory fake compares `Option`s, which says nothing of how DynamoDB evaluates a
/// `Put` on absence or a `ConditionCheck` on a state.
#[tokio::test(flavor = "multi_thread")]
async fn dynamo_ref_store_writes_the_chunk_items_whole_and_fences_head_commits_on_them() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (objects, refs) = build_stores(&config, bridge).await.expect("stores");

    tokio::task::spawn_blocking(move || {
        let fence = || format::gate(&refs).expect("format gate");
        let write = |writes: &[ItemWrite<'_>]| refs.put_items(writes, &fence()).expect("write");
        let commit = |name: &str, chunk_fence: Option<&str>| refs.compare_and_set_head(
            PalletNamespace::User, name, ExpectedHead::Unborn, &"1".repeat(64), OfficePrecondition::NotConsumed,
            RedactionsPrecondition::NotConsumed, None, chunk_fence, None, &fence(), &request_token(),
        ).expect("commit");

        assert_eq!(commit("before", None), CasOutcome::Committed, "no fence, read as none");

        let ledger = r#"{"version":1,"recipes":{}}"#;
        let announced = r#"{"version":1,"round":1,"phase":"announced","started":0,"recipes":[],"lease_until":null}"#;
        assert_eq!(write(&[
            ItemWrite { key: ItemKey::ChunkLedger, state: ledger, expected: None },
            ItemWrite { key: ItemKey::ChunkFence, state: announced, expected: None },
        ]), RedactionWrite::Written);
        assert_eq!(refs.get_item(ItemKey::ChunkLedger).expect("read").as_deref(), Some(ledger));
        assert_eq!(refs.get_item(ItemKey::ChunkFence).expect("read").as_deref(), Some(announced));

        // One of the two moved: neither is written.
        let census = r#"{"version":1,"round":1,"phase":"census","started":0,"recipes":[],"lease_until":null}"#;
        assert_eq!(write(&[
            ItemWrite { key: ItemKey::ChunkLedger, state: "{}", expected: Some(ledger) },
            ItemWrite { key: ItemKey::ChunkFence, state: census, expected: Some("{}") },
        ]), RedactionWrite::Moved);
        assert_eq!(refs.get_item(ItemKey::ChunkLedger).expect("read").as_deref(), Some(ledger));

        assert_eq!(commit("absent", None), CasOutcome::ChunkFenceMoved, "read as none, the fence is there now");
        assert_eq!(commit("other", Some(census)), CasOutcome::ChunkFenceMoved);
        assert_eq!(commit("held", Some(announced)), CasOutcome::Committed);

        assert!(objects.work_create("chunks/census-1-final", b"first").expect("create"));
        assert!(!objects.work_create("chunks/census-1-final", b"second").expect("create"));
        assert_eq!(objects.work_get("chunks/census-1-final").expect("read").as_deref(), Some(&b"first"[..]));
    })
    .await
    .expect("the chunk items");
}

#[path = "support/aws_items.rs"]
mod aws_items;
use aws_items::seals;

/// FORK-486: a withheld item over real DynamoDB whose `state` is missing or not a string refuses
/// the listing and a read of that item as `withheld_damaged`, never listed or read as absent,
/// which would serve content its host withholds.
/// Mutation: read such an item as absent in `get_item`, or drop its row from `list_withheld` → red.
#[tokio::test(flavor = "multi_thread")]
async fn dynamo_ref_store_refuses_a_withheld_item_with_no_readable_state() {
    use aws_sdk_dynamodb::types::AttributeValue;

    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;
    let (_raw_s3, raw_dynamo) = raw_clients(&config).await;
    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (_s3, dynamo) = build_clients(&config).await.expect("clients");
    let hash = "2".repeat(64);

    for (shape, state) in
        [("no state", None), ("a number state", Some(AttributeValue::N("1".to_string())))]
    {
        let warehouse = unique("withheld-damaged");
        let mut put = raw_dynamo
            .put_item()
            .table_name(&config.table)
            .item("wh", AttributeValue::S(warehouse.clone()))
            .item("entity", AttributeValue::S(format!("withheld#{}", hash)));
        if let Some(state) = state {
            put = put.item("state", state);
        }
        put.send().await.expect("plant a damaged withheld item");

        let refs = DynamoRefStore::new(
            dynamo.clone(),
            config.table.clone(),
            warehouse.clone(),
            "main".to_string(),
            bridge.clone(),
        );
        let hash = hash.clone();

        tokio::task::spawn_blocking(move || {
            let damaged = |refused: &str| {
                forklift_core::error::frames_code(
                    refused,
                    forklift_core::error::RefusalCode::WithheldDamaged,
                )
            };

            let listed = forklift_aws_lambda::withheld::list(&refs).expect_err(shape);
            assert!(damaged(&listed), "list, {}: {}", shape, listed);

            let read = refs.get_item(ItemKey::Withheld(&hash)).expect_err(shape);
            assert!(damaged(&read), "get, {}: {}", shape, read);

            let together = refs
                .get_items_together([ItemKey::Withheld(&hash), ItemKey::WithheldWitness(&hash)])
                .expect_err(shape);
            assert!(damaged(&together), "transactional read, {}: {}", shape, together);
        })
        .await
        .expect("the reads");
    }
}

/// FORK-483: a pallet item over real DynamoDB that carries neither attribute, both, or a value
/// that is not a string holding an object hash refuses every read of it as `tombstones_damaged`:
/// `get_head` of that pallet and the listing of all of them, never live, absent or left out.
/// Mutation: list such an item as absent → the listing reads → red.
#[tokio::test(flavor = "multi_thread")]
async fn dynamo_ref_store_refuses_a_damaged_pallet_item_on_every_read() {
    use aws_sdk_dynamodb::types::AttributeValue;

    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;
    let (_raw_s3, raw_dynamo) = raw_clients(&config).await;
    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (_s3, dynamo) = build_clients(&config).await.expect("clients");
    let hash = "1".repeat(64);

    let shapes: Vec<(&str, Vec<(&str, AttributeValue)>)> = vec![
        ("neither", vec![]),
        (
            "both",
            vec![
                ("head", AttributeValue::S(hash.clone())),
                ("deleted_head", AttributeValue::S(hash.clone())),
            ],
        ),
        ("a number tombstone", vec![("deleted_head", AttributeValue::N("1".to_string()))]),
        ("a short head", vec![("head", AttributeValue::S("abc".to_string()))]),
    ];

    for (shape, attributes) in shapes {
        let warehouse = unique("damaged");
        let refs = DynamoRefStore::new(
            dynamo.clone(),
            config.table.clone(),
            warehouse.clone(),
            "main".to_string(),
            bridge.clone(),
        );
        // Taken while the warehouse is new, so the writes below are fenced as its first.
        let fence = tokio::task::spawn_blocking(move || {
            format::gate(&refs).expect("a new warehouse is served")
        })
        .await
        .expect("the gate");
        let planted = attributes.clone();
        let mut put = raw_dynamo
            .put_item()
            .table_name(&config.table)
            .item("wh", AttributeValue::S(warehouse.clone()))
            .item("entity", AttributeValue::S("pallet#gone".to_string()));
        for (name, value) in attributes {
            put = put.item(name, value);
        }
        put.send().await.expect("plant a damaged pallet item");

        let refs = DynamoRefStore::new(
            dynamo.clone(),
            config.table.clone(),
            warehouse.clone(),
            "main".to_string(),
            bridge.clone(),
        );
        let shape = shape.to_string();
        let hash = hash.clone();

        tokio::task::spawn_blocking(move || {
            let read = refs.get_head(PalletNamespace::User, "gone").expect_err(&shape);
            assert!(
                forklift_core::error::frames_code(
                    &read,
                    forklift_core::error::RefusalCode::TombstonesDamaged
                ),
                "{}: {}",
                shape,
                read
            );

            let listed = refs.list_refs().map(|_| ()).expect_err(&shape);
            assert!(
                forklift_core::error::frames_code(
                    &listed,
                    forklift_core::error::RefusalCode::TombstonesDamaged
                ),
                "{}: {}",
                shape,
                listed
            );

            // An item that carries a head the caller read before the damage must not move: a
            // move and a delete conditioned on that head are refused as the damage.
            if shape == "both" {
                let moved = refs
                    .compare_and_set_head(
                        PalletNamespace::User,
                        "gone",
                        ExpectedHead::At(&hash),
                        &"2".repeat(64),
                        OfficePrecondition::NotConsumed,
                        RedactionsPrecondition::NotConsumed,
                        None,
                        None,
                        None,
                        &fence,
                        &request_token(),
                    )
                    .expect_err("a move over both");
                assert!(
                    forklift_core::error::frames_code(
                        &moved,
                        forklift_core::error::RefusalCode::TombstonesDamaged
                    ),
                    "move: {}",
                    moved
                );

                let deleted = refs
                    .delete_head(
                        PalletNamespace::User,
                        "gone",
                        &hash,
                        OfficePrecondition::NotConsumed,
                        None,
                        &fence,
                        &request_token(),
                    )
                    .expect_err("a delete over both");
                assert!(
                    forklift_core::error::frames_code(
                        &deleted,
                        forklift_core::error::RefusalCode::TombstonesDamaged
                    ),
                    "delete: {}",
                    deleted
                );
            }
        })
        .await
        .expect("the reads");

        let item = raw_dynamo
            .get_item()
            .table_name(&config.table)
            .key("wh", AttributeValue::S(warehouse.clone()))
            .key("entity", AttributeValue::S("pallet#gone".to_string()))
            .consistent_read(true)
            .send()
            .await
            .expect("read the item back")
            .item
            .expect("the item stays");
        for (name, value) in planted {
            assert_eq!(
                item.get(name),
                Some(&value),
                "the damaged item is left as it was: {}",
                name
            );
        }
    }
}

/// The format item over real DynamoDB: the stamp a new warehouse's first write records, the fence
/// a mark trips, the operator's compare-and-set, and the scan `--all` lists warehouses by. The
/// memory fake evaluates each of these as an `Option` comparison, which says nothing about how
/// DynamoDB evaluates a `Put` on absence or a `ConditionCheck` on a state, cancels the transaction,
/// and hands back the item.
#[tokio::test(flavor = "multi_thread")]
async fn dynamo_ref_store_records_and_fences_the_warehouse_format() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let unstamped = unique("warehouse");
    let (_raw_s3, raw_dynamo) = raw_clients(&config).await;
    raw_dynamo
        .put_item()
        .table_name(&config.table)
        .item("wh", aws_sdk_dynamodb::types::AttributeValue::S(unstamped.clone()))
        .item("entity", aws_sdk_dynamodb::types::AttributeValue::S("pallet#main".to_string()))
        .item("head", aws_sdk_dynamodb::types::AttributeValue::S("1".repeat(64)))
        .send()
        .await
        .expect("plant a pallet with no format beside it");

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (_s3, dynamo) = build_clients(&config).await.expect("clients");
    let (_objects, refs) = build_stores(&config, bridge.clone()).await.expect("stores");
    let unstamped_refs = DynamoRefStore::new(
        dynamo.clone(),
        config.table.clone(),
        unstamped.clone(),
        "main".to_string(),
        bridge.clone(),
    );
    let warehouse = config.warehouse_id.clone();
    let table = config.table.clone();

    tokio::task::spawn_blocking(move || {
        let one = "1".repeat(64);
        let two = "2".repeat(64);
        let current = AWS_FORMAT.to_string();
        // A live lease on a step this build's chain does not do: refused with a 409.
        let mark = format!(
            "{}>{} operator 0 {}",
            AWS_FORMAT,
            AWS_FORMAT + 1,
            format::epoch_now() + format::MARK_LEASE
        );
        let lift = |fence: &FormatFence, expected: ExpectedHead, to: &str| {
            refs.compare_and_set_head(
                PalletNamespace::User,
                "main",
                expected,
                to,
                OfficePrecondition::NotConsumed,
                RedactionsPrecondition::NotConsumed,
                None,
                None,
                None,
                fence,
                &request_token(),
            )
            .expect("cas")
        };

        // A new warehouse: nothing stored, so its first write stamps the format with it.
        assert_eq!(refs.read_format().expect("read"), None);
        let stamp = format::gate(&refs).expect("a new warehouse is served");
        assert_eq!(stamp, FormatFence::Stamp(current.clone()));
        assert_eq!(lift(&stamp, ExpectedHead::Unborn, &one), CasOutcome::Committed);
        assert_eq!(refs.read_format().expect("read"), Some(current.clone()));

        // A second stamp finds the item there: the `Put` on absence cancels the transaction, and
        // the pallet is left as it was.
        assert_eq!(lift(&stamp, ExpectedHead::At(&one), &two), CasOutcome::FormatMoved);
        assert_eq!(
            refs.get_head(PalletNamespace::User, "main").expect("get"),
            RefHead::Live(one.clone())
        );

        let at = format::gate(&refs).expect("a stamped warehouse is served");
        assert_eq!(at, FormatFence::At(current.clone()));

        // The operator's compare-and-set takes the item only from the state it names.
        assert!(
            !refs.swap_format(&mark, &current).expect("swap from a state the item does not hold")
        );
        assert!(refs.swap_format(&current, &mark).expect("mark"));
        assert_eq!(refs.read_format().expect("read"), Some(mark.clone()));

        // A write prepared before the mark is refused, on every write path, and the gate refuses.
        assert_eq!(lift(&at, ExpectedHead::At(&one), &two), CasOutcome::FormatMoved);
        assert_eq!(
            refs.get_head(PalletNamespace::User, "main").expect("get"),
            RefHead::Live(one.clone())
        );
        let anchor = TrustAnchorDto {
            genesis: one.clone(),
            enabled_at: 1_780_000_000,
            boundary: vec![one.clone()],
            prior_genesis: None,
            adopts: None,
        }
        .to_anchor();
        assert_eq!(
            refs.put_trust_if_absent(
                &anchor,
                SealLift { sealed: "{}", lifted: "{}" },
                &at,
                &request_token()
            )
            .expect("plant"),
            TrustOutcome::FormatMoved
        );
        assert!(refs.get_trust().expect("trust").is_none());
        let refusal = format::gate(&refs).expect_err("a marked warehouse is refused");
        assert_eq!((refusal.status.as_u16(), refusal.retry_after_seconds), (409, None));
        assert!(refusal.message.contains("being upgraded"), "{}", refusal.message);

        // A write fenced on the exact mark, as an upgrade step's is, lands.
        assert_eq!(
            lift(&FormatFence::At(mark.clone()), ExpectedHead::At(&one), &two),
            CasOutcome::Committed
        );

        // This build's chain does not reach the format the mark names, so even a takeover leaves
        // the mark on record.
        let options = UpgradeOptions {
            owner: request_token(),
            takeover: true,
            wait: Duration::ZERO,
            now: Box::new(format::epoch_now),
        };
        let refusal = format::upgrade(&refs, &format::CHAIN, &warehouse, &options)
            .expect_err("no chain to that format");
        assert!(refusal.contains("does not do"), "{}", refusal);
        assert_eq!(refs.read_format().expect("read"), Some(mark.clone()));

        // Once the mark is gone, the upgrade finds the warehouse in the format it reads.
        assert!(refs.swap_format(&mark, &current).expect("unmark"));
        let report =
            format::upgrade(&refs, &format::CHAIN, &warehouse, &options).expect("nothing to do");
        assert_eq!(
            (report.from, report.to, report.took_over, report.steps_run),
            (AWS_FORMAT, AWS_FORMAT, None, 0)
        );
        assert_eq!(format::gate(&refs).expect("served again"), FormatFence::At(current.clone()));

        // A warehouse written with no format beside it is refused, never stamped over.
        let refusal = format::gate(&unstamped_refs).expect_err("unstamped data is refused");
        assert_eq!((refusal.status.as_u16(), refusal.retry_after_seconds), (409, None));
        assert!(refusal.message.contains("records no format"), "{}", refusal.message);
        assert_eq!(unstamped_refs.read_format().expect("read"), None);

        // `--all` finds both by scanning the table.
        let mut expected = vec![warehouse.clone(), unstamped.clone()];
        expected.sort();
        assert_eq!(list_warehouses(&dynamo, &table, &bridge).expect("scan"), expected);
    })
    .await
    .expect("the blocking test body");
}

/// FORK-95 slice 4, PR #117 round 2 finding 5: the office `ConditionCheck`'s **unborn** arm,
/// against real DynamoDB.
///
/// `head_condition_check`'s `None` arm builds `attribute_not_exists(#h)`. A pallet delete reaches
/// it through `OfficePrecondition::Unborn`, which the tombstone contract drives; this drives it
/// through the store's own `replace_trust`, with an anchor adopting nothing that the head would
/// refuse (`TrustAnchorDto::validate`). Every other integration case in this file runs
/// with the office already lifted, so that arm was exercised only by `MemoryRefStore`, which
/// evaluates it as an ordinary `Option` comparison and therefore establishes nothing about how
/// DynamoDB evaluates a `ConditionCheck` against an item that **does not exist**.
///
/// Both directions, since an `attribute_not_exists` condition can fail in either: it must hold
/// while the office is unborn, and it must stop holding the moment the office is lifted.
#[tokio::test(flavor = "multi_thread")]
async fn dynamo_ref_store_conditions_an_anchor_write_on_an_unborn_office() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (_objects, refs) = build_stores(&config, bridge).await.expect("stores");

    tokio::task::spawn_blocking(move || {
        let genesis_g1 = "7".repeat(64);
        let genesis_g2 = "8".repeat(64);
        let office_o1 = "9".repeat(64);

        let anchor_v1 = TrustAnchorDto {
            genesis: genesis_g1.clone(),
            enabled_at: 1_780_000_000,
            boundary: vec![],
            prior_genesis: None,
            adopts: None,
        }
        .to_anchor();

        assert_eq!(
            refs.put_trust_if_absent(
                &anchor_v1,
                seals::plant_seal(&refs, &request_token()).lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &forklift_aws_lambda::reissue::request_token()
            )
            .expect("plant anchor"),
            TrustOutcome::Established
        );
        let (_decoded, bytes_a1) = refs.get_trust().expect("read trust").expect("present");

        // The office pallet has never been lifted, so nothing was ever written at its key.
        assert_eq!(
            refs.get_head(PalletNamespace::Meta, OFFICE_PALLET_NAME).expect("get office"),
            RefHead::Absent
        );

        let adopting_nothing = TrustAnchorDto {
            genesis: genesis_g2.clone(),
            enabled_at: 1_780_000_001,
            boundary: vec![],
            prior_genesis: Some(genesis_g1.clone()),
            adopts: None,
        }
        .to_anchor();

        // 1. Unborn office, conditioned on unborn: `attribute_not_exists` holds against an item
        // that is not there, and the re-genesis commits.
        assert_eq!(
            refs.replace_trust(
                &adopting_nothing,
                &bytes_a1,
                None,
                seals::plant_seal(&refs, &request_token()).lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("re-genesis against an unborn office"),
            TrustWriteOutcome::Replaced
        );
        let (_decoded, bytes_a2) = refs.get_trust().expect("re-read").expect("present");

        // 2. Lift the office, then condition on unborn again: the same condition must now fail,
        // and be attributed to the office rather than to the anchor at position 0. Without this
        // the first assertion is equally satisfied by a condition that always holds.
        assert_eq!(
            refs.compare_and_set_head(
                PalletNamespace::Meta,
                OFFICE_PALLET_NAME,
                ExpectedHead::Unborn,
                &office_o1,
                OfficePrecondition::NotConsumed,
                RedactionsPrecondition::NotConsumed,
                Some(&bytes_a2),
                None,
                refs.get_item(ItemKey::TrustSeal).expect("read the trust seal").as_deref(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token(),
            )
            .expect("lift office"),
            CasOutcome::Committed
        );

        let still_adopting_nothing = TrustAnchorDto {
            genesis: "a".repeat(64),
            enabled_at: 1_780_000_002,
            boundary: vec![],
            prior_genesis: Some(genesis_g2.clone()),
            adopts: None,
        }
        .to_anchor();

        assert_eq!(
            refs.replace_trust(
                &still_adopting_nothing,
                &bytes_a2,
                None,
                seals::plant_seal(&refs, &request_token()).lift(),
                &forklift_aws_lambda::format::gate(&refs).expect("format gate"),
                &request_token()
            )
            .expect("the office is no longer unborn"),
            TrustWriteOutcome::OfficeMoved { current: Some(office_o1.clone()) }
        );

        let (survivor, _) = refs.get_trust().expect("re-read").expect("present");
        assert_eq!(survivor.genesis, genesis_g2, "a refused write must not have landed");
    })
    .await
    .expect("the blocking assertions");
}

// ---------------------------------------------------------------------------------------
// End to end: a real Head untrusted lift over the real stores, from a CLI-built warehouse.
// ---------------------------------------------------------------------------------------

/// An untrusted lift replayed through a [`Head`] over S3 + DynamoDB — the protocol suite's
/// `untrusted_lift_and_the_cas_guards`, but end to end against the real backends: objects are
/// hash-verified into S3, the closure audit runs against the S3-mirrored scratch, and the CAS
/// commit is the DynamoDB conditional write.
///
/// An S3 head *stages* presigned uploads (its `object_put` answers `422`/redirect, never a
/// direct store), so the objects are seeded into the canonical namespace with `put_verified`
/// — the same way `protocol.rs::batch_offloads_the_bundle_to_a_presigned_url` seeds a staging
/// store. The staging → verify-and-promote path itself is covered by
/// `s3_verify_and_promote_gates_the_canonical_namespace` above.
#[tokio::test(flavor = "multi_thread")]
async fn a_head_untrusted_lift_commits_over_s3_and_dynamodb() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    // Build a real warehouse with the CLI and harvest its objects/refs.
    let area = Area::new("head-lift");
    prepare(&area, "wh");
    area.write_file("wh/readme.txt", "hello\n");
    area.write_file("wh/src/main.txt", "fn main\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "first"]);

    let harvest = harvest(&area.path("wh"));
    let main_head = harvest.head_of("main").expect("main has a head");

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (objects, refs) = build_stores(&config, bridge).await.expect("stores");
    let head = Head::new(objects, refs);

    let expected = main_head.clone();

    tokio::task::spawn_blocking(move || {
        // Fresh remote: empty handshake, everything missing.
        let info = head.handshake().expect("handshake");
        assert!(info.pallets.is_empty());
        let all: Vec<String> = harvest.objects.keys().cloned().collect();
        assert_eq!(head.missing(&all).expect("missing").len(), all.len());

        // Seed the canonical namespace directly: `put_verified` hash-checks each object into
        // `objects/{warehouse}/{hash}` on S3, and each sidecar into
        // `signatures/{warehouse}/{hash}`.
        for (hash, bytes) in &harvest.objects {
            head.objects.put_verified(hash, bytes).expect("seed object");
        }
        for (hash, sidecar) in &harvest.signatures {
            head.objects.put_signature(hash, sidecar).expect("seed signature");
        }
        assert!(head.missing(&all).expect("missing").is_empty());

        // The lift commits, and a stale replay conflicts.
        let request =
            RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };
        head.ref_update(&Principal::Static, "main", &request).expect("lift main");

        // The holds walk reads its rounds through S3's concurrent `get_many`, whose results keep
        // the order asked for, an absent object included.
        let stranger = "0".repeat(64);
        let read = head.objects.get_many(&[stranger.clone(), main_head.clone()]);
        assert!(matches!(read[0], Ok(None)) && matches!(read[1], Ok(Some(_))), "in order");

        // A batch reads its rounds through `get_within`: the same reads, stopping at the first
        // object that does not fit beside the ones before it.
        let main_size = read[1].as_ref().expect("read").as_ref().expect("stored").len() as u64;
        let asked = [stranger.clone(), main_head.clone(), main_head.clone()];
        let whole = head.objects.get_within(&asked, 2 * main_size);
        assert!(
            whole.len() == 3
                && matches!(whole[0], Ok(None))
                && whole[1] == read[1]
                && whole[2] == read[1]
        );
        assert_eq!(
            head.objects.get_within(&asked, 2 * main_size - 1).len(),
            2,
            "the third does not fit"
        );
        assert_eq!(head.objects.get_within(&asked[1..], 0).len(), 1, "the first is always read");
        let holds = head.holds("main", &[main_head.clone(), stranger.clone()]).expect("holds");
        assert_eq!(holds[&main_head], forklift_core::model::remote::HoldAnswer::Held);
        assert_eq!(holds[&stranger], forklift_core::model::remote::HoldAnswer::NotHeld);
        assert_eq!(
            head.ref_update(&Principal::Static, "main", &request).expect_err("stale replay").status,
            forklift_aws_lambda::Status::Conflict
        );

        // The handshake reflects the committed head.
        assert_eq!(head.handshake().expect("handshake").pallets.get("main"), Some(&expected));
    })
    .await
    .expect("the blocking lift");
}

/// The trust seal over real DynamoDB: the seal item's byte-exact writes, a ref commit conditioned
/// on it, and the ref-update handler reading it. The memory fake compares `Option`s, which says
/// nothing about how DynamoDB evaluates the seal's `ConditionCheck` or a `Put` on its state.
#[tokio::test(flavor = "multi_thread")]
async fn a_trust_seal_holds_ref_updates_off_over_s3_and_dynamodb() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let area = Area::new("trust-seal");
    prepare(&area, "wh");
    area.write_file("wh/readme.txt", "hello\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "first"]);
    let harvest = harvest(&area.path("wh"));
    let main_head = harvest.head_of("main").expect("main has a head");

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (objects, refs) = build_stores(&config, bridge).await.expect("stores");
    let head = Head::new(objects, refs);

    tokio::task::spawn_blocking(move || {
        for (hash, bytes) in &harvest.objects {
            head.objects.put_verified(hash, bytes).expect("seed object");
        }
        for (hash, sidecar) in &harvest.signatures {
            head.objects.put_signature(hash, sidecar).expect("seed signature");
        }

        let fence = || format::gate(&head.refs).expect("format gate");
        let write = |state: &str, expected: Option<&str>| {
            head.refs
                .put_items(&[ItemWrite { key: ItemKey::TrustSeal, state, expected }], &fence())
                .expect("write")
        };
        let seal = || head.refs.get_item(ItemKey::TrustSeal).expect("read").expect("a seal item");
        let sealed = |token: &str, until: u64| {
            format!(
                r#"{{"version":1,"state":"sealed","token":"{}","sealed_until":{}}}"#,
                token, until
            )
        };
        let update = |name: &str| {
            let request =
                RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };
            head.ref_update(&Principal::Static, name, &request)
        };
        let commit = |name: &str, trust_seal: Option<&str>| {
            head.refs
                .compare_and_set_head(
                    PalletNamespace::User,
                    name,
                    ExpectedHead::Unborn,
                    &main_head,
                    OfficePrecondition::NotConsumed,
                    RedactionsPrecondition::NotConsumed,
                    None,
                    None,
                    trust_seal,
                    &fence(),
                    &request_token(),
                )
                .expect("commit")
        };

        // A seal of a version this build does not read refuses the update loudly.
        let unknown = r#"{"version":2,"state":"lifted","token":"t"}"#;
        assert_eq!(write(unknown, None), RedactionWrite::Written);
        let err = update("main").expect_err("an unreadable seal");
        assert_eq!(err.status, forklift_aws_lambda::Status::Internal, "{}", err.message);

        // A live seal holds the update off, and moves nothing.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("a clock after the epoch")
            .as_secs();
        // Five seconds inside the furthest a live seal's lease may end: room before it expires
        // mid-test, and a clock stepped back a little does not make it far ahead.
        let live = sealed(
            "installer",
            now + forklift_aws_lambda::head::TRUST_SEAL_LEASE_SECONDS
                + forklift_aws_lambda::head::SEAL_CLOCK_SKEW_SECONDS
                - 5,
        );
        assert_eq!(write(&live, Some(unknown)), RedactionWrite::Written);
        let err = update("main").expect_err("the seal holds it off");
        assert_eq!(
            (err.status, err.retry_after_seconds),
            (forklift_aws_lambda::Status::ServiceUnavailable, Some(30))
        );
        assert_eq!(head.handshake().expect("handshake").pallets.get("main"), None);

        // The commit's seal condition: refused on a seal it did not read, held on the one it did.
        assert_eq!(
            commit("absent", None),
            CasOutcome::TrustSealMoved,
            "read as none, the seal is there now"
        );
        assert_eq!(commit("other", Some(unknown)), CasOutcome::TrustSealMoved);
        assert_eq!(commit("feature", Some(&live)), CasOutcome::Committed);

        // A delete conditions on no seal, so a live one holds none off.
        assert_eq!(
            head.refs
                .delete_head(
                    PalletNamespace::User,
                    "feature",
                    &main_head,
                    OfficePrecondition::NotConsumed,
                    None,
                    &fence(),
                    &request_token()
                )
                .expect("delete"),
            CasOutcome::Committed
        );

        // A seal past its lease is broken, and the update lands.
        assert_eq!(write(&sealed("one", 1), Some(&live)), RedactionWrite::Written);
        update("main").expect("the expired seal is broken");
        assert_eq!(head.handshake().expect("handshake").pallets.get("main"), Some(&main_head));
        let first = seal();
        assert!(first.contains(r#""state":"lifted""#), "{}", first);

        // A second break writes bytes of its own, so a write expecting the first is refused.
        assert_eq!(write(&sealed("two", 1), Some(&first)), RedactionWrite::Written);
        update("second").expect("the second expired seal is broken");
        let second = seal();
        assert!(second.contains(r#""state":"lifted""#), "{}", second);
        assert_ne!(first, second);
        assert_eq!(write(&live, Some(&first)), RedactionWrite::Moved);
        assert_eq!(seal(), second);
    })
    .await
    .expect("the trust seal");
}

// ---------------------------------------------------------------------------------------
// End to end through the HTTP edge: `handle` over the real stores, following a 307 by hand.
// ---------------------------------------------------------------------------------------

/// Route one request through `entrypoint::handle` over freshly-built S3 + DynamoDB stores, on a
/// blocking thread (every `Head` method blocks on its store's futures, the sync/async seam
/// this suite is built around). The clients are cheap to clone, so a per-request store matches how
/// the control-plane binary serves each invocation.
async fn edge(
    s3: S3Ops,
    dynamodb: DynamoOps,
    bridge: AsyncBridge,
    config: AwsConfig,
    request: Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let routing = Routing::Single(config.warehouse_id.clone());

    tokio::task::spawn_blocking(move || {
        handle(
            &routing,
            // This suite drives the protocol walk over real S3 + DynamoDB, not the auth seam
            // (which has its own dedicated, store-free tests in `entrypoint.rs`) — every call
            // here is explicitly pre-authenticated rather than depending on the fail-closed
            // default.
            &AuthConfig::Open,
            move |warehouse_id| {
                let objects = S3ObjectStore::new(
                    s3,
                    config.bucket.clone(),
                    warehouse_id.to_string(),
                    bridge.clone(),
                )?;
                let refs = DynamoRefStore::new(
                    dynamodb,
                    config.table.clone(),
                    warehouse_id.to_string(),
                    config.default_pallet.clone(),
                    bridge,
                );

                Ok(Head::pooled(objects, refs, warehouse_id.to_string(), far_deadline()))
            },
            request,
        )
    })
    .await
    .expect("the edge task")
}

/// The end-to-end proof the HTTP edge asks for: a client drives the control-plane router over
/// real S3 + DynamoDB, and the `307`s it answers actually carry bytes. One object travels the
/// whole presigned staging path — `PUT` answered `307`, bytes `PUT` straight to the presigned
/// staging URL, `commit_lift` verifying and promoting it — and is then read back through the
/// `307` a `GET` answers, byte-identical. The lift commits its ref over the DynamoDB CAS, and a
/// stale replay conflicts.
#[tokio::test(flavor = "multi_thread")]
async fn the_http_edge_drives_a_staged_lift_over_s3_and_dynamodb_following_307s() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    // A real warehouse to harvest valid objects and a valid head from.
    let area = Area::new("edge-lift");
    prepare(&area, "wh");
    area.write_file("wh/readme.txt", "hello\n");
    area.write_file("wh/src/main.txt", "fn main\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "first"]);

    let harvest = harvest(&area.path("wh"));
    let main_head = harvest.head_of("main").expect("main has a head");

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (s3, dynamodb) = build_clients(&config).await.expect("clients");

    // One object travels the whole staged way; the rest are seeded straight into the canonical
    // namespace (the staging → promote path is proven for the one, and the closure needs all).
    let staged_hash = harvest.objects.keys().next().expect("an object").clone();
    let staged_bytes = harvest.objects[&staged_hash].clone();

    // Handshake: a fresh warehouse.
    let response =
        edge(s3.clone(), dynamodb.clone(), bridge.clone(), config.clone(), get("/v1/warehouse"))
            .await;
    assert_eq!(response.status().as_u16(), 200);

    // 1. `PUT` the staged object: the head answers `307` to a presigned *staging* URL.
    let response = edge(
        s3.clone(),
        dynamodb.clone(),
        bridge.clone(),
        config.clone(),
        put_body(&format!("/v1/objects/{}?session=lift-edge", staged_hash), b"ignored".to_vec()),
    )
    .await;
    assert_eq!(response.status().as_u16(), 307, "a staging head redirects the upload");
    let staging_url = location(&response);
    let staging = format!("staging/{}/lift-edge/{}", config.warehouse_id, staged_hash);
    assert!(staging_url.contains(&staging), "{}", staging_url);
    assert!(!staging_url.contains("/objects/"), "an upload never targets the hash key");

    // 2. Follow the redirect by hand: `PUT` the real bytes straight to storage.
    let client = reqwest::Client::new();
    let put =
        client.put(&staging_url).body(staged_bytes.clone()).send().await.expect("presigned PUT");
    assert!(put.status().is_success(), "the presigned staging PUT failed: {}", put.status());

    // Not fetchable yet — nothing at the hash key until it is promoted (invariant 1).
    let response = edge(
        s3.clone(),
        dynamodb.clone(),
        bridge.clone(),
        config.clone(),
        get(&format!("/v1/objects/{}", staged_hash)),
    )
    .await;
    assert_eq!(response.status().as_u16(), 404, "a staged object is not fetchable before commit");

    // 3. `commit_lift`: the head verifies and promotes the staged object to its canonical key.
    let commit =
        CommitLiftRequest { control_plane: vec![staged_hash.clone()], blobs: vec![], more: false };
    let response = edge(
        s3.clone(),
        dynamodb.clone(),
        bridge.clone(),
        config.clone(),
        post_body("/v1/lift/lift-edge/commit", &commit),
    )
    .await;
    assert_eq!(response.status().as_u16(), 200, "the clean commit promotes the staged object");

    // Seed the rest of the closure straight into the canonical namespace.
    {
        let objects = S3ObjectStore::new(
            s3.clone(),
            config.bucket.clone(),
            config.warehouse_id.clone(),
            bridge.clone(),
        )
        .unwrap();
        let harvest_objects = harvest.objects.clone();
        let harvest_signatures = harvest.signatures.clone();
        let staged = staged_hash.clone();

        tokio::task::spawn_blocking(move || {
            for (hash, bytes) in &harvest_objects {
                if *hash == staged {
                    continue; // already promoted through the staging path
                }
                objects.put_verified(hash, bytes).expect("seed object");
            }
            for (hash, sidecar) in &harvest_signatures {
                objects.put_signature(hash, sidecar).expect("seed signature");
            }
        })
        .await
        .expect("seeding");
    }

    // 4. The lift commits over the DynamoDB CAS.
    let update = RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };
    let response = edge(
        s3.clone(),
        dynamodb.clone(),
        bridge.clone(),
        config.clone(),
        post_body("/v1/pallets/main", &update),
    )
    .await;
    assert_eq!(response.status().as_u16(), 200, "the lift commits");

    // The handshake reflects the committed head.
    let response =
        edge(s3.clone(), dynamodb.clone(), bridge.clone(), config.clone(), get("/v1/warehouse"))
            .await;
    let info: serde_json::Value = serde_json::from_slice(response.body()).expect("handshake json");
    assert_eq!(info["pallets"]["main"], serde_json::Value::String(main_head.clone()));

    // 5. Read the promoted object back through the `307` a GET answers, and follow it by hand:
    // the bytes are exactly what the client staged.
    let response = edge(
        s3.clone(),
        dynamodb.clone(),
        bridge.clone(),
        config.clone(),
        get(&format!("/v1/objects/{}", staged_hash)),
    )
    .await;
    assert_eq!(response.status().as_u16(), 307, "a present object reads back as a redirect");
    let canonical_url = location(&response);
    let canonical = format!("objects/{}/{}", config.warehouse_id, staged_hash);
    assert!(canonical_url.contains(&canonical), "{}", canonical_url);
    let fetched = client.get(&canonical_url).send().await.expect("presigned GET");
    assert!(fetched.status().is_success(), "the presigned GET failed: {}", fetched.status());
    #[allow(clippy::disallowed_methods)] // a test reading its own fixture object back
    let fetched = fetched.bytes().await.expect("read the object").to_vec();
    assert_eq!(fetched, staged_bytes, "the object fetched through the redirect is byte-identical");

    // 6. A stale replay conflicts.
    let response = edge(s3, dynamodb, bridge, config, post_body("/v1/pallets/main", &update)).await;
    assert_eq!(response.status().as_u16(), 409, "a stale replay conflicts");
}

/// A GET request with an empty body.
fn get(uri: &str) -> Request<Vec<u8>> {
    Request::builder().method("GET").uri(uri).body(Vec::new()).unwrap()
}

/// A PUT request with a raw body.
fn put_body(uri: &str, body: Vec<u8>) -> Request<Vec<u8>> {
    Request::builder().method("PUT").uri(uri).body(body).unwrap()
}

/// A POST request with a JSON body.
fn post_body<T: serde::Serialize>(uri: &str, body: &T) -> Request<Vec<u8>> {
    Request::builder().method("POST").uri(uri).body(serde_json::to_vec(body).unwrap()).unwrap()
}

/// The `Location` header of a redirect response.
fn location(response: &Response<Vec<u8>>) -> String {
    response
        .headers()
        .get(http::header::LOCATION)
        .expect("a Location header")
        .to_str()
        .unwrap()
        .to_string()
}

// ---------------------------------------------------------------------------------------
// A compact harness: build a warehouse with the CLI, harvest its objects/refs. (A trimmed
// copy of protocol.rs's harness, which cannot be shared across test binaries.)
// ---------------------------------------------------------------------------------------

struct Area {
    root: PathBuf,
}

impl Area {
    fn new(name: &str) -> Area {
        let root = std::env::temp_dir().join(unique(&format!("area-{}", name)));
        std::fs::create_dir_all(&root).expect("create the test area");
        Area { root }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    fn forklift(&self, dir: &str, args: &[&str]) {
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

#[path = "support/cli_binary.rs"]
mod cli_binary;
use cli_binary::forklift_binary;

/// `forklift` with fsync off. Durability is not what these tests check, and paying an fsync per
/// write made the suite much slower.
/// Only the CLI is affected: the server half here writes to S3, where no local fsync applies.
fn forklift_command() -> Command {
    let mut command = Command::new(forklift_binary());
    command.env("FORKLIFT_FSYNC", "0");
    command
}

struct Harvest {
    objects: HashMap<String, Vec<u8>>,
    signatures: HashMap<String, Vec<u8>>,
    refs: Vec<(pallet_utils::PalletRef, String)>,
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

    Harvest { objects, signatures, refs }
}

fn prepare(area: &Area, dir: &str) {
    area.forklift(dir, &["prepare"]);
    area.forklift(dir, &["config", "set", "--global", "operator.identifier", "tester@forklift"]);
}

// ---------------------------------------------------------------------------------------
// The money test: the REAL CLI drives the whole presigned staging flow end to end over the
// real S3 + DynamoDB, proving the founding-bet loop (lift → lower) closes byte-for-byte.
// ---------------------------------------------------------------------------------------

/// A local HTTP head that serves `entrypoint::handle` over the real S3 + DynamoDB stores, plus
/// a background "staging verifier" that promotes whatever lands under the `staging/` prefix.
///
/// The verifier stands in for the S3-object-created Lambda that does verify-and-promote in the
/// hosted deployment (that trait operation is already proven over real S3 by
/// `s3_verify_and_promote_gates_the_canonical_namespace`); here it lets the CLI's staging lift
/// complete — the control plane promotes the small control-plane objects synchronously at
/// commit, this poller promotes the working blobs, and the client's bounded commit retry
/// bridges the timing.
struct StagingHead {
    url: String,
    server: tokio::task::JoinHandle<()>,
    verifier: tokio::task::JoinHandle<()>,
}

impl StagingHead {
    async fn start(config: &AwsConfig, bridge: AsyncBridge) -> StagingHead {
        let (s3, dynamodb) = build_clients(config).await.expect("build clients for the shim");
        // The verifier's own listing of the `staging/` prefix is a direct, store-bypassing poke
        // (see `raw_clients`'s docs) — it needs a raw client, independent of the `S3Ops` the
        // shim's per-request store construction uses.
        let (raw_s3, _raw_dynamodb) = raw_clients(config).await;

        let state = Arc::new(ShimState {
            s3: s3.clone(),
            dynamodb,
            bridge: bridge.clone(),
            config: config.clone(),
        });

        let app = axum::Router::new().fallback(shim_handler).with_state(state);

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind the shim listener");
        let addr = listener.local_addr().expect("the shim's bound address");

        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let verifier = tokio::spawn(run_staging_verifier(raw_s3, s3, config.clone(), bridge));

        StagingHead { url: format!("http://{}", addr), server, verifier }
    }
}

impl Drop for StagingHead {
    fn drop(&mut self) {
        self.server.abort();
        self.verifier.abort();
    }
}

/// The shim's shared state: the capabilities the per-request [`Head`] is built from.
struct ShimState {
    s3: S3Ops,
    dynamodb: DynamoOps,
    bridge: AsyncBridge,
    config: AwsConfig,
}

/// One request: buffer it into the `http::Request` the pure router speaks, run `handle` on a
/// blocking thread (every `Head` method blocks on its store's futures), convert back.
/// Headers are dropped on purpose: the shim always calls `handle` with `AuthConfig::Open` (see
/// below), so only the method, path/query and body matter — a real deployment configures
/// `AuthConfig::Credentials` instead and this shim would need to forward the header.
async fn shim_handler(
    axum::extract::State(state): axum::extract::State<Arc<ShimState>>,
    method: http::Method,
    uri: http::Uri,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let request =
        http::Request::builder().method(method).uri(uri).body(body.to_vec()).expect("a request");

    let routing = Routing::Single(state.config.warehouse_id.clone());
    let s3 = state.s3.clone();
    let dynamodb = state.dynamodb.clone();
    let bridge = state.bridge.clone();
    let config = state.config.clone();

    let response = tokio::task::spawn_blocking(move || {
        handle(
            &routing,
            &AuthConfig::Open,
            move |warehouse_id| {
                let objects = S3ObjectStore::new(
                    s3,
                    config.bucket.clone(),
                    warehouse_id.to_string(),
                    bridge.clone(),
                )?;
                let refs = DynamoRefStore::new(
                    dynamodb,
                    config.table.clone(),
                    warehouse_id.to_string(),
                    config.default_pallet.clone(),
                    bridge,
                );
                Ok(Head::pooled(objects, refs, warehouse_id.to_string(), far_deadline()))
            },
            request,
        )
    })
    .await
    .expect("the shim routing task");

    let (parts, bytes) = response.into_parts();
    http::Response::from_parts(parts, axum::body::Body::from(bytes))
}

/// The stand-in staging verifier: promote every object sitting under the `staging/` prefix,
/// exactly as the S3-event Lambda would. Idempotent and race-safe (a control-plane object the
/// commit also promotes just reads `AlreadyPresent`; a swept key reads `Missing`), so running
/// it continuously is harmless.
///
/// Takes both a raw `list_objects_v2` client (`raw_s3` — this listing deliberately bypasses the
/// store, so it cannot go through the crate's `S3Ops`; see `raw_clients`'s docs) and the
/// sanctioned `s3_ops` capability the store construction below actually needs.
async fn run_staging_verifier(
    raw_s3: aws_sdk_s3::Client,
    s3_ops: S3Ops,
    config: AwsConfig,
    bridge: AsyncBridge,
) {
    loop {
        if let Ok(listed) =
            raw_s3.list_objects_v2().bucket(&config.bucket).prefix("staging/").send().await
        {
            for object in listed.contents() {
                let Some(key) = object.key() else { continue };

                // The same parse the verifier Lambda runs, so it promotes into the key's warehouse.
                let Some(staged) = parse_staging_key(key) else { continue };

                let warehouse = staged.warehouse.to_string();
                let session = staged.session.to_string();
                let hash = staged.hash.to_string();
                let s3_ops = s3_ops.clone();
                let bucket = config.bucket.clone();
                let bridge = bridge.clone();

                let _ = tokio::task::spawn_blocking(move || {
                    let objects = S3ObjectStore::new(s3_ops, bucket, warehouse, bridge).unwrap();
                    let _ = objects.verify_and_promote(&session, &hash);
                })
                .await;
            }
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The founding-bet loop, end to end through the real CLI: a warehouse the CLI built and lifted
/// through the presigned staging flow (`upload-targets` → presigned staging `PUT`s →
/// `commit_lift` → the DynamoDB ref CAS), cloned back down through the same head, and its
/// content is byte-identical. Then a second round proves incremental lift/lower over staging.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_lifts_and_lowers_through_the_staging_flow_over_s3_and_dynamodb() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let head = StagingHead::start(&config, bridge).await;

    // A real warehouse the CLI builds, points at the staging head, and lifts.
    let area = Area::new("cli-staging");
    prepare(&area, "wh");
    area.write_file("wh/readme.txt", "hello staging\n");
    area.write_file("wh/src/main.txt", "fn main\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "first"]);
    area.forklift("wh", &["config", "set", "remote.url", &head.url]);

    // The money shot: lift through the staging flow (a failed staging PUT, commit, or ref update
    // would make `forklift lift` exit non-zero, which `Area::forklift` turns into a panic).
    area.forklift("wh", &["lift"]);

    // Clone a fresh copy back down through the same head; the content must be byte-identical.
    area.forklift(".", &["clone", &head.url, "clone"]);
    assert_eq!(
        std::fs::read_to_string(area.path("clone/readme.txt")).expect("clone readme"),
        "hello staging\n"
    );
    assert_eq!(
        std::fs::read_to_string(area.path("clone/src/main.txt")).expect("clone main"),
        "fn main\n"
    );

    // Incremental: new work in `wh` lifts through staging and lowers into `clone`.
    area.write_file("wh/readme.txt", "hello staging, twice\n");
    area.forklift("wh", &["load", "readme.txt"]);
    area.forklift("wh", &["stack", "-m", "second"]);
    area.forklift("wh", &["lift"]);

    area.forklift("clone", &["lower"]);
    assert_eq!(
        std::fs::read_to_string(area.path("clone/readme.txt")).expect("clone readme v2"),
        "hello staging, twice\n"
    );
}

// ---------------------------------------------------------------------------------------
// Chunk transport (§9.4b): the real-S3/DynamoDB verification the Stage 3 review flagged as
// the remaining gap. `protocol.rs` already proves this logic against the in-memory fakes
// (`a_ref_update_with_a_missing_chunk_is_refused`,
// `an_intermediate_commit_batch_does_not_sweep_a_later_batchs_staged_objects`); everything below
// re-proves the same invariants against real S3 + DynamoDB semantics, plus a full CLI round trip.
//
// A chunk is not a special case anywhere on the wire (`head.rs`/`aws/s3.rs` are type-blind by
// construction — see their module docs) — every test here drives a *real* `Recipe`/`Chunk` pair
// built through `object_utils::ingest_file`'s CDC path, the same code `forklift load` calls.
// ---------------------------------------------------------------------------------------

/// The chunk threshold (bytes): content at or above this is stored chunked. Mirrors
/// `chunk_utils::CHUNK_THRESHOLD_BYTES` (a frozen format constant) — kept as a local literal
/// exactly like `protocol.rs`'s copy of this harness, since the two test binaries cannot share one.
const CHUNK_THRESHOLD: usize = 8 * 1024 * 1024;

impl Area {
    /// Write a large (chunk-threshold-crossing) file of deterministic, RNG-free bytes so it is
    /// stored chunked and chunks reproducibly. A straight copy of `protocol.rs`'s helper of the
    /// same name.
    fn write_large_file(&self, relative: &str, seed: u64, size: usize) {
        let path = self.path(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent dirs");
        }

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
        std::fs::write(path, bytes).expect("write large file");
    }
}

/// A chunked file's identity, resolved from the *source* warehouse before it is harvested: the
/// recipe hash and its ordered chunk hashes. Resolved exactly the way `protocol.rs`'s
/// `a_ref_update_with_a_missing_chunk_is_refused` resolves them.
struct ChunkedFileIdentity {
    recipe_hash: String,
    chunk_hashes: Vec<String>,
}

/// Build a warehouse with one file at/above [`CHUNK_THRESHOLD`] (so `forklift load` stores it as
/// a recipe plus chunks), lift-stack it, and harvest every object/signature/ref plus the chunked
/// file's own identity. Deterministic bytes (no RNG), so the chunk boundaries — and therefore the
/// chunk count — are reproducible from one run to the next.
fn build_chunked_warehouse(
    name: &str,
    size: usize,
) -> (Area, Harvest, String, ChunkedFileIdentity) {
    let area = Area::new(name);
    prepare(&area, "wh");
    area.write_large_file("wh/big.bin", 0xC0FFEE, size);
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "a giant"]);

    let harvest = harvest(&area.path("wh"));
    let main_head = harvest.head_of("main").expect("main has a head");

    let identity = {
        let _scope = StorageRootScope::enter(&area.path("wh"));
        let tree = object_utils::load_parcel(&main_head).expect("head parcel").tree_hash;
        let (recipe_hash, item_type) = object_utils::resolve_tree_file(&tree, "big.bin")
            .expect("resolve big.bin")
            .expect("big.bin is tracked");
        assert!(item_type.is_chunked(), "the giant is stored chunked");
        let chunk_hashes = object_utils::recipe_chunk_hashes(&recipe_hash).expect("chunk hashes");

        ChunkedFileIdentity { recipe_hash, chunk_hashes }
    };

    (area, harvest, main_head, identity)
}

/// Take a [`S3ObjectStore`] by value, run one blocking `ObjectStore` call on it, and hand it back
/// alongside the result — `S3ObjectStore` is not `Clone`, so ownership threads through a chain of
/// blocking calls instead of being rebuilt or shared. Used only by the chunk-transport tests
/// below, which (unlike the tests above) need real `reqwest` calls interleaved between blocking
/// store calls.
async fn chunk_stage_target(
    objects: S3ObjectStore,
    session: &str,
    hash: &str,
) -> (S3ObjectStore, String) {
    let (session, hash) = (session.to_string(), hash.to_string());

    tokio::task::spawn_blocking(move || {
        let url = match objects.put_target(Some(&session), &hash).expect("put target") {
            PutTarget::Staged(url) => url,
            _ => panic!("expected a staged target"),
        };
        (objects, url)
    })
    .await
    .expect("blocking put_target")
}

async fn chunk_promote(
    objects: S3ObjectStore,
    session: &str,
    hash: &str,
) -> (S3ObjectStore, PromoteOutcome) {
    let (session, hash) = (session.to_string(), hash.to_string());

    tokio::task::spawn_blocking(move || {
        let outcome = objects.verify_and_promote(&session, &hash).expect("verify_and_promote");
        (objects, outcome)
    })
    .await
    .expect("blocking verify_and_promote")
}

async fn chunk_object_exists(objects: S3ObjectStore, hash: &str) -> (S3ObjectStore, bool) {
    let hash = hash.to_string();

    tokio::task::spawn_blocking(move || {
        let found = objects.exists(&hash).expect("exists");
        (objects, found)
    })
    .await
    .expect("blocking exists")
}

async fn chunk_object_get(objects: S3ObjectStore, hash: &str) -> (S3ObjectStore, Option<Vec<u8>>) {
    let hash = hash.to_string();

    tokio::task::spawn_blocking(move || {
        let bytes = objects.get(&hash).expect("get");
        (objects, bytes)
    })
    .await
    .expect("blocking get")
}

/// Stage bytes straight to `staging/{warehouse}/{session}/{hash}` via the real client — the same
/// shortcut `s3_verify_and_promote_gates_the_canonical_namespace` takes above, standing in for a
/// client's presigned staging `PUT` (proven end to end, for a chunk specifically, by
/// `a_chunked_files_chunks_stage_and_promote_over_real_s3` below).
async fn chunk_stage_raw(
    s3: &aws_sdk_s3::Client,
    bucket: &str,
    warehouse: &str,
    session: &str,
    hash: &str,
    bytes: Vec<u8>,
) {
    s3.put_object()
        .bucket(bucket)
        .key(format!("staging/{}/{}/{}", warehouse, session, hash))
        .body(bytes.into())
        .send()
        .await
        .expect("stage bytes");
}

/// List every key currently under `warehouse`'s `session`'s staging prefix in real S3 — the
/// ground truth this suite's in-memory-fake counterpart (`protocol.rs`'s `MemoryObjectStore::staged_count`) has no
/// equivalent for, and the direct proof a sweep did or did not run.
async fn chunk_list_staging_keys(
    s3: &aws_sdk_s3::Client,
    bucket: &str,
    warehouse: &str,
    session: &str,
) -> Vec<String> {
    let listed = s3
        .list_objects_v2()
        .bucket(bucket)
        .prefix(format!("staging/{}/{}/", warehouse, session))
        .send()
        .await
        .expect("list staging keys");

    listed.contents().iter().filter_map(|object| object.key().map(str::to_string)).collect()
}

/// Take a [`Head`] over the real stores by value, run one blocking `commit_lift` call, and hand
/// it back alongside the result — the same ownership-threading `chunk_stage_target` and its
/// siblings use, since `Head` is not `Clone` either.
async fn chunk_commit_lift(
    objects: S3ObjectStore,
    refs: DynamoRefStore,
    session: &str,
    control_plane: Vec<String>,
    blobs: Vec<String>,
    more: bool,
) -> (S3ObjectStore, DynamoRefStore, HeadResult<()>) {
    let session = session.to_string();

    tokio::task::spawn_blocking(move || {
        let head = Head::new(objects, refs);
        let result = head.commit_lift(&Principal::Static, &session, &control_plane, &blobs, more);
        (head.objects, head.refs, result)
    })
    .await
    .expect("blocking commit_lift")
}

/// PROOF 1 — a chunked file's lift, chunk by chunk, over real S3: each chunk stages via its own
/// presigned `PUT` (the same `put_target`/`staging/{warehouse}/{session}/{hash}` scheme as any
/// other object — a chunk is not a special case anywhere on the wire, see `head.rs::commit_lift`'s
/// doc comment), and lands canonical only once `verify_and_promote` runs on the staged key.
///
/// LocalStack's community edition does not deliver S3 bucket-notification events to a Lambda the
/// way production does (that is what `verifier.rs`'s `S3Event` handler reacts to), so — exactly
/// like this suite's `run_staging_verifier` stand-in and `s3_verify_and_promote_gates_the_canonical_namespace`
/// above — this test drives the verifier by calling `verify_and_promote` directly on each staged
/// key, rather than waiting for a bucket notification that never arrives here.
#[tokio::test(flavor = "multi_thread")]
async fn a_chunked_files_chunks_stage_and_promote_over_real_s3() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let (_area, harvest, _main_head, identity) =
        build_chunked_warehouse("chunk-lift", CHUNK_THRESHOLD + 3 * 1024 * 1024);
    assert!(identity.chunk_hashes.len() >= 2, "a chunked file always has at least two chunks");

    let config = test_config(&endpoint);
    provision(&config).await;
    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (objects, _refs) = build_stores(&config, bridge).await.expect("stores");

    let session = "lift-chunks";

    // The recipe itself travels the identical staging path — it is just another hash-addressed
    // object (the wire has no separate "chunks" field; see `remote_utils.rs`'s classification).
    let recipe_bytes = harvest.objects[&identity.recipe_hash].clone();
    let (objects, staging_url) = chunk_stage_target(objects, session, &identity.recipe_hash).await;
    let put = reqwest::Client::new()
        .put(&staging_url)
        .body(recipe_bytes.clone())
        .send()
        .await
        .expect("PUT");
    assert!(put.status().is_success(), "the presigned staging PUT failed: {}", put.status());

    let (objects, outcome) = chunk_promote(objects, session, &identity.recipe_hash).await;
    assert_eq!(outcome, PromoteOutcome::Promoted);

    let (objects, exists) = chunk_object_exists(objects, &identity.recipe_hash).await;
    assert!(exists, "the recipe is canonical after promotion");
    let (mut objects, got) = chunk_object_get(objects, &identity.recipe_hash).await;
    assert_eq!(got.as_deref(), Some(recipe_bytes.as_slice()));

    // A promoted recipe reads back and parses — the store-backed `load_recipe_chunks` path
    // `Head::ref_update` uses for the W4 gate (proven end to end again, through a real head, by
    // `ref_update_refuses_a_missing_chunk_and_commits_once_complete_over_s3_and_dynamodb` below).
    let reparsed = object_utils::parse_recipe_bytes(&identity.recipe_hash, &recipe_bytes)
        .expect("a promoted recipe parses");
    let reparsed_chunk_hashes: Vec<String> =
        reparsed.chunks.into_iter().map(|chunk| chunk.hash).collect();
    assert_eq!(reparsed_chunk_hashes, identity.chunk_hashes);

    // Every chunk: absent while staged, `Promoted` once verified, and its bytes read back
    // byte-identical — real S3 semantics for the exact object type the W4 gate cares about.
    for chunk_hash in &identity.chunk_hashes {
        let bytes = harvest.objects[chunk_hash].clone();

        let (o, existed_before) = chunk_object_exists(objects, chunk_hash).await;
        assert!(!existed_before, "a chunk is not fetchable while merely staged");

        let (o, staging_url) = chunk_stage_target(o, session, chunk_hash).await;
        let put =
            reqwest::Client::new().put(&staging_url).body(bytes.clone()).send().await.expect("PUT");
        assert!(put.status().is_success(), "the presigned staging PUT failed: {}", put.status());

        let (o, outcome) = chunk_promote(o, session, chunk_hash).await;
        assert_eq!(outcome, PromoteOutcome::Promoted, "chunk {} did not promote", chunk_hash);

        let (o, existed_after) = chunk_object_exists(o, chunk_hash).await;
        assert!(existed_after, "chunk {} is canonical after promotion", chunk_hash);

        let (o, got) = chunk_object_get(o, chunk_hash).await;
        assert_eq!(got.as_deref(), Some(bytes.as_slice()));

        objects = o;
    }

    // Promotion is idempotent for a chunk exactly as for any other object: nothing is staged the
    // second time (the first promotion already dropped the staged copy), so the store simply
    // finds the hash already canonical.
    let repeat_hash = identity.chunk_hashes[0].clone();
    let (_objects, outcome) = chunk_promote(objects, session, &repeat_hash).await;
    assert_eq!(outcome, PromoteOutcome::AlreadyPresent);
}

/// PROOF 2 — a multi-batch `commit_lift` over real S3: an intermediate batch (`more: true`) must
/// never sweep the session's staging prefix (a later batch's still-staged chunks would be
/// discarded before they can be promoted), and only the final batch (`more: false`) sweeps —
/// verified here by re-`list_objects_v2`-ing the staging prefix in between, over real S3, rather
/// than the in-memory fake's `staged_count()` (`protocol.rs`'s
/// `an_intermediate_commit_batch_does_not_sweep_a_later_batchs_staged_objects`). A third, never
/// referenced chunk stands in for an unrelated straggler still sitting in the session's staging
/// prefix, proving the final sweep is session-wide, not scoped to the hashes the last batch named.
#[tokio::test(flavor = "multi_thread")]
async fn a_multi_batch_commit_lift_does_not_sweep_staging_until_the_final_batch_over_s3() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let (_area, harvest, _main_head, identity) =
        build_chunked_warehouse("chunk-batches", CHUNK_THRESHOLD + 6 * 1024 * 1024);
    assert!(
        identity.chunk_hashes.len() >= 3,
        "need at least three chunks: one per batch plus a never-referenced straggler"
    );

    let config = test_config(&endpoint);
    provision(&config).await;
    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (s3, _dynamodb) = raw_clients(&config).await;
    let bucket = config.bucket.clone();
    let (objects, refs) = build_stores(&config, bridge).await.expect("stores");

    let session = "lift-batches";
    let first_chunk = identity.chunk_hashes[0].clone();
    let second_chunk = identity.chunk_hashes[1].clone();
    let straggler = identity.chunk_hashes[2].clone();

    // Stage every chunk this test touches straight via the real client (the presigned-PUT path
    // itself is proven end to end above; this test is about the sweep, not the upload).
    for hash in [&first_chunk, &second_chunk, &straggler] {
        let bytes = harvest.objects[hash].clone();
        chunk_stage_raw(&s3, &bucket, &config.warehouse_id, session, hash, bytes).await;
    }

    // The background staging verifier has caught up on batch 1's chunk only.
    let (objects, outcome) = chunk_promote(objects, session, &first_chunk).await;
    assert_eq!(outcome, PromoteOutcome::Promoted);

    // Intermediate batch (`more: true`): presence-checks the promoted chunk, must not sweep.
    let (objects, refs, result) =
        chunk_commit_lift(objects, refs, session, vec![], vec![first_chunk.clone()], true).await;
    result.expect("the intermediate batch commits");

    let staged = chunk_list_staging_keys(&s3, &bucket, &config.warehouse_id, session).await;
    assert!(
        staged.iter().any(|key| key.ends_with(&second_chunk)),
        "batch 2's staged chunk must survive an intermediate (more) batch: {:?}",
        staged
    );
    assert!(
        staged.iter().any(|key| key.ends_with(&straggler)),
        "an object no batch names must also survive an intermediate batch: {:?}",
        staged
    );

    // The verifier catches up on batch 2's chunk before the final batch commits.
    let (objects, outcome) = chunk_promote(objects, session, &second_chunk).await;
    assert_eq!(outcome, PromoteOutcome::Promoted);

    // Final batch (`more: false`): presence-checks batch 2's chunk and sweeps the whole
    // session — including the straggler, which no batch ever named.
    let (_objects, _refs, result) =
        chunk_commit_lift(objects, refs, session, vec![], vec![second_chunk.clone()], false).await;
    result.expect("the final batch commits");

    let staged_after = chunk_list_staging_keys(&s3, &bucket, &config.warehouse_id, session).await;
    assert!(
        staged_after.is_empty(),
        "the final (more: false) batch sweeps the whole session, straggler included: {:?}",
        staged_after
    );
}

/// PROOF 3 — the commit-gate closure audit's chunk descent (§9.4b W4), over real S3 + DynamoDB:
/// `Head::ref_update` refuses a ref whose chunked file is missing even one chunk (the recipe
/// itself, and every other chunk, is present — a walk that stopped at the recipe would wrongly
/// pass), then commits once the withheld chunk is uploaded. The real-backend analogue of
/// `protocol.rs`'s `a_ref_update_with_a_missing_chunk_is_refused`, plus the store-backed
/// `load_recipe_chunks` read (`Head::ref_update`'s local closure over
/// `object_utils::parse_recipe_bytes`) against a recipe actually sitting in S3, not a fake.
#[tokio::test(flavor = "multi_thread")]
async fn ref_update_refuses_a_missing_chunk_and_commits_once_complete_over_s3_and_dynamodb() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let (_area, harvest, main_head, identity) =
        build_chunked_warehouse("chunk-w4", CHUNK_THRESHOLD + 2 * 1024 * 1024);

    let config = test_config(&endpoint);
    provision(&config).await;
    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (objects, refs) = build_stores(&config, bridge).await.expect("stores");
    let head = Head::new(objects, refs);

    let victim = identity.chunk_hashes[0].clone();
    let expected_chunks = identity.chunk_hashes.clone();
    let recipe_hash = identity.recipe_hash.clone();

    tokio::task::spawn_blocking(move || {
        // Seed everything except one chunk directly into the canonical namespace (mirrors how
        // `a_head_untrusted_lift_commits_over_s3_and_dynamodb` above seeds a closure).
        for (hash, bytes) in &harvest.objects {
            if *hash == victim {
                continue;
            }
            head.objects.put_verified(hash, bytes).expect("seed object");
        }
        for (hash, sidecar) in &harvest.signatures {
            head.objects.put_signature(hash, sidecar).expect("seed signature");
        }
        assert!(
            head.objects.exists(&recipe_hash).expect("exists"),
            "the recipe itself is present on the head"
        );

        let request =
            RefUpdateRequest { old_head: None, new_head: main_head.clone(), tombstone: None };
        let err = head
            .ref_update(&Principal::Static, "main", &request)
            .expect_err("a missing chunk fails the closure");
        assert_eq!(err.status, forklift_aws_lambda::Status::Unprocessable);

        // The control: upload the withheld chunk, and the identical update now commits.
        let victim_bytes = harvest.objects[&victim].clone();
        head.objects.put_verified(&victim, &victim_bytes).expect("upload the last chunk");
        head.ref_update(&Principal::Static, "main", &request)
            .expect("complete once every chunk is present");

        assert_eq!(head.handshake().expect("handshake").pallets.get("main"), Some(&main_head));

        // The store-backed `load_recipe_chunks` path: read the promoted recipe back from real S3
        // and parse it — exactly as `Head::ref_update`'s closure does for the gate above.
        let bytes = head.objects.get(&recipe_hash).expect("get").expect("recipe present");
        let recipe = object_utils::parse_recipe_bytes(&recipe_hash, &bytes).expect("parses");
        let chunk_hashes: Vec<String> = recipe.chunks.into_iter().map(|chunk| chunk.hash).collect();
        assert_eq!(chunk_hashes, expected_chunks);
    })
    .await
    .expect("the blocking closure audit");
}

/// PROOF 4 — a full clone of a chunked file from the AWS head, end to end through the real
/// CLI: presigned chunk `GET`s (redirects) hash-verify (`assemble_chunked_file`'s incremental
/// `Blake3`) and the file materializes byte-identical. Reuses [`StagingHead`] unmodified — the
/// staging verifier, the presigned PUT/GET machinery and `commit_lift` pagination are all
/// type-blind (see `head.rs`/`aws/s3.rs`'s module docs), so a chunked file needs no special
/// handling anywhere in this harness; it only needs to be big enough to be stored chunked.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_lifts_and_franchises_a_chunked_file_over_s3_and_dynamodb() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let head = StagingHead::start(&config, bridge).await;

    let area = Area::new("cli-staging-chunked");
    prepare(&area, "wh");
    area.write_large_file("wh/big.bin", 0xBADA55, CHUNK_THRESHOLD + 5 * 1024 * 1024);
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "a giant"]);
    area.forklift("wh", &["config", "set", "remote.url", &head.url]);

    // The money shot: lift a chunked file through the staging flow (a failed staging PUT, a
    // rejected commit, or a refused ref update would make `forklift lift` exit non-zero, which
    // `Area::forklift` turns into a panic).
    area.forklift("wh", &["lift"]);

    // Clone a fresh copy back down through the same head — every chunk travels a presigned
    // `GET` redirect, and `assemble_chunked_file` re-verifies the whole content hash as it writes.
    area.forklift(".", &["clone", &head.url, "clone"]);

    let original = std::fs::read(area.path("wh/big.bin")).expect("read the source giant");
    let materialized = std::fs::read(area.path("clone/big.bin")).expect("read the cloned giant");
    assert_eq!(
        materialized, original,
        "the cloned chunked file must be byte-identical to the source"
    );
}

/// The staged digest intake end to end through the real CLI, over S3 and DynamoDB: a recipe the
/// host withholds before it ever held a copy is left out of the lift, the CLI uploads its copy to
/// the presigned intake target and has the head read it, and the ref update that names it chunked
/// lands. The head records the recipe's digest, keeps no intake copy, and holds no recipe.
// Revert: send this head nothing (the handshake's `none`) → the ref update is refused as content
// the host cannot judge, and the lift exits non-zero → red. Revert: keep the copy in
// `take_intake` → the `intake/` listing → red.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_sends_a_withheld_recipe_through_the_staged_digest_intake() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let head = StagingHead::start(&config, bridge.clone()).await;
    let (raw_s3, _) = raw_clients(&config).await;

    let area = Area::new("cli-staging-intake");
    prepare(&area, "wh");
    area.write_file("wh/readme.txt", "hello intake\n");
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "first"]);
    area.forklift("wh", &["config", "set", "remote.url", &head.url]);
    area.forklift("wh", &["lift"]);

    area.write_large_file("wh/big.bin", 0x5EED, CHUNK_THRESHOLD + 5 * 1024 * 1024);
    area.forklift("wh", &["load", "."]);
    area.forklift("wh", &["stack", "-m", "a giant"]);

    let (recipe, digest) = {
        let _scope = StorageRootScope::enter(&area.path("wh"));
        let main = harvest(&area.path("wh")).head_of("main").expect("main head");
        let tree =
            object_utils::load_tree(&object_utils::load_parcel(&main).expect("parcel").tree_hash)
                .expect("tree");
        let recipe = tree
            .get_files()
            .find(|(name, _)| name.as_str() == "big.bin")
            .expect("the file")
            .1
            .hash
            .clone();
        let bytes = file_utils::retrieve_object_by_hash(&recipe).expect("the recipe");
        let digest =
            forklift_core::util::withholding::recipe_digest(&recipe, &bytes).expect("a recipe");
        (recipe, digest)
    };

    let (objects, refs) = build_stores(&config, bridge.clone()).await.expect("stores");
    let (objects, refs) = (Arc::new(objects), Arc::new(refs));
    {
        let (refs, recipe) = (Arc::clone(&refs), recipe.clone());
        tokio::task::spawn_blocking(move || {
            forklift_aws_lambda::withheld::add(&*refs, &recipe, "court order 2026-71")
                .expect("withhold")
        })
        .await
        .expect("the withhold");
    }

    // A failed intake leaves the ref update refused, which `Area::forklift` turns into a panic.
    area.forklift("wh", &["lift"]);

    let item = {
        let (refs, recipe) = (Arc::clone(&refs), recipe.clone());
        tokio::task::spawn_blocking(move || {
            forklift_aws_lambda::withheld::list(&*refs)
                .expect("list")
                .into_iter()
                .find(|listed| listed.hash == recipe)
                .expect("the item")
                .item
        })
        .await
        .expect("the item read")
    };
    assert_eq!(item.chunks.as_deref(), Some(digest.as_str()), "the digest is recorded: {:?}", item);

    let intake = raw_s3
        .list_objects_v2()
        .bucket(&config.bucket)
        .prefix("intake/")
        .send()
        .await
        .expect("list intake");
    assert!(intake.contents().is_empty(), "no intake copy is kept: {:?}", intake.contents());

    let held = {
        let recipe = recipe.clone();
        tokio::task::spawn_blocking(move || objects.exists(&recipe).expect("exists"))
            .await
            .expect("the probe")
    };
    assert!(!held, "the recipe is not promoted");
}

/// The withheld items over real DynamoDB: an operator's add is refused on a warehouse holding
/// nothing, lands beside a pallet's first write, and the listing reads every item back, across
/// pages, in hash order, with none of the warehouse's other items and none of another's.
// Revert: drop the pagination in `query_prefix` → only the first page is listed → red.
#[tokio::test(flavor = "multi_thread")]
async fn dynamo_ref_store_lists_every_withheld_item_of_its_warehouse() {
    let Some(endpoint) = endpoint() else {
        eprintln!("skipping: FORKLIFT_AWS_TEST_ENDPOINT is unset");
        return;
    };

    let config = test_config(&endpoint);
    provision(&config).await;

    let bridge = AsyncBridge::current().expect("a multi-thread runtime");
    let (_s3, dynamo) = build_clients(&config).await.expect("clients");
    let (_objects, refs) = build_stores(&config, bridge.clone()).await.expect("stores");
    let other = DynamoRefStore::new(
        dynamo,
        config.table.clone(),
        unique("warehouse"),
        "main".to_string(),
        bridge,
    );

    tokio::task::spawn_blocking(move || {
        let first = "a".repeat(64);
        let refused = forklift_aws_lambda::withheld::add(&refs, &first, "order")
            .expect_err("an unborn warehouse");
        assert!(refused.contains("holds nothing yet"), "{}", refused);

        let fence = format::gate(&refs).expect("a new warehouse is served");
        refs.compare_and_set_head(
            PalletNamespace::User,
            "main",
            ExpectedHead::Unborn,
            &"1".repeat(64),
            OfficePrecondition::NotConsumed,
            RedactionsPrecondition::NotConsumed,
            None,
            None,
            None,
            &fence,
            &request_token(),
        )
        .expect("the first write stamps the format");

        // Each statement near its cap, so the items span more than one 1 MB page.
        let statement = "s".repeat(forklift_core::util::withholding::STATEMENT_MAX_CHARS);
        let mut hashes: Vec<String> = (0..1200u32).map(|n| format!("{:064x}", n)).collect();
        for hash in &hashes {
            forklift_aws_lambda::withheld::add(&refs, hash, &statement).expect("add");
        }
        hashes.sort();

        let listed = forklift_aws_lambda::withheld::list(&refs).expect("list");
        assert_eq!(listed.iter().map(|entry| entry.hash.clone()).collect::<Vec<_>>(), hashes);
        assert!(listed.iter().all(|entry| entry.item.statement == statement));
        assert!(forklift_aws_lambda::withheld::list(&other).expect("list another").is_empty());

        // The transactional read answers in the order asked, absent or present, and an item with no
        // witness, confirmed by it, is damage; adding it again makes the witness anew.
        let pair = [ItemKey::Withheld(&first), ItemKey::WithheldWitness(&first)];
        let read = |refs: &DynamoRefStore, pair| match refs
            .get_items_together(pair)
            .expect("the transactional read")
        {
            ItemsRead::Read(states) => states,
            ItemsRead::Contended => panic!("nothing contends with this read"),
        };
        assert_eq!(read(&refs, pair), [None, None]);

        let alone = forklift_aws_lambda::withheld::encode(
            &forklift_aws_lambda::withheld::WithheldItem::new("order", 7),
        );
        let write = ItemWrite { key: pair[0], state: &alone, expected: None };
        let fence = format::gate(&refs).expect("served");
        assert_eq!(
            refs.put_items(&[write], &fence).expect("the item alone"),
            RedactionWrite::Written
        );
        assert_eq!(read(&refs, pair), [Some(alone.clone()), None]);
        assert_eq!(read(&refs, [pair[1], pair[0]]), [None, Some(alone)]);

        let refused =
            forklift_aws_lambda::withheld::list(&refs).expect_err("an item with no witness");
        assert!(
            forklift_core::error::frames_code(
                &refused,
                forklift_core::error::RefusalCode::WithheldDamaged
            ),
            "{}",
            refused
        );
        assert!(refused.contains(&first), "{}", refused);

        let mended = forklift_aws_lambda::withheld::add(&refs, &first, "order").expect("add again");
        assert!(mended.lost.witness && !mended.lost.item, "{:?}", mended);
        assert_eq!(
            forklift_aws_lambda::withheld::list(&refs).expect("list again").len(),
            hashes.len() + 1
        );
    })
    .await
    .expect("the withheld items");
}
