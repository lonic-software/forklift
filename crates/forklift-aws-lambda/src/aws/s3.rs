//! [`S3ObjectStore`]: the byte plane on `aws-sdk-s3`.
//!
//! # Key layout
//!
//! One bucket, six prefixes, and the boundary between them *is* invariant 1. Every key but a
//! response's names the warehouse it belongs to, right after its prefix: a store is built for one
//! warehouse ([`S3ObjectStore::new`]) and reads and writes only under that warehouse's keys, so
//! one warehouse on a shared bucket can neither fetch another's objects nor learn which hashes
//! another holds. A warehouse id never contains `/` (`warehouse_utils::validate_warehouse_id`),
//! so no warehouse's keys sit under another's.
//!
//! * `objects/{warehouse}/{hash}` — the **canonical** namespace. Everything here is hash-verified,
//!   and the only two write paths into it are [`put_verified`](S3ObjectStore::put_verified) (which
//!   hashes the bytes first) and [`verify_and_promote`](S3ObjectStore::verify_and_promote) (which
//!   hashes the staged bytes first). Both then check the object's form as core's own store does
//!   (`object_utils::check_object_form`, or `ObjectFormCheck` over a streamed object), so no object
//!   reaches this prefix in a second spelling, under a second name. Nothing else can put a key
//!   here — in particular, no presigned `PUT` ever addresses this prefix.
//! * `staging/{warehouse}/{session}/{hash}` — where a client's presigned `PUT` lands. Bytes here
//!   are invisible to [`exists`](S3ObjectStore::exists)/[`get`](S3ObjectStore::get); they become
//!   fetchable only when `verify_and_promote` copies them to `objects/{warehouse}/{hash}` after
//!   checking the hash and the form. This is the whole reason a `PUT` target needs a lift session. The staging
//!   verifier Lambda learns the warehouse to promote into from this key ([`parse_staging_key`]).
//! * `signatures/{warehouse}/{parcel_hash}` — signature sidecars, immutable like objects. A
//!   distinct prefix, never `objects/`, because a parcel's sidecar shares the parcel's hash and
//!   must not collide with the parcel object.
//! * `responses/{warehouse}/{content_hash}` — offloaded `batch` bundles, ephemeral and
//!   content-addressed, deliberately outside `objects/` so nothing here is reachable as an object
//!   (invariant 1 is not in play; the client verifies every record on import regardless). A
//!   response is reached only through the presigned URL the head hands back; it is keyed by its
//!   warehouse so an applied redaction's late sweep can find the bundles that may hold its content.
//! * `redaction-work/{warehouse}/{name}` — a redaction scan's progress between invocations; never
//!   an object and never served.
//! * `intake/{warehouse}/{hash}` — a client's copy of a recipe the warehouse withholds, uploaded
//!   so the head can record the recipe's chunk-list digest. Outside `staging/`, because the
//!   staging verifier deletes every staged copy of withheld content before the head could read
//!   it; [`take_intake`](S3ObjectStore::take_intake) reads it once and deletes it, and nothing
//!   ever promotes or serves it.
//!
//! Warehouses in AWS format 1 kept objects and signatures at `objects/{hash}` and
//! `signatures/{hash}`, shared by every warehouse. Nothing here reads those keys, and the format
//! gate refuses such a warehouse before any of them could be looked for (`format::gate`).
//!
//! # The conditional-write CAS
//!
//! S3 has no lock, so the atomicity the fake gets from its `objects` mutex comes here from an
//! `If-None-Match: *` conditional `PUT`: the write succeeds only if the key does not yet
//! exist, else S3 answers `412`. That single primitive gives `put_verified` its
//! `Created`/`AlreadyPresent` split and lets two promoters race onto one canonical key with
//! exactly one winner — the atomicity the fake's module docs say "an S3 + DynamoDB backend
//! owes."
//!
//! # Bounded memory on the promote path (§ review, C1)
//!
//! [`verify_and_promote`](S3ObjectStore::verify_and_promote) hash-verifies a **staged**
//! object a client uploaded straight to storage — bytes this process has never seen. An
//! authenticated lifter can presign-PUT an object of any size to staging and name it in
//! `commit_lift`; a naive "download the whole thing, then hash it" implementation buffers an
//! attacker-controlled number of bytes in Lambda RAM before it ever gets to decide anything,
//! which is an OOM DoS with no signature or trust required. Two mechanisms close it:
//!
//! * **Below [`STREAMING_THRESHOLD_BYTES`]** (small control-plane objects — parcels, trees,
//!   signatures — which are the common case `commit_lift` handles synchronously): the simple
//!   buffer-then-hash-then-`put_if_absent` path, bounded by the threshold itself, so there is
//!   no unbounded allocation to begin with.
//! * **At or above it**: a blob or chunk is never buffered. [`stream_hash_capped`] reads it in
//!   chunks through an incremental Blake3 hasher and core's `ObjectFormCheck` — memory use is
//!   bounded by one chunk, not by the object's size — aborting the moment the running total passes
//!   [`MAX_STAGED_OBJECT_BYTES`], the hard ceiling regardless of path. The form check holds only
//!   the header and a blob's version, except for a tree, parcel or recipe, which it holds up to
//!   core's whole-object ceiling (`MAX_OBJECT_BYTES`) to check, refusing one past it (and never
//!   holding one whose header declares it past it). The verifier Lambda's store never holds one:
//!   it leaves it staged for the lift commit, in the control plane, sized to hold it
//!   ([`S3ObjectStore::leaving_large_structured_staged`]). Once the hash
//!   and the form are known good, promotion moves the bytes with a server-side `CopyObject` rather
//!   than re-uploading them from a buffer this process would otherwise have had to hold.
//!
//! Streaming introduces its own hazard: the presigned staging URL is still valid for the rest
//! of its TTL, so a client can `PUT` **different** bytes to the same staged key between the
//! `GET` this store just streamed and the `CopyObject` that promotes it (a TOCTOU). The copy
//! is pinned against exactly that hazard with `copy_source_if_match(etag)`, where `etag` is
//! captured from the same `GetObject` response the hash was streamed from — the copy then
//! either transfers the *exact* bytes just hashed, or fails, and `verify_and_promote` loops
//! (bounded by [`MAX_PROMOTE_ATTEMPTS`]) to re-hash whatever is there now. See
//! [`S3ObjectStore::copy_staged_to_canonical`] for how the destination side of that copy also
//! gets a conditional write, and what happens when a backend does not honor it.
//!
//! # Presigned URLs
//!
//! Reads and staged writes are handed to the client as presigned URLs (a `307` from the
//! head), so object bytes never traverse the control plane. Every presigned URL is valid for
//! [`PRESIGN_TTL`] — short, constant, and the same for reads and writes. A presigned `PUT` is
//! constructible by exactly two private helpers, [`S3ObjectStore::presign_staging_put`] and
//! [`S3ObjectStore::presign_intake_put`], which hardcode the `staging/` and `intake/` prefixes;
//! there is no code path that presigns a `PUT` to a hash key.
//!
//! A presigned `PUT` (SigV4 query-string auth) cannot itself carry a size **range**
//! condition — that is a presigned-**POST** policy feature (`content-length-range`), which
//! this SDK does not expose a builder for, and which is orthogonal to the query-string
//! signing every other endpoint here uses. So [`MAX_STAGED_OBJECT_BYTES`] is not, and cannot
//! be, enforced by the URL; it is enforced where it actually can be — the streaming read
//! above — which is a stronger guarantee anyway: it bounds every staged object regardless of
//! how or whether the client's `Content-Length` header matched anything.
//!
//! # Operational requirement: expire abandoned staging objects (§9.4b Stage 3, W2)
//!
//! [`discard_session`](S3ObjectStore::discard_session) sweeps a lift session's
//! `staging/{warehouse}/{session}/` prefix, but only ever runs when a client actually calls
//! `commit_lift` with the session's *final*
//! batch (`more: false`) — see `Head::commit_lift`. A client that dies mid-lift (crash, killed
//! process, a bay that is simply abandoned) never issues that final call, so its staged objects are
//! never swept by any code path here: nothing in this store, or in the head, ever revisits a
//! session it was not explicitly told is done. Paginated commits (`more: true` batches) widen the
//! pre-existing window — the more batches a lift needs, the longer it stays "in flight" and
//! abandonable before the final sweep — but the underlying gap (an unswept `staging/` key with no
//! code path back to it) predates pagination and would exist even for a single-shot lift that never
//! reaches its one and only commit call.
//!
//! **This is not closed in code.** The fix is operational, not a store method: the deploying
//! operator **must** configure an S3 bucket lifecycle rule that expires objects under the
//! `staging/` prefix after a fixed age (a week — comfortably longer than any legitimate lift is
//! expected to take, including a paginated one, and short enough that abandoned sessions do not
//! accumulate indefinitely). Without such a rule, an abandoned session — or a client that sets
//! `more: true` forever and never sends a final batch, maliciously or by a bug — grows the
//! `staging/` prefix without bound. This is deliberately out of scope for Stage 3: no code change
//! closes it here, and it must be re-verified whenever the deployment/infrastructure story for this
//! head is documented or automated (Terraform/CDK, a setup script, an operator runbook).

use std::time::{Duration, SystemTime};

use aws_sdk_s3::operation::get_object::GetObjectOutput;
use aws_sdk_s3::operation::head_object::HeadObjectError;
use aws_sdk_s3::presigning::PresigningConfig;
use aws_sdk_s3::primitives::ByteStream;
use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
use aws_smithy_runtime_api::client::result::SdkError;

use forklift_core::enums::object_type::ObjectType;
use forklift_core::util::object_utils::ObjectFormCheck;
use forklift_core::util::{object_utils, warehouse_utils};

use crate::aws::s3_ops::S3Ops;
use crate::aws::sdk::{
    describe, http_status, is_head_object_not_found, is_no_such_key, is_precondition_failed,
};
use crate::blocking::AsyncBridge;
use crate::store::{
    IntakeCopy, ObjectAccess, ObjectStore, OffloadedResponse, PromoteOutcome, PutOutcome,
    PutTarget, SignatureOutcome,
};

/// How long a presigned URL is valid. Short and constant, the same for a read and a staged
/// write: long enough for a client to upload or download one object over a slow link, short
/// enough that a leaked URL is a small window. 15 minutes matches the SDK's own default and
/// the hosted deployment's assumption of a live, actively-lifting client.
pub const PRESIGN_TTL: Duration = Duration::from_secs(15 * 60);

/// The boundary between the two promotion strategies in [`ObjectStore::verify_and_promote`]:
/// below this, buffer the whole staged object and hash it in one shot (bounded, so safe, and
/// simpler); at or above it, never buffer — stream-hash and promote via `CopyObject`. 8 MiB
/// comfortably covers real control-plane objects (parcels, trees, signature sidecars are all
/// small by construction) while being far too small for even many concurrent promotions to
/// meaningfully pressure Lambda's memory.
///
/// `pub` (and re-exported from `aws::`) so the LocalStack integration suite can size a staged
/// object relative to the real boundary instead of duplicating the number.
pub const STREAMING_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;

/// The hard ceiling on a staged object's size, enforced while streaming (see the module
/// docs). 5 GiB is S3's own single-`PUT` maximum — generous enough that no legitimate blob
/// ever hits it, since anything larger would not have fit through a single presigned `PUT` in
/// the first place.
///
/// This cap is **size-only, not per-type**: the backstop for a blob, the one type core does not hold
/// to the whole-object ceiling when it streams one. The per-type ceilings the format sets (§9.4b)
/// are core's, applied by the form check `verify_and_promote` runs on every staged object: a chunk
/// past `MAX_CHUNK_BYTES` (4 MiB) is refused mid-stream, and a tree, parcel or recipe past
/// `MAX_OBJECT_BYTES` (64 MiB) is refused, exactly as `object_utils::store_object_stream` refuses
/// them.
const MAX_STAGED_OBJECT_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// How many times [`ObjectStore::verify_and_promote`] retries the streaming path when a
/// client's re-`PUT` to the staging URL invalidates the `CopyObject` source pin mid-promotion.
/// Each attempt is a full re-`GET`+re-hash, so this bounds the cost a churning client can
/// impose to a small constant rather than an unbounded retry loop.
const MAX_PROMOTE_ATTEMPTS: u32 = 3;

/// How many chunk-presence probes [`ObjectStore::objects_missing`] runs against S3 at once. Each is
/// one `HeadObject` round trip; a changed large file lists thousands of chunks, and API Gateway caps
/// the whole ref-update invocation at 29 seconds. 64 in flight keeps the batch well inside that
/// budget for the realistic 1–2 GiB case (~1–2k chunks clear in ~1–2 s at typical in-region `HEAD`
/// latency) while staying comfortably under the SDK's HTTP connection pool and S3's per-prefix
/// request rate — so it neither starves throughput nor invites `503 SlowDown`. It is a concurrency
/// *width*, not a spawn count: [`futures`]' `buffer_unordered` polls that many futures on the one
/// blocking thread the head already runs on, which is why each probe may borrow `&self`.
const MISSING_PROBE_CONCURRENCY: usize = 64;

/// The user metadata key every canonical object carries, naming its kind (`blob`, `tree`,
/// `parcel`, `recipe` or `chunk`), so a ref update's closure walk reads an object's kind from the
/// `HEAD` it already makes for presence. S3 sends it as `x-amz-meta-forklift-kind`. A canonical
/// object without it is refused as unreadable, never read as present.
pub(crate) const KIND_METADATA: &str = "forklift-kind";

/// The body of an opened key, whole.
async fn read_body(key: &str, output: GetObjectOutput) -> Result<Vec<u8>, String> {
    let bytes =
        output.body.collect().await.map_err(|err| format!("S3 read of {} failed: {}", key, err))?;

    Ok(bytes.to_vec())
}

/// How many of the leading `opened` objects are at most `byte_limit` bytes together: at least one,
/// where there is one.
fn fitting(opened: &[Result<Option<GetObjectOutput>, String>], byte_limit: u64) -> usize {
    let mut held: u64 = 0;

    opened
        .iter()
        .enumerate()
        .take_while(|(index, opened)| {
            let size = match opened {
                Ok(Some(output)) => output
                    .content_length()
                    .and_then(|size| u64::try_from(size).ok())
                    .unwrap_or(u64::MAX),
                _ => 0,
            };
            held = held.saturating_add(size);

            *index == 0 || held <= byte_limit
        })
        .count()
}

/// The canonical key of `warehouse`'s object — the only prefix `exists`/`get`/`access` read,
/// and the only prefix hash-verified writes target.
fn object_key(warehouse: &str, hash: &str) -> String {
    format!("objects/{}/{}", warehouse, hash)
}

/// The staging key an upload for `hash` lands at under `warehouse`'s lift `session`. Never an
/// `objects/` key: bytes here are unverified and unfetchable until promotion (invariant 1).
fn staging_key(warehouse: &str, session: &str, hash: &str) -> String {
    format!("staging/{}/{}/{}", warehouse, session, hash)
}

/// The prefix sweeping a whole session's staged uploads.
fn staging_prefix(warehouse: &str, session: &str) -> String {
    format!("staging/{}/{}/", warehouse, session)
}

/// A staged upload's place, parsed back out of its key ([`parse_staging_key`]).
#[derive(Debug, PartialEq, Eq)]
pub struct StagedKey<'a> {
    pub warehouse: &'a str,
    pub session: &'a str,
    pub hash: &'a str,
}

/// Parse a `staging/{warehouse}/{session}/{hash}` key into its parts: how the staging verifier
/// Lambda, which is given only the key, learns which warehouse to promote into. `None` for any
/// other shape, an AWS format 1 key `staging/{session}/{hash}` included, and for a warehouse
/// segment that is not a valid warehouse id. The hash is not judged here; promotion hashes the
/// bytes and refuses a mismatch.
pub fn parse_staging_key(key: &str) -> Option<StagedKey<'_>> {
    let mut segments = key.strip_prefix("staging/")?.split('/');
    let (warehouse, session, hash) = (segments.next()?, segments.next()?, segments.next()?);

    if segments.next().is_some() || session.is_empty() || hash.is_empty() {
        return None;
    }

    warehouse_utils::validate_warehouse_id(warehouse).ok()?;

    Some(StagedKey { warehouse, session, hash })
}

/// `warehouse`'s signature-sidecar key for a parcel. A distinct prefix so it never collides with
/// the parcel object at the same hash.
fn signature_key(warehouse: &str, parcel_hash: &str) -> String {
    format!("signatures/{}/{}", warehouse, parcel_hash)
}

/// `warehouse`'s key for the redaction work object `name`: a scan's progress between invocations.
/// A distinct prefix, so a work object is never an object, a staged upload or a response.
fn work_key(warehouse: &str, name: &str) -> String {
    format!("redaction-work/{}/{}", warehouse, name)
}

/// `warehouse`'s key for a client's copy of the withheld recipe `hash`, which the digest intake
/// reads once. Neither an `objects/` nor a `staging/` key: nothing promotes it, and the staging
/// verifier never sees it.
fn intake_key(warehouse: &str, hash: &str) -> String {
    format!("intake/{}/{}", warehouse, hash)
}

/// `warehouse`'s prefix for offloaded response bodies.
fn response_prefix(warehouse: &str) -> String {
    format!("responses/{}/", warehouse)
}

/// `warehouse`'s ephemeral, content-addressed key of an offloaded response body. Outside
/// `objects/`, so nothing here is ever an object at a hash key.
fn response_key(warehouse: &str, content_hash: &str) -> String {
    format!("{}{}", response_prefix(warehouse), content_hash)
}

/// Percent-encode a key for the key portion of a `CopySource` value (`bucket/key`). AWS
/// requires the source path URL-encoded; unlike a request path, the `/` segment separators
/// must stay literal, or the source would resolve to the wrong object entirely.
fn percent_encode_copy_source_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());

    for byte in key.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{:02X}", byte)),
        }
    }

    out
}

/// The S3-backed [`ObjectStore`]: the byte plane of an AWS serverless head, for one warehouse.
///
/// Every method is synchronous (the settled sync/async seam) and drives the async SDK through the
/// [`AsyncBridge`]. It must be built inside a multi-thread runtime and its methods called
/// from a blocking thread, exactly as the `Head` contract requires.
pub struct S3ObjectStore {
    client: S3Ops,
    bucket: String,
    warehouse: String,
    bridge: AsyncBridge,
    /// Whether [`ObjectStore::verify_and_promote`] streams a tree, parcel or recipe at or above
    /// [`STREAMING_THRESHOLD_BYTES`], holding it to check it, or leaves it staged
    /// ([`PromoteOutcome::LeftStaged`]). See [`S3ObjectStore::leaving_large_structured_staged`].
    holds_large_structured: bool,
}

/// The outcome of a conditional (`If-None-Match: *`) write: it landed, or the key already
/// existed. Every other failure is a genuine error.
enum Conditional {
    /// The write succeeded — the key was free and now holds these bytes.
    Written,
    /// The key already existed; nothing was written (`412`).
    AlreadyExists,
}

/// The outcome of hashing a staged object's bytes without buffering them (see
/// [`stream_hash_capped`]).
enum StreamHash {
    /// The whole object was read.
    Hash {
        /// Its Blake3 hash, computed incrementally.
        actual: String,
        /// Its form, to be finished once the hash verifies.
        form: ObjectFormCheck,
    },
    /// The object exceeded [`MAX_STAGED_OBJECT_BYTES`] before it finished streaming; hashing
    /// was abandoned rather than let the transfer keep going indefinitely.
    TooLarge,
    /// The object's form was refused before it finished streaming (a chunk past the chunk
    /// ceiling, which no hash would make storable): core's refusal.
    Refused(String),
    /// The object is a tree, parcel or recipe and the caller does not hold one: the rest of it was
    /// not read.
    Structured,
}

/// The outcome of the ETag-pinned server-side copy in [`S3ObjectStore::copy_staged_to_canonical`].
enum CopyOutcome {
    /// The copy landed at the canonical key.
    Copied,
    /// The destination already held this hash — a racing promoter won (see the module docs'
    /// note on the destination condition).
    AlreadyPresent,
    /// The *source* changed since it was hashed (the `copy_source_if_match` pin failed): a
    /// client re-`PUT` the staging key while this promotion was in flight. The caller should
    /// re-fetch and re-hash.
    SourceChanged,
}

/// Stream-hash a staged object's body without ever buffering it whole: read it in chunks,
/// feed each into an incremental Blake3 hasher, and abort once `cap` is exceeded. Blake3's
/// incremental hasher (`update` called any number of times) produces exactly the hash a
/// one-shot `blake3::hash` over the same bytes would — the same identity
/// `object_utils::hash_object_bytes` checks — so this is not a different verification, only a
/// bounded-memory way to run it.
///
/// The same bytes go through core's [`ObjectFormCheck`] for the object named `claimed_hash`, so the
/// staged object's form is judged by the rules core's own streaming store applies.
///
/// When `holds_structured` is false, a tree, parcel or recipe is answered
/// [`StreamHash::Structured`] once its header is read, before any of it is held.
///
/// A free function (not a method) so a unit test can drive it with a small `cap` and a small
/// `ByteStream`, without any AWS credentials or a multi-gigabyte payload.
async fn stream_hash_capped(
    mut body: ByteStream,
    cap: u64,
    claimed_hash: &str,
    holds_structured: bool,
) -> Result<StreamHash, String> {
    let mut hasher = blake3::Hasher::new();
    let mut form = ObjectFormCheck::new(claimed_hash);
    let mut total: u64 = 0;

    while let Some(chunk) =
        body.try_next().await.map_err(|err| format!("reading the staged object failed: {}", err))?
    {
        total += chunk.len() as u64;

        if total > cap {
            return Ok(StreamHash::TooLarge);
        }

        hasher.update(&chunk);

        if let Err(refusal) = form.update(&chunk) {
            return Ok(StreamHash::Refused(refusal));
        }

        if !holds_structured
            && matches!(
                form.object_type(),
                Some(ObjectType::Tree | ObjectType::Parcel | ObjectType::Recipe)
            )
        {
            return Ok(StreamHash::Structured);
        }
    }

    Ok(StreamHash::Hash { actual: hasher.finalize().to_hex().to_string(), form })
}

/// Read `body` whole, or `None` once it passes `cap` bytes, which stops the read there. A free
/// function so a unit test can drive it with a small `cap`.
async fn read_capped(mut body: ByteStream, cap: u64) -> Result<Option<Vec<u8>>, String> {
    let mut bytes = Vec::new();

    while let Some(chunk) =
        body.try_next().await.map_err(|err| format!("reading the intake copy failed: {}", err))?
    {
        if bytes.len() as u64 + chunk.len() as u64 > cap {
            return Ok(None);
        }

        bytes.extend_from_slice(&chunk);
    }

    Ok(Some(bytes))
}

/// Maps a raw `HeadObject` result to "does the key exist" — a free function (not inlined into
/// [`S3ObjectStore::key_exists`]) so a unit test can drive it with a synthetic `SdkError`, with
/// no S3 client, no network call, and no live AWS account required.
///
/// Three outcomes, not two: `Ok(_)` is present; the SDK's modeled `HeadObjectError::NotFound`
/// (see [`is_head_object_not_found`]'s docs) is genuinely absent; anything else — in particular a
/// bare `403 Forbidden` — is a **named** error, not folded into either. Folding a `403` into
/// `Ok(false)` would repeat [`is_no_such_key`]'s mistake in reverse (masking a real access failure
/// as an empty warehouse); the reason it gets its own arm rather than falling into the generic
/// `describe(...)` catch-all is that this exact status has one specific, common, non-obvious
/// cause worth naming: S3 answers `403` instead of `404` for a missing key when the caller's
/// effective permissions lack an unconditional `s3:ListBucket` grant on the bucket
/// (`docs/DEPLOYMENT.md`, "`s3:ListBucket` on both roles is unconditional, and has to be"). The
/// two JSON policies in `iam/` are not the only way to lose that grant — a `permissions_boundary_
/// arn` (`infra/aws-serverless/variables.tf`), an SCP, or a restrictive bucket policy all
/// reproduce the identical zero-diagnostic outage (every genuinely-new object's promotion or
/// lift fails with an opaque `500`) — so this message names the cause rather than assuming the
/// crate's own shipped IAM JSON is the only place it could go missing.
fn head_object_outcome<T>(
    result: Result<T, SdkError<HeadObjectError, HttpResponse>>,
) -> Result<bool, String> {
    match result {
        Ok(_) => Ok(true),
        Err(err) if is_head_object_not_found(&err) => Ok(false),
        Err(err) if http_status(&err) == Some(403) => Err(format!(
            "S3 head_object returned 403 Forbidden, not 404 — this is the signature of a caller \
             missing an unconditional s3:ListBucket grant on the bucket (S3 refuses to confirm a \
             key's absence without it), not necessarily an actually-missing key: {}",
            describe("S3 head_object", err),
        )),
        Err(err) => Err(describe("S3 head_object", err)),
    }
}

impl S3ObjectStore {
    /// Build `warehouse`'s store over an S3 `client` addressing `bucket`, driving its async calls
    /// through `bridge`. Capture the bridge on the runtime thread (see `aws::config`). Every key
    /// it reads or writes but a response's names `warehouse`.
    ///
    /// # Errors
    /// * `Err(String)` - `warehouse` is not a valid warehouse id, which could put its keys under
    ///   another warehouse's.
    pub fn new(
        client: S3Ops,
        bucket: String,
        warehouse: String,
        bridge: AsyncBridge,
    ) -> Result<S3ObjectStore, String> {
        warehouse_utils::validate_warehouse_id(&warehouse)?;

        Ok(S3ObjectStore { client, bucket, warehouse, bridge, holds_large_structured: true })
    }

    /// This store, made to leave a staged tree, parcel or recipe at or above
    /// [`STREAMING_THRESHOLD_BYTES`] staged rather than promote it: `verify_and_promote` answers
    /// [`PromoteOutcome::LeftStaged`] for it as soon as its header is read. The verifier Lambda's
    /// store, whose memory stays flat whatever it is sent: checking such an object holds all its
    /// bytes, and several times them for a recipe (core measured about four), so it is left to
    /// the control plane, the larger function (docs/DEPLOYMENT.md "Memory sizing" says what a tree
    /// near the ceiling needs). A client names every tree, parcel and recipe among the objects its
    /// lift commit promotes, so the commit promotes it there; one named only as a blob stays
    /// staged and its commit is never ready, and nothing unchecked is promoted either way.
    pub fn leaving_large_structured_staged(mut self) -> S3ObjectStore {
        self.holds_large_structured = false;
        self
    }

    /// Whether a key exists (an S3 `HEAD`). A `404` is `Ok(false)`, not an error. See
    /// [`is_head_object_not_found`]'s docs for the residual bucket-vs-key ambiguity this call
    /// cannot resolve — a limitation of `HeadObject` itself, not of this mapping.
    async fn key_exists(&self, key: &str) -> Result<bool, String> {
        head_object_outcome(self.client.head_object().bucket(&self.bucket).key(key).send().await)
    }

    /// The kind recorded on the object at `key` ([`KIND_METADATA`]), or `None` when the key is
    /// absent: one `HEAD`. An object present without a kind this build reads is an error naming the
    /// key, never read as presence: every canonical writer records it, so its absence is damage, or
    /// an object written before the format recorded it.
    async fn key_kind(&self, key: &str) -> Result<Option<ObjectType>, String> {
        let result = self.client.head_object().bucket(&self.bucket).key(key).send().await;
        let Ok(output) = result else {
            return head_object_outcome(result).map(|_| None);
        };
        let recorded = output.metadata().and_then(|metadata| metadata.get(KIND_METADATA));

        match recorded {
            None => Err(format!(
                "Object {} records no kind: it has no {} metadata.",
                key, KIND_METADATA
            )),
            Some(kind) => kind.parse::<ObjectType>().map(Some).map_err(|_| {
                format!(
                    "Object {} records a kind this head does not know in its {} metadata: \"{}\".",
                    key, KIND_METADATA, kind
                )
            }),
        }
    }

    /// The bytes at a key, or `None` when it is absent (`NoSuchKey` is `Ok(None)`; any other
    /// failure — including `NoSuchBucket` — is a genuine error, per [`is_no_such_key`]).
    async fn key_bytes(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        match self.open_key(key).await? {
            Some(output) => read_body(key, output).await.map(Some),
            None => Ok(None),
        }
    }

    /// [`key_bytes`](Self::key_bytes) of every key, in the order given, at most
    /// [`MISSING_PROBE_CONCURRENCY`] of them in flight at once.
    fn keys_bytes(&self, keys: Vec<String>) -> Vec<Result<Option<Vec<u8>>, String>> {
        use futures::stream::{self, StreamExt};

        self.bridge.block_on(async {
            stream::iter(keys.iter())
                .map(|key| self.key_bytes(key))
                .buffered(MISSING_PROBE_CONCURRENCY)
                .collect()
                .await
        })
    }

    /// Start reading a key: S3's answer with the body still to come, or `None` when the key is
    /// absent. Dropped, the rest of the body is never read.
    async fn open_key(&self, key: &str) -> Result<Option<GetObjectOutput>, String> {
        match self.client.get_object().bucket(&self.bucket).key(key).send().await {
            Ok(output) => Ok(Some(output)),
            Err(err) if is_no_such_key(&err) => Ok(None),
            Err(err) => Err(describe("S3 get_object", err)),
        }
    }

    /// A conditional `PUT`: write `bytes` at `key` only if the key does not already exist.
    /// The `If-None-Match: *` header is the byte plane's CAS — it is how immutability and
    /// racing-promoter serialization are enforced without a lock.
    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<Conditional, String> {
        self.put_if_absent_as(key, bytes, None).await
    }

    /// [`put_if_absent`](Self::put_if_absent) for a canonical object, recording its kind in its
    /// [`KIND_METADATA`]. Every canonical object is written through here or through
    /// [`copy_staged_to_canonical`](Self::copy_staged_to_canonical), which records it too.
    async fn put_object_if_absent(
        &self,
        key: &str,
        bytes: Vec<u8>,
        kind: ObjectType,
    ) -> Result<Conditional, String> {
        self.put_if_absent_as(key, bytes, Some(kind)).await
    }

    async fn put_if_absent_as(
        &self,
        key: &str,
        bytes: Vec<u8>,
        kind: Option<ObjectType>,
    ) -> Result<Conditional, String> {
        let mut request = self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .if_none_match("*")
            .body(ByteStream::from(bytes));

        if let Some(kind) = kind {
            request = request.metadata(KIND_METADATA, kind.to_string());
        }

        match request.send().await {
            Ok(_) => Ok(Conditional::Written),
            Err(err) if is_precondition_failed(&err) => Ok(Conditional::AlreadyExists),
            Err(err) => Err(describe("S3 put_object", err)),
        }
    }

    /// An unconditional `PUT` — for the ephemeral response prefix, where a repeated offload of
    /// the same content-addressed bundle harmlessly overwrites itself, and for a redaction scan's
    /// work objects, which only ever hold its latest progress (a frozen census is the one work
    /// object written with [`put_if_absent`](Self::put_if_absent) instead).
    async fn put_overwrite(&self, key: &str, bytes: Vec<u8>) -> Result<(), String> {
        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .body(ByteStream::from(bytes))
            .send()
            .await
            .map(|_| ())
            .map_err(|err| describe("S3 put_object", err))
    }

    /// Delete every version, and every delete marker, of each key under `prefix` that `wanted`
    /// accepts, given the key and when that version was last modified (`None` when S3 names no
    /// time). Listing versions rather than keys is what makes the delete complete on a bucket
    /// with versioning enabled or suspended; on an unversioned bucket each key lists as one
    /// `null` version, and deleting that version deletes the object.
    async fn delete_every_version(
        &self,
        prefix: &str,
        wanted: impl Fn(&str, Option<SystemTime>) -> bool,
    ) -> Result<(), String> {
        let mut markers: Option<(String, Option<String>)> = None;

        loop {
            let mut request =
                self.client.list_object_versions().bucket(&self.bucket).prefix(prefix);

            if let Some((key, version)) = markers.take() {
                request = request.key_marker(key).set_version_id_marker(version);
            }

            let page =
                request.send().await.map_err(|err| describe("S3 list_object_versions", err))?;

            let listed = page
                .versions()
                .iter()
                .map(|version| (version.key(), version.version_id(), version.last_modified()))
                .chain(
                    page.delete_markers()
                        .iter()
                        .map(|marker| (marker.key(), marker.version_id(), marker.last_modified())),
                );

            for (key, version, modified) in listed {
                let (Some(key), Some(version)) = (key, version) else {
                    continue;
                };

                if !wanted(key, modified.and_then(|time| SystemTime::try_from(*time).ok())) {
                    continue;
                }

                self.client
                    .delete_object()
                    .bucket(&self.bucket)
                    .key(key)
                    .version_id(version)
                    .send()
                    .await
                    .map_err(|err| describe("S3 delete_object", err))?;
            }

            if !page.is_truncated().unwrap_or(false) {
                return Ok(());
            }

            match page.next_key_marker() {
                Some(key) => {
                    markers =
                        Some((key.to_string(), page.next_version_id_marker().map(str::to_string)))
                }
                None => return Err(
                    "S3 list_object_versions was truncated but named no marker to continue from."
                        .to_string(),
                ),
            }
        }
    }

    /// Best-effort delete of a staged key. A failure here never fails the caller: a leftover
    /// staged object is unfetchable (it is not at a hash key) and is swept by
    /// [`discard_session`](S3ObjectStore::discard_session) later.
    async fn drop_staged(&self, key: &str) {
        let _ = self.client.delete_object().bucket(&self.bucket).key(key).send().await;
    }

    /// Presign a `GET` for `key`, valid for [`PRESIGN_TTL`].
    async fn presign_get(&self, key: &str) -> Result<String, String> {
        let config = PresigningConfig::expires_in(PRESIGN_TTL)
            .map_err(|err| format!("building the presigning config failed: {}", err))?;

        let request = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .presigned(config)
            .await
            .map_err(|err| describe("S3 presign get_object", err))?;

        Ok(request.uri().to_string())
    }

    /// Presign a `PUT` into the session's **staging** prefix, valid for [`PRESIGN_TTL`]. This
    /// is the *only* presigned-`PUT` path in the store, and it hardcodes
    /// `staging/{warehouse}/{session}/`: there is no way to hand a client a presigned `PUT` to a
    /// canonical hash key. That is the structural half of invariant 1.
    ///
    /// Does **not** carry a size condition — see the module docs on why a presigned `PUT`
    /// cannot express one, and where [`MAX_STAGED_OBJECT_BYTES`] is actually enforced instead.
    async fn presign_staging_put(&self, session: &str, hash: &str) -> Result<String, String> {
        let config = PresigningConfig::expires_in(PRESIGN_TTL)
            .map_err(|err| format!("building the presigning config failed: {}", err))?;

        let request = self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(staging_key(&self.warehouse, session, hash))
            .presigned(config)
            .await
            .map_err(|err| describe("S3 presign put_object", err))?;

        Ok(request.uri().to_string())
    }

    /// Presign a `PUT` to `warehouse`'s **intake** key for `hash`, valid for [`PRESIGN_TTL`]: the
    /// one other presigned-`PUT` path, hardcoding `intake/{warehouse}/`, which nothing promotes.
    /// Carries no size condition, as [`presign_staging_put`](Self::presign_staging_put) does not;
    /// [`take_intake`](S3ObjectStore::take_intake) reads under a cap instead.
    async fn presign_intake_put(&self, hash: &str) -> Result<String, String> {
        let config = PresigningConfig::expires_in(PRESIGN_TTL)
            .map_err(|err| format!("building the presigning config failed: {}", err))?;

        let request = self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(intake_key(&self.warehouse, hash))
            .presigned(config)
            .await
            .map_err(|err| describe("S3 presign put_object", err))?;

        Ok(request.uri().to_string())
    }

    /// Promote a staged object already known to hash-verify, by copying it server-side rather
    /// than re-uploading bytes this process would otherwise have had to buffer.
    ///
    /// Two independent conditions guard the copy:
    ///
    /// * `copy_source_if_match(etag)` (when `source_etag` is known) pins the **source**: the
    ///   copy transfers exactly the bytes this store already streamed and hashed, or fails —
    ///   closing the TOCTOU where a client re-`PUT`s different bytes to the still-valid
    ///   staging URL between the hash pass and this call.
    /// * `if_none_match("*")` pins the **destination**: the copy lands only if the canonical
    ///   key does not yet exist, the same CAS [`put_if_absent`](S3ObjectStore::put_if_absent)
    ///   gets from a direct conditional `PUT`. AWS S3 has supported a conditional `CopyObject`
    ///   destination since 2024; a `412` here (with the source pin intact) means another
    ///   promoter already won.
    ///
    /// A `412` is ambiguous between those two conditions — S3 reports the same status for
    /// either — so it is resolved with one more `HEAD`: if the canonical key exists now, the
    /// destination condition is what failed ([`CopyOutcome::AlreadyPresent`]); otherwise the
    /// source changed ([`CopyOutcome::SourceChanged`], and the caller re-fetches and retries).
    ///
    /// If a backend does not honor the destination condition (older S3-compatible services —
    /// real AWS S3 does), the worst case is a **benign race**: two promoters' copies can both
    /// "succeed", and both report [`CopyOutcome::Copied`]. That is still correct, not merely
    /// harmless: both sources were independently `copy_source_if_match`-pinned to bytes *this
    /// process itself* verified hash to the target hash, so whichever copy lands last writes
    /// exactly the same bytes as the one before it. The only thing lost is precision in the
    /// loser's report (`Promoted` instead of `AlreadyPresent`) — an observability nicety, not
    /// a safety property. This is a deliberate departure from the small-object path's exact
    /// single-winner semantics (which real AWS still gets, via the destination condition).
    async fn copy_staged_to_canonical(
        &self,
        staged_key: &str,
        canonical_key: &str,
        source_etag: Option<&str>,
        kind: ObjectType,
    ) -> Result<CopyOutcome, String> {
        // The copy replaces the staged object's metadata with the kind alone: a client's presigned
        // PUT sets whatever metadata it likes on the staged copy, and none of it is carried over.
        let mut request = self
            .client
            .copy_object()
            .metadata_directive(aws_sdk_s3::types::MetadataDirective::Replace)
            .metadata(KIND_METADATA, kind.to_string())
            .bucket(&self.bucket)
            .copy_source(format!("{}/{}", self.bucket, percent_encode_copy_source_key(staged_key)))
            .key(canonical_key)
            .if_none_match("*");

        if let Some(etag) = source_etag {
            request = request.copy_source_if_match(etag);
        }

        match request.send().await {
            Ok(_) => Ok(CopyOutcome::Copied),
            Err(err) if is_precondition_failed(&err) => {
                if self.key_exists(canonical_key).await? {
                    Ok(CopyOutcome::AlreadyPresent)
                } else {
                    Ok(CopyOutcome::SourceChanged)
                }
            }
            Err(err) => Err(describe("S3 copy_object", err)),
        }
    }
}

impl ObjectStore for S3ObjectStore {
    fn exists(&self, hash: &str) -> Result<bool, String> {
        self.bridge.block_on(self.key_exists(&object_key(&self.warehouse, hash)))
    }

    fn kind(&self, hash: &str) -> Result<Option<ObjectType>, String> {
        self.bridge.block_on(self.key_kind(&object_key(&self.warehouse, hash)))
    }

    /// The bulk kind probe, [`objects_missing`](ObjectStore::objects_missing)'s bounded batch of
    /// `HeadObject`s reading each object's recorded kind. A single failure aborts the batch.
    fn kinds(&self, hashes: &[String]) -> Result<Vec<(String, Option<ObjectType>)>, String> {
        use futures::stream::{self, StreamExt, TryStreamExt};

        self.bridge.block_on(async {
            stream::iter(hashes.iter())
                .map(|hash| async move {
                    Ok::<_, String>((
                        hash.clone(),
                        self.key_kind(&object_key(&self.warehouse, hash)).await?,
                    ))
                })
                .buffer_unordered(MISSING_PROBE_CONCURRENCY)
                .try_collect()
                .await
        })
    }

    /// The bulk presence probe, run as a bounded-concurrency batch of `HeadObject`s rather than the
    /// default's serial loop — the whole point of the seam on this head. `buffer_unordered` drives
    /// up to [`MISSING_PROBE_CONCURRENCY`] `HEAD`s at a time on the single blocking thread the head
    /// runs on (no task is spawned, so each future borrows `&self` freely). A single `HEAD` failure
    /// aborts the batch with that error; the absent hashes come back in completion order (which the
    /// caller sorts before reporting).
    fn objects_missing(&self, hashes: &[String]) -> Result<Vec<String>, String> {
        use futures::stream::{self, StreamExt, TryStreamExt};

        self.bridge.block_on(async {
            stream::iter(hashes.iter())
                .map(|hash| async move {
                    let present = self.key_exists(&object_key(&self.warehouse, hash)).await?;

                    Ok::<Option<String>, String>((!present).then(|| hash.clone()))
                })
                .buffer_unordered(MISSING_PROBE_CONCURRENCY)
                .try_filter_map(|absent| async move { Ok(absent) })
                .try_collect()
                .await
        })
    }

    /// The staging-key twin of [`objects_missing`](ObjectStore::objects_missing): the same bounded
    /// batch of `HeadObject`s, against `staging/{warehouse}/{session}/{hash}`, returning the
    /// hashes present.
    fn objects_staged(&self, session: &str, hashes: &[String]) -> Result<Vec<String>, String> {
        use futures::stream::{self, StreamExt, TryStreamExt};

        self.bridge.block_on(async {
            stream::iter(hashes.iter())
                .map(|hash| async move {
                    let present =
                        self.key_exists(&staging_key(&self.warehouse, session, hash)).await?;

                    Ok::<Option<String>, String>(present.then(|| hash.clone()))
                })
                .buffer_unordered(MISSING_PROBE_CONCURRENCY)
                .try_filter_map(|staged| async move { Ok(staged) })
                .try_collect()
                .await
        })
    }

    fn get(&self, hash: &str) -> Result<Option<Vec<u8>>, String> {
        self.bridge.block_on(self.key_bytes(&object_key(&self.warehouse, hash)))
    }

    /// A bounded-concurrency batch of `GetObject`s, [`objects_missing`](ObjectStore::objects_missing)'s
    /// shape: `buffered` keeps the results in the order of `hashes`, and one failed read fails only
    /// its own entry.
    fn get_many(&self, hashes: &[String]) -> Vec<Result<Option<Vec<u8>>, String>> {
        self.keys_bytes(hashes.iter().map(|hash| object_key(&self.warehouse, hash)).collect())
    }

    /// Opens every object at once, then reads the bodies of the ones that fit, also at once: S3
    /// names an object's size ahead of its body. An object it names no size for is read alone.
    fn get_within(
        &self,
        hashes: &[String],
        byte_limit: u64,
    ) -> Vec<Result<Option<Vec<u8>>, String>> {
        use futures::stream::{self, StreamExt};

        self.bridge.block_on(async {
            let keys: Vec<String> =
                hashes.iter().map(|hash| object_key(&self.warehouse, hash)).collect();
            let mut opened: Vec<Result<Option<GetObjectOutput>, String>> =
                stream::iter(keys.iter())
                    .map(|key| self.open_key(key))
                    .buffered(MISSING_PROBE_CONCURRENCY)
                    .collect()
                    .await;

            opened.truncate(fitting(&opened, byte_limit));

            stream::iter(keys.iter().zip(opened))
                .map(|(key, opened)| async move {
                    match opened? {
                        Some(output) => read_body(key, output).await.map(Some),
                        None => Ok(None),
                    }
                })
                .buffered(MISSING_PROBE_CONCURRENCY)
                .collect()
                .await
        })
    }

    fn put_verified(&self, hash: &str, bytes: &[u8]) -> Result<PutOutcome, String> {
        // Verify before the network call: nothing unverified is ever handed to the canonical
        // namespace, and the message matches the fake so the head's `422` reads identically.
        let actual = object_utils::hash_object_bytes(bytes);

        if actual != hash {
            return Err(format!(
                "Object content does not match its claimed hash {} (actual: {}); refusing to store it.",
                hash, actual
            ));
        }
        object_utils::check_object_form(hash, bytes)?;
        let kind = object_utils::peek_object_type(bytes)?;

        self.bridge.block_on(async {
            match self
                .put_object_if_absent(&object_key(&self.warehouse, hash), bytes.to_vec(), kind)
                .await?
            {
                Conditional::Written => Ok(PutOutcome::Created),
                Conditional::AlreadyExists => Ok(PutOutcome::AlreadyPresent),
            }
        })
    }

    fn get_signature(&self, parcel_hash: &str) -> Result<Option<Vec<u8>>, String> {
        self.bridge.block_on(self.key_bytes(&signature_key(&self.warehouse, parcel_hash)))
    }

    /// [`get_many`](ObjectStore::get_many)'s batch, of the sidecar keys.
    fn get_signatures(&self, parcel_hashes: &[String]) -> Vec<Result<Option<Vec<u8>>, String>> {
        self.keys_bytes(
            parcel_hashes.iter().map(|hash| signature_key(&self.warehouse, hash)).collect(),
        )
    }

    fn put_signature(&self, parcel_hash: &str, bytes: &[u8]) -> Result<SignatureOutcome, String> {
        let key = signature_key(&self.warehouse, parcel_hash);

        self.bridge.block_on(async {
            match self.put_if_absent(&key, bytes.to_vec()).await? {
                Conditional::Written => Ok(SignatureOutcome::Created),
                // A sidecar already exists. Immutable: identical bytes are a no-op, different
                // bytes are refused — so read the incumbent and compare, exactly as the fake.
                Conditional::AlreadyExists => match self.key_bytes(&key).await? {
                    Some(existing) if existing == bytes => Ok(SignatureOutcome::AlreadyPresent),
                    Some(_) => Ok(SignatureOutcome::Conflict),
                    // Raced with a delete that cannot happen (sidecars are never deleted); treat
                    // the vanished incumbent as absent-and-now-different rather than claim it.
                    None => Ok(SignatureOutcome::Conflict),
                },
            }
        })
    }

    fn access(&self, hash: &str) -> Result<Option<ObjectAccess>, String> {
        let key = object_key(&self.warehouse, hash);

        self.bridge.block_on(async {
            // Mirror the fake: absent is `None` (the head's `404`), present is a presigned GET.
            // The HEAD before the presign keeps a redirect from ever pointing at a missing key.
            if !self.key_exists(&key).await? {
                return Ok(None);
            }

            let url = self.presign_get(&key).await?;

            Ok(Some(ObjectAccess::Redirect(url)))
        })
    }

    fn put_target(&self, session: Option<&str>, hash: &str) -> Result<PutTarget, String> {
        // The S3 head always stages: the bytes go straight to storage and are promoted at
        // commit. A session-less upload has nowhere to be promoted from, so it is refused —
        // never by handing out a presigned PUT to the hash key (the invariant-1 hole).
        match session {
            Some(session) => {
                let url = self.bridge.block_on(self.presign_staging_put(session, hash))?;

                Ok(PutTarget::Staged(url))
            }
            None => Ok(PutTarget::SessionRequired),
        }
    }

    fn verify_and_promote(&self, session: &str, hash: &str) -> Result<PromoteOutcome, String> {
        let canonical = object_key(&self.warehouse, hash);
        let staged = staging_key(&self.warehouse, session, hash);

        self.bridge.block_on(async {
            for _ in 0..MAX_PROMOTE_ATTEMPTS {
                // 1. Already canonical? Mirror the fake's first check: the object was
                //    verified once and is immutable, so sweep the now-redundant staged copy
                //    and report it. Also the cheap idempotent-retry path — one HEAD, no read.
                if self.key_exists(&canonical).await? {
                    self.drop_staged(&staged).await;

                    return Ok(PromoteOutcome::AlreadyPresent);
                }

                // 2. Fetch the staged object's metadata and body. The body is *not* consumed
                //    yet — nothing is buffered until we decide which strategy applies.
                let output =
                    match self.client.get_object().bucket(&self.bucket).key(&staged).send().await {
                        Ok(output) => output,
                        Err(err) if is_no_such_key(&err) => {
                            // Absent means either "never uploaded" or "a racing promoter
                            // already promoted and swept it" — recheck canonical so the loser
                            // of a race never spuriously reports `Missing`.
                            if self.key_exists(&canonical).await? {
                                return Ok(PromoteOutcome::AlreadyPresent);
                            }

                            return Ok(PromoteOutcome::Missing);
                        }
                        Err(err) => return Err(describe("S3 get_object (staged)", err)),
                    };

                let etag = output.e_tag().map(str::to_string);
                let declared_len =
                    output.content_length().filter(|&len| len >= 0).map(|len| len as u64);

                if declared_len.is_some_and(|len| len < STREAMING_THRESHOLD_BYTES) {
                    // Small: buffer the whole body (bounded by the threshold, so no unbounded
                    // allocation) and hash it in one shot — no ETag pin is needed because the
                    // exact bytes this process verified are the exact bytes it then writes.
                    let bytes = output
                        .body
                        .collect()
                        .await
                        .map_err(|err| format!("reading the staged object failed: {}", err))?
                        .to_vec();

                    let actual = object_utils::hash_object_bytes(&bytes);

                    if actual != hash {
                        self.drop_staged(&staged).await;

                        return Ok(PromoteOutcome::Corrupt { actual });
                    }

                    let checked = object_utils::check_object_form(hash, &bytes)
                        .and_then(|()| object_utils::peek_object_type(&bytes));
                    let kind = match checked {
                        Ok(kind) => kind,
                        Err(reason) => {
                            self.drop_staged(&staged).await;

                            return Ok(PromoteOutcome::Malformed { reason });
                        }
                    };

                    return match self.put_object_if_absent(&canonical, bytes, kind).await? {
                        Conditional::Written => {
                            self.drop_staged(&staged).await;

                            Ok(PromoteOutcome::Promoted)
                        }
                        Conditional::AlreadyExists => {
                            self.drop_staged(&staged).await;

                            Ok(PromoteOutcome::AlreadyPresent)
                        }
                    };
                }

                // Large, or a length S3 did not declare: never buffer a blob or a chunk.
                // Stream-hash with a hard cap, so memory use is bounded by chunk size — not by
                // whatever a client claims or actually uploaded.
                match stream_hash_capped(
                    output.body,
                    MAX_STAGED_OBJECT_BYTES,
                    hash,
                    self.holds_large_structured,
                )
                .await?
                {
                    // Left for the lift commit to promote: the staged copy stays.
                    StreamHash::Structured => return Ok(PromoteOutcome::LeftStaged),
                    StreamHash::TooLarge => {
                        self.drop_staged(&staged).await;

                        return Err(format!(
                            "Staged object {} exceeds the {}-byte cap; refusing to promote it.",
                            hash, MAX_STAGED_OBJECT_BYTES
                        ));
                    }
                    StreamHash::Refused(reason) => {
                        self.drop_staged(&staged).await;

                        return Ok(PromoteOutcome::Malformed { reason });
                    }
                    StreamHash::Hash { actual, .. } if actual != hash => {
                        self.drop_staged(&staged).await;

                        return Ok(PromoteOutcome::Corrupt { actual });
                    }
                    StreamHash::Hash { form, .. } => {
                        let kind = form.object_type().copied();
                        let finished = form.finish().and_then(|()| {
                            kind.ok_or_else(|| "The object's header was never read.".to_string())
                        });
                        let kind = match finished {
                            Ok(kind) => kind,
                            Err(reason) => {
                                self.drop_staged(&staged).await;

                                return Ok(PromoteOutcome::Malformed { reason });
                            }
                        };

                        // Verified without ever buffering the body. Promote via a server-side
                        // copy pinned to exactly the bytes just hashed — see
                        // `copy_staged_to_canonical` for the two conditions and the race it
                        // does and does not resolve.
                        match self
                            .copy_staged_to_canonical(&staged, &canonical, etag.as_deref(), kind)
                            .await?
                        {
                            CopyOutcome::Copied => {
                                self.drop_staged(&staged).await;

                                return Ok(PromoteOutcome::Promoted);
                            }
                            CopyOutcome::AlreadyPresent => {
                                self.drop_staged(&staged).await;

                                return Ok(PromoteOutcome::AlreadyPresent);
                            }
                            // The staged object changed since it was hashed (a client re-PUT
                            // during this promotion). Loop: re-fetch, re-hash, re-pin.
                            CopyOutcome::SourceChanged => continue,
                        }
                    }
                }
            }

            Err(format!(
                "Staged object {} under session {} kept changing during promotion; refusing \
                after {} attempts.",
                hash, session, MAX_PROMOTE_ATTEMPTS
            ))
        })
    }

    fn discard_session(&self, session: &str) -> Result<(), String> {
        let prefix = staging_prefix(&self.warehouse, session);

        self.bridge.block_on(async {
            let mut continuation: Option<String> = None;

            loop {
                let mut request =
                    self.client.list_objects_v2().bucket(&self.bucket).prefix(&prefix);

                if let Some(token) = continuation.take() {
                    request = request.continuation_token(token);
                }

                let page =
                    request.send().await.map_err(|err| describe("S3 list_objects_v2", err))?;

                for object in page.contents() {
                    if let Some(key) = object.key() {
                        self.client
                            .delete_object()
                            .bucket(&self.bucket)
                            .key(key)
                            .send()
                            .await
                            .map_err(|err| describe("S3 delete_object", err))?;
                    }
                }

                match page.next_continuation_token() {
                    Some(token) => continuation = Some(token.to_string()),
                    None => break,
                }
            }

            Ok(())
        })
    }

    fn offload_response(&self, bytes: Vec<u8>) -> Result<OffloadedResponse, String> {
        // A content-addressed key in the ephemeral response prefix — never an object. Two
        // identical bundles land on the same key, so the write is an idempotent overwrite.
        let key = response_key(&self.warehouse, &object_utils::hash_object_bytes(&bytes));

        self.bridge.block_on(async {
            self.put_overwrite(&key, bytes).await?;

            let url = self.presign_get(&key).await?;

            Ok(OffloadedResponse::Url(url))
        })
    }

    fn delete_canonical(&self, hash: &str) -> Result<(), String> {
        let key = object_key(&self.warehouse, hash);

        self.bridge.block_on(self.delete_every_version(&key, |listed, _| listed == key))
    }

    fn delete_staged(&self, hash: &str) -> Result<(), String> {
        let prefix = format!("staging/{}/", self.warehouse);

        // Every session's copy of it, and nothing else under the prefix.
        self.bridge.block_on(self.delete_every_version(&prefix, |listed, _| {
            parse_staging_key(listed)
                .is_some_and(|staged| staged.warehouse == self.warehouse && staged.hash == hash)
        }))
    }

    fn delete_staged_copy(&self, session: &str, hash: &str) -> Result<(), String> {
        let key = staging_key(&self.warehouse, session, hash);

        self.bridge.block_on(self.delete_every_version(&key, |listed, _| listed == key))
    }

    fn delete_responses_before(&self, cutoff: SystemTime) -> Result<(), String> {
        // A version S3 names no time for is deleted: it may be from before the cutoff.
        self.bridge.block_on(
            self.delete_every_version(&response_prefix(&self.warehouse), |_, modified| {
                modified.is_none_or(|modified| modified < cutoff)
            }),
        )
    }

    fn work_get(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        let key = work_key(&self.warehouse, name);

        self.bridge.block_on(self.key_bytes(&key))
    }

    fn work_put(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let key = work_key(&self.warehouse, name);

        self.bridge.block_on(self.put_overwrite(&key, bytes.to_vec()))
    }

    fn work_create(&self, name: &str, bytes: &[u8]) -> Result<bool, String> {
        let key = work_key(&self.warehouse, name);

        self.bridge.block_on(async {
            Ok(matches!(self.put_if_absent(&key, bytes.to_vec()).await?, Conditional::Written))
        })
    }

    fn work_delete_under(&self, prefix: &str) -> Result<(), String> {
        let prefix = work_key(&self.warehouse, prefix);

        self.bridge
            .block_on(self.delete_every_version(&prefix, |listed, _| listed.starts_with(&prefix)))
    }

    fn intake_target(&self, hash: &str) -> Result<String, String> {
        self.bridge.block_on(self.presign_intake_put(hash))
    }

    fn take_intake(&self, hash: &str, cap: u64) -> Result<IntakeCopy, String> {
        let key = intake_key(&self.warehouse, hash);

        self.bridge.block_on(async {
            let read = match self.client.get_object().bucket(&self.bucket).key(&key).send().await {
                Ok(output) => read_capped(output.body, cap).await.map(|read| match read {
                    Some(bytes) => IntakeCopy::Bytes(bytes),
                    None => IntakeCopy::Oversized,
                }),
                Err(err) if is_no_such_key(&err) => Ok(IntakeCopy::Absent),
                Err(err) => Err(describe("S3 get_object", err)),
            };

            // Whatever the read found, no version of the copy is kept.
            self.delete_every_version(&key, |listed, _| listed == key).await?;

            read
        })
    }

    fn work_delete(&self, name: &str) -> Result<(), String> {
        let key = work_key(&self.warehouse, name);

        self.bridge.block_on(async {
            self.client
                .delete_object()
                .bucket(&self.bucket)
                .key(&key)
                .send()
                .await
                .map(|_| ())
                .map_err(|err| describe("S3 delete_object", err))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The objects read together are the leading ones that fit the limit, never none, with absent
    /// and failed ones counted as no bytes and one of unstated size as too large to share a round.
    /// Revert: drop the `index == 0` arm → nothing fits a zero limit.
    #[test]
    fn a_round_takes_the_leading_objects_that_fit() {
        let sized = |size: i64| Ok(Some(GetObjectOutput::builder().content_length(size).build()));
        let unstated = || Ok(Some(GetObjectOutput::builder().build()));

        assert_eq!(fitting(&[sized(40), sized(60), sized(1)], 100), 2);
        assert_eq!(
            fitting(&[sized(40), Ok(None), Err("refused".to_string()), sized(61), sized(1)], 100),
            3
        );
        assert_eq!(fitting(&[sized(500), sized(1)], 0), 1);
        assert_eq!(fitting(&[sized(1), unstated(), sized(1)], 100), 1);
        assert_eq!(fitting(&[unstated(), sized(1)], 100), 1);
        assert_eq!(fitting(&[], 100), 0);
    }

    #[test]
    fn the_canonical_and_staging_prefixes_never_collide() {
        let hash = "a".repeat(64);

        assert_eq!(object_key("wh-a", &hash), format!("objects/wh-a/{}", hash));
        assert_eq!(staging_key("wh-a", "lift-1", &hash), format!("staging/wh-a/lift-1/{}", hash));

        // The one property invariant 1 rests on at the key layout: a staged key is never the
        // canonical key, so bytes uploaded to it are not fetchable at the hash.
        assert_ne!(object_key("wh-a", &hash), staging_key("wh-a", "lift-1", &hash));
        assert!(!staging_key("wh-a", "lift-1", &hash).starts_with("objects/"));
    }

    /// Two warehouses on one bucket never share a key, and none of a warehouse's keys sits under
    /// another's prefix: so one cannot read another's object or signature, or probe whether it
    /// holds a hash. Separates from the AWS format 1 layout, where both warehouses read
    /// `objects/{hash}`.
    ///
    /// Revert: drop the warehouse from any key → that key's assertion.
    #[test]
    fn two_warehouses_never_share_a_key() {
        let hash = "f".repeat(64);
        let (a, b) = ("wh", "wh-b");

        assert_ne!(object_key(a, &hash), object_key(b, &hash), "objects");
        assert_ne!(signature_key(a, &hash), signature_key(b, &hash), "signatures");
        assert_ne!(staging_key(a, "s", &hash), staging_key(b, "s", &hash), "staging");

        // "wh" is a prefix of "wh-b", which the separator after the warehouse keeps apart.
        let a_objects = object_key(a, "");
        assert!(!object_key(b, &hash).starts_with(&a_objects), "{}", a_objects);
        assert!(!signature_key(b, &hash).starts_with(&signature_key(a, "")));
        assert!(!staging_key(b, "s", &hash).starts_with(&staging_prefix(a, "s")));
        assert!(
            !response_key(b, &hash).starts_with(&response_prefix(a)),
            "a response sweep keeps to its warehouse"
        );

        assert_ne!(object_key(a, &hash), format!("objects/{}", hash), "the format 1 key");
    }

    #[test]
    fn the_work_prefix_is_its_own_and_names_the_warehouse() {
        let hash = "a".repeat(64);
        let key = work_key("wh-a", &format!("{}/pallets", hash));

        assert_eq!(key, format!("redaction-work/wh-a/{}/pallets", hash));
        assert!(
            !key.starts_with("objects/")
                && !key.starts_with("staging/")
                && !key.starts_with("responses/")
        );
    }

    /// An intake copy is keyed by its warehouse, and is neither an object, a staged upload the
    /// verifier would read, nor any other prefix's key.
    ///
    /// Revert: key it under `staging/` → the verifier parses it; drop the warehouse → the
    /// prefix assertion.
    #[test]
    fn the_intake_prefix_is_its_own_and_names_the_warehouse() {
        let hash = "c".repeat(64);
        let key = intake_key("wh-a", &hash);

        assert_eq!(key, format!("intake/wh-a/{}", hash));
        assert!(
            parse_staging_key(&key).is_none(),
            "the staging verifier never reads an intake copy"
        );
        assert_ne!(
            intake_key("wh-b", &hash),
            key,
            "each warehouse has its own intake key for a hash"
        );
        for other in ["objects/", "staging/", "signatures/", "responses/", "redaction-work/"] {
            assert!(!key.starts_with(other), "{}", other);
        }
    }

    /// A body at the cap is read whole; one byte over stops the read.
    #[tokio::test]
    async fn a_capped_read_takes_a_body_at_the_cap_and_refuses_one_over() {
        assert_eq!(
            read_capped(ByteStream::from(vec![7u8; 16]), 16).await.unwrap(),
            Some(vec![7u8; 16])
        );
        assert_eq!(read_capped(ByteStream::from(vec![7u8; 17]), 16).await.unwrap(), None);
    }

    #[test]
    fn signature_and_response_prefixes_are_outside_the_object_namespace() {
        let hash = "b".repeat(64);

        // A sidecar shares the parcel's hash but must not collide with the parcel object.
        assert_eq!(signature_key("wh-a", &hash), format!("signatures/wh-a/{}", hash));
        assert_ne!(signature_key("wh-a", &hash), object_key("wh-a", &hash));

        // A response body is never reachable as an object at a hash key.
        assert_eq!(response_key("wh-a", &hash), format!("responses/wh-a/{}", hash));
        assert!(!response_key("wh-a", &hash).starts_with("objects/"));
    }

    #[test]
    fn a_session_prefix_bounds_exactly_its_staged_keys() {
        let prefix = staging_prefix("wh-a", "lift-7");

        assert_eq!(prefix, "staging/wh-a/lift-7/");
        assert!(staging_key("wh-a", "lift-7", &"c".repeat(64)).starts_with(&prefix));
        // The prefix of one session never captures another's keys.
        assert!(!staging_key("wh-a", "lift-8", &"c".repeat(64)).starts_with(&prefix));
    }

    /// The staging verifier reads back the warehouse, session and hash the head staged under,
    /// so it promotes into the warehouse the upload belongs to.
    ///
    /// Revert: parse the segments in another order, or drop the warehouse segment → the
    /// round trip.
    #[test]
    fn a_staging_key_parses_back_into_its_warehouse_session_and_hash() {
        let hash = "9".repeat(64);
        let key = staging_key("tenant-b", "lift-3", &hash);

        let parsed = parse_staging_key(&key).expect("a staging key parses");
        assert_eq!(parsed, StagedKey { warehouse: "tenant-b", session: "lift-3", hash: &hash });
    }

    /// Every key that is not a well-formed staging key is refused, the AWS format 1 shape
    /// `staging/{session}/{hash}` first among them: read as the new shape it would name the
    /// session as a warehouse.
    #[test]
    fn a_key_that_is_not_a_staging_key_is_refused() {
        let hash = "9".repeat(64);

        for key in [
            format!("staging/lift-1/{}", hash),
            format!("objects/wh/{}", hash),
            "staging/wh/lift-1".to_string(),
            format!("staging//lift-1/{}", hash),
            format!("staging/wh//{}", hash),
            "staging/wh/lift-1/".to_string(),
            format!("staging/wh/lift-1/{}/x", hash),
            format!("staging/-wh/lift-1/{}", hash),
            format!("staging/Wh/lift-1/{}", hash),
        ] {
            assert_eq!(parse_staging_key(&key), None, "{}", key);
        }
    }

    #[test]
    fn the_presign_ttl_is_short_and_constant() {
        assert_eq!(PRESIGN_TTL, Duration::from_secs(900));
    }

    // Both sides are `const`, so clippy sees a compile-time-constant comparison; that is the
    // point — this pins the documented relationship between the two constants (and the hard
    // cap's documented value) so an edit to either constant that breaks the relationship the
    // module docs describe fails a test, not just a comment.
    #[allow(clippy::assertions_on_constants)]
    #[test]
    fn the_streaming_threshold_is_well_under_the_hard_cap() {
        assert!(STREAMING_THRESHOLD_BYTES < MAX_STAGED_OBJECT_BYTES);
        // The hard cap matches S3's own single-PUT maximum (documented in the module docs).
        assert_eq!(MAX_STAGED_OBJECT_BYTES, 5 * 1024 * 1024 * 1024);
    }

    /// The presence-probe concurrency stays a sane width — enough to clear a realistic large file's
    /// chunk list well inside API Gateway's 29 s ceiling, not so wide it churns the connection pool
    /// or invites S3 throttling. A wall-clock assertion is impossible here (no real S3), so this
    /// pins the *width* the module docs justify; the probe's actual semantics — returns exactly the
    /// absent subset, order-independent — are covered against the in-memory fake, which shares the
    /// seam through the trait default.
    #[allow(clippy::assertions_on_constants)]
    #[test]
    fn the_presence_probe_concurrency_is_a_sane_width() {
        assert!(
            (32..=128).contains(&MISSING_PROBE_CONCURRENCY),
            "the presence-probe width must stay in the reviewed 32–128 band"
        );
    }

    #[test]
    fn copy_source_keys_are_percent_encoded_but_keep_literal_slashes() {
        let key = staging_key("wh", "lift 1", &"d".repeat(64)); // a space: needs encoding
        let encoded = percent_encode_copy_source_key(&key);

        assert!(encoded.contains("%20"), "{}", encoded);
        assert_eq!(encoded.matches('/').count(), key.matches('/').count(), "slashes stay literal");

        // Already-safe characters (hex hashes, the fixed prefixes) round-trip unchanged.
        let hash = "e".repeat(64);
        assert_eq!(
            percent_encode_copy_source_key(&object_key("wh", &hash)),
            object_key("wh", &hash)
        );
    }

    /// The soundness property the whole streaming fix rests on: hashing a body in chunks
    /// through the incremental hasher must equal hashing the same bytes in one shot — the
    /// identity `object_utils::hash_object_bytes` (and the fake) checks. `ByteStream::from`
    /// yields the bytes in one chunk, which already exercises the real `try_next` + `update`
    /// wiring end to end; multi-chunk framing is Blake3's own tested guarantee (`update` is
    /// defined to be order-preserving and chunk-boundary-independent).
    #[tokio::test]
    async fn streaming_hash_matches_the_one_shot_hash() {
        let payload = b"the same bytes, hashed two different ways".to_vec();
        let expected = object_utils::hash_object_bytes(&payload);

        let body = ByteStream::from(payload);
        let outcome = stream_hash_capped(body, MAX_STAGED_OBJECT_BYTES, &expected, true)
            .await
            .expect("stream");

        match outcome {
            StreamHash::Hash { actual, .. } => assert_eq!(actual, expected),
            StreamHash::TooLarge | StreamHash::Refused(_) | StreamHash::Structured => {
                panic!("well under the cap")
            }
        }
    }

    /// The DoS defense itself: a body that exceeds a (small, test-only) cap is abandoned
    /// before it finishes streaming — this is what stands between an attacker-controlled
    /// staged-object size and unbounded memory use in `verify_and_promote`, exercised here
    /// without allocating anything close to the real 5 GiB production cap.
    #[tokio::test]
    async fn streaming_hash_aborts_once_the_cap_is_exceeded() {
        let payload = vec![0u8; 64];
        let body = ByteStream::from(payload);

        let outcome = stream_hash_capped(body, 16, "unused", true).await.expect("stream");

        assert!(matches!(outcome, StreamHash::TooLarge));
    }

    /// A body at exactly the cap is not "too large" — the check is a strict `>`, matching the
    /// module docs' "at or above [the streaming threshold], below [the hard cap]" framing for
    /// where an object is still accepted.
    #[tokio::test]
    async fn streaming_hash_accepts_a_body_exactly_at_the_cap() {
        let payload = vec![1u8; 32];
        let expected = object_utils::hash_object_bytes(&payload);
        let body = ByteStream::from(payload);

        let outcome = stream_hash_capped(body, 32, &expected, true).await.expect("stream");

        match outcome {
            StreamHash::Hash { actual, .. } => assert_eq!(actual, expected),
            StreamHash::TooLarge | StreamHash::Refused(_) | StreamHash::Structured => {
                panic!("exactly at the cap must still be accepted")
            }
        }
    }

    /// A store that does not hold a tree, parcel or recipe stops reading one at its header, so
    /// none of it is held; a blob streams on, and a store that holds them streams a tree on too.
    ///
    /// Revert: drop the `holds_structured` check → the tree is hashed whole, not `Structured`.
    #[tokio::test]
    async fn a_store_that_does_not_hold_a_tree_stops_at_its_header() {
        let tree = |len: u64| {
            let mut bytes = forklift_core::util::byte_utils::number_to_vlq_bytes(1);
            bytes.extend(forklift_core::util::byte_utils::number_to_vlq_bytes(
                ObjectType::Tree.get_code(),
            ));
            bytes.extend(forklift_core::util::byte_utils::number_to_vlq_bytes(len));
            bytes.push(0);
            bytes.extend(vec![0u8; len as usize]);
            bytes
        };
        let blob = object_utils::blob_bytes(b"a file's content");

        let outcome =
            stream_hash_capped(ByteStream::from(tree(64)), MAX_STAGED_OBJECT_BYTES, "t", false)
                .await
                .expect("stream");
        assert!(matches!(outcome, StreamHash::Structured), "a tree is read on");

        let outcome =
            stream_hash_capped(ByteStream::from(blob.clone()), MAX_STAGED_OBJECT_BYTES, "b", false)
                .await
                .expect("stream");
        assert!(matches!(outcome, StreamHash::Hash { .. }), "a blob is not hashed");

        let outcome =
            stream_hash_capped(ByteStream::from(tree(64)), MAX_STAGED_OBJECT_BYTES, "t", true)
                .await
                .expect("stream");
        assert!(
            matches!(outcome, StreamHash::Hash { .. }),
            "a store that holds trees stops at one"
        );
    }

    /// Builds a synthetic `HeadObject` `SdkError` carrying `status` and `code` — no S3 client, no
    /// network call, no live account. `head_object_outcome` is generic over the `Ok` type
    /// (`key_exists` never inspects it), so `()` stands in for `HeadObjectOutput` here.
    fn synthetic_head_object_error(
        status: u16,
        code: &str,
    ) -> SdkError<HeadObjectError, HttpResponse> {
        let meta = aws_smithy_types::error::ErrorMetadata::builder()
            .code(code)
            .message(format!("synthetic {} for a unit test", code))
            .build();
        let raw = HttpResponse::new(
            aws_smithy_runtime_api::http::StatusCode::try_from(status).expect("valid status"),
            aws_smithy_types::body::SdkBody::empty(),
        );

        SdkError::service_error(HeadObjectError::generic(meta), raw)
    }

    /// Finding 5 (PR #82 review): a `403` on `HeadObject` must **not** be folded into `Ok(false)`
    /// (that would repeat `is_no_such_key`'s exact mistake in reverse — masking a real access
    /// failure as an empty warehouse) and must **not** fall into the generic, unnamed `describe`
    /// catch-all either — it gets a message that names the specific, common cause: a missing
    /// unconditional `s3:ListBucket` grant.
    #[test]
    fn a_403_on_head_object_is_a_named_error_not_an_absence() {
        let err = synthetic_head_object_error(403, "AccessDenied");

        let outcome = head_object_outcome::<()>(Err(err));

        let message = outcome.expect_err("a 403 must be Err, never Ok(false)");
        assert!(
            message.contains("s3:ListBucket"),
            "the error must name the missing grant, not read as a generic S3 failure: {}",
            message
        );
    }

    /// The other direction: a status this mapping has no special case for (`500`, a genuine
    /// transient S3 failure) still falls into the generic `describe(...)` catch-all — the new
    /// `403` arm must not swallow anything it wasn't built for.
    #[test]
    fn a_500_on_head_object_is_the_generic_error_not_the_listbucket_message() {
        let err = synthetic_head_object_error(500, "InternalError");

        let outcome = head_object_outcome::<()>(Err(err));

        let message = outcome.expect_err("a 500 must still be Err");
        assert!(
            !message.contains("s3:ListBucket"),
            "a plain 500 must not be misreported as the 403/ListBucket case: {}",
            message
        );
    }

    /// `Ok` still means "present" — the new error arm must not have disturbed the two outcomes
    /// `key_exists` already relied on before this fix.
    #[test]
    fn head_object_ok_is_still_present() {
        assert_eq!(head_object_outcome(Ok(())), Ok(true));
    }
}
