# Deploying the AWS serverless head

A from-source reference for standing up `forklift-aws-lambda` — the AWS "driver" behind
`docs/format/REMOTE_PROTOCOL.md` — on your own AWS account, in your own infrastructure-as-code.
It is a sibling of `forklift-server` (`docs/SERVER.md`): the same protocol, the same audit
code, a different transport. Nothing here is a managed offering; it is the open-source
building block anyone can deploy.

Every claim below is grounded in `crates/forklift-aws-lambda/src/{entrypoint.rs, head.rs,
aws/{s3.rs, dynamo.rs, config.rs}, bin/{control-plane.rs, verifier.rs}}` and
`crates/forklift-aws-lambda/tests/aws_integration.rs`, current as of this writing. Where the
code leaves an infrastructure choice open, it is called out as an **operator decision** with a
recommended default — this crate ships two Lambda binaries, the operator's upgrade binary and the
store code behind them, not a Terraform/CDK stack.

## Architecture overview

```
 forklift CLI (lift / lower / clone)
        │
        │ HTTPS, JSON control calls: /v1/…
        ▼
 ┌─────────────────┐
 │  API Gateway     │
 └────────┬─────────┘
          │ invokes
          ▼
 ┌────────────────────────────┐        ┌──────────────┐
 │ forklift-aws-control-plane │◄──────►│  DynamoDB     │  ref heads, trust anchor
 │        (Lambda)            │        │  table        │  (the CAS — see "DynamoDB table")
 └────────┬────────────────┬──┘        └──────────────┘
          │                │
          │ small objects   │ presigns GET/PUT URLs
          │ (verify+promote,│ (control endpoints only —
          │  signatures,    │  never carries object bytes)
          │  trust, refs)   │
          ▼                ▼
 ┌───────────────────────────────────┐
 │              S3 bucket             │
 │  objects/{wh}/{hash}               │
 │  staging/{wh}/{sess}/{hash}        │
 │  signatures/{wh}/{hash}            │
 │  responses/{wh}/{h}                │
 └───────────────┬───────────────────┘
                  │ s3:ObjectCreated:* on staging/*
                  ▼
 ┌─────────────────────────┐
 │  forklift-aws-verifier   │  verify_and_promote → objects/{wh}/{hash}
 │        (Lambda)          │  (the same function the control plane
 └─────────────────────────┘   calls synchronously for small objects)

 forklift CLI ═══════════════════════════════════════▶ S3 bucket
              presigned PUT (staging) / GET (objects, responses):
              object bytes travel directly, client ↔ S3.
              API Gateway and both Lambdas never see them.
```

The client never uploads or downloads an object body through API Gateway. `GET`/`PUT
/v1/objects/{hash}` and the `batch` bundle endpoint answer with a redirect (`307` for
`GET`/`PUT`, `303` for `batch` — see "API Gateway" below for why) to a presigned S3 URL; the
client follows it and talks to S3 directly. The one exception is the signature sidecar
endpoints, which do return raw bytes through the control-plane Lambda — see "Binary responses"
below.

A client `PUT`s straight to `staging/{warehouse}/{session}/{hash}`, never to the canonical
`objects/{warehouse}/{hash}` key — nothing lands at a hash key until it is hash-verified and its
form checked as core's own store checks it (one spelling per object, within the ceilings). Small
control-plane objects (parcels, trees, signatures) are verified and promoted **synchronously** by
the control plane when the client calls `POST /lift/{session}/commit`; large blobs and chunks are
verified and promoted **asynchronously** by the verifier Lambda, triggered by the S3 event the
staging `PUT` itself fires. Both call the identical `ObjectStore::verify_and_promote`, and it is
idempotent, so the two racing on one hash is safe — whichever gets there first wins, the other reads
`AlreadyPresent`.

## The two Lambda functions

| Binary | `[[bin]] name` | Source | Trigger |
|---|---|---|---|
| Control plane | `forklift-aws-control-plane` | `src/bin/control-plane.rs` | API Gateway (every `/v1/…` and `/lift/{session}/commit` request) |
| Staging verifier | `forklift-aws-verifier` | `src/bin/verifier.rs` | S3 event notification (`ObjectCreated` on `staging/`) |

A third binary, `forklift-aws-upgrade` (`src/bin/upgrade.rs`), is not a Lambda: an operator runs it
to upgrade warehouses to a new format ("Operational notes" below).

**Control plane.** A thin adapter: builds the SDK clients once per cold start into a
process-global cell, converts the `lambda_http` request into the plain `http::Request` the
provider-agnostic router (`entrypoint::handle`) speaks, and runs it on a blocking thread
(`tokio::task::spawn_blocking`) — every `Head` method blocks on its store's futures, and tokio
refuses to let a runtime worker block. It builds `Head` with `Head::pooled`, which reuses a
process-global, on-disk audit-mirror scratch across warm invocations (keyed by warehouse id),
so the ref-update audit's mirroring cost is amortized rather than paid on every request.

**Staging verifier.** Even thinner: for every S3 event record it parses the
`staging/{warehouse}/{session}/{hash}` key (decoding the `+`/`%XX` escaping S3 event notifications
apply, preferring the event's own `url_decoded_key` field when present) and calls
`verify_and_promote` on a blocking thread. It builds an `S3ObjectStore` and a `DynamoRefStore`
bound to the warehouse the key names: objects are keyed per warehouse, and the key is all an S3
event carries. Before promoting, the verifier reads the staged object's redaction item and its
withheld item, and deletes the staged copy of content redacted from the warehouse, or withheld by
its host, instead of promoting it; it reads them again after promoting, and deletes what it
promoted when the redaction applied meanwhile. What it promoted of content withheld meanwhile is
left to the head's deletion step. It needs no `FORKLIFT_WAREHOUSE_ID`, so one verifier serves every
warehouse in the bucket. A storage error propagates (so S3 retries the event); a semantic outcome
(missing, corrupt) is logged and the event is consumed, since retrying a corrupt object would only
rediscard it forever.

Both binaries call the same `config_from_env()`, which requires `FORKLIFT_DYNAMODB_TABLE` to be
set and non-empty. Give the verifier the control plane's table: it reads redacted and withheld items
there.

### Building the deployment artifacts

```sh
cargo build -p forklift-aws-lambda --features lambda --release
```

The two binaries are gated behind the `lambda` feature (`required-features = ["lambda"]` in
`Cargo.toml`) precisely so a plain `cargo build`/`cargo test` never needs the Lambda runtime
crates. `lambda_http`/`lambda_runtime` implement AWS's custom (`provided`) runtime contract
directly — there is no framework-specific packaging step in this repo (unlike
`forklift-server`, which ships a `Dockerfile`; this crate ships none). Concretely, you need to:

1. Cross-compile each binary for your target Lambda architecture.
2. Rename it to `bootstrap` and zip it (the `provided.al2023` runtime contract), or hand the
   binary to a tool that does this for you — [`cargo-lambda`](https://www.cargo-lambda.info/)
   (`cargo lambda build --release [--arm64]`) is the community-standard way to do this for
   `lambda_http`/`lambda_runtime`-based crates and needs no code changes here.
3. Upload one zip per function; the control plane deploys as
   `forklift-aws-control-plane`/`bootstrap`, the verifier as `forklift-aws-verifier`/`bootstrap`.

**Operator decision — packaging tool.** The code assumes nothing about how the binary reaches
Lambda beyond "a `bootstrap` executable behind the `provided.al2023` (or `provided.al2`)
runtime". `cargo-lambda` is a reasonable default; a hand-rolled cross-compile + zip works
identically.

### Architecture: arm64 or x86_64

Nothing in the code is architecture-specific — no inline assembly, no arch-gated `cfg`. The TLS
stack is deliberately routed through a **ring**-based rustls connector
(`aws-smithy-http-client/rustls-ring`, wired explicitly in `aws::config::build_clients`) instead
of the SDK's default `rustls-aws-lc`, specifically so `aws-lc-sys` — a C/cmake build — never
enters `Cargo.lock` (a standing constraint recorded in the crate's own dependency comments).
That has a direct, practical payoff here: cross-compiling to **arm64** (Graviton) needs no
native C toolchain for the crypto provider, only for whatever `cargo-lambda`/`cross` already
handle for a pure-Rust build.

**Operator decision — architecture.** Either works; arm64 (Graviton) Lambdas are generally
cheaper per GB-second and this crate's ring-based TLS choice removes the one dependency that
would have made cross-compiling to arm64 harder. Recommended default: **arm64**, unless your
build pipeline already standardizes on x86_64.

### Memory sizing

The two functions have different memory profiles, because they exercise different halves of
`verify_and_promote`'s two-tier promotion strategy (`aws::s3`, `STREAMING_THRESHOLD_BYTES = 8
MiB`): below the threshold, a staged object is buffered whole and hashed in one shot (bounded by
the threshold itself); at or above it, a blob or chunk is **never** buffered — it is
stream-hashed in chunks and promoted with a server-side `CopyObject`, so memory use there is
bounded by one read chunk, not by the object's size (up to the hard `MAX_STAGED_OBJECT_BYTES` cap
of 5 GiB, S3's own single-`PUT` maximum). A tree, parcel or recipe at or above it is held whole, up
to `MAX_OBJECT_BYTES` (64 MiB), and checked. Checking a tree takes a buffer of
its longest entry beside its own bytes, which sit in a buffer that may be twice their size. A recipe
is parsed, which holds its bytes, the parsed value and the rebuilt bytes compared against them:
measured in `forklift-core` at about four times its size.

* **Verifier Lambda:** only ever calls `verify_and_promote`, and leaves a large tree, parcel or
  recipe staged for the lift commit rather than hold it, so its memory floor is small and flat
  regardless of blob size. **256 MB** is a reasonable default; there is no legitimate staged
  object whose promotion needs more.

* **Control-plane Lambda:** `verify_and_promote` holds and checks a large tree, parcel or recipe
  the lift commit names (over 256 MiB at its peak for a recipe at the 64 MiB ceiling), and `Head::ref_update`'s
  commit-gate closure audit is a second memory sink the verifier never touches. To presence-check a chunked file's chunks or prune an unchanged
  subtree, the audit reads a **recipe** or a **tree** object straight off `ObjectStore::get`
  (`Head::ref_update`'s `load_recipe_chunks`/`load_base_tree` closures, and `scratch.rs`'s
  `materialize`) — an unbounded, whole-object buffer, capped only by the write-time ceiling
  `MAX_OBJECT_BYTES` (64 MiB; `forklift-core`'s `object_utils.rs` — the one object type besides a
  very large tree that can legitimately approach it). `materialize` reads up to 64 objects at a
  time, holding at most 16 MiB of them together, or one larger object, and the audit's own walk
  holds one. So the audit's floor is one 64 MiB buffer plus normal JSON/SDK overhead, not one
  8 MiB buffer. What it parses from a tree comes on top, and for a very large
  directory that is the larger part (the recommended default, below).

  The `batch` endpoint is the third sink: the bundle it answers with is held
  whole until it is offloaded. `Head::batch` stops adding objects once the bundle holds
  `BATCH_BYTE_BUDGET` (32 MiB) of object data and marks the answer cut at its budget, so the
  client asks again for the rest and a bundle is at most 32 MiB plus the one object that crossed
  it. Without that budget a request for 180 MiB of blobs ran a 512 MB function out of memory;
  measured on a 512 MB function with it, a request for 24 blobs of 7.5 MiB answered a cut
  37.5 MiB bundle in about 1.4 s cold and 0.9 s warm,
  peaking at 188 MB. The same requests at 1024 MB ran 20–30% faster at the same peak, so the
  larger size is not needed for memory, and the time it saves is far inside the 29 s limit.
  Those figures are from a head that read one object at a time. It now reads several ahead of the
  bundle: at most 16 MiB together, or one larger object. So the peak can be somewhat higher; it has
  not been measured on a deployed function since.

  The batch also stops reading from the store once its invocation is within
  `BATCH_ANSWER_RESERVE` (10 s) of its deadline, so it needs a `control_plane_timeout_s` well
  above 10 s to batch usefully. At 10 s or less a batch answer makes at most one round of reads, of eight objects or fewer, and just above
  that each carries only what it reads in the few seconds left, beside what its scratch already
  holds; either way the first answer cut at the deadline sends clients to fetching one object at
  a time for the rest of the command. The default of 29 s leaves about 19 s per answer for its
  store reads: up to 64 small objects at once, and only those its scratch lacks.

  The question `store evict` and `scope prune` ask before they free anything (`objects/intact`) reads
  the same way, always from S3, and starts no new round within `INTACT_ANSWER_RESERVE` (5 s) of the
  deadline. At a `control_plane_timeout_s` of 5 s or less each answer covers one round, of eight
  objects or fewer, and the client asks again for the rest.

  Recommended default: **512 MB**, which also buys proportionally more CPU (Lambda ties CPU
  allocation to configured memory) for the audit's own work. The 512 MB default cannot take
  a lift that replaces a tree near the 64 MiB ceiling. The audit holds the new tree parsed, the old
  one parsed (two and a half to three times a tree's size each) and an index of the old one's
  entries, all at once: about nine times the tree's size, over 512 MiB, by a measurement of those
  three alone outside a deployed function. If your warehouses may hold a directory
  that large (several hundred thousand entries), size the function for it, **1024 MB** or more; a
  batch whose budget is crossed by such a tree or recipe also holds a bundle of nearly 100 MiB.

**Ephemeral storage (`/tmp`).** `Head::pooled`'s shared scratch (`scratch::Scratch::shared`)
persists on `/tmp`, keyed by warehouse, across warm invocations — so most invocations only add
the *new* parcels since the last one. The exception: the very first audit against a cold
container has no commit-graph yet, so it loads the **whole** parcel-body ancestry of the ref
being moved (bodies only, not trees/blobs below the bound — see `scratch.rs`'s module docs).
A batch fetch keeps what it reads there too, except a chunked file's chunks, which it reads from S3
each time.
Lambda's default 512 MB of ephemeral storage is likely fine to start; **operator decision** —
raise it (configurable up to 10,240 MB) if a warehouse has a long history and cold starts are
common (low traffic, or aggressive Lambda recycling). There is no code-side cap here; running
out surfaces as an internal `500`.

### Timeout guidance

**This is the section to read before deciding your ref-update workload is safe.**

API Gateway enforces a **hard, non-configurable 29-second integration timeout** for a
synchronous Lambda proxy integration (a platform limit, not something this crate can adjust or
paginate around, and true of both REST and HTTP APIs). `POST /v1/pallets/{name}` — the ref
update — is exactly such a call, and it runs the whole commit-gate closure audit synchronously
inside it.

Most of that audit is cheap: the closure check is *O(new parcels)*, and an **unchanged**
subtree (its hash equal to the same path under the prior head) is pruned without loading its
tree or descending its recipe at all — the fix that made routine pushes affordable in the first
place. A **changed** chunked file is walked in full, and every one of its chunks is
presence-checked with an S3 `HeadObject`; but that walk is now a **bounded-concurrency batch**,
not a serial loop. The commit gate hands a recipe's whole chunk list to
`ObjectStore::objects_missing`, which the S3 store answers by running up to
`MISSING_PROBE_CONCURRENCY` (**64**) `HeadObject`s in flight at once (`aws::s3`, via `futures`'
`buffer_unordered` on the same blocking thread the head runs on — no task spawning), returning
the absent subset. The check stays non-tolerant: the ref is refused the moment any chunk comes
back missing.

**The realistic envelope.** At a typical in-region `HeadObject` latency of ~15–40 ms and 64
probes in flight, the head clears on the order of **1,500–4,000 chunk checks per second**. A
changed 1–2 GiB file (~1,000–2,000 chunks at the ~1 MiB average chunk size) therefore verifies in
**roughly one to two seconds** — comfortably inside the 29-second budget, where the old serial
walk took ~30–60 s and timed out. Even a changed ~10 GiB file (~10,000 chunks) lands around 3–7 s.
The headline case — pushing a large *changed* file through the serverless head — now fits.

**The ceiling that remains, and the operator posture for it.** Concurrency widens the envelope; it
does not make it infinite. A *maximal* 64 MiB recipe lists on the order of **987,000 chunks**, and
987k ÷ ~3,000/s is still ~5 minutes — which does fit inside Lambda's own 900-second ceiling but is
far past API Gateway's non-negotiable 29 s, so a single such file, *changed*, still cannot commit
through this head in one synchronous ref update. No concurrency cap short of thousands closes that
gap, and thousands would trip S3's per-prefix request-rate throttle (`503 SlowDown`) and the SDK's
connection pool — which is why 64 is the chosen width. This is now a **pathological-file** limit,
not an everyday-large-file one: it is reached only by content that chunks into ~10⁶ pieces
(roughly TiB-scale files at the average chunk size, or a hand-built maximal recipe). If your
warehouses genuinely carry such files, either (a) keep those objects off the trusted serverless
head's write path — lift them against a **self-host / server head**, which runs the *same* audit
without API Gateway's ceiling and whose presence probe is a microsecond filesystem lookup (serial
is instant there), or (b) split them upstream. Set the control-plane Lambda's own timeout to
roughly API Gateway's ceiling (**29–30 s** — anything higher just burns compute after the client
already has its `504`). The verifier Lambda has no such ceiling (it is not behind API Gateway);
its own cost is proportional to one object's size, so **60–120 s** is ample headroom. S3 invokes
it asynchronously, so Lambda's own asynchronous-invocation retry policy (a couple of automatic
attempts with backoff, before the event is dropped or sent to a configured on-failure destination)
covers transient failures — worth pairing with a dead-letter queue/on-failure destination on the
verifier for visibility into anything that exhausts its retries.

**A long history on a cold container.** Before the audit, the head copies what it reads into
`/tmp`: for a trusted warehouse, the whole office history, and for the pallet, every parcel. It
reads up to 64 objects at a time, but a straight chain still costs one round trip per parcel, since
a parent cannot be asked for before its child is read. If something is still to be copied within 3 s
of the invocation's deadline, it answers `503` with `Retry-After`, having changed nothing. The client
sends the request again by itself for up to two minutes, and a try the same container answers goes on
from what it already holds. Only signatures a parcel does not have are asked for again each time, up
to 64 at once, and only where the audit reads them: in a warehouse with trust set up, and for a
metadata pallet. There, a push that brings in tens of thousands of unsigned parcels at once may be
answered `503` on every try. The audit that follows the copy does not watch the deadline. A
`PUT /v1/trust` with `adopts` reads the history it adopts the same way, but asks for no signatures.

`POST /v1/holds/{name}` needs no headroom of its own. Its ancestry walk reads parcels
from S3 in concurrent rounds of up to 64, taken from the front of the walk. A straight chain of
parcels still costs one round trip per parcel, since a parent cannot be asked for before its
child is read, so there it covers a few hundred parcels where the direct head covers thousands.
It stops at whichever comes first: 10 s, or 3 s before this invocation's deadline, so it keeps
clear of a `control_plane_timeout_s` set below 10 s as well. Whatever it had not settled by then
it answers `unknown`, an answer that only makes a client keep more. A single S3 read that stalls
in its SDK retries for longer than the reserve can still carry the walk past the deadline.

## The S3 bucket

### Key layout

One bucket, six prefixes (`aws::s3`'s module docs), and the boundary between them **is** the
protocol's "nothing unverified is fetchable" invariant. Under every one of them each warehouse has its
own keys, so no warehouse's answers depend on what another one stores: one warehouse cannot learn
whether another holds an object.

| Prefix | Contents | Written by |
|---|---|---|
| `objects/{warehouse}/{hash}` | Canonical, hash-verified objects. The **only** namespace a `GET` ever serves. | `put_verified` (direct write) / `verify_and_promote` (promotion) |
| `staging/{warehouse}/{session}/{hash}` | Unverified bytes a client `PUT` straight into, via a presigned URL. Invisible to `exists`/`get`. | The client, via a presigned `PUT` |
| `signatures/{warehouse}/{parcel_hash}` | Parcel signature sidecars — a distinct prefix so a sidecar never collides with its parcel's own object at `objects/{warehouse}/{parcel_hash}`. | `put_signature` |
| `responses/{warehouse}/{content_hash}` | Ephemeral, content-addressed `batch`-bundle bodies offloaded from the control plane, reached only through a presigned URL. Never `objects/`. | `offload_response` |
| `redaction-work/{warehouse}/{hash}/…` | A redaction scan's progress: the pallets it has still to walk, and each walk stopped part way. Holds no verdict, and is deleted as the scan finishes; a walk object a request left behind is deleted by the redaction's late sweep. Never served. | The control plane's redaction judge |
| `intake/{warehouse}/{hash}` | A client's copy of a recipe the warehouse withholds and holds no chunk-list digest for, sent for the digest intake. The control plane reads it once, records the digest when it is the recipe, and deletes every version of it in the same request, whatever it holds; never promoted, never served. | The client, via a presigned `PUT` |
| `redaction-work/{warehouse}/chunks/census-{round}[-final]` | A chunk round's census: which of its recipes' chunks something else names, as far as the walk has gone, and, once finished, the chunks nothing else names, written once and never rewritten. Both are deleted as the round ends. Never served. | The control plane's chunk round |

A warehouse in AWS format 1 kept one `objects/{hash}` and `signatures/{hash}` key for every
warehouse in the bucket. Nothing reads those keys, and the format gate refuses such a warehouse with
a `409` that says to make it again under a new id (`docs/format/WAREHOUSE_FORMAT.md`). Its keys stay
in the bucket until the operator deletes them: they are the keys that are exactly `objects/{hash}`
or `signatures/{hash}`, with no further `/`. Select them one by one by that whole shape, never with
a prefix or recursive delete: a format 2 warehouse id may itself be 64 hex characters, and then
`objects/{id}/` is that live warehouse's objects. Its DynamoDB partition stays too, and keeps its id
taken until its items are deleted.

No presigned `PUT` is ever issued to `objects/` — `presign_staging_put` and `presign_intake_put`
hardcode the `staging/` and `intake/` prefixes and are the only code paths that mint a presigned
`PUT` at all.

### Recommended: expire the `intake/` prefix

An `intake/` copy is withheld content the host must not keep, and the request that names it
deletes it. One whose request never comes (a client killed between the upload and the intake
request), or whose upload lands only after that request (a presigned `PUT` stays valid for its
TTL), is left to a lifecycle rule. `infra/aws-serverless` expires `intake/*` after **1 day**,
noncurrent versions after 1 day, and expired delete markers by a second rule, as for `staging/`.
On a versioned bucket such a copy can stay up to about 2 days after it landed (1 day current,
then 1 noncurrent; a copy another upload overwrote goes sooner), and often a day longer, since S3
rounds each to midnight UTC and runs lifecycle actions asynchronously.

### Required: expire the `staging/` prefix

**You must configure a bucket lifecycle rule expiring `staging/*`.** Nothing in the code ever
revisits an abandoned lift session: `discard_session` only runs when a client's *final*
`commit_lift` batch (`more: false`) actually arrives, and a crashed, killed, or simply abandoned
client — or a paginating client that never sends a final batch — leaves its staged bytes
unswept forever. This is explicitly called out as an operational, not a code, gap in
`aws::s3`'s module docs.

* **Suggested age: 7 days** — comfortably longer than any legitimate lift (including a
  paginated one) is expected to take, short enough that abandoned sessions do not accumulate
  indefinitely.
* **On a versioned bucket, expire noncurrent versions too** (`infra/aws-serverless` sets 1 day),
  **and expired delete markers** (a second `staging/` rule, `expired_object_delete_marker`). An
  expiry there only adds a delete marker, and the staged bytes stay a noncurrent version; the
  markers left once those go would otherwise accumulate, and the redaction sweep lists them. That
  matters for redacted content: a copy staged after its redaction's deletion ran is deleted,
  every version of it, by its own verifier event or the lift commit naming it, or by the
  redaction's late sweep if it lands before that runs. One whose event never succeeds and that
  lands after the late sweep is left to these rules, and is gone no sooner than the staging expiry plus the
  noncurrent expiry: 8 days at the suggested 7, current for the first 7, and often a day or two
  later (S3 rounds each to midnight UTC and runs lifecycle actions asynchronously).

### Recommended: expire the `responses/` prefix

A `responses/{warehouse}/{content_hash}` object is an unconditional overwrite keyed by content
hash, and only a redaction's late sweep ever deletes one. Each presigned `GET` to one is
only valid for the URL's own TTL (below), so the object itself serves no purpose past that.
Warehouses before this layout kept `responses/{content_hash}` with no warehouse in the key; nothing
reads those, and this rule expires them too. **Operator decision, no MUST here** — a lifecycle rule expiring
`responses/*` after **1 day** is a reasonable default; there is no durability reason to keep them
longer, since clients hash-verify every bundle record on import regardless.

### A redaction's late sweep

The first request to find a redaction applied deletes the stored copies of its content. A `batch`
answer that bundled the content before the redaction applied may still sit under `responses/`, its
presigned URL still valid, and a request already running when it applied may still stage or write
a copy. So the control plane sweeps once more, lazily. The first request to judge the redaction at
least 900 s (the Lambda ceiling, which ends every request that began before the apply) plus the
presigned URL TTL (900 s) plus twice 60 s after it applied deletes, every version of each: the
warehouse's `responses/` objects last written before the apply plus 960 s, the staged and canonical
copies again, and the redaction's `redaction-work/` objects. Only then does the handshake report
the redaction `deleted`. Nothing runs it on a timer: a warehouse no request reaches keeps those
copies until one does.

### A redacted chunked file's chunks

A chunked file's redaction names its recipe; its chunks may be shared with other files, so they
are deleted in **rounds** that first find which of them nothing else in the warehouse names. Two
DynamoDB items hold the rounds, `chunk-fence` (the running round and its phase) and
`chunk-ledger` (each applied recipe and where its deletion stands). A round is announced, waits
out 960 s so every request that began before it has ended, then walks every pallet head, every
deleted pallet's tombstone and every proposed haul head (its **census**, saved under
`redaction-work/` and resumed by the next request when one runs out of time), and deletes, every
version of each, the canonical and staged copies of each chunk nothing else names. Until the
round ends, no chunk of its recipes is promoted or written, and until its census is done, every
one answers `503`; while the census and the deletion run, a ref update answers `503` and moves nothing,
so no head comes to name a chunk under deletion. After that a deleted chunk is absent and a kept
one is served. A second round, due as the late sweep is, deletes a copy landed since; then the
recipe object is deleted, and only then is the redaction `deleted`. A delete S3 refuses is logged,
and that recipe waits an hour for its next round, twice that after each further refusal, up to a
day; it stays `deletion_owed` meanwhile. Rounds run only when a request reaches the warehouse.

While a recipe is in `chunk-ledger`, if its object is lost, damaged (its bytes no longer match its
hash) or in a form this build cannot read, it gives no chunk list, so no census is taken for it: the
function logs why, and the recipe backs off as after a refused delete, while the others go on. If a
damaged or unreadable one still owes its first round, any chunk in the warehouse may be one of its
own, so **every** chunk object answers `503` and is left out of `batch`; files stored whole are
served. A function instance that read the list before the damage may go on using it until it is
recycled.

To end that, restore the object at `objects/{warehouse}/{hash}` from a copy whose bytes match its
hash, with its `x-amz-meta-forklift-kind: recipe` metadata, or deploy a build that reads it. Its own
chunks are then withheld until its next round, up to a day later, deletes them. Deleting the damaged
object instead ends the `503`s by serving all chunks again, the redacted file's own among them, and
its redaction stays `deletion_owed`.

The same holds for a recipe already damaged when its redaction applies. An object whose bytes match
its hash says itself whether it is a chunked file's recipe or a small file's content; for a damaged or
unreadable one the redaction's record says it. A recipe goes into `chunk-ledger` as above, unless its
chunks and object were deleted once already, as for a withhold before: then the damaged object is
deleted at once, as a small file's is.

A withheld object that was already damaged has no such record: see
[When a withheld object is damaged](#when-a-withheld-object-is-damaged).

### Event notification wiring

Configure S3 Event Notifications (bucket-level, or EventBridge if you prefer) for
**`s3:ObjectCreated:*` on the `staging/` prefix**, targeting the verifier Lambda. The verifier
parses `record.s3.object.key`, decodes it, and calls `parse_staging_key` — anything that does not
split cleanly into `staging/{warehouse}/{session}/{hash}`, with a valid warehouse id, is logged and
skipped rather than retried, so a notification scoped to any other prefix is simply wasted
invocations, not a correctness bug. Do not wire `ObjectRemoved` or other event types — the verifier
has no use for them, and a `staging/`-shaped key from a delete event would just read back `Missing`.

### Versioning, encryption, CORS

All three are **operator decisions**; none is required or read by the code:

* **Versioning** — never read by `aws::s3`. Enable it if you want an audit trail of
  overwrites (there should be none in `objects/`/`signatures/`, since both are conditional
  writes to immutable keys — a `412` on a second write, not a silent overwrite). It keeps no copy
  of redacted content: an applied redaction's deletion lists the versions of every key it
  removes and deletes each, which is why both roles hold `s3:ListBucketVersions` and
  `s3:DeleteObjectVersion`. A staged copy no deletion reaches is left to the `staging/` rule's
  noncurrent-version expiry (above), so set one.
* **Encryption** — SSE-S3 or SSE-KMS at rest, your call; the SDK calls carry no
  encryption-context parameters either way.
* **CORS — not needed.** Every client is the `forklift` CLI (a `reqwest`-based Rust binary)
  following a presigned redirect; there is no browser-facing surface anywhere in this crate (no
  `Access-Control-*` handling in `entrypoint.rs`, nothing in the protocol that expects a
  browser `fetch`). Do not add a CORS configuration unless you are building your own
  browser-facing client on top of this protocol.

## The DynamoDB table

### Schema

One table serves every warehouse. Exactly two attributes form the key (`aws::dynamo`'s module
docs, and the exact shape `tests/aws_integration.rs`'s `provision()` creates):

| Attribute | Type | Role |
|---|---|---|
| `wh` | `S` | Partition key — the warehouse id |
| `entity` | `S` | Sort key — `pallet#{qualified-ref}` (e.g. `pallet#main`, `pallet#@office`), `redaction#{hash}`, or one of the literal strings `trust` and `format` |

Item payload attributes (`head` for a live pallet item, `deleted_head` for a deleted one's
tombstone, `anchor` — a JSON string — for the trust item, `state` for the format item and, a JSON string, for
a redaction item) are not part
of the key schema and need no separate declaration when you create the table; DynamoDB is
schemaless beyond the key.

A pallet item holds exactly one of `head` and `deleted_head`, a string of 64 lowercase hex
characters, and a meta pallet's (`pallet#@…`) holds `head`, since meta pallets are never deleted.
One that holds both, neither, or any other value, or whose sort key does not read as a pallet's
name, is damaged: whether the pallet is live or deleted, and which history the warehouse keeps for
it, cannot be told. A request that reads that pallet, or lists every pallet (the handshake, and the
redaction and withholding scans among them), is answered with a `503` coded `tombstones_damaged`
and no `Retry-After`, and no move or delete of that pallet lands, since each is conditioned on the
item holding one attribute. A round of chunk deletion cannot take a new census, so it frees no
history it has not already judged; a round whose census was taken or saved before the damage, and
the deletions of redacted or withheld content already due, still finish. The function logs the
item's sort key.

Nothing this deployment writes leaves such an item, so it comes from an edit of the table, and one
edit mends it: **write back the item's attribute exactly as it stood when it was damaged**, `head`
or `deleted_head`. Any other value reads as healthy and is a loss: an older head, or a live pallet
turned into a tombstone, lets the next round of chunk deletion free history only the true value
kept. Point-in-time recovery (on by default in `infra/aws-serverless`) restores into a new table:
restore one to the latest time before the damage, since an earlier point may hold a head the
pallet has since left, read the item there, and copy its attribute back by hand. A clone cannot
stand in for it, since it cannot tell whether the pallet moved after it fetched, and holds no
tombstone at all. Where no copy from that moment exists, there is no value to write: leave the item
as it is, and the head stays refused and starts no new census. The head has no "not served" state, so
the edit is made while it serves. **Do not delete the item to clear the refusal:** a pallet with no
item holds no history, and the next round of chunk deletion may then delete content only that
pallet's history reached.

The format item records the warehouse's format (`docs/format/WAREHOUSE_FORMAT.md`, "The AWS head").
Every request reads it strongly consistent before anything else and is refused unless it holds
exactly the format the deployment reads: with a `503` and `Retry-After` while the lease of an upgrade
this deployment's own chain does is live, and with a `409` otherwise. A write gates again before it
commits, and a request refused there may already have written, so it gets no `Retry-After`; nor
does a write that finds the format item changed and changed back meanwhile, which is a `503`. A warehouse with nothing stored
is new, and its first write records the format.

### The CAS

`compare_and_set_head` is a real conditional write, not a read-then-write — the atomicity that
lets this head scale horizontally, where `forklift-server`'s compare-and-set rests on a file lock
on one machine's filesystem.
As of FORK-95 it is a `TransactWriteItems` rather than a single-item `UpdateItem`: an `Update` on the target pallet's own item (`ConditionExpression` encoding the
item state the caller expects: no item for a creation, `head` at the old head for a move, or
`deleted_head` at the tombstone for an acknowledged re-creation, and in each case nothing beside it), a `ConditionCheck` on the office
pallet's item at the office head a ref update's audit consumed (skipped when the target pallet
*is* the office pallet — the `Update` above already pins that item, and DynamoDB refuses two
actions on one item in the same transaction), a `ConditionCheck` on the `@redactions` pallet's
item at the head the redaction check read (skipped, the same way, when the target is
`@redactions`), and a `ConditionCheck` on the trust item at the anchor's stored serialization. A
ref update adds a `ConditionCheck` on the trust seal item and one on the chunk fence item, each at
the bytes the update read before its audit, or on the item's absence when it read none. DynamoDB
either applies the whole transaction with every condition holding or applies nothing; on a condition failure
`ReturnValuesOnConditionCheckFailure=ALL_OLD` hands back the failed item, so the store reports
which precondition moved without a second round trip. `put_trust_if_absent`, the one-way trust
door, is a transaction too: a `Put` on the trust item conditioned on its absence, then a `Put` of a
lifted trust seal conditioned on the sealed bytes the install wrote, so an anchor lands only while
the seal the install's listing was taken under still holds, and lands lifting it.

Every one of these transactions carries one more action, first: the format fence. It is a
`ConditionCheck` on the format item at the state the request's gate read, or, for a warehouse that
records no format yet, a `Put` of the format item conditioned on its absence, which records it with
the warehouse's first write. A transaction whose fence fails is gated again, so a write prepared
before an upgrade marked the warehouse is refused once it has.

A pallet delete (`delete_head`) is the same transaction. Its `Update` keeps the item and moves its
`head` into `deleted_head` (`SET deleted_head = :old REMOVE head`), conditioned on `head` still
being the old head and no `deleted_head` beside it. The office `ConditionCheck` is always built for it: at the office head the
delete's authorization read, or, when the office is unborn, on the office item having no head. It
carries no check of the trust seal or the chunk fence. A tombstone is item state, so a creation
conditioned on the item's absence refuses it.

`replace_trust` — the one sanctioned overwrite of the anchor, a re-genesis — is a transaction
too, added in FORK-95 slice 4: a `Put` on the trust item conditioned
on the incumbent anchor's stored bytes, plus a `ConditionCheck` on the office item at the head
the caller's `adopts` test consumed, then the same lifting `Put` on the trust seal item. All three
actions are always built (the trust, office and seal items are never the same item, so nothing
collapses). It was an unconditional `PutItem`
before that, which is how two concurrent re-geneses could both validate against the same
incumbent and both write, one silently overwriting the other. **No secondary index is used or
needed:** every action conditions on a single item's own attribute(s), and ref enumeration
(`list_refs`, which reads each pallet item as live at its `head` or deleted at its `deleted_head`)
is answered by a plain `Query` on the base table (`wh = … AND begins_with(entity,
"pallet#")`) — the partition key plus a sort-key prefix, which needs no GSI.

**There is no `dynamodb:TransactWriteItems` IAM action to grant.** AWS's own model —
verified against the "Using IAM with DynamoDB transactions" developer guide (none of its four
example policies grant it) and the Service Authorization Reference (whose `TransactWriteItems`
row maps the *operation* onto the IAM actions `ConditionCheckItem`/`DeleteItem`/`PutItem`/
`UpdateItem`, and lists no `TransactWriteItems` action at all) — is that permission to call
`TransactWriteItems` is governed entirely by the permissions for the underlying per-item action
types the transaction contains. Between them the transactions carry `Update`, `Put` and
`ConditionCheck` actions, so the deployed role needs `dynamodb:UpdateItem` (the pallet head
write), `dynamodb:PutItem` (the anchor writes and the format stamp) and
`dynamodb:ConditionCheckItem` (the format, office, `@redactions`, anchor, trust seal and chunk fence checks) — see the derivation table
below. No single-item `PutItem` is issued any more: `PutItem` is granted for the `Put` actions
these transactions carry.

### Capacity mode

**Recommended: on-demand (`PAY_PER_REQUEST`)** — what `tests/aws_integration.rs`'s `provision()`
creates the test table with. Ref-update traffic is bursty and warehouse-sized rather than
steady, and on-demand avoids provisioning (and paying for) idle read/write capacity units per
warehouse. Switch to provisioned capacity only if you have enough steady traffic to make it
cheaper and are willing to manage auto-scaling.

**A ref-update commit moved from 1 write capacity unit to 4–6, once FORK-95's
`TransactWriteItems` replaced the single-item `UpdateItem`.** AWS's Developer Guide states that
DynamoDB performs two underlying reads or writes of every item in a transaction (one to
prepare, one to commit), consumed whether or not the transaction succeeds.

**That `2x` multiplier has been measured and is no longer attested — and the measurement is
re-runnable rather than reported.** `bin/measure-transaction-capacity` creates a throwaway
`PAY_PER_REQUEST` table, issues the four operations below with `ReturnConsumedCapacity: TOTAL`,
and deletes the table; run it against real AWS (LocalStack's consumed-capacity numbers are
synthetic and settle nothing). Results on 2026-08-30 in `eu-central-1`, items all under 1 KB:

| operation | capacity |
| --- | --- |
| single conditional `UpdateItem` | 1.0 |
| `TransactWriteItems`, 1 action | 2.0 |
| `TransactWriteItems`, 2 actions | 4.0 |
| `TransactWriteItems`, 3 actions | 6.0 |

The one-action transaction against the bare `UpdateItem` isolates the multiplier from the action
count, and the rest show it applies **per action** and to `ConditionCheck` as well — reported as
`WriteCapacityUnits`, so a `ConditionCheck` bills against write capacity despite writing
nothing. Every figure below is that measured `2x` multiplied by the transaction's item count. A trusted lift to a pallet
other than `@office` and `@redactions` touches seven items (the format check, the pallet `Update`,
and `ConditionCheck`s on the office, `@redactions`, anchor, trust seal and chunk fence items) for 14
WCU; a lift to `@office` itself or any push on an untrusted warehouse touches six (no office
`ConditionCheck` is built) for 12 WCU. **A re-genesis** — `replace_trust`'s own transaction, the
format check, a `Put` on the trust item, a `ConditionCheck` on the office item and a `Put` on the
trust seal item — is always four actions, so 8 WCU, on the rarest write this warehouse ever takes. A
first anchor's transaction is three actions (no office check), so 6 WCU. Before either, the install
seals in a transaction of its own, the format check and a `Put` on the trust seal item, so 4 WCU, and
an install that ends without its anchor lifts the seal in another of the same. Every request also reads the format item strongly consistent first, and a
write reads it again right before its transaction: one read capacity unit each. **These are a floor, not a
ceiling: both figures assume every item is ≤ 1 KB, and AWS's own write-unit definition
(`provisioned-capacity-mode.md`, verified) is one WCU per item *per KB*, rounded up — a bigger
item costs proportionally more, doubled again by the transactional multiplier above.** The
trust item is the one likely to cross that line in practice: it carries the anchor's
`boundary` — the head of every pallet that existed the moment trust was established or last
re-genesised, and the head of each pallet the remote then held further back (`TrustAnchor::boundary`'s
own doc), fixed at that size once the remote takes the anchor rather than growing with ordinary
lifts. Each boundary hash costs roughly 70 bytes of JSON, so an anchor listing on the order of 16
heads already exceeds 1 KB there — pushing a trusted lift's cost above 14 WCU for that item alone,
with no change to the item *count* this section derives from. On-demand billing absorbs this without
a capacity-planning step; on provisioned capacity, size write throughput against how many heads the
remote's anchor lists, not just the fixed item count. That is one for each pallet at the last
enrollment or re-genesis, and a second for each pallet whose head on the remote was another one.

**A contended transaction is re-issued by the head, up to four attempts, and every attempt
bills.** A transaction DynamoDB refuses without any condition failing — `TransactionConflict`
from another push touching the shared office item, a throughput throttle, an attempt still in
progress, or an attempt whose outcome is unknown (a timeout, a lost response, an internal
error) — is re-issued by the head itself: the identical transaction under the same
`ClientRequestToken`, at most four attempts per client request, waiting steps of 50, 100 and
200 ms between them (each jittered down to between half and all of the step), or DynamoDB's
longer recommended schedule after
`TransactionInProgressException`. The token is what makes this safe: re-issuing an attempt that
actually landed returns success rather than applying it twice. The head checks the Lambda
invocation's remaining time before each re-issue and answers `503` at once when it cannot cover
the wait, another attempt (each attempt is cut off after 1 s) and half a second left to answer,
so a busy table yields a
`503` the client can act on rather than an API Gateway `504`. The SDK's own retry is switched off
for these two transactions only — every other DynamoDB and S3 call keeps the SDK default — so
four attempts are four billed transactions, not up to twelve. Since a cancelled transaction
still consumes its capacity, the worst case per request is four times the figures above: 56 WCU
for a trusted lift's commit and 32 for a re-genesis, with items ≤ 1 KB. The expected case is
still one attempt.

### TTL

**None used.** No item this crate writes ever needs to expire — a pallet head and the trust
anchor are permanent state, not ephemeral data — so there is nothing to configure a DynamoDB TTL
attribute against.

## API Gateway

### HTTP API vs REST API

`lambda_http` is built with both the `apigw_http` and `apigw_rest` features (`Cargo.toml`), so
the control plane decodes events from either API Gateway flavor without any code change — this
is purely an **operator decision**. Recommended default: **HTTP API** (API Gateway v2) — it is
cheaper, has lower latency, and (see "Binary responses" below) handles binary Lambda-proxy
responses without any extra configuration, which a REST API does not.

A **single catch-all route** is sufficient either way (`ANY /{proxy+}` on an HTTP API, or a
greedy `{proxy+}` resource + `ANY` method on a REST API): `entrypoint::handle` does its own
method/path dispatch and answers `404` for anything it does not recognize, exactly like any
other head would for a stray path. There is no need to declare one API Gateway route per
protocol endpoint.

### Routes

Every endpoint `entrypoint::match_endpoint` recognizes, in single-warehouse mode (`/v1/…`
directly). In multi-warehouse mode every path below is additionally prefixed with
`/warehouses/{id}` (including the commit endpoint):

| Method | Path | Endpoint |
|---|---|---|
| `GET` | `/v1/warehouse` | Handshake |
| `POST` | `/v1/objects/missing` | Which hashes are missing |
| `POST` | `/v1/objects/intact` | Which objects read back whole and would be served |
| `POST` | `/v1/objects/upload-targets` | Body-less upload negotiation |
| `POST` | `/v1/objects/batch` | Many objects, one bundle stream |
| `GET` | `/v1/objects/{hash}` | Fetch an object |
| `PUT` | `/v1/objects/{hash}[?session={id}]` | Upload an object |
| `GET` | `/v1/signatures/{hash}` | Fetch a signature sidecar |
| `PUT` | `/v1/signatures/{hash}` | Store a signature sidecar |
| `PUT` | `/v1/trust` | Establish or re-genesis the trust anchor |
| `POST` | `/v1/pallets/{name}` | The ref-update CAS |
| `DELETE` | `/v1/pallets/{name}?old_head={hash}` | Delete a user pallet, leaving a tombstone at its head |
| `POST` | `/v1/holds/{name}` | Which of up to 16 parcels the pallet still holds (a bounded walk; `unknown` past its step or time bound) |
| `POST` | `/v1/resolve` | Operator id → display name (always an empty map on this head — no resolution hook) |
| `GET` | `/v1/bundles/latest` | Latest whole-warehouse bundle (always `404` today — no bundle builder exists for this head yet) |
| `POST` | `/lift/{session}/commit` or `/v1/lift/{session}/commit` | Verify-and-promote a lift session's staged uploads (both path forms are accepted — a documented spec/implementation mismatch the router tolerates rather than picks a side on) |

### Payload sizes

The protocol is shaped so this head never needs to negotiate around API Gateway's ~10 MB
request/response payload limit or a synchronous Lambda invocation's ~6 MB response limit:

* `POST /v1/objects/missing` caps a request at `MAX_MISSING_BATCH` (10,000 hashes) — a worst
  case of a few hundred KB of hex hashes, whichever direction.
* `POST /v1/objects/intact` caps at `MAX_INTACT_BATCH` (1,000), since every object named is read
  whole from S3. Its answer is hashes alone.
* `POST /v1/objects/upload-targets` caps at the smaller `MAX_UPLOAD_TARGETS_BATCH` (1,000) —
  deliberately smaller, because each answer carries a presigned URL (~500 bytes) per hash, and
  10,000 of those would push a response toward the Lambda response ceiling. 1,000 keeps a
  worst-case response comfortably under 1 MB (`forklift-core`'s `remote.rs` spells out this
  arithmetic).
* Object bodies never transit API Gateway on this head at all — `PUT`/`GET
  /v1/objects/{hash}` and the `batch` bundle answer with a redirect (`307`/`303`) to a presigned
  S3 URL, empty body, `Location` header only, regardless of the underlying object or bundle
  size.
* `POST /lift/{session}/commit`'s combined `control_plane` + `blobs` hash lists are capped at
  `MAX_MISSING_BATCH` by the router, and a maximal chunked file's chunk list is paginated by the
  client across several `commit_lift` calls (`more: true`/`false`) precisely so one request never
  needs to name all of it.

These caps bound *payload* size; they used to also bound how long the head spent probing S3, one
`HeadObject` per hash. That is no longer serial: `missing`, `upload_targets`'s presence check, and
`commit_lift`'s blob-presence check all now resolve through the same bounded-concurrency
`ObjectStore::objects_missing` batch the ref-update chunk descent uses (see "Timeout guidance"
above), so budget for the *parallel* envelope described there, not for one round trip per hash in
the batch.

### Binary responses

Most responses are JSON or an empty body with a `Location` header. There is one exception worth
knowing about precisely: **`GET /v1/signatures/{hash}` returns raw signature bytes
(`application/octet-stream`) directly through the control-plane Lambda** — unlike object
fetches and `batch` bundles, `ObjectStore::get_signature` has no redirect variant, so signature
bytes are never offloaded to a presigned URL. (Object `GET`/`batch` *could* theoretically return
raw bytes too, per the trait's default — but on this S3-backed store, `access`/`offload_response`
always redirect, so in practice only the signature endpoint returns bytes on this head.)

Signature sidecars are small (a single parcel's signature, not file content), so size is not a
concern — but the response **is** binary. An **HTTP API** (API Gateway v2) handles a binary
Lambda-proxy response transparently (`isBase64Encoded`, no console configuration). A **REST
API** (v1) requires you to explicitly configure **Binary Media Types**
(`application/octet-stream`, or `*/*`) in the API's settings, or this one response type can be
mishandled. This is the concrete reason to prefer an HTTP API over a REST API here.

### Auth at the gateway

API Gateway authorizers (IAM, JWT/Cognito, or a Lambda authorizer) are an optional **additional**
layer in front of the head's own bearer-token check (below) — not a substitute for it, since the
head is also reachable directly if you ever expose the Lambda function URL, and because the
protocol's own bearer token is what `forklift-server` speaks too, so a single client code path
authenticates against either head. Layering a gateway authorizer in front is a legitimate
defense-in-depth choice, entirely orthogonal to what ships in the entrypoint.

## IAM — least privilege

One policy per Lambda, and one for the operator's upgrade binary, derived from the actual SDK calls
each store method makes. The **canonical, enforced** copies are
`crates/forklift-aws-lambda/iam/control-plane.policy.json`,
`crates/forklift-aws-lambda/iam/verifier.policy.json` and
`crates/forklift-aws-lambda/iam/operator.policy.json` — `{bucket_arn}`, `{table_arn}`, and
`{log_group_arn}` are `templatefile()` placeholders for your resource ARNs. Two tests keep them
honest, so treat what follows as an explanation of *why* each statement exists, not a copy to
retype: `crates/forklift-aws-lambda/tests/integration/iam_conformance.rs` (C11) asserts the code can
only reach the SDK operations these wrapper types expose, and that set is exactly what the JSON
grants; `infra/aws-serverless/tests/main.tftest.hcl`'s C6 asserts the Terraform-deployed policy
equals an independent `templatefile()` render of the same JSON. If you deploy by hand instead of via
the `infra/aws-serverless` module, attach the JSON files directly — do not retype a policy from this
page.

### `forklift-aws-control-plane`

Where each action in `iam/control-plane.policy.json` comes from: `HeadObject`/`GetObject`/presigned
`GET` → `s3:GetObject`; `PutObject` (conditional and unconditional)/presigned staging
`PUT`/`CopyObject` destination → `s3:PutObject`; `CopyObject` source read → `s3:GetObject` on
`staging/*`; `DeleteObject` (staged cleanup, session sweep) →
`s3:DeleteObject`; the redaction scan's progress objects (`GetObject`/`PutObject`/`DeleteObject` under
`redaction-work/{warehouse}/`) → the `RedactionScanWork` statement on `redaction-work/*`; an applied
redaction's deletion of a blob's canonical object and of its staged copies (every session's in the
sweep, the committing session's when a lift commit names it), which lists the keys' versions (`ListObjectVersions` → `s3:ListBucketVersions` on the bucket, the
`ListRedactedVersions` statement) and deletes each by version id (`DeleteObject` naming a version →
`s3:DeleteObjectVersion` on `objects/*` and `staging/*`, the `DeleteRedactedCopies` statement), so
no earlier version survives on a bucket with versioning enabled or suspended; the late sweep deletes the
warehouse's older `responses/` objects and the redaction's `redaction-work/` objects the same way
(`DeleteRedactedCopies` on `responses/*` and `redaction-work/*`); the digest intake's presigned
`PUT`, its read of the copy, and its deletion of every version of it (`GetObject`/`PutObject`/
`DeleteObject`/`DeleteObjectVersion` under `intake/{warehouse}/`) → the `WithheldIntake` statement
on `intake/*`; `ListObjectsV2`
(`discard_session`'s sweep) and `HeadObject`/`GetObject` 404-vs-403 semantics (below) →
`s3:ListBucket` on the **bucket** resource (not `bucket/*`); `GetItem`/`Query` (ref reads,
enumeration, the format item and the partition check behind it) and `TransactGetItems` (a withheld
item and its witness, read together), which IAM authorizes as `GetItem` → the table ARN, no index ARN
needed; every transaction's format fence → `ConditionCheckItem`, or `PutItem` when it stamps a new
warehouse; the ref-update commit's `TransactWriteItems` → `UpdateItem` (the target pallet's own
head) and `ConditionCheckItem` (the office head, `@redactions`, trust anchor, trust seal and chunk
fence `ConditionCheck`s the same transaction carries); the trust door's and the anchor write's
`TransactWriteItems` → `PutItem` (the trust item and the trust seal item) and `ConditionCheckItem`
(the office head); an install's seal and its lift, and a ref update's break of a lapsed or far-ahead seal →
`PutItem` (the trust seal item) —
**not** `dynamodb:TransactWriteItems`, which is not a real IAM action; see "The CAS" above for
why granting it would have been a no-op that left the transaction still refused. The `Logs` statement (`logs:CreateLogGroup`/`logs:CreateLogStream`/
`logs:PutLogEvents`) is the standard Lambda execution-role grant every function needs to write to
its own CloudWatch log group.

### `forklift-aws-verifier`

For each staged object the verifier reads the warehouse's format item, the object's redaction item,
and, unless its redaction has applied, its withheld item together with the witness, in one
`TransactGetItems` (`dynamodb:GetItem` on the table, the `ReadItems` statement). It then reads the
chunk round's fence, calls `verify_and_promote`, and reads all but the fence again. When the format
is not the one this build serves, or the withheld item or its witness is lost or damaged, the event
fails, and Lambda tries it again. Found before the promotion, that leaves the staged copy where it is, not promoted. Found after
it, the copy just promoted stays, and the head refuses to serve it until the table is mended or the
warehouse upgraded.
Content whose redaction has applied is never promoted, or has the canonical copy just written
deleted, along with the staged copy, every version of each (`s3:ListBucketVersions` on the
bucket and `s3:DeleteObjectVersion` on `objects/*` and `staging/*`, the `ListRedactedVersions` and
`DeleteRedactedPromotions` statements).
`iam/verifier.policy.json`'s other statements: `s3:GetObject`/`s3:DeleteObject` on `staging/*` (read
then clear the staged object once promoted), `s3:GetObject`/`s3:PutObject` on `objects/*` (write the
promoted copy), `s3:ListBucket` on the bucket (404-vs-403 semantics, below — `verify_and_promote`'s
`key_exists` check against the canonical `objects/{warehouse}/{hash}` key, absent by definition for a
genuinely new object, is a `HeadObject` on a missing key), and the same `Logs` statement as the control plane.

### `forklift-aws-upgrade`

The operator's upgrade binary (below, "Upgrading a warehouse's format") is never deployed as a
Lambda, and no Terraform in `infra/aws-serverless` attaches its policy: attach
`iam/operator.policy.json` to the role the operator runs it under. It reads the format item and the
partition (`GetItem`, `Query`), swaps the format item's state by a single-action transaction
(`UpdateItem`), and runs migration steps through the same fenced transactions the control plane
issues (`PutItem`, `UpdateItem`, `ConditionCheckItem`). `dynamodb:Scan` is granted here and in
neither Lambda's policy: `--all` finds the table's warehouses by scanning it, and nothing a request
does needs to see past its own warehouse's partition.

### `forklift-aws-withhold`

The operator's withholding binary runs under the same `iam/operator.policy.json`, never as a
Lambda. `forklift-aws-withhold --table <table> <warehouse> add <hash> --statement <text>` records
a file's content hash with the host's statement as the warehouse's `withheld#<hash>` item, and
beside it, in the same transaction, its witness: a `withheld-witness#<hash>` item that says only
that the hash was withheld, so that losing the first is noticed. `list` shows each item with how far
withholding it has got. `add` reads the two and the format item (`GetItem`; the two together, in one
transaction), and writes what is missing or changed by a transaction conditioned on what it read and
on the format item (`PutItem`, `ConditionCheckItem`). `list` lists both kinds (`Query`), and reads
the two items of one hash together (`GetItem`) when it saw only one of them. Neither reads an
object. The head reads the items the same way on every request that serves or takes objects, so from
the next one on it refuses the content with `451 content_withheld` and the statement, and reports it
in the handshake. For a chunked file it records the digest of the file's chunk list on the item,
from its own copy of the recipe, and then deletes the chunks only that file names, and then the
recipe. A plain file's staged copies go at once, and its stored copy once the late sweep is due,
unless metadata or adopted history names it.

#### When a withheld object is damaged

The head learns what a withheld hash names from the stored object, and trusts it only when its bytes
match the hash. For a damaged object, or one in a form this build cannot read, it goes by what it has
recorded: a hash in `chunk-ledger`, or one whose item has a `chunks` digest, is a chunked file's
recipe, and a copy of a recipe it has deleted once already is deleted again. An object Forklift
itself needs is kept. When nothing is recorded, the item waits for you. The hash is refused with
`451` and its deletion stays owed, the object is kept, every other object is served, and the function
logs the hash on each request that serves or takes objects. `list` keeps showing the item as
`recorded`. If the file is a chunked one, its chunks are served too.

A damaged object that lands after the head found none under the hash waits in the same way. Its
deletion fails, is logged and is tried again, at most about once a minute while requests come in, and
`list` shows the item as `withheld, deleting`.

That wait can end without you. When someone lifts from a warehouse that still holds a chunked file,
the client sends the recipe and the head records its digest. The object is then known to be a recipe
that cannot be read, any chunk may be one of its own, and **every** chunk object answers `503` until
you act, as for [a redacted recipe](#a-redacted-chunked-files-chunks).

To end either state, restore the object at `objects/{warehouse}/{hash}` from a copy whose bytes match
its hash, with the `x-amz-meta-forklift-kind` metadata it had (`recipe` for a chunked file's, `blob`
for a small file's). The head then deletes it as it does any other, a chunked file's own chunks first.
Where the `503`s had begun, that file's chunks stay withheld until the recipe's next round, up to a
day later, deletes them.

Removing the damaged object is the other way, and is enough for a small file. For a chunked file it
leaves the chunks behind, and they are served:

- Before the digest is recorded, the head takes the object for gone. The hash stays refused, and once
  the late sweep has run the takedown is reported deleted, though the file's chunks are still there.
- After it, the `503`s end, and the deletion stays owed until the recipe is restored.

A withheld item or a witness is lost when only the other of the two is there. It is damaged when any
of these holds:

- its `state` is missing or is not a string;
- its record cannot be read: it does not parse, its `version` is missing, is no whole number or is
  lower than the one this build reads, its statement is one `add` would refuse, or its chunk-list
  digest is not one;
- its `version` is higher than the one this build reads;
- its sort key starts with `withheld` and is neither `withheld#` nor `withheld-witness#` followed by
  an object hash.

What the host withholds then cannot be told, so every request that lists the items (one that serves
or takes objects, the handshake, the upload negotiation, and the refusals that name withheld content)
is answered with a `503` coded `withheld_damaged`, no `Retry-After` and no step, and the function
logs which item it is. `list` refuses too, and no command writes over a damaged item: mending one is
an edit of the table.

**Look at both items of the hash in the table first.** The log and the commands name the first thing
they find wrong, and the other item may be damaged or lost as well. Never delete either of the two:
while one of them is there, the warehouse refuses instead of serving the content again.

**Make each write conditional on what you read**, since the head or another operator may write at
any moment. Put the new state and the state you saw in a file, `values.json`, where the shell does
not touch the quotes in them:

```
{":new":{"S":"<new state>"},":seen":{"S":"<state you saw>"}}
```

This then writes the one over the other:

```sh
aws dynamodb update-item --table-name <table> \
  --key '{"wh":{"S":"<warehouse>"},"entity":{"S":"withheld#<hash>"}}' \
  --update-expression 'SET #s = :new' \
  --condition-expression '#s = :seen' \
  --expression-attribute-names '{"#s":"state"}' \
  --expression-attribute-values file://values.json
```

`aws dynamodb get-item` prints a state already escaped that way, so copy what it shows between the
outer quotes as it stands. A state you write yourself has to be escaped: it is JSON kept in a string,
so each `"` and `\` in it is written `\"` and `\\` in the file. A `"` or `\` in a statement is
escaped that way once in the state already, and then again with the rest of the state. If the state you saw
was not a string, give it with its own type instead of `S`. For an item that has no `state`, or that is gone, the condition is `attribute_not_exists(#s)`, with no
`:seen` in the file; the write then makes the item if it is gone. When the condition fails, look at
both items again. `iam/operator.policy.json` grants this write, but neither the restore nor the
deletion below.

Take the mends that apply in the order they stand here.

#### A higher version, or an unknown kind of item

If a newer build ever served this table, deploy that build, and write over nothing. The item alone
does not prove that one did. If none did, the item is damaged like any other: go on with the steps
below, where an item of an unknown kind is one with a wrong key.

#### The witness, lost or damaged

Put a good one there before you touch the withheld item. The state of `withheld-witness#<hash>` is:

```json
{"version":1}
```

While the withheld item is damaged or lost too, the good witness keeps the warehouse refusing until
that is mended. Where the witness alone was lost, adding the hash again with the statement it has
does the same.

#### The withheld item, lost or damaged, with an earlier copy

Point-in-time recovery restores into a new table. Restore one to the latest time before the loss or
the damage, read the item there, and write its `state` into the item. Where the hash was added again
meanwhile and the head has worked on the new record, copy only the old state's `chunks` field into
it, since the rest of the old state would undo what the head has recorded since.

#### The withheld item, lost or damaged, with no earlier copy

If the item is lost, add the hash again. If it is damaged, write a fresh record over its state:

```json
{"version":1,"statement":"<statement>","withheld_at":<seconds>,"chunks":"<digest>"}
```

- `<statement>` is the one the damaged state still shows, or the one in your own records, as `add`
  takes it: one plain line of at most 1000 characters.
- `<seconds>` is the present time in whole seconds since the Unix epoch, which `date +%s` prints.
  Nothing checks it, and a time in the future puts off the deletion of the content.
- `<digest>` is the `chunks` value the damaged state still shows. If it shows none, leave the
  `chunks` field out.

Either way you lose what else the head had recorded:

- Without the digest, the head can no longer take it from a recipe it has deleted already, or is
  deleting as you write the record. The digest then stays unknown unless an uploader that still holds
  the recipe sends it.
- Where the content was a chunked file whose deletion was finished, and history the warehouse adopted
  names it, `list` and the handshake may say for good that its deletion is still owed, though no copy
  is left.

#### An item with a wrong key

No build writes an item whose key starts with `withheld` and is neither of the two above. Keep a copy
of its key and its `state` outside the table: once the item is deleted, nothing in the table tells of
it. If your own records say that the content it stands for was withheld, see first that its hash is
withheld under the right key:

- Add the hash. If the item shows a `chunks` digest that the hash's withheld item lacks, put that
  digest into the withheld item.
- While an upgrade is unfinished, `add` is refused. Write the withheld item by hand instead, as a
  fresh record; the upgrade writes its witness.

Do not add a hash only because the key shows it: an add cannot be taken back, and the head deletes
what it withholds. Then delete the item with the wrong key.

#### Losses that nothing shows

`add` says when it found the item or the witness lost and made it again. Some losses leave nothing to
tell them by, and the head then serves and takes that content again, with no word of it:

- a table restored to a time before a takedown was added: after repointing a deployment at a
  restored table, add each takedown made since that point again;
- an item deleted by hand along with its witness, or all of them deleted together;
- a deployment pointed at another table, or an empty one.

A backup or an export taken while an add was being written may hold one of the two items alone, which
reads as lost: mend it as above.

The checks that read one hash alone look at its item and its witness together too: the verifier
before and after it promotes a staged object, and the head when it commits a lift or works on one
withheld hash. To them as well, one of the two alone is a loss. The verifier has no client to answer,
so its event fails with an error that names the hash.

A request that finds an item, and then misses it while it refuses the content or records something
of the hash, notices the loss even when the witness went too. It is answered with the `503` coded
`withheld_damaged`, and the function logs the hash. If the witness is gone as well, later requests
notice nothing, so add the hash the log names again.

### `s3:ListBucket` on both roles is unconditional, and has to be

This is a non-obvious operational fact, found against a real AWS account, not derived from the SDK
docs: **S3 returns `403 Forbidden` instead of `404 Not Found` for `HeadObject`/`GetObject` on a
missing key when the caller lacks `s3:ListBucket`** — without it, S3 refuses to confirm the key
doesn't exist rather than saying so. `is_head_object_not_found`
(`crates/forklift-aws-lambda/src/aws/sdk.rs`) only matches the SDK's modeled `HeadObjectError::
NotFound` variant, which a `403` is not, so a caller missing this grant sees every "object not
here yet" outcome surface as an opaque `500` instead of the expected absent/not-found result —
concretely, this **breaks lifting any object the head does not already have**, since a fresh lift
`HEAD`s a key that (correctly) doesn't exist yet.

The grant **cannot be prefix-conditioned**. `s3:prefix` is not part of the request context S3
authorizes a `HeadObject`/`GetObject` call against — it is a `ListObjectsV2`-specific condition key
— so a `ListBucket` statement scoped with `Condition: {StringLike: {s3:prefix: "..."}}` (as an
earlier version of this policy did, reasoning that `list_objects_v2`'s own callers only ever touch
one prefix) satisfies `ListObjectsV2` but does **nothing** for the 404-vs-403 problem above;
verified by toggling exactly this one variable against a live stack. The only grant that works is
an unconditional `s3:ListBucket` on the bucket resource (not `bucket/*`), and **both** execution
roles need it: the control plane's own `HeadObject`/`GetObject` calls need it directly, and the
verifier's async `verify_and_promote` calls `key_exists` on the canonical key — which does not
exist yet for a genuinely new object — so omitting it from the verifier fails promotion silently
and asynchronously, the same failure shape KMS omission produces (see "KMS" above).
`crates/forklift-aws-lambda/tests/integration/iam_conformance.rs`'s module docs record this as a
class of its own: an IAM action a call site needs for its **error semantics**, not to perform the
operation — invisible to any op→action mapping, because the op genuinely only calls
`GetObject`/`HeadObject`.

**What this actually grants, stated plainly:** `s3:ListBucket` on the bucket resource (not
`bucket/*`) lets its holder enumerate every key in the entire bucket via `ListObjectsV2` — both
roles can now do this over `objects/`, `signatures/`, `responses/`, and every session's `staging/`
prefix, not only the one they operate on. For the verifier in particular, this is a real widening:
its job is promoting the one key an S3 event handed it, and it now has bucket-wide enumeration it
has no operational need for beyond the 404-vs-403 semantics above. This is the trade-off this
section's title ("least privilege") is naming, not overriding — it is what least privilege
actually costs once `HeadObject`/`GetObject` correctness on a missing key is in scope.

### KMS — optional, and not in the two files above

Neither JSON file above grants any `kms:*` action, because SSE-S3 (no customer key) is the
default and needs none. If you bring your own customer-managed key, **both** execution roles need
`kms:Decrypt` and `kms:GenerateDataKey`, scoped to that key — not a narrower per-role split,
because both roles turn out to need both actions once you trace the actual calls (a presigned
`PUT`/`GET` and a `CopyObject` on each side). Withholding either role's grant fails in opposite
shapes: the control plane fails loudly and synchronously (every presigned `GET`/offloaded response
`403`s immediately), the verifier fails silently and asynchronously (the staging upload succeeds,
promotion dies, the object never becomes fetchable) — which is exactly the failure mode this
whole deployment's asynchronous verifier step exists to catch, and the harder of the two to debug
blind. If you deploy via `infra/aws-serverless`, setting `kms_key_arn` adds these statements for
you (see that module's `README.md`, "KMS" section, for the full per-operation trace and its
example staging stack); if you deploy by hand, add them yourself alongside the two JSON files.

### Presigned URLs inherit the signing role — not the caller's

Both `presign_get` and `presign_staging_put` sign with the control-plane Lambda's own S3 client
— there is no separate identity involved. This means the URL a client receives is only as
permissive as **the control plane's own execution role**, not the forklift CLI's (which has no
AWS credentials at all — it only ever holds a URL). Concretely: the control-plane role must be
allowed `s3:GetObject` on `objects/*`/`responses/*` and `s3:PutObject` on `staging/*` even though
the control plane itself never touches those bytes directly — every presigned download or
staged upload will `403` at the point the *client* tries to use the URL if that grant is
missing, which can be a confusing failure to debug without knowing this.

## Configuration

Every environment variable either binary reads, via `entrypoint::config_from_env` (both
binaries share it) or the AWS SDK's own default provider chain:

| Variable | Required | Read by | Meaning |
|---|---|---|---|
| `FORKLIFT_S3_BUCKET` | **Required** | Both | The object-plane bucket name. |
| `FORKLIFT_DYNAMODB_TABLE` | **Required** | Both (the verifier reads redacted and withheld items there) | The ref/trust table name. |
| `FORKLIFT_WAREHOUSE_ID` | Optional | Control plane | Set (non-empty) → single-warehouse mode, serving fixed `/v1/…`. Unset or empty → multi-warehouse mode, `/warehouses/{id}/v1/…`. An empty string is treated as unset. A set id must be a valid warehouse id (see `REMOTE_PROTOCOL.md`, warehouse creation), or the function refuses to start. |
| `FORKLIFT_AWS_ENDPOINT_URL` | Optional | Both | Endpoint override for LocalStack/MinIO; switches the S3 client to path-style addressing. An empty string is treated as unset. |
| `FORKLIFT_DEFAULT_PALLET` | Optional | Control plane | The pallet a clone checks out by default. Defaults to `main`. An empty string is treated as unset. A set value must be a valid pallet name (lowercase; see `format/PALLET_REFS.md`), or the function refuses to start. |
| `AWS_REGION` | Effectively required | The AWS SDK's provider chain (not this crate directly) | Lambda's own execution environment sets this automatically; no operator action needed in the ordinary case. |
| `FORKLIFT_TOKEN_SHA256` | See below | Control plane only | The SHA-256 digest (64 lowercase hex characters) of the shared bearer token. |
| `FORKLIFT_OPERATOR_TOKENS` | See below | Control plane only | A JSON object mapping each per-operator token's SHA-256 digest to its office identifier. |
| `FORKLIFT_OPEN_ACCESS` | See below | Control plane only | Set to `1` to run with no credential at all (LocalStack/local dev only). |
| `FORKLIFT_TOKEN` | Must be unset | Control plane only | Never read as a credential: if it is set, the function refuses to start (see below). |

**Authentication.** `entrypoint::auth_from_env` resolves an `AuthConfig` once at cold start, and
`entrypoint::authenticate` applies it to every request, resolving the caller to a `Principal` —
the same type `forklift-server` resolves its callers to:

* **The function holds digests, never plaintext tokens.** A Lambda's environment is part of the
  function's configuration, readable by anyone who may read that configuration, so a token never
  goes there. Compute a digest with any common tool —
  `printf '%s' "$TOKEN" | shasum -a 256 | cut -d' ' -f1` (the bare 64 hex characters, without
  the trailing ` -` that `shasum` prints), or Terraform's `sha256()` (which the module in
  `infra/aws-serverless` does for you). Tokens are high-entropy secrets, so an unsalted digest gives nothing away.
* **`FORKLIFT_TOKEN_SHA256`** is the shared bearer's digest. A client presenting that token as
  `Authorization: Bearer <token>` is `Principal::Static`: **the deployment's administrator
  credential**, full access to every pallet under every office rule. The comparison is
  constant-time (`subtle`'s `ct_eq`).
* **`FORKLIFT_OPERATOR_TOKENS`** binds per-operator tokens to office identifiers, e.g.
  `{"<64-hex digest>": "mate@lonic.net"}`. A client presenting one is
  `Principal::Operator(id)`, and the office's roles and per-pallet grants apply to it (below).
  Identifiers are matched exactly against the office roster, never trimmed. Either variable alone
  is a complete configuration for a single warehouse, and both together are fine; multi-warehouse
  mode needs `FORKLIFT_TOKEN_SHA256` (below), and the function refuses to start without it.
* **A misconfiguration fails the cold start**, so the function never serves on a credential set
  it half understood: a digest that is not 64 lowercase hex characters; the digest of the empty
  string; a blank identifier; one digest bound twice, or bound both as the shared bearer and as an
  operator; `FORKLIFT_OPEN_ACCESS=1` beside any
  credential; and **any `FORKLIFT_TOKEN` at all** — a plaintext token left over from an older
  configuration is refused rather than silently ignored. Move it to `FORKLIFT_TOKEN_SHA256` as a
  digest.
* **With no credential configured, the head refuses every request with `401`** — fail closed by
  default, so a forgotten credential fails loud rather than silently serving the world from a
  public endpoint.
* **`FORKLIFT_OPEN_ACCESS=1`** is the explicit, opt-in escape hatch from that default — every
  request passes as `Principal::Open`, mirroring `forklift-server`'s open-access mode. It exists
  for LocalStack and local development; a real deployment should never set it.
* A blank bearer is refused before anything is hashed, and the `401`'s message is identical
  whether the header was missing, malformed, blank, unknown, or no credential was configured at
  all — a probing client must not be able to distinguish those cases.
* **You — the operator — are responsible for getting the digests into the Lambda's environment**
  (by your own IaC/CI pipeline at deploy time). This crate never talks to Secrets Manager itself;
  it only ever reads already-resolved environment variables.
* This check applies **only to the control-plane Lambda** — the verifier is never invoked by a
  bearer-carrying client (it is triggered by an S3 event), so it has no `AuthConfig` and needs
  none.

An API Gateway authorizer or resource policy (see "Auth at the gateway" above) is a legitimate
**additional** layer in front of this check, never a substitute for a credential — the bearer
check is what a client actually speaks, and what `forklift-server` speaks too.

### What the bearer tokens do — and do not — control

The two kinds of token carry different authority. **The shared bearer is the administrator
credential**: whoever holds it may move any pallet this warehouse serves, the office included,
and is the only caller who may re-genesis trust — subject only to the content-level checks
below. Issue it to the deployment's administrator and to nobody else. **A per-operator token
carries exactly its office identity's authority**, judged by the same office rules
(`forklift_core::util::authority_utils`) `forklift-server` applies:

| Route | An operator token is refused (`403`) when |
|---|---|
| upload targets, object and signature uploads, lift commit | the office has a roster and does not enroll the operator, or enrolls them as a `reader` |
| ref update, working pallet | the operator's role and pallet grants do not admit this pallet (`may_write_pallet`) |
| ref update, meta pallet (`@office`, `@manifest`, `@haul`, `@tags`, `@kv`) | the operator is not enrolled, or is a `reader`; the pallet grant list is not consulted for a meta pallet |
| trust (re-genesis) | always — a re-genesis's authority comes from the very chain it replaces, so only the shared bearer (or an open head) may perform one |

On a single-warehouse head, until the warehouse is trusted, or while its office has no roster
yet (the bootstrap window before the office is first lifted), no operator is judged against the
office and every authenticated caller passes these rules. In multi-warehouse mode (no `FORKLIFT_WAREHOUSE_ID`),
where every well-formed id answers, an untrusted id is one nobody has set up: an operator token
is refused (`403`) every write to it, establishing its trust included, so only the shared bearer
sets a warehouse up — as only the static token creates one on `forklift-server`. Once it is
trusted, the bootstrap window applies there too. The window is not a hole: a trusted warehouse refuses a
working or meta pallet outright until its office is lifted, and the office's own first lift is
pinned by its own compare-and-set.

What constrains every push, after authentication, is run by `Head::ref_update`. Every row below
is a distinct check, in the order it runs; only row 0 consults who transported the request:

| # | Check | Function (file:line) | Runs when | What it verifies | What it does *not* cover |
|---|-------|----------------------|-----------|-------------------|---------------------------|
| 0 | Caller authority | `authority_utils::may_move`, called at `crates/forklift-aws-lambda/src/head.rs:704` | every ref update by a `Principal::Operator` the office enrolls (see above) | the operator may move this pallet's ref — the table above | the history's content, and who signed it |
| 1 | New-head presence | `Head::ref_update`, `head.rs:722` | every ref update | the pushed head object itself has been uploaded | ancestry, signatures, or content |
| 2 | Closure presence | `audit_utils::verify_parcel_closure_with`, called at `head.rs:832` | every ref update | every blob, chunk and tree the new history reaches is present in the object store (§9.4b: chunk lists are checked non-tolerantly) | signatures, roles, grants |
| 3 | Fast-forward-only | `merge_utils::is_ancestor`, called at `head.rs:849` | every ref update carrying `old_head`, except the sanctioned re-genesis office move (`head.rs:846`) | the new head is a descendant of `old_head` | content validity |
| 4 | Office chain authenticity | `audit_utils::verify_office_chain_memoized`, called at `head.rs:880` (office update) and `head.rs:892` (any other pallet, to obtain the office state) | only once the warehouse is trusted (`anchor.is_some()`) | every office parcel is signed by a key active in the office at the point it signed, and the chain reaches genesis | whether a *working*-pallet parcel's own signer held any particular role — nothing below checks it: check 5 applies only to the office pallet's own chain, and check 6 explicitly finds no role check in any of its three arms |
| 5 | Office privilege | the same walk as row 4 (`audit_utils::verify_office_chain`, through its per-parcel `verify_parcel_privileges`; `HeadError::office_lift` maps the refusal) | wherever row 4 runs; on an office-pallet update its refusal is a `403` (row 4's is a `422`) when the lift brought the overstepping parcel, and a `422` when that parcel is already in the held office (the refusal says so); the walk names the first failing parcel in chain order, whichever row it fails; on any other pallet a held office that fails it is a `422` | each office parcel after the genesis is authorized: its key-permanence obligations honored (a key is never removed or altered, and a revocation is never undone or added without a reason — binds admins too); its *signer* held the office role (or self-service right) it needed as of that parcel's own signing; and any key it adds for another user is endorsed by an admin's key (`Status::Forbidden` in `error.rs`) | applies **only** to the office pallet's own chain — never to a working pallet's content |
| 6 | Pallet history validity | `audit_utils::verify_pallet_history`, called at `head.rs:895` | only for a non-office pallet, only once trusted | each parcel is accepted when it is either (a) validly signed by a key the office currently tracks and has not revoked, (b) unsigned or signed by an untracked key but reachable from the trust anchor's boundary (tolerated as pre-trust "legacy" history, `crates/forklift-core/src/util/audit_utils.rs:~396`), or (c) signed by a *revoked* key but reachable from that revocation's own distrust boundary (`crates/forklift-core/src/util/audit_utils.rs:~446`) | no role check and no per-pallet grant check, in any of the three arms — and the boundary arms (b)/(c) mean the real precondition is weaker, and the exposure larger, than "every parcel carries a valid signature by a currently-tracked, non-revoked key" alone would suggest |

Row 0 and rows 4–6 judge different people: row 0 the caller who transports the request, rows 4–6
whoever signed the history. The trust anchor and the office head are read once per ref update,
and those reads serve row 0, the stale-head check, the audit and the commit's conditions alike —
a grant revoked after row 0 passed moves the office head, and the commit refuses the move.

What this head does not have, beside `forklift-server`: an `authentication` hook (tokens are
configured in the environment only, so issuing or revoking one is a redeploy) and an admission
hook (`docs/SERVER.md`, "Hooks"). For soft per-pallet policy — quotas, plan limits, suspensions —
on this head, add an API Gateway Lambda authorizer in front of it ("Auth at the gateway" above),
which can inspect the pallet name in the request path and deny per route; that is a
deployer-supplied, out-of-repo mechanism.

## Operational notes

* **The staging lifecycle rule is not optional.** Repeating it here in an operational frame
  because it is easy to deploy the bucket/table/Lambdas and forget the one rule that is not
  enforced by any code path: without a lifecycle expiration on `staging/*`, an abandoned or
  perpetually-paginating lift session accumulates unswept bytes forever.

* **A push does not check the history behind a pallet's old head.** The closure check this head runs
  on every push covers what the push adds (see "Timeout guidance" above), so pushes go on
  succeeding over an older object the bucket has lost. This head has no command that looks for one,
  as `forklift heal` does in a root `forklift-server` serves. A fresh clone that succeeds is not that
  check: a Lambda container answers `batch` with its own copy of an object it has read before, for as
  long as the container lives.

* **What to alarm on:**
  * **Verifier Lambda errors or elevated duration.** A staged object that never gets promoted
    means a lift session can never commit its large blobs — the head keeps answering the
    client's commit with `503` and `Forklift-Commit: not-ready`, and the client retries until
    its commit deadline (about two minutes for each commit batch; a very large lift sends
    several) runs out, then fails saying the remote has not accepted a staged upload. Verifier
    errors are the earliest signal something is wrong upstream of that symptom; a run of `503`s
    on `/lift/{session}/commit` is the next one.
  * **Control-plane 5xx rate.** By design, only a genuine storage-layer failure maps to `500`
    (`error_response` in `entrypoint.rs`) — every protocol-legible failure (a bad hash, a stale
    ref, a missing closure) is a `4xx` the client is meant to read and act on. A `500` is always
    worth paging on.
  * Lambda throttling/concurrency limits on either function, and DynamoDB throttled requests if
    you provisioned capacity instead of on-demand.

* **LocalStack as a pre-deploy check.** `tests/aws_integration.rs` is the same protocol suite run
  against real S3 + DynamoDB APIs; it is gated on `FORKLIFT_AWS_TEST_ENDPOINT` and skips cleanly
  when unset, so it needs no AWS account to exist in CI. CI itself
  (`.github/workflows/aws-integration.yml`) pins `localstack/localstack:3` and runs:

  ```sh
  docker run --rm -d -p 4566:4566 -e SERVICES=s3,dynamodb localstack/localstack:3
  cargo build -p forklift   # the suite drives the real CLI binary; build it first
  FORKLIFT_AWS_TEST_ENDPOINT=http://localhost:4566 \
    AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_REGION=us-east-1 \
    cargo test -p forklift-aws-lambda --test aws_integration
  ```

  Run this before every deploy that touches `forklift-aws-lambda` — it exercises the same
  presigned-staging round trip, the chunked-file closure audit, and a full CLI
  lift/clone/lower cycle that "Verification checklist" below asks you to re-prove against
  the real thing.

* **Version skew.** The protocol version check (`WarehouseInfo.protocol`, exact-string equality)
  only changes when the wire format itself changes — new capabilities are additive fields
  instead, so an old client and a new head (or vice versa) keep working. `chunking: true` is the
  one this head sets today: a chunk-aware client reads it to know it may lift chunked content
  here; an old client simply ignores the field. Expect future capability fields to follow the
  same pattern rather than a protocol-version bump.

* **A residual worth knowing about, even though it is a client/CLI-side concern, not a Lambda
  one:** the whole-object write ceiling (`MAX_OBJECT_BYTES`, 64 MiB) is enforced only on the way
  *in* — a pre-existing, over-ceiling object authored before this policy existed stays fully
  readable (a "grandfathered giant"), though no client import admits one any more. This head's
  own promotion path (`verify_and_promote`) checks a staged object's form as core's streaming
  store does: a tree, parcel or recipe is held to the ceiling, but a blob above the streaming
  threshold only to the coarse, size-only `MAX_STAGED_OBJECT_BYTES` (5 GiB) backstop — so it will
  promote a grandfathered giant blob if one is ever staged. It is mentioned here only so you are
  not surprised by it; there is no operator action this document can recommend beyond awareness.

* **Upgrading a warehouse's format.** A deployment that reads a newer format refuses every
  warehouse in an older one with a `409` until it is upgraded, so a format break is an outage
  across the stack until every warehouse is upgraded. Deploy the new version first: running the
  upgrader before updating the deployment usually gets clients a `409`, and a wait first where
  this deployment's chain carries the step. Then run its `forklift-aws-upgrade` (built with the
  crate, `cargo build -p forklift-aws-lambda --release --bin forklift-aws-upgrade`) from a
  machine with the operator's credentials:

  ```sh
  forklift-aws-upgrade --table <table> --all
  forklift-aws-upgrade --table <table> <warehouse-id>...
  ```

  `FORKLIFT_DYNAMODB_TABLE` and `FORKLIFT_AWS_ENDPOINT_URL` stand in for `--table` and
  `--endpoint-url`; the region and credentials come from the usual AWS environment. For each
  warehouse it marks the format item, waits `--wait-secs` (60 by default, past the control-plane
  Lambda's 29-second timeout; raise it if you set that timeout higher) so no request that passed
  the gate before the mark is still running, runs the steps, and records the new format. A
  run that stopped part way leaves its mark, and the warehouse refused; once you are sure that run
  has stopped, run the binary again with `--takeover` and that warehouse's id to resume it
  (`--takeover` is never given with `--all`). A warehouse that fails is reported, the others are
  still upgraded, and the exit status is non-zero. Every warehouse in the format the binary reads
  is left as it is, so running it twice is harmless. Until a warehouse is upgraded, the verifier's
  events for it fail too, and its staged objects stay staged.

## Verification checklist

Run this against your **actual deployed infrastructure** (not LocalStack) once it is stood up:

1. `curl https://<your-api>/v1/warehouse` (or the multi-warehouse `/warehouses/{id}/v1/warehouse`
   form) answers `200` with `"chunking": true` in the body.
2. A small `forklift clone <url> <dir>` round trip: `forklift prepare`, add a couple of
   small files, `load`/`stack`, `config set remote.url <url>`, `lift`, then `clone <url> other-dir`
   and diff the two directories byte-for-byte.
3. A **chunked** round trip: track a file at or above 8 MiB (the chunk threshold), `lift` it, and
   `clone` it back down — confirms the presigned chunk `GET`s, the recipe descent, and
   `assemble_chunked_file`'s content-hash re-verification all work against your real bucket and
   table, not just LocalStack.
4. After a successful `lift`, list the bucket under `staging/{warehouse}/{session}/` for the session that
   just committed — it should be **empty** (the final `commit_lift` batch swept it).
5. If you can drive it easily: stage every object of a lift **except one chunk**, attempt the ref
   update, and confirm it is refused (`422`) rather than silently committing over a missing
   chunk — then upload the withheld chunk and confirm the identical update now succeeds. (See
   `tests/aws_integration.rs`'s `ref_update_refuses_a_missing_chunk_and_commits_once_complete_
   over_s3_and_dynamodb` for the exact shape this proves against LocalStack; the point of running
   it again here is proving it against your real IAM policy and bucket, where a permissions gap
   could otherwise silently change the outcome.)
6. `forklift audit --full` against a fresh clone of the warehouse comes back clean/green.

## Related documents

* `docs/format/REMOTE_PROTOCOL.md` — the wire protocol both heads implement.
* `docs/SERVER.md` — the self-hostable sibling of this head, same protocol.
* `docs/guide/cli.md` — the `lift`/`lower`/`clone`/`audit` commands referenced above.
* `docs/format/BUNDLE_FORMAT.md` — the stream format `batch` and `bundles/latest` serve.
