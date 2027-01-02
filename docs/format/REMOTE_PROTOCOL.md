# Remote protocol — version `2026-07-05`

The protocol between a forklift client (`lift` / `lower` / `clone`) and a forklift
remote. Two server heads implement it, and both are first-class ways to host a
warehouse: `forklift-server` (the self-hostable server head, in this repository) and
the AWS serverless head behind the hosted service (API Gateway + Lambda, DESIGN.html
§4). The spec is written so that a serverless implementation can hand the byte transfer
off to presigned storage URLs without the client caring.

## Transport

HTTP/1.1 or later. All control endpoints exchange JSON (`application/json`); object
bodies are raw bytes (`application/octet-stream`). Every endpoint lives under a version
prefix: `/v1/…`. Errors use conventional status codes with a JSON body
`{"error": "<human-readable message>"}`.

**Classified refusals** (the error taxonomy in `MACHINE_INTERFACE.md`) add two **optional**
fields to that body: `code` — the stable refusal code string — and `next_step` — its
machine-actionable recovery step. When a server-side operation fails with a classified refusal,
the head sets them so a client classifies it with the same code and exit code as a local refusal;
`error` is the human message. A `500` is the exception: forklift-server sets neither on one (see
*A fault of the server's own* below). Both are **additive**: an older head omits them, and a client that
does not understand them ignores them (a plain error simply has no `code`). Example:
`{"error":"…","code":"out_of_scope","next_step":"…"}`.

**Base URLs and multi-warehouse serving.** The `/v1/…` paths hang off whatever base
URL the client was configured with (`remote.url`); the base may carry a path prefix
that names the warehouse, and clients treat it as opaque. The server head serves a
single warehouse at `/v1/…` (`--root`) or a folder of warehouses at
`/warehouses/{id}/v1/…` (`--warehouses`); the hosted service uses the same
`/warehouses/{id}` shape. A request addressed to a warehouse that does not exist is
`404` — creation is explicit (below), never a side effect of a lift.

**Warehouse creation** (`PUT /warehouses/{id}`, multi-warehouse servers only) is an
administrative operation outside the `/v1` protocol surface: idempotent (`201`
created, `200` already present), refused with `403` on servers without authentication
configured (an open server must not be a junk farm), `422` for invalid ids (a single
safe path component of at most 100 characters: lowercase ASCII letters, digits, `.`, `_`, `-`;
no leading `.` or `-`, no trailing `.`, and no Windows device name as its stem, the same
portable rules a pallet-name component follows), and `409`
when something that is not a warehouse already holds the id. Of concurrent creations of one new
id, at most one answers `201`.

**Authentication** is optional and out of protocol scope beyond the carrier: when a
remote requires it, the client sends `Authorization: Bearer <token>` on every request.
A remote rejects unauthenticated requests with `401` and authenticated-but-unauthorized
ones with `403`.

The server head accepts a static token (full access) and per-operator tokens
(`--tokens`, a server-side file mapping each token's SHA-256 digest to an office identifier —
tokens are transport secrets and never enter the tracked metadata). What an operator token may
*do* derives from the operator's role in the target warehouse's office (FORK-10):
readers read, writers upload and move their granted working pallets (the grant does
not scope `@`-qualified pallets — see `docs/SERVER.md`), admins move anything;
office lifts additionally verify per parcel that the *signer* stayed within their
privileges (non-admins may only touch their own keys), a content invariant that holds
no matter which token transported the chain. On a warehouse without trust there are no
roles; the transport token is the whole gate.

**Transport compression:** servers may negotiate `Content-Encoding` (the server head
offers zstd/gzip; clients send `Accept-Encoding`). The hash always covers the
uncompressed object (invariant 3), so verification is untouched; responses that are
already zstd streams (bundles, batches) are marked `identity` and never re-wrapped.

**Unavailable for now:** a `503` from forklift-server carries `Retry-After` (delta-seconds)
and is a refusal for now, sent before the request changed anything. The warehouse may be drained
while content redacted or withheld from it is deleted (below), settling which redacted content it no
longer serves (below), under maintenance, or not yet servable, or a hook it depends on may be
unreachable, or its folder may just have been removed or replaced on the server, or the server may
be at capacity for costly requests (ref updates, pallet deletions, trust installs and batch
fetches). The request can be sent again after the wait. One case changes something first: a
`PUT /warehouses/{id}` that created the warehouse but could not start serving it yet, whose retry
answers `200` once it is served.

One `503` from forklift-server has no `Retry-After`: damage only the server's operator can repair.
It is refused, nothing changed, and waiting does not end it. `code` names the damage, `message`
names no directory of the server's, and `next_step` is the operator's, with `<warehouse>` in place
of the server's directory:

- `tombstones_damaged`: the list of deleted pallets (and so which history the warehouse keeps for
  them), or the mark that says the warehouse was served, is missing or cannot be read. `next_step`
  names `forklift-server tombstone repair`. The serverless head answers it too, as a `503` with no
  `Retry-After`, when a pallet's item in its table does not read as one head or one tombstone: its
  `message` names no pallet, and `next_step` is empty, since only an edit of the table mends it
  (`docs/DEPLOYMENT.md`).
- `withheld_damaged`: the record of withheld content is missing or cannot be read. `next_step` names
  `forklift-server withhold repair`.
- `object_unreadable`: an object the request needs is missing from the server's store, is held
  there only in a corrupt loose file, or sits in a damaged pack file there. `next_step` names the
  operator's `forklift heal`, run where the warehouse is served from. The serverless head answers
  that case as a `500` whose body names no store path.
- `bay_position_damaged`: the record of which pallet the served warehouse's working tree (or one
  of its bays) stands on cannot be read, so the default pallet a clone checks out, or which bays
  stand on a pallet being deleted, cannot be told. `next_step` names the operator's
  `forklift heal` for the served root's own position, and is empty for a bay's, which is healed in
  that bay. The serverless head keeps no position: its default pallet is configuration.
- `fetch_scope_stray`, `sealed_damaged`, `unavailable_damaged` and `origin_damaged`: a record the
  server reads before it serves a full warehouse is out of place or does not parse. They are, in
  turn, a fetch scope, which a full warehouse never holds; the record of objects held by hash alone;
  the record of content the warehouse cannot get; and an origin record. `next_step` is
  `forklift heal` where heal rebuilds the record, and empty where nothing does (another version
  wrote it, a stray scope, an origin). A partial warehouse is answered `409` whatever these records
  hold.
- `redactions_applied_damaged`: the record of the redactions the server applied does not parse.
  `next_step` is `forklift heal`, and empty where a newer version wrote the record. The serverless
  head keeps its applied redactions in its table, so it never answers this.

A warehouse in a [format](WAREHOUSE_FORMAT.md) forklift-server does not read, or one whose upgrade
stopped before it finished, is answered `409` with no `code` for each request, and the message
names no directory of the server's. Waiting does not end it; only the server's operator does. While
an upgrade of it is running, each request is answered `503` with `Retry-After`. The AWS head answers
its own [format](WAREHOUSE_FORMAT.md#the-aws-head) refusals the same way, with the live lease of an
upgrade its own chain does where forklift-server has a held lock: `503` with `Retry-After` while that
lease holds, and `409` with no `code` otherwise. The exception is a request the mark meets inside
its route, past the gate at its start, which may already have written: it gets a `503` without
`Retry-After` while that lease holds, and its message says what it wrote before then stays. A
write that finds the format record changed and changed back while it was being made is also a `503`
without `Retry-After`, whatever the lease.

A `serve --root` server whose warehouse's folder was removed or replaced while it ran answers each
request `409` with no `code` until its operator restarts it. A request that is the first to find the
folder so is answered `503` with `Retry-After`.

A warehouse whose trust file a newer version of Forklift wrote, or, before it is first served, that
file's copy, is refused when forklift-server starts serving it: `serve --root` does not start, and a
`--warehouses` server answers each request for it `409` with no `code`. Waiting does not end it;
only a server of that version serves it. A file written while the warehouse is served is caught
only when serving it starts again.

The serverless head reads none of these records, and its `503`s are described with the endpoints
that send them.

**A fault of the server's own:** a `500` from forklift-server carries a fixed `error`, and no
`code` or `next_step`, whatever failed: its cause may name the server's directories, and a
refusal's next step there is the operator's, so it is logged and not sent. A refusal meant for
the requester comes at its own status instead: a batch bundle that would have to
carry an object over the ceiling is a `422` with its code. The serverless head hides a `500`'s
message the same way, except that it passes on a classified refusal's `code` and text (all but
`object_unreadable`, which it hides at any status).

**Refused for now, on either head:** a `429`, and a `503` that carries `Retry-After`, are
refusals sent before the request changed anything, so the identical request may be sent again
once the wait has passed, a mutation as well as a read. A head that cannot say that of a `503`
(such as the serverless head's answer to a write it could not confirm) sends it without `Retry-After`,
and the endpoint's section says what such a `503` leaves unknown. The client waits these refusals
out on every request but `POST /v1/resolve` (best effort, which takes any refusal as nothing
resolved) and the lift commit (which retries on its own terms, below): each wait is the
`Retry-After` when it is delta-seconds, never sooner than the client's own backoff, plus a random
share of that backoff, so a wave of refused requests does not return at once. It stops after a
bounded time, and then fails with the remote's last answer: 30 seconds from the first of a run of
`429`s and 2 minutes from the first of a run of `503`s, where a refusal of the other kind ends a
run, and 2½ minutes in all from the first refusal of either; or sooner, when the next wait would
pass one of those bounds. Outside
the lift commit, the client does not send a request again after a `503` without `Retry-After`.

**Redirects:** `GET`/`PUT` on object endpoints may answer `307` with a `Location`
pointing at a storage URL (a presigned S3 URL in the hosted service). Clients must
follow redirects for object bodies. The server head serves bytes directly.

## The invariants (non-negotiable)

1. **Nothing unverified is ever fetchable.** A remote must verify
   `Blake3(body) == {hash}` before an uploaded object becomes visible at its hash key
   (DESIGN.html §4.2 step 4 / §6.2). A head that lets clients upload *around* it (presigned
   PUTs straight to storage) must therefore take those bytes at a **staging key**, never at
   the hash key: a client with a presigned PUT to `objects/{hash}` could otherwise park
   arbitrary bytes at a valid hash and have them served before anything verified them. The
   staged bytes become fetchable only when the head copies them to the hash key, and it
   copies them only after the check — a **verify-and-promote**, the single write path into
   the canonical namespace.
2. **Clients verify every downloaded object** the same way before storing it.
3. **Objects travel uncompressed.** The hash covers the full uncompressed object
   (§4.4), so the wire format is the verifiable form. Transport-level compression
   (gzip, zstd content-encoding) is free to happen underneath.
4. **The ref update is the only mutation, and it is a CAS.** Everything else is
   immutable content addressed by hash.
5. **A trusted warehouse stays trusted.** Once a remote holds a trust anchor, every ref
   update is audited (office chain + signatures) before the CAS commits, and the anchor
   can never be replaced silently. The one sanctioned replacement is a **re-genesis**
   (§8.7 of the design): a new anchor naming the current genesis as `prior_genesis` and
   pinning the current office head as `adopts`, accepted only from the server
   operator's static token, or on a head that asks for no token — a loud, total,
   visible reset, never a quiet edit.

## forklift-server's routes

The endpoints below describe every head. This section lists exactly what forklift-server registers,
and nothing more: a route another head serves, such as the serverless head's lift commit, is not here.

A test holds this table and forklift-server's route list to each other, in both directions and on
each route's access. It also refuses any route registered outside that list, and asks the running
router which methods each path answers.

A `protocol` path is mounted at the prefix its serving mode gives it:

<!-- mounts:start -->
| Mount | Serving mode | Prefix |
|---|---|---|
| `protocol` | single | `/v1` |
| `protocol` | multi | `/warehouses/{warehouse}/v1` |
<!-- mounts:end -->

A `root` path is mounted as written. `both` means single and multi mode. An `authenticated` route
refuses a caller from the request's headers, before its body is read. A `public` one answers anyone.
A `GET` route answers `HEAD` too.

<!-- routes:start -->
| Method | Path | Mount | Serving mode | Access |
|---|---|---|---|---|
| `GET` | `/warehouse` | `protocol` | both | authenticated |
| `POST` | `/objects/missing` | `protocol` | both | authenticated |
| `POST` | `/objects/intact` | `protocol` | both | authenticated |
| `POST` | `/objects/upload-targets` | `protocol` | both | authenticated |
| `POST` | `/objects/batch` | `protocol` | both | authenticated |
| `GET` | `/objects/{hash}` | `protocol` | both | authenticated |
| `PUT` | `/objects/{hash}` | `protocol` | both | authenticated |
| `PUT` | `/withheld/{hash}/recipe` | `protocol` | both | authenticated |
| `GET` | `/signatures/{hash}` | `protocol` | both | authenticated |
| `PUT` | `/signatures/{hash}` | `protocol` | both | authenticated |
| `PUT` | `/trust` | `protocol` | both | authenticated |
| `POST` | `/pallets/{*name}` | `protocol` | both | authenticated |
| `DELETE` | `/pallets/{*name}` | `protocol` | both | authenticated |
| `POST` | `/holds/{*name}` | `protocol` | both | authenticated |
| `POST` | `/resolve` | `protocol` | both | authenticated |
| `GET` | `/bundles/latest` | `protocol` | both | authenticated |
| `PUT` | `/warehouses/{warehouse}` | `root` | multi | authenticated |
| `GET` | `/healthz` | `root` | both | public |
<!-- routes:end -->

`{*name}` matches the rest of the path, slashes included.

## Endpoints

### `GET /v1/warehouse`

The one-round-trip handshake: protocol version, refs and trust.

```json
{
  "protocol": "2026-07-05",
  "default_pallet": "main",
  "pallets": { "main": "<parcel-hash>", "@office": "<parcel-hash>" },
  "trust": { "genesis": "<hash>", "enabled_at": 1780000000, "boundary": ["<hash>"],
             "prior_genesis": "<hash, re-genesis only>", "adopts": "<hash, re-genesis only>" },
  "tombstones": { "old-feature": "<parcel-hash>" },
  "redactions": [{ "hash": "<hash>", "state": "deletion_owed" },
                 { "hash": "<hash>", "state": "pending" }],
  "withheld": [{ "hash": "<hash>", "statement": "<the host's words>", "state": "deletion_owed", "chunks": "<digest>" }],
  "withheld_intake": "direct"
}
```

`trust` is `null` when the warehouse has no trust anchor; a server never holds `@office`
without one, so a client refuses a handshake that has `@office` and no `trust` (the anchor was
stripped). Every hash — the `pallets` values and the anchor's — is an object hash in its one
canonical spelling, 64 lowercase hex characters; a client refuses a handshake with any other
spelling, and one whose anchor has a `prior_genesis` and no `adopts`. `default_pallet` is what a
clone checks out when the user does not choose; it is the remote's current
pallet. A pallet that exists but has nothing stacked (unborn) is simply absent from
`pallets`.

`tombstones` (additive) maps each user pallet deleted on this remote to the head its ref held
when it was deleted. A head that deletes pallets keeps that head as long as the tombstone stands,
so a client that freed history because this remote held it can still fetch it, and it sends the
map, empty when nothing was deleted. A head that cannot delete pallets sends `null` or omits the
field, and a client reads that as "this remote does not support deleting pallets" before sending
a `DELETE`. A name keeps its tombstone until a creation that acknowledges it (below) or the
server's operator drops it (the serverless head has no drop); nothing expires one. A ref update
or `DELETE` whose `old_head` names a pallet that is gone because it was deleted is refused with
`409` and `code` `pallet_deleted_on_remote`, not `remote_ahead`: lowering cannot resolve it.

`redactions` (additive) lists every redaction recorded on this remote's `@redactions` pallet, one
entry per redacted object hash, with the state the remote holds it in:

- `pending`: recorded, not applied. A pallet head, a deleted pallet's tombstone or metadata
  history on the remote still names the content, and the remote keeps serving it until none
  does.
- `undecided`: recorded, and the remote has not decided whether it applies. Until it has, it
  may refuse the content, and it may apply the redaction as soon as it can decide.
- `deletion_owed`: applied. The remote refuses the content on every route (below), and its copy,
  or a chunk only that content named, is still to be deleted.
- `deleted`: applied, and the remote holds no copy of the content, nor a chunk only it named,
  whether it deleted one or never held one.

A head applies a redaction once no pallet head, no tombstone and no metadata history it holds
names the content, after each ref update or `DELETE`. Applying is permanent: an applied redaction is never
pending again. forklift-server applies before it answers the write, so a client that lifted and
then reads the handshake sees what its lift let apply. The deletion that follows is not waited
for. An apply that fails is logged and the write is answered all the same: the ref is written, and
what the apply found stays unapplied, listed `undecided` and its content unserved (below), until
a later write, or the server's retry, applies it.

forklift-server serves no content while an apply may be owed: from just before a ref update or
`DELETE` it takes may land until an apply that began after it returned has decided every
redaction, and, when it serves a warehouse anew, until its first apply has. Meanwhile its
handshake lists every redaction it has not applied as `undecided`. The content routes
(`GET` of an object, `objects/batch` and `bundle`), and `objects/intact`, which says what those
routes would serve, wait for that, up to 10 seconds, and
then answer `503`; a request refused for what it asks is refused first. An apply that fails, or
cannot tell whether a head still names a redaction, leaves it owed, and the server retries it
after 10 seconds, then twice as long each time up to 5 minutes. Routes that move no bytes out
(`objects/missing`, `upload-targets`, an object `PUT`) do not wait. So a redaction a write through
the server let apply is never served after that write, even when the server stopped before
applying it.

The serverless head decides each redaction where its content would move, from strongly
consistent reads. A `GET` or `PUT` of an object, `upload-targets` and `batch` judge each hash
they name that `@redactions` records, and apply a redaction nothing holds before they answer. So does
`intact`.
After each ref update or `DELETE` commits, and at the handshake, the head judges every
redaction, as best effort: a failure there is logged, and the write is answered
all the same. The first judge of a redaction reads every pallet's tree and every metadata
history, which may take several requests. What it found is kept, so later judges read the pallet
heads, plus the parents of a metadata pallet seen naming the content whose head has moved. A
redaction it cannot decide within the request is not served: `GET`, `PUT` and `upload-targets`
answer `503` with `Retry-After`, `batch` leaves the object out, and the handshake lists it
`undecided`. A lift commit naming an applied redaction's hash is refused with `410`, and its
staged copy is dropped, never
promoted; so does the staging verifier. Both check before they promote and again after it, so
a copy whose promotion was under way when the redaction applied is deleted once written. The
first request that finds a redaction applied deletes the copies the store keeps of a blob: its
object and its staged copy in every lift session, every version of each. It holds a lease in the
redaction's item while it does, so requests that find it applied together delete once, and one
that ends holding the lease leaves the deletion to the first request after the lease runs out. A
deletion that fails is logged and retried by a later request. The redaction stays
`deletion_owed` after that: a `batch` answer that bundled the content before it applied may still
be downloadable until its URL expires, and a request that was running when it applied may still
write a copy. The first request to judge it once every such request has ended and every such URL
has expired (at least 1920 seconds after it applied) deletes the copies again, and the
`batch` answers written before those requests ended; the redaction is then `deleted`. An applied
recipe's chunks are deleted in rounds, each of which first takes a census of every pallet head,
tombstone and proposed haul head to find the chunks nothing else names. Until a round has done so,
every chunk of the recipe answers `503` with `Retry-After`, is left out of `batch`, and is not
stored again; while the census and the deletion run, a ref update answers `503` with
`Retry-After` and moves nothing. Once the round has decided, a chunk only that recipe names is
absent as on forklift-server, and any other is served. A second round, at least 1920 seconds after
the redaction applied, deletes a copy that landed since, then the recipe; only then is the
redaction `deleted`. Between rounds, a chunk the first round deleted that is written again is
served until the second deletes it. Such a recipe whose stored bytes have since been damaged gives no
chunk list, so its chunks' deletion waits until it is mended; where the first round is still owed,
every chunk object in the warehouse answers `503` and is left out of `batch` meanwhile.

forklift-server deletes an applied redaction's content in its own process right after applying
it. It drains that one warehouse: new requests for it get `503` until the deletion ends (which may
include repacking its packs, so the wait is not bounded by the drain's), downloads
of its bundle are cut, and the requests already running get a bounded time to end. It then deletes
the content and serves the warehouse again. A deletion it cannot carry out (the requests did not
end in time, or a command run on the server's machine holds the warehouse) stays owed. The server
retries it later, waiting longer each time, at the next write, and whenever it serves the warehouse
anew, including at startup. A copy that a bay on the server's machine still holds is kept, and the
redaction stays `deletion_owed`.

A client takes a head naming an `undecided` redaction's content as it takes one naming a `pending`
one's, but keeps its own copy, which `store evict` and `scope prune` free for a `pending` one. It
reads a state it does not know as neither pending nor applied: it still uploads the content when a
lift needs it, and refuses to take a head that names it.

A head that does not apply redactions sends `null` or omits the field; a client then treats every redaction
the remote's `@redactions` pallet holds as pending.

`withheld` (additive) lists the content this remote's host withholds: a takedown, the host's act
rather than the warehouse's, by the hash a tree names for a file, with the host's `statement` (one
plain line, at most 1000 characters). Unlike a redaction it needs nothing to stop naming the
content: pallet heads keep naming the file and history is unchanged. From the moment the host
lists it, the remote refuses the content on the routes below with `451`, and the bundle never
carries it. A lift may still name it, and uploads nothing for it (below). `state` is
`deletion_owed` while the remote still holds a copy, `deleted` once it holds none; a client reads a
state it does not know as `deletion_owed`. A head that does not withhold content sends `null` or
omits the field. A host lists a hash without saying what it is, so a head that holds a listed hash
as a tree, a parcel or a chunk does not withhold it and leaves it out of this list; one that lacks
the object withholds it whatever it is, as with a redaction (below). The AWS head
learns which on the first request after the host lists it, and answers that request `503` with
`Retry-After` when it cannot find out in time, never as if nothing were withheld. A stored object
whose kind it cannot read is withheld until it can, refused like any other withheld content.
`chunks` (additive) is, for a withheld chunked file, the digest of its recipe's chunk list, as a
chunk-list redaction records it, which the head computed from a copy of the recipe it held. It is
omitted while the head has no such copy to compute it from, and always for content that is not a
recipe. A client keeps it in its `unavailable` record, and judges a chunk-list redaction over the
file by it while it lacks the recipe.
`withheld_intake` (additive, default `"none"`) names the way the head takes a withheld recipe's
bytes, so a head that withholds a recipe it never held can still record its `chunks`: `"direct"`
in the body of `PUT /v1/withheld/{hash}/recipe` (forklift-server), `"staged"` through an intake
target and `POST /v1/withheld/{hash}/recipe` (the serverless head), both below. `"none"` takes no
recipe. A client that does not know the value sends nothing, as for `"none"`.

**Withheld content is refused.** `GET` and `PUT` of `/v1/objects/{hash}` for a withheld hash
answer `451` with `code` `content_withheld`, the host's statement in the message, and
`details.hash` and `details.statement`. `batch` leaves it out, as it does
an applied redaction's content. A hash both redacted and withheld is answered `410`.

**Withheld content is still named.** Pallet heads may keep naming a withheld file, and a lift may
name it without uploading it: `missing` never lists a withheld hash, `upload-targets` answers it in
`withheld`, and a ref update tolerates its absence wherever a file names it, moved or copied
included. One case is refused: a head answers a ref update `422` with `code`
`content_withheld` when a parcel the update adds names a withheld recipe it holds no `chunks` for
at a chunked entry its parent does not carry at that path and type, and the pallet's current head
names that recipe at no chunked entry, since it could not judge that file against a chunk-list
redaction. A creation has no current head, and its walk takes in the new head's whole history,
so it is refused whenever any parcel of that history names such a recipe at a chunked entry, one
the host already holds included. The `next_step` is to lift from a warehouse that holds the recipe, whose lift sends it through
the digest intake (below) first. While the head's `@redactions` pallet holds a chunk-list redaction, forklift-server judges
a withheld chunked file it no longer holds by its recorded `chunks` digest: a match is refused as
redacted content, as the recipe itself would be. Only a file's content is tolerated so, a chunked file's recipe among it; a tree, parcel
or chunk is never withheld. A withheld recipe's chunks are not refused by hash, since other content
may share them: until its deletion is done, forklift-server serves a chunk that only withheld or
redacted recipes name as absent, as it does for an applied redaction (below).

**Applied redactions are refused.** Once a head has applied a redaction, `GET` and `PUT` of
`/v1/objects/{hash}` for its hash answer `410` with `code` `content_redacted` and the hash in
`details.hash`, and so does `upload-targets` naming it. `batch` leaves the
object out, as it does one the remote lacks, so the client's loose `GET` for it receives the `410`;
the bundle never carries it. What is refused is the redacted hash: for a chunked file, the
recipe. Its chunks are not refused by hash, since other content may share them; a client never
uploads one only that recipe names. Until its deletion is done, forklift-server serves a chunk
that only an applied redaction's recipe names as absent: `GET` answers `404`, `batch` leaves
it out, `missing` lists it and `upload-targets` answers it in `direct`, so a lift naming it
uploads it. A chunk another object names is
served as before. Until a deletion has run since, a chunk a cut-short deletion still owes keeps
the redaction `deletion_owed`, even if another object has come to name it. A redaction names a file's content, never a tree or a chunk:
an object's hash covers its type, so a chunk never shares a hash with a file's content. A remote
that holds the named object, and holds it as a tree, a parcel or a chunk, never applies the
redaction. A remote that lacks the object cannot tell what it is, so a redaction naming a tree or
a chunk by itself can apply there: a tree or a chunk the client uploads is always offered, and
were its hash such a redaction's, the remote refuses that `PUT` with `410`, so the lift fails
rather than landing history without it. No lift naming that object lands there again;
`redact record` never names a tree or a chunk, so only a cell written otherwise reaches this.
A ref update tolerates the absence of an applied redaction's content where the closure it checks
names it as a file's content, never as a tree or a chunk, so a client lifting history that names
the content does not upload it: it offers no file entry naming content the handshake reports
applied, and does not descend such a recipe. A client fetching history that names such content
(a clone or `lower`) does not ask for it either, and before writing the pallet's head applies the
redaction from its own `@redactions` cell, so its own ref write tolerates the absence the same way.

**Pallet reference form.** Keys in `pallets` (and the `{name}` of the ref-update
endpoint) are *qualified references*: a user pallet is bare (`main`), a **meta pallet** —
the office, and future tracked-metadata pallets — carries the `@` qualifier (`@office`).
The server recognizes the meta namespace by the qualifier, never by a hard-coded name, so
new meta pallets need no protocol change. Bare names never start with `@`.

Clients must refuse to talk to a remote whose `protocol` they do not know.

**Object hashes on the wire.** Every `{hash}` in an object or signature path, and every entry of
the `hashes` list of `missing`, `intact`, `upload-targets` and `batch`, is an object hash in its canonical
spelling, 64 lowercase hex characters. A head refuses any other spelling with `422` and does not
repeat it back. The object store answers for that spelling alone.

### `POST /v1/objects/missing`

Body: `{"hashes": ["<hash>", …]}` (at most 10 000 per request — batch larger sets).
Response: `{"missing": ["<hash>", …]}` — the subset the remote does not have and would take. Used
by `lift` to negotiate what to upload. A withheld hash is never listed, held or not. An object the
remote stores only as a delta whose base it has lost counts as one it does not have, here and in
`upload-targets`, and its upload is stored. No content is read for this answer, so an object whose
stored bytes are damaged is not listed; `upload-targets` and `intact` are what notice one. So this
answer is no ground for a client to delete its own copy.

Any other chunk of a redacted or withheld file is listed while the head withholds it to delete that
file's chunks. On the serverless head that includes one it has not decided yet, which `GET` answers
`503`. `upload-targets` there answers such a chunk `present` while it is
stored.

### `POST /v1/objects/intact` (additive)

Which of these objects would the remote serve whole? Asked by a client about to free its own copies.
Body: `{"hashes": ["<hash>", …]}` (at most 1 000 per request; more is a `422`). Response:

```json
{ "intact": ["<hash>", …], "unjudged": ["<hash>", …] }
```

`unjudged` is left out when empty. `intact` are objects the head read from its store for this request, whole, whose bytes gave the hash,
and which it would serve. A copy the head holds in memory or in a scratch directory vouches for
nothing. `unjudged` are objects it had no time to read: the client asks about them again. An answer
settles at least one object, so a client that asks on always finishes, and the client refuses one
that settles none. It asks again about an object in both lists, and ignores one it did not ask about.

An object in **neither list is not confirmed**, and the client keeps its copy. The head gives no
reason: it may lack the object, its stored bytes may be damaged, the read may have failed this once,
or it does not serve the object, for a redaction that is applied or undecided, for a takedown, or as a
chunk withheld with such a file. One such object never fails the request.

`forklift-server` reads for up to 10 seconds per request, and counts the request among its costly ones
(`max_heavy_requests`). The serverless head starts no new round of reads within 5 seconds of its
deadline.

There is no fallback. `missing` reads no content, so a client refuses to free anything against a
remote without this route (`404` or `405`). The handshake is read before the question and again after it: what
the second one lists as withheld, or as redacted and not pending, is kept as well.

### `POST /v1/objects/upload-targets` (additive; storage-backed heads)

The **body-less upload negotiation**. Request:

```json
{ "session": "<lift session>", "hashes": ["<hash>", …] }
```

Response — one verdict per hash, and not a single object body sent to learn it:

```json
{
  "present": ["<hash>", …],
  "targets": { "<hash>": "<presigned PUT url>", … },
  "direct":  ["<hash>", …],
  "withheld": ["<hash>", …],
  "unjudged": ["<hash>", …]
}
```

Every hash asked about is in exactly one of the lists, and the client refuses an answer that leaves
one out or names it twice. `present` are objects the remote already has (do not upload them; this
call subsumes `missing` on the upload path). `targets` are
presigned `PUT`s into the session's **staging prefix** — the bytes go straight to storage,
bypassing the control plane, and are not fetchable until the session commit promotes them.
`direct` are objects to `PUT` to `/v1/objects/{hash}` as usual, for the head to verify
inline. `withheld` (additive) are objects the head's host withholds: not uploaded, and a ref
update may name them all the same; the field is left out when empty. `unjudged` (also left out when
empty) are objects the head holds and had no time to read: the client asks about them again, in the
same session, until none is left. An answer settles at least one object, or the client refuses it.

`forklift-server` reads an object before it calls it `present`, so one whose stored bytes are damaged
is answered `direct`, and the upload replaces it. File content over 1 MiB is judged by the object's
header alone, unless it is stored as a delta. It reads for up to 10 seconds per request. When an
object it finds in its store cannot be read and it cannot tell that the object is damaged, the
request fails as the server's fault (a `5xx`), and no list is given. The
serverless head answers by the object's key in its store and sends no `unjudged`.

A direct head (`forklift-server`) answers with every hash it wants in `direct` and an empty
`targets`, so one client code path serves both heads. Without this call, a client uploading
to a storage-backed head must send each body to the control plane only to be answered `307`
— paying for the bytes twice, through a request-size limit the byte plane exists to avoid.
Servers that predate it answer `404`; the client falls back to `missing` + per-object `PUT`.

### `POST /v1/objects/batch`

Many objects in one round trip. Request: `{"hashes": […]}` (max 10 000). Response: a
**bundle-format stream** (`BUNDLE_FORMAT.md`) of the requested objects, served with
`Content-Encoding: identity` (the stream is already zstd inside). Objects the remote
lacks are simply absent — the client notices what did not land and falls back to loose
`GET`s. The endpoint is additive: servers that predate it answer `404` and clients
fall back entirely. Every imported record is hash-verified before it lands, exactly
like a bundle import.

A head builds the whole bundle before its first byte, so a large request can take a while to
start answering. A client that has had no status line within its own patience (the reference
client waits 45 s past connecting) abandons the batch and falls back to loose `GET`s, exactly as
for a `404`, and does not ask this endpoint again for the rest of the command. A failure after
the status line, or a `5xx`, is an error, not a fallback.

The bundle is the one response with no small upper bound — it is as large as the objects
asked for. A storage-backed head may therefore answer `303 See Other` with a `Location` of a
presigned `GET` for the bundle rather than streaming megabytes back through the control
plane (the same medicine as the upload path, in the other direction; a Lambda control plane
cannot return more than a few megabytes at all). This is `303`, not the `307` a `GET`/`PUT`
redirect uses: the original request here is a `POST`, but the target only ever accepts `GET`,
so the redirect must tell the client to switch methods rather than replay the `POST` — which
would fail signature verification against a presigned URL signed for `GET` only. Clients must
follow this redirect by issuing a plain `GET` (no request body, and no `Authorization` header —
the presigned URL is self-authorizing) rather than relying on generic HTTP redirect-following,
since a `307`/`308` from an older or non-conforming head must still be handled the same way.
The bytes live under an **ephemeral, content-addressed response prefix**, never the `objects/`
namespace, so nothing there is reachable as an object at a hash key and invariant 1 is not in
play — and the client hash-verifies every record on import regardless.

A head may also **cut its answer short**: stop before it has sent or ruled out every requested
object, to bound its memory or to answer inside its own time limit. An object is ruled out when
the head has settled that it will not send it: the remote lacks it, or it is redacted or withheld.
The head marks an answer cut short with the header `Forklift-Batch`, on the answer to the `POST` itself — the `200` carrying the bundle, or
the `303` to it, so a client reads the mark before following the redirect. The mark says only
that the head stopped; the objects it skipped may or may not be ones it holds. A cut
answer is still a valid bundle and is imported. Its value says why the head stopped:

- `budget` — the answer reached the head's size bound. It carries at least one object, and the
  client asks again, in a new `POST`, for the requested objects it still lacks. The bound limits
  one answer, not the remote, so the client keeps using the endpoint. An answer so marked that
  carried nothing the client lacked is not asked again: the client fetches the rest of that
  request with loose `GET`s and goes on using the endpoint for its other requests.
- `deadline` — the head ran short of time, and the answer may be empty. The client fetches the
  rest with loose `GET`s and does not ask this endpoint again for the rest of the command: a
  store too slow to finish one batch in the head's time limit would spend that whole limit again
  on every later request, and parallel loose `GET`s serve it better.

A head whose answer meets both bounds marks it `deadline`. An answer that sent or ruled
out every requested object carries no mark, even when it is short because the remote lacks some,
and the client keeps using the endpoint. A value other than these two is no mark.

Both heads stop once the bundle holds 32 MiB of object data, so one answer carries at most 32 MiB
plus one object. The byte budget never stops an answer that carries nothing, so an object larger
than the budget is still sent, alone or after smaller ones that left room under it. The self-hosted
server marks an answer `budget` only when it left out an object it would have sent; the serverless
head does not look past the stop, so its mark can turn out to have left nothing. The serverless head
also stops where it would read from its store again within 10 s of its deadline, and that stops even an empty answer
once it has spent its time looking for objects it lacks. The self-hosted server has no such deadline
and never answers `deadline`.

### Deferred endpoints

Two additive endpoints are **designed but deferred**, both pure optimizations a client tries and,
on a `404`, falls back from (to the hash-addressed walk / to recomputing locally):
a **scoped-bundle** endpoint for sparse cold-start bundle speed, and **served commit-graph
shards** so a sparse clone gets full changed-path filters without recomputing them. Neither
changes what is fetchable, only how fast.

### `GET /v1/objects/{hash}`

The raw (uncompressed) object bytes, or `404`, or `410` with `code` `content_redacted` when the
remote has applied a redaction of it, or `451` with `code` `content_withheld` when its host
withholds it. The client verifies the hash before storing. A client that falls back from the batch endpoint sends many of these at once, so a
rate-limited head may answer `429`, which the client waits out as every refusal for now
(above).

### `PUT /v1/objects/{hash}[?session={id}]`

Body: the raw object bytes. The remote verifies `Blake3(body) == hash` **before** the
object becomes fetchable; a mismatch is `422` and nothing is stored. A hash whose redaction the
remote has applied is `410` with `code` `content_redacted`, and one its host withholds `451` with
`code` `content_withheld`, whatever the body. Uploading an
already-present hash is a no-op `200` (objects are immutable, so equal hash means equal
content). Success is `201`.

A head whose byte plane is object storage answers `307` instead, with a `Location` of a
presigned PUT under the **staging prefix of the lift session** —
`staging/{warehouse}/{session}/{hash}`, never `objects/{warehouse}/{hash}`. Nothing is fetchable at the hash key until
`POST /lift/{session}/commit` (small control-plane objects) or the staging verifier (large
blobs) has verified and promoted it. Such a head therefore needs the session: `?session=`
is **additive and head-specific** (the `forklift-server` head ignores it and verifies the
body inline), but a staging head answers `422` without one, because bytes staged under no
session could never be promoted.

A session id is one or more ASCII letters, digits and `-` (the client sends a hyphenated UUID),
wherever it appears: this query, the `upload-targets` body and the commit path. A head that reads
the session (the serverless head, whatever its store) refuses any other id with `422`, since a
`/` would place that session's staging keys under another session's prefix.

### `PUT /v1/withheld/{hash}/recipe` (additive; heads whose `withheld_intake` is `"direct"`)

The direct digest intake. Body: the raw bytes of the recipe `hash`, which the head withholds. The head
verifies `Blake3(body) == hash` and that the body parses as a recipe, and answers `422` with
nothing changed when either fails. It then records the digest of the recipe's chunk list as that
entry's `chunks`, unless the entry has one already, and answers `204`. A hash it does not withhold
is answered `204` with nothing changed. Nothing of the body is stored or served, and the hash stays
refused on every other route. It takes the same authority as an object upload.

### `POST /v1/withheld/{hash}/recipe/target` · `POST /v1/withheld/{hash}/recipe` (additive; heads whose `withheld_intake` is `"staged"`)

The staged digest intake, for a head whose request bodies cannot carry an object. `POST
.../recipe/target` (empty body) answers `200` with `{"url": "<presigned PUT>"}` where the client
sends the recipe's raw bytes, or `{"url": null}` when the head owes `hash` no digest: it withholds
no such recipe, or records its `chunks` already. The client then sends `POST .../recipe` (empty
body), and the head reads the copy at that target and deletes it, whatever it holds, before
answering. It verifies the copy as the direct intake verifies its body, and answers `422` with
nothing recorded when no copy was sent, the copy is larger than an object may be, or it is not the
recipe; otherwise it records `chunks` and answers `204`, or `204` with nothing changed when no
digest is owed. The copy is never promoted, stored or served, and a copy whose request never comes
is expired by the store. Both take the same authority as an object upload.

Before a lift's ref update, a client sends every withheld recipe it holds whose handshake entry
has no `chunks`, and every recipe first answered withheld by the upload negotiation, whether or not
the lifted history names it, by the way the handshake's `withheld_intake` names, and nothing to a
head whose value is `"none"` or one it does not know. It never sends a blob. A recipe that could
not be sent does not stop the lift.

### `GET /v1/signatures/{hash}` · `PUT /v1/signatures/{hash}`

The signature sidecar of a parcel (the binary format of
`PARCEL_SIGNATURE_FORMAT.md`), addressed by the parcel hash. `PUT` validates the sidecar
structure (`422` when malformed) — whether the signature *verifies* is decided at ref
update time, when the office state is known. `GET` answers `404` for unsigned parcels.
A sidecar for an already-signed parcel is immutable — a conflicting re-upload is `409`.

### `PUT /v1/trust`

Body: the trust anchor `{"genesis": …, "enabled_at": …, "boundary": […]}` (plus
`prior_genesis` and `adopts` on a re-genesis anchor). Establishing trust on a remote is
the same one-way door it is locally: accepted only when the remote has no anchor yet
(`201`), idempotent when the anchor is identical (`200`), and `409` otherwise. The
install is a compare-and-set on the anchor the server read: two concurrent first contacts
can never both plant their anchor — exactly one wins, the other gets the `409` (or the
`200`, when its anchor is the identical one that won). The
anchor comes first and the office pallet ref (with its objects) follows in the same sync:
no head lifts `@office` while it holds no anchor (`422`), and the anchor without the chain
verifies nothing. A remote that holds `@office` but no anchor has lost its anchor, and
`PUT /v1/trust` there is refused — a client cannot plant an anchor over a chain it never
verified; the operator must restore the lost one. `forklift-server` answers it, and every other
request that reads the trust state, `503` `trust_damaged`; the AWS head answers `PUT /v1/trust`
`409`. A first anchor that carries `adopts` is
`422` unless the remote holds that history completely and every parcel of it, followed by
first parent to its root, has the tree and parents Forklift writes for an office parcel. It is also
`422` when that history names content an applied redaction names here or the host withholds, even
while the remote still stores it: the remote never serves it, so no clone could complete.
Its signatures are not checked: adopted history is frozen and may predate the keys. Clients
apply the same check before taking any remote's anchor.

**Re-genesis (trust reset).** An existing anchor is replaced only when the incoming one
names it as `prior_genesis` **and** `adopts` exactly the remote's current office head
(nothing of the old chain may be silently dropped) **and** the request authenticates
with the static token, or the server asks for no token (`--open`) — per-operator
tokens derive their authority from the chain being replaced, so they cannot sanction
its replacement (`403`). The replacement is logged
loudly. An anchor with a `prior_genesis` and no `adopts` is malformed: `PUT /v1/trust` answers
`422`, even while `@office` is unborn, and a client refuses a remote whose handshake
declares one. A re-genesis that adopts any other head than `@office`'s is `422`, an unborn
`@office` included. That mismatch is answered **last**: every refusal that does not depend on
where `@office` stands (the `403`, a pallet head outside the anchor's boundary, a damaged trust
store) comes before it. Both heads refuse a pallet head outside the boundary, `409`, a first anchor's
as well as a re-genesis's; the serverless head lists the heads after holding ref updates off, and
its anchor write commits only while that hold is still its own, so no ref update moves a head
between that listing and an anchor that lands. A pallet deletion is not held off. So a client replaces an anchor only when the new one's boundary
reaches every pallet head the handshake shows, `@office` aside, and refuses the reset itself
otherwise. `forklift-server` compares each head with the boundary **as listed**, because it may not
hold the parcels between a head of its own and a listed one. So in every anchor it sends, a first one
included, a client also lists each of those heads that it finds in the history the boundary vouches
for. That vouches for nothing more. The client's own anchor may stay shorter: two anchors with one
`genesis` may list different heads, and the identical-anchor rules below compare what was sent. Where
`@office` is behind the adopted head, or unborn because a first lift stopped after the anchor, a
client may lift it to that head, judged against the anchor the remote holds, and send the re-genesis
again.

A re-genesis whose `adopts` is `@office`'s head is `422` unless the remote holds that history
completely and it is office history, as for a first anchor. Content of that history the remote
stores but never serves, redacted or withheld, does not refuse the reset: no clone can fetch the
office it already holds either way, and a takedown is never lifted. A client answers the `422` by offering the
whole adopted history, uploading what the remote lacks, and sending the re-genesis again.

A warehouse may reset its trust again before it lifted the last reset, so the remote still holds an
anchor from before both. The client then sends its current anchor as a direct re-genesis of the one
the remote holds: `prior_genesis` names that anchor, and `adopts` names the office head the first
reset after it adopted, which also takes the place of the client's own `adopts` in the boundary. To
the remote, and to every clone that holds its anchor, this is an ordinary re-genesis, judged by the
rules above. Nothing on the wire says that resets were passed over. Two anchors with one `genesis` may
therefore differ in `prior_genesis` and `adopts` too, and whether an office ref update is the
sanctioned non-fast-forward is judged by the anchor the remote holds.

The subsequent office ref update is the one sanctioned non-fast-forward: allowed
exactly when the head being moved away from is the anchor's `adopts` pin. Clients that
pinned the old anchor refuse to sync until their holder consciously re-accepts
(`office accept-regenesis --confirm <genesis>`, which accepts only the genesis the remote
declares at that moment).

Both conditions the replacement is granted under are re-checked **at the write**, not just
when the request is read, so a re-genesis is refused if either moves underneath it. A second
re-genesis that lands first takes the incumbent the request validated against, and a loser
naming a **different** anchor gets `409` — of two concurrent re-geneses to different anchors,
exactly one wins. Two concurrent requests carrying the **same** anchor both succeed, one `201`
and one `200`: the second is refused nothing, because the state it asked for is the state that
now holds. That is the same idempotence a first contact has, where two clients planting the
identical anchor also get `201` and `200` rather than a conflict. An office ref update that
lands between the `adopts` check and the write gets `422`, the same status as an `adopts`
mismatch present from the start: the remedy is identical, and the client cannot usefully tell
the two apart. forklift-server answers `409`, with no `code`, a re-genesis over a copy of the
trust file that a newer version of Forklift wrote: only a server of that version replaces it.
A remote may also answer `503` when the write loses to unrelated concurrent traffic rather than
to either value actually moving. The AWS serverless head has already re-issued the write itself,
within a small bounded budget, before it answers `503` (or stopped early, when a re-issue failed
after an attempt of unknown fate), so the answer means the write could not
be confirmed within that budget — and since an attempt may have timed out or still been in
progress, the anchor may already be the new one. A `503` therefore establishes nothing about the
anchor either way: read the trust anchor before repeating the request (repeating it unread is
harmless, since an identical anchor is answered `200`, but it reports nothing new). Clients do
not retry it automatically. The AWS serverless head also answers `503` with `Retry-After`, having
stored no anchor: while another install holds the warehouse's ref updates off, when that hold
changed under its own install, when too little of its invocation was left to read the history
`adopts` names or to install the anchor, or, for a first anchor with `adopts`, while it cannot yet
tell what a withheld hash names.
While an install holds them off, a ref update there is answered `503` with `Retry-After`
too.

A client that establishes trust locally (`office enroll`) while a remote is configured
includes the remote's pallet heads in the anchor's boundary (and refuses to enroll when
the remote is unreachable, or already has an anchor of its own): unsigned history that
only the remote has must stay inside the boundary, or the anchor's arrival would make
that pallet permanently un-liftable.

### `POST /v1/pallets/{name}`

The CAS ref update — the commit point of a `lift`. `{name}` is a qualified reference:
a user pallet bare (`main`), a meta pallet with the `@` qualifier (`@office`), so the office
lifts to `POST /v1/pallets/%40office` (the reference `@office`, encoded as below). The meta
pallet names are a fixed list — `office`, `manifest`, `haul`, `tags`, `kv` — and any other
`@name` is refused with `422` before any other check.

```json
{ "old_head": "<hash-or-null>", "new_head": "<hash>", "tombstone": "<hash, optional>" }
```

`{name}` is the rest of the path, here and on every route that takes a pallet, and nothing
follows it. A client sends the reference's `/` as literal separators and percent-encodes each
component on its own, so `feature/x` travels as `feature/x` and `@office` as `%40office`, never
`%2F` for a `/`. A server percent-decodes each segment of the path it receives and joins them
with `/`, keeping an empty segment as an empty component, so a received `a//b` or `a/b/` names no
valid reference and is refused, as are `.` and `..` components. A segment that does not decode to
UTF-8 is refused with a `4xx`.

What a server receives is not always what the client sent. An API gateway, reverse proxy or runtime
may decode `%2F` before the request is routed (a reference carried as one encoded segment would
arrive split), collapse `//` to `/` (API Gateway's HTTP API does), or resolve `.` and `..`
segments, `%2e` spellings included (`lambda_http`, the Lambda head's HTTP adapter, does), so
`x/../main` would arrive as `main`. A client therefore never relies on the server's refusal: it
checks every reference before building the path and sends only valid ones.

`old_head: null` means "the pallet must not exist yet". Checks, in order:

1. **CAS**: the current head equals `old_head`, else `409` with `code` `remote_ahead` and
   `next_step` `forklift lower` (the client lowers/rebases and retries).
2. **Presence**: `new_head` is an object hash in its canonical spelling (64 lowercase hex
   characters), and the `new_head` parcel and the full closure of every parcel between
   `new_head` and `old_head` (parents, trees, blobs) are present, else `422` — a ref must
   never point at missing history. When the remote cannot read `old_head`'s parcel or root
   tree, or its own record of redacted or withheld content to judge an absence, the
   refusal is a `503` or a `500`, never that `422`. The serverless head makes one
   exception, an `old_head` that a re-genesis adopted: the new office shares no history
   with it, so what the lift lacks is still a `422`. An object whose hash is an applied
   redaction is the one absence allowed. Each present object must also be the kind the
   entry naming it needs: a blob at a file entry, a recipe at a chunked one, and a chunk
   in a recipe's list. An entry naming an object of another kind is `422` with `code`
   `object_kind_mismatch`, naming the object, the path, the kind needed and the kind
   found, and an empty `next_step`: the history is malformed, and no upload changes it.
   Where an object could not be read, the `422` names it by its hash, or a chunked file by its
   path, and says no more: the read's own error may name the server's files, so it is logged
   and not sent. The `422` for an anchor whose `adopts` the remote does not hold completely is
   worded the same way.
   The check is made before what is withheld or redacted is consulted, so a withheld
   object the head still holds is judged as any other. The serverless head reads an
   object's kind from its S3 object metadata (`forklift-kind`), which both of its writers
   record from the bytes they verified, so the check costs it no read beyond the `HEAD`
   presence already made.
3. **Ancestry**: `old_head` is an ancestor of `new_head` (fast-forward only; there is
   no force push in protocol v1), else `409`.
   A creation (`old_head: null`) of a user pallet that has a tombstone must acknowledge it,
   naming the tombstone's head in `tombstone`, and `new_head` must be that head or descend from
   it, else `409` with `code` `pallet_deleted_on_remote`: the name stays reserved for the history
   it held. The creation clears the tombstone when it lands.
4. **Trust** (only when the remote holds an anchor):
   * for the office pallet: the whole office chain from the genesis to `new_head`
     verifies forward. Each parcel is signed by a key active in the *previous* state,
     with every key it adds carrying valid proofs, else `422`. Each parcel also stays within
     its signer's privileges as of the previous state (only an admin changes user records
     or other users' keys, only an admin's key endorses a key for another user, and nobody
     removes, alters or un-revokes a key), else `403`. The refusal names the first failing
     parcel in chain order. When that overstepping parcel is already in the held office, the
     lift did not bring it: the refusal is `422` and says so;
   * for `@kv`: the office must be lifted (with no anchor or no office, `@kv` is refused
     with `422`), and every parcel from `old_head` to `new_head` passes the meta content
     check — one parent, signed by an office key, every cell it adds or changes stamped with
     that key, the pallet's format and layout kept;
   * for any other pallet: the full history from `new_head` is audited — every parcel
     signed by a tracked key, unsigned parcels tolerated only when reachable from the
     anchor boundary. Failure is `422`.
5. **Redactions**: `new_head` names no content the remote's `@redactions` pallet records, else
   `422` with `code` `content_redacted`, naming the pallet, the refused head, and the path and
   hash of the redacted content. A user pallet's whole tree at `new_head` is judged, including
   what it shares with `old_head`, since a redaction recorded after `old_head` binds it too. A
   chunked file names a redacted recipe when its own hash is that recipe's or its chunk list is
   the same. A meta pallet is judged by what each parcel `old_head` does not reach adds over its
   parents, so history that already carried the content goes on carrying it. A write to
   `@redactions` itself is judged against the redactions at `old_head`.

`forklift-server` audits incrementally: everything reachable from `old_head` was
verified when `old_head` was committed, so neither the signature walk nor the closure
check descends into it. A lift audits O(new parcels) — for a **merge** too, whose second
parent may fork below `old_head`: the boundary is computed from the commit-graph's
generation numbers rather than by stopping at a single hash, which is the exact frontier
of a linear lift but not of a merge (whose frontier is the merge-base set). A creation
(`old_head` absent) audits the full history.

On the AWS serverless head, the CAS in step 1 also conditions on the office head, the
`@redactions` head and the trust anchor the checks above consumed, atomically with the pallet's
own head — so a concurrent office lift or re-genesis is caught at commit time even after the audit
already passed, and is reported `409` there too. A redaction recorded between step 5 and the
commit does not answer the push: the head runs step 5 again against it, so the push is refused
with `content_redacted` if the new redaction names its content and commits otherwise. It answers
`409` when `@redactions` has moved under it three times in a row, or sooner when the invocation
has no time left for another check. That same head can additionally answer
**`503`**: its commit is a single backend transaction, and the backend's own concurrency
control can cancel it for a reason that establishes nothing about whether any input
actually changed (contention from another push touching a shared item, principally the
office pallet, rather than a value having moved). The head re-issues that transaction
itself before answering — the transaction alone, never the audit, under one idempotency token
per request, at most four attempts in all and only while its invocation window can afford
another — so a `503` reaches the client only when the transaction could not be completed within
that budget, or a re-issue failed after an attempt whose fate is unknown. Unlike every other
status in this section, `503` makes no claim about server or
request state, including whether the update itself landed: an attempt that timed out or was
still in progress when the budget ran out may commit, and a retry of the identical request
would then be answered `409`, the pallet having moved to the client's own new head. So a client
fetches before retrying a `503` of the commit: a pallet already at the pushed head means the push
succeeded, and a pallet still at `old_head` means the identical request can be sent again —
though an attempt still in progress can land just after that fetch, so a resend answered `409`
calls for one more fetch: a pallet at the pushed head then is a push that succeeded, not a
conflict, whatever the `409`'s message advises. The
message says which kind of `503` it is for a person reading it; nothing in the status or headers
distinguishes the kinds the commit ends in, and a client must not parse the message to decide.

The same head answers `503` with `Retry-After: 1` when its invocation has too little time left to
read the history these checks need. No commit of that request has landed: nothing was changed, and
the client sends the identical request again without fetching first. A repeat usually has less to
read, but it is not certain to succeed: a history with very many unsigned parcels can run out of time
on each.

The consequence, stated plainly: a remote that has *lost* an object behind `old_head` no
longer fails at ref-update time. It never failed on a lost tree or blob behind it either —
that ancestry is trusted, by the same induction. So a ref update that lands proves what it
added, never that the remote still holds all the history behind it. On `forklift-server`, the
operator's `forklift heal`, run in the served root, reads the whole store and reports objects the
history reaches that are lost. A client about to free its own copy of an object asks
`POST /v1/objects/intact` about that object first, and keeps whatever that answer does not confirm
or the handshake lists as withheld or redacted.

### `DELETE /v1/pallets/{name}` (additive; heads that list `tombstones`)

Deletes a user pallet: its ref goes, and a tombstone holding the head it was at takes its place
(see the handshake). The query carries `old_head`, the head the client read
(`DELETE /v1/pallets/{name}?old_head=<hash>`), and there is no body: a `DELETE`'s body has no
defined meaning in HTTP, and a proxy may drop it. Checks, in order:

1. a meta pallet (`@name`) is refused with `422`;
2. the operator must be allowed to move the pallet (the same rule as a ref update), else `403`;
3. **CAS**: the current head equals `old_head`, else `409` with `code` `remote_ahead` — except
   that a pallet already deleted at `old_head` (its tombstone holds it) answers `200`, so a retry
   whose first try landed reads as done;
4. the remote's `default_pallet`, which a clone checks out, is refused with `409`, and so is
   a pallet a checkout of the server's own warehouse stands on (the serverless head has none), one
   an open haul names, and any pallet while a haul cannot be read.

A request that passes them removes the ref and writes the tombstone atomically with respect to
every other ref write, conditioned on the office and anchor the authorization read; when either
moved meanwhile, the head decides again. It answers `200` with no body. The open-haul check is
made when the request is read, so a haul opened just before the removal is not refused; it keeps
its proposed head, and the tombstone keeps the target's. Both `forklift-server` and the
serverless head serve this endpoint with these checks and answers, and the serverless head one
more: a `503` when its storage stayed busy through every attempt it could afford, or an attempt
may have landed and could not be confirmed. Either claims nothing about the pallet's state now,
and nothing in the status or headers tells them apart, so a client treats both as possibly
landed: it reads the pallet's state before deleting again rather than deleting whatever head it
finds then. A tombstone at `old_head` shows that a delete at `old_head` landed, this one or
another; the pallet live at `old_head` that none has, or that a restore undid one — and after the
second kind of `503` an attempt of unknown fate may still land; anything else that the pallet
moved since. The message names the
pallet and `old_head` for a person, and says whether the head read the pallet back live there
before answering; that read is already past, and changes none of the above. The identical
request may be sent again; it is answered from the state at that time — `200` from a tombstone
still at `old_head` once it passes checks 1 and 2.

### `POST /v1/holds/{name}` (additive)

Body: `{"candidates": ["<parcel hash>", …]}` (at most 16 per request).
Response: `{"holds": {"<parcel hash>": "held" | "not_held" | "unknown", …}}` — one answer per
distinct candidate: whether the pallet still holds that parcel as its head or one of the head's
ancestors.

- `held` — the walk from the pallet's head reached the parcel.
- `not_held` — the walk read the pallet's whole history without reaching it, or the warehouse has
  no such pallet. For a deleted pallet the walk starts at its tombstone's head.
- `unknown` — the walk stopped before it could tell: it read its step bound of parcels, ran past
  its time bound, or could not read a parcel. Both bounds are fixed on every head.

A client may let a remote's `held` stand in for keeping that history itself; it must read
`unknown`, any answer it does not recognise, and a head without this endpoint (`404`) as
"not confirmed", which keeps everything. A candidate that is not an object hash, more than 16 of
them, or a name no pallet can carry is a `422`. Reading history is what fetching already allows,
so no permission beyond authentication is asked.

### `POST /lift/{session}/commit` (additive; serverless head)

The **session-commit** step, for a head where object bytes bypass the control plane —
the client `PUT`s them straight to storage via presigned URLs (the `307` redirect on the
object endpoints), so the head never sees them to verify inline. Before the ref update,
the client asks the head to confirm the session's uploads are ready:

```json
{ "control_plane": ["<parcel/tree/signature hash>", …], "blobs": ["<blob hash>", …] }
```

The head **verifies and promotes the small control-plane objects synchronously** — for each
it reads the staged bytes, checks `Blake3(bytes) == hash`, and only then copies them to the
canonical hash key. A corrupt object staged straight to storage is *discarded* here and the
lift is refused (`422`); it never becomes fetchable, because it was never at the hash key to
begin with. Large blobs are **checked for presence at the canonical key only** — which is
itself the proof they were verified, since the staging verifier (an out-of-band worker
running the same verify-and-promote) is the only thing that could have put them there. A
blob absent there is looked up in the session's staging area: still staged means the
verifier has not caught up yet; in neither place means its upload was discarded (the
verifier rejected it) or never arrived. The head probes the canonical key once more before
calling a blob gone, so a blob promoted between the two probes is never refused.

The answers:

| Status | Meaning | Client |
|---|---|---|
| `200` | The session is ready to commit. On the final batch the staging prefix is swept. | Proceed to the ref update. |
| `503` with `Forklift-Commit: not-ready` and `Retry-After` | Some blob is still staged, not yet verified. | Retry the identical request. |
| `422` with code `staged_upload_discarded` | An object is in neither place, or a control-plane object was corrupt and has been discarded. Retrying can never succeed. | Stop; running the lift again uploads it afresh. |
| `429` | Rate limited. | Retry after `Retry-After` (delta-seconds). |
| `503` without `Retry-After`, coded as the head's damage: `tombstones_damaged`, `withheld_damaged`, `object_unreadable`, `fetch_scope_stray`, `sealed_damaged`, `unavailable_damaged`, `origin_damaged`, `redactions_applied_damaged`, `bay_position_damaged`, `trust_damaged` or `signature_damaged` | The head cannot read what the commit needs; only its operator's repair mends it. | Stop, and name the remote's operator. |
| other `5xx` | Says nothing about the session. | Retry, after its `Retry-After` when a `503` carries one. |

Apart from the head's damage, a refusal is always a `4xx`. A client classifies the answer from
the **status line and headers**: the not-ready signal is the header, never the body, so a `503`
whose body is cut off is still a not-ready answer. A terminal `4xx` body is read for its framed
code, and so is a `503` without the header or `Retry-After`, only to stop on damage: such a `503`
whose body is uncoded, carries another code, or does not arrive whole is retried. Promotion is
idempotent, so every retry is safe, and the reference client bounds its retrying with one deadline per
commit batch rather than a fixed attempt count. It also retries a `408` (an intermediary gave
up before the remote answered), any connect that failed before sending anything (refused,
unreachable, a name that did not resolve) other than a TLS handshake it rejected, and a
connection reset or cut off after sending; it does not retry a rejected TLS handshake or an
answer it cannot parse, which would only repeat. The commit never moves a ref; whatever its
outcome, the remote pallet is untouched until the ref update that follows.

**Mismatched versions, both directions.** An older client retried only a `422` carrying its
not-ready marker in the body, so it fails at once on the `503` rather than waiting for the
verifier, and reads a discarded upload's `422` as an ordinary refusal. An older head answers
a still-staged blob with that marked `422`, which a newer client treats as terminal: the lift
again fails at once. Either way the remedy is running the lift again once the verifier has
caught up. Neither direction can move a ref or lose data; the head
and the client should still be deployed together.

The endpoint is **additive and head-specific**: the `forklift-server` head verifies every
`PUT` inline (a returned `PUT` means the object is present and verified), so it does not
need it, and a client talking to a head that predates it — or one that serves bytes
directly — simply skips it. The invariant it preserves is the same on both heads: nothing
unverified is ever fetchable at its hash key.

### `POST /v1/resolve`

Resolve pseudonymous operator identifiers to display names. The chain stores zero PII
(DESIGN.html §8.12), so names live only in the provider's directory; resolution is
**server-mediated on purpose** — the server authenticates the caller and applies the
resolution policy before answering, which a client talking to the directory directly
could not. This endpoint feeds display only (`history`, `office list`); it is never a
verification input.

```json
{ "identifiers": ["<operator id>", "…"] }
```

Response — the names the caller is permitted to see; anything withheld or unknown is
simply absent. Every key is an identifier the request named, spelled as it named it: a
server drops any other key its directory gives, and a client ignores any other key it
receives:

```json
{ "names": { "<operator id>": "<display name>", "…": "…" } }
```

The server answers from its `resolution` hook (`docs/format/HOOK_PROTOCOL.md`),
forwarding the authenticated caller so the directory can tier its answer. A server
with no resolution hook returns an empty map. A request names at most 10 000 distinct
identifiers (a repeated one counts once); a server refuses more with `422` — batch
larger sets. The endpoint is **additive**: servers
that predate it answer `404`, and clients treat any failure — `404`, unreachable,
malformed — as "show pseudonyms", so no version bump is required.

### `GET /v1/bundles/latest`

The most recent bundle (see `BUNDLE_FORMAT.md`), or `404` when none was built. A bundle
is an optimization, never a source of truth: clients verify every record's hash and
fall back to loose-object `GET`s for anything the bundle lacks.

A head serves only a bundle in the version its build writes. forklift-server answers `404`
while the file it holds is in another version (built before an upgrade), and logs a warning
naming the rebuild, so a client does not download a file it would only refuse. A client that is
served another version anyway skips it and fetches objects, as it does on a `404`.

A cut-off download can be resumed. Every answer states its length in `Content-Length`. A `200`
from forklift-server carries `Accept-Ranges: bytes` and a strong `ETag` naming the file served (it
sends no tag only on a platform that reports no modification time). A request with
`Range: bytes=N-`, either with no `If-Range` or with `If-Range: E` naming the current tag, gets
`206 Partial Content` when `N` is less than the bundle's length `L`. That response has
`Content-Range: bytes N-(L-1)/L`, the same `ETag`, a `Content-Length` of `L - N`, and exactly the
bytes from `N` on. An offset at or past the end gets `416` with `Content-Range: bytes */L`.
Everything else gets `200` with the whole current bundle under its own tag (RFC 9110 `If-Range`
semantics): an `If-Range` naming a stale or weak tag or a date, another range form, or a repeated
`Range` or `If-Range` line. A tag names one built file, never a path: a rebuild publishes a new
file and gets a new tag, and a download that started before the rebuild finishes the file it began
under that file's tag. The one exception is a redaction applied while the download runs: the
server withdraws the bundle, which may hold the content, and cuts the download short of its
`Content-Length`. Its resume finds no bundle, or the replacement under another tag. Two builds may rarely share a tag. That is safe, because a resumed bundle is
checked against its own digest before any of it is stored (see `BUNDLE_FORMAT.md`), so a collision
costs one more full download, never a misread.

A head need not support ranges. One that ignores `Range`, or sends no `ETag` or no
`Content-Length`, stays correct: the client then downloads the bundle in full each time and keeps
nothing it could not resume. A client resumes only under `If-Range`, and accepts a `206` only when
its `Content-Range` starts at the offset it asked for, its `ETag` is the tag it sent and its
complete length is the one it recorded. It treats any other `206`, or a `416`, like a `200`: it
drops what it kept and downloads in full.

## The flows

**lift (push)** — for the office pallet first (when trust is established), then the
working pallet:
1. `GET /v1/warehouse`; refuse when the remote head is unknown locally (lower first), and
   refuse a remote that holds `@office` but no `trust` (its anchor was stripped).
2. Collect the closure of the parcels between the local head and the remote head;
   `POST /v1/objects/missing` in batches — or, against a storage-backed head,
   `POST /v1/objects/upload-targets`, which answers the same question *and* hands back the
   presigned `PUT`s in the same round trip. Content the handshake reports redacted and applied
   is left out. When some is still refused as `content_redacted`, in this step or in either of the
   next two, the remote applied a redaction since, perhaps one this lift's `@redactions` brought:
   read the handshake again, and repeat this step without what it now reports applied. When that
   names nothing more of what was refused, the refusal ends the lift.
3. `PUT` the missing objects in parallel — to the control plane, or straight to the
   presigned staging URLs; `PUT` the signature sidecars of the new parcels;
   `PUT /v1/trust` when the remote has no anchor and the client does.
4. Against a staging head only: `POST /lift/{session}/commit`, which verifies and promotes
   the staged control-plane objects before anything becomes fetchable.
5. `POST /v1/pallets/{name}` with `{old_head: remote head, new_head: local head}`.

**lower (pull)** — the mirror: `GET /v1/warehouse`, breadth-first fetch of the unknown
closure from the remote head (parallel `GET`s, skipping objects already present
locally), fetch parcel signatures, then a local fast-forward. The walk **stops at any
parcel already reachable from a local ref head**, whose closure was proven complete when
that ref moved — so a lower that brings one parcel walks one parcel, and no longer
re-probes the remote for the signature of every unsigned parcel in history. An interrupted
earlier sync leaves its ref unmoved, so its half-fetched objects sit above that bound and
are still re-walked and healed. A diverged local pallet is an error (consolidate locally,
then lift) — protocol v1 has no remote-tracking refs.

**clone** — prepare an empty warehouse, adopt the remote's trust anchor,
lower the office pallet and the default (or chosen) pallet, materialize the working
directory. When `GET /v1/bundles/latest` succeeds, the bundle is imported first and the
breadth-first walk only fetches what it lacked. A clone that fails partway keeps the bundle
bytes it synced, with their tag and total, and its next attempt resumes them as described under
`GET /v1/bundles/latest`.
