# Running forklift-server

The self-hostable server head. It speaks `docs/format/REMOTE_PROTOCOL.md` and runs the
same storage and audit code the CLI runs locally — a remote can never be pushed into a
state a local `audit` would reject.

## Install

```sh
# macOS / Linux / Git Bash — installs the `forklift-server` binary to ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/lonic-software/forklift/main/install.sh | sh -s -- server
```

On Windows, `$env:FORKLIFT_COMPONENT="server"; irm https://raw.githubusercontent.com/lonic-software/forklift/main/install.ps1 | iex`. From source: `cargo install --path crates/forklift-server`.

## Docker

A `Dockerfile` in the repo root builds a small (`debian:bookworm-slim`, non-root) image that
serves every prepared warehouse under `/data`:

```sh
docker build -t forklift-server .
docker run -d -p 9418:9418 -v forklift-data:/data forklift-server \
    serve --warehouses /data --addr 0.0.0.0:9418 --token-sha256 <SHA-256 of the admin secret>
```

The image's baked-in default command is `serve --warehouses /data --addr 0.0.0.0:9418` — with
no token, that command **refuses to start** (see "Authentication" below), so you always
override it: as above to set a token, with `--open` for a throwaway/local container, or to
serve a single warehouse (`serve --root /data/wh --token-sha256 <digest>`). Create warehouses against
the running container with the admin token:

```sh
curl -X PUT -H "Authorization: Bearer <admin-secret>" http://localhost:9418/warehouses/<id>
```

Notes: mount `/data` as a **named volume** (or a host dir owned by uid `10001`) so the
unprivileged server can write it. Terminate TLS at a proxy in front of the container (below).
To **upgrade**, pull/build a new image and restart the container — the same "redeploy, don't
self-mutate" rule as a bare install.

## Quick start

```sh
forklift-server prepare --root /srv/forklift/wh
forklift-server serve --root /srv/forklift/wh --addr 127.0.0.1:9418 --token-sha256 <SHA-256 of the secret>
```

Clients configure `forklift config set remote.url http://…` (plus `remote.token`), or just
`forklift clone <url> <dir> --token <secret>`.

A served root must hold the full tree. A partial warehouse (one cloned with `--only` or
`--cache`) is refused: `serve --root` will not start on it, and a `--warehouses` server answers
`409` for it. So is any root whose sealed-object record (`.forklift/sealed`) holds an object, since
it holds that object by hash alone, without its content, whatever its marker says, and any root
that records an origin (`.forklift/origin`), which only a partial warehouse has, and any root
lacking content its unavailable record (`.forklift/unavailable`) lists, which a fetch left out
because its remote's host withholds it, until those files' bytes are loaded again, and any root
whose withheld record a repair left with a file, folder or part of history unaccounted (below), until each is
accounted for. A record that
does not parse is refused as damage, and so is a fetch scope (`.forklift/config/fetch-scope`) in a
root that is not partial: a `--warehouses` server answers `503` with no `Retry-After` and the
record's code (`fetch_scope_stray`, `sealed_damaged`, `unavailable_damaged` or `origin_damaged`),
naming `forklift heal` where heal rebuilds the record. Clients trust a server to
hold every object its pallet heads reach, and `remote move` relies on that (`scope prune` and `store
evict` also ask it about each object before they free their copy), so such a root could lead a
client to free content it can never fetch back. To serve a cloned copy, clone it without `--only` or `--cache`. A clone that has not finished is
not served either (`503` from a `--warehouses` server) until it is resumed or deleted.

A root is a warehouse only once `prepare` has marked it: its `.forklift` folder holds the
warehouse marker, written last. `serve --root`, `bundle` and `gc` refuse any other root before
touching it, and a `--warehouses` server answers `409` for a folder whose `.forklift` holds no
marker. The marker is kept twice, as `warehouse` and `warehouse-copy`, and either one whole is
enough: the other is rewritten from it when the warehouse is next opened. An empty `.forklift` is
prepared with `forklift-server prepare --root …`. One with content but neither file is not a
warehouse Forklift can open: move it aside and prepare the root. A marker an older Forklift wrote, before the marker recorded what the warehouse
holds or its format, is refused too: prepare a new root. The new warehouse starts empty and holds
only what clients lift into it again; nothing is carried over from the folder moved aside.

A build reads exactly one [warehouse format](format/WAREHOUSE_FORMAT.md). `serve --root`, `bundle`,
`gc` and `prepare` refuse a warehouse in any other, and a `--warehouses` server answers `409` for
that warehouse, and for one whose upgrade stopped before it finished, and goes on serving the
others. No wait ends either, so the answer carries no `Retry-After`, and the cause and its way out go
to the server's log. While an upgrade is running, the answer is a `503` with `Retry-After`, which the
client treats as any such `503` ([remote protocol](format/REMOTE_PROTOCOL.md)). A served warehouse holds `format.lock` shared for as
long as it is served. A trust file that a newer version of Forklift wrote is refused too
when the server starts serving the warehouse, and so is its copy (`.forklift/trust-copy`) beside a
trust file in a warehouse never served before: `serve --root` refuses to start and says which file,
and a `--warehouses` server answers `409` for the warehouse and logs the file. No wait ends it, and
upgrading the warehouse does not help: only a server of that version serves it. A warehouse served
before is still served beside such a copy, but a re-genesis of its trust anchor is answered `409`
until the server is upgraded.

`forklift-server upgrade --root <root>` upgrades a warehouse to the format this build reads, with
the same steps as `forklift upgrade`, and resumes one that was interrupted. It needs the warehouse to
itself: stop every server serving it and let any `bundle` or `gc` finish first, or it refuses. On a
`--warehouses` server, stop the server, run `forklift-server upgrade --root` on each warehouse
root, and start it again. The server checks a warehouse's format only when a request asks for it,
so its log may not name every warehouse that needs a step; the upgrade checks each root it is run on.
It leaves a warehouse already in this build's format as it is, and refuses one it cannot upgrade,
saying why.

## Serving many warehouses

```sh
forklift-server serve --warehouses /srv/forklift --token-sha256 <SHA-256 of the admin secret>
```

Every prepared subdirectory is served at `/warehouses/<id>/v1/…`; the id simply travels
inside `remote.url`. Warehouses are created explicitly — never as a side effect of a
lift:

```sh
curl -X PUT -H "Authorization: Bearer <admin-secret>" http://…/warehouses/<id>
```

Creation requires the static token; an open server refuses it (`403`). It answers `201` when it
created the warehouse and `200` when the warehouse already existed. Of several PUTs racing for the
same new id, at most one gets the `201`, and one `warehouse_created` is emitted. A warehouse appears fully
prepared or not at all: it is prepared in a hidden `.creating-…` folder and renamed into place. An
empty folder at `<id>` is taken over. Anything else at `<id>` that is not a warehouse is refused
with `409`. Leftover `.creating-…` folders from a crash are removed at the next startup.

To remove a warehouse, or to restore one from a copy, stop the server first: a request that is
running does not notice its folder move, and a copy written over the folder in place is not noticed
at all. When a live server finds the folder deleted or replaced by another, at a request or within
seconds by itself, it logs an `ERROR` line that names the folder. Requests are then refused with a
`503` until those still running on the old folder end, and after that the server serves the folder
there now, or answers `404` when there is none. A `PUT` that makes the warehouse again meanwhile
creates it and answers `503`, and the next one after those requests end answers `200`. Under
`--root`, requests are refused until the server is restarted: the one that finds the folder with a
`503`, every other with a `409`.

One server serves a base folder at a time. A second server on the same folder is refused at
startup; the lock is a kernel lock on `<base>/.forklift-server.lock`, so a crashed server leaves
nothing stale behind.

A live warehouse holds three files open: its serve lock, its store-access hold and its format
lease. The server keeps half its open-file limit for those files, so at most a sixth of the limit
in warehouses (and never more than 1024) is live. When it needs to serve one more, it first lets go
of the least recently used warehouse that no request is using. It never refuses a request
because of that cap: when every live warehouse is busy, it serves the new one over the cap. A
warehouse that was let go is served again on its next request. Below the cap nothing is let go.
While a warehouse is being opened, requests for the live ones are served. At most 16 warehouses are
opened at once, and each by one request at a time. A request whose opening has not started within 5
seconds is refused with a `503` and `Retry-After`.
While a warehouse is not live, `gc` and a full repack can run on it. A lift whose
objects were deleted between its requests is refused at the ref update (`422`) and can be
retried; nothing is ever left pointing at a deleted object. The auto-rebuild lift count
(`rebuild_after_lifts`) starts again from zero when a warehouse is let go.

The server does not queue requests against each other: a ref update's verification, however
long, runs beside every other request to the warehouse. A warehouse's storage can also be written
by a local bay or process. So what a ref update's verification judged it against is checked
again, under the warehouse's ref lock, just before the write. If the pallet moved meanwhile, the
update is refused with `409` and writes nothing; a client lowers and retries. If the office head
or the trust anchor moved, the server decides the update again against what stands now, up to
three times in all, and only then refuses it with `409`; a grant revoked meanwhile is refused
with `403`, as a later request would be. `PUT /v1/trust` is
checked the same way: the anchor and the office it governs are installed under one hold of the
ref lock, and only while the office head is still the one the request was judged against and
every pallet head here is one the anchor's boundary holds. Otherwise it is refused with `409`
and writes nothing. The refusal over a pallet names it and its head. `forklift lift` lists in the
anchor every pallet head the server showed it that it finds in the history its own boundary vouches
for. So when the pallet moved in between, running the lift again can succeed. While the lift does not
find the head there, the refusal comes back.

## Authentication

**Some authentication is required to start the server at all.** Configure at least one of a
static `--token-sha256`/`token_sha256`, a `--tokens`/`tokens` operator-token file, or an
`authentication` hook
(below) — or the server refuses to start, naming the missing piece. This is not "auth defaults
to a static token"; there is no default at all, on purpose.

To run with **no authentication** — local development, a LocalStack/CI throwaway, an internal
network you fully trust — pass `--open` (or `open = true` in the config file) explicitly:

```sh
forklift-server serve --root /srv/forklift/wh --addr 127.0.0.1:9418 --open
```

Every request is then served as a fully-privileged principal. There is no partial or inferred
form of this: omitting every auth setting *without* `--open` is a startup error, not an open
server — a forgotten token must fail loud, never silently serve the world.

## Configuration

Flags, or a TOML file (`--config server.toml`; flags override the file):

```toml
root = "/srv/forklift/wh"        # or: warehouses = "/srv/forklift"
addr = "127.0.0.1:9418"
token_sha256 = "<64 hex>"        # the static token's SHA-256: full access, gates creation
tokens = "/etc/forklift/tokens.toml"  # per-operator tokens (below)
max_body_mb = 4096               # refuse larger request bodies (default: 64 MiB, the largest
                                  # legitimate object after chunking — never unlimited)
rebuild_after_lifts = 20         # rebuild the bundle in the background (default: never)
max_heavy_requests = 8           # costly requests run at once (default: the host's available
                                  # parallelism; zero is refused) — see "TLS and hardening"
light_requests_per_minute = 6000 # cheap requests per caller per minute (default: no limit;
                                  # at least 4) — see "TLS and hardening"
heavy_requests_per_minute = 120  # costly requests per caller per minute (default: no limit;
                                  # at least 4)
open = false                     # explicit opt-out of authentication (default: false — see
                                  # "Authentication" above; a config with none of token, tokens,
                                  # or an authentication hook, and this unset, refuses to start)
```

Every key here is validated strictly: a key set to a value of the wrong type (e.g. an
unquoted `token_sha256 = 12345`) is a startup error naming the file and the key, never silently
treated as unset — and an unrecognized key name (a typo) is refused the same way.

## Tokens are configured as digests

The server never holds a bearer token itself, only its SHA-256 digest: 64 lowercase hex
characters, such as `printf '%s' "$TOKEN" | shasum -a 256` prints. It hashes the token a request
presents and compares digests, so a reader of the config file, the tokens file or the command
line learns no credential. Tokens are high-entropy secrets, so an unsalted digest gives nothing
away. Generate them as `openssl rand -base64 32`, not as hex: a hex token is spelled like a
digest, so one put where its digest belongs would be taken as the digest without complaint. A value that is not a digest is refused at startup without
being echoed, and so is the digest of the empty string. A config file still setting `token`, or a
tokens file with an `[operators]` table of plaintext tokens, is refused by name, never read as no
token.

A refusal of the tokens file, of `FORKLIFT_OPERATOR_TOKENS`, or of the config file's syntax, keys
or value types and ranges names the file (or the variable) and, where it can, the key from the
server's own vocabulary or the line of the fault. It never quotes a key, table name, value or
parser message found there, since any of them may be a token or a hook secret put in the wrong
place: an unrecognized key is named by its table and line only. A config value that names a place
is refused by its key where it is first used: a `root` or `warehouses` folder that cannot be
resolved, an `addr` that cannot be bound, a `tokens` file that cannot be read or is malformed, and
a hook URL that is not an http or https URL with a host, which is refused when the file is read.
The same value given as a flag is quoted, since it was typed on the command line. Once a folder
resolves, a later refusal of it, such as one that is not a warehouse, quotes the resolved path. A hook request that fails, or whose answer
cannot be read, is logged with the hook URL's scheme, host and port only, never its userinfo, path
or query.

## Per-operator tokens (FORK-10)

The token file maps transport secrets, by their digests, to office identifiers. Tokens never
enter the tracked metadata:

```toml
[operators_sha256]
"<SHA-256 of the token>" = "mate@lonic.net"
```

A digest bound twice, a blank identifier, and an operator token that is also the static token
are refused at startup.

A token authorizes transport, not authorship. It decides whose role the server applies to a
request; it never decides who a parcel is attributed to, which is the parcel's signer in the office.
The two are independent: a client holding one operator's token can lift parcels signed by a
different enrolled identity, and each is attributed to its signer. Issue one token per person so
the server applies each person's role, and rely on signatures for who did what
(`docs/guide/team.md` walks a team through both).

What an operator may do derives from their **role** in the target warehouse's office
(admin / writer / reader, plus per-pallet grants) — see
`docs/format/TRACKED_METADATA.md`. Roles are managed with `forklift office admit
--role …` and `forklift office role …`.

**Per-pallet grants apply only to a request that resolves to an office operator identity** —
one authenticated via this token file or an `authentication` hook, never to the shared static
token (`--token-sha256`) or an `--open` server. Every row below is a distinct check `post_ref_update`
(`crates/forklift-server/src/server.rs`) runs against a ref-update request, in the order it
runs:

| # | Check | Function | Runs when | What it verifies | What it does *not* cover |
|---|-------|----------------------|-----------|-------------------|---------------------------|
| 1 | Authentication | `check_auth` | every request | resolves the request to a `Principal`: `Operator(id)` (a per-operator token or `authentication` hook), `Static` (the shared static token, `--token-sha256`), or `Open` (no auth configured, `--open`) | nothing about what that principal may do |
| 2 | Admission hook | `check_admission`, called for a ref update from `post_ref_update`; the same hook also gates uploads, ref deletes and warehouse creation from their handlers, and every read and fetch from the authentication layer (`docs/format/HOOK_PROTOCOL.md`) | every principal, every authenticated request but `PUT /v1/trust` (a ref update among them), only when `[hooks] admission_url` is configured (below) | a deployer-supplied soft-policy decision (quotas, plan limits, suspensions), given the pallet name — regardless of how the caller authenticated | not an office role/grant check; a no-op when unconfigured |
| 3 | Transport authorization | `authority_utils::may_move` (`crates/forklift-core/src/util/authority_utils.rs`), called from `post_ref_update`; `user.may_write_pallet` is its working-pallet arm | **only** for `Principal::Operator` that `authority_utils::office_user_of` resolves to a user — trust established (the anchor is set) and the office roster non-empty; an authenticated operator pushing to an untrusted warehouse, or during the bootstrap window before the office is lifted, clears this check with no test run at all (`office_user_of`'s two `None` arms) | for a **working** pallet: the operator's `role`/`pallets` grant permits moving *this* pallet ref (`may_write_pallet`); for a **meta** pallet — one of the fixed set `@office`, `@manifest`, `@haul`, `@tags`, `@kv`; an `@name` outside it is refused (422) before this check, by `meta_tree::check_meta_pallet_name` — `may_write_pallet` is never consulted — only `role != Reader` is required, so a `writer` granted only some other pallet may still transport any meta pallet's ref | never runs for `Principal::Static` (the shared token) or an unauthenticated `--open` caller — they clear this check by never being subject to it; and for a meta pallet, never checks the `pallets` grant list at all, regardless of principal |
| 4 | Office chain authenticity | `verify_office_chain_memoized`, in `post_ref_update` (for an office update, the new chain; for any other pallet, to obtain the office state) | only once the warehouse is trusted | every office parcel is signed by a key active in the office at the point it signed, chain reaches genesis | a non-office parcel's own signer's role — nothing below checks it: check 6 explicitly finds no role check in any of its three arms |
| 5 | Office privilege | the same walk as row 4 (`verify_office_chain`, through its per-parcel `verify_parcel_privileges` in `crates/forklift-core/src/util/audit_utils.rs`, the implementation both heads, `audit` and every client run) | wherever row 4 runs; on an office-pallet update its refusal is a `403` (row 4's is a `422`) when the lift brought the overstepping parcel, and a `422` when that parcel is already in the held office (the refusal says so); the walk names the first failing parcel in chain order, whichever row it fails; on any other pallet a held office that fails it is a `422` | each office parcel after the genesis is authorized: its key-permanence obligations honored (a key is never removed or altered, and a revocation is never undone or added without a reason — binds admins too); its *signer* held the office role (or self-service right) it needed as of that parcel's own signing; and any key it adds for another user is endorsed by an admin's key | applies **only** to the office pallet's own chain — never to a working pallet's content or transport |
| 6 | Pallet history validity | `verify_pallet_history`, in `post_ref_update` | only for a working pallet, only once trusted | the same three-arm acceptance `docs/DEPLOYMENT.md`'s guarantee table documents for the AWS head's identical check (valid signature by a tracked, non-revoked key; or unsigned/untracked-key inside the trust boundary; or revoked-key inside that revocation's distrust boundary) | no role check and no per-pallet grant check, in any of the three arms |
| 6′ | Meta content check | `meta_tree::verify_meta_update`, in place of row 6 | only for `@kv`, `@manifest`, `@tags` and `@haul`, always — an untrusted warehouse, or one whose office is not lifted, refuses it (422) | the office chain verifies; every new parcel has one parent and descends from the current head, is signed by a key in the office (inside a revocation's distrust boundary if that key is revoked), and stamps every cell it adds or changes with that same key; its tree keeps the pallet's format and layout; and the pallet's own rules hold — a `@manifest` cell is added only at its signer's own path or id and changed or removed only by the same operator, a `@tags` cell is added only by a parcel whose signer is an admin in the head's verified office and is never changed or removed, and a `@haul` haul is opened only in its signer's name, its state's head is moved only by its opener, its `review/` and `comment/` cells change only under their signer's own path, and a merged state is never changed | `@kv` has no role check: any operator in the office may set or unset any cell |

The consequence: a caller authenticated with the static token is *not* resolved to
`Principal::Operator`, so row 3 never runs for it — absent an admission hook (row 2), it gets
uniform, full access to every pallet this server serves, subject only to rows 4–6. It is not,
however, equivalent to an unauthenticated `--open` server — it is strictly **more** privileged:
in multi-warehouse mode only the static token may create a warehouse at all (`put_warehouse`
refuses any principal but `Principal::Static`, so `--open` cannot create one — see "Serving many
warehouses" above). If you want per-pallet *transport* enforcement on a **working** pallet,
every caller that should be limited needs an operator token or hook identity — issuing the
static token to more than the server administrator defeats it, unless row 2's admission hook is
configured to compensate. That enforcement does not extend to meta pallets: row 3 never checks
the `pallets` grant list for `@office`, `@manifest`, `@haul`, `@tags`, or `@kv`, so an operator token
does not by itself restrict who may move those refs — only row 2's admission hook (refusing by
pallet name) reaches them.

Row 2 is the one mechanism that already restricts a static-token (or `--open`) caller per
pallet: configure `[hooks] admission_url` (below) to refuse by pallet name and it applies
regardless of how the caller authenticated. It is a soft-policy seam, not an office role/grant
check, but it is real per-pallet transport enforcement available today, not merely a gap.

The AWS serverless head runs the same rules: its per-operator tokens (configured as digests,
`docs/DEPLOYMENT.md`, "What the bearer tokens do — and do not — control") resolve to
`Principal::Operator` and meet the same `authority_utils` checks as row 3 here, and its shared
bearer is `Principal::Static` with the same full access. It has no `authentication` or admission
hook; a deployer-supplied API Gateway authorizer (`docs/DEPLOYMENT.md`, "Auth at the gateway") is
the place for soft per-pallet policy there.

## Hooks (provider integration)

`docs/format/HOOK_PROTOCOL.md` — the typed seam a hosting provider (or any
integration) plugs into. Config-file-only, each hook independent:

```toml
[hooks]
authentication_url = "https://provider.example/hooks/auth"   # credential → identifier
authentication_secret = "…"                                  # signs every hook request
admission_url = "https://provider.example/hooks/admission"   # quota/suspension gate
admission_secret = "…"
events_url = "https://provider.example/hooks/events"         # lift/trust/revocation webhooks
events_secret = "…"
resolution_url = "https://provider.example/hooks/resolve"    # operator id → display name
resolution_secret = "…"
authentication_cache_secs = 60                               # optional, 0-86400 (24h max)
admission_cache_secs = 60                                    # optional, 0-86400; caches read/fetch allows, 0 = off
```

Every hook is invoked by the **server**, never the client — the server holds the URLs
and secrets, and each request carries a Blake3 keyed MAC (the endpoint must verify it —
see the spec). `authentication` and `admission` fail **closed**: an unreachable hook
refuses requests with `503`, it never becomes an open door. Events are **best effort**: each
is attempted five times over two and a half minutes or more, then dropped, and one not yet
delivered when the server stops is lost (Operations, below, names the log line to alarm on, and
what to read after it). `resolution` powers
`POST /v1/resolve` (`history` / `office list` name display) — server-mediated so the
resolution policy is enforced, and best-effort so a failure just shows pseudonyms.
Verification (signatures, office chain, privileges) is never hookable — a hook can
refuse a request, it cannot make an invalid one verify.

`authentication_cache_secs` is a revocation-latency budget, not a general cache knob: it
bounds how long a credential the provider has already revoked can keep authenticating
before the server checks with the hook again. The server refuses to start with a value
over 24 hours (86400 seconds) — a revoked credential must not be able to outlive its
revocation by more than about a day.

## Operations

- **Health:** `GET /healthz` answers `200 ok`, unauthenticated — point the load
  balancer or systemd watchdog at it.
- **Logs:** structured request logs on stderr (`tracing`); `RUST_LOG` controls the
  filter (default `info`). They are coloured only when stderr is a terminal, so a log file
  or a journal holds plain text. A request that fails on a fault of the server's own answers
  500 with a fixed message and no code; the cause, which may name the server's files, is logged
  only. The same holds for a warehouse refused because another process holds its lock: the client
  gets a 503, and the log names the lock. Under `--warehouses`, a warehouse served for the first
  time while a command in it holds its ref lock (a ref write, a trust install) also gets a 503,
  telling the client a command is writing to it, and a warning in the log; under `--root`, the
  server waits for the command before it serves. A lock file the server cannot open or lock for any
  other reason (wrong permissions, a folder in its place, a volume without file locks, the server
  out of file handles) is a fault of its own: under `--warehouses`, a 500, with the file and the error in the log, and the
  next request tries again; under `--root`, the server does not start.
- **Dropped events:** with an events hook configured, alarm on the `ERROR` line
  `an event was dropped after 5 delivery attempts`. Its `event` field gives the kind, but not
  the warehouse or the pallet. So after one, have the consumer read `GET /v1/warehouse` of every
  warehouse again and compare its `pallets`, `tombstones` and `trust` with what it last saw. No
  request lists the warehouses: look for a dropped `warehouse_created` in the `--warehouses`
  folder, or in whatever creates them. Each failed attempt logs a `WARN` line,
  `the events hook refused the event` or `the events hook is unreachable`. An event lost because
  the server stopped before delivering it logs no `ERROR` line, so do the same after a restart.
- **Bundles:** `forklift-server bundle --root …` builds the snapshot served at
  `/v1/bundles/latest` (fast cloning); `rebuild_after_lifts` automates it. The
  bundle is written atomically and streamed, so rebuilds never interrupt serving. A build
  does use every core while it runs, and memory grows with the warehouse: a git.git-sized
  history peaks at 1.2–1.7 GB, plus up to one object per core in flight (a warehouse of
  near-ceiling files can hold that many at once).
  Successive versions of a file are **delta-compressed** (`docs/format/BUNDLE_FORMAT.md`,
  §9.1 #1), so the bundle moves each change rather than every whole file; the reconstructed
  objects are hash-verified on import, and older clients fall back to loose objects.
  After an upgrade that changes the bundle format, the server answers `404` for the old
  file (clients fetch loose objects meanwhile) and logs a warning until the next build
  replaces it, so run `forklift-server bundle` once after upgrading.
  Unlike `gc`, `bundle` is **safe to run against a live server** — it never deletes an object
  and writes atomically, so you can refresh a served root's bundle without downtime.
- **GC:** `forklift-server gc --root … [--grace-hours 24]` deletes objects no live
  root reaches: no pallet head, tombstone, trust pin, or parked, consolidating or staged work. The
  grace period protects the objects of in-flight lifts. It keeps an unreached object a pack's delta
  is stored against, counting it in its report, until a full repack (below) has re-encoded or dropped
  that delta. It deletes nothing while a pack cannot be read: `store compact --all` salvages a damaged pack; otherwise restore it, or move it aside only
  if it holds nothing this root needs, and do not bring it back after a sweep has run. It is **refused
  while a server is serving that root** — it would sweep the server's in-flight objects and
  make a concurrent lift fail its ref update — so stop the server, gc, then restart (run it
  in a maintenance window, not against a live server). The server's lock on the root is a
  kernel lock, released when its process ends however it ends, so a server that was killed
  holds nothing: `gc` and a restart both go ahead with no file to remove. (Windows releases a
  dead process's file locks shortly after it ends rather than always at once, so a command run the
  instant after a kill can still be refused; running it again succeeds. While the server runs,
  Windows also refuses other processes a read of `.forklift/serve.lock`, so a copy tool that reads
  that file's bytes fails on it: stop the server first, or leave the file out, since it holds
  nothing.) It is also refused
  while a `forklift` command that writes objects runs against the root, which could reuse an
  unreachable object the sweep is about to delete; that lock is a kernel lock too.
  It refuses, deleting nothing, when an object it must read to find what is still live is
  missing but a damaged, orphaned or unreadable pack might hold it: it names the object
  rather than treating it as absent and sweeping what that object references.
  A server keeps that lock's file open for every live warehouse, so it raises its own soft
  limit on open files at startup, as far toward the hard limit as the kernel allows. In
  multi-warehouse mode that limit also sets how many warehouses stay live (a sixth of it, since
  each holds three files open and half the limit is kept for requests; at most 1024; see "Serving many warehouses"). A warehouse no request is using may then be let go, and
  `gc` runs on it while it is not live. Raise the hard limit (`ulimit -Hn`, systemd
  `LimitNOFILE`) if many warehouses are busy at once.
- **Deleted pallets:** a root the server has served carries a durable mark, written before the
  first request, and from then on every pallet deleted in it, by `DELETE /v1/pallets/{name}` or by
  `forklift pallet delete` in one of its checkouts, leaves a tombstone: the head the pallet
  was at, which `gc` keeps. Clients that freed that history because the server held it can still
  fetch it, so nothing expires a tombstone. The name stays reserved for that history: a client
  re-creating it must descend from it and acknowledge the deletion, and `forklift pallet
  restore NAME` in a checkout of the root brings the pallet back at its tombstone.
  `forklift-server tombstone list --root …` shows them; `forklift-server tombstone drop --root …
  NAME` frees the name for unrelated history and lets the next `gc` collect what only the
  tombstone held. Dropping is refused while the root is served, like `gc`.
  If the list (`.forklift/tombstones`) or the mark is lost or damaged, nothing that frees history
  runs, and the root's handshakes answer 503 with `tombstones_damaged` until
  `forklift-server tombstone repair --root …` has run with the root not served. It keeps every
  entry that still reads and names a lost deletion where a bay's undo journal settles it. All other
  history that nothing else holds is kept as a *kept head*, shown by `tombstone list` as
  `(kept, no name)`. `tombstone drop --root … --head HASH` releases one.
- **Withholding:** `forklift-server withhold add --root … HASH --statement "…"` withholds a
  file's content on the host's own authority, as for a legal takedown, and `forklift-server
  withhold list --root …` shows what is withheld. It takes effect at once, while the root is
  served: a read or upload of the content's bytes by its hash is answered with `451`
  (`content_withheld`) and the statement, a batch fetch leaves it out, the latest bundle is taken down and every bundle built
  after leaves the content out. Pallets keep naming the file, and a lift may name it without
  the server ever holding it: nothing asks for its bytes, and the ref write tolerates their
  absence, as when the file is moved or copied. For a chunked file whose chunk list the server
  never learnt, because no lift has sent it the file's recipe, the ref write is stricter: a lift
  whose new history gives such a file a chunked entry, while the pallet's head names it as a
  chunked file nowhere (a new pallet's whole history counts), is refused (`content_withheld`) and
  told to lift from a warehouse that holds the file. The handshake lists the hash
  and the statement (one plain line, at most 1000 characters). The list is kept in
  `<root>/.forklift/withheld`. The running server notices a new entry within a few seconds: it
  cuts a bundle download already under way, deletes the stored copy, and rebuilds the bundle when
  rebuilds are configured (`--rebuild-after-lifts`). The deletion drains the warehouse briefly, as
  a redaction's does. A copy that metadata history, the history the trust anchor adopted, or a
  checkout's parked, consolidating, cherry-picked or staged work still names, is kept (the
  handshake says `deletion_owed`); a pallet head or a checkout's base naming the file keeps
  nothing, and the handshake says `deleted` once no copy is left. A takedown added while the root is not served is carried out
  when it is next served. A chunked file is withheld by its hash as well: until its copy is
  deleted, a chunk only that file names is served as absent (`404`, left out of a batch, listed
  missing), and a chunk another file shares is served as before; the deletion takes the file's
  own chunks with it. The server records the digest of a withheld chunked file's chunk list from
  its copy, or, when it never held one, from the recipe a lift's client sends it (it keeps nothing
  of that), so a chunk-list redaction can still judge the file. A root's first serve writes an
  empty record, so a record lost or damaged later is refused: every request that reads it, the
  handshake and a read of the content alike, answers 503 with `withheld_damaged`, and nothing
  withheld is served, until `forklift-server withhold repair --root …` has run with the root not
  served. It keeps a copy of the damaged record beside it, keeps every entry that still reads (a
  line cut short or not valid UTF-8 does not), keeps a hash whose entry lost its statement withheld
  under a placeholder (restate it with `withhold add`), and lists the absent files the history names
  that no record holds, to withhold again. It records each such file as unaccounted, and each absent
  folder or part of history it could not walk beneath as undescended, and the root is not served
  while one is (`serve --root` will not start; a `--warehouses` server answers `409`):
  a takedown whose entry was lost may be among them. A file stops counting once its bytes are back
  (run the repair again then, or it counts again if they go), once it is withheld again with `withhold add`, or once nothing a sweep keeps names it and the
  repair is run again; a folder or part of history only once the repair, run again, walks beneath
  it or finds nothing reaches it. `withhold list` names each. A record that matches its digest but
  whose header names a newer version is left for that Forklift. A lost entry whose copy is still
  stored cannot be found: withhold it again before serving. Not yet: if a hash withheld before it arrived turns out to be a chunked
  file's, its chunks are still taken and served; and there is no command to lift a takedown.
- **Redactions:** after every pallet update or deletion, the server applies each redaction
  recorded on `@redactions` that no pallet head, tombstone or metadata history it holds still
  names. One a tombstone holds applies at the first pallet update after `forklift-server
  tombstone drop` frees it. From
  then on it refuses that content on every route with `410` (`content_redacted`), takes the
  latest bundle down (every bundle built after leaves the content out, and with
  `rebuild_after_lifts` set the next one is built as soon as the server's rebuild slot is free),
  and accepts lifts whose history names it
  without the content. The applied redactions are kept in `<root>/.forklift/redactions-applied`.
  While that record does not parse, requests that read it are refused with a `503`, no `Retry-After`
  and the code `redactions_applied_damaged`. Run `forklift heal` in the root, or, where a newer
  version wrote the record, serve it with that version. When an apply that is owed (below) stopped
  on this record, content requests get this answer at once until the apply is next tried, which can
  be up to 5 minutes after the repair.
  No content is served while an apply may be owed: from just before a pallet update or deletion
  through the server until an apply after it has decided every redaction, and from startup until
  the first one has, so a redaction a server stopped before applying is never served once it is
  back. Unless the apply stopped on damage, content requests
  wait up to 10 seconds for it and then get `503` with `Retry-After`; a failed apply is retried
  10 seconds later, then twice as long each time up to 5 minutes.
  Right after applying, the server deletes its copy of the content in its own process. It drains
  that one warehouse: requests for it get `503` with `Retry-After` until the deletion ends (a repack of its
  packs included), its
  bundle downloads are cut, and the requests already running get 30 seconds to end. Then it
  deletes the content, packed or loose, and serves the warehouse again, all without letting go of
  the warehouse's serve lock or format lease. While the warehouse's store-access lock file cannot
  be opened or locked to take its shared hold back after the deletion, its requests get `500`
  instead, with the file and the error in the log; the server tries again about once a second and
  serves the warehouse once it can take the hold back (while another process holds the store
  exclusively, requests get `503` again). A deletion it cannot carry out, because requests
  ran past the 30 seconds or a `forklift` command in one of the root's bays holds the object store,
  stays owed. The server takes the object store's lock before it drains, so while a command holds
  it, or its lock file (`store.lock`) cannot be opened or locked, the attempt ends without
  refusing any request. A command that maintains the store in one of the root's bays (`store
  compact`, `heal`'s index rebuild) is refused that lock while the server drains and deletes.
  The server logs it and retries, 30 seconds later and then twice as long each time up
  to an hour, at the next pallet update, and whenever it serves the warehouse anew, including at
  startup. A copy that a bay in the root still holds is kept until the bay lets it go and
  `forklift redact apply` runs there, or the server's next deletion. A clone or `lower` that takes
  history naming the content never asks for it, and applies the redaction before writing the head.
- **Repack:** `forklift store compact --all` against a served root is refused for the same reason
  as `gc` — it drops unreachable packed objects with no grace period at all — so it also
  belongs in the maintenance window. Plain `forklift store compact` (incremental) never drops an
  object and is safe beside a live server.
- **Damaged packs:** a request that needs an object from a damaged pack file in the root's store
  (a lost, cut-short or corrupt index, a missing data file, a damaged index entry) answers 503 with
  `object_unreadable` and no `Retry-After`, and clients stop rather than retry. The log names the
  file; the response does not. Run `forklift heal` in the root: it rebuilds a lost or damaged index
  from its pack's data file. When the data file itself is lost or damaged, `heal` refuses with
  `objects_lost`, naming what cannot be read; restore the root from a backup. An object missing
  from the store altogether, or held only in a corrupt loose file, answers the same way.
- **Checking for lost content:** a lift checks what it adds and trusts the history behind the
  pallet's old head, so lifts go on succeeding after the root's disk has lost an older object, and
  the first to notice may be a clone. Run `forklift heal` in the root from time to time; it may run
  beside the server. It reads every stored object, so it takes longer as the warehouse grows. When an
  object the history reaches is missing or damaged, it refuses with `objects_lost`, which counts such
  objects and lists up to 20. What a lost object names may be found only once that object is back, so
  run it again after a restore. `forklift audit` does not replace it; see `audit` in the
  [CLI guide](guide/cli.md).
- **Lost trust file:** a root whose trust file is missing while its office pallet is born or its
  copy (`.forklift/trust-copy`) stands, or whose trust file does not parse, names an older version,
  which this version does not read, or is not a file, answers every request that reads its trust 503
  with `trust_damaged` and no `Retry-After`. Where the copy
  still verifies the office pallet, the response's `next_step` is `forklift heal`, run in the root,
  which writes the trust file back from it. Otherwise restore the file from a backup this version
  of Forklift reads. A re-genesis
  that stopped before it wrote the copy leaves it missing or behind. The server writes it where
  `forklift heal` would each time it starts serving the root (with `--warehouses`, at the root's
  first request, and again at its next one after the server let it go), and when a client sends
  the anchor the root already holds. Where the copy does not match the trust file and heal would
  not write it, or it cannot be checked, the root is still served and the request still succeeds,
  the copy is left, and the log names the root and says to run `forklift heal` in it. So it
  does when the copy does not match, or cannot be checked, and the root's ref lock was busy at every
  try in about the first ten seconds of serving the root. A re-genesis over a copy that does not
  match the trust file is refused, with nothing written, while the copy cannot be checked because
  the served mark or the tombstone list is lost or damaged.
- **Damaged signature:** a lift whose check meets a signature in the root's own office pallet that
  does not read answers 503 with `signature_damaged` and no `Retry-After`; the log names the parcel,
  the response does not. Restore the root's objects from a backup.
- **First serve and trust:** the first serve of a root refuses as `trust_damaged`, writing no served
  mark, when its trust file stands beside a born office pallet but holds no anchor that verifies
  it, or its copy differs from it: a client's trust change there stopped part way, or a file was
  damaged. It refuses
  as `trust_damaged` too when the trust file is missing beside a born office pallet or a standing
  copy, and as `ref_damaged` when the trust file stands beside an unborn office pallet with no copy
  that matches it, or not reading as an anchor. The log says what to do. A re-genesis a server installed, standing in a root that has lost both its
  served mark and its tombstone list, refuses as `tombstones_damaged` instead: run
  `forklift-server tombstone repair --root <warehouse>`.
- **Trust changes in a served root:** once a root is served, `forklift office regenesis`,
  `office enroll` and a `lower` that would move the office pallet refuse in it, leaving its trust
  file and office pallet as they were, since its clients take their trust from the server. Run them in a clone of the warehouse instead.
- **Shutdown:** SIGINT/SIGTERM drain in-flight requests before exiting.

## Updating

There is **no `self update` for the server**, by design — a network service that rewrites its
own binary is an anti-pattern and an attack surface. A server is a deployed artifact, so you
**redeploy** it: fetch the new release and restart. The install script installs to a fixed
location and defaults to the latest release, so re-running it *is* the update — just stop the
service first:

```sh
systemctl stop forklift-server                                   # or however you run it
curl -fsSL https://raw.githubusercontent.com/lonic-software/forklift/main/install.sh | sh -s -- server
systemctl start forklift-server
```

Stop it first for two reasons:

1. A running process keeps executing the **old** binary until it restarts — replacing the file
   on disk does not hot-swap the live server.
2. The installer **refuses to overwrite a running `forklift-server`** (it detects one with
   `pgrep` and exits with an explanation), precisely so you don't unknowingly leave stale code
   running. Set `FORKLIFT_FORCE=1` to override (e.g. a blue-green host where you restart right
   after). The install is an atomic rename, so even a forced replace of a live binary is safe
   on Linux (no "text file busy").

Pin a version for controlled rollouts with `FORKLIFT_VERSION=v0.1.0`, or point
`FORKLIFT_BASE_URL` at a mirror for air-gapped hosts. The serverless (Lambda) head follows the
same principle — you ship a new function version rather than self-mutating.

## TLS and hardening

Terminate TLS at a reverse proxy — this is the supported deployment:

```
# Caddy: two lines, automatic certificates
forklift.example.com {
    reverse_proxy 127.0.0.1:9418
}
```

Request timeouts, connection limits and rate limiting by address also belong to the proxy layer
(nginx/caddy/haproxy do this better than any embedded knob). The server enforces three limits
itself, the ones a proxy cannot: it does not know what a request costs or who sent it.

`max_body_mb` gates disk-fill abuse behind verification. It applies to callers the server has
admitted: authentication runs on the request's headers, and a refused caller's body is thrown
away as it arrives, never held in memory, for at most 5 seconds and 128 MiB per request. A body
that runs past either bound has its connection closed; one that finishes inside them leaves the
connection open, so limiting the request rate of callers who fail authentication stays the
proxy's job.

`max_heavy_requests` caps how many costly requests run at once, across every warehouse the
process serves: ref updates (`POST /v1/pallets/{name}`), pallet deletions
(`DELETE /v1/pallets/{name}`), trust installs (`PUT /v1/trust`), batch fetches
(`POST /v1/objects/batch`) and the question which objects still read back (`POST /v1/objects/intact`,
which `store evict` and `scope prune` ask). Each of these can walk a whole history, build a bundle, or
read and hash objects for 10 seconds before it answers. The cap also bounds how many batch answers are being built at once: each one is built whole
in memory, and stops at 32 MiB of object data plus the one object that crossed the line (up to
64 MiB, and under 8 MiB for ordinary files, which are split into chunks above that). More
memory comes on top of that. The object being added is held beside the answer. The objects read go
through the process's object caches, which every request shares and which can grow to about 512 MiB
together. An answer already built and still being read by a slow client is held until it is read,
and nothing caps how many of those there are. A request that finds the cap full waits up to 5 seconds, in arrival order, and is then
refused with a `503` carrying `Retry-After`, before it has changed anything; the client waits it
out and sends it again. The default is the host's available parallelism (4 when the host does not
report one). It is uncalibrated: no benchmark of these routes exists yet, so size it to your
host if lifts or fetches queue; each refusal is logged as a warning. The cap counts requests,
not callers or warehouses, so a burst on one warehouse can refuse requests on another. The
per-caller limits below bound how fast each caller sends, not how many of its requests run at
once, so a caller within its limit can still fill the cap. Background bundle rebuilds (`rebuild_after_lifts`)
are bounded apart from that cap: a serving process runs one build at a time, across every
warehouse it serves, so a rebuild never refuses a request, and the most costly requests and builds
running at once are the cap plus one build. A rebuild that finds a build running for another warehouse waits its
turn in arrival order, holding nothing of the warehouse; once it runs, a redaction run that must
drain the warehouse waits for it to end. Meanwhile clients get the bundle already built, or none if
a redaction took it down, and fetch the rest object by object. With many warehouses rebuilding,
each waits for the builds queued before it, a redaction's rebuild included. Redaction runs stay
outside both bounds.

`light_requests_per_minute` and `heavy_requests_per_minute` limit what each caller may send. A
caller is the principal its request authenticates as: an operator token or an `authentication`
hook identity is one caller, everyone holding the static token is one caller, and every
request to an `--open` server is one caller. Each caller has one budget per class, and the costly
class is the five routes `max_heavy_requests` caps; every other authenticated route is cheap, and
`/healthz` is never limited. A caller who has spent its budget is refused with a `429` carrying
`Retry-After`, the time its next request takes to come back, before anything is read from the
request or changed; the client waits it out and sends the request again, for up to 30 seconds. A
budget holds a minute of requests and refills continuously, so a caller may send a minute's worth
at once. One caller spending its budget never spends another's, and costly requests never spend
the cheap budget. A request is charged once its caller is known, whatever it is then answered: a
`503` (the costly-request cap was full, or the warehouse was briefly unavailable) spends budget
like any other answer, so while the server is busy a request the client sends again every 10
seconds spends 6 a minute, and a caller with many requests waiting at once can run out of budget
and be refused with a `429` before the busy spell ends. The limits bound how fast a caller sends,
not how many of its requests run at once: a caller within its costly limit can still hold every
`max_heavy_requests` slot while its budget lasts. The budgets are kept per serving process, across every warehouse it serves, and
start full when the process starts. A limit is at least 4 a minute, since below it even one refused
request is told to wait longer than its client waits; that floor does not make a low limit safe
for a client sending many requests at once (below). Each class is unlimited unless set, and so is a caller that
fails authentication. The first refusal of a caller and class each minute is logged as a warning.

Size them to the traffic of one busy client, not to a request rate. All of these are cheap: a lift
sends one request per new object on this head, up to 24 at once, one per signature it uploads,
and a few to negotiate what is missing; a fetch that falls back to loose objects sends one per
object and one per signature; a clone that takes the bundle reads it with one request. Requests
refused together are each told the same wait and come back together, so under a cheap limit
well below what a lift sends most of them are refused again, and each one is given up after 30
seconds of refusals: the lift fails, having sent each refused upload's body again on every try.
Set the cheap limit well above the requests a busy lift sends in a minute. A clone that fetches
objects in batches sends one batch fetch, a costly request, per 512 objects, and
one more each time an answer stops at 32 MiB of object data, so a costly limit also slows such a
clone down. At 10 a minute, once the minute's worth it starts with is spent, that is very roughly
320 MiB of batched objects a minute: less when the answers are not full, more when a large object
crosses the line. The chunks of large files are fetched one by one and spend the cheap budget.
`store evict` and `scope prune` send one costly request per 1,000 objects they ask about, and one more
each time an answer runs out of its 10 seconds. They have no cheaper way to ask, so one still refused
after 30 seconds fails the command, with nothing freed. A
`POST /v1/resolve` refused for its limit shows pseudonyms instead of display names, as any refusal
of it does. No defaults are set because nothing has measured these routes yet; the serverless head
has no per-caller limit, only API Gateway's throttle for all callers together.

**The single-writer rule:** exactly one serving process per warehouse root; a second server
on the same root is refused at startup, since the serve lock it needs is held. Do not point two
machines at the same root over NFS either: the ref lock that orders every ref write is a file
lock, which network filesystems do not reliably honour across machines. Horizontal scale-out is
what the AWS head's DynamoDB conditional writes are for (DESIGN.html §4.6).

## systemd

```ini
[Unit]
Description=forklift-server
After=network.target

[Service]
User=forklift
ExecStart=/usr/local/bin/forklift-server serve --config /etc/forklift/server.toml
Restart=on-failure

[Install]
WantedBy=multi-user.target
```
