# Hook protocol — version `2026-11-22`

The typed seam between a Forklift server head and a hosting provider (DESIGN.html
§8.13). Forklift owns these schemas; a provider (or any integration — a corporate
directory, a CI system, a billing service) implements the endpoints. The hosted
product is intended to be the reference implementation.

**The rule that makes hooks safe: they exist exactly where they are disjoint from
cryptographic verification.** A malicious or broken hook is bounded to *soft* damage
— a wrong display name, a bad access decision, a missed notification. It can never
forge signed content, alter a chain, or make an invalid parcel verify.

Never hookable, by design: signature verification, sigchain endorsement and
revocation verification, office-chain and pallet-history audit, content-authorship
authorization, and signing itself. Those are Forklift-owned, deterministic and
offline (`audit_utils`, `sign_utils`); no configuration reaches them.

Two axes to hold apart (§8.13): **authentication** — who is this credential (soft,
hookable) — versus **content authorization** — what this identity's keys may sign
(hard, chain-verified, never hookable). The authentication hook maps a credential to
an office identifier; every privilege still derives from that identifier's role in
the signed office metadata.

## The hooks

| Hook             | Direction      | Path | Failure policy    |
|------------------|----------------|------|-------------------|
| `authentication` | server → hook  | hot  | fail closed       |
| `admission`      | server → hook  | hot  | fail closed       |
| `event`          | server → hook  | cold | retry, then drop  |
| `resolution`     | server → hook  | cold | show pseudonyms   |

**Every hook is invoked by the server head, never by the client.** The server holds
the hook URLs and secrets; a client only ever speaks the remote protocol to the
server. `resolution` is reached by the client through the server's `POST /v1/resolve`
endpoint (below) — this is what makes name-resolution policy *enforced* rather than
advisory: the server authenticates the caller before consulting the directory
(§8.12), which a client holding a shared hook secret could never do.

"Hot" hooks sit on the request path: a failure refuses the request (`503`), it never
waves it through. "Cold" hooks are side-band: a failure degrades output or delays a
notification, never a request.

## Transport & mutual authentication

Hooks are HTTP `POST` with a JSON body. **Every request is signed** — mutual
authentication is not optional, because a spoofable authentication hook is game
over. A hook endpoint MUST verify the signature (and the timestamp window) before
acting; a caller MUST refuse to configure a hook without a secret.

Request headers:

| Header                      | Value                                             |
|-----------------------------|---------------------------------------------------|
| `x-forklift-hook`           | the hook name (`authentication`, `admission`, `event`, `resolution`) |
| `x-forklift-hook-version`   | this protocol version (`2026-11-22`)              |
| `x-forklift-hook-timestamp` | Unix seconds, decimal                             |
| `x-forklift-hook-signature` | the request MAC, lowercase hex                    |

The MAC is a Blake3 keyed hash over `"<timestamp>" + "\n" + body`, keyed by
`blake3::derive_key("forklift hook protocol 2026-11-22 request mac", secret)`. The
key-derivation context is versioned with the protocol, so mixed versions can never
half-verify: every hook kind shares the one version, so a receiver written for an earlier
one fails to verify every request it is sent and refuses it. Receivers refuse requests whose
timestamp lies more than **300 seconds**
from their clock (replay window), then recompute and compare the MAC
(`hook_utils::verify_hook_request` is the reference implementation).

The response direction is authenticated by the channel: hook URLs SHOULD be HTTPS
in production (the server head sits behind a TLS-terminating proxy per
`docs/SERVER.md`; a hook endpoint is deployed the same way).

A receiver that does not recognize `x-forklift-hook-version` MUST refuse the
request; the version only changes when the wire format changes.

## `authentication` — credential → operator identifier (hot, fail closed)

Called by the server head for a bearer token it does not know locally (the static
token and the `--tokens` file are checked first; the hook extends them, it does not
replace them).

Request:

```json
{ "token": "<the presented bearer token, verbatim>" }
```

Response: `200` with the identity, or any non-`200` for "not a valid credential":

```json
{ "identifier": "<office operator identifier>" }
```

Semantics:

* The identifier is the pseudonymous operator id the office knows (§8.12). The hook
  **authenticates**; every privilege still derives from the office role of that
  identifier — a hook cannot grant content authority the chain does not.
* Fail closed: an unreachable hook or a malformed answer refuses the request with
  `503`; a non-`200` answer refuses it with `401`. Never `Open`.
* The server caches positive answers per token (default 60 seconds,
  `authentication_cache_secs`); a revoked credential outlives its revocation by at
  most the TTL. Negative answers are never cached. The TTL is a revocation-latency
  budget, not a general cache knob: the server refuses to start with a value over 24
  hours (86400 seconds) — a revoked credential must not be able to outlive its
  revocation by more than about a day.

## `admission` — soft policy gate (hot, fail closed)

Called before every authenticated request but `PUT /v1/trust` is admitted, reads included:
quotas, plan limits, suspended accounts, maintenance freezes. A denial is an access decision —
it can never make invalid content valid, and an approval can never make an unverifiable lift
verify.

The actions:

| Action             | Asked for                                                              |
|--------------------|------------------------------------------------------------------------|
| `upload`           | `PUT` of an object, a withheld object's recipe, or a signature         |
| `ref_update`       | `POST /v1/pallets/{name}`                                              |
| `ref_delete`       | `DELETE /v1/pallets/{name}`                                            |
| `warehouse_create` | `PUT /warehouses/{id}` (multi mode)                                    |
| `fetch`            | stored content: `POST /v1/objects/batch`, `GET /v1/objects/{hash}`, `GET /v1/signatures/{hash}`, `GET /v1/bundles/latest` |
| `read`             | a question that hands out no stored content: `GET /v1/warehouse`, `POST /v1/objects/missing`, `POST /v1/objects/intact`, `POST /v1/objects/upload-targets`, `POST /v1/holds/{name}`, `POST /v1/resolve` |

A policy can cut bulk transfer (`fetch`) while still answering the handshake (`read`), so the
refused client reads the hook's reason; a policy that wants both gone denies both.

The warehouse id and the pallet name are checked before the hook is asked, so the hook only
ever sees a valid id and a valid reference; a request naming neither validly is answered `422`
without asking. A read or fetch is asked before the warehouse is looked up, so the hook can be
asked about a well-formed id that names no warehouse, and a denied caller reads `403` where an
admitted one would read `404`.

Request:

```json
{
  "action": "upload" | "ref_update" | "ref_delete" | "warehouse_create" | "fetch" | "read",
  "warehouse": "<warehouse id — multi-warehouse servers only>",
  "operator": "<office identifier of the acting principal, when it has one>",
  "pallet": "<the pallet a ref_update or ref_delete targets, or a holds read asks about>"
}
```

Optional fields are absent (not `null`) when they do not apply; `operator` is absent
for the static token and open servers.

Response — `200` either way; a non-`200` or transport failure counts as a denial
(`503` to the client, fail closed):

```json
{ "allow": true }
{ "allow": false, "reason": "<shown to the refused client>" }
```

* The server caches an allow for a `read` or a `fetch`, keyed by the whole request (default 60
  seconds, `admission_cache_secs`; `0` turns the cache off). A newly suspended caller can keep
  being admitted new reads for at most the TTL; a transfer already admitted runs to its end. A
  denial or a failure is never cached, so lifting a suspension takes effect on the next request,
  and no write is ever answered from the cache. The cache is bounded in memory, so when it is
  full a read is asked each time rather than stored. As for authentication, the server refuses
  to start with a TTL over 24 hours (86400 seconds).

## `event` — webhooks (cold, retried, best effort)

Fired after the fact, for side effects (notifications, indexing, billing counters,
mirrors). Any `2xx` acknowledges; the response body is ignored.

Delivery is **best effort**: an event can arrive once, more than once, or never.

* `forklift-server` makes five attempts, waiting 1 s, 5 s, 25 s and 125 s between them. After
  the fifth it drops the event and logs that it did.
* An event not yet delivered is held only in the server's memory. A server that stops, restarts
  or crashes loses it, without logging that it did.
* Each event is sent on its own, so two events can arrive in either order.
* The AWS serverless head sends no events.

Consumers MUST tolerate duplicates and MUST NOT treat the event stream as a source of truth (the
warehouse is; the stream is a hint to go look). One that must not miss a change also reads
`GET /v1/warehouse` on a schedule of its own, and compares `pallets`, `tombstones` and `trust`
with what it last saw: a trust event moves no pallet head. No request lists a server's
warehouses, so it must learn of a new one some other way as well.

```json
{
  "event": "pallet_updated" | "pallet_deleted" | "key_revoked" | "trust_established" | "trust_reset" | "warehouse_created",
  "warehouse": "<warehouse id — multi-warehouse servers only>",
  "operator": "<acting/affected office identifier, when known>",
  "pallet": "<the moved pallet — pallet_updated, pallet_deleted>",
  "old_head": "<head before the move; absent when the pallet was unborn; the deleted head — pallet_deleted>",
  "new_head": "<head after the move>",
  "key_id": "<the revoked key — key_revoked>",
  "detail": "<revocation reason (retirement/compromise), or the genesis hash of trust_* events>"
}
```

* `pallet_updated` — a ref update was accepted (a lift; consolidations arrive the
  same way). Office lifts fire it too, with `pallet` = the office pallet.
* `pallet_deleted` — `DELETE /v1/pallets/{name}` removed a pallet; `old_head` is the head its
  tombstone now holds, and there is no `new_head`.
* `key_revoked` — an accepted office lift revoked a key (`operator` is the key's
  owner). One event per newly revoked key.
* `trust_established` / `trust_reset` — the trust anchor was set / replaced by a
  re-genesis (`detail` = the new genesis hash). A reset is precisely the loud
  moment §8.7 wants observers notified about.
* `warehouse_created` — `PUT /warehouses/{id}` created a warehouse (multi mode).

## `resolution` — operator identifiers → display names (cold, show pseudonyms)

Chains store zero PII (§8.12), so names exist only at display time, resolved through
a **server-mediated, policy-gated** service — never bundled with the warehouse, or
the policy would be advisory. The client reaches it through the server's
`POST /v1/resolve` endpoint (`docs/format/REMOTE_PROTOCOL.md`); the server, having
authenticated the caller, invokes this hook. The CLI resolves from its display paths
(`history`, `office list`), batched and bounded by the office roster.

Request (from the server to the directory):

```json
{
  "caller": "<the authenticated caller's operator id, when it has one>",
  "identifiers": ["<operator id>", "…"]
}
```

Response:

```json
{ "names": { "<operator id>": "<display name>", "…": "…" } }
```

`caller` is present so a policy-aware directory can tier its answer (§8.12: guests
resolve nothing, members only the peers of warehouses they share, admins everyone);
a dumb directory may ignore it and let the server pre-filter. Identifiers the caller
may not resolve, or that the directory does not know, are simply **absent** —
withholding is indistinguishable from not knowing, by design. Key each name by the
identifier exactly as the request spelled it: the server drops any entry for an
identifier the request did not name, so a canonicalised or aliased key is discarded
and that operator shows as a pseudonym. Every failure
(unreachable, non-`200`, malformed) degrades to the pseudonymous identifiers on
screen; resolution can never fail a command, and its answers are never a
verification input.

## Configuration

**Server head** (`forklift-server serve --config …`, config-file-only — the hooks
come in URL+secret pairs):

```toml
[hooks]
authentication_url = "https://provider.example/hooks/auth"
authentication_secret = "…"
admission_url = "https://provider.example/hooks/admission"
admission_secret = "…"
events_url = "https://provider.example/hooks/events"
events_secret = "…"
resolution_url = "https://provider.example/hooks/resolve"
resolution_secret = "…"
authentication_cache_secs = 60   # optional, 0-86400 (24h max)
admission_cache_secs = 60        # optional, 0-86400 (24h max); reads and fetches only
```

All four hooks are configured the same way, on the server. Each is independent;
configure any subset. A URL without a secret (or the reverse) is a startup error.

Only the `authentication` hook counts as configuring authentication (see docs/SERVER.md,
"Authentication"): a server whose `[hooks]` table has `admission`, `events`, and/or
`resolution` but no `authentication_url`, and no `--token-sha256`/`--tokens` either, still has *no
authentication configured* and refuses to start unless `--open` (or `open = true`) is also set.

**Client**: nothing to configure. A client resolves names by asking its configured
remote (`POST /v1/resolve`); with no remote, or a server without a resolution hook,
it simply shows pseudonyms.

## Conformance notes for implementers

* Verify the MAC and the timestamp window before touching the body.
* Answer `authentication` and `admission` fast; they sit on the request path (the
  server head's outbound timeout is 10 seconds).
* Keep the directory behind `resolution` dumb (`id → name`); enforce resolution
  *policy* at the hook (or a dedicated policy layer), so the hook can front an
  existing corporate directory (§8.13).
* Duplicate `event` deliveries are normal; idempotence is the consumer's job.
* Keep answers small. The server reads at most 64 KiB of an `authentication` or
  `admission` answer, and refuses a larger one exactly as it does an unreachable hook
  (fail closed). A `resolution` answer may take six times each identifier's length (room
  for JSON escaping) plus 1 KiB per identifier asked for, plus 64 KiB; a larger one shows pseudonyms. The
  server asks about each identifier once, and a resolve request may name at most
  10,000 distinct identifiers (the client splits a larger roster across requests).
