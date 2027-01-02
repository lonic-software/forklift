# The machine-first interface

Forklift's command surface is built to be driven by programs — scripts, CI, and AI
coding agents — as well as people. Four things make that work:
a `--json` mode with a versioned envelope, a stable error and exit-code taxonomy, an
MCP server that exposes every command as a schema-typed tool, and a progress-events
channel that keeps a long operation observable without touching its output.

## `--json`

`--json` is a global flag: add it to any command and stdout becomes exactly **one**
JSON document (nothing else prints there) on every exit Forklift controls itself —
usage errors included. Human prose is unchanged without the flag.

The envelope is the one every Lonic tool shares. Success:

```json
{
  "lonic_json": 1,
  "tool": "forklift",
  "schema": 11,
  "command": "stocktake",
  "ok": true,
  "data": { "…command-specific…" }
}
```

Failure keeps the same header, with `"ok": false` and an `error` in place of `data`
(it also sets the exit code below):

```json
{
  "lonic_json": 1,
  "tool": "forklift",
  "schema": 11,
  "command": "stocktake",
  "ok": false,
  "error": {
    "code": "not_a_warehouse",
    "message": "…",
    "next_step": "Run \"forklift prepare\" to create a warehouse here, or change into one."
  }
}
```

- `lonic_json` versions the envelope itself — the header, and the stderr warning shape
  below. A consumer detects the contract with this one key.
- `tool` names the producer, so a document read after `pult <command>` says whether it
  came from Pult or from the tool Pult ran.
- `schema` versions Forklift's payloads: every command's `data` and the error-code
  registry. It changes whenever either does, an added field or error code included (schemas
  4 to 6 each only added), so a consumer can pin it — and it *is* the capability-detection
  mechanism: check it before relying on a field, rather
  than sniffing for the field's presence.
- `command` is the command as parsed — the canonical name, never the alias or prefix typed
  (`st` and `stoc` both report `"stocktake"`) — on success and failure alike. It is `null`
  only when the command line names no known command: a usage error without one (an
  ambiguous prefix included), or top-level `--help` / `--version`. A script spells command
  names in full: a prefix that works today stops working when a command starting with the
  same letters is added.
- `ok` says whether `data` is the command's result. It does **not** report the exit
  status: a command whose result is a negative outcome may exit non-zero with
  `ok: true`. Parse stdout first and consult the exit status second.
- `error.next_step` is present where there is a clear recovery; `error.details` is
  optional, code-specific structured detail.

A command's `data` shape is documented by the struct it emits (in
`crates/forklift/src/commands/`) — the generated, exhaustive reference for every one of
them is [`generated/json-schemas.md`](generated/json-schemas.md). Those schemas describe
what Forklift writes: a field under `required` is always present (possibly as `null`), and
any other field is left out when it has nothing to say.

**Usage errors** (an unknown command, a missing or invalid argument) are `usage`
failures with exit 2. `message` is the parser's one-line complaint, and
`details.usage` keeps its full text — the usage line and any "a similar command exists"
tip. `--help`, `--version` and the `help` command under `--json` are results, not
failures: a success document whose `data.message` is the text, exit 0. The keys of every
document appear in the order shown above, header first.

Only the bare `--json` token selects JSON when the command line fails to parse:
`--json=true` is itself a usage error, reported as prose on stderr with an empty stdout.

**Death by signal** (exit 128+n, including 130 from Ctrl-C) is outside the process's
control and may leave stdout empty. A consumer that finds no document classifies by the
exit status alone. Forklift has no prompt that handles a cancellation itself, so it never
exits 130 on its own: Ctrl-C anywhere, the passphrase prompt included, is a death by signal.

**Schema 65** (current): the `redactions_applied_damaged` error code exists (exit 74): the
record of applied redactions does not parse. `next_step` is `forklift heal` where heal rebuilds the
record, and empty where a newer version wrote it. A remote's refusal with it names the remote's
operator and is not retried. Before, the refusal was uncoded.

**Schema 64**: `store evict`'s result and `scope prune`'s (and the preview a
`confirmation_required` refusal carries) carry `kept_unconfirmed`, the objects kept because the
remote did not confirm it can serve them, or content beneath them, though its history names them. An
object kept for another reason is counted under that one.
`kept_withheld` also counts what the remote redacted, and the content beneath and folders above it.

**Schema 63**: the `reset_unvouched_head` error code exists (exit 73). `lift` refuses
with it before sending a trust reset that is not found to vouch for a pallet head the remote holds:
the head is not in the history the reset vouches for, or this warehouse lacks a parcel of that
history and cannot tell (`details` `{pallet, head, missing_parcel}`, where `missing_parcel` is a
parcel this warehouse lacks, which stops it from telling, else null). Where a new clone of the
remote verifies, the `next_step` makes the reset there; where none does, `next_step` is absent and
the message says so. A parcel this warehouse cannot read is
reported as that fault, uncoded as before. Before, the refusal was uncoded.

**Schema 62**: `office accept-regenesis --confirm` refuses with `confirmation_required`
(exit 39) when the remote's office history (the history the new anchor adopts, or the remote's
office) does not reach this warehouse's office head (an office change made here and never
lifted), with `details` `{genesis, office_head}`. Before, it replaced that head with no refusal.
The new `--drop-office <head>` is consent to drop that head and no other: naming another refuses
the same way, and with no head to drop it goes unused. Its result is now `data` with `accepted`
(false when the re-genesis was already accepted), `dropped_office_head` (the head this run dropped,
or null) and `message`, where it was `{message}`.

**Schema 61**: the `undo_unfinished` error code exists (exit 72). `stack` and `park`
refuse with it while an undo of the stack that completed a consolidation or pick has stopped
before putting the merge back: the bay stands where it stood before that stack, and no merge is in
progress yet. So do `pallet create`, `deliver`, `lower` and `shift`, which would move the bay to
another pallet or head. The `next_step` is `forklift undo`, which finishes the stopped undo. A merge
that `consolidate` or `haul` starts there is refused too, but usually first as a dirty bay, since
the merge's output is uncommitted; `lift` starts no merge over uncommitted files. Before, the stack
went through as an ordinary parcel, the park went through, and `pallet create`, `deliver` and a
fast-forward `lower` went through and left the undo unable to finish. With a pallet delete
journaled after the stopped undo, none of them refuses.

**Schema 60**: a metadata pallet's ref whose file is missing while its copy
(`.forklift/meta-copy/<name>`) stands is refused as `ref_damaged` (exit 53) wherever it is read,
where it used to read as a pallet never written, and the `next_step` names `forklift heal` when the
copy holds a parcel hash, or a damaged ref's file names one parcel. `heal`'s
`objects_lost` details carry `pallets_unread`, each pallet whose ref could not be read.

**Schema 59**: a lock another forklift process holds is refused with a code of its own,
all exit 6: `warehouse_locked` for the bay's lock, `store_locked` (new) for the object store's lock
a compaction holds, and `serve_locked` (new) for the warehouse root's lock a server, `gc`,
`store compact --all` or `store evict` holds. Each lock is a kernel lock released when its holder
ends, however it ends, so the refusal means the holder still runs: the `next_step` names waiting
for it, or stopping the server, and never removing a file. `warehouse_locked` no longer names a
lock file or a process id. A `forklift-server` that will not start beside another holder of the
root says the same in its text.

**Schema 58**: two new error codes. `signature_damaged` (exit 70): a parcel's stored
signature cannot be read or does not parse, so what signed it cannot be told; the message names the
parcel and the ways out (restore the objects from a backup, or clone again from a remote that holds
the parcel), with no `next_step`. `signature_missing` (exit 71): a parcel stacked after trust was
established carries no signature, so the warehouse may have been tampered with; no `next_step`.
Both were uncoded messages before. `trust_damaged` now has `next_step` `forklift heal` wherever heal
can mend it: the trust file missing, not parsing, or parsing but verifying nothing while its copy
verifies the office pallet. That last case refused with the office chain's uncoded message before.
Where heal cannot mend, there is still no `next_step`, and on a served root (or one whose first serve
began) the ways out the message names leave out `forklift lower`. A server's 503 `trust_damaged`
carries `next_step` `forklift heal` on the same rule. The office pallet's ref missing beside a trust
file refuses as `ref_damaged` (exit 53) where a command needs the verified office (stack, deliver,
lift, audit, enroll and regenesis among them), with `next_step` `forklift lower` only where `lift` has found
that the remote holds this warehouse's office, and none otherwise; the other commands do not ask the
remote, so they name lower in the message where one is configured. On a served root, an unborn office
pallet beside the trust file is the window before the enrolling client lifts it or a lost ref, which
nothing there tells apart, so it stays uncoded and names both. `signature_damaged` joins the damage codes a server answers as a 503 naming its
operator. Before, it was an uncoded "office pallet is unborn" message, and
enroll said trust was already established.

**Schema 57**: `heal` emits `data.trust_restored` when it wrote the trust file from its
copy, or the copy from the trust file, before anything read the anchor: `written` (`trust` or
`copy`) names the file written, `path` its path and `from` the file it was written from. It does so
whether or not a taint stands. Where the trust file and its copy differ and both would serve, it
refuses as `trust_damaged` with nothing written and no `next_step`, and asks for the one not trusted
to be moved aside first.

**Schema 56**: the `trust_damaged` error code exists (exit 69). The trust file is
missing while the office pallet is born or the file's copy (`trust-copy`, beside it) stands, so trust
was established and its anchor is gone; or it does not parse (not UTF-8, not TOML, no version entry,
or an entry the anchor needs is missing or mistyped), or something other than a file stands in its
place. A trust file whose version entry names an older version is refused the same way, and its
message says an older version of Forklift wrote it rather than calling it damaged. A trust file a
newer version wrote keeps its uncoded refusal. Nothing was changed, and there is no `next_step`: the
message names the ways out (restore the file from a backup this version reads; or move aside
whichever of the trust file and its copy stands, then `forklift lower` from a remote you trust; or
prepare another folder). Every command that reads the
trust state refuses it: stack, deliver, git import, enroll, regenesis and every command that judges a
remote's trust. `heal` refuses as `trust_damaged` where its repair needs the remote, and elsewhere
reports a failed handshake and goes on with its other repairs. A remote's own lost trust file
reaches a client as `trust_damaged` with a `next_step` naming the remote's operator; a local one has
no `next_step`. A server's first serve of a root whose trust file does not verify its office pallet,
whose copy differs from it, or whose trust file is missing where trust was established, refuses as
`trust_damaged` too: with a `next_step` to run in that root where one command is the way out, and
with none, the ways out in its message, where it takes more than one. `lower` alone reads a missing trust file with no copy as no anchor held, whatever the
office holds, so it can adopt the remote's. The old uncoded "holds an office but no trust anchor"
refusal is gone, and a server answers `trust_damaged` as a `503`.

**Schema 55**: `heal` emits `data.merge_state_restored` when it wrote back or removed a
damaged record of the merge in progress: `checkout` names the working tree, and `records` lists
each record (`record`: "consolidation state", "consolidation skeleton" or "pick state"; `file`;
`was`, what was wrong with it; `removed`, true when no copy could be used and an interrupted merge
or pick that heal then settles made the record unneeded). Every write of those records leaves a copy
beside it, and `merge_state_damaged` now names `forklift heal` as its `next_step` whenever heal can
run: an interrupted operation stands in that bay, or the copy reads and agrees with the pallet and
parcel the bay stands on (for a skeleton, matches the digest its state records). Otherwise the next
step is as in schema 54. A skeleton whose bytes do not match that digest is refused as damaged.

**Schema 54**: the `merge_state_damaged` error code exists (exit 68). A bay's record
of the consolidation or pick in progress there, its state file or a consolidation's skeleton, is
not a file, is not UTF-8, lacks its header, is in an older format, does not
match its digest, or holds entries that do not parse, or the skeleton is missing beside a
consolidation. A record in a format this
version of Forklift does not know, or one the filesystem fails to read, keeps its uncoded refusal. In the bay the command runs in,
`next_step` is `forklift abort --keep-files` for a state file and `forklift abort` for a
skeleton; for another bay there is no next step, and the message names the bay and the command
to run there. `abort --keep-files` emits `data.abandoned` (the merges whose record it removed,
`consolidation` and/or `pick`) and `data.conflicts` (how many files the inventory still holds in
conflict).

**Schema 53**: the `checkout_scope_damaged` error code exists (exit 67). The scope file
of the checkout a command runs in, or of another checkout it reads, is missing where the mode
requires one, does not match its digest, lacks its header, is in an older format, or is not
UTF-8. A file in a format this version of Forklift does not know keeps its uncoded refusal. In
the checkout the command runs in, `next_step` is `forklift heal`; for another checkout there is
no next step, and the message names the heal to run there, or `forklift bay remove` for a bay
that recorded no folder. `heal` reports a restored or set scope as `checkout_scope_restored`:
`checkout` (which checkout), `scope` (its prefixes), `was` (what was wrong with the file) and
`chosen` (true when `--scope` named it). When the copy cannot be used, heal refuses
`checkout_scope_damaged` with no next step, and the message names `forklift heal --scope`. In
the fetch-scope heal's `unread` list, an entry gains `way_out`, the step for that checkout,
absent for a scope a newer version wrote.

**Schema 52**: the `inventory_damaged` error code exists (exit 66). The inventory
metadata file, the record of which folders hold staged content, does not match its digest, lacks
its header, holds a malformed escape or is not UTF-8, or it is missing while the staging area
holds shards. A file in a format this version of Forklift does not know keeps its uncoded refusal.
`next_step` is `forklift heal`. When a link or a folder stands where the file belongs, the
refusal is the same code, and `next_step` says to remove it before running `forklift heal`. `heal` reports a rebuilt record as `inventory_rebuilt`:
`registered`, how many folders it found with staging on disk; `dropped`, how many shards of
staging matched none of them and are no longer registered; `unread`, each tree it proposed
folders from and could not read (`tree`, `from`, `reason`); and `passed_over`, the same for trees
this warehouse holds by hash alone. When `dropped` or `unread` is not empty, heal does not write
the record: it finishes its other repairs, then refuses `inventory_damaged` with next step
`forklift heal --inventory`, carrying the report in `details` with the rebuild as
`inventory_held`.

**Schema 51**: the `config_damaged` error code exists (exit 65). A configuration file
holds bytes that are not UTF-8 or a control character TOML never allows, or its last line does not
parse and lacks its final newline, as a file cut short does. `next_step` is `forklift heal` for the
warehouse's own file, and empty for the global file, which heal does not mend; heal refuses this
way with next step `forklift heal --config` when mending the file would drop entries, and with no
next step when an earlier repair's damaged bytes are still set aside. A file that is not damaged but does not
parse or validate keeps its uncoded refusal. `heal` reports a rewritten file as `config_repaired`
(`path`, `dropped`: each entry's `line`, its `key` when readable, and `falls_back_to_global` when
that can be told; `cut`; `lossless`, whether nothing but the damaged characters was lost; and
`set_aside`, the copy's path, when the repair was not lossless). It never carries a value.

**Schema 50**: the `bay_position_damaged` error code exists (exit 64). The bay's
position (the pallet it stands on and the parcel its files stand on) is missing, cannot be read,
or does not parse. `next_step` is `forklift heal` for the bay the command runs in, and empty for
another bay's, which a heal here does not reach; heal itself, finding no copy of the position and
no interrupted operation, names `forklift heal --position <pallet>`. `heal` reports a rebuilt
position as `position_rebuilt` (`pallet`, `base` when the pallet has a parcel, and `from`: `copy`,
`operation` or `chosen`). forklift-server answers its own damaged position as a `503`.

**Schema 49**: the `object_kind_mismatch` error code exists (exit 63). A remote refuses
a ref update whose new history names a present object as a kind it is not, such as a tree or a
chunk at a file entry, a blob at a chunked one, or a blob in a recipe's chunk list. `details` carry
`hash`, `path`, `expected` and `found`, each kind one of `blob`, `tree`, `parcel`, `recipe` and
`chunk`, and `next_step` is empty: no upload changes the history. It is not retried.

**Schema 48**: four refusal codes where each failed with an uncoded message. Three are
host records that do not parse: `sealed_damaged` (exit 59, the record of objects held by hash
alone), `unavailable_damaged` (exit 60, the record of content the warehouse cannot get) and
`origin_damaged` (exit 61). For the first two, `next_step` is `forklift heal` where heal rebuilds
the record, and empty where nothing does; for the origin it is `forklift remote move <url>`. The
fourth, `fetch_scope_stray` (exit 62), refuses every read of a warehouse that is not sparse but
holds a fetch scope, with an empty `next_step`. A remote's refusal with any of the four names its
operator and is not retried.

**Schema 47**: a corrupt loose object is now refused and reported. A read whose only
copy of an object is a loose file that does not decompress, or decompresses to other content,
refuses with `object_unreadable` (exit 57), where it failed with an uncoded message. `heal`'s closing
check reads every loose file, and one that history still reaches counts as lost: `objects_lost`
(exit 58) gains a `corrupt` count beside `absent` and `unreadable`, and lists such a hash with the
reason `corrupt`. The file is left where it is. A corrupt loose file the check finds in no history, or one
at an address the warehouse holds by hash alone, redacted or withheld, is not counted lost: the report's `notes` count it as left in
place. A loose file that cannot be read at all is not judged: the check names it as a reason it may
be short, in `degraded_sources` when it refuses and in `notes` when it does not.

**Schema 46**: two new refusal codes. `object_unreadable` (exit 57): an object the command
needs cannot be read from the store: it is missing there, or a pack file holding it is damaged (a
lost, cut-short or corrupt index, a missing data file, a damaged index entry). Nothing was changed,
and `next_step` is `forklift heal`, which rebuilds a lost or damaged index from its pack's data
file. A remote sends it as a 503 naming its operator's `forklift heal`, which the client does not
retry; the AWS head answers a frame-free 500 instead. `objects_lost` (exit 58), from `heal` only:
after every repair the run could make, objects that history still reaches cannot be read from this
store. `details` is the whole heal report, with `objects_lost` carrying the `absent` and
`unreadable` counts, up to 20 `hashes` (each a `hash` and a `reason`), the `pallets` whose
history reaches them, and in `pallets_unread` each pallet whose ref could not be read (a `pallet`
and a `reason`), whose history may reach them too. `next_step` is to restore from a backup or clone afresh, to re-create the
warehouse when another build's index is in the pack folder, or `forklift heal` when another process
held the store and the indexes were not rebuilt. A heal whose reachability walk cannot finish exits
non-zero without claiming anything lost; when neither a damaged ref nor the inventory refuses, it
fails with the generic `error` code, whose `message` follows the failure with the lines of what the
run repaired.

**Schema 45**: a new refusal code, `withheld_damaged` (exit 56): a served warehouse's
record of withheld content is lost or damaged, so what its head withholds cannot be told. Nothing
was served or changed. `next_step` is the operator's
`forklift-server withhold repair --root <warehouse>`. Locally the warehouse is named in full. When
a remote refuses with this code, `next_step` asks its operator to run the command, with
`<warehouse>` as a placeholder. The remote sends it as a 503 with no `Retry-After`, which the
client does not retry.

**Schema 44**: a new refusal code, `tombstones_damaged` (exit 55): a served warehouse's
tombstone list or `served` mark is lost or damaged, so which deleted pallets' heads it keeps cannot
be told. Nothing that frees history runs until the list is repaired. `next_step` is the
operator's `forklift-server tombstone repair --root <warehouse>`. Locally the warehouse is named in
full. When a remote refuses with this code, the server's directories are not named:
`next_step` asks its operator to run the command, with `<warehouse>` as a placeholder. The remote
sends it as a 503 with no `Retry-After`, which the client does not retry.

**Schema 43**: a new refusal code, `fetch_scope_damaged` (exit 54): a sparse warehouse's
fetch scope is lost or damaged and the checkouts' scopes cannot rebuild it, or it can be read but
does not hold a checkout's scope. `next_step` is a whole `heal --fetch-scope` command, and
`details` names what was read and what was not (`fetch_scope`, `fetch_scope_unreadable`, `read`,
`unread`, `outside`, `missing`). `heal` carries `fetch_scope_rebuilt`
(`{scope, chosen, was, from, left_out: [{checkout, reason}], fetched_objects}`), or null when the
fetch scope was left alone.

**Schema 42**: a new refusal code, `ref_damaged` (exit 53): a pallet ref is missing
under a checkout that stands on it, or does not hold a parcel hash. `heal` carries `refs_rebuilt`
(each `{pallet, head, source}`) and `refs_removed` (each `{pallet, kept}`), and refuses with
`ref_damaged` while a damaged ref stands, its `details` the whole report with `refs_refused`
(each `{pallet, reason, candidates: [{head, source}]}`).

**Schema 41**: `git export` and each pallet of `git mirror` also carry `withheld_here`,
the files left out of the commits written because this warehouse's own host withholds their
content (the withheld record of a served root, `forklift-server withhold`), whether or not the
store still holds a copy: each `{path, hash, statement, parcels}`, beside `withheld`. Before, an
export or mirror run in a served root wrote such a file while its copy was stored, and failed once
it was deleted.

**Schema 40**: `git export` and each pallet of `git mirror` carry `withheld`, the files
left out of the commits written because this warehouse lacks their content, which the host of a
remote withholds (the `unavailable` record): each `{path, hash, statement, parcels}`, beside
`redacted`. Such an export or mirror no longer fails with `content_withheld`.

**Schema 39**: `content_withheld` (exit 51) is also returned by a read that needs a file's
content this warehouse never received because its remote's host withholds it (the `unavailable`
record): `show`, `blame`, a `diff` showing changes, `restore` of the file, and a `lift` to a remote
that does not withhold it. Such a refusal carries `details.hash` and `details.statement`, since the
read is of an object, not a path. A merge's refusal also carries `details.path`, and its
`next_step` now names taking this pallet's own change to the file out.

**Schema 38**: `stocktake` carries `unavailable_count` and `unavailable`, the files
the head names that are not checked out because the remote's host withholds their content and this
warehouse lacks it (both absent when none). They are no longer counted in `unstaged`.

**Schema 37**: `audit`'s `scope` carries `unavailable`, the absent objects this
warehouse recorded unavailable because its remote's host withholds them (absent when none).

**Schema 36**: the `remote_history_incomplete` error code exists (exit 52): a remote
refused to move a pallet because part of the new head's history is absent there or unreadable, even
after the lift negotiated and uploaded again.

**Schema 35**: `lift`'s result carries `withheld`, the content the lifted history names
that the remote's host withholds, so it was not uploaded (each `hash`, and the host's `statement`
when the handshake lists it; absent when none).

**Schema 34**: `store evict`'s result and `scope prune`'s (and the preview a
`confirmation_required` refusal carries) carry `kept_withheld`, the objects kept because the
remote's host withholds them or content beneath them.

**Schema 33**: `remote move`'s result carries `withheld`, the content this warehouse
relies on its origin for that the new origin's host withholds (each `hash` and `statement`; empty
when none), `previous_origin_withheld` (why the move went ahead regardless: `withholds`,
`unrecorded` or `unreachable`) and `previous_origin_unreachable` (the previous origin's error).
An `origin_move_incomplete` refusal may carry `details.withheld` and `details.withheld_count`.

**Schema 32**: `audit`'s `scope`, when present (a `--full`, sparse or cache audit),
carries `withheld`, the count of absent objects that the host of a served root withholds and no
applied redaction names; it is omitted when none. Such an absence fails nothing.

**Schema 31**: the `content_withheld` error code exists (exit 51). A remote answers it,
with `451`, for content its host withholds; a command that needed that content from the remote
fails with it, with the remote's words, the host's statement among them, in `message`.

**Schema 30**: `git export` and `git mirror` leave out a file whose redaction this
warehouse applied. `git export`'s result and each pallet outcome of `git mirror` (and of a lift's
`mirror`) carry `redacted` when they left one out: per file, `path`, `hash` (the redaction's) and
`parcels` (each parcel whose new commit left it out). Nothing is written in its place, and a folder
that held only such files is left out with them.

**Schema 29**: a warehouse with a remote applies a redaction on the remote's report.
`lower` and `clone` carry `redactions` when they applied one: `applied` (the hashes this command
applied: the remote reports them applied, and nothing here names their content), `deletion` (as
`redact apply`'s), and `mirror_copy` (a sentence naming `.forklift/mirror.git`, which may hold a
copy exported before the redaction and is never deleted). `redact apply` asks the remote for its
report while some redaction is not applied yet; when it cannot read it, its list carries
`remote_unread` with the reason, and every redaction waiting for the remote stays pending. `redact
record` and `redact apply` carry `mirror_copy` when they applied a redaction. The
`redactions_unsettled` warning says a lower or clone could not apply on the remote's report or
delete the copies, or applied and then did not go through, and names `forklift redact apply`. Both
take history naming content the remote reports applied without fetching that content.

**Schema 28**: a `forklift-server` remote applies redactions. `content_redacted`
(exit 49) is also returned by `clone`, `lower` and `lift` when the remote refuses content whose
redaction it has applied, with the remote's words in `message` and no `details`. `lift` no longer
uploads content the remote reports applied, and taking a head the remote serves is allowed over a
redaction only while the remote reports that redaction pending. A `held` status also carries
`tombstones`, the deleted pallets whose tombstone keeps a head naming the content, each with its
`pallet`, `head` and `path`: a served root keeps such a head, so the redaction cannot apply.

**Schema 27**: a redaction's content is deleted. `redact record`'s result and `redact
apply`'s list carry `deletion` when an applied redaction's object may still be in the store, or
a chunk of one that a deletion cut short still owes:
`deleted` (the redacted objects deleted), `chunks_deleted`, `bytes_freed`, `kept` (each copy kept
with its `hash` and its `holders`, each with a `kind` of `pallet`, `meta_history`,
`adopted_history`, `base`, `parked`, `consolidation`, `pick` or `staged`, the `pallet` or `bay` it
names, and a `description`) and, when the deletion did not run because a lock it needs is taken,
`owed`, the reason: other object-store maintenance is running, another process is using the object
store, or the root is being served (`kept` then lists the held copies a census taken without the
locks found; it is empty, and `owed` says why, when that census could not be taken). `redact
list` never carries `deletion`. Any other failure to delete fails the command, saying what was
already recorded or applied.
`redact record` and `redact apply` are not MCP tools.

**Schema 26**: a redaction has a state. `redact record`'s result and each entry of
`redact list` carry `status`, whose `state` is `applied`, `held` (with the `heads`, each with its
`pallet`, `head` and `path`, and the `meta_pallets` that name it), `awaiting_remote`, `undecided`
(with a `reason`) or, in `redact list` only, `ready`. `redact apply` exists and reports the same
list. `content_redacted` (exit 49) is also returned by a read that needs content a redaction
applied in this warehouse removed (`restore`, `pick`, a `diff` showing changes, `blame` and the
like). Such a refusal carries only `details.hash`, since the read is of an object, not a path. An
audit's `scope` carries `redacted`, the count of absent objects that an applied redaction names;
they fail nothing.

**Schema 25**: `content_redacted` (exit 49) is also returned before anything lands in
the bay: by `load` for a file it would stage, by `park` for a file it would park or restage, by
`lower` for a file the remote's head would write, and by a merge (`consolidate`, `haul`, `lower`,
`lift`'s merge) or `pick` for a file it would write or whose other side it would bring in. These carry
only `details.path` and `details.hash`, since no pallet head was refused.

**Schema 24**: the `head_names_content` error code exists (exit 50): `redact record`
refuses content a user pallet head still holds, with the hash in `details.hash` and every head that
holds it in `details.heads`, each with its `pallet`, `head` and `path`.

**Schema 23**: the `content_redacted` error code exists (exit 49), with the pallet, the
head that was refused, and the path and hash of the redacted content it named in `details.pallet`,
`details.head`, `details.path` and `details.hash`. A `forklift-server` remote refuses a pushed head
naming redacted content with `422`, and so does the AWS head.

**Schema 22**: the `redaction_blocked` error code exists (exit 48), with the meta
pallets whose history names the object in `details.meta_pallets`.

**Schema 21**: the `merge_conflicts` error code exists (exit 47), and `conflict` (exit 4)
gains producers: `consolidate`, `pick`, `haul consolidate`, `shift`, an `undo` of a shift,
`pallet create` at a revision and a merging `lower` refuse with it over changes to tracked files,
naming `forklift park` and the command again.
A `lower` of the current pallet that has diverged from the remote merges the remote's head in,
reporting the outcome `merged` and the merge parcel as `merged`; a conflicting merge refuses with
`merge_conflicts`, its paths in `details.paths`, and leaves the consolidation in progress. A
`lower --repair` over a diverged current pallet merges the repair the same way. A `diverged`
working pallet's `next_step` is now `forklift lower; then forklift lift`.
`git import` reports `tags`, the git tags it recorded, and `skipped_tags`, each one it left out
with why.
`lift` carries `meta_resigned`, the cells (`<pallet> <path>`) it re-signed under the operator's
key when it replayed metadata recorded before trust.

**Schema 20**: `git import` reports no `ignored_git` or `git_already_ignored`, since
it no longer writes an ignore rule for the `.git` folder: every `.git` folder is always ignored.

**Schema 19**: `lower --repair` and `clone --repair` exist. `lower` reports the outcome
`repaired` when it moved the pallet onto a repair of the remote's head, and `lower` and `clone`
carry `repair` (`parcel`, `removed`) when they checked one out. A `lower --repair` over a diverged
pallet refuses as `diverged`, its next step naming the new pallet the repair was stacked on.

**Schema 18**: the `head_not_materializable` error code exists (exit 46). `lower` and
`clone` refuse with it, changing nothing, when the remote's head of the pallet holds an entry named
like the warehouse's metadata folder, which no client can check out.

**Schema 17**: the `warehouse_in_use` error code exists (exit 45). `forklift upgrade`
refuses with it when another process has the warehouse open.

**Schema 16**: the `warehouse_format_older` (exit 40), `warehouse_format_newer` (exit 41),
`warehouse_upgrade_incomplete` (exit 42), `warehouse_upgrade_running` (exit 43) and
`warehouse_lease_missing` (exit 44) error codes exist. A warehouse marker now records the warehouse's
format, and a build refuses any format but its own.

**Schema 15**: the `confirmation_required` error code exists (exit 39). A destructive
command run without `--confirm` while it has something to destroy refuses with it, its preview in
`details`: `restore` that would discard a change, `lower` with a `theirs` resolution, `scope prune`
that would free content, and `office regenesis`, which exited 1 before. `scope prune` loses
`--dry-run`, so its report drops `dry_run`; the preview it replaced is that refusal's `details`.
`restore` and `lower` gain `confirm`, over MCP too.

**Schema 14**: `scope` reports this checkout's scope as `checkout_scope`, not
`materialization_scope`. The same release moves the sparse commands into the `scope` family, so an
envelope's `command` and the MCP tool names change with them: `expand` is `scope fetch` (`expand`
→ `scope_fetch`), `narrow` is `scope narrow` (`narrow` → `scope_narrow`), and `scope-prune` is
`scope prune`, which agents still cannot run. As in every family, the envelope's `command` is the
top-level name, so all four now report `scope`.

**Schema 13**: the `franchise_incomplete` error code is renamed `clone_incomplete`
(exit 30 and its `details` are unchanged), with the command it names. The same release renames
commands, so an envelope's `command` and the MCP tool names change with them: `franchise` is
`clone`, `cherry-pick` is `pick` (`cherry_pick` → `pick`), `kv set|get|unset|log` are `manifest
set|get|unset|log` and `kv list` is `manifest keys` (`kv_set` → `manifest_set`, and so on), and
`haul merge` is `haul consolidate` (`haul_merge` → `haul_consolidate`).

**Schema 12**: the `origin_move_incomplete` error code exists.

**Schema 11**: the `origin_move_pending` error code exists.

**Schema 10**: the `cache_miss` error code exists.

**Schema 9**: `batch_lane` may also be `out_of_time`, when the remote ran out of time for
a batch download and the rest of the command fetched one object at a time.

**Schema 8**: the `pallet_deleted_on_remote` error code exists; `palletize --remote` lists the
remote's deleted pallets as `deleted`, and `palletize` lists this served warehouse's own as
`deleted`; `palletize --delete`/`--restore` with `--remote` report `remote`.

**Schema 7**: the `mirror` command exists; `lift` carries `mirror` when it
mirrored the pallet it lifted (or tried to, and says why it did not); and a mirror run that leaves
a pallet out of step with git fails with `mirror_incomplete` (exit 33), whose `details` carry the
run's report, the same `{url, pallets}` a successful run returns.

**Schema 6**: `franchise`, `lower`, `expand` and `lift` carry `batch_lane`
(`degraded` or `endpoint_absent`) when the remote's batch download stopped being used and the
rest of the command fetched one object at a time; absent when it stayed open. `office
accept-regenesis` says so in its `message` instead. An error document does not carry it.

**Schema 5**: the `staged_upload_discarded` error code exists (exit 32), and a lift
whose commit the remote keeps answering "not ready" fails at a deadline instead of after a fixed
attempt count.

**Schema 4**: a franchise that fails after claiming its directory keeps it and exits
`franchise_incomplete` (exit 30, with `details`), which every other command run there also
refuses with until `franchise` is run again; and a sparse franchise's `--only` path that is not a
directory in the pallet refuses with `only_prefix_not_found` (exit 31).

**Schema 3**: `lower` and `franchise` report a first-contact adoption as `adopted_genesis`, and
the `trust_changed` and `remote_protocol_violation` error codes exist.

**Schema 2**: `history` entries carry `parents` (every parcel's parents, in
stored order, always present — `[]` for a root); the `empty_history` error code exists
(`history` on an unborn pallet); `palletize` list entries carry `head`; the `show`
command reads a file's content at a revision in one call; `diff` accepts the reserved
`:empty` token (either revision) for the empty tree; and `peek` on a binary blob reports
`binary: true` instead of silently mangling the bytes.

### `history --json`

```json
{
  "data": {
    "entries": [
      {
        "parcel": "<hash>",
        "parents": ["<base-hash>", "<other-hash>"],
        "consolidates": ["<base-hash>", "<other-hash>"],
        "actions": [
          { "action": "author", "operator": "<id>", "timestamp": "2026-07-13T00:00:00+00:00" },
          { "action": "stack", "operator": "<id>", "timestamp": "2026-07-13T00:00:01+00:00" }
        ],
        "description": "…"
      },
      { "parcel": "<root-hash>", "parents": [], "actions": [ /* … */ ] }
    ],
    "next": null
  }
}
```

`parents` is always present, in the parcel's stored (canonical, base-first) order — a
root parcel's is `[]`. It is the general graph edge (every parcel, not only merges); the
older `consolidates` field is unchanged and kept for compatibility (present, non-empty,
only on a merge parcel).

`history` on an unborn pallet (nothing stacked yet) fails with `empty_history` (exit 19)
rather than the generic `error` code.

Every action also carries `"trust": "recorded"`: history reads the identity the parcel
itself records (and joins the office off it) without verifying the signature. The
verified counterpart is `query` — same `--class` flag word, different trust tier, and
both commands stamp theirs so a consumer can never mistake one for the other.

### `query --json`

`query` filters parcel history on its signed dimensions — identity class, supervisor,
role, signing key, recorded machine-authorship provenance (`provenance.model`,
`provenance.tool`, `provenance.session`), signed tags (`tag`) — plus parcel-local
facts (dates, description glob, merge-ness, parent count, hash prefix, touched paths).
Identity answers are **verified by default**: the walk prunes only on non-identity
predicates, then resolves the *verified* signer (a real signature check plus the key's
active/revoked status) for every survivor and filters on that — the parcel's own
recorded operator never decides what gets verified. `--recorded` opts into the cheap,
self-declared reading; every answer is then labeled.

Flags AND together; `--where <json>` (or `--where -` for stdin) takes the full
predicate tree for or/not/nesting: combinators `{"all": […]}`, `{"any": […]}`,
`{"not": …}` over leaves `{"field", "op", "value"}`. Operators: `eq`/`ne` (one scalar
value), `in` (an array of values), `matches` (glob `*`/`?` or literal substring — never
regex), `before`/`after` (one RFC 3339 timestamp), `between` (a two-element timestamp
array, inclusive), `touches` (a warehouse path, `path` field only). `null` is a valid
value only where absence is meaningful — `author.supervisor` (`"op": "eq", "value":
null` = "has no supervisor"); anywhere else it is refused. Bounds (refused past them,
exit 18): payload 64 KiB, depth 16, 128 leaves, `in` ≤ 256 values, glob ≤ 256 chars
(the glob bound also applies to `provenance.model`/`provenance.tool` patterns).

Provenance and tags are honest about absence, differently:

* **Provenance is opt-in evidence, not a claim.** A parcel with no provenance entry at
  all matches no `provenance.*` predicate in either direction — `{"not": {"field":
  "provenance.model", "op": "matches", "value": "claude-*"}}` never sweeps up a parcel
  that simply has no provenance recorded. A subject can carry more than one provenance
  entry (e.g. amended); a leaf matches if *any* entry matches, and the report shows the
  newest by record time. If the whole `@manifest` pallet has no head yet (never
  created, or a sparse clone that never fetched it), every `provenance.*` predicate
  reads as unknowable and `scope.provenance_source` says `"meta_pallet_absent"` (vs.
  `"present"`) — an honest empty answer, not an error.
* **A tag is membership.** An untagged parcel plainly does not carry a given tag
  (excluded by `tag eq …`, included by its negation) — only a warehouse with no
  `@tags` pallet at all makes `tag` predicates unknowable, and `scope.tags_source`
  says so the same way `provenance_source` does (`"present"` vs.
  `"meta_pallet_absent"`).

`touches` tests whether the parcel's tree differs from its **first parent's** at a
warehouse path (a file or a directory prefix) — the same diff `blame` already does for
its per-line attribution. A merge parcel is judged by the same rule: if the merge's
own result at the path already matches what its first parent had (e.g. both branches
added the identical content, or the resolution kept the first-parent side), the merge
does not match, even though its *other* parent touched the path on its own line. On a
sparse warehouse, a `touches` predicate whose confirming check needs a tree outside
the fetch scope degrades to unknowable for that parcel (counted in
`scope.out_of_scope`) rather than erroring; a tree missing that the scope says
*should* be present still errors, as tampering rather than sparseness.

```json
{
  "data": {
    "matches": [
      {
        "parcel": "<hash>",
        "author": { "operator": "<id>", "class": "agent", "supervisor": "<id>",
                    "trust": "verified" },
        "signer": { "key": "<key-id>", "operator": "<id>", "class": "agent" },
        "is_merge": false,
        "actions": [ { "action": "author", "operator": "<id>", "trust": "recorded",
                       "timestamp": "…" } ],
        "description": "…",
        "provenance": { "model": "claude-opus-4-8", "tool": "claude-code",
                        "session": "sess-1" },
        "tags": ["v1.2.0"]
      }
    ],
    "next": "<cursor>",
    "scope": { "trust": "verified", "office_asof": "current",
               "walked": 1234, "matched": 12, "out_of_scope": 0,
               "provenance_source": "present", "tags_source": "present" }
  }
}
```

`author.trust` vocabulary: `verified` (live key, signature checks out) |
`signed-revoked` (signature checks out, key revoked — never flattened to verified; the
`signer` block then carries `revocation_reason` and `boundary`) | `unsigned` |
`unknown-key` (signed, key not in the office) | `recorded` (only under `--recorded`). A
parcel without a forge-proof identity (unsigned / unknown key) never matches an
identity predicate in either direction — three-valued honesty, not a guess.

A `signed-revoked` match's `signer.boundary` is `"vouched"` when the parcel sits inside
the revoking key's distrust boundary (the history the revoker vouched for at
revocation time — e.g. `{ "signer": { "key": "<key-id>", "revocation_reason":
"compromise", "boundary": "vouched" } }`), or `"suspect"` when it sits outside that
boundary: a forged backdate, or the key's holder kept signing after the revocation.
`audit` refuses a suspect parcel outright; a read-only query cannot refuse a signed
history it was only asked to read, so this is the loud label instead. It can also read
`"unresolved"`: the parcel is not reachable from any part of the boundary *this* store
holds, and the boundary walk crossed a gap (an absent boundary head, or an absent ancestor
behind one, as in a partial clone whose clone only ever fetched reachable history) that
could have been what vouches for it, so the question cannot be answered here at all. A gap
alone never makes a parcel that a present boundary head vouches for `"unresolved"`; it
stays `"vouched"`. `"unresolved"` must
never be read as `"suspect"` — a parcel that is plainly vouched on the origin would
otherwise look suspicious purely because this clone is incomplete; run the query against
the origin, or fetch the full history, for a definitive answer. Filter on it with a
`where` leaf on `signer.boundary` (`eq`/`in`, values `"vouched"` or `"suspect"` only —
`"unresolved"` is an answer this leaf can produce, never a value it accepts as input).

`provenance` and `tags` are always computed and attached to a match (even when the
predicate never tested them); both are omitted entirely — not an empty object/array —
when the subject carries no provenance entry, or no tags. An omitted `tags` is proof
of "genuinely untagged" only when `scope.tags_source` reads `"present"`; when it reads
`"meta_pallet_absent"` the omission is unknowable, exactly like a provenance omission
under `provenance_source: "meta_pallet_absent"`.

The `scope` block is always present so a partial or unverified pass can never read as a
complete, verified one. `office_asof` is always `"current"`: class/supervisor answers
are as the office records them *today*, not as of each parcel's authoring time. A
missing parcel body errors the whole query (like `audit`) — the parcel spine is never
sparse, so a gap there is an incomplete fetch or tampering.

Cost note: `--limit` bounds the output page, never the verification work — a verified
identity query resolves every phase-1 survivor in its walked scope. Scope the walk (a
pallet argument, `--from <rev>`) to bound work; an unscoped verified identity query
over all of history costs about what `audit` does.

### `pallet list --json`

```json
{
  "data": {
    "current": "main",
    "current_unborn": false,
    "pallets": [
      { "name": "feature/x", "current": true, "head": "<hash>" },
      { "name": "main", "current": false, "head": "<hash>" }
    ],
    "meta": []
  }
}
```

Every pallet in `pallets` carries its `head` parcel hash, `null` for an unborn one (the
current pallet is included in `pallets` even when unborn, rather than only signaled
through `current_unborn`). In a warehouse a server has served, `deleted` lists the pallets
deleted here whose tombstones still stand, each `{ "name", "head" }`; it is omitted when there are
none, as in every warehouse never served.

Token-cheap by default: `stocktake --summary` reports counts only (no per-path lists),
and `diff --json` reports the changed-file set (path + kind) rather than every line —
a program reads specific content by hash when it needs it. `diff` also accepts the
reserved token `:empty` as either revision, meaning the empty tree — the base for
comparing a root parcel (which has no real "before") against a clean slate, so every
file it introduces lists as `Added`. `:empty` can never collide with a real revision:
a pallet/meta-pallet name is restricted to lowercase ASCII letters, digits, `.`, `_`, `-` and
`/`, and a hash prefix is hex digits only — neither grammar can contain `:`.

### `show --json`

`show <revision>:<path>` reads a file's content at a revision in one call — a
program's alternative to resolving a revision, walking its tree and peeking the blob
by hash itself. The argument splits on the *first* `:` (a revision can never contain
one, so the split is unambiguous even when the path does). Its `data`:

```json
{
  "revision": "<the resolved parcel hash>",
  "path": "src/app.rs",
  "hash": "<the tree entry's own object hash: a blob hash, or a recipe hash>",
  "binary": false,
  "content": "…file text…",
  "size": 1234
}
```

`binary: true` means `content` is absent — either the bytes are not text (a NUL byte
anywhere, or the bytes are not valid UTF-8 — both count, and either alone is enough),
or the path is a chunked large file, reported by its recipe metadata instead of being
assembled:

```json
{
  "revision": "<parcel hash>",
  "path": "big.bin",
  "hash": "<recipe hash>",
  "binary": true,
  "size": 104857600,
  "content_hash": "<the assembled file's whole-content hash>",
  "chunk_count": 13
}
```

`peek <hash>` on a blob carries the same `binary` signal, with the same definition —
a NUL byte anywhere, or bytes that are not valid UTF-8, either one enough on its own:
`"binary": true` and `content` is omitted, instead of the pre-fix behavior of silently
mangling the raw bytes through a lossy UTF-8 conversion with no signal that it
had happened.

## Error codes and exit codes

Every failure carries a stable `code` an agent can branch on, and the process exits
with a deterministic status so a script can branch without parsing prose. Five statuses
mean the same for every Lonic tool: `0` success, `1` unclassified failure, `2` usage error,
`130` cancelled by the user, and `128`+n killed by signal n. Every other number is
Forklift's own, and only a consumer that ran `forklift` directly may branch on it; a consumer
classifies a failure by the pair (`tool`, `error.code`).

The full table — generated from the `ErrorCode` enum the binary itself branches on, so
it can never fall behind as codes are added — is
[`generated/errors.md`](generated/errors.md).

The codes and exit numbers are a contract: they get added to, never repurposed. A single
`match` in the head (over `forklift-core`'s `RefusalCode`) maps a refusal to its exit code, so a
new code cannot ship without an exit code wired to it. `empty_history` is the one exception to
that match — a head-only condition `forklift-core` never raises, classified directly in the head
(`crates/forklift/src/output.rs`) rather than through a `RefusalCode`.

A refusal a **remote** raises carries the same code: the server tags its JSON error body with the
stable `code` (see `format/REMOTE_PROTOCOL.md`), and the client classifies it with the same code
and exit code as a local one — so a script branches identically whether the refusal was local or
server-side.

### Trust refusals: `trust_changed`

Every refusal about a remote's trust anchor is one code, `trust_changed` (exit 22), with
`error.details` saying what changed:

```json
"details": {
  "subject": "https://forklift.example.com",
  "current": "1ee9…",
  "previous": "712d…",
  "what_changed": "regenesis"
}
```

- `subject` — the remote, as its URL.
- `current` — the remote's genesis **now**: the value an override must name. `null` when the
  remote declares no anchor at all, or declares a malformed one (the value is not repeated).
- `previous` — the genesis this warehouse holds; absent when it holds none (a `clone`).
- `what_changed` — a closed set, to branch on instead of the message:
  `regenesis` (the new anchor names the held one as its prior; the one override is
  `office accept-regenesis --confirm <current>`), `unrelated` (it does not: another warehouse,
  tampering, or a reset never seen; nothing overrides it. Where a trust reset held here replaced
  the remote's anchor, the remote does not hold that reset, not yet or no longer: the message says
  the remote is behind, and there is no `next_step`), `unexpected` (the remote's anchor is
  not the `--expect` pin or the `--confirm` value), `malformed` (the remote declares an anchor
  whose values are not object hashes, or a re-genesis that adopts no office head; every command
  that syncs with that remote refuses, and nothing overrides it — not a transport failure, so not
  worth retrying; a command that only consults the remote, such as `export git`, may report the
  refusal and go on), `removed` (the remote holds an office but declares no anchor, which an honest
  server never does: its anchor was stripped.
  `lower` and `clone` refuse before anything is fetched, whether or not an anchor is held,
  `lift` refuses before anything is uploaded, and nothing overrides it). A remote with neither an anchor nor an office is one trust was never
  established on, and is not refused; pin it with `--expect` to require an anchor.

`office accept-regenesis --confirm <value>` accepts only when `<value>` still equals the
remote's genesis; any other value refuses with fresh `details`, so an agent re-reads `current`
rather than retrying a stale one. With nothing pending, it succeeds only when `<value>` is the
genesis already held; otherwise it refuses (`unexpected`), so "nothing to accept" never reads as
the value being trusted. Nothing is pending only once the office also verifies against the held
anchor; otherwise it refuses, with or without `--confirm`, as every reader of the office refuses
that office, keeping the code and `next_step` of why. An acceptance stopped after its trust file
write leaves the trust file beside a copy that verifies the office: that refuses `trust_damaged`
with `next_step` `forklift heal`, which puts the trust file back from its copy, after which the
acceptance runs again. On a client, an unborn office names `forklift lower` when the remote holds
it. `clone --expect` and `lower --expect` are checked against the
first response, before anything is fetched or created.

### A misbehaving remote: `remote_protocol_violation`

A remote that answers with something the protocol never produces — a handshake naming a pallet
head that is not an object hash in its canonical spelling (64 lowercase hex characters), a
handshake naming a pallet, a deleted pallet or the default pallet by a name that holds a control
or formatting character, a handshake naming a meta pallet as deleted or as the default pallet, or
a request for its whole bundle answered with part of one — is
refused with `remote_protocol_violation` (exit 23). It is not a transport failure: retrying
gets the same answer, so an agent stops and reports it instead. The message does not repeat the
remote's value.

### A lift whose upload the remote lost: `staged_upload_discarded`

Against a remote where uploads go straight to storage, a lift commits its uploads before it moves
the pallet. When the remote no longer holds one of them — its verifier rejected the bytes, or they
never arrived — the lift is refused with `staged_upload_discarded` (exit 32). The remote's pallet
was not moved, and retrying the same commit can never succeed; running the lift again uploads the
object afresh. A remote that is merely slow to accept an upload is waited for instead, up to a
deadline; running out of it is an unclassified, retryable failure that also leaves the remote's
pallet unmoved.

A first-contact adoption is not a refusal: the command succeeds, reports the genesis as
`data.adopted_genesis`, and writes a `trust_adopted` warning (below) with the same `details`
shape, `what_changed: "first_contact"` and no `previous`.

### A mirror run left behind: `mirror_incomplete`

`forklift git mirror` goes through every mirrored pallet even when one fails. When any was refused
(diverged, layout skew, a mirror repository it did not write), its push failed or raced, or
another run held the mirror, or the run's last write of its roots record failed (one more line of
`error.message`), the command fails with `mirror_incomplete` (exit 33) after the rest went
through. `error.details` is the run's report, the same `{url, pallets}` shape a successful
run returns as `data`: each entry's `status` says what happened to that pallet and its
`message` names the step. A failure before any pallet is tried (no `mirror.url`, a busy or
damaged mirror) is not this code.

### History the anchor does not vouch for: `history_unverified`

A command that adopts a head another store served (`lower`, `clone`, `lift`'s auto-merge,
`mirror`) or one already in the store (`pallet create <name> <hash>`, `haul consolidate`, the `stack` that
completes a conflicted merge) refuses with `history_unverified` (exit 34) when the head's history
does not verify against the trust anchor and office it is judged against: the ones this warehouse
holds, or at first contact the ones the remote serves. Nothing was adopted: no ref moved, no
working file changed, and no anchor, office or meta pallet was installed. The message names the
pallet, the head and why; when a boundary parcel the verdict needed could not be fetched, it says
so too. `next_step` says to audit the history where it came from, except where the command fetched
it from a remote in the same run, that remote's handshake served no anchor, the history was judged
against the anchor this warehouse holds, and no boundary parcel was missing: then the message ends
"The remote holds no trust anchor of its own." and `next_step` names the way on (a wrong
`remote.url`, a new clone for an anchor made here that never reached the remote, or a removal to
report). A `clone` reports it as `clone_incomplete` with
`details.cause_code: "history_unverified"`; a `mirror` reports it as that pallet's `failed` entry.

### Catching up: `behind`, `remote_ahead`, `diverged`, `target_not_covered`

Four codes name what has to be caught up with before an operation can go through. The code names
the condition; `next_step` describes the remedy at this site, so an agent branches on the code
and follows the step.

| code | exit | condition | `next_step` |
|---|---|---|---|
| `behind` | 26 | this bay's base is behind its pallet's head: another bay or process moved the pallet. Raised by every command that moves the bay's pallet (`stack`, `deliver`, `consolidate`, `pick`, `haul consolidate`, `lower`, `lift`'s auto-merge, a consolidation's completion) | `forklift shift <pallet>`; a refusal mid-merge names aborting the merge first |
| `remote_ahead` | 28 | the remote's pallet holds parcels this warehouse has not lowered: its head is unknown here, descends from the local head, or moved since this client read it (the `409` of a ref update). It does not promise this side holds nothing new; `lower` then fast-forwards or merges | `forklift lower` |
| `diverged` | 5 | the local pallet and the remote's each hold parcels the other lacks. `lift` reports it when it did not auto-merge (an overlap, an unclean warehouse, or its retry bound); `lower <pallet>` reports it for a pallet the bay is not on, and a bare `lower` merges instead | for a working pallet: `forklift lower; then forklift lift`, or for a named lower `forklift shift <pallet>; then forklift lower`; for a meta pallet with replay rules: `forklift lower`. The office and other meta pallets diverge as an unclassified error, reconciled by hand |
| `target_not_covered` | 27 | `deliver` would undo changes on the target that the draft never consolidated | `forklift consolidate <target>` |

`diverged` used to be described as a remote ref moving under a lift. That case is now
`remote_ahead`, and `diverged` means only a true divergence.

### A pallet this warehouse does not hold: `pallet_not_found`

`shift`, `consolidate`, `audit` and `haul open` (its target, and a source other than the current
pallet) refuse a pallet name this warehouse holds no ref for with `pallet_not_found` (exit 29). The
remedy depends on where the pallet might be: with a remote configured, `next_step` is
`forklift lower <name>`, which brings the remote's pallet in without moving this bay; without
one it is `forklift pallet create <name>`. A missing meta pallet names `forklift lower` (which syncs
the remote's meta pallets) with a remote, `forklift pallet list --all` without one. `lower <name>` for
a pallet the remote does not have refuses with the same code before writing anything, naming
`forklift pallet list --remote`; a bare `lower` of a current pallet the remote does not have names
`forklift lift`.
`forklift pallet list --remote` lists what the remote holds, so an agent can tell the two apart
before acting.
A pallet the remote deleted is the exception: `lower <name>` still refuses with
`pallet_not_found`, but says it was deleted and names `forklift pallet restore <name> --remote`.

### A pallet the remote deleted: `pallet_deleted_on_remote`

A `lift` that would re-create a pallet the remote has only as a tombstone refuses with
`pallet_deleted_on_remote` (exit 35) before uploading anything. `next_step` is
`forklift lift --recreate` when the local head descends from the head the tombstone keeps, and
`forklift pallet restore <name> --remote` otherwise. The remote raises the same code, with
the restore as `next_step`, when a creation of a deleted pallet does not acknowledge its tombstone
or does not descend from it, and when a ref update or delete finds its pallet deleted.

### Content a cache could not fetch: `cache_miss`

A warehouse cloned with `--cache` holds some content by hash alone, and a command that reads
such content fetches it from the warehouse's origin as it reads. When the origin cannot be reached,
answers as an unavailable server (`502`, `503` or `504`; a `503` with `Retry-After` once it has
been waited out), or keeps throttling, the command refuses
with `cache_miss` (exit 36), naming the object in `message`. `next_step` names the origin: running
the same command again once it can be reached is the way out. Not every command keeps the code
yet: one that reads the content inside a step of its own can fail with a plain error instead,
whose message says the same and names the origin. What a command fetched before it refused stays
in the cache; a command that only reads, such as `show` or `diff`, changes nothing else. A command
that changes the bay, such as `shift`, does not yet fetch everything it needs before it starts, so
it can refuse partway through, with part of its change made.

A remote that answers but does not hand the object over, or a configured remote that is not the
origin, is a plain failure, not `cache_miss`: running the command again would not help.

### A move of the origin that has not finished: `origin_move_pending`

Moving a partial warehouse (`--only` or `--cache`) to another origin records that the move has begun
before it talks to the new server, and clears that record only when the move has finished or been
abandoned. While it stands, every command that would talk to a remote, or change what the move
checks (the heads this warehouse depends on its origin for, and the content it holds by hash alone),
refuses with `origin_move_pending` (exit 37). A command refused up front changes nothing; one whose
write was refused partway, because the move began while it ran, keeps what it did before that write.
`next_step` names `remote move` with the server the move was going to, which finishes the move, and,
while the move has not yet started rewriting the origin, `remote abort`, which abandons it. A
record of a move that cannot be read is refused the same way, as a move that may have started
rewriting, and `next_step` names `remote move <url>`, since the record no longer says which server
the move was going to. Stacking and commands that only read this warehouse still run. A second
`remote move`, or a `remote abort`, while a move is running refuses with the same code.

### A new origin that lacks content: `origin_move_incomplete`

`remote move` checks the new server before it rewrites anything: its history, its pallets' and its
tombstones', must reach every object this partial warehouse lacks and relies on its origin for.
When it does not, the move refuses with `origin_move_incomplete` (exit 38) and leaves the origin and
`remote.url` where they were. It clears its record, unless it was finishing a move that had already
started rewriting the origin: that one still stands, and the message says so. The parcels and signatures it fetched to look
stay, and change nothing a command reads. `next_step` says to copy the old origin's warehouse to the
new server, on the server's side, and run the move again. `details.missing` lists the objects not
found, sorted, up to the first thousand, and `details.missing_count` counts them all; the message
names the first ten.

Content the new server's host withholds is not held there. When the previous origin answers and
does not withhold some that this warehouse relies on, the move refuses with the same code: `details.withheld` lists
it, up to the first thousand, each as `hash` and the host's `statement`, `details.withheld_count`
counts it, and `details.missing` is empty. `next_step` says to keep the previous origin while it
does not withhold that content.

```json
"details": {
  "missing": ["3f0c…", "9ab1…"],
  "missing_count": 2
}
```

### A destructive command left unconfirmed: `confirmation_required`

A command that destroys what this warehouse cannot get back (working-tree changes, content held
only here, the trust guarantee) shows what it would destroy and changes nothing unless it is given
`--confirm`. Run without it while there is something to destroy, it refuses with
`confirmation_required` (exit 39); with nothing to destroy it simply runs. `lower` is the one
exception: it refuses whenever a resolution names `theirs`, before the remote is asked, since an
accepted `theirs` drops the local side; so its refusal says that `theirs` was named, not that
something would certainly be lost. `details` is the preview, shaped by the command:

| Command | When it refuses | `details` |
|---|---|---|
| `restore` | a file it would overwrite differs from what is staged | `{path, discards}`: the path (relative to the warehouse root) and every file whose change it would discard |
| `lower` | a `--keep` resolution takes `theirs` | `{theirs}`: each `@<pallet>:<path>` whose local changes it would drop |
| `scope prune` | the prune would free content | the `scope prune` report, with `freed` 0 and `would_free` counting what it would free |
| `office regenesis` | always | `{genesis, office_head, operator}`: the anchor it would replace and the operator the new root is for |
| `office accept-regenesis --confirm` | the remote's office history does not reach this warehouse's office head, and `--drop-office` does not name that head | `{genesis, office_head}`: the genesis being accepted and the office head that would be dropped |

`next_step` says to check the preview, then run the same command with its confirmation: `--confirm`,
or for `office accept-regenesis`, `--drop-office` (below). An agent should put the preview in front
of the person it works for and add the confirmation only on their say-so: the refusal exists so
that a person sees what goes. `office accept-regenesis` differs: its `--confirm`
takes the genesis it accepts, a remote whose anchor changed refuses with `trust_changed`, and the
step past this refusal is `--drop-office <office_head>`, which proceeds only when it names exactly
that head.

### An unfinished clone: `clone_incomplete`

A `clone` that fails after it has claimed its directory — a dropped connection, a full disk,
a path the working tree cannot hold, or a kill — keeps the directory with everything it fetched and
exits `clone_incomplete` (exit 30). Every other command run in that directory, `heal` and
`audit` included, refuses with the same code before it takes any lock, so one code means one
thing: this directory holds a clone that has not finished. Running the same `clone` again
resumes it: the verified objects are kept, everything else is rebuilt, and `--pallet` and `--only`
may change. An omitted `--token` reuses the one the first attempt was given, and the trust anchor
the first attempt saw (or its `--expect` pin) stays enforced.

```json
"details": {
  "directory": "/work/clone",
  "remote": "https://forklift.example.com",
  "cause_code": "error",
  "retry": "unknown"
}
```

- `remote` — `null` when the clone's record cannot be read.
- `cause_code` — the code the failure would have had on its own (`error` when it had none);
  `null` when no attempt has failed yet (one is still running, or was killed).
- `retry` — what to do next, `null` with `cause_code`:
  - `same` — a transient failure (a timeout, a server error): run the same command again.
  - `unknown` — anything else: run the same command again. When an attempt fails again in the
    same part of the clone with the same code and stores nothing new, it is reported as
    `change` instead, so an agent never loops on a failure that makes no progress.
  - `change` — the same command fails the same way (`remote_protocol_violation`,
    `only_prefix_not_found`): change `--only` or `--pallet`, or delete the directory.

`next_step` spells out the command. A sparse clone's `--only` path that names no directory in
the pallet is the cause `only_prefix_not_found` (exit 31 where it is raised on its own).

### Custom metadata that changed on both sides: `meta_conflict`

`lower` reconciles a diverged meta pallet (`@kv`, `@tags`, `@manifest` or `@haul`) path by
path: changes to different paths replay onto the remote's and are lifted. When the same path
changed differently here and on the remote, nothing is lifted for that pallet and `lower`
refuses with `meta_conflict` (exit 24). The working pallet
still lowers; only the conflicted meta pallets wait. `details` names every conflicted path and
both sides of it, and the working pallet that lowered with its new head:

```json
{
  "pallets": [
    { "pallet": "@kv",
      "conflicts": [
        { "path": "<subject>/<key>",
          "ours":   { "value": "amber", "signer": "<key id>" },
          "theirs": { "value": "red",   "signer": "<key id>" } }
      ] }
  ],
  "lowered": { "pallet": "main", "head": "<hash>" }
}
```

A side without `value` removed the key. Rerun `lower` with one `--keep @<pallet>:<path>=ours|theirs`
per path, both exactly as `details` names them (`--keep @kv:<subject>/<key>=theirs`), and `--confirm`
if any keep takes `theirs`. The pallet
keeps its `@`; a bare `kv:` is refused. `theirs` on a bare `<subject>` resolves every key under
it. A keep that names no conflict, or a pallet that did not diverge, is refused rather than
ignored, so a stale resolution never applies to a later conflict.

## Structured conflicts

`forklift conflicts` lists the files an unresolved consolidation or pick left in conflict.
With `--json`, each file's three sides are **content addresses** — blob hashes a
resolver fetches (`forklift store peek <hash>`) and diffs, instead of parsing marker soup:

```json
{
  "data": {
    "conflicts": [
      { "path": "f.txt", "markers": true,
        "base": "<hash>", "ours": "<hash>", "theirs": "<hash>" }
    ]
  }
}
```

A whole-file or binary conflict has `markers: false` and no sides. An empty list is a
valid answer — nothing to resolve — not an error.

## Progress events

A program that runs a long Forklift operation can watch it on a channel of its own,
separate from stdout. Open a pipe (or a FIFO, or a socket), leave its write end open in
the child at some fd number above 2, and put that number in the environment:

```sh
PULT_EVENTS=7 forklift store compact --json 7>events.fifo
```

Forklift writes one event per line to that fd. Two verbs appear:

| Line | Meaning |
|---|---|
| `status <phase>` | The operation entered a new phase. |
| `progress <0-100\|?> [text]` | How far the current phase has got, as a percentage, or `?` when the total is unknown. The optional text names the item or the count reached. |

Forklift never writes `step`: it always runs inside someone else's channel and leaves step
counting to whoever owns it. A reader should ignore any verb it does not know and any line it
cannot parse.

These commands report today, with these phases:

| Command | Phases |
|---|---|
| `compact` | `Collecting objects`, `Packing objects`, `Removing packed originals` |
| `lift` | `Fetching history` (only when it merges first), `Finding objects to lift`, `Uploading objects`, `Committing staged objects` (only against a staging remote), `Updating the remote` |
| `lower` | `Fetching history`, `Writing files`, `Rebuilding the inventory` |
| `git import` | `Converting commits`, `Publishing objects`, `Building the inventory`, `Recording tags` (only when there are tags to record) |

Phase names are for display. Treat them as text, not as an API to branch on.

**The variable.** `PULT_EVENTS` must be bare decimal digits naming an fd above 2 that is open
for writing and is a pipe, FIFO or socket. Forklift checks this at startup, before it opens any
file of its own. Anything else is ignored without a message, and the command runs as if the
variable were unset: an empty or non-numeric value, a sign or whitespace, 0, 1 or 2, a closed
fd, a regular file, a terminal, or a read-only end. So an fd inherited by accident is never
written to, and stdout always stays the one `--json` document. Whatever a numeric value above 2
names, accepted or not, is made close-on-exec, so it is not passed on to anything Forklift runs.

**Ordering and loss.** Events arrive in the order they happened. Emitting never blocks, slows
or stops the operation: a small queue sits between the operation and a dedicated writer, and
when the reader falls behind the queue coalesces instead of waiting.

* A progress replaces the newest queued progress, if that one has not been written yet and
  its value is no greater than the new one. `?` replaces only `?`.
* A status replaces a queued status that has not been written yet, so a phase with nothing
  reported in it can be skipped.
* When the queue is still full, the oldest entry is dropped.

Within a phase, a percentage never goes down. It starts again from a lower value only after a
`status` naming the new phase, and even that ordering is best-effort if entries had to be
dropped. Repeats of the same percentage are thinned to at most ten a second. A report held
back this way is not lost: it goes out with the next report, before the next `status`, or
when the operation ends. Until then the text you are showing can lag behind the work, for
as long as the operation stays quiet.

**Lines.** Each line is at most 512 bytes, newline included: the smallest write POSIX
guarantees is atomic on a pipe, so a line never interleaves with another writer's. Longer text
is cut on a character boundary. Control characters, the Unicode line and paragraph separators,
and bidirectional formatting characters are replaced with spaces. Event text never
carries credentials. Per-item text such as a file path goes on `progress` lines, never on
`status`.

**A reader that goes away** costs the operation nothing. Writes that fail stop the channel,
and the operation finishes and exits normally. It is not killed by `SIGPIPE`, whatever the
parent's signal disposition. On macOS this takes a setting on the channel itself:
`F_SETNOSIGPIPE` on a pipe or FIFO, `SO_NOSIGPIPE` on a socket. Both settings belong to the
shared pipe or socket, not to Forklift's descriptor. Once you hand Forklift the channel, any
process writing to it, yours included, gets `EPIPE` instead of `SIGPIPE` when the reader is
gone, even after Forklift exits.

**The channel is Forklift's alone.** Forklift removes `PULT_EVENTS` from its environment and
marks the descriptor close-on-exec, so nothing it runs (the per-call `forklift` processes of
`forklift mcp`, `git` during `git import`) writes to the channel or keeps it open. At exit, Forklift gives the writer up to 200 ms to deliver what
is still queued, then exits anyway.

The channel exists on macOS and Linux. On other platforms the variable is ignored.

## `forklift mcp` — the MCP server

`forklift mcp` runs a Model Context Protocol server on stdin/stdout (newline-delimited
JSON-RPC 2.0). Point an MCP client — an AI coding tool — at it, with the warehouse as
the working directory. It implements `initialize`, `tools/list` and `tools/call`.

Each tool re-invokes `forklift … --json` and returns its envelope, so the tools speak
the exact structured output above (and inherit the warehouse lock and exit-code
taxonomy). The tool result's content is:

* the envelope, as the first text item;
* then each stderr line that is a [warning document](#--json), one text item each, in
  order. Other stderr is not forwarded.

A failure document (`ok: false`) comes back as an MCP tool error (`isError: true`)
carrying the error envelope — the agent sees the stable `code`/`next_step`, not a crashed
session. `isError` follows `ok`, not the exit status. A run that left no document at all,
for example one killed by a signal, is always an error. Its first item names how it ended
(`forklift left no result document: it was killed by signal 9.`), then quotes the last
4 KiB of whatever it wrote to stdout and, warnings aside, to stderr, so a crash's own
account of itself is not lost.

The server ignores `SIGPIPE`: a client that stops reading ends the server once the call
in progress has finished, instead of killing it, and that call's `forklift`, mid-run. That is
the end of the connection, as stdin closing is: the server exits with status 0 and writes
nothing to stderr.

Requests are answered one at a time, in the order they arrive.

**Progress.** A `tools/call` whose request carries `_meta.progressToken`, a string or an
integer, gets `notifications/progress` for that token while it runs. Any other token is
treated as none. The server hands the call a
[progress-events](#progress-events) channel of its own and turns the events into
notifications:

* `total` is never sent. An operation can start a phase over, and a fraction sent before
  that would have reported the whole operation done.
* `progress` is 100 × the number of resets seen + the event's percentage, where a reset is
  a percentage lower than the previous one. Each new phase therefore raises the value
  instead of rewinding it. Read it as a strictly increasing tick, not a fraction.
* `progress` strictly increases. An event that would not raise it is still sent if it
  brings new text, at the last value plus 1/4096; otherwise it is dropped. Those steps
  stop short of the next whole value: at most 4095 of them follow one, so the value keeps
  meaning 100 × resets + percentage. Text that names no new phase may use only 2047 of
  them, so a new phase is still reported after a long run of text; past either limit, text
  is dropped until the value rises.
* `message` carries the phase, the percentage and the event's text
  (`Packing objects: 40% …`), and is sent only when the negotiated protocol is
  `2025-06-18` or later, the first version that has the field. A version that is not a
  `YYYY-MM-DD` date counts as earlier. Before that version, only events that raise the
  value are sent.
* At most one notification goes out every 100 ms while the call runs, plus one when it
  ends, which can follow the previous one sooner. What arrives in between is folded into
  the next one: the highest value and the newest text.
* Every notification for a call is written before that call's response, never after.

Only `compact`, `lift` and `lower` report progress. Other tools send no notifications,
and progress needs macOS or Linux, as the channel does.

The tools are **generated from the CLI**: every command path is a tool named for it, joined
by `_` (`tag create` is `tag_create`, a family run bare is its own name, such as `bay`), unless
it is on a short list of commands a person runs (setup, trust administration, host concerns and
meta). A combination of arguments no agent passes is refused, and the tool's description
names it. A tool's description is the command's one-line and
long descriptions, and its arguments are the command's: an
option by its long name with `_` for `-`, a positional by its name. The list, with every
argument and the commands left out and why, is
[`docs/generated/mcp-tools.md`](generated/mcp-tools.md); CI fails when it falls behind the CLI.

Each tool's `inputSchema` is closed (`additionalProperties: false`), and the server enforces it:
a `tools/call` whose `arguments` are not an object, name an argument the tool does not declare,
give a declared one the wrong type, or leave out a required one is refused with JSON-RPC
`invalid_params` rather than run with the argument dropped. A `null` value counts as the
argument omitted. The arguments become the command's own: an option as `--name=value` and a
positional after `--`, so no value is ever read as an option.

A message whose JSON names a key twice in one object, at any depth, is refused with JSON-RPC
`invalid_request` (-32600) and never acted on. A JSON reader that keeps the last spelling would
otherwise read, for example, a `query` predicate `{"all": [<filter>], "all": []}` as one that
matches everything. A notification refused this way gets no reply, like any other notification.

**Pagination:** `history` reads in pages — pass `limit`, and the result's `data.next`
cursor back as `after` for the following page (absent once exhausted). This is the
agent-facing counterpart of the CLI's pager (agents get a cursor, never a pager).

**Provenance is transport-derived, not self-reported.** For `manifest_provenance`
the server sets the `tool` from the connection's `clientInfo` (the harness that drove the
model) and mints the `session` itself — overriding anything the agent passes, so a model
cannot fabricate its own `tool`/`session` in the tool-call arguments. That is why those two
fields are **not** in the tool's schema. `model` stays the agent's attestation: MCP carries
no model identity, so nothing at the transport can supply or verify it. As always the entry
is *signed*, so who recorded it is forge-proof; the transport-derivation just removes the
model's own output from the `tool`/`session` it can't be trusted to report about itself.

`bay` **is** a tool, despite managing a host working directory: an
orchestrator agent creating task-scoped sandboxes for sub-agents over MCP is how it uses
`bay`. Every bay operation is non-destructive — `bay_add` refuses onto a non-empty directory,
`bay_remove` only deletes forklift's own bookkeeping, never the materialized files.

Example session:

```
→ {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}
← {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"forklift","version":"…"}}}
→ {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"stocktake","arguments":{"summary":true}}}
← {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"{…forklift envelope…}"}],"isError":false}}
```

## Notes for implementers

* Nothing but the envelope (or the MCP protocol messages) reaches stdout under
  `--json` / `mcp`. Progress chatter is suppressed; the result is a single document.
  Machine-readable progress goes on the `PULT_EVENTS` channel instead (see
  [Progress events](#progress-events)).
* Human output is untouched by all of this — the same commands print prose without
  `--json`, byte-for-byte as before.
* A program that dials a remote can pass its bearer token in `FORKLIFT_REMOTE_TOKEN` rather than
  in argv (`clone --token`) or a configuration file. It outranks `remote.token`, a `--token`
  outranks it, and nothing writes it down. Set but blank, holding a control character, or not valid
  Unicode, it is refused with the generic `error` code (exit 1) naming the variable.
* A mutating command that triggers background auto-maintenance (git's `gc --auto`
  equivalent — see `maintenance.auto`) can leave a durability taint standing if that
  maintenance's own directory sync fails, even though the command's own work already
  succeeded (`ok: true`, exit 0). That case is surfaced on **stderr** — never stdout, so the
  one-document invariant above still holds — as a single-line JSON object:
  `{ "lonic_json": 1, "tool": "forklift", "warning": "durability_taint", "message": "…", "next_step":
  "Run \"forklift heal\" …" }`. A script or agent that wants to catch this should also read
  stderr, not just check the exit code; the taint is enforced regardless on the very next
  command's entry-heal chokepoint (`durability_taint`, exit 21) until `forklift heal`
  resolves it.
* A `clone` or `lower` that adopts a remote's trust anchor on first contact writes a
  `trust_adopted` warning to the same channel, with `details`
  `{ "subject": "<url>", "current": "<genesis>", "what_changed": "first_contact" }` — see
  [Trust refusals](#trust-refusals-trust_changed). `lower` writes it as soon as the anchor is
  adopted, since the adoption stands even if the pull then fails; `clone` only on success,
  since a failed clone removes the warehouse it adopted into.
* A `lower` that adopts a remote's trust anchor on first contact, or an `office accept-regenesis`,
  writes a `pallets_unvouched` warning to the same channel when the anchor does not vouch for the
  history of a pallet this warehouse already held, or that history could not be read to judge it, with `details` `{ "pallets": ["<name>", …] }`.
  Those pallets stay as they are; a take of their history into another pallet is refused
  (`history_unverified`). The command's own result stands and its exit code is unchanged.
* A `lower` that adopts a remote's trust anchor on first contact writes a `meta_unvouched` warning to
  the same channel when the anchor does not vouch for a meta pallet's head this warehouse already
  held (metadata recorded unsigned before the remote enrolled), with `details`
  `{ "pallets": ["@<name>", …] }`. The metadata stays as it is; a lift of it to that remote re-signs
  the operator's own cells under their key (`meta_resigned`) and refuses any other operator's. The
  command's own result stands and its exit code is unchanged.
* A `lift`, `lower` or `clone` whose remote head could not be added to the warehouse's
  held-heads record (`.forklift/held-heads`, the remote heads it lifted to or was served by a lower,
  up to date or ahead included, or a clone) writes a `held_head_unrecorded` warning to the same channel; `message` names the cause. The command's own
  result stands and its exit code is unchanged.
* A `lift` (or a `lower` replaying a meta pallet) that could not read, or send to its remote's
  digest intake, a withheld recipe the remote has no chunk-list digest for writes a
  `withheld_intake_failed` warning to the same channel, one per recipe, from any of the pallets it
  lifts, whether or not the command succeeds; `message` names the cause. The lift's result
  and exit code are its own. The next lift that carries new history sends the recipe again; one
  that finds the remote up to date sends nothing.
* A `scope prune` or `evict` whose remote could not answer which recorded heads of a pallet it still holds
  (a server too old to know the check answers `404`; a busy one answers `unknown`) writes a `holds_unanswered` warning to the
  same channel, with `details` `{ "pallet": "<name>" }`; `message` names the cause. The command frees
  only what the remote's current heads allow; its result and exit code are its own.
* A `lower` or `clone` that could not apply the redactions its remote reports applied, or could not
  delete the copies of applied content, writes a `redactions_unsettled` warning to the same channel;
  `message` names the cause and `next_step` names `forklift redact apply`, which finishes either.
  The command's own result stands and its exit code is unchanged. Both apply what the remote
  reports applied before writing a pallet's head, and do not fetch that content: a `lower` leaves
  out only what it applied, and a `clone` that could not apply one is refused with
  `content_redacted`. A `lower` or `clone` that then fails, or a `lower` whose meta pallet failed
  or conflicted, deletes no copies and warns with this code, naming the redactions it applied.
* The same stderr channel also carries a maintenance warning, in the same shape:
  `{ "lonic_json": 1, "tool": "forklift", "warning": "maintenance_unavailable", "message": "…", "next_step":
  "Resolve the reported cause; …" }`. It means background auto-maintenance could not even decide
  whether it was **due**, so nothing was attempted. The commonest cause is a configuration file
  that does not parse, but the same decision also scans the object store, so
  an I/O error there reaches this code too — read `message` for which, and do not assume the
  condition is permanent. Unlike the taint above nothing enforces it later — the store just stops
  being packed — so a script that ignores stderr will never learn about it from any other
  surface. Every stderr warning carries these five fields (`lonic_json`, `tool`, `warning`,
  `message`, `next_step`), and may carry an optional `details`; `warning` is the code to switch
  on. Read stderr line by line and keep only the lines that parse.
