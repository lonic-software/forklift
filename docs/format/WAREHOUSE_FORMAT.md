# Warehouse format

A warehouse records one format number in its marker, and a build reads exactly one format,
`WAREHOUSE_FORMAT`. The number covers everything a warehouse and its bays keep on disk. Format 1 is
the first format, so nothing before it upgrades: a warehouse made before formats existed is made
again.

## The marker

`.forklift/warehouse` is a [state record](STATE_RECORD_FORMAT.md) of kind `warehouse`, version 4:

```text
/forklift-warehouse 4
format 1
full
digest <blake3 of every byte before this line, in lowercase hex>
```

| Entry | Meaning |
|---|---|
| `format N` | The format the warehouse is in. Decimal, with no leading zero. |
| mode word | What the warehouse holds. A build judges this word only at its own format. |
| `upgrading M S` | Optional: an upgrade to format `M` is under way, with `S` steps done. |
| `digest H` | Always last. A marker whose digest does not match its bytes is damaged, never read. |

`.forklift/warehouse-copy` holds the same bytes. Every write replaces the copy first and the marker
second, each atomically and synced, so at every instant at least one of them is whole. A build reads
the marker if it is whole and the copy otherwise; when the two differ, or one is missing or damaged,
the next open of the warehouse rewrites the stale one from the one it read. A file that cannot be
read (a folder in its place, a permission the build lacks, an I/O error) is stood in for the same
way, but never rewritten. A folder is a warehouse when either file is whole. Only when both are missing
is it refused as not a warehouse. One that is damaged, with no whole twin, is refused as damaged; one
that cannot be read is refused with the error that stopped the read. Neither is ever answered with
`prepare`. A version-3 marker, from before the marker carried a digest, is refused with its own
message: the warehouse is made again.

This framing is frozen, so any future build can read any marker well enough to refuse it correctly.
So are two others. A bay's redirect is frozen because re-creating a bay would destroy its parked
parcels, staged inventory and any consolidation in progress. The franchise record of an unfinished
clone is frozen because a clone does not pass the gate: it names the format that wrote it first, and a
resume at another format discards any bundle it kept.

## The gate

Deciding that a folder is a warehouse takes any format. Judging the format is a separate step, taken
when a warehouse is opened, including through a bay, and by `prepare`, which would otherwise add
pieces of its own format under another number.

| Marker | Refusal | Exit | Way out |
|---|---|---|---|
| `upgrading` present | `warehouse_upgrade_incomplete` | 42 | Run the upgrade again, with a build that reads the target format. If this build would finish it but does not upgrade the format it started from, `warehouse_format_older` (40): make the warehouse again. |
| Older than this build | `warehouse_format_older` | 40 | Run the upgrade; for a format older than any the build upgrades, make the warehouse again. |
| Newer than this build | `warehouse_format_newer` | 41 | Update the binary. Upgrades are one-way. |

A `--warehouses` server answers `409`, with no `Retry-After`, for such a warehouse and serves the
others. A running upgrade leaves the same `upgrading` marker as a stopped one, and only its exclusive
hold on `format.lock` ([the lease](#the-lease)) tells them apart: while an upgrade holds it, the
server answers `503` with `Retry-After` instead. No warehouse can
reach the first or third row without a hand-edited marker until a second format exists.

## The upgrade

`forklift upgrade`, run anywhere in the warehouse's own working tree, and `forklift-server upgrade
--root <root>` upgrade a warehouse in place. Each is dispatched before the gate and opens the warehouse
itself:

1. A bay is refused with the warehouse to run it in, since a bay is upgraded with its warehouse. An
   unfinished clone is refused too (`clone_incomplete`); running the clone again finishes it in the
   new build's format.
2. It takes the [lease](#the-lease) exclusively with a try. If anything holds it, the upgrade refuses at
   once (`warehouse_in_use`, exit 45): every other command, a server serving the warehouse, a bundle
   or a gc.
3. It moves one format at a time. Before the first change it records `upgrading F+1 0`, by replacing
   the marker atomically, so a crash leaves every other command refusing the warehouse.
4. It runs that format's steps in order. A step is recorded done only after it returns, which is after
   its writes are synced, so a step can be run again after a crash and must be idempotent. The steps
   are given the forklift folder and the state folder of every bay.
5. It records `format F+1` with no upgrade, and takes the next format until it reaches the one it reads.

Run again after a crash or a failed step, the upgrade resumes at the first step not recorded done. Steps
run with the warehouse as the storage root (the CLI also changes into the warehouse root), and a step
that spreads work over threads enters that root on each. The mode word is kept, unless a step rewrites
it.

What it cannot carry it refuses, changing nothing:

| Marker | Refusal | Exit | Way out |
|---|---|---|---|
| In the build's format | none | 0 | Nothing to do. |
| Older than any format the build upgrades | `warehouse_format_older` | 40 | Make the warehouse again. |
| Newer than the build | `warehouse_format_newer` | 41 | Update the binary. |
| `upgrading` to a format newer than the build | `warehouse_upgrade_incomplete` | 42 | Update the binary, and run its upgrade. |
| Steps done, but the mode left is not one the build reads | `warehouse_upgrade_incomplete` | 42 | Update the binary to one whose upgrade reads that mode; the upgrade stays on record and it resumes there. |

Format 1 is the first format, so the chain this build carries is empty, and nothing older than format 1
is ever upgraded.

## The lease

`.forklift/format.lock` is an empty file that `prepare` creates and Forklift never deletes. Every
process that opens a warehouse takes a kernel lock on it, shared, before reading the format, and
holds it until it exits. A server holds it for as long as it serves that warehouse. An upgrade takes
it exclusively with a try, and refuses if anyone holds it.

- A process that finds it held exclusively refuses at once (`warehouse_upgrade_running`, exit 43).
- It is opened read-only, so a warehouse that cannot be written can still be read.
- If it is missing it is made again. If it cannot be made, the open refuses
  (`warehouse_lease_missing`, exit 44).
- A process that dies releases it, so there is nothing to clean up.
- Deleting it while another process holds it defeats the lease. That is tampering, not a case Forklift
  defends against.

**A warehouse being upgraded must not be in use from another machine.** Whether kernel locks hold on a
network filesystem is unverified, and read-only locking has only been run on macOS.

## The AWS head

The AWS head has its own format number and its own chain, since what it keeps is DynamoDB items rather
than files. Each warehouse records its format in one item, `entity = "format"`, in its own partition.
Its `state` is the format number, or `N>M owner step until` while an upgrade from `N` to `M` holds
it: `owner` is the run's token, `step` how many of that migration's steps it has done, and `until`
its lease, a time in whole seconds since the Unix epoch until which the run promises to be alive.
`forklift-aws-upgrade` sets the lease past its wait, by 600 seconds, when it marks or takes over a
warehouse, and renews it by 600 seconds at each step it finishes. Before it stops with an error
after it wrote, or tried to write, its mark, it first takes away the failed write's condition: over
the state that write expected, it writes its own mark with the lease set to the current time. Once
that is taken, no attempt of the failed write can land later. After a failed step, advance or stamp, that state is the
mark the run holds. After a failed marking or takeover, it is the state the run found, so the run
writes it only when the store could not confirm the failed write's fate: a write the store answered
as busy or failed wrote nothing, and the warehouse is left as it was. When that first write is not
taken or fails, the run then sets to the current time the lease of the mark the failed write wrote.
An unconfirmed marking therefore leaves the warehouse marked with a lapsed lease even when the
marking itself never landed. A run that dies without returning, or whose closing writes fail and
leave the failed write's condition in place, leaves its lease to run out. A state is parsed
strictly: one that does not print back to the same text, the four-field mark of earlier versions
included, is one the deployment cannot read.

Every request reads that item strongly consistent before anything else, and is refused unless the
state is exactly the format the deployment reads. A refusal is a `503` with `Retry-After` only while
the lease is live (later than the deployment's clock) on an upgrade step this deployment's own chain
does, since that refusal ends by itself; every other refusal is a `409` with no `Retry-After`, which
waiting is not known to end. A refusal at the start of a request says nothing in the warehouse was
changed. A write inside a request gates again before it commits; a refusal there says the request
stopped before that write and that what it wrote before then stays, and carries no `Retry-After`,
so the live lease there is a `503` without it:

| State | The request | Way out |
|---|---|---|
| The deployment's format | is served | Nothing to do. |
| Absent, and nothing stored in the warehouse | is served; its first write records the format | Nothing to do. |
| Absent, with data stored | `409` | Make the warehouse again under a new id. |
| Older, and the chain reaches it | `409` | The operator runs `forklift-aws-upgrade`. |
| Older than the chain reaches | `409` | Make the warehouse again under a new id. |
| Newer | `409` | Update the deployment. |
| An upgrade this deployment's chain does, lease live | `503` with `Retry-After`; `503` without it inside a request | Wait for the upgrade. |
| An upgrade this deployment's chain does not do, lease live | `409` | Update the deployment, or wait for the operator to finish the upgrade. |
| An upgrade whose lease has lapsed | `409` | Once the operator is sure the run has stopped, they run the upgrade again with `--takeover`. |
| Anything else | `409` | Nothing to guess at: the state was not written by this version of Forklift. |

The lease only chooses between two refusals, so a wrong judgment of it never lets a request
through. It assumes the operator's clock and the deployment's agree to well within the lease, and
that no step outlasts it: a step that does, or an operator clock running behind, gets the lapsed
`409` while the run is still going, and an operator clock running ahead keeps a dead run's mark,
or one its run let lapse, answered as live for that much longer.

A write that gates again and finds the state changed and then back to what it was, while the write
was being made, is refused with a `503` and no `Retry-After`, whatever the state holds.

Every ref and trust write is a transaction whose first action is that check: a `ConditionCheck` on the
state the request read, which never rewrites it, or, for a new warehouse, a `Put` of the format item
that holds only while the item is absent. A write whose check fails is gated again, so a write
prepared before an upgrade began cannot land once it has.

A redaction the head has judged keeps an item of its own, `entity = "redaction#<hash>"`, whose
`state` is a versioned JSON record: whether its scan has a verdict for every pallet, the pallets
it saw naming the content with the heads it saw them at, when it applied, whether the copies of
an applied redaction's content have been deleted since, whether its content was found to be a
recipe, which keeps that object until its chunks are deleted, whether its late sweep has run too,
whether the recipe object has been deleted, and until when one request holds a deletion, so no
other starts it meanwhile. Every write of it
is conditioned on the exact bytes its writer read, behind the same format check. A record of a
version the build does not read fails every request that needs that redaction with a `500`, and
is never written over, since it may record an apply. The scan's progress lives beside it in S3,
under `redaction-work/{warehouse}/`, and holds no verdict: a build that cannot read it does the
work again.

An applied recipe's chunks are deleted in rounds, which two more items hold, each a versioned JSON
`state`: `entity = "chunk-ledger"`, each applied recipe with where its deletion stands (owed, owed
a late round, or its recipe object due for deletion), when it applied, when its next round is due,
the last round that settled it and how many deletes S3 has refused it in a row; and
`entity = "chunk-fence"`, the latest round's number, its phase (down, announced, census or
deleting), when it was announced, its recipes, and until when one request holds its deletion. The
write recording a recipe's apply journals it in the ledger in the same transaction, and every ref
commit is conditioned on the fence bytes its writer read before its audit. Either item of a version
the build does not read fails every object read and ref update with a `500`, and is never written
over. A round's
census lives in S3 under `redaction-work/{warehouse}/chunks/`; the census still running holds no
verdict and is taken again if unreadable, while the finished one is written once and the deletion
reads only it.

`entity = "trust-seal"` holds the trust seal, a versioned JSON `state`: whether an install of a
trust anchor holds every ref update off (sealed, with when that lease ends) or not
(lifted), and a token fresh on every write. Every ref update reads it before its audit and commits
only while it still holds the bytes read. A sealed seal whose lease runs answers the update `503`
with `Retry-After`; one past its lease is written over with a lifted one, and so is one whose lease
ends more than 80 s (the 60 s lease and 20 s for clock skew between instances) past the reader's
clock. A pallet delete does not
read it. An install of a trust anchor seals it, then lists the pallet heads, and lifts it in the
transaction that writes the anchor; an install that ends any other way after sealing tries to
lift it with a write of its own, and a seal that write leaves sealed holds until its lease ends.
Every write of it is conditioned on the exact bytes its writer last read or wrote, behind the
same format check. A seal of a version the build does not read fails every ref update with a `500`. A
warehouse with no such item reads it as lifted.

Each hash the host withholds is two items, written in one transaction and never removed.
`entity = "withheld#<hash>"` holds the record, a versioned JSON `state`: the host's statement, when
it was withheld, and how far the head's work on it has got. `entity = "withheld-witness#<hash>"`
holds a versioned JSON `state` with nothing but its version: that the hash was withheld. Either one
without the other is damage, and so is a `state` that is missing or does not parse, one whose
version is missing or is not the one the build reads, an item whose statement or chunk-list digest
is not a valid one, or any other sort key that starts with `withheld`: every request that lists what
is withheld is refused with a `503` coded `withheld_damaged`. So is a request that reads one hash
alone, which reads its two items in one transaction. The staging verifier reads them so too, and
promotes no staged object while one of its two is damaged. A listing is one `Query`, which
can see half of an add in flight, so an item seen alone is read again together with its other half in
one transaction before it is called damage.

`forklift-aws-upgrade` upgrades a warehouse in place. It runs from an operator's machine, never from a
Lambda, and takes warehouse ids or `--all`:

1. It replaces the state with `F>F+1 owner 0`, with a fresh owner token, by a compare-and-set.
2. It waits longer than the control-plane Lambda's timeout (`--wait-secs`, 60 by default), so no
   request that read the old state is still running.
3. It runs that format's steps in order, advancing the step in the state after each. Every write a
   step makes is fenced on the exact state, so an operator whose run was taken over can no longer
   write.
4. It records `F+1`, and takes the next format until it reaches the one it reads.

A state left by another run is refused unless the operator passes `--takeover` with that warehouse's id,
after making sure that run has stopped. Takeover puts a new owner in the state, waits again (the run it
takes over may have stopped before its wait was out), and resumes at the first step not done, so steps
must be idempotent. A warehouse that fails is reported and the others are still upgraded. Steps change
only the warehouse's own DynamoDB partition: a step is given no object store, and nothing fences the
bucket's keys, so an S3 layout change has no in-place path.

Since AWS format 2 every warehouse has its own keys in the bucket: `objects/{warehouse}/{hash}`,
`signatures/{warehouse}/{parcel_hash}`, `staging/{warehouse}/{session}/{hash}`, and
`responses/{warehouse}/{hash}` for the transient bundle bodies reached through a presigned URL.
Those bodies were once shared under `responses/{hash}`; no format bump marks the change, since
nothing reads a response once its URL expires. AWS format 1 kept one
`objects/{hash}` and one `signatures/{hash}` key per object for every warehouse in the bucket, so a
warehouse could learn from the answers whether another one held an object. No step can tell whose a
shared key was, so the chain does not reach format 1: a format 1 warehouse is refused, never read
against the new keys, and is made again under a new id.

Since AWS format 3 every canonical object carries its kind (`blob`, `tree`, `parcel`, `recipe` or
`chunk`) in its `forklift-kind` user metadata, which both writers set: the direct `PUT` and the
promotion's copy, which replaces whatever metadata the staged upload carried. A ref update reads
it from the `HEAD` it already makes for presence, so a write naming an object as a kind it is not is
refused. An object with no kind recorded is refused as unreadable, never taken as present. No step
can add the metadata to stored objects, so a format 2 warehouse is refused and made again under a
new id.

Since AWS format 4 every build that serves a warehouse reads the trust seal. Format 3 is also
served by builds from before the seal, which commit a ref update straight through a sealed one, so
an install that seals is sound only once no such build can serve the warehouse. Nothing stored
changes: the upgrade from format 3 has no steps, and its mark, wait and swap are the whole of it.

Since AWS format 5 every withheld item has its witness. In format 4 an item lost from the table read
as content never withheld, and was served again. The upgrade from format 4 has one step, which writes
the witness of each withheld item the warehouse holds and changes no other item. An item lost before
the upgrade is not found.

A format break on a deployment refuses every warehouse until each is upgraded. The AWS head's chain
reads format 5 and upgrades formats 3 and 4, and no older format.

## What a format break ships

A change to what a warehouse keeps on disk ships all of these together:

- a `WAREHOUSE_FORMAT` bump;
- migration steps for the local chain;
- an AWS step, if a DynamoDB item shape moved;
- a frozen fixture of the new format;
- a changelog and guide entry.

A new name that no reader takes as data yet may ship ahead of its bump, since nothing can misread
what nothing reads. Its bump ships with its first such reader, and that bump's migration settles
whatever the name holds by then. The user ref copies in `pallets-copy/` joined format 1 before any
release carried it, so they came with no bump and no migration: format 1's fixtures were made again
in place (see below). The trust file's version 2 joined it the same way; a version 1 file is refused.

Records fall into three classes, and the class decides what a break can do:

| Class | Examples | What a break does |
|---|---|---|
| History-borne | objects, pack contents, signatures | Never rewritten, since an object's name is the hash of its bytes. Every version stays readable forever. A new written version also ships a protocol bump or a capability both sides agree on before sending it. |
| Rewritable | marker, refs, tombstones, journal, operation and consolidation records, scope, inventory metadata | Migrated by steps, in-progress operation records included. |
| Derived | graph, clock, bundles | Deleted by the step that changes them, and rebuilt. |

Home-directory state (`~/.forkliftconfig`, keys) is outside the warehouse format. It keeps its own
tolerant or versioned reader, and no upgrade touches it.

An S3 layout change has no in-place path. It blocks its release until it has its own design.

## The census

Every name Forklift gives a file or folder is classified below. Paths are relative to `.forklift/`.
`{bay}` is a bay's state folder: nothing for the main tree, `bays/<name>/` for a bay. `<…>` stands for
part of one name, and `**` for any number of folders. A path ending in `/` is a folder.

Besides the three classes above:

- **Lock**: an empty file only ever locked, never read.
- **Probe**: rebuilt whenever it cannot be read, and never trusted. A probe lives in the working
  folder's own `.forklift`, on the volume it measures, so an upgrade cannot reach a bay's probes.
- **Transient**: lives only while an operation runs, and is swept or replaced by the next one.
- **Foreign**: in another tool's format; Forklift reads it only through that tool.
- **Outside**: not in a warehouse at all.

A test holds the source and the [fixtures](#the-fixtures) to this table. Every `FILE_NAME_*`,
`FOLDER_NAME_*`, `FILE_SUFFIX_*` and `FILE_EXTENSION_*` constant in the source is named in a row, every
name in a row is a constant, and every path in every fixture matches a row.

<!-- census:start -->
| Path | Class | Names |
|---|---|---|
| `warehouse` | rewritable | `warehouse_utils::FILE_NAME_WAREHOUSE_MARKER` |
| `warehouse-copy` | rewritable | `warehouse_utils::FILE_NAME_WAREHOUSE_MARKER_COPY` |
| `format.lock` | lock | `lock_utils::FILE_NAME_FORMAT_LOCK` |
| `objects/`, `objects/<xx>/`, `objects/<xx>/<hash>` | history-borne | `globals::FOLDER_NAME_OBJECTS_ROOT` |
| `objects/<xx>/<hash>.sig` | history-borne | `sign_utils::FILE_SUFFIX_SIGNATURE` |
| `objects/pack/`, `objects/pack/<name>.pack`, `objects/pack/<name>.idx` | history-borne | `pack_utils::FOLDER_NAME_PACK`, `pack_utils::FILE_EXTENSION_PACK_DATA`, `pack_utils::FILE_EXTENSION_PACK_INDEX` |
| `objects/pack/<name>.sigs` | history-borne | `signature_table::FILE_EXTENSION_SIGNATURE_TABLE` |
| `objects/pack/densify-pending` | derived | `pack_utils::FILE_NAME_DENSIFY_MARKER` |
| `objects/pack/.compact-<name>.tmp` | transient | |
| `pallets/`, `pallets/<name>` | rewritable | `pallet_utils::FOLDER_NAME_PALLETS_ROOT` |
| `pallets-copy/`, `pallets-copy/<name>` | rewritable | `pallet_utils::FOLDER_NAME_PALLETS_COPY_ROOT` |
| `meta/`, `meta/<name>` | rewritable | `pallet_utils::FOLDER_NAME_META_ROOT` |
| `meta-copy/`, `meta-copy/<name>` | rewritable | `pallet_utils::FOLDER_NAME_META_COPY_ROOT` |
| `removed-refs/`, `removed-refs/<name>`, `removed-refs/<name>+<n>` | rewritable | `ref_heal::FOLDER_NAME_REMOVED_REFS` |
| `trust` | rewritable | `office_utils::FILE_NAME_TRUST` |
| `trust-copy` | rewritable | `office_utils::FILE_NAME_TRUST_COPY` |
| `served` | rewritable | `tombstone_utils::FILE_NAME_SERVED` |
| `tombstones` | rewritable | `tombstone_utils::FILE_NAME_TOMBSTONES` |
| `sealed` | rewritable | `sealed_utils::FILE_NAME_SEALED` |
| `redactions-applied` | rewritable | `applied_redactions::FILE_NAME_APPLIED` |
| `redactions-chunks-owed` | rewritable | `redaction_deleter::FILE_NAME_CHUNKS_OWED` |
| `withheld` | rewritable | `withholding::FILE_NAME_WITHHELD` |
| `unavailable` | rewritable | `unavailable::FILE_NAME_UNAVAILABLE` |
| `unvouched-heads` | rewritable | `take_utils::FILE_NAME_UNVOUCHED` |
| `held-heads` | rewritable | `held_heads::FILE_NAME` |
| `fetched-heads` | rewritable | `fetch_ledger::FILE_NAME_LEDGER` |
| `origin` | rewritable | `origin_utils::FILE_NAME` |
| `origin-move` | rewritable | `origin_move::FILE_NAME` |
| `franchise` | rewritable | `franchise_utils::FILE_NAME_FRANCHISE` |
| `parked` | rewritable | `park_utils::FILE_NAME_PARKED` |
| `mirror-roots` | rewritable | `mirror_utils::FILE_NAME_MIRROR_ROOTS` |
| `mirror.git/**` | foreign | `mirror_utils::FOLDER_NAME_MIRROR_REPOSITORY` |
| `.gitignore` | foreign | `warehouse_utils::FILE_NAME_GIT_SELF_IGNORE` |
| `.gitignore`, in a bay's own folder too | foreign | `warehouse_utils::FILE_NAME_GIT_SELF_IGNORE` |
| `config/`, `config/warehouse.toml` | rewritable | `config_utils::FOLDER_NAME_CONFIG_ROOT`, `config_utils::FILE_NAME_WAREHOUSE_CONFIG` |
| `config/warehouse.toml.lock` | lock | |
| `config/warehouse.toml.damaged` | rewritable | `config_utils::FILE_NAME_WAREHOUSE_CONFIG_DAMAGED` |
| `config/fetch-scope` | rewritable | `scope_utils::FILE_NAME_FETCH_SCOPE` |
| `taint/`, `taint/<name>` | rewritable | `taint_utils::FOLDER_NAME_TAINT` |
| `graph/`, `graph/<xx>` | derived | `globals::FOLDER_NAME_GRAPH_ROOT` |
| `bundles/`, `bundles/latest`, `bundles/partial` | derived | `bundle_utils::FOLDER_NAME_BUNDLES`, `bundle_utils::FILE_NAME_LATEST`, `bundle_utils::FILE_NAME_DOWNLOAD` |
| `store.lock`, `serve.lock`, `store-access.lock`, `refs.lock`, `mirror.lock`, `origin-move.lock`, `parked.lock` | lock | `lock_utils::FILE_NAME_STORE_LOCK`, `lock_utils::FILE_NAME_SERVE_LOCK`, `lock_utils::FILE_NAME_STORE_ACCESS_LOCK`, `lock_utils::FILE_NAME_REF_LOCK`, `lock_utils::FILE_NAME_MIRROR_LOCK`, `lock_utils::FILE_NAME_MOVE_LOCK`, `lock_utils::FILE_NAME_PARKED_LOCK` |
| `bays/`, `bays/<name>/`, `bays/<name>/path` | rewritable | `globals::FOLDER_NAME_BAYS_ROOT`, `bay_utils::FILE_NAME_BAY_PATH` |
| `{bay}inventory/`, `{bay}inventory/metadata` | rewritable | `globals::FOLDER_NAME_INVENTORY_ROOT`, `file_utils::FILE_NAME_INVENTORY_METADATA` |
| `{bay}inventory/inv_/`, `{bay}inventory/inv_/<xx>/`, `{bay}inventory/inv_/<xx>/<hash>/`, `{bay}inventory/inv_/<xx>/<hash>/data` | rewritable | `file_utils::FOLDER_NAME_INVENTORY_STORE`, `file_utils::FILE_NAME_INVENTORY_DATA` |
| `{bay}inventory/incomplete-load` | rewritable | `load_guard_utils::FILE_NAME_INCOMPLETE_LOAD_MARKER` |
| `{bay}position` | rewritable | `pallet_utils::FILE_NAME_POSITION` |
| `{bay}position-copy` | rewritable | `pallet_utils::FILE_NAME_POSITION_COPY` |
| `{bay}scope` | rewritable | `scope_utils::FILE_NAME_BAY_SCOPE` |
| `{bay}scope-copy` | rewritable | `scope_utils::FILE_NAME_SCOPE_COPY` |
| `{bay}cherry-pick` | rewritable | `cherry_pick_utils::FILE_NAME_CHERRY_PICK` |
| `{bay}cherry-pick-copy` | rewritable | `cherry_pick_utils::FILE_NAME_CHERRY_PICK_COPY` |
| `{bay}consolidation` | rewritable | `merge_utils::FILE_NAME_CONSOLIDATION` |
| `{bay}consolidation-copy` | rewritable | `merge_utils::FILE_NAME_CONSOLIDATION_COPY` |
| `{bay}consolidation-skeleton` | rewritable | `merge_utils::FILE_NAME_SKELETON` |
| `{bay}consolidation-skeleton-copy` | rewritable | `merge_utils::FILE_NAME_SKELETON_COPY` |
| `{bay}operation` | rewritable | `operation_utils::FILE_NAME_OPERATION` |
| `{bay}journal.json` | rewritable | `journal_utils::FILE_NAME_JOURNAL` |
| `{bay}lock` | lock | `lock_utils::FILE_NAME_LOCK`, `franchise_utils::FILE_NAME_LOCK` |
| `assembly/**`, in the working tree's own `.forklift` | transient | `shift_utils::FOLDER_NAME_ASSEMBLY` |
| `redirect`, in a bay's own `.forklift` | rewritable | `bay_utils::FILE_NAME_BAY_REDIRECT` |
| `clock`, `exec-probe-<pid>-<n>` | probe | `file_utils::FILE_NAME_CLOCK_PROBE`, `file_utils::FILE_NAME_PREFIX_EXECUTABLE_BIT_PROBE` |
| `**/<name>.tmp~<pid>-<n>`, `**/<name>.tmp~<pid>-<n>/**` | transient | `warehouse_utils::FILE_NAME_STAGING_LOCK` |
| `.forklift`, `.forklift.new`, beside a working folder | outside | `globals::FOLDER_NAME_FORKLIFT_ROOT`, `bay_utils::FOLDER_NAME_FORKLIFT_NEW` |
| `.forklift-server.lock`, in a server's folder of warehouses | outside | `lock_utils::FILE_NAME_BASE_SERVE_LOCK` |
| `~/.forkliftconfig`, `~/.forklift-keys/`, `<key-id>.key`, `owners.toml`, in the home folder | outside | `config_utils::FILE_NAME_GLOBAL_CONFIG`, `sign_utils::FOLDER_NAME_KEYS`, `sign_utils::FILE_SUFFIX_PRIVATE_KEY`, `sign_utils::FILE_NAME_KEY_OWNERS` |
<!-- census:end -->

A walk matches a path only against the rows whose path is relative to `.forklift/`; a row that names
another place says so after its paths.

The versions of what this format writes are frozen with it, in
`crates/forklift/tests/fixtures/format-<N>/versions`: each record and object version constant and its
value, each string that carries a version in its text (the bundle header, the schemas of signed meta
cells), and each record kind or format name a header opens with, since renaming one makes every file
already written read as having none. Protocol versions are not frozen here: they are the wire's, not the
warehouse's; nor is the key file's magic, which is home-folder state. A test fails when the source's set differs from the current format's in any way. A changed
version is a format break, so it ships everything above, and a new snapshot beside the old ones,
which never change.

## The fixtures

`crates/forklift/tests/fixtures/format-<N>/` holds a warehouse frozen as this format wrote it, one per
mode (`full`, `sparse`, `cache`), plus a consolidation and a pick left in conflict and a served
warehouse with a tombstone and a bundle. The `operator` fixture beside them holds the global
configuration and keys of the enrolled operator who made them. A test opens each of the current
format's with the current build, reading every record it holds: it lists the parked work, audits the
trust, reads the scope, the tags and the office, prints a packed file, and finishes the consolidation
and the pick as that operator. It walks each against the census, before and after. For every older
format, it runs the upgrade on each and then does the same. Format 1 has no older formats, so that
loop is empty for now.

The fixtures are made by an ignored test, `freeze_the_current_format_fixtures`, which refuses to
replace a format's fixtures. A format's fixtures change only by being made again at a new format, once a
release has carried it: a format no release has carried has no warehouse to upgrade, so a change
to it edits its `versions` and makes its fixtures again in place, after deleting them. Two
things are not frozen: bays, because a bay's redirect holds an absolute path, and the out-of-scope
skeleton's reader, which only a partial checkout's consolidation reaches.

The AWS head's items are frozen the same way, against `AWS_FORMAT`:
`crates/forklift-aws-lambda/tests/fixtures/aws-format-<N>/items` lists the DynamoDB items a warehouse
holding a live pallet, a deleted one, the office pallet, a trust anchor, a lifted trust seal, an
applied redaction's item, a chunk round's ledger and fence, and withheld items with their witnesses is
written as, on the memory store. The current build must write exactly those items and serve them back, and the LocalStack
suite writes the same warehouse through DynamoDB and requires the very same items there, so the fixture
holds what DynamoDB stores rather than only the memory store's mapping. An older AWS format's items must
upgrade through the chain and then be served when the chain reaches that format, and must be refused
by both the gate and the upgrade, and left as they were, when it does not.
